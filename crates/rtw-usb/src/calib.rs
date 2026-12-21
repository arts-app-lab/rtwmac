// SPDX-License-Identifier: BSD-3-Clause
// Copyright(c) 2024  Realtek Corporation
//
// RF calibration for the RTL8821A/8811A: IQ calibration (rtw8821a_do_iqk and
// the rtw88xxa_iqk_* helpers) and thermal power tracking
// (rtw8821a_pwr_track -> rtw88xxa_phy_pwrtrack, rtw_phy_pwrtrack_* in phy.c).
// The 8821A has no LCK (rtw88xxa_phy_pwrtrack is called with do_lck = NULL)
// and no DPK.

use std::time::Instant;

use crate::Bandwidth;
use crate::hal::{Band, Hal};
use crate::phy::RF_PATH_A;
use crate::regs::*;
use crate::usb::mdelay;

const CAL_NUM: usize = 3;
const BACKUP_MACBB_REG: [u32; 8] = [0x520, 0x550, 0x808, 0xa04, 0x90c, 0xc00, 0x838, 0x82c];
const BACKUP_AFE_REG: [u32; 4] = [0xc5c, 0xc60, 0xc64, 0xc68];
const BACKUP_RF_REG: [u32; 3] = [0x65, 0x8f, 0x0];

/// chip->iqk_threshold
const IQK_THRESHOLD: u8 = 8;
/// RTW_PWR_TRK_TBL_SZ
const PWR_TRK_TBL_SZ: usize = 30;

/// rtw88xxa_txscale_tbl
pub const TXSCALE_TBL: [u32; 37] = [
    0x081, 0x088, 0x090, 0x099, 0x0a2, 0x0ac, 0x0b6, 0x0c0, 0x0cc, 0x0d8, 0x0e5, 0x0f2, 0x101,
    0x110, 0x120, 0x131, 0x143, 0x156, 0x16a, 0x180, 0x197, 0x1af, 0x1c8, 0x1e3, 0x200, 0x21e,
    0x23e, 0x261, 0x285, 0x2ab, 0x2d3, 0x2fe, 0x32b, 0x35c, 0x38e, 0x3c4, 0x3fe,
];

/// Outcome of one rtw8821a_iqk run (for logging).
#[derive(Clone, Copy, Debug, Default)]
pub struct IqkResult {
    pub channel: u8,
    pub bw: Bandwidth,
    pub tx_ok: u8,
    pub rx_ok: u8,
    /// TX (X, Y) filled, None = defaults (0x200, 0) written
    pub tx: Option<(i32, i32)>,
    pub rx: Option<(i32, i32)>,
    /// per-pass raw (X, Y) as 11-bit signed values
    pub raw_tx: [(i16, i16); CAL_NUM],
    pub raw_rx: [(i16, i16); CAL_NUM],
    pub ms: u32,
}

/// Power tracking state (the pwrtrack part of struct rtw_dm_info).
#[derive(Clone, Copy, Debug, Default)]
pub struct PwrTrack {
    pub default_ofdm_index: u8,
    pub default_cck_index: u8,
    /// ewma_thermal internal value (DECLARE_EWMA(thermal, 10, 4))
    ewma: u32,
    pub thermal_avg: u8,
    pub thermal_value: u8,
    pub delta_power_index: i8,
    delta_power_index_last: i8,
    pub triggered: bool,
    init_trigger: bool,
    pub thermal_meter_k: u8,
    pub remnant_cck: i8,
    pub remnant_ofdm: i8,
    pub swing_idx: u8,
}

impl PwrTrack {
    fn ewma_add(&mut self, v: u8) {
        let v = (v as u32) << 10;
        self.ewma = if self.ewma == 0 {
            v
        } else {
            (((self.ewma << 2) - self.ewma) + v) >> 2
        };
    }
    fn ewma_read(&self) -> u8 {
        (self.ewma >> 10) as u8
    }
}

/// rtw8821a_rtw_pwr_track_tbl (all 8821A 5G sub-band tables are identical)
const PWRTRK_5G: [u8; PWR_TRK_TBL_SZ] = [
    0, 0, 1, 2, 3, 3, 4, 5, 6, 6, 7, 8, 9, 9, 10, 11, 12, 12, 13, 14, 15, 15, 16, 16, 16, 16, 16,
    16, 16, 16,
];
const PWRTRK_2G_N: [u8; PWR_TRK_TBL_SZ] = [
    0, 1, 1, 2, 2, 2, 3, 3, 3, 4, 4, 4, 5, 5, 5, 6, 6, 6, 7, 7, 7, 8, 8, 8, 9, 9, 9, 10, 10, 10,
];
const PWRTRK_2G_P: [u8; PWR_TRK_TBL_SZ] = [
    0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 12, 12, 12,
    12,
];

/// rtw_phy_config_swing_table for path A: (positive, negative)
fn swing_table(channel: u8) -> (&'static [u8; PWR_TRK_TBL_SZ], &'static [u8; PWR_TRK_TBL_SZ]) {
    if channel <= 14 || !(36..=177).contains(&channel) {
        // 2g ofdm and cck tables are identical on the 8821A
        (&PWRTRK_2G_P, &PWRTRK_2G_N)
    } else {
        (&PWRTRK_5G, &PWRTRK_5G)
    }
}

/// pwr_tracking_limit of rtw88xxa_pwrtrack_set
fn pwr_tracking_limit(rate: u8) -> u8 {
    match rate {
        0x00..=0x03 => 32,
        0x04..=0x0a | 0x0f..=0x10 | 0x17..=0x18 | 0x2f..=0x30 | 0x39..=0x3a => 30,
        0x0b | 0x11..=0x13 | 0x19..=0x1b | 0x31..=0x32 | 0x3b..=0x3c => 28,
        0x0c..=0x0e | 0x14..=0x16 | 0x2c..=0x2e | 0x36..=0x38 => 34,
        0x33 | 0x3d => 26,
        0x35 | 0x3f => 22,
        _ => 24,
    }
}

fn shl21(v: u32) -> i32 {
    (v << 21) as i32
}

/// rtw88xxa_iqk_finish
fn iqk_finish(average: usize, threshold: i32, xt: &[i32], yt: &[i32]) -> Option<(i32, i32)> {
    for i in 0..average {
        for ii in i + 1..average {
            let dx = ((xt[i] >> 21) - (xt[ii] >> 21)).abs();
            let dy = ((yt[i] >> 21) - (yt[ii] >> 21)).abs();
            if dx < threshold && dy < threshold {
                let x = ((xt[i] >> 21) + (xt[ii] >> 21)) / 2;
                let y = ((yt[i] >> 21) + (yt[ii] >> 21)) / 2;
                // break_inner && break_outer
                return Some((x, y));
            }
        }
    }
    None
}

impl Hal {
    fn page_c1(&self, c1: bool) {
        self.write32_mask(REG_CCASEL, 1 << 31, c1 as u32);
    }

    /// One IQK one-shot (the common part of the tx/rx loops).
    fn iqk_one_shot(&self) {
        self.write32(REG_IQK_COM64, 0xfa00_0000);
        self.write32(REG_IQK_COM64, 0xf800_0000);
        mdelay(10);
        self.write32(REG_RFECTL_A, 0x0000_0000);
        // rtw88 polls REG_IQKA_END BIT(10) but forces iqk_ready = true (vendor typo)
        let _ = self.read32_mask(REG_IQKA_END, 1 << 10);
    }

    /// rtw8821a_iqk_tx_vdf_true
    fn iqk_tx_vdf_true(
        &self,
        cal: usize,
        ok: &mut bool,
        tx_x0: &mut [i32; CAL_NUM],
        tx_y0: &mut [i32; CAL_NUM],
    ) {
        let mut vdf_x = [0i32; 3];
        let mut vdf_y = [0i32; 3];
        let mut tx_dt = [0i32; 3];
        for k in 0..3 {
            match k {
                0 => {
                    self.write32(REG_OFDM0_XA_TX_IQ_IMBALANCE, 0x1800_8c38);
                    self.write32(REG_OFDM0_A_TX_AFE, 0x3800_8c38);
                    self.write32_mask(REG_INTPO_SETA, 1 << 31, 0);
                }
                1 => {
                    self.write32_mask(REG_OFDM0_XA_TX_IQ_IMBALANCE, 1 << 28, 0);
                    self.write32_mask(REG_OFDM0_A_TX_AFE, 1 << 28, 0);
                    self.write32_mask(REG_INTPO_SETA, 1 << 31, 0);
                }
                _ => {
                    let mut dt = (vdf_y[1] >> 20) - (vdf_y[0] >> 20);
                    dt = (16 * dt) * 10000 / 15708;
                    dt = (dt >> 1) + (dt & 1);
                    tx_dt[cal] = dt;
                    self.write32(REG_OFDM0_XA_TX_IQ_IMBALANCE, 0x1800_8c20);
                    self.write32(REG_OFDM0_A_TX_AFE, 0x3800_8c20);
                    self.write32_mask(REG_INTPO_SETA, 1 << 31, 1);
                    self.write32_mask(REG_INTPO_SETA, 0x3fff_0000, (tx_dt[cal] & 0x3fff) as u32);
                }
            }
            self.write32(REG_RFECTL_A, 0x0010_0000);
            for _ in 0..10 {
                self.iqk_one_shot();
                // TX fail bit (BIT 12) is read but forced false in rtw88
                let _ = self.read32_mask(REG_IQKA_END, 1 << 12);
                self.write32(REG_RFECTL_A, 0x0200_0000);
                vdf_x[k] = shl21(self.read32_mask(REG_IQKA_END, 0x07ff_0000));
                self.write32(REG_RFECTL_A, 0x0400_0000);
                vdf_y[k] = shl21(self.read32_mask(REG_IQKA_END, 0x07ff_0000));
                *ok = true;
                break;
            }
        }
        tx_x0[cal] = vdf_x[2];
        tx_y0[cal] = vdf_y[2];
    }

    /// rtw8821a_iqk_tx_vdf_false
    fn iqk_tx_vdf_false(
        &self,
        cal: usize,
        ok: &mut bool,
        tx_x0: &mut [i32; CAL_NUM],
        tx_y0: &mut [i32; CAL_NUM],
    ) {
        self.write32(REG_OFDM0_XA_TX_IQ_IMBALANCE, 0x1800_8c10);
        self.write32(REG_OFDM0_A_TX_AFE, 0x3800_8c10);
        self.write32(REG_RFECTL_A, 0x0010_0000);
        for _ in 0..10 {
            self.iqk_one_shot();
            let _ = self.read32_mask(REG_IQKA_END, 1 << 12);
            self.write32(REG_RFECTL_A, 0x0200_0000);
            tx_x0[cal] = shl21(self.read32_mask(REG_IQKA_END, 0x07ff_0000));
            self.write32(REG_RFECTL_A, 0x0400_0000);
            tx_y0[cal] = shl21(self.read32_mask(REG_IQKA_END, 0x07ff_0000));
            *ok = true;
            break;
        }
    }

    /// rtw8821a_iqk_rx
    fn iqk_rx(
        &self,
        cal: usize,
        ok: &mut bool,
        rx_x0: &mut [i32; CAL_NUM],
        rx_y0: &mut [i32; CAL_NUM],
    ) {
        self.write32(REG_RFECTL_A, 0x0010_0000);
        for _ in 0..10 {
            self.iqk_one_shot();
            let rx_fail = self.read32_mask(REG_IQKA_END, 1 << 11);
            if rx_fail == 0 {
                self.write32(REG_RFECTL_A, 0x0600_0000);
                rx_x0[cal] = shl21(self.read32_mask(REG_IQKA_END, 0x07ff_0000));
                self.write32(REG_RFECTL_A, 0x0800_0000);
                rx_y0[cal] = shl21(self.read32_mask(REG_IQKA_END, 0x07ff_0000));
                *ok = true;
                return;
            }
            self.write32_mask(REG_RX_IQC_AB_A, 0x0000_03ff, 0x200 >> 1);
            self.write32_mask(REG_RX_IQC_AB_A, 0x03ff_0000, 0);
            *ok = false;
        }
    }

    /// rtw8821a_iqk_rx_fill
    fn iqk_rx_fill(&self, rx_x: u32, rx_y: u32) {
        self.page_c1(false);
        self.write32_mask(REG_RX_IQC_AB_A, 0x0000_03ff, rx_x >> 1);
        self.write32_mask(REG_RX_IQC_AB_A, 0x03ff_0000, (rx_y >> 1) & 0x3ff);
    }

    /// rtw8821a_iqk_tx_fill
    fn iqk_tx_fill(&self, tx_x: u32, tx_y: u32) {
        self.page_c1(true);
        self.write32(REG_LSSI_WRITE_A, 0x0000_0080);
        self.write32(REG_IQK_DPD_CFG, 0x2004_0000);
        self.write32(REG_CFG_PMPD, 0x2000_0000);
        self.write32_mask(REG_IQC_Y, 0x0000_07ff, tx_y);
        self.write32_mask(REG_IQC_X, 0x0000_07ff, tx_x);
    }

    /// rtw8821a_iqk
    fn iqk(&self, res: &mut IqkResult) {
        let ext_pa_5g = self.efuse.ext_pa_5g;
        let vdf_enable = self.bw == Bandwidth::Bw80;
        let band5 = self.band == Band::G5;
        let mut tx_x0 = [0i32; CAL_NUM];
        let mut tx_y0 = [0i32; CAL_NUM];
        let mut rx_x0 = [0i32; CAL_NUM];
        let mut rx_y0 = [0i32; CAL_NUM];
        let (mut tx_average, mut rx_average) = (0usize, 0usize);
        let (mut tx_ok, mut rx_ok) = (false, false);
        let a = RF_PATH_A;

        for cal in 0..CAL_NUM {
            // path-A LOK
            self.page_c1(false);
            self.write32(REG_AFE_PWR1_A, 0x7777_7777);
            self.write32(REG_AFE_PWR2_A, 0x7777_7777);
            self.write32(REG_RX_WAIT_CCA_TX_CCK_RFON_A, 0x1979_1979);
            self.write32_mask(REG_3WIRE_SWA, 0xf, 0x4);
            self.write32_mask(REG_CK_MONHA, 0x0700_0000, 0x7);
            self.write_rf(a, RF_LUTWE, RFREG_MASK, 0x80002);
            self.write_rf(a, RF_CFGCH, 0x00c00, 0x3);
            self.write_rf(a, RF_MODE_TABLE_ADDR, RFREG_MASK, 0x20000);
            self.write_rf(a, RF_MODE_TABLE_DATA0, RFREG_MASK, 0x0003f);
            self.write_rf(a, RF_MODE_TABLE_DATA1, RFREG_MASK, 0xf3fc3);
            self.write_rf(a, RF_TXA_PREPAD, RFREG_MASK, 0x931d5);
            self.write_rf(a, RF_RXBB2, RFREG_MASK, 0x8a001);
            self.write32(REG_DAC_RSTB, 0x0000_8000);
            self.write32_mask(REG_TXAGCIDX, 1, 0x1);
            self.write32(REG_IQK_COM00, 0x2900_2000);
            self.write32(REG_IQK_COM32, 0xa900_2000);
            self.write32(REG_IQK_COM96, 0x0046_2910);
            self.page_c1(true);
            self.write32(
                REG_OFDM0_XB_TX_IQ_IMBALANCE,
                if ext_pa_5g { 0x8214_03f7 } else { 0x8214_03f4 },
            );
            self.write32(
                REG_TSSI_TRK_SW,
                if band5 { 0x6816_3e96 } else { 0x2816_3e96 },
            );
            self.write32(REG_OFDM0_XA_TX_IQ_IMBALANCE, 0x1800_8c10);
            self.write32(REG_OFDM0_A_TX_AFE, 0x3800_8c10);
            self.write32(REG_RFECTL_A, 0x0010_0000);
            self.write32(REG_IQK_COM64, 0xfa00_0000);
            self.write32(REG_IQK_COM64, 0xf800_0000);
            mdelay(10);
            self.write32(REG_RFECTL_A, 0x0000_0000);
            self.page_c1(false);
            let lok = self.read_rf(a, RF_DTXLOK, 0xffc00);
            self.write_rf(a, RF_TXMOD, 0x7fe00, lok);
            match self.bw {
                Bandwidth::Bw40 => self.write_rf(a, RF_CFGCH, RF18_BW_MASK, 0x1),
                Bandwidth::Bw80 => self.write_rf(a, RF_CFGCH, RF18_BW_MASK, 0x0),
                Bandwidth::Bw20 => {}
            }
            self.page_c1(true);

            // 3. TX RF setting
            self.page_c1(false);
            self.write_rf(a, RF_LUTWE, RFREG_MASK, 0x80000);
            self.write_rf(a, RF_MODE_TABLE_ADDR, RFREG_MASK, 0x20000);
            self.write_rf(a, RF_MODE_TABLE_DATA0, RFREG_MASK, 0x0003f);
            self.write_rf(a, RF_MODE_TABLE_DATA1, RFREG_MASK, 0xf3fc3);
            self.write_rf(a, RF_TXA_PREPAD, RFREG_MASK, 0x931d5);
            self.write_rf(a, RF_RXBB2, RFREG_MASK, 0x8a001);
            self.write_rf(a, RF_LUTWE, RFREG_MASK, 0x00000);
            self.write32(REG_DAC_RSTB, 0x0000_8000);
            self.write32_mask(REG_TXAGCIDX, 1, 0x1);
            self.write32(REG_IQK_COM00, 0x2900_2000);
            self.write32(REG_IQK_COM32, 0xa900_2000);
            self.write32(REG_IQK_COM96, 0x0046_a910);
            self.page_c1(true);
            self.write32(
                REG_OFDM0_XB_TX_IQ_IMBALANCE,
                if ext_pa_5g { 0x8214_03f7 } else { 0x8214_03e3 },
            );
            self.write32(
                REG_TSSI_TRK_SW,
                if band5 { 0x4016_3e96 } else { 0x0016_3e96 },
            );

            if vdf_enable {
                self.iqk_tx_vdf_true(cal, &mut tx_ok, &mut tx_x0, &mut tx_y0);
            } else {
                self.iqk_tx_vdf_false(cal, &mut tx_ok, &mut tx_x0, &mut tx_y0);
            }
            if !tx_ok {
                break;
            }

            // RX IQK
            self.page_c1(false);
            self.write_rf(a, RF_LUTWE, RFREG_MASK, 0x80000);
            self.write_rf(a, RF_MODE_TABLE_ADDR, RFREG_MASK, 0x30000);
            self.write_rf(a, RF_MODE_TABLE_DATA0, RFREG_MASK, 0x0002f);
            self.write_rf(a, RF_MODE_TABLE_DATA1, RFREG_MASK, 0xfffbb);
            self.write_rf(a, RF_RXBB2, RFREG_MASK, 0x88001);
            self.write_rf(a, RF_TXA_PREPAD, RFREG_MASK, 0x931d8);
            self.write_rf(a, RF_LUTWE, RFREG_MASK, 0x00000);
            self.write32_mask(
                REG_IQK_COM00,
                0x03ff_8000,
                ((tx_x0[cal] >> 21) & 0x7ff) as u32,
            );
            self.write32_mask(
                REG_IQK_COM00,
                0x0000_07ff,
                ((tx_y0[cal] >> 21) & 0x7ff) as u32,
            );
            self.write32_mask(REG_IQK_COM00, 1 << 31, 0x1);
            self.write32_mask(REG_IQK_COM00, 1 << 31, 0x0);
            self.write32(REG_DAC_RSTB, 0x0000_8000);
            self.write32(REG_IQK_COM96, 0x0046_a911);
            self.page_c1(true);
            self.write32(REG_OFDM0_XA_TX_IQ_IMBALANCE, 0x3800_8c10);
            self.write32(REG_OFDM0_A_TX_AFE, 0x1800_8c10);
            self.write32(REG_OFDM0_XB_TX_IQ_IMBALANCE, 0x0214_0119);
            // USB: rx_iqk_loop = 1
            self.write32(REG_TSSI_TRK_SW, 0x2816_0d00);
            self.iqk_rx(cal, &mut rx_ok, &mut rx_x0, &mut rx_y0);

            if tx_ok {
                tx_average += 1;
            }
            if rx_ok {
                rx_average += 1;
            }
        }
        res.tx_ok = tx_average as u8;
        res.rx_ok = rx_average as u8;
        for i in 0..CAL_NUM {
            res.raw_tx[i] = ((tx_x0[i] >> 21) as i16, (tx_y0[i] >> 21) as i16);
            res.raw_rx[i] = ((rx_x0[i] >> 21) as i16, (rx_y0[i] >> 21) as i16);
        }

        if tx_average == 0 {
            return;
        }
        match iqk_finish(tx_average, 3, &tx_x0, &tx_y0) {
            Some((x, y)) => {
                self.iqk_tx_fill(x as u32, y as u32);
                res.tx = Some((x, y));
            }
            None => self.iqk_tx_fill(0x200, 0),
        }
        if rx_average == 0 {
            return;
        }
        match iqk_finish(rx_average, 4, &rx_x0, &rx_y0) {
            Some((x, y)) => {
                self.iqk_rx_fill(x as u32, y as u32);
                res.rx = Some((x, y));
            }
            None => self.iqk_rx_fill(0x200, 0),
        }
    }

    /// rtw8821a_do_iqk
    pub fn do_iqk(&mut self) -> IqkResult {
        let t0 = Instant::now();
        let mut res = IqkResult {
            channel: self.channel,
            bw: self.bw,
            ..Default::default()
        };
        // rtw88xxa_iqk_backup_mac_bb / _afe, rtw8821a_iqk_backup_rf
        self.page_c1(false);
        let macbb: Vec<u32> = BACKUP_MACBB_REG.iter().map(|&r| self.read32(r)).collect();
        self.page_c1(false);
        let afe: Vec<u32> = BACKUP_AFE_REG.iter().map(|&r| self.read32(r)).collect();
        self.page_c1(false);
        let rf: Vec<u32> = BACKUP_RF_REG
            .iter()
            .map(|&r| self.read_rf(RF_PATH_A, r, MASKDWORD))
            .collect();

        // rtw88xxa_iqk_configure_mac
        self.page_c1(false);
        self.write8(REG_TXPAUSE, 0x3f);
        self.write32_mask(
            REG_BCN_CTRL,
            (BIT_EN_BCN_FUNCTION << 8) | BIT_EN_BCN_FUNCTION,
            0,
        );
        self.write8(REG_RXPSEL, 0x00);
        self.write32_mask(REG_CCA2ND, 0xf, 0xc);
        self.write8(REG_CCK_RX + 3, 0xf);

        self.iqk(&mut res);

        // rtw8821a_iqk_restore_rf
        self.page_c1(false);
        for (i, &r) in BACKUP_RF_REG.iter().enumerate() {
            self.write_rf(RF_PATH_A, r, RFREG_MASK, rf[i]);
        }
        // rtw8821a_iqk_restore_afe
        self.page_c1(false);
        for (i, &r) in BACKUP_AFE_REG.iter().enumerate() {
            self.write32(r, afe[i]);
        }
        self.page_c1(true);
        self.write32(REG_OFDM0_XA_TX_IQ_IMBALANCE, 0x0);
        self.write32(REG_OFDM0_A_TX_AFE, 0x0);
        self.write32(REG_OFDM0_XB_TX_IQ_IMBALANCE, 0x0);
        self.write32(REG_TSSI_TRK_SW, 0x3c00_0000);
        self.write32(REG_LSSI_WRITE_A, 0x0000_0080);
        self.write32(REG_TXAGCIDX, 0x0000_0000);
        self.write32(REG_IQK_DPD_CFG, 0x2004_0000);
        self.write32(REG_CFG_PMPD, 0x2000_0000);
        self.write32(REG_RFECTL_A, 0x0);
        // rtw88xxa_iqk_restore_mac_bb
        self.page_c1(false);
        for (i, &r) in BACKUP_MACBB_REG.iter().enumerate() {
            self.write32(r, macbb[i]);
        }
        res.ms = t0.elapsed().as_millis() as u32;
        self.last_iqk = Some(res);
        res
    }

    /// chip->ops->phy_calibration (rtw8821a_phy_calibration)
    pub fn phy_calibration(&mut self) -> IqkResult {
        let r = self.do_iqk();
        if std::env::var_os("RTWMAC_RF_DEBUG").is_some() {
            eprintln!("rtw-usb: IQK {r:?}");
        }
        r
    }

    /// rtw88xxa_get_swing_index
    fn swing_index(&self) -> u8 {
        let swing = self.get_bb_swing(self.band, 0);
        TXSCALE_TBL.iter().position(|&v| v == swing).unwrap_or(24) as u8
    }

    /// rtw88xxa_pwrtrack_init
    pub fn pwrtrack_init(&mut self) {
        self.pwrtrk = PwrTrack {
            default_ofdm_index: self.swing_index(),
            default_cck_index: 0,
            init_trigger: true,
            thermal_meter_k: self.efuse.thermal_meter,
            ..Default::default()
        };
    }

    /// rtw88xxa_pwrtrack_set (path A)
    fn pwrtrack_set(&mut self, tx_rate: u8) {
        let limit = pwr_tracking_limit(tx_rate);
        let p = &mut self.pwrtrk;
        let cck = (p.delta_power_index as u8).wrapping_add(p.default_cck_index);
        let mut ofdm = (p.delta_power_index as u8).wrapping_add(p.default_ofdm_index);
        if ofdm > limit {
            p.remnant_cck = cck.wrapping_sub(limit) as i8;
            p.remnant_ofdm = ofdm.wrapping_sub(limit) as i8;
            ofdm = limit;
        } else if ofdm == 0 {
            p.remnant_cck = cck as i8;
            p.remnant_ofdm = ofdm as i8;
        } else {
            p.remnant_cck = 0;
            p.remnant_ofdm = 0;
        }
        p.swing_idx = ofdm;
        self.write32_mask(REG_TXSCALE_A, 0xffe0_0000, TXSCALE_TBL[ofdm as usize]);
    }

    /// rtw8821a_pwr_track (called from the 2 s watchdog). `tx_rate` is
    /// dm_info->tx_rate (last RA report).
    pub fn pwr_track(&mut self, tx_rate: u8) {
        if !self.pwrtrk.triggered {
            self.write_rf(RF_PATH_A, RF_T_METER, 0x30000, 0x03);
            self.pwrtrk.triggered = true;
            return;
        }
        self.pwrtrk.triggered = false;

        // rtw88xxa_phy_pwrtrack(do_lck = NULL, do_iqk = rtw8821a_do_iqk)
        let (pos, neg) = swing_table(self.channel);
        let efuse_thermal = self.efuse.thermal_meter;
        if efuse_thermal == 0xff {
            return;
        }
        let thermal = self.read_rf(RF_PATH_A, RF_T_METER, 0xfc00) as u8;
        self.pwrtrk.thermal_value = thermal;
        self.pwrtrk.ewma_add(thermal);
        self.pwrtrk.thermal_avg = self.pwrtrk.ewma_read();

        // rtw_phy_pwrtrack_need_iqk
        let avg = self.pwrtrk.thermal_avg;
        let need_iqk = avg.abs_diff(self.pwrtrk.thermal_meter_k) >= IQK_THRESHOLD;
        if need_iqk {
            self.pwrtrk.thermal_meter_k = avg;
        }

        let changed = if self.pwrtrk.init_trigger {
            self.pwrtrk.init_trigger = false;
            true
        } else {
            self.pwrtrk.ewma_read() != thermal
        };
        if changed {
            let delta = (avg.abs_diff(efuse_thermal) as usize).min(PWR_TRK_TBL_SZ - 1);
            let remnant_pre = self.pwrtrk.remnant_ofdm;
            self.pwrtrk.delta_power_index = if avg > efuse_thermal {
                pos[delta] as i8
            } else {
                -(neg[delta] as i8)
            };
            if self.pwrtrk.delta_power_index != self.pwrtrk.delta_power_index_last {
                self.pwrtrk.delta_power_index_last = self.pwrtrk.delta_power_index;
                self.pwrtrack_set(tx_rate);
            }
            if remnant_pre != self.pwrtrk.remnant_ofdm {
                self.set_tx_power_level();
            }
        }
        if need_iqk {
            let r = self.do_iqk();
            if std::env::var_os("RTWMAC_RF_DEBUG").is_some() {
                eprintln!("rtw-usb: thermal {thermal} avg {avg} -> IQK {r:?}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finish_averages_close_pairs() {
        let xs = [shl21(0x200), shl21(0x201), shl21(0x300)];
        let ys = [shl21(0x7fe), shl21(0x7ff), shl21(0x010)];
        // 0x7fe/0x7ff are -2/-1 as 11-bit signed values
        assert_eq!(iqk_finish(3, 3, &xs, &ys), Some((0x200, -1)));
        assert_eq!(iqk_finish(1, 3, &xs, &ys), None);
    }

    #[test]
    fn ewma_thermal() {
        let mut p = PwrTrack::default();
        p.ewma_add(30);
        assert_eq!(p.ewma_read(), 30);
        p.ewma_add(34);
        assert_eq!(p.ewma_read(), 31);
    }

    #[test]
    fn tracking_limits() {
        assert_eq!(pwr_tracking_limit(0x35), 22);
        assert_eq!(pwr_tracking_limit(0x13), 28);
        assert_eq!(pwr_tracking_limit(0x0c), 34);
        assert_eq!(pwr_tracking_limit(0x34), 24);
    }
}

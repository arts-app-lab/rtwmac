// SPDX-License-Identifier: BSD-3-Clause
// Copyright(c) 2018-2019  Realtek Corporation
// Copyright(c) 2024  Realtek Corporation
//
// PHY: table loading (conditional tables), RF register access, band/channel
// switching and TX power. Port of parts of rtw88 phy.c, rtw88xxa.c and
// rtw8821a.c for the 1T1R RTL8821A/8811A.

use crate::hal::{Band, Hal};
use crate::regs::*;
use crate::usb::{mdelay, udelay};

pub const RF_PATH_A: usize = 0;

/// enum rtw_sc_offset
pub const SC_DONT_CARE: u8 = 0;
pub const SC_20_UPPER: u8 = 1;
pub const SC_20_LOWER: u8 = 2;
pub const SC_20_UPMOST: u8 = 3;
pub const SC_20_LOWEST: u8 = 4;
pub const SC_40_UPPER: u8 = 9;
pub const SC_40_LOWER: u8 = 10;

/// Rate indices (enum rtw_rate_index / DESC_RATE*).
pub mod desc_rate {
    pub const R1M: u8 = 0x00;
    pub const R2M: u8 = 0x01;
    pub const R5_5M: u8 = 0x02;
    pub const R11M: u8 = 0x03;
    pub const R6M: u8 = 0x04;
    pub const R12M: u8 = 0x06;
    pub const R24M: u8 = 0x08;
    pub const R54M: u8 = 0x0b;
    pub const MCS0: u8 = 0x0c;
    pub const MCS7: u8 = 0x13;
    pub const MCS8: u8 = 0x14;
    pub const MCS31: u8 = 0x2b;
    pub const VHT1SS_MCS0: u8 = 0x2c;
    pub const VHT1SS_MCS9: u8 = 0x35;
    pub const VHT2SS_MCS0: u8 = 0x36;
    pub const MAX: u8 = 0x54;
}
use desc_rate as dr;

/// Rate sections used for TX power (cck, ofdm, ht1s, vht1s) on a 1T1R chip.
const RATE_SECTIONS: [&[u8]; 4] = [
    &[0x00, 0x01, 0x02, 0x03],
    &[0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b],
    &[0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13],
    &[0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35],
];

#[derive(Clone, Copy)]
pub enum TableKind {
    Mac,
    Agc,
    Bb,
    Rf(usize),
}


impl Hal {
    /// rtw_phy_setup_phy_cond (8821A/8812A variant)
    pub fn setup_phy_cond(&mut self) {
        let cut = if self.cut != 0 { self.cut as u32 } else { 15 };
        let pkg = 15u32;
        let intf = 1u32 << 1; // INTF_USB
        let e = &self.efuse;
        let rfe = (e.ext_lna_2g as u32)
            | (e.ext_pa_2g as u32) << 1
            | (e.ext_lna_5g as u32) << 2
            | (e.ext_pa_5g as u32) << 3
            | (e.btcoex_board as u32) << 4;
        let plat = 0x04u32;
        self.phy_cond = rfe | intf << 8 | pkg << 12 | plat << 16 | cut << 24;
        // cond2 (type_glna/gpa/alna/apa) stays 0 on the 8821A.
        self.phy_cond2 = 0;
    }

    /// check_positive (8821A/8812A variant)
    fn check_positive(&self, cond: u32, cond2: u32) -> bool {
        let f = |v: u32, sh: u32, bits: u32| (v >> sh) & ((1 << bits) - 1);
        let (c_cut, c_pkg, c_intf, c_rfe) = (f(cond, 24, 4), f(cond, 12, 4), f(cond, 8, 4), f(cond, 0, 8));
        let d = self.phy_cond;
        let (d_cut, d_pkg, d_intf, d_rfe) = (f(d, 24, 4), f(d, 12, 4), f(d, 8, 4), f(d, 0, 8));
        if c_cut != 0 && c_cut != d_cut {
            return false;
        }
        if c_pkg != 0 && c_pkg != d_pkg {
            return false;
        }
        if c_intf != 0 && c_intf != d_intf {
            return false;
        }
        if c_rfe & 0x0f == 0 {
            return true;
        }
        if c_rfe & d_rfe != c_rfe {
            return false;
        }
        let d2 = self.phy_cond2;
        for (bit, sh) in [(0u32, 0u32), (1, 8), (2, 16), (3, 24)] {
            if c_rfe & (1 << bit) != 0 && f(cond2, sh, 8) != f(d2, sh, 8) {
                return false;
            }
        }
        true
    }

    /// rtw_parse_tbl_phy_cond + the per-table do_cfg callbacks.
    pub fn load_table(&self, tbl: &[u32], kind: TableKind) {
        let mut pos_cond = 0u32;
        let mut pos_cond2 = 0u32;
        let mut is_matched = true;
        let mut is_skipped = false;
        for pair in tbl.chunks_exact(2) {
            let (a, d) = (pair[0], pair[1]);
            let pos = a & (1 << 31) != 0;
            let neg = a & (1 << 30) != 0;
            if pos {
                match (a >> 28) & 0x3 {
                    3 => {
                        is_matched = true;
                        is_skipped = false;
                    }
                    2 => is_matched = !is_skipped,
                    _ => {
                        pos_cond = a;
                        pos_cond2 = d;
                    }
                }
            } else if neg {
                if !is_skipped {
                    if self.check_positive(pos_cond, pos_cond2) {
                        is_matched = true;
                        is_skipped = true;
                    } else {
                        is_matched = false;
                        is_skipped = false;
                    }
                } else {
                    is_matched = false;
                }
            } else if is_matched {
                self.cfg(kind, a, d);
            }
        }
    }

    fn cfg(&self, kind: TableKind, addr: u32, data: u32) {
        match kind {
            TableKind::Mac => self.write8(addr, data as u8),
            TableKind::Agc => self.write32(addr, data),
            TableKind::Bb => match addr {
                0xfe => mdelay(50),
                0xfd => mdelay(5),
                0xfc => mdelay(1),
                0xfb => udelay(50),
                0xfa => udelay(5),
                0xf9 => udelay(1),
                _ => self.write32(addr, data),
            },
            TableKind::Rf(path) => match addr {
                0xffe => mdelay(50),
                0xfe => udelay(100),
                _ => self.write_rf(path, addr, RFREG_MASK, data),
            },
        }
    }

    /// rtw88xxa_phy_read_rf
    pub fn read_rf(&self, path: usize, addr: u32, mask: u32) -> u32 {
        const PI_ADDR: [u32; 2] = [REG_3WIRE_SWA, REG_3WIRE_SWB];
        const READ_ADDR: [[u32; 2]; 2] = [[REG_SI_READ_A, REG_SI_READ_B], [REG_PI_READ_A, REG_PI_READ_B]];
        let addr = addr & 0xff;
        let pi_mode = self.read32_mask(PI_ADDR[path], 0x4) as usize;
        self.write32_mask(REG_HSSI_READ, MASKBYTE0, addr);
        udelay(20);
        self.read32_mask(READ_ADDR[pi_mode][path], mask)
    }

    /// rtw_phy_write_rf_reg_sipi
    pub fn write_rf(&self, path: usize, addr: u32, mask: u32, data: u32) {
        const SIPI: [u32; 2] = [REG_LSSI_WRITE_A, REG_LSSI_WRITE_B];
        let addr = addr & 0xff;
        let mask = mask & RFREG_MASK;
        let mut data = data;
        if mask != RFREG_MASK {
            let old = self.read_rf(path, addr, RFREG_MASK);
            let shift = mask.trailing_zeros();
            data = (old & !mask) | ((data << shift) & mask);
        }
        let v = ((addr << 20) | (data & 0x000f_ffff)) & 0x0fff_ffff;
        self.write32(SIPI[path], v);
        udelay(13);
    }

    /// rtw88xxa_phy_bb_config
    pub fn phy_bb_config(&self) {
        let mut v = self.read8(REG_SYS_FUNC_EN);
        v |= BIT_FEN_USBA as u8;
        self.write8(REG_SYS_FUNC_EN, v);
        v |= (BIT_FEN_BB_RSTB | BIT_FEN_BB_GLB_RST) as u8;
        self.write8(REG_SYS_FUNC_EN, v);
        self.write8(REG_RF_CTRL, (BIT_RF_EN | BIT_RF_RSTB | BIT_RF_SDM_RSTB) as u8);
        self.write8(REG_RF_B_CTRL, (BIT_RF_EN | BIT_RF_RSTB | BIT_RF_SDM_RSTB) as u8);

        self.load_table(&crate::tables::RTW8821A_BB, TableKind::Bb);
        self.load_table(&crate::tables::RTW8821A_AGC, TableKind::Agc);

        let cc = (self.efuse.crystal_cap & 0x3f) as u32;
        self.write32_mask(REG_AFE_CTRL3, 0x00ff_f000, cc | (cc << 6));
    }

    /// rtw88xxa_phy_rf_config
    pub fn phy_rf_config(&self) {
        for path in 0..self.rf_path_num as usize {
            self.load_table(&crate::tables::RTW8821A_RF_A, TableKind::Rf(path));
        }
    }

    pub(crate) fn get_bb_swing(&self, band: Band, path: usize) -> u32 {
        const SWING2SETTING: [u32; 4] = [0x200, 0x16a, 0x101, 0x0b6];
        let mut s = match band {
            Band::G2 => self.efuse.tx_bb_swing_setting_2g,
            Band::G5 => self.efuse.tx_bb_swing_setting_5g,
        };
        if path == 1 {
            s >>= 2;
        }
        SWING2SETTING[(s & 3) as usize]
    }

    /// rtw8821a_set_ext_band_switch
    fn set_ext_band_switch(&self, band: Band) {
        self.write32_mask(REG_LED_CFG, BIT_DPDT_SEL_EN, 0);
        self.write32_mask(REG_LED_CFG, BIT_DPDT_WL_SEL, 1);
        self.write32_mask(REG_RFE_INV_A, 0xf, 7);
        self.write32_mask(REG_RFE_INV_A, 0xf0, 7);
        let v = if band == Band::G2 { 1 } else { 2 };
        self.write32_mask(REG_RFE_INV_A, (1 << 29) | (1 << 28), v);
    }

    fn set_rfe_reg_24g(&self) {
        self.write32_mask(REG_RFE_PINMUX_A, 0xf000, 0x7);
        self.write32_mask(REG_RFE_PINMUX_A, 0xf0, 0x7);
        if self.efuse.ext_lna_2g {
            self.write32_mask(REG_RFE_INV_A, 1 << 20, 1);
            self.write32_mask(REG_RFE_INV_A, 1 << 22, 0);
            self.write32_mask(REG_RFE_PINMUX_A, 0x7, 0x2);
            self.write32_mask(REG_RFE_PINMUX_A, 0x700, 0x2);
        } else {
            self.write32_mask(REG_RFE_INV_A, 1 << 20, 0);
            self.write32_mask(REG_RFE_INV_A, 1 << 22, 0);
            self.write32_mask(REG_RFE_PINMUX_A, 0x7, 0x7);
            self.write32_mask(REG_RFE_PINMUX_A, 0x700, 0x7);
        }
    }

    fn set_rfe_reg_5g(&self) {
        self.write32_mask(REG_RFE_PINMUX_A, 0xf000, 0x5);
        self.write32_mask(REG_RFE_PINMUX_A, 0xf0, 0x4);
        self.write32_mask(REG_RFE_INV_A, 1 << 20, 0);
        self.write32_mask(REG_RFE_INV_A, 1 << 22, 0);
        self.write32_mask(REG_RFE_PINMUX_A, 0x7, 0x7);
        self.write32_mask(REG_RFE_PINMUX_A, 0x700, 0x7);
    }

    /// rtw88xxa_switch_band (8821A branch)
    pub fn switch_band(&mut self, band: Band) {
        if !self.btcoex {
            // ant_div_cfg is always 0
            self.set_ext_band_switch(band);
        }
        if band == Band::G2 {
            self.write32_set(REG_RXPSEL, BIT_RX_PSEL_RST);
            self.set_rfe_reg_24g();
            self.write32_mask(REG_TXSCALE_A, 0xf00, 0);
            self.write32_mask(REG_TXPSEL, 0xf0, 0x1);
            self.write32_mask(REG_CCK_RX, 0x0f00_0000, 0x1);
            let basic = (1 << dr::R1M) | (1 << dr::R2M) | (1 << dr::R5_5M) | (1 << dr::R11M)
                | (1 << dr::R6M) | (1 << dr::R12M) | (1 << dr::R24M);
            self.write32_mask(REG_RRSR, 0xfffff, basic);
            self.write8_clr(REG_CCK_CHECK, BIT_CHECK_CCK_EN);
        } else {
            self.set_rfe_reg_5g();
            self.write8_set(REG_CCK_CHECK, BIT_CHECK_CCK_EN);
            // read_poll_timeout_atomic(REG_TXPKT_EMPTY & 0x30 == 0x30, 2.5 ms)
            for _ in 0..50 {
                if self.read16(REG_TXPKT_EMPTY) & 0x30 == 0x30 {
                    break;
                }
                udelay(50);
            }
            self.write32_set(REG_RXPSEL, BIT_RX_PSEL_RST);
            self.write32_mask(REG_TXSCALE_A, 0xf00, 1);
            self.write32_mask(REG_TXPSEL, 0xf0, 0);
            self.write32_mask(REG_CCK_RX, 0x0f00_0000, 0xf);
            let basic = (1 << dr::R6M) | (1 << dr::R12M) | (1 << dr::R24M);
            self.write32_mask(REG_RRSR, 0xfffff, basic);
        }
        // rtw88xxa_set_channel_bb_swing
        self.write32_mask(REG_TXSCALE_A, BB_SWING_MASK, self.get_bb_swing(band, 0));
        self.write32_mask(REG_TXSCALE_B, BB_SWING_MASK, self.get_bb_swing(band, 1));
        self.band = band;
    }

    /// rtw88xxa_set_channel at 20 MHz.
    pub fn set_channel_hw(&mut self, channel: u8) {
        self.set_channel_hw_bw(channel, crate::Bandwidth::Bw20, SC_DONT_CARE);
    }

    /// rtw88xxa_set_channel: `channel` is the center channel of the whole
    /// (20/40/80 MHz) block, `primary_idx` the RTW_SC_20_* index of the primary.
    pub fn set_channel_hw_bw(&mut self, channel: u8, bw: crate::Bandwidth, primary_idx: u8) {
        use crate::Bandwidth;
        let old_band = if self.read8(REG_CCK_CHECK) as u32 & BIT_CHECK_CCK_EN != 0 { Band::G5 } else { Band::G2 };
        let new_band = if channel > 14 { Band::G5 } else { Band::G2 };
        if new_band != old_band {
            self.switch_band(new_band);
        }
        self.band = new_band;

        // rtw88xxa_switch_channel
        let fc_area = match channel {
            36..=48 => 0x494,
            50..=64 => 0x453,
            100..=116 => 0x452,
            c if c >= 118 => 0x412,
            _ => 0x96a,
        };
        self.write32_mask(REG_CLKTRK, 0x1ffe_0000, fc_area);
        for path in 0..self.rf_path_num as usize {
            let rf_mod_ag = match channel {
                36..=64 => 0x101,
                100..=140 => 0x301,
                c if c > 140 => 0x501,
                _ => 0x000,
            };
            self.write_rf(path, RF_CFGCH, RF18_RFSI_MASK | RF18_BAND_MASK, rf_mod_ag);
            self.write_rf(path, RF_CFGCH, RF18_CHANNEL_MASK, channel as u32);
        }

        // rtw88xxa_post_set_bw_mode
        let mut v = self.read16(REG_WMAC_TRXPTCL_CTL);
        v &= !(BIT_RFMOD as u16);
        match bw {
            Bandwidth::Bw80 => v |= BIT_RFMOD_80M as u16,
            Bandwidth::Bw40 => v |= BIT_RFMOD_40M as u16,
            Bandwidth::Bw20 => {}
        }
        self.write16(REG_WMAC_TRXPTCL_CTL, v);
        let txsc20 = primary_idx as u32;
        let mut txsc40 = 0u32;
        if bw == Bandwidth::Bw80 {
            txsc40 = if txsc20 == SC_20_UPPER as u32 || txsc20 == SC_20_UPMOST as u32 { SC_40_UPPER } else { SC_40_LOWER } as u32;
        }
        let txsc = (txsc20 & 0xf) | ((txsc40 & 0xf) << 4);
        self.write8(REG_DATA_SC, txsc as u8);
        let reg_837 = self.read8(REG_BWINDICATION + 3);
        let two_r = self.rf_path_num == 2;
        match bw {
            Bandwidth::Bw20 => {
                self.write32_mask(REG_ADCCLK, 0x0030_03c3, 0x0030_0200);
                self.write32_mask(REG_ADC160, 1 << 30, 0);
                self.write32_mask(REG_L1PKTH, 0x03c0_0000, if two_r { 7 } else { 8 });
            }
            Bandwidth::Bw40 => {
                self.write32_mask(REG_ADCCLK, 0x0030_03c3, 0x0030_0201);
                self.write32_mask(REG_ADC160, 1 << 30, 0);
                self.write32_mask(REG_ADCCLK, 0x3c, txsc);
                self.write32_mask(REG_CCA2ND, 0xf000_0000, txsc);
                let l1 = if reg_837 & (1 << 2) != 0 { 6 } else if two_r { 7 } else { 8 };
                self.write32_mask(REG_L1PKTH, 0x03c0_0000, l1);
                if txsc == SC_20_UPPER as u32 {
                    self.write32_set(REG_RXSB, 1 << 4);
                } else {
                    self.write32_clr(REG_RXSB, 1 << 4);
                }
            }
            Bandwidth::Bw80 => {
                self.write32_mask(REG_ADCCLK, 0x0030_03c3, 0x0030_0202);
                self.write32_mask(REG_ADC160, 1 << 30, 1);
                self.write32_mask(REG_ADCCLK, 0x3c, txsc);
                self.write32_mask(REG_CCA2ND, 0xf000_0000, txsc);
                let l1 = if reg_837 & (1 << 2) != 0 { 5 } else if two_r { 6 } else { 7 };
                self.write32_mask(REG_L1PKTH, 0x03c0_0000, l1);
            }
        }

        // rtw88xxa_set_channel_rf
        let rf_bw = match bw {
            Bandwidth::Bw20 => 3,
            Bandwidth::Bw40 => 1,
            Bandwidth::Bw80 => 0,
        };
        for path in 0..self.rf_path_num as usize {
            self.write_rf(path, RF_CFGCH, RF18_BW_MASK, rf_bw);
        }
        self.channel = channel;
        // rtw_update_channel: current bandwidth + center channel per bandwidth
        self.bw = bw;
        crate::power::update_cch_by_bw(&mut self.cch_by_bw, channel, bw, primary_idx);
        self.set_tx_power_level();
    }

    /// rtw_get_tx_power_params for path A at the current channel/bandwidth.
    pub fn tx_power_params(&self, rate: u8) -> crate::power::PowerParams {
        crate::power::power_params(
            &self.txpwr,
            self.efuse.txpwr_idx(RF_PATH_A),
            rate,
            self.bw,
            self.channel,
            &self.cch_by_bw,
            self.pwrtrk.remnant_cck,
            self.pwrtrk.remnant_ofdm,
        )
    }

    /// rtw_phy_set_tx_power_level + rtw88xxa_set_tx_power_index
    pub fn set_tx_power_level(&mut self) {
        for rs in RATE_SECTIONS {
            for &rate in rs {
                self.tx_pwr_tbl[rate as usize] = self.tx_power_params(rate).index();
            }
        }
        let mut phy_pwr_idx: u32 = 0;
        for (rs_idx, rs) in RATE_SECTIONS.iter().enumerate() {
            if self.band == Band::G5 && rs_idx == 0 {
                continue;
            }
            for &rate in rs.iter() {
                let pwr = self.tx_pwr_tbl[rate as usize] as u32;
                let shift = (rate & 0x3) as u32;
                phy_pwr_idx |= pwr << (shift * 8);
                let write_1ss_mcs9 = rate == dr::VHT1SS_MCS9 && self.rf_path_num == 1;
                let mask = if write_1ss_mcs9 { MASKLWORD } else { MASKDWORD };
                if shift == 3 || write_1ss_mcs9 {
                    let mut rate_idx = (rate & 0xfc) as u32;
                    if rate >= dr::VHT1SS_MCS0 {
                        rate_idx -= 0x10;
                    }
                    self.write32_mask(REG_TX_AGC_A_CCK_11_CCK_1 + rate_idx, mask, phy_pwr_idx);
                    phy_pwr_idx = 0;
                }
            }
        }
        // rtw88xxa_tx_power_training
        let mut power_level = self.tx_pwr_tbl[dr::MCS7 as usize] as i32;
        let mut write_data = 0u32;
        for (i, dec) in [10, 8, 6].into_iter().enumerate() {
            power_level -= dec;
            write_data |= (power_level.max(2) as u32) << (i * 8);
        }
        self.write32_mask(REG_TX_PWR_TRAINING_A, 0xff_ffff, write_data);
    }
}

// SPDX-License-Identifier: BSD-3-Clause
// Copyright(c) 2018-2019  Realtek Corporation
// Copyright(c) 2024  Realtek Corporation
//
// Dynamic mechanisms run from the watchdog: false alarm statistics
// (rtw88xxa_false_alarm_statistics), DIG (rtw_phy_dig and helpers) and CCK
// packet detection threshold (rtw_phy_cck_pd + rtw_phy_cck_pd_set), from
// rtw88 phy.c / rtw88xxa.c. Called in rtw_phy_dynamic_mechanism order.

use crate::hal::{Band, Hal};
use crate::regs::*;

const DIG_PERF_FA_TH_LOW: u16 = 250;
const DIG_PERF_FA_TH_HIGH: u16 = 500;
const DIG_PERF_FA_TH_EXTRA_HIGH: u16 = 750;
const DIG_PERF_MAX: u8 = 0x5a;
const DIG_PERF_MID: u8 = 0x40;
const DIG_CVRG_FA_TH_LOW: u16 = 2000;
const DIG_CVRG_FA_TH_HIGH: u16 = 4000;
const DIG_CVRG_FA_TH_EXTRA_HIGH: u16 = 5000;
const DIG_CVRG_MAX: u8 = 0x2a;
const DIG_CVRG_MID: u8 = 0x26;
const DIG_CVRG_MIN: u8 = 0x1c;
const DIG_RSSI_GAIN_OFFSET: u8 = 15;
/// chip->dig_min (8821A)
const CHIP_DIG_MIN: u8 = 0x20;

const CCK_PD_LV0: u8 = 0;
const CCK_PD_LV1: u8 = 1;
const CCK_PD_LV2: u8 = 2;
const CCK_PD_LV3: u8 = 3;
const CCK_PD_LV4: u8 = 4;
const CCK_PD_LV_MAX: u8 = 5;
const CCK_FA_AVG_RESET: u32 = 0xffff_ffff;
const CCK_PD_FA_LV1_MIN: u32 = 1000;
const CCK_PD_FA_LV0_MAX: u32 = 500;

/// struct rtw_dm_info subset (false alarm counters, DIG, CCK PD).
#[derive(Clone, Copy, Debug)]
pub struct DmInfo {
    pub cck_fa_cnt: u32,
    pub ofdm_fa_cnt: u32,
    pub total_fa_cnt: u32,
    pub cck_ok_cnt: u32,
    pub cck_err_cnt: u32,
    pub ofdm_ok_cnt: u32,
    pub ofdm_err_cnt: u32,
    pub ht_ok_cnt: u32,
    pub ht_err_cnt: u32,
    pub vht_ok_cnt: u32,
    pub vht_err_cnt: u32,
    pub ofdm_cca_cnt: u32,
    pub cck_cca_cnt: u32,
    pub total_cca_cnt: u32,
    pub min_rssi: u8,
    pub pre_min_rssi: u8,
    pub igi_history: [u8; 4],
    pub fa_history: [u16; 4],
    pub igi_bitmap: u8,
    pub damping: bool,
    pub damping_cnt: u8,
    pub damping_rssi: u8,
    pub cck_fa_avg: u32,
    pub cck_pd_lv: u8,
    /// RTW_FLAG_DIG_DISABLE: off-channel scan visit in progress (IGI parked at max coverage).
    pub dig_disabled: bool,
}

impl Default for DmInfo {
    fn default() -> Self {
        DmInfo {
            cck_fa_cnt: 0,
            ofdm_fa_cnt: 0,
            total_fa_cnt: 0,
            cck_ok_cnt: 0,
            cck_err_cnt: 0,
            ofdm_ok_cnt: 0,
            ofdm_err_cnt: 0,
            ht_ok_cnt: 0,
            ht_err_cnt: 0,
            vht_ok_cnt: 0,
            vht_err_cnt: 0,
            ofdm_cca_cnt: 0,
            cck_cca_cnt: 0,
            total_cca_cnt: 0,
            min_rssi: 0,
            pre_min_rssi: 0,
            igi_history: [0; 4],
            fa_history: [0; 4],
            igi_bitmap: 0,
            damping: false,
            damping_cnt: 0,
            damping_rssi: 0,
            cck_fa_avg: CCK_FA_AVG_RESET,
            cck_pd_lv: CCK_PD_LV0,
            dig_disabled: false,
        }
    }
}

impl DmInfo {
    /// rtw_phy_dig_check_damping
    fn check_damping(&mut self) -> bool {
        let (fa_lo, fa_hi) = (DIG_PERF_FA_TH_LOW, DIG_PERF_FA_TH_HIGH);
        let min_rssi = self.min_rssi;
        if self.damping {
            let diff = min_rssi.abs_diff(self.damping_rssi);
            let cnt = self.damping_cnt;
            self.damping_cnt = self.damping_cnt.wrapping_add(1);
            if diff > 3 || cnt > 20 {
                self.damping = false;
                return false;
            }
            return true;
        }
        let ih = self.igi_history;
        let fh = self.fa_history;
        let damping = match self.igi_bitmap & 0xf {
            5 => {
                ih[0] > ih[1]
                    && ih[2] > ih[3]
                    && ih[0] - ih[1] >= 2
                    && ih[2] - ih[3] >= 2
                    && fh[0] > fa_hi
                    && fh[1] < fa_lo
                    && fh[2] > fa_hi
                    && fh[3] < fa_lo
            }
            9 => {
                ih[0] > ih[1]
                    && ih[3] > ih[2]
                    && ih[0] - ih[1] >= 4
                    && ih[3] - ih[2] >= 2
                    && fh[0] > fa_hi
                    && fh[1] < fa_lo
                    && fh[2] < fa_lo
                    && fh[3] > fa_hi
            }
            _ => return false,
        };
        if damping {
            self.damping = true;
            self.damping_cnt = 0;
            self.damping_rssi = min_rssi;
        }
        damping
    }

    /// rtw_phy_dig_get_boundary -> (upper, lower)
    fn boundary(&self, linked: bool) -> (u8, u8) {
        let (mut dig_max, dig_mid, dig_min, min_rssi) = if linked {
            (
                DIG_PERF_MAX,
                DIG_PERF_MID,
                CHIP_DIG_MIN,
                self.min_rssi.max(CHIP_DIG_MIN),
            )
        } else {
            (DIG_CVRG_MAX, DIG_CVRG_MID, DIG_CVRG_MIN, DIG_CVRG_MIN)
        };
        dig_max = dig_max.min(min_rssi.wrapping_add(DIG_RSSI_GAIN_OFFSET));
        // clamp_t(type, v, lo, hi) = min(max(v, lo), hi)
        let lower = min_rssi.max(dig_min).min(dig_mid);
        let upper = lower
            .wrapping_add(DIG_RSSI_GAIN_OFFSET)
            .max(dig_min)
            .min(dig_max);
        (upper, lower)
    }

    /// rtw_phy_dig_get_threshold -> (fa_th, step)
    fn threshold(&self, linked: bool) -> ([u16; 3], [u8; 3]) {
        let mut step = [4, 3, 2];
        let fa_th = if linked {
            if self.pre_min_rssi > self.min_rssi {
                step = [6, 4, 2];
            }
            [
                DIG_PERF_FA_TH_EXTRA_HIGH,
                DIG_PERF_FA_TH_HIGH,
                DIG_PERF_FA_TH_LOW,
            ]
        } else {
            [
                DIG_CVRG_FA_TH_EXTRA_HIGH,
                DIG_CVRG_FA_TH_HIGH,
                DIG_CVRG_FA_TH_LOW,
            ]
        };
        (fa_th, step)
    }

    /// rtw_phy_dig_recorder
    fn record(&mut self, igi: u8, fa: u16) {
        let mut bm = (self.igi_bitmap << 1) & 0xfe;
        bm |= (igi > self.igi_history[0]) as u8;
        self.igi_history = [
            igi,
            self.igi_history[0],
            self.igi_history[1],
            self.igi_history[2],
        ];
        self.fa_history = [
            fa,
            self.fa_history[0],
            self.fa_history[1],
            self.fa_history[2],
        ];
        self.igi_bitmap = bm;
    }

    /// rtw_phy_dig core: returns the new IGI if it changed.
    pub fn dig_step(&mut self, linked: bool) -> Option<u8> {
        if self.check_damping() {
            return None;
        }
        let fa_cnt = self.total_fa_cnt.min(u16::MAX as u32) as u16;
        let pre_igi = self.igi_history[0];
        let (fa_th, step) = self.threshold(linked);
        let mut cur = pre_igi;
        for lvl in 0..3 {
            if fa_cnt > fa_th[lvl] {
                cur = cur.wrapping_add(step[lvl]);
                break;
            }
        }
        cur = cur.wrapping_sub(2);
        let (upper, lower) = self.boundary(linked);
        // clamp_t(u8, cur, lower, upper)
        cur = cur.max(lower).min(upper);
        self.record(cur, fa_cnt);
        (cur != pre_igi).then_some(cur)
    }

    fn cck_pd_lv_unlink(&self) -> u8 {
        if self.cck_fa_avg > CCK_PD_FA_LV1_MIN {
            CCK_PD_LV1
        } else if self.cck_fa_avg < CCK_PD_FA_LV0_MAX {
            CCK_PD_LV0
        } else {
            CCK_PD_LV_MAX
        }
    }

    fn cck_pd_lv_link(&self) -> u8 {
        let igi = self.igi_history[0];
        let rssi = self.min_rssi;
        if igi > 0x38 && rssi > 32 {
            CCK_PD_LV4
        } else if igi > 0x2a && rssi > 32 {
            CCK_PD_LV3
        } else if igi > 0x24 || rssi > 24 {
            CCK_PD_LV2
        } else if self.cck_fa_avg > CCK_PD_FA_LV1_MIN {
            CCK_PD_LV1
        } else if self.cck_fa_avg < CCK_PD_FA_LV0_MAX {
            CCK_PD_LV0
        } else {
            CCK_PD_LV_MAX
        }
    }

    /// rtw_phy_cck_pd + rtw_phy_cck_pd_set: returns the REG_CCK_PD_TH value to write.
    pub fn cck_pd_step(&mut self, assoc: bool) -> Option<u8> {
        const PD: [u8; 5] = [0x40, 0x83, 0xcd, 0xdd, 0xed];
        let cck_fa = self.cck_fa_cnt;
        self.cck_fa_avg = if self.cck_fa_avg == CCK_FA_AVG_RESET {
            cck_fa
        } else {
            (self.cck_fa_avg.wrapping_mul(3).wrapping_add(cck_fa)) >> 2
        };
        let mut lvl = if assoc {
            self.cck_pd_lv_link()
        } else {
            self.cck_pd_lv_unlink()
        };
        if lvl >= CCK_PD_LV_MAX {
            return None;
        }
        // rtw_phy_cck_pd_set: "type 1" override when associated
        if assoc {
            lvl = if self.min_rssi > 60 {
                CCK_PD_LV3
            } else if self.min_rssi > 35 {
                CCK_PD_LV2
            } else if self.min_rssi > 20 {
                if self.cck_fa_avg > 500 {
                    CCK_PD_LV2
                } else if self.cck_fa_avg < 250 {
                    CCK_PD_LV1
                } else {
                    return None;
                }
            } else {
                CCK_PD_LV1
            };
        }
        if self.cck_pd_lv == lvl {
            return None;
        }
        self.cck_fa_avg = CCK_FA_AVG_RESET;
        self.cck_pd_lv = lvl;
        Some(PD[lvl as usize])
    }
}

impl Hal {
    /// rtw_phy_init (DIG / CCK PD part): igi_history[0] from the IGI register.
    pub fn dm_init(&mut self) {
        self.dm = DmInfo::default();
        self.dm.igi_history[0] = self.read32_mask(REG_RXIGI_A, 0x7f) as u8;
    }

    /// rtw88xxa_false_alarm_statistics
    pub fn false_alarm_statistics(&mut self) {
        let cck_enable = self.read32(REG_RXPSEL) & (1 << 28) != 0;
        let cck_fa = self.read16(REG_FA_CCK) as u32;
        let ofdm_fa = self.read16(REG_FA_OFDM) as u32;
        let lo = |v: u32| v & 0xffff;
        let hi = |v: u32| v >> 16;
        let crc_cck = self.read32(REG_CRC_CCK);
        let crc_ofdm = self.read32(REG_CRC_OFDM);
        let crc_ht = self.read32(REG_CRC_HT);
        let crc_vht = self.read32(REG_CRC_VHT);
        let cca_ofdm = self.read32(REG_CCA_OFDM);
        let d = &mut self.dm;
        d.cck_fa_cnt = cck_fa;
        d.ofdm_fa_cnt = ofdm_fa;
        d.total_fa_cnt = ofdm_fa + if cck_enable { cck_fa } else { 0 };
        d.cck_ok_cnt = lo(crc_cck);
        d.cck_err_cnt = hi(crc_cck);
        d.ofdm_ok_cnt = lo(crc_ofdm);
        d.ofdm_err_cnt = hi(crc_ofdm);
        d.ht_ok_cnt = lo(crc_ht);
        d.ht_err_cnt = hi(crc_ht);
        d.vht_ok_cnt = lo(crc_vht);
        d.vht_err_cnt = hi(crc_vht);
        d.ofdm_cca_cnt = hi(cca_ofdm);
        d.total_cca_cnt = d.ofdm_cca_cnt;
        if cck_enable {
            let cca_cck = self.read32(REG_CCA_CCK);
            self.dm.cck_cca_cnt = lo(cca_cck);
            self.dm.total_cca_cnt += self.dm.cck_cca_cnt;
        }
        self.write32_set(REG_FAS, 1 << 17);
        self.write32_clr(REG_FAS, 1 << 17);
        self.write32_clr(REG_CCK0_FAREPORT, 1 << 15);
        self.write32_set(REG_CCK0_FAREPORT, 1 << 15);
        self.write32_set(REG_CNTRST, 1);
        self.write32_clr(REG_CNTRST, 1);
    }

    /// rtw_phy_dig_set_max_coverage + RTW_FLAG_DIG_DISABLE (rtw_core_scan_start):
    /// lowest IGI so weaker APs on other channels are heard while scanning.
    pub fn dig_scan_start(&mut self) {
        if !self.dm.dig_disabled {
            self.dm.dig_disabled = true;
            self.dig_write(DIG_CVRG_MIN);
        }
    }

    /// rtw_phy_dig_reset + clear RTW_FLAG_DIG_DISABLE (rtw_core_scan_complete).
    pub fn dig_scan_end(&mut self) {
        if self.dm.dig_disabled {
            self.dm.dig_disabled = false;
            self.dig_write(self.dm.igi_history[0]);
        }
    }

    /// rtw_phy_dig_write
    fn dig_write(&self, igi: u8) {
        // rtw8821a_dig has only path A and no dig_cck
        self.write32_mask(REG_RXIGI_A, 0x7f, igi as u32);
    }

    /// rtw_phy_dynamic_mechanism subset for the 8821A: statistics (min RSSI of
    /// the peers, 0-100, or None when none is registered), DIG, CCK PD and
    /// power tracking. Called from the 2 s watchdog.
    pub fn dynamic_mechanism(&mut self, min_rssi: Option<u8>, tx_rate: u8) {
        // rtw_phy_stat_rssi
        self.dm.pre_min_rssi = self.dm.min_rssi;
        self.dm.min_rssi = min_rssi.unwrap_or(u8::MAX);
        let linked = min_rssi.is_some();
        self.false_alarm_statistics();
        if !self.dm.dig_disabled
            && let Some(igi) = self.dm.dig_step(linked)
        {
            self.dig_write(igi);
        }
        if self.band == Band::G2 {
            if let Some(pd) = self.dm.cck_pd_step(linked) {
                self.write8(REG_CCK_PD_TH, pd);
            }
        }
        self.pwr_track(tx_rate);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dig_unlinked_bounds() {
        let mut d = DmInfo::default();
        d.igi_history[0] = 0x20;
        d.min_rssi = u8::MAX;
        d.total_fa_cnt = 6000;
        assert_eq!(d.dig_step(false), Some(0x22));
        d.total_fa_cnt = 0;
        assert_eq!(d.dig_step(false), Some(0x20));
        for _ in 0..10 {
            d.dig_step(false);
        }
        assert_eq!(d.igi_history[0], DIG_CVRG_MIN);
    }

    #[test]
    fn dig_linked_follows_rssi() {
        let mut d = DmInfo::default();
        d.igi_history[0] = 0x20;
        d.min_rssi = 50;
        d.pre_min_rssi = 50;
        d.total_fa_cnt = 0;
        // lower bound = clamp(50, 0x20, 0x40) = 50 -> jumps straight to it
        assert_eq!(d.dig_step(true), Some(50));
        d.total_fa_cnt = 800;
        assert_eq!(d.dig_step(true), Some(52));
        // upper = min(0x5a, 50 + 15) = 65
        for _ in 0..10 {
            d.dig_step(true);
        }
        assert!(d.igi_history[0] <= 65);
    }

    #[test]
    fn cck_pd_assoc_levels() {
        let mut d = DmInfo::default();
        d.min_rssi = 70;
        d.igi_history[0] = 0x40;
        assert_eq!(d.cck_pd_step(true), Some(0xdd));
        assert_eq!(d.cck_pd_step(true), None);
    }
}

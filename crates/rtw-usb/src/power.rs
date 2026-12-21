// SPDX-License-Identifier: BSD-3-Clause
// Copyright(c) 2018-2019  Realtek Corporation
// Copyright(c) 2024  Realtek Corporation
//
// TX power: per-rate power index from efuse base + diffs, power-by-rate
// offsets (rtw8821a_bb_pg) and regulatory limits (rtw8821a_txpwr_lmt, FCC).
// Port of rtw88 phy.c: rtw_phy_init_tx_power, rtw_parse_tbl_bb_pg,
// rtw_parse_tbl_txpwr_lmt (+ xref), rtw_phy_tx_power_by_rate_config,
// rtw_phy_tx_power_limit_config, rtw_get_tx_power_params,
// rtw_phy_get_tx_power_index; tables from rtw8821a_table.c.

use crate::Bandwidth;

/// chip->max_power_index
pub const MAX_POWER_INDEX: u8 = 0x3f;
/// DESC_RATE_MAX
pub const DESC_RATE_MAX: usize = 0x54;
const MAX_CH_2G: usize = 14;
const MAX_CH_5G: usize = 49;

/// enum rtw_rate_section
pub const RS_CCK: usize = 0;
pub const RS_OFDM: usize = 1;
pub const RS_HT_1S: usize = 2;
pub const RS_HT_2S: usize = 3;
pub const RS_VHT_1S: usize = 4;
pub const RS_VHT_2S: usize = 5;
pub const RS_HT_3S: usize = 6;
pub const RS_HT_4S: usize = 7;
pub const RS_VHT_3S: usize = 8;
pub const RS_VHT_4S: usize = 9;
pub const RS_NUM: usize = 10;

const fn seq<const N: usize>(start: u8) -> [u8; N] {
    let mut a = [0u8; N];
    let mut i = 0;
    while i < N {
        a[i] = start + i as u8;
        i += 1;
    }
    a
}
const CCK: [u8; 4] = seq(0x00);
const OFDM: [u8; 8] = seq(0x04);
const HT1: [u8; 8] = seq(0x0c);
const HT2: [u8; 8] = seq(0x14);
const HT3: [u8; 8] = seq(0x1c);
const HT4: [u8; 8] = seq(0x24);
const VHT1: [u8; 10] = seq(0x2c);
const VHT2: [u8; 10] = seq(0x36);
const VHT3: [u8; 10] = seq(0x40);
const VHT4: [u8; 10] = seq(0x4a);

/// rtw_rate_section[] (indexed by RS_*)
pub const RATE_SECTION: [&[u8]; RS_NUM] = [
    &CCK, &OFDM, &HT1, &HT2, &VHT1, &VHT2, &HT3, &HT4, &VHT3, &VHT4,
];

/// rtw_phy_rate_to_rate_section
pub fn rate_section(rate: u8) -> Option<usize> {
    Some(match rate {
        0x00..=0x03 => RS_CCK,
        0x04..=0x0b => RS_OFDM,
        0x0c..=0x13 => RS_HT_1S,
        0x14..=0x1b => RS_HT_2S,
        0x1c..=0x23 => RS_HT_3S,
        0x24..=0x2b => RS_HT_4S,
        0x2c..=0x35 => RS_VHT_1S,
        0x36..=0x3f => RS_VHT_2S,
        0x40..=0x49 => RS_VHT_3S,
        0x4a..=0x53 => RS_VHT_4S,
        _ => return None,
    })
}

/// rtw_channel_idx_5g
const CHANNEL_IDX_5G: [u8; MAX_CH_5G] = [
    36, 38, 40, 42, 44, 46, 48, 52, 54, 56, 58, 60, 62, 64, 100, 102, 104, 106, 108, 110, 112, 116,
    118, 120, 122, 124, 126, 128, 132, 134, 136, 138, 140, 142, 144, 149, 151, 153, 155, 157, 159,
    161, 165, 167, 169, 171, 173, 175, 177,
];

/// rtw_channel_to_idx
fn channel_to_idx(band5: bool, ch: u8) -> Option<usize> {
    if !band5 {
        let i = (ch as usize).wrapping_sub(1);
        (i < MAX_CH_2G).then_some(i)
    } else {
        CHANNEL_IDX_5G.iter().position(|&c| c == ch)
    }
}

/// The TX power state rtw88 keeps in struct rtw_hal for RF path A (1T1R), FCC domain.
#[derive(Clone)]
pub struct TxPwrTables {
    pub by_rate_2g: [i8; DESC_RATE_MAX],
    pub by_rate_5g: [i8; DESC_RATE_MAX],
    pub base_2g: [i8; RS_NUM],
    pub base_5g: [i8; RS_NUM],
    /// [bw][rs][ch_idx]
    pub lmt_2g: [[[i8; MAX_CH_2G]; RS_NUM]; 3],
    pub lmt_5g: [[[i8; MAX_CH_5G]; RS_NUM]; 3],
}

fn bcd(v: u32, i: u32) -> i8 {
    let b = (v >> (i * 8)) as u8;
    ((b & 0x0f) + (b >> 4) * 10) as i8
}

/// rtw_phy_get_rate_values_of_txpwr_by_rate (the 0xC20.. group the 8821A table uses).
fn rate_values(addr: u32, val: u32) -> Vec<(u8, i8)> {
    let four = |r: [u8; 4]| (0..4).map(|i| (r[i], bcd(val, i as u32))).collect();
    match addr {
        0xc20 => four([0x00, 0x01, 0x02, 0x03]),
        0xc24 => four([0x04, 0x05, 0x06, 0x07]),
        0xc28 => four([0x08, 0x09, 0x0a, 0x0b]),
        0xc2c => four([0x0c, 0x0d, 0x0e, 0x0f]),
        0xc30 => four([0x10, 0x11, 0x12, 0x13]),
        0xc34 => four([0x14, 0x15, 0x16, 0x17]),
        0xc38 => four([0x18, 0x19, 0x1a, 0x1b]),
        0xc3c => four([0x2c, 0x2d, 0x2e, 0x2f]),
        0xc40 => four([0x30, 0x31, 0x32, 0x33]),
        0xc44 => four([0x34, 0x35, 0x36, 0x37]),
        0xc48 => four([0x38, 0x39, 0x3a, 0x3b]),
        0xc4c => four([0x3c, 0x3d, 0x3e, 0x3f]),
        _ => {
            eprintln!("rtw-usb: invalid tx power index addr {addr:#x}");
            Vec::new()
        }
    }
}

impl TxPwrTables {
    /// rtw_phy_init_tx_power + load phy_pg_tbl + txpwr_lmt_tbl +
    /// rtw_phy_tx_power_by_rate_config + rtw_phy_tx_power_limit_config.
    pub fn new() -> TxPwrTables {
        let max = MAX_POWER_INDEX as i8;
        let mut t = TxPwrTables {
            by_rate_2g: [0; DESC_RATE_MAX],
            by_rate_5g: [0; DESC_RATE_MAX],
            base_2g: [0; RS_NUM],
            base_5g: [0; RS_NUM],
            lmt_2g: [[[max; MAX_CH_2G]; RS_NUM]; 3],
            lmt_5g: [[[max; MAX_CH_5G]; RS_NUM]; 3],
        };
        // rtw_parse_tbl_bb_pg (path A entries; the 8821A table has no others)
        for &(band, path, _txnum, addr, _mask, data) in BB_PG.iter() {
            if path != 0 {
                continue;
            }
            for (rate, off) in rate_values(addr, data) {
                if band == 0 {
                    t.by_rate_2g[rate as usize] = off;
                } else {
                    t.by_rate_5g[rate as usize] = off;
                }
            }
        }
        // rtw_parse_tbl_txpwr_lmt (FCC only) + rtw_xref_txpwr_lmt
        for &(band, bw, rs, ch, lmt) in TXPWR_LMT_FCC.iter() {
            let lmt = lmt.clamp(-max, max);
            let Some(idx) = channel_to_idx(band == 1, ch) else {
                continue;
            };
            if band == 0 {
                t.lmt_2g[bw as usize][rs as usize][idx] = lmt;
            } else {
                t.lmt_5g[bw as usize][rs as usize][idx] = lmt;
            }
        }
        for bw in 0..=1 {
            for ch in 0..MAX_CH_5G {
                for (ht, vht) in [
                    (RS_HT_1S, RS_VHT_1S),
                    (RS_HT_2S, RS_VHT_2S),
                    (RS_HT_3S, RS_VHT_3S),
                    (RS_HT_4S, RS_VHT_4S),
                ] {
                    let (l_ht, l_vht) = (t.lmt_5g[bw][ht][ch], t.lmt_5g[bw][vht][ch]);
                    if l_ht == l_vht {
                        continue;
                    }
                    if l_ht == max {
                        t.lmt_5g[bw][ht][ch] = l_vht;
                    } else if l_vht == max {
                        t.lmt_5g[bw][vht][ch] = l_ht;
                    }
                }
            }
        }
        // rtw_phy_tx_power_by_rate_config
        for (rs, rates) in RATE_SECTION.iter().enumerate() {
            let base_idx = if rates.len() == 10 {
                rates[rates.len() - 3]
            } else {
                rates[rates.len() - 1]
            } as usize;
            let (b2, b5) = (t.by_rate_2g[base_idx], t.by_rate_5g[base_idx]);
            t.base_2g[rs] = b2;
            t.base_5g[rs] = b5;
            for &r in rates.iter() {
                t.by_rate_2g[r as usize] = t.by_rate_2g[r as usize].wrapping_sub(b2);
                t.by_rate_5g[r as usize] = t.by_rate_5g[r as usize].wrapping_sub(b5);
            }
        }
        // rtw_phy_tx_power_limit_config
        for bw in 0..3 {
            for rs in 0..RS_NUM {
                for v in t.lmt_2g[bw][rs].iter_mut() {
                    *v = v.wrapping_sub(t.base_2g[rs]);
                }
                for v in t.lmt_5g[bw][rs].iter_mut() {
                    *v = v.wrapping_sub(t.base_5g[rs]);
                }
            }
        }
        t
    }

    /// rtw_phy_get_tx_power_limit (regd = FCC). `cch_by_bw` is hal->cch_by_bw.
    pub fn limit(&self, band5: bool, bw: Bandwidth, rate: u8, cch_by_bw: &[u8; 3]) -> i8 {
        let max = MAX_POWER_INDEX as i8;
        let Some(rs) = rate_section(rate) else {
            return max;
        };
        let mut bw = bw as usize;
        if rs == RS_CCK || rs == RS_OFDM {
            bw = 0;
        }
        if (0x0c..=0x2b).contains(&rate) {
            bw = bw.min(1);
        }
        let mut lmt = max;
        for (cur_bw, &cur_ch) in cch_by_bw.iter().enumerate().take(bw + 1) {
            let Some(idx) = channel_to_idx(band5, cur_ch) else {
                return max;
            };
            let l = if cur_ch as usize <= MAX_CH_2G {
                self.lmt_2g[cur_bw][rs][idx]
            } else {
                self.lmt_5g[cur_bw][rs][idx]
            };
            lmt = lmt.min(l);
        }
        lmt
    }
}

/// rtw_get_channel_group
pub fn channel_group(channel: u8, rate: u8) -> usize {
    match channel {
        1 | 2 | 36 | 38 | 40 | 42 => 0,
        3..=5 | 44 | 46 | 48 | 50 => 1,
        6..=8 | 52 | 54 | 56 | 58 => 2,
        9..=11 | 60 | 62 | 64 => 3,
        12 | 13 | 100 | 102 | 104 | 106 => 4,
        14 => {
            if rate <= 0x03 {
                5
            } else {
                4
            }
        }
        108 | 110 | 112 | 114 => 5,
        116 | 118 | 120 | 122 => 6,
        124 | 126 | 128 | 130 => 7,
        132 | 134 | 136 | 138 => 8,
        140 | 142 | 144 => 9,
        149 | 151 | 153 | 155 => 10,
        157 | 159 | 161 => 11,
        165 | 167 | 169 | 171 => 12,
        173 | 175 | 177 => 13,
        _ => 0,
    }
}

fn nib_lo(b: u8) -> i8 {
    ((b << 4) as i8) >> 4
}
fn nib_hi(b: u8) -> i8 {
    (b as i8) >> 4
}

fn is_mcs(rate: u8) -> bool {
    (0x0c..=0x2b).contains(&rate) || (0x2c..=0x53).contains(&rate)
}

/// rtw_phy_get_{2g,5g}_tx_power_index for a 1SS rate. `t` is the 42-byte
/// struct rtw_txpwr_idx of the path (efuse 0x10 + path * 42).
pub fn base_index(t: &[u8], bw: Bandwidth, rate: u8, ch: u8) -> u8 {
    let group = channel_group(ch, rate);
    let mcs = is_mcs(rate);
    if ch <= 14 {
        // cck_base[6] bw40_base[5] ht_1s_diff{ofdm lo, bw20 hi}
        let mut p = if rate <= 0x03 {
            t[group.min(5)]
        } else {
            t[6 + group.min(4)]
        };
        if (0x04..=0x0b).contains(&rate) {
            p = p.wrapping_add_signed(nib_lo(t[11]));
        }
        if !mcs {
            return p;
        }
        match bw {
            Bandwidth::Bw40 => {}
            // bw80 on 2.4 GHz: rtw88 WARNs and falls through to 20 MHz
            Bandwidth::Bw20 | Bandwidth::Bw80 => p = p.wrapping_add_signed(nib_hi(t[11])),
        }
        p
    } else {
        // 5g at 18: bw40_base[14] ht_1s_diff@32{ofdm lo, bw20 hi} .. vht_1s_diff@38{bw160 lo, bw80 hi}
        let g = group.min(13);
        let mut p = t[18 + g];
        if !mcs {
            return p.wrapping_add_signed(nib_lo(t[32]));
        }
        match bw {
            Bandwidth::Bw20 => p = p.wrapping_add_signed(nib_hi(t[32])),
            Bandwidth::Bw40 => {}
            Bandwidth::Bw80 => {
                let lower = t[18 + g] as u32;
                let upper = t[18 + (g + 1).min(13)] as u32;
                p = ((lower + upper) / 2) as u8;
                p = p.wrapping_add_signed(nib_hi(t[38]));
            }
        }
        p
    }
}

/// Inputs of rtw_get_tx_power_params, broken out for logging.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PowerParams {
    pub base: u8,
    pub offset: i8,
    pub limit: i8,
    pub remnant: i8,
}

impl PowerParams {
    /// rtw_phy_get_tx_power_index (no SAR: the SAR term is max_power_index)
    pub fn index(&self) -> u8 {
        let offset = self.offset.min(self.limit).min(MAX_POWER_INDEX as i8);
        let p = self
            .base
            .wrapping_add_signed(offset)
            .wrapping_add_signed(self.remnant);
        p.min(MAX_POWER_INDEX)
    }
}

/// rtw_get_tx_power_params for RF path A. `ch` is the center channel.
pub fn power_params(
    tbl: &TxPwrTables,
    efuse_pwr: &[u8],
    rate: u8,
    bw: Bandwidth,
    ch: u8,
    cch_by_bw: &[u8; 3],
    remnant_cck: i8,
    remnant_ofdm: i8,
) -> PowerParams {
    let band5 = ch > 14;
    PowerParams {
        base: base_index(efuse_pwr, bw, rate, ch),
        offset: if band5 {
            tbl.by_rate_5g[rate as usize]
        } else {
            tbl.by_rate_2g[rate as usize]
        },
        limit: tbl.limit(band5, bw, rate, cch_by_bw),
        remnant: if rate <= 0x03 {
            remnant_cck
        } else {
            remnant_ofdm
        },
    }
}

/// hal->cch_by_bw update of rtw_update_channel. `center`/`primary_idx` as in
/// rtw88xxa_set_channel; returns the primary channel.
pub fn update_cch_by_bw(cch: &mut [u8; 3], center: u8, bw: Bandwidth, primary_idx: u8) -> u8 {
    use crate::phy::{SC_20_LOWER, SC_20_LOWEST, SC_20_UPMOST, SC_20_UPPER};
    let primary = match (bw, primary_idx) {
        (Bandwidth::Bw20, _) => center,
        (_, i) if i == SC_20_UPPER => center + 2,
        (_, i) if i == SC_20_LOWER => center.wrapping_sub(2),
        (_, i) if i == SC_20_UPMOST => center + 6,
        (_, i) if i == SC_20_LOWEST => center.wrapping_sub(6),
        _ => center,
    };
    cch[0] = primary;
    cch[bw as usize] = center;
    if bw == Bandwidth::Bw80 {
        cch[1] = if primary > center {
            center + 4
        } else {
            center.wrapping_sub(4)
        };
    }
    primary
}

include!("power_tables.rs");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn by_rate_and_limits() {
        let t = TxPwrTables::new();
        // 2g OFDM: 0xc24 = 0x36363838 (6M=38 9M=38 12M=36 18M=36), 0xc28 = 0x28303234 (24M=34 .. 54M=28)
        assert_eq!(t.base_2g[RS_OFDM], 28);
        assert_eq!(t.by_rate_2g[0x04], 10);
        assert_eq!(t.by_rate_2g[0x0b], 0);
        // VHT base is MCS7: 5g 0xc40 = 0x24262830 -> MCS7 = 24
        assert_eq!(t.base_5g[RS_VHT_1S], 24);
        assert_eq!(t.by_rate_5g[0x2c], 36 - 24);
        assert_eq!(t.by_rate_5g[0x35], 20 - 24);
        // ch 1 FCC CCK limit 32, base 2g CCK (11M) = 32 -> 0
        assert_eq!(
            t.limit(false, Bandwidth::Bw20, 0x00, &[1, 1, 1]),
            32 - t.base_2g[RS_CCK]
        );
        // 5 GHz VHT at 20/40 MHz takes the HT limit (xref)
        let ci = channel_to_idx(true, 157).unwrap();
        assert_eq!(
            t.lmt_5g[0][RS_VHT_1S][ci] + t.base_5g[RS_VHT_1S],
            t.lmt_5g[0][RS_HT_1S][ci] + t.base_5g[RS_HT_1S]
        );
    }

    #[test]
    fn cch_by_bw_157_80() {
        let mut c = [0u8; 3];
        let p = update_cch_by_bw(&mut c, 155, Bandwidth::Bw80, crate::phy::SC_20_UPPER);
        assert_eq!(p, 157);
        assert_eq!(c, [157, 159, 155]);
        let p = update_cch_by_bw(&mut c, 38, Bandwidth::Bw40, crate::phy::SC_20_LOWER);
        assert_eq!(p, 36);
        assert_eq!(c[..2], [36, 38]);
    }

    #[test]
    fn base_index_5g() {
        let mut e = [0u8; 42];
        for (i, v) in e[18..32].iter_mut().enumerate() {
            *v = 0x20 + i as u8;
        }
        e[32] = 0x2f; // bw20 +2, ofdm -1
        e[38] = 0xf0; // bw80 -1
        assert_eq!(base_index(&e, Bandwidth::Bw20, 0x04, 157), 0x20 + 11 - 1);
        assert_eq!(base_index(&e, Bandwidth::Bw20, 0x2c, 157), 0x20 + 11 + 2);
        assert_eq!(base_index(&e, Bandwidth::Bw40, 0x2c, 159), 0x20 + 11);
        assert_eq!(
            base_index(&e, Bandwidth::Bw80, 0x2c, 155),
            ((0x20 + 10 + 0x20 + 11) / 2) - 1
        );
    }
}

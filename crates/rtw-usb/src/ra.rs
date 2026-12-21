// SPDX-License-Identifier: BSD-3-Clause
// Copyright(c) 2018-2019  Realtek Corporation
//
// Firmware rate adaptation parameters. Port of rtw_update_sta_info, get_rate_id,
// get_vht_ra_mask, rtw_rate_mask_rssi/recover (main.c) and rtw_phy_get_rssi_level (phy.c)
// for a 1-spatial-stream chip.

use crate::hal::Band;
use crate::{Bandwidth, PeerCaps};

const RA_MASK_CCK_RATES: u64 = 0x0000f;
const RA_MASK_OFDM_RATES: u64 = 0x00ff0;
const RA_MASK_HT_RATES_1SS: u64 = 0xff000;
const RA_MASK_HT_RATES: u64 = 0xff000 | (0xff000 << 8) | (0xff000 << 16);
const RA_MASK_VHT_RATES_1SS: u64 = 0x3ff000;
const RA_MASK_VHT_RATES: u64 = 0x3ff000 | (0x3ff000 << 10) | (0x3ff000 << 20);
const RA_MASK_CCK_IN_BG: u64 = 0x00005;
const RA_MASK_CCK_IN_HT: u64 = 0x00005;
const RA_MASK_CCK_IN_VHT: u64 = 0x00005;
const RA_MASK_OFDM_IN_VHT: u64 = 0x00010;
const RA_MASK_OFDM_IN_HT_2G: u64 = 0x00010;
const RA_MASK_OFDM_IN_HT_5G: u64 = 0x00030;

const WIRELESS_CCK: u8 = 1;
const WIRELESS_OFDM: u8 = 2;
const WIRELESS_HT: u8 = 4;
const WIRELESS_VHT: u8 = 8;

pub const RATEID_BGN_40M_1SS: u8 = 1;
pub const RATEID_BGN_20M_1SS: u8 = 3;
pub const RATEID_GN_N1SS: u8 = 5;
pub const RATEID_BG: u8 = 6;
pub const RATEID_G: u8 = 7;
pub const RATEID_B_20M: u8 = 8;
pub const RATEID_ARFR1_AC_1SS: u8 = 10;
pub const RATEID_ARFR2_AC_2G_1SS: u8 = 11;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RaParams {
    pub ra_mask: u64,
    pub rate_id: u8,
    pub bw_mode: u8,
    pub sgi: bool,
    pub vht: bool,
    /// Highest rate in the mask (DESC_RATE index), written to the descriptor like rtw88.
    pub highest: u8,
    /// LDPC coding for this peer (RA info LDPC + descriptor DATA_LDPC).
    pub ldpc: bool,
}

fn legacy_bit(r: u8) -> Option<u32> {
    Some(match r & 0x7f {
        2 => 0,
        4 => 1,
        11 => 2,
        22 => 3,
        12 => 4,
        18 => 5,
        24 => 6,
        36 => 7,
        48 => 8,
        72 => 9,
        96 => 10,
        108 => 11,
        _ => return None,
    })
}

fn rate_id(ws: u8, bw: u8) -> u8 {
    match ws {
        x if x == WIRELESS_CCK => RATEID_B_20M,
        x if x == WIRELESS_OFDM => RATEID_G,
        x if x == WIRELESS_CCK | WIRELESS_OFDM => RATEID_BG,
        x if x == WIRELESS_OFDM | WIRELESS_HT => RATEID_GN_N1SS,
        x if x == WIRELESS_CCK | WIRELESS_OFDM | WIRELESS_HT => {
            if bw == 1 { RATEID_BGN_40M_1SS } else { RATEID_BGN_20M_1SS }
        }
        x if x == WIRELESS_OFDM | WIRELESS_VHT => RATEID_ARFR1_AC_1SS,
        x if x == WIRELESS_CCK | WIRELESS_OFDM | WIRELESS_VHT => {
            if bw >= 2 { RATEID_ARFR1_AC_1SS } else { RATEID_ARFR2_AC_2G_1SS }
        }
        _ => 0,
    }
}

/// rtw_rate_mask_rssi
pub fn rate_mask_rssi(rssi_level: u8, cck_only: bool) -> u64 {
    if cck_only {
        return u64::MAX;
    }
    match rssi_level {
        0 => 0xffff_ffff_ffff_ffff,
        1 => 0xffff_ffff_ffff_fff0,
        2 => 0xffff_ffff_ffff_efe0,
        3 => 0xffff_ffff_ffff_cfc0,
        4 => 0xffff_ffff_ffff_8f80,
        _ => 0xffff_ffff_ffff_0f00,
    }
}

/// rtw_phy_get_rssi_level (rssi in 0..=100)
pub fn rssi_level(old: u8, rssi: u8) -> u8 {
    let mut t: [u8; 7] = [20, 34, 38, 42, 46, 50, 100];
    for (i, v) in t.iter_mut().enumerate() {
        if i as u8 >= old {
            *v += 3;
        }
    }
    t.iter().position(|&v| rssi < v).unwrap_or(0) as u8
}

/// rtw_update_sta_info for a 1SS chip. `chan_bw` caps the peer's bandwidth.
pub fn compute(p: &PeerCaps, band: Band, chan_bw: Bandwidth, rssi_level: u8) -> RaParams {
    let mut m: u64 = 0;
    let vht = p.vht;
    if vht {
        m |= match p.vht_max_mcs_1ss.unwrap_or(7) {
            9.. => 0x3ff,
            8 => 0x1ff,
            _ => 0xff,
        } << 12;
    } else if p.ht {
        m |= (p.ht_mcs_mask as u64) << 12;
    }
    m &= RA_MASK_VHT_RATES_1SS | RA_MASK_HT_RATES_1SS;
    let mut legacy: u64 = 0;
    for &r in &p.legacy_rates {
        if let Some(b) = legacy_bit(r) {
            legacy |= 1 << b;
        }
    }
    let ws;
    let bak;
    if band == Band::G5 {
        m |= legacy & RA_MASK_OFDM_RATES;
        bak = m;
        if vht {
            m &= RA_MASK_VHT_RATES | RA_MASK_OFDM_IN_VHT;
            ws = WIRELESS_OFDM | WIRELESS_VHT;
        } else if p.ht {
            m &= RA_MASK_HT_RATES | RA_MASK_OFDM_IN_HT_5G;
            ws = WIRELESS_OFDM | WIRELESS_HT;
        } else {
            ws = WIRELESS_OFDM;
        }
    } else {
        m |= legacy;
        bak = m;
        if vht {
            m &= RA_MASK_VHT_RATES | RA_MASK_CCK_IN_VHT | RA_MASK_OFDM_IN_VHT;
            ws = WIRELESS_CCK | WIRELESS_OFDM | WIRELESS_HT | WIRELESS_VHT;
        } else if p.ht {
            m &= RA_MASK_HT_RATES | RA_MASK_CCK_IN_HT | RA_MASK_OFDM_IN_HT_2G;
            ws = WIRELESS_CCK | WIRELESS_OFDM | WIRELESS_HT;
        } else if legacy <= 0xf {
            ws = WIRELESS_CCK;
        } else {
            m &= RA_MASK_OFDM_RATES | RA_MASK_CCK_IN_BG;
            ws = WIRELESS_CCK | WIRELESS_OFDM;
        }
    }
    let peer_bw = if p.vht || p.ht { p.bw } else { Bandwidth::Bw20 };
    let bw = peer_bw.min(chan_bw);
    let (bw_mode, sgi) = match bw {
        Bandwidth::Bw80 => (2, vht && p.sgi80),
        Bandwidth::Bw40 => (1, p.ht && p.sgi40),
        Bandwidth::Bw20 => (0, p.ht && p.sgi20),
    };
    // 2.4 GHz VHT (wireless_set with HT+VHT) has no rate_id case in rtw88 -> 0; use the 2G AC id.
    let rid = if ws == WIRELESS_CCK | WIRELESS_OFDM | WIRELESS_HT | WIRELESS_VHT {
        rate_id(WIRELESS_CCK | WIRELESS_OFDM | WIRELESS_VHT, bw_mode)
    } else {
        rate_id(ws, bw_mode)
    };
    m &= rate_mask_rssi(rssi_level, ws == WIRELESS_CCK);
    // rtw_rate_mask_recover
    if m & !(RA_MASK_CCK_RATES | RA_MASK_OFDM_RATES) == 0 {
        m |= bak & !(RA_MASK_CCK_RATES | RA_MASK_OFDM_RATES);
    }
    if m == 0 {
        m |= bak & (RA_MASK_CCK_RATES | RA_MASK_OFDM_RATES);
    }
    let highest = if vht {
        0x2c + p.vht_max_mcs_1ss.unwrap_or(7).min(9)
    } else if p.ht {
        0x0c + 7
    } else if legacy <= 0xf {
        0x03
    } else {
        0x0b
    };
    RaParams { ra_mask: m, rate_id: rid, bw_mode, sgi, vht, highest, ldpc: p.ldpc && (vht || p.ht) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ac_peer() -> PeerCaps {
        PeerCaps {
            bssid: [0; 6],
            aid: 1,
            bw: Bandwidth::Bw80,
            legacy_rates: vec![0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c],
            ht: true,
            ht_mcs_mask: 0xff,
            vht: true,
            vht_max_mcs_1ss: Some(9),
            sgi20: true,
            sgi40: true,
            sgi80: true,
            ..Default::default()
        }
    }

    #[test]
    fn vht80_5g() {
        let r = compute(&ac_peer(), Band::G5, Bandwidth::Bw80, 0);
        assert_eq!(r.rate_id, RATEID_ARFR1_AC_1SS);
        assert_eq!(r.bw_mode, 2);
        assert!(r.sgi && r.vht);
        assert_eq!(r.ra_mask, 0x3ff000 | 0x10);
        assert_eq!(r.highest, 0x35);
        assert!(!r.ldpc);
        let r = compute(&PeerCaps { ldpc: true, ..ac_peer() }, Band::G5, Bandwidth::Bw80, 0);
        assert!(r.ldpc);
        let legacy = PeerCaps { ldpc: true, ht: false, vht: false, vht_max_mcs_1ss: None, ..ac_peer() };
        assert!(!compute(&legacy, Band::G5, Bandwidth::Bw20, 0).ldpc);
        // capped by channel width
        let r = compute(&ac_peer(), Band::G5, Bandwidth::Bw20, 0);
        assert_eq!(r.bw_mode, 0);
    }

    #[test]
    fn ht_2g_and_rssi() {
        let mut p = ac_peer();
        p.vht = false;
        p.vht_max_mcs_1ss = None;
        p.legacy_rates = vec![0x82, 0x84, 0x8b, 0x96, 12, 18, 24, 36, 48, 72, 96, 108];
        let r = compute(&p, Band::G2, Bandwidth::Bw20, 0);
        assert_eq!(r.rate_id, RATEID_BGN_20M_1SS);
        assert_eq!(r.ra_mask, 0xff000 | 0x10 | 0x5);
        let r = compute(&p, Band::G2, Bandwidth::Bw20, 5);
        assert_eq!(r.ra_mask, 0xff000 & 0xffff_ffff_ffff_0f00);
        assert_eq!(rssi_level(0, 60), 6);
        assert_eq!(rssi_level(0, 10), 0);
    }
}

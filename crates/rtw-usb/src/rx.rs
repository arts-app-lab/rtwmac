// SPDX-License-Identifier: BSD-3-Clause
// Copyright(c) 2018-2019  Realtek Corporation
// Copyright(c) 2024  Realtek Corporation
//
// RX descriptor / PHY status parsing and USB RX aggregation de-batching.
// Port of rtw_rx_query_rx_desc (rx.c), rtw88xxa_query_phy_status (rtw88xxa.c),
// rtw8821a_cck_rx_pwr (rtw8821a.c) and rtw_usb_rx_handler (usb.c).

use crate::Rate;

pub const RX_DESC_SIZE: usize = 24;
const FCS_LEN: usize = 4;
const MAX_MPDU_LEN: usize = 11454;

/// One packet found in an aggregated USB RX buffer.
pub struct RxPkt<'a> {
    /// 802.11 frame including the 4-byte FCS.
    pub frame_with_fcs: &'a [u8],
    pub crc_err: bool,
    pub icv_err: bool,
    pub is_c2h: bool,
    pub rate: u8,
    pub rssi_dbm: i8,
    pub has_phy_status: bool,
    /// RX_DESC_W4_BW: 0 = 20, 1 = 40, 2 = 80 MHz
    pub bw: u8,
}

fn cck_rx_pwr(lna_idx: u8, vga_idx: u8) -> i8 {
    const LNA_GAIN: [i8; 6] = [15, -1, -17, 0, -30, -38];
    match lna_idx {
        0 | 1 | 2 | 4 | 5 => LNA_GAIN[lna_idx as usize] - 2 * vga_idx as i8,
        _ => 0,
    }
}

/// rtw88xxa_query_phy_status, returning signal power in dBm (1 RF path).
fn phy_status_dbm(ps: &[u8], rate: u8) -> i8 {
    let w0 = u32::from_le_bytes([ps[0], ps[1], ps[2], ps[3]]);
    let w1 = u32::from_le_bytes([ps[4], ps[5], ps[6], ps[7]]);
    if rate <= 3 {
        let lna = ((w1 >> 13) & 0x7) as u8;
        let vga = ((w1 >> 8) & 0x1f) as u8;
        cck_rx_pwr(lna, vga)
    } else {
        let gain_a = (w0 & 0x7f) as i32;
        (gain_a - 110).max(-120) as i8
    }
}

/// Iterate packets in one bulk-IN transfer. Calls `f` for every valid packet.
/// Returns false if the buffer contained a malformed descriptor (rest dropped).
pub fn for_each_pkt<'a>(buf: &'a [u8], mut f: impl FnMut(RxPkt<'a>)) -> bool {
    let mut off = 0usize;
    while off + RX_DESC_SIZE < buf.len() {
        let d = &buf[off..off + RX_DESC_SIZE];
        let w = |i: usize| u32::from_le_bytes([d[i * 4], d[i * 4 + 1], d[i * 4 + 2], d[i * 4 + 3]]);
        let (w0, w2, w3, w4) = (w(0), w(2), w(3), w(4));
        let pkt_len = (w0 & 0x3fff) as usize;
        let crc_err = w0 & (1 << 14) != 0;
        let icv_err = w0 & (1 << 15) != 0;
        let drv_info_sz = ((w0 >> 16) & 0xf) as usize;
        let shift = ((w0 >> 24) & 0x3) as usize;
        let phy_st = w0 & (1 << 26) != 0;
        let is_c2h = w2 & (1 << 28) != 0;
        let rate = (w3 & 0x7f) as u8;

        if rate >= 0x54 || (drv_info_sz != 0 && drv_info_sz != 4) || (phy_st && drv_info_sz == 0) || pkt_len > MAX_MPDU_LEN {
            return false;
        }
        let drv_info = drv_info_sz * 8;
        let pkt_offset = RX_DESC_SIZE + drv_info + shift;
        let total = pkt_offset + pkt_len;
        if off + total > buf.len() {
            return false;
        }
        if is_c2h || pkt_len > FCS_LEN {
            let ps = &buf[off + RX_DESC_SIZE + shift..off + RX_DESC_SIZE + shift + drv_info];
            let rssi = if phy_st && !is_c2h { phy_status_dbm(ps, rate) } else { 0 };
            f(RxPkt {
                frame_with_fcs: &buf[off + pkt_offset..off + total],
                crc_err,
                icv_err,
                is_c2h,
                rate,
                rssi_dbm: rssi,
                has_phy_status: phy_st,
                bw: ((w4 >> 4) & 0x3) as u8,
            });
        }
        off += (total + 7) & !7;
    }
    true
}

pub fn rate_from_desc(rate: u8) -> Rate {
    Rate::from_desc(rate)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn desc(pkt_len: usize, drv_info_units: u32, phy: bool, rate: u8) -> Vec<u8> {
        let w0 = pkt_len as u32 | drv_info_units << 16 | (phy as u32) << 26;
        let mut d = vec![0u8; RX_DESC_SIZE];
        d[0..4].copy_from_slice(&w0.to_le_bytes());
        d[12..16].copy_from_slice(&(rate as u32).to_le_bytes());
        d
    }

    #[test]
    fn aggregated_buffer() {
        let mut buf = Vec::new();
        for (len, gain) in [(30usize, 60u8), (51, 40)] {
            buf.extend(desc(len, 4, true, 4));
            let mut ps = [0u8; 32];
            ps[0] = gain;
            buf.extend(ps);
            buf.extend((0..len).map(|i| i as u8));
            while buf.len() % 8 != 0 {
                buf.push(0xee);
            }
        }
        let mut got = Vec::new();
        assert!(for_each_pkt(&buf, |p| got.push((p.frame_with_fcs.len(), p.rssi_dbm))));
        assert_eq!(got, vec![(30, -50), (51, -70)]);
    }

    #[test]
    fn cck_power() {
        assert_eq!(cck_rx_pwr(2, 10), -37);
    }
}

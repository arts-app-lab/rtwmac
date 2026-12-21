// SPDX-License-Identifier: BSD-3-Clause
// Copyright(c) 2018-2019  Realtek Corporation
//
// TX descriptor construction. Port of rtw_tx_fill_tx_desc (tx.c),
// fill_txdesc_checksum_common (tx.h) and the queue selection in usb.c.

use crate::Rate;
use crate::hal::Band;

pub const TX_DESC_SIZE: usize = 40;

pub const QSEL_TID0: u8 = 0;
pub const QSEL_BEACON: u8 = 16;
pub const QSEL_HIGH: u8 = 17;
pub const QSEL_MGMT: u8 = 18;
pub const QSEL_H2C: u8 = 19;

const RATEID_BG: u32 = 6;
const RATEID_G: u32 = 7;
const RATEID_B_20M: u32 = 8;
const RATEID_GN_N1SS: u32 = 5;
const RATEID_BGN_20M_1SS: u32 = 3;
const RATEID_ARFR1_AC_1SS: u32 = 10;
const RATEID_ARFR2_AC_2G_1SS: u32 = 11;

/// Queue select for a frame (rtw_usb_tx_queue_mapping_to_qsel, simplified:
/// no AP-mode high queue; data frames use their QoS TID or TID0).
pub fn frame_qsel(frame: &[u8]) -> u8 {
    let fc = u16::from_le_bytes([frame[0], frame[1]]);
    let ftype = (fc >> 2) & 0x3;
    if ftype == 0 || ftype == 1 {
        return QSEL_MGMT;
    }
    let subtype = (fc >> 4) & 0xf;
    let qos = ftype == 2 && subtype & 0x8 != 0;
    if qos {
        let to_ds = fc & 0x0100 != 0;
        let from_ds = fc & 0x0200 != 0;
        let hdr = if to_ds && from_ds { 30 } else { 24 };
        if frame.len() >= hdr + 2 {
            return frame[hdr] & 0x7;
        }
    }
    QSEL_TID0
}

pub struct TxDescParams {
    pub pkt_size: u16,
    pub qsel: u8,
    pub bmc: bool,
    pub rate: u8,
    pub rate_id: u32,
    pub en_hwseq: bool,
    pub seq: u16,
    pub short_gi: bool,
    pub mac_id: u8,
    /// USE_RATE + DISDATAFB: fixed rate. false = firmware rate adaptation for mac_id.
    pub use_rate: bool,
    /// DATA_BW: 0 = 20, 1 = 40, 2 = 80 MHz
    pub bw: u8,
    pub ampdu_en: bool,
    /// MAX_AGG_NUM (get_tx_ampdu_factor)
    pub ampdu_factor: u8,
    /// AMPDU_DEN (peer's HT minimum MPDU start spacing)
    pub ampdu_density: u8,
    /// DATA_LDPC: LDPC coding (rate adaptation peers that decode LDPC)
    pub ldpc: bool,
}

impl TxDescParams {
    pub fn for_frame(frame: &[u8], rate: Rate, band: Band) -> TxDescParams {
        let qsel = frame_qsel(frame);
        let bmc = frame.len() >= 10 && frame[4] & 0x01 != 0;
        let seq = if frame.len() >= 24 { u16::from_le_bytes([frame[22], frame[23]]) >> 4 } else { 0 };
        let desc = rate.to_desc();
        let rate_id = match (band, rate) {
            (_, Rate::Auto) => RATEID_G,
            (Band::G2, r) if r.is_cck() => RATEID_B_20M,
            (Band::G2, Rate::Mcs(_)) => RATEID_BGN_20M_1SS,
            (Band::G2, Rate::Vht1ss(_)) => RATEID_ARFR2_AC_2G_1SS,
            (Band::G2, _) => RATEID_BG,
            (Band::G5, Rate::Mcs(_)) => RATEID_GN_N1SS,
            (Band::G5, Rate::Vht1ss(_)) => RATEID_ARFR1_AC_1SS,
            (Band::G5, _) => RATEID_G,
        };
        TxDescParams {
            pkt_size: frame.len() as u16,
            qsel,
            bmc,
            rate: desc,
            rate_id,
            en_hwseq: false,
            seq,
            short_gi: false,
            mac_id: 0,
            use_rate: true,
            bw: 0,
            ampdu_en: false,
            ampdu_factor: 0,
            ampdu_density: 0,
            ldpc: false,
        }
    }

    /// rtw_tx_fill_tx_desc + checksum. `out` must be TX_DESC_SIZE bytes.
    pub fn write(&self, out: &mut [u8]) {
        let mut w = [0u32; 10];
        w[0] = self.pkt_size as u32
            | (TX_DESC_SIZE as u32) << 16
            | (self.bmc as u32) << 24
            | 1 << 26 // LS
            | (self.en_hwseq as u32) << 31; // DISQSELSEQ follows en_hwseq as in rtw88 mgmt path
        let more_data = self.qsel == QSEL_HIGH;
        w[1] = (self.mac_id as u32 & 0xff)
            | ((self.qsel as u32) & 0x1f) << 8
            | (self.rate_id & 0x1f) << 16
            | (more_data as u32) << 29;
        w[2] = (self.ampdu_en as u32) << 12 // AGG_EN
            | (self.ampdu_density as u32 & 0x7) << 20; // AMPDU_DEN
        w[3] = (self.use_rate as u32) << 8 // USE_RATE
            | (self.use_rate as u32) << 10 // DISDATAFB
            | (self.ampdu_factor as u32 & 0x1f) << 17; // MAX_AGG_NUM
        w[4] = (self.rate as u32 & 0x7f) | 0x1f << 8; // DATARATE_FB_LIMIT (old_datarate_fb_limit)
        w[5] = (self.short_gi as u32) << 4 | (self.bw as u32 & 0x3) << 5 | (self.ldpc as u32) << 7;
        w[8] = (self.en_hwseq as u32) << 15;
        w[9] = ((self.seq as u32) & 0xfff) << 12;
        for (i, v) in w.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        fill_checksum(out);
    }
}

/// fill_txdesc_checksum_common(txdesc, 16): clear the checksum field, xor the
/// first 16 le16 words (this includes DMA_TXAGG_NUM in w7) and store it.
pub fn fill_checksum(desc: &mut [u8]) {
    desc[28] = 0;
    desc[29] = 0;
    let mut ck: u16 = 0;
    for i in 0..16 {
        ck ^= u16::from_le_bytes([desc[i * 2], desc[i * 2 + 1]]);
    }
    desc[28..30].copy_from_slice(&ck.to_le_bytes());
}

/// rtw_usb_fill_tx_checksum: the first descriptor of a USB TX aggregate
/// carries the number of packets in the bulk transfer (W7 DMA_TXAGG_NUM)
/// and its checksum is recomputed.
pub fn set_dma_agg_num(desc: &mut [u8], n: u8) {
    desc[31] = n;
    fill_checksum(desc);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desc_checksum_and_fields() {
        let mut f = vec![0x40, 0, 0, 0];
        f.extend([0xff; 6]);
        f.extend([1, 2, 3, 4, 5, 6]);
        f.extend([0xff; 6]);
        f.extend([0x50, 0x01]);
        let p = TxDescParams::for_frame(&f, Rate::Cck1, Band::G2);
        assert_eq!(p.qsel, QSEL_MGMT);
        assert!(p.bmc);
        assert_eq!(p.seq, 0x15);
        let mut d = [0u8; TX_DESC_SIZE];
        p.write(&mut d);
        let mut ck = 0u16;
        for i in 0..16 {
            ck ^= u16::from_le_bytes([d[i * 2], d[i * 2 + 1]]);
        }
        assert_eq!(ck, 0, "xor over the checksummed words including the checksum is 0");
        assert_eq!(u16::from_le_bytes([d[0], d[1]]) as usize, f.len());
        set_dma_agg_num(&mut d, 5);
        assert_eq!(d[31], 5);
        let mut ck = 0u16;
        for i in 0..16 {
            ck ^= u16::from_le_bytes([d[i * 2], d[i * 2 + 1]]);
        }
        assert_eq!(ck, 0, "checksum covers DMA_TXAGG_NUM");
    }
}

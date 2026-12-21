//! Information elements and management frames the access point sends:
//! beacon / probe response / association response, TIM, WMM parameters.

use crate::MacAddr;
use crate::frames::{self, subtype, CAP_ESS, CAP_PRIVACY, CAP_SHORT_PREAMBLE, CAP_SHORT_SLOT};
use crate::ie::{self, id};
use crate::parse::ChanWidth;

pub const ID_TIM: u8 = 5;
pub const ID_COUNTRY: u8 = 7;
pub const ID_ERP: u8 = 42;
pub const ID_EXT_CAPS: u8 = 127;

/// Basic rates: 1/2/5.5/11 on 2.4 GHz, 6/12/24 on 5 GHz.
pub const BASIC_2G: [u8; 4] = [0x82, 0x84, 0x8b, 0x96];
pub const BASIC_5G: [u8; 3] = [0x8c, 0x98, 0xb0];

/// Static description of the BSS used by every builder.
#[derive(Debug, Clone)]
pub struct BssParams {
    pub bssid: MacAddr,
    pub ssid: Vec<u8>,
    pub channel: u8,
    pub width: ChanWidth,
    pub beacon_interval_tu: u16,
    pub dtim_period: u8,
    pub rsn_ie: Option<Vec<u8>>,
    pub country: [u8; 2],
}

impl BssParams {
    pub fn band5(&self) -> bool {
        self.channel > 14
    }

    /// Effective width: 40/80 only on 5 GHz where the channelization allows it.
    pub fn op_width(&self) -> ChanWidth {
        if !self.band5() || !self.width.valid_for(self.channel) { ChanWidth::W20 } else { self.width }
    }

    pub fn vht(&self) -> bool {
        self.band5() && self.op_width() == ChanWidth::W80
    }

    pub fn capability(&self) -> u16 {
        let mut c = CAP_ESS;
        if self.rsn_ie.is_some() {
            c |= CAP_PRIVACY;
        }
        if !self.band5() {
            c |= CAP_SHORT_PREAMBLE | CAP_SHORT_SLOT;
        }
        c
    }

    fn basic(&self) -> &'static [u8] {
        if self.band5() { &BASIC_5G } else { &BASIC_2G }
    }
}

/// TIM element. `aids`: AIDs with buffered unicast frames; `mcast`: group
/// frames buffered (sent right after this DTIM beacon).
pub fn push_tim(out: &mut Vec<u8>, dtim_count: u8, dtim_period: u8, aids: &[u16], mcast: bool) {
    let mut bm = [0u8; 251];
    let mut hi = 0usize;
    let mut lo = usize::MAX;
    for &a in aids {
        let a = a as usize;
        if a == 0 || a > 2007 {
            continue;
        }
        bm[a / 8] |= 1 << (a % 8);
        hi = hi.max(a / 8);
        lo = lo.min(a / 8);
    }
    let ctrl_mc = if mcast { 1 } else { 0 };
    if lo == usize::MAX {
        out.extend_from_slice(&[ID_TIM, 4, dtim_count, dtim_period, ctrl_mc, 0]);
        return;
    }
    let n1 = lo & !1; // even offset
    let pvb = &bm[n1..=hi];
    out.extend_from_slice(&[ID_TIM, (3 + pvb.len()) as u8, dtim_count, dtim_period, (n1 as u8) | ctrl_mc]);
    out.extend_from_slice(pvb);
}

/// Country element (US, all environments) with the channel ranges of the band.
pub fn push_country(out: &mut Vec<u8>, cc: [u8; 2], band5: bool) {
    let mut b = vec![cc[0], cc[1], 0x20];
    if band5 {
        b.extend_from_slice(&[36, 4, 23, 52, 4, 24, 100, 12, 24, 149, 5, 30]);
    } else {
        b.extend_from_slice(&[1, 11, 30]);
    }
    if b.len() % 2 == 1 {
        b.push(0);
    }
    out.push(ID_COUNTRY);
    out.push(b.len() as u8);
    out.extend_from_slice(&b);
}

/// HT Operation element.
pub fn push_ht_oper(out: &mut Vec<u8>, p: &BssParams) {
    let w = p.op_width();
    let mut b1 = 0u8;
    if w >= ChanWidth::W40 {
        b1 = if ChanWidth::W40.center(p.channel) > p.channel { 1 } else { 3 };
        b1 |= 0x04; // STA channel width: any
    }
    let mut v = vec![id::HT_OP, 22, p.channel, b1];
    v.resize(24, 0); // op mode, stbc params, basic MCS set: none required
    out.extend_from_slice(&v);
}

/// VHT Operation element (80 MHz).
pub fn push_vht_oper(out: &mut Vec<u8>, p: &BssParams) {
    let c = ChanWidth::W80.center(p.channel);
    // basic VHT-MCS set: 1SS MCS 0-7 required, others not supported
    out.extend_from_slice(&[id::VHT_OP, 5, 1, c, 0, 0xfc, 0xff]);
}

/// Extended Capabilities element (nothing advertised beyond the defaults).
pub fn push_ext_caps(out: &mut Vec<u8>) {
    out.extend_from_slice(&[ID_EXT_CAPS, 8, 0, 0, 0, 0, 0, 0, 0, 0]);
}

/// WMM Parameter element: no U-APSD, standard EDCA parameters
/// (BE 3/15-1023, BK 7/15-1023, VI 2/7-15 TXOP 3.008 ms, VO 2/3-7 TXOP 1.504 ms).
pub fn push_wmm_param(out: &mut Vec<u8>) {
    out.extend_from_slice(&[
        id::VENDOR, 24, 0x00, 0x50, 0xf2, 0x02, 0x01, 0x01, // OUI, type 2, subtype 1, version 1
        0x00, 0x00, // QoS info (no U-APSD, param set count 0), reserved
        0x03, 0xa4, 0x00, 0x00, // BE
        0x27, 0xa4, 0x00, 0x00, // BK
        0x42, 0x43, 0x5e, 0x00, // VI
        0x62, 0x32, 0x2f, 0x00, // VO
    ]);
}

fn push_ssid(out: &mut Vec<u8>, ssid: &[u8]) {
    out.push(id::SSID);
    out.push(ssid.len() as u8);
    out.extend_from_slice(ssid);
}

/// Supported rates (+ DS param) and the rest of the BSS description, in
/// element-ID order; `tim` is inserted after the DS Parameter Set.
fn push_bss_ies(out: &mut Vec<u8>, p: &BssParams, tim: Option<&[u8]>) {
    push_ssid(out, &p.ssid);
    // Supported rates (first 8), ext rates come later in ID order.
    let mut rates = Vec::new();
    frames::push_rates(&mut rates, p.band5(), p.basic());
    let sr_len = rates[1] as usize;
    out.extend_from_slice(&rates[..2 + sr_len]);
    let ext = &rates[2 + sr_len..];
    out.extend_from_slice(&[id::DS_PARAMS, 1, p.channel]);
    if let Some(t) = tim {
        out.extend_from_slice(t);
    }
    push_country(out, p.country, p.band5());
    if !p.band5() {
        out.extend_from_slice(&[ID_ERP, 1, 0]);
    }
    out.extend_from_slice(ext);
    if let Some(r) = &p.rsn_ie {
        out.extend_from_slice(r);
    }
    frames::push_ht_caps(out, p.op_width() >= ChanWidth::W40);
    push_ht_oper(out, p);
    push_ext_caps(out);
    if p.vht() {
        frames::push_vht_caps(out);
        push_vht_oper(out, p);
    }
    push_wmm_param(out);
}

/// Beacon frame. `tsf_us` = timestamp field (hardware may overwrite).
pub fn beacon(p: &BssParams, seq_ctrl: u16, tsf_us: u64, tim: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(256);
    frames::mgmt_hdr(&mut f, subtype::BEACON, &frames::BROADCAST, &p.bssid, &p.bssid, seq_ctrl);
    f.extend_from_slice(&tsf_us.to_le_bytes());
    f.extend_from_slice(&p.beacon_interval_tu.to_le_bytes());
    f.extend_from_slice(&p.capability().to_le_bytes());
    push_bss_ies(&mut f, p, Some(tim));
    f
}

pub fn probe_response(p: &BssParams, da: &MacAddr, seq_ctrl: u16, tsf_us: u64) -> Vec<u8> {
    let mut f = Vec::with_capacity(256);
    frames::mgmt_hdr(&mut f, subtype::PROBE_RESP, da, &p.bssid, &p.bssid, seq_ctrl);
    f.extend_from_slice(&tsf_us.to_le_bytes());
    f.extend_from_slice(&p.beacon_interval_tu.to_le_bytes());
    f.extend_from_slice(&p.capability().to_le_bytes());
    push_bss_ies(&mut f, p, None);
    f
}

pub fn auth_response(p: &BssParams, da: &MacAddr, alg: u16, status: u16, seq_ctrl: u16) -> Vec<u8> {
    let mut f = Vec::with_capacity(30);
    frames::mgmt_hdr(&mut f, subtype::AUTH, da, &p.bssid, &p.bssid, seq_ctrl);
    f.extend_from_slice(&alg.to_le_bytes());
    f.extend_from_slice(&2u16.to_le_bytes());
    f.extend_from_slice(&status.to_le_bytes());
    f
}

/// What the association response should include for this client.
#[derive(Debug, Clone, Copy, Default)]
pub struct AssocRespOpts {
    pub reassoc: bool,
    pub status: u16,
    pub aid: u16,
    pub ht: bool,
    pub vht: bool,
    pub wmm: bool,
}

pub fn assoc_response(p: &BssParams, da: &MacAddr, o: &AssocRespOpts, seq_ctrl: u16) -> Vec<u8> {
    let mut f = Vec::with_capacity(200);
    let st = if o.reassoc { subtype::REASSOC_RESP } else { subtype::ASSOC_RESP };
    frames::mgmt_hdr(&mut f, st, da, &p.bssid, &p.bssid, seq_ctrl);
    f.extend_from_slice(&p.capability().to_le_bytes());
    f.extend_from_slice(&o.status.to_le_bytes());
    f.extend_from_slice(&(o.aid | 0xc000).to_le_bytes());
    frames::push_rates(&mut f, p.band5(), p.basic());
    if o.status != 0 {
        return f;
    }
    if o.ht {
        frames::push_ht_caps(&mut f, p.op_width() >= ChanWidth::W40);
        push_ht_oper(&mut f, p);
    }
    push_ext_caps(&mut f);
    if o.ht && o.vht && p.vht() {
        frames::push_vht_caps(&mut f);
        push_vht_oper(&mut f, p);
    }
    if o.wmm {
        push_wmm_param(&mut f);
    }
    f
}

/// Our RSN element: WPA2-PSK, CCMP group + pairwise, no PMF.
pub fn rsn_ie() -> Vec<u8> {
    ie::build_rsn_psk(ie::CIPHER_CCMP)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::Bss;

    fn params(ch: u8, w: ChanWidth) -> BssParams {
        BssParams {
            bssid: [2, 0, 0, 0, 0, 1],
            ssid: b"rtwmac-test".to_vec(),
            channel: ch,
            width: w,
            beacon_interval_tu: 100,
            dtim_period: 1,
            rsn_ie: Some(rsn_ie()),
            country: *b"US",
        }
    }

    #[test]
    fn tim_encoding() {
        let mut t = Vec::new();
        push_tim(&mut t, 0, 1, &[], false);
        assert_eq!(t, [5, 4, 0, 1, 0, 0]);
        t.clear();
        push_tim(&mut t, 0, 1, &[1], true);
        assert_eq!(t, [5, 4, 0, 1, 1, 0x02]);
        t.clear();
        // AID 17 and 20: octet 2 -> N1 = 2, PVB = [bm[2]]
        push_tim(&mut t, 0, 1, &[17, 20], false);
        assert_eq!(t, [5, 4, 0, 1, 2, 0x12]);
        t.clear();
        push_tim(&mut t, 0, 3, &[3, 24], false);
        assert_eq!(t, [5, 7, 0, 3, 0, 0x08, 0, 0, 0x01]);
    }

    #[test]
    fn beacon_parses_as_bss() {
        for (ch, w) in [(6, ChanWidth::W20), (36, ChanWidth::W80), (149, ChanWidth::W40)] {
            let p = params(ch, w);
            let mut tim = Vec::new();
            push_tim(&mut tim, 0, 1, &[], false);
            let f = beacon(&p, 0, 0, &tim);
            let b = Bss::from_frame(&f, -30, ch).unwrap();
            assert_eq!(b.ssid, b"rtwmac-test");
            assert_eq!(b.channel, ch);
            assert!(b.wpa2_psk_usable());
            assert!(b.wmm && b.ht);
            assert_eq!(b.vht, w == ChanWidth::W80);
            assert_eq!(b.op_width(), w);
            if ch <= 14 {
                assert_eq!(&b.rates[..4], &BASIC_2G);
                assert_eq!(b.rates.len(), 12);
            } else {
                assert_eq!(b.rates.iter().filter(|r| **r & 0x80 != 0).count(), 3);
            }
            let ids: Vec<u8> = ie::iter(&f[36..]).map(|(i, _)| i).collect();
            assert_eq!(*ids.last().unwrap(), id::VENDOR);
            assert!(ids.contains(&ID_TIM) && ids.contains(&ID_COUNTRY));
        }
    }
}

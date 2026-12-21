//! 802.11 frame header helpers and management/control frame builders.
//! All frames are produced without FCS (the hardware appends it).

use crate::MacAddr;
use crate::ie::id;

pub const BROADCAST: MacAddr = [0xff; 6];

pub const TYPE_MGMT: u8 = 0;
pub const TYPE_CTRL: u8 = 1;
pub const TYPE_DATA: u8 = 2;

pub mod subtype {
    pub const ASSOC_REQ: u8 = 0;
    pub const ASSOC_RESP: u8 = 1;
    pub const REASSOC_REQ: u8 = 2;
    pub const REASSOC_RESP: u8 = 3;
    pub const PROBE_REQ: u8 = 4;
    pub const PROBE_RESP: u8 = 5;
    pub const BEACON: u8 = 8;
    pub const DISASSOC: u8 = 10;
    pub const AUTH: u8 = 11;
    pub const DEAUTH: u8 = 12;
    pub const ACTION: u8 = 13;
    // data
    pub const DATA: u8 = 0;
    pub const NULL: u8 = 4;
    pub const QOS_DATA: u8 = 8;
    pub const QOS_NULL: u8 = 12;
}

/// Frame-control flag bits (second FC byte).
pub mod flags {
    pub const TO_DS: u8 = 0x01;
    pub const FROM_DS: u8 = 0x02;
    pub const MORE_FRAG: u8 = 0x04;
    pub const RETRY: u8 = 0x08;
    pub const PWR_MGT: u8 = 0x10;
    pub const MORE_DATA: u8 = 0x20;
    pub const PROTECTED: u8 = 0x40;
    pub const ORDER: u8 = 0x80;
}

/// Reason codes we send.
pub mod reason {
    pub const UNSPECIFIED: u16 = 1;
    pub const DEAUTH_LEAVING: u16 = 3;
    pub const DISASSOC_LEAVING: u16 = 8;
    pub const IE_IN_4WAY_DIFFERS: u16 = 17;
    pub const FOURWAY_TIMEOUT: u16 = 15;
    pub const MIC_FAILURE: u16 = 14;
}

#[inline]
pub fn fc0(ftype: u8, sub: u8) -> u8 {
    (sub << 4) | (ftype << 2)
}

#[inline]
pub fn frame_type(f: &[u8]) -> u8 {
    (f[0] >> 2) & 3
}
#[inline]
pub fn frame_subtype(f: &[u8]) -> u8 {
    f[0] >> 4
}
#[inline]
pub fn addr(f: &[u8], n: usize) -> MacAddr {
    let o = 4 + 6 * (n - 1);
    f[o..o + 6].try_into().unwrap()
}
#[inline]
pub fn is_multicast(a: &MacAddr) -> bool {
    a[0] & 1 != 0
}
#[inline]
pub fn seq_ctrl(f: &[u8]) -> u16 {
    u16::from_le_bytes([f[22], f[23]])
}

/// Is this a data frame with a QoS control field?
#[inline]
pub fn is_qos_data(f: &[u8]) -> bool {
    frame_type(f) == TYPE_DATA && frame_subtype(f) & 0x8 != 0
}

/// MAC header length (incl. A4 / QoS control / HT control) or `None` if the
/// frame is too short or a control frame.
pub fn hdr_len(f: &[u8]) -> Option<usize> {
    if f.len() < 24 {
        return None;
    }
    let ft = frame_type(f);
    let mut n = match ft {
        TYPE_MGMT => 24,
        TYPE_DATA => {
            let mut n = 24;
            if f[1] & (flags::TO_DS | flags::FROM_DS) == (flags::TO_DS | flags::FROM_DS) {
                n += 6;
            }
            if is_qos_data(f) {
                n += 2;
            }
            n
        }
        _ => return None,
    };
    // HT control: present in QoS data / mgmt frames with the Order bit set.
    if f[1] & flags::ORDER != 0 && (ft == TYPE_MGMT || is_qos_data(f)) {
        n += 4;
    }
    (f.len() >= n).then_some(n)
}

/// 12-bit sequence counter. `next()` returns the Sequence Control field value
/// (sequence number << 4, fragment 0).
#[derive(Debug, Default, Clone)]
pub struct SeqNum(u16);

impl SeqNum {
    pub fn new(start: u16) -> Self {
        SeqNum(start & 0x0fff)
    }
    pub fn next_ctrl(&mut self) -> u16 {
        let v = self.0;
        self.0 = (self.0 + 1) & 0x0fff;
        v << 4
    }
}

/// Write a 24-byte management header.
pub fn mgmt_hdr(out: &mut Vec<u8>, sub: u8, a1: &MacAddr, a2: &MacAddr, a3: &MacAddr, seq_ctrl: u16) {
    out.extend_from_slice(&[fc0(TYPE_MGMT, sub), 0, 0, 0]);
    out.extend_from_slice(a1);
    out.extend_from_slice(a2);
    out.extend_from_slice(a3);
    out.extend_from_slice(&seq_ctrl.to_le_bytes());
}

/// Rates (500 kb/s units) we support.
pub const RATES_2G: [u8; 12] = [2, 4, 11, 22, 12, 18, 24, 36, 48, 72, 96, 108];
pub const RATES_5G: [u8; 8] = [12, 18, 24, 36, 48, 72, 96, 108];

/// Push Supported Rates (+ Extended Supported Rates) elements. Rates present
/// in `basic` (masked with 0x7f) get the basic-rate bit.
pub fn push_rates(out: &mut Vec<u8>, band5: bool, basic: &[u8]) {
    let rates: &[u8] = if band5 { &RATES_5G } else { &RATES_2G };
    let enc: Vec<u8> = rates
        .iter()
        .map(|&r| if basic.iter().any(|&b| b & 0x80 != 0 && b & 0x7f == r) { r | 0x80 } else { r })
        .collect();
    let (a, b) = enc.split_at(enc.len().min(8));
    out.push(id::SUPP_RATES);
    out.push(a.len() as u8);
    out.extend_from_slice(a);
    if !b.is_empty() {
        out.push(id::EXT_RATES);
        out.push(b.len() as u8);
        out.extend_from_slice(b);
    }
}

/// HT Capabilities element for a 1T1R device: SM power save disabled,
/// short GI 20 (+ 20/40 MHz and short GI 40 when `ht40`), RX STBC 1 stream,
/// max A-MSDU 3839, A-MPDU max 64k / min spacing 16 us, MCS 0-7.
pub fn push_ht_caps(out: &mut Vec<u8>, ht40: bool) {
    let mut cap: u16 = 0x000c | 0x0020 | 0x0100;
    if ht40 {
        cap |= 0x0002 | 0x0040;
    }
    out.extend_from_slice(&[id::HT_CAP, 26]);
    out.extend_from_slice(&cap.to_le_bytes());
    out.push(0x03 | (7 << 2)); // A-MPDU: max length exponent 3 (64k), density 16 us
    let mut mcs = [0u8; 16];
    mcs[0] = 0xff; // MCS 0-7
    mcs[10] = 150; // RX highest rate (Mb/s)
    mcs[12] = 0x01; // Tx MCS set defined, equal to Rx
    out.extend_from_slice(&mcs);
    out.extend_from_slice(&[0, 0]); // HT extended caps
    out.extend_from_slice(&[0, 0, 0, 0]); // TxBF
    out.push(0); // ASEL
}

/// VHT Capabilities element for a 1x1 80 MHz device: max MPDU 3895, SGI80,
/// RX STBC 1, no LDPC, max A-MPDU length exponent 7, 1SS MCS 0-9.
pub fn push_vht_caps(out: &mut Vec<u8>) {
    let cap: u32 = 0x0000_0020 | 0x0000_0100 | (7 << 23);
    out.extend_from_slice(&[id::VHT_CAP, 12]);
    out.extend_from_slice(&cap.to_le_bytes());
    let map: u16 = 0xfffe; // 1SS: MCS 0-9, 2-8SS: not supported
    out.extend_from_slice(&map.to_le_bytes());
    out.extend_from_slice(&433u16.to_le_bytes());
    out.extend_from_slice(&map.to_le_bytes());
    out.extend_from_slice(&433u16.to_le_bytes());
}

/// WMM Information element (QoS info = 0, no U-APSD).
pub fn push_wmm_info(out: &mut Vec<u8>) {
    out.extend_from_slice(&[id::VENDOR, 7, 0x00, 0x50, 0xf2, 0x02, 0x00, 0x01, 0x00]);
}

/// Probe request. `ssid = None` is the wildcard SSID. `bssid = None` sends
/// to broadcast; `Some` makes a directed probe to that BSSID.
pub fn probe_request(sa: &MacAddr, bssid: Option<&MacAddr>, ssid: Option<&[u8]>, band5: bool, seq_ctrl: u16) -> Vec<u8> {
    let mut f = Vec::with_capacity(96);
    let da = bssid.copied().unwrap_or(BROADCAST);
    mgmt_hdr(&mut f, subtype::PROBE_REQ, &da, sa, &da, seq_ctrl);
    let s = ssid.unwrap_or(&[]);
    f.push(id::SSID);
    f.push(s.len() as u8);
    f.extend_from_slice(s);
    push_rates(&mut f, band5, &[]);
    push_ht_caps(&mut f, band5);
    if band5 {
        push_vht_caps(&mut f);
    }
    f
}

/// Open-system authentication request (transaction 1).
pub fn auth_open(bssid: &MacAddr, sa: &MacAddr, seq_ctrl: u16) -> Vec<u8> {
    let mut f = Vec::with_capacity(30);
    mgmt_hdr(&mut f, subtype::AUTH, bssid, sa, bssid, seq_ctrl);
    f.extend_from_slice(&[0, 0, 1, 0, 0, 0]); // alg 0, seq 1, status 0
    f
}

/// Parameters for an association request.
#[derive(Debug, Clone)]
pub struct AssocParams<'a> {
    pub bssid: MacAddr,
    pub sa: MacAddr,
    pub ssid: &'a [u8],
    pub band5: bool,
    /// AP's supported rates (with basic bits) to mark our basic rates.
    pub ap_rates: &'a [u8],
    /// Our RSN element (full IE) for a protected network.
    pub rsn_ie: Option<&'a [u8]>,
    pub ht: bool,
    /// Advertise 20/40 MHz + SGI40 in the HT caps.
    pub ht40: bool,
    /// Include VHT capabilities (5 GHz, AP is VHT).
    pub vht: bool,
    pub wmm: bool,
    /// AP advertised spectrum management (5 GHz DFS): include power cap and
    /// supported channels.
    pub spectrum_mgmt: bool,
    pub listen_interval: u16,
    pub seq_ctrl: u16,
    /// Reassociation request to a new AP: the AP we are associated with now.
    pub current_ap: Option<MacAddr>,
    /// Include RM Enabled Capabilities (802.11k) with Neighbor Report support.
    pub rrm: bool,
}

pub const CAP_ESS: u16 = 0x0001;
pub const CAP_PRIVACY: u16 = 0x0010;
pub const CAP_SHORT_PREAMBLE: u16 = 0x0020;
pub const CAP_SPECTRUM_MGMT: u16 = 0x0100;
pub const CAP_SHORT_SLOT: u16 = 0x0400;

pub fn assoc_request(p: &AssocParams) -> Vec<u8> {
    let mut f = Vec::with_capacity(176);
    let sub = if p.current_ap.is_some() { subtype::REASSOC_REQ } else { subtype::ASSOC_REQ };
    mgmt_hdr(&mut f, sub, &p.bssid, &p.sa, &p.bssid, p.seq_ctrl);
    let mut cap = CAP_ESS;
    if p.rsn_ie.is_some() {
        cap |= CAP_PRIVACY;
    }
    if !p.band5 {
        cap |= CAP_SHORT_PREAMBLE | CAP_SHORT_SLOT;
    }
    if p.spectrum_mgmt {
        cap |= CAP_SPECTRUM_MGMT;
    }
    f.extend_from_slice(&cap.to_le_bytes());
    f.extend_from_slice(&p.listen_interval.to_le_bytes());
    if let Some(cur) = p.current_ap {
        f.extend_from_slice(&cur);
    }
    f.push(id::SSID);
    f.push(p.ssid.len() as u8);
    f.extend_from_slice(p.ssid);
    push_rates(&mut f, p.band5, p.ap_rates);
    if p.spectrum_mgmt {
        f.extend_from_slice(&[id::POWER_CAP, 2, 0, 20]);
        // (first channel, count): 36-48, 52-64, 100-144, 149-165
        f.extend_from_slice(&[id::SUPP_CHANNELS, 8, 36, 4, 52, 4, 100, 12, 149, 5]);
    }
    if let Some(rsn) = p.rsn_ie {
        f.extend_from_slice(rsn);
    }
    if p.rrm {
        // RM Enabled Capabilities (after RSN, before HT caps): Neighbor Report only.
        f.extend_from_slice(&[crate::parse::ID_RM_ENABLED_CAPS, 5, crate::parse::RRM_NEIGHBOR_REPORT, 0, 0, 0, 0]);
    }
    if p.ht {
        push_ht_caps(&mut f, p.ht40);
        if p.vht {
            push_vht_caps(&mut f);
        }
    }
    if p.wmm {
        push_wmm_info(&mut f);
    }
    f
}

fn reason_frame(sub: u8, da: &MacAddr, sa: &MacAddr, bssid: &MacAddr, reason: u16, seq_ctrl: u16) -> Vec<u8> {
    let mut f = Vec::with_capacity(26);
    mgmt_hdr(&mut f, sub, da, sa, bssid, seq_ctrl);
    f.extend_from_slice(&reason.to_le_bytes());
    f
}

pub fn deauth(da: &MacAddr, sa: &MacAddr, bssid: &MacAddr, reason: u16, seq_ctrl: u16) -> Vec<u8> {
    reason_frame(subtype::DEAUTH, da, sa, bssid, reason, seq_ctrl)
}

pub fn disassoc(da: &MacAddr, sa: &MacAddr, bssid: &MacAddr, reason: u16, seq_ctrl: u16) -> Vec<u8> {
    reason_frame(subtype::DISASSOC, da, sa, bssid, reason, seq_ctrl)
}

/// 802.11k Neighbor Report Request (Radio Measurement action) to the AP.
pub fn neighbor_report_request(bssid: &MacAddr, sa: &MacAddr, token: u8, seq_ctrl: u16) -> Vec<u8> {
    let mut f = Vec::with_capacity(27);
    mgmt_hdr(&mut f, subtype::ACTION, bssid, sa, bssid, seq_ctrl);
    f.extend_from_slice(&[crate::parse::rm::CATEGORY, crate::parse::rm::NEIGHBOR_REQ, token]);
    f
}

/// Null data frame (ToDS) to the AP, optionally with the power-management bit.
pub fn null_data(bssid: &MacAddr, sa: &MacAddr, pwr_mgt: bool, seq_ctrl: u16) -> Vec<u8> {
    let mut f = Vec::with_capacity(24);
    let fl = flags::TO_DS | if pwr_mgt { flags::PWR_MGT } else { 0 };
    f.extend_from_slice(&[fc0(TYPE_DATA, subtype::NULL), fl, 0, 0]);
    f.extend_from_slice(bssid);
    f.extend_from_slice(sa);
    f.extend_from_slice(bssid);
    f.extend_from_slice(&seq_ctrl.to_le_bytes());
    f
}

/// Reply to an ADDBA request with "request declined" (status 37): we do not
/// do A-MPDU reordering in software, so the AP falls back to plain MPDUs.
pub fn addba_decline(bssid: &MacAddr, sa: &MacAddr, req_body: &[u8], seq_ctrl: u16) -> Option<Vec<u8>> {
    // req body: category(3) action(0) token params(2) timeout(2) ssc(2)
    if req_body.len() < 9 || req_body[0] != 3 || req_body[1] != 0 {
        return None;
    }
    let mut f = Vec::with_capacity(33);
    mgmt_hdr(&mut f, subtype::ACTION, bssid, sa, bssid, seq_ctrl);
    f.extend_from_slice(&[3, 1, req_body[2], 37, 0]);
    f.extend_from_slice(&req_body[3..7]); // params + timeout
    Some(f)
}

/// Block Ack action frames (category 3).
pub mod ba {
    pub const CATEGORY: u8 = 3;
    pub const ADDBA_REQ: u8 = 0;
    pub const ADDBA_RESP: u8 = 1;
    pub const DELBA: u8 = 2;
    pub const STATUS_SUCCESS: u16 = 0;
    pub const STATUS_DECLINED: u16 = 37;
    /// DELBA reason: end of BA session / timeout / unspecified.
    pub const REASON_END_BA: u16 = 37;
}

/// Fields of an ADDBA request or response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Addba {
    pub token: u8,
    /// Response status (0 = success); unused (0) in requests.
    pub status: u16,
    pub amsdu: bool,
    pub tid: u8,
    pub buf_size: u16,
    pub timeout: u16,
    /// Starting sequence number (requests only).
    pub ssn: u16,
}

fn ba_params(a: &Addba) -> u16 {
    (a.amsdu as u16) | 0x0002 | ((a.tid as u16 & 0xf) << 2) | ((a.buf_size & 0x3ff) << 6)
}

fn parse_ba_params(a: &mut Addba, p: u16) {
    a.amsdu = p & 1 != 0;
    a.tid = ((p >> 2) & 0xf) as u8;
    a.buf_size = p >> 6;
}

/// Parse an ADDBA request action body (starting at the category byte).
pub fn parse_addba_req(body: &[u8]) -> Option<Addba> {
    if body.len() < 9 || body[0] != ba::CATEGORY || body[1] != ba::ADDBA_REQ {
        return None;
    }
    let mut a = Addba { token: body[2], status: 0, amsdu: false, tid: 0, buf_size: 0, timeout: 0, ssn: 0 };
    parse_ba_params(&mut a, u16::from_le_bytes([body[3], body[4]]));
    a.timeout = u16::from_le_bytes([body[5], body[6]]);
    a.ssn = u16::from_le_bytes([body[7], body[8]]) >> 4;
    Some(a)
}

/// Parse an ADDBA response action body.
pub fn parse_addba_resp(body: &[u8]) -> Option<Addba> {
    if body.len() < 9 || body[0] != ba::CATEGORY || body[1] != ba::ADDBA_RESP {
        return None;
    }
    let mut a = Addba { token: body[2], status: u16::from_le_bytes([body[3], body[4]]), amsdu: false, tid: 0, buf_size: 0, timeout: 0, ssn: 0 };
    parse_ba_params(&mut a, u16::from_le_bytes([body[5], body[6]]));
    a.timeout = u16::from_le_bytes([body[7], body[8]]);
    Some(a)
}

/// Parse a DELBA body: (tid, initiator, reason). `initiator` = the sender was
/// the originator (data transmitter) of the session.
pub fn parse_delba(body: &[u8]) -> Option<(u8, bool, u16)> {
    if body.len() < 6 || body[0] != ba::CATEGORY || body[1] != ba::DELBA {
        return None;
    }
    let p = u16::from_le_bytes([body[2], body[3]]);
    Some(((p >> 12) as u8, p & 0x0800 != 0, u16::from_le_bytes([body[4], body[5]])))
}

/// ADDBA request (immediate policy).
pub fn addba_request(bssid: &MacAddr, sa: &MacAddr, a: &Addba, seq_ctrl: u16) -> Vec<u8> {
    let mut f = Vec::with_capacity(33);
    mgmt_hdr(&mut f, subtype::ACTION, bssid, sa, bssid, seq_ctrl);
    f.extend_from_slice(&[ba::CATEGORY, ba::ADDBA_REQ, a.token]);
    f.extend_from_slice(&ba_params(a).to_le_bytes());
    f.extend_from_slice(&a.timeout.to_le_bytes());
    f.extend_from_slice(&((a.ssn & 0xfff) << 4).to_le_bytes());
    f
}

/// ADDBA response (immediate policy).
pub fn addba_response(bssid: &MacAddr, sa: &MacAddr, a: &Addba, seq_ctrl: u16) -> Vec<u8> {
    let mut f = Vec::with_capacity(33);
    mgmt_hdr(&mut f, subtype::ACTION, bssid, sa, bssid, seq_ctrl);
    f.extend_from_slice(&[ba::CATEGORY, ba::ADDBA_RESP, a.token]);
    f.extend_from_slice(&a.status.to_le_bytes());
    f.extend_from_slice(&ba_params(a).to_le_bytes());
    f.extend_from_slice(&a.timeout.to_le_bytes());
    f
}

/// DELBA. `initiator` = we are the originator of the session being torn down.
pub fn delba(bssid: &MacAddr, sa: &MacAddr, tid: u8, initiator: bool, reason: u16, seq_ctrl: u16) -> Vec<u8> {
    let mut f = Vec::with_capacity(30);
    mgmt_hdr(&mut f, subtype::ACTION, bssid, sa, bssid, seq_ctrl);
    let p: u16 = ((tid as u16 & 0xf) << 12) | if initiator { 0x0800 } else { 0 };
    f.extend_from_slice(&[ba::CATEGORY, ba::DELBA]);
    f.extend_from_slice(&p.to_le_bytes());
    f.extend_from_slice(&reason.to_le_bytes());
    f
}

/// Control subtype Block Ack Request.
pub const CTRL_BAR: u8 = 8;

/// Parse a (basic or compressed, single-TID) Block Ack Request:
/// (RA, TA, TID, starting sequence number).
pub fn parse_bar(f: &[u8]) -> Option<(MacAddr, MacAddr, u8, u16)> {
    if f.len() < 20 || frame_type(f) != TYPE_CTRL || frame_subtype(f) != CTRL_BAR {
        return None;
    }
    let ctl = u16::from_le_bytes([f[16], f[17]]);
    if ctl & 0x0002 != 0 {
        return None; // multi-TID
    }
    let ssn = u16::from_le_bytes([f[18], f[19]]) >> 4;
    Some((addr(f, 1), addr(f, 2), (ctl >> 12) as u8, ssn))
}

/// Body (after the 24-byte header) of a management frame.
pub fn mgmt_body(f: &[u8]) -> &[u8] {
    hdr_len(f).map(|h| &f[h..]).unwrap_or(&[])
}

/// IEs of an association response.
pub fn assoc_resp_ies(f: &[u8]) -> &[u8] {
    let b = mgmt_body(f);
    if b.len() >= 6 { &b[6..] } else { &[] }
}


#[cfg(test)]
mod tests {
    use super::*;
    const SA: MacAddr = [0x00, 0xe0, 0x4c, 0x00, 0x00, 0x01];
    const AP: MacAddr = [0x02, 0, 0, 0, 0, 1];

    #[test]
    fn seq_wraps() {
        let mut s = SeqNum::new(4094);
        assert_eq!(s.next_ctrl(), 4094 << 4);
        assert_eq!(s.next_ctrl(), 4095 << 4);
        assert_eq!(s.next_ctrl(), 0);
    }

    #[test]
    fn probe_req_layout() {
        let f = probe_request(&SA, None, None, false, 0x10);
        assert_eq!(&f[..2], &[0x40, 0x00]);
        assert_eq!(addr(&f, 1), BROADCAST);
        assert_eq!(addr(&f, 2), SA);
        assert_eq!(seq_ctrl(&f), 0x10);
        let ies = &f[24..];
        assert_eq!(crate::ie::find(ies, id::SSID), Some(&[][..]));
        assert_eq!(crate::ie::find(ies, id::SUPP_RATES).unwrap().len(), 8);
        assert_eq!(crate::ie::find(ies, id::EXT_RATES).unwrap().len(), 4);
        assert_eq!(crate::ie::find(ies, id::HT_CAP).unwrap().len(), 26);
        let d = probe_request(&SA, Some(&AP), Some(b"home"), true, 0);
        assert_eq!(addr(&d, 1), AP);
        assert_eq!(crate::ie::find(&d[24..], id::SSID), Some(&b"home"[..]));
        assert_eq!(crate::ie::find(&d[24..], id::SUPP_RATES), Some(&RATES_5G[..]));
        assert!(crate::ie::find(&d[24..], id::EXT_RATES).is_none());
    }

    #[test]
    fn auth_and_deauth() {
        let f = auth_open(&AP, &SA, 0);
        assert_eq!(f.len(), 30);
        assert_eq!(f[0], 0xb0);
        assert_eq!(&f[24..], &[0, 0, 1, 0, 0, 0]);
        let d = deauth(&AP, &SA, &AP, reason::DEAUTH_LEAVING, 0);
        assert_eq!(d[0], 0xc0);
        assert_eq!(&d[24..], &[3, 0]);
        assert_eq!(disassoc(&AP, &SA, &AP, 8, 0)[0], 0xa0);
        let n = null_data(&AP, &SA, true, 0);
        assert_eq!(&n[..2], &[0x48, 0x11]);
        assert_eq!(hdr_len(&n), Some(24));
    }

    #[test]
    fn assoc_req_contents() {
        let rsn = crate::ie::build_rsn_psk(crate::ie::CIPHER_CCMP);
        let ap_rates = [0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24];
        let f = assoc_request(&AssocParams {
            bssid: AP,
            sa: SA,
            ssid: b"net",
            band5: false,
            ap_rates: &ap_rates,
            rsn_ie: Some(&rsn),
            ht: true,
            ht40: true,
            vht: true,
            wmm: true,
            spectrum_mgmt: false,
            listen_interval: 10,
            seq_ctrl: 0,
            current_ap: None,
            rrm: false,
        });
        assert_eq!(f[0], 0x00);
        let cap = u16::from_le_bytes([f[24], f[25]]);
        assert!(cap & CAP_PRIVACY != 0 && cap & CAP_ESS != 0);
        let ies = &f[28..];
        assert_eq!(crate::ie::find(ies, id::SUPP_RATES).unwrap()[..4], [0x82, 0x84, 0x8b, 0x96]);
        assert_eq!(crate::ie::find(ies, id::SUPP_RATES).unwrap()[4], 12);
        assert_eq!(crate::ie::find_raw(ies, id::RSN).unwrap(), &rsn[..]);
        let ht = crate::parse::HtCaps::parse(crate::ie::find(ies, id::HT_CAP).unwrap()).unwrap();
        assert_eq!(ht.cap_info & 0x62, 0x62); // 40 MHz, SGI20, SGI40
        assert_eq!(ht.ampdu_params, 0x1f);
        let v = crate::parse::VhtCaps::parse(crate::ie::find(ies, id::VHT_CAP).unwrap()).unwrap();
        assert_eq!(v.rx_mcs_map, 0xfffe);
        assert_eq!(v.max_mcs_1ss(), Some(9));
        assert_eq!(v.cap_info, 0x0380_0120);
        assert!(crate::ie::find_vendor(ies, crate::ie::OUI_MS, 2).is_some());
        assert!(crate::ie::find(ies, crate::parse::ID_RM_ENABLED_CAPS).is_none());
    }

    #[test]
    fn reassoc_req_and_neighbor_req() {
        let cur = [2, 0, 0, 0, 0, 9];
        let f = assoc_request(&AssocParams {
            bssid: AP,
            sa: SA,
            ssid: b"net",
            band5: true,
            ap_rates: &[0x8c, 0x12, 0x98],
            rsn_ie: None,
            ht: true,
            ht40: true,
            vht: true,
            wmm: false,
            spectrum_mgmt: false,
            listen_interval: 10,
            seq_ctrl: 0,
            current_ap: Some(cur),
            rrm: true,
        });
        assert_eq!(f[0], 0x20); // reassociation request
        assert_eq!(&f[28..34], &cur);
        let ies = &f[34..];
        assert_eq!(crate::ie::find(ies, id::SSID).unwrap(), b"net");
        assert_eq!(crate::ie::find(ies, crate::parse::ID_RM_ENABLED_CAPS).unwrap(), &[2, 0, 0, 0, 0]);
        let n = neighbor_report_request(&AP, &SA, 7, 0);
        assert_eq!(&n[24..], &[5, 4, 7]);
        assert_eq!(n[0], 0xd0);
    }

    #[test]
    fn hdr_lens() {
        let mut f = vec![0u8; 40];
        f[0] = fc0(TYPE_DATA, subtype::QOS_DATA);
        f[1] = flags::FROM_DS;
        assert_eq!(hdr_len(&f), Some(26));
        f[1] = flags::FROM_DS | flags::TO_DS;
        assert_eq!(hdr_len(&f), Some(32));
        f[1] |= flags::ORDER;
        assert_eq!(hdr_len(&f), Some(36));
        f[0] = fc0(TYPE_CTRL, 13);
        assert_eq!(hdr_len(&f), None);
    }

    #[test]
    fn addba_roundtrip() {
        let a = Addba { token: 5, status: 0, amsdu: false, tid: 3, buf_size: 64, timeout: 0, ssn: 4095 };
        let f = addba_request(&AP, &SA, &a, 0);
        assert_eq!(parse_addba_req(&f[24..]), Some(a));
        let r = Addba { status: 0, ssn: 0, ..a };
        let f = addba_response(&AP, &SA, &r, 0);
        assert_eq!(parse_addba_resp(&f[24..]), Some(r));
        let d = delba(&AP, &SA, 3, true, 37, 0);
        assert_eq!(parse_delba(&d[24..]), Some((3, true, 37)));
        let mut bar = vec![0x84, 0, 0, 0];
        bar.extend_from_slice(&SA);
        bar.extend_from_slice(&AP);
        bar.extend_from_slice(&[0x04, 0x20, 0x50, 0x01]);
        assert_eq!(parse_bar(&bar), Some((SA, AP, 2, 0x15)));
    }

    #[test]
    fn addba_reply() {
        let req = [3, 0, 7, 0x02, 0x10, 0, 0, 0x10, 0];
        let f = addba_decline(&AP, &SA, &req, 0).unwrap();
        assert_eq!(&f[24..], &[3, 1, 7, 37, 0, 0x02, 0x10, 0, 0]);
    }
}

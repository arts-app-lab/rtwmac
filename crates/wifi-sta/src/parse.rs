//! Beacon / probe response parsing into [`Bss`].

use crate::MacAddr;
use crate::frames::{self, subtype, TYPE_MGMT};
use crate::ie::{self, id, RsnInfo};

/// Security classification of a BSS.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Security {
    Open,
    Wep,
    /// WPA1 only (TKIP era); not supported.
    Wpa1,
    Wpa2Psk,
    Wpa3Sae,
    /// RSN advertising both PSK and SAE AKMs.
    Wpa2Wpa3Transition,
    /// 802.1X / EAP.
    Enterprise,
    Other,
}

impl Security {
    pub fn label(self) -> &'static str {
        match self {
            Security::Open => "open",
            Security::Wep => "WEP",
            Security::Wpa1 => "WPA1",
            Security::Wpa2Psk => "WPA2-PSK",
            Security::Wpa3Sae => "WPA3-SAE",
            Security::Wpa2Wpa3Transition => "WPA2/WPA3",
            Security::Enterprise => "802.1X",
            Security::Other => "other",
        }
    }
}

/// Channel bandwidth.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ChanWidth {
    #[default]
    W20,
    W40,
    W80,
}

impl ChanWidth {
    pub fn mhz(self) -> u16 {
        match self {
            ChanWidth::W20 => 20,
            ChanWidth::W40 => 40,
            ChanWidth::W80 => 80,
        }
    }

    /// Center channel number of a `self`-wide 5 GHz channel containing
    /// `primary` (fixed 40/80 MHz channelization). W20 (and 2.4 GHz) returns
    /// `primary`. Returns `primary` too if the width is not valid there.
    pub fn center(self, primary: u8) -> u8 {
        if primary <= 14 || !self.valid_for(primary) {
            return primary;
        }
        let base = if primary >= 149 { 149 } else { 36 };
        let off = primary - base;
        match self {
            ChanWidth::W20 => primary,
            ChanWidth::W40 => base + (off / 8) * 8 + 2,
            ChanWidth::W80 => base + (off / 16) * 16 + 6,
        }
    }

    /// Is this width usable around 5 GHz primary channel `p` (US/EU
    /// channelization: 36-64, 100-144, 149-161)? 2.4 GHz: only W20.
    pub fn valid_for(self, p: u8) -> bool {
        match self {
            ChanWidth::W20 => true,
            _ => matches!(p, 36..=64 | 100..=144 | 149..=161) && p % 4 == if p >= 149 { 1 } else { 0 },
        }
    }
}

/// HT Capabilities element (fields we use).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HtCaps {
    pub cap_info: u16,
    pub ampdu_params: u8,
    /// RX MCS bitmask (MCS 0..76).
    pub rx_mcs: [u8; 10],
}

/// HT capability info: the station decodes LDPC.
pub const HT_CAP_LDPC: u16 = 0x0001;
pub const HT_CAP_WIDTH_40: u16 = 0x0002;
pub const HT_CAP_SGI20: u16 = 0x0020;
pub const HT_CAP_SGI40: u16 = 0x0040;
/// HT capability info: Forty MHz Intolerant.
pub const HT_CAP_40_INTOLERANT: u16 = 0x4000;

/// Element IDs only the station parser needs.
pub const ID_NEIGHBOR_REPORT: u8 = 52;
pub const ID_RM_ENABLED_CAPS: u8 = 70;
pub const ID_2040_COEX: u8 = 72;
/// RM Enabled Capabilities, octet 0: Neighbor Report capability.
pub const RRM_NEIGHBOR_REPORT: u8 = 0x02;

impl HtCaps {
    pub fn parse(b: &[u8]) -> Option<Self> {
        (b.len() >= 26).then(|| HtCaps {
            cap_info: u16::from_le_bytes([b[0], b[1]]),
            ampdu_params: b[2],
            rx_mcs: b[3..13].try_into().unwrap(),
        })
    }
}

/// HT Operation element (fields we use).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HtOper {
    pub primary: u8,
    /// 0 = none, 1 = secondary above, 3 = secondary below.
    pub sec_offset: u8,
    /// STA Channel Width: any width in the HT caps' supported set allowed.
    pub any_width: bool,
}

impl HtOper {
    pub fn parse(b: &[u8]) -> Option<Self> {
        (b.len() >= 22).then(|| HtOper { primary: b[0], sec_offset: b[1] & 3, any_width: b[1] & 4 != 0 })
    }
}

/// VHT Capabilities element.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VhtCaps {
    pub cap_info: u32,
    pub rx_mcs_map: u16,
    pub tx_mcs_map: u16,
}

/// VHT capability info: the station decodes LDPC.
pub const VHT_CAP_RXLDPC: u32 = 0x0000_0010;
pub const VHT_CAP_SGI80: u32 = 0x0000_0020;

impl VhtCaps {
    pub fn parse(b: &[u8]) -> Option<Self> {
        (b.len() >= 12).then(|| VhtCaps {
            cap_info: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            rx_mcs_map: u16::from_le_bytes([b[4], b[5]]),
            tx_mcs_map: u16::from_le_bytes([b[8], b[9]]),
        })
    }

    /// Highest RX MCS for 1 spatial stream (7, 8 or 9), None if unsupported.
    pub fn max_mcs_1ss(&self) -> Option<u8> {
        match self.rx_mcs_map & 3 {
            0 => Some(7),
            1 => Some(8),
            2 => Some(9),
            _ => None,
        }
    }
}

/// VHT Operation element.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VhtOper {
    /// 0 = 20/40 (see HT Operation), 1 = 80/160/80+80, 2/3 = legacy 160 / 80+80.
    pub width: u8,
    pub seg0: u8,
    pub seg1: u8,
}

impl VhtOper {
    pub fn parse(b: &[u8]) -> Option<Self> {
        (b.len() >= 5).then(|| VhtOper { width: b[0], seg0: b[1], seg1: b[2] })
    }
}

/// A BSS learned from a beacon or probe response.
#[derive(Clone, Debug, PartialEq)]
pub struct Bss {
    pub bssid: MacAddr,
    pub ssid: Vec<u8>,
    pub channel: u8,
    pub rssi: i8,
    pub beacon_interval: u16,
    pub capability: u16,
    pub security: Security,
    /// Full RSN element (id + len + body) as advertised, for the 4-way
    /// handshake msg3 comparison.
    pub rsn_ie: Option<Vec<u8>>,
    pub rsn: Option<RsnInfo>,
    /// Supported + extended rates, with basic-rate bit.
    pub rates: Vec<u8>,
    pub ht: bool,
    pub vht: bool,
    pub wmm: bool,
    pub ht_caps: Option<HtCaps>,
    pub ht_oper: Option<HtOper>,
    pub vht_caps: Option<VhtCaps>,
    pub vht_oper: Option<VhtOper>,
    /// RM Enabled Capabilities (802.11k) octet 0, if advertised.
    pub rrm: Option<u8>,
    /// 20/40 BSS Coexistence element octet (bit 1: 40 MHz intolerant,
    /// bit 2: 20 MHz BSS width request), if present.
    pub coex_2040: Option<u8>,
}

/// One entry of an 802.11k Neighbor Report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Neighbor {
    pub bssid: MacAddr,
    pub op_class: u8,
    pub channel: u8,
}

/// Radio Measurement action category and the Neighbor Report actions.
pub mod rm {
    pub const CATEGORY: u8 = 5;
    pub const NEIGHBOR_REQ: u8 = 4;
    pub const NEIGHBOR_RESP: u8 = 5;
}

/// Parse a Neighbor Report Response action body (category, action, dialog
/// token, Neighbor Report elements): (dialog token, neighbors).
pub fn parse_neighbor_report(body: &[u8]) -> Option<(u8, Vec<Neighbor>)> {
    if body.len() < 3 || body[0] != rm::CATEGORY || body[1] != rm::NEIGHBOR_RESP {
        return None;
    }
    let v = ie::iter(&body[3..])
        .filter(|(i, b)| *i == ID_NEIGHBOR_REPORT && b.len() >= 13)
        .map(|(_, b)| Neighbor { bssid: b[0..6].try_into().unwrap(), op_class: b[10], channel: b[11] })
        .filter(|n| n.channel != 0)
        .collect();
    Some((body[2], v))
}

/// Classify from capability privacy bit + RSN/WPA elements.
pub fn classify(privacy: bool, rsn: Option<&RsnInfo>, wpa1: bool) -> Security {
    if let Some(r) = rsn {
        let psk = r.has_akm(ie::AKM_PSK) || r.has_akm(ie::AKM_PSK_SHA256) || r.has_akm(ie::AKM_FT_PSK);
        let sae = r.has_akm(ie::AKM_SAE) || r.has_akm(ie::AKM_FT_SAE) || r.has_akm(ie::AKM_SAE_EXT);
        return match (psk, sae) {
            (true, true) => Security::Wpa2Wpa3Transition,
            (true, false) => Security::Wpa2Psk,
            (false, true) => Security::Wpa3Sae,
            _ if r.has_akm(ie::AKM_8021X) => Security::Enterprise,
            _ => Security::Other,
        };
    }
    if wpa1 {
        Security::Wpa1
    } else if privacy {
        Security::Wep
    } else {
        Security::Open
    }
}

impl Bss {
    /// Parse a beacon or probe response (802.11 frame without FCS). `rx_channel`
    /// is used when the frame carries neither DS Parameter Set nor HT Operation.
    pub fn from_frame(f: &[u8], rssi: i8, rx_channel: u8) -> Option<Bss> {
        if f.len() < 36 || frames::frame_type(f) != TYPE_MGMT {
            return None;
        }
        let st = frames::frame_subtype(f);
        if st != subtype::BEACON && st != subtype::PROBE_RESP {
            return None;
        }
        let h = frames::hdr_len(f)?;
        let body = &f[h..];
        if body.len() < 12 {
            return None;
        }
        let beacon_interval = u16::from_le_bytes([body[8], body[9]]);
        let capability = u16::from_le_bytes([body[10], body[11]]);
        let ies = &body[12..];
        let ssid = ie::find(ies, id::SSID).unwrap_or(&[]).to_vec();
        let channel = ie::find(ies, id::DS_PARAMS)
            .and_then(|b| b.first().copied())
            .or_else(|| ie::find(ies, id::HT_OP).and_then(|b| b.first().copied()))
            .filter(|&c| c != 0)
            .unwrap_or(rx_channel);
        let rsn_ie = ie::find_raw(ies, id::RSN).map(|b| b.to_vec());
        let rsn = rsn_ie.as_ref().and_then(|b| ie::parse_rsn(&b[2..]));
        let wpa1 = ie::find_vendor(ies, ie::OUI_MS, 1).and_then(ie::parse_wpa1).is_some();
        let mut rates = ie::find(ies, id::SUPP_RATES).unwrap_or(&[]).to_vec();
        rates.extend_from_slice(ie::find(ies, id::EXT_RATES).unwrap_or(&[]));
        Some(Bss {
            bssid: frames::addr(f, 3),
            ssid,
            channel,
            rssi,
            beacon_interval,
            capability,
            security: classify(capability & frames::CAP_PRIVACY != 0, rsn.as_ref(), wpa1),
            rsn_ie,
            rsn,
            rates,
            ht: ie::find(ies, id::HT_CAP).is_some(),
            vht: ie::find(ies, id::VHT_CAP).is_some(),
            wmm: ie::find_vendor(ies, ie::OUI_MS, 2).is_some(),
            ht_caps: ie::find(ies, id::HT_CAP).and_then(HtCaps::parse),
            ht_oper: ie::find(ies, id::HT_OP).and_then(HtOper::parse),
            vht_caps: ie::find(ies, id::VHT_CAP).and_then(VhtCaps::parse),
            vht_oper: ie::find(ies, id::VHT_OP).and_then(VhtOper::parse),
            rrm: ie::find(ies, ID_RM_ENABLED_CAPS).and_then(|b| b.first().copied()),
            coex_2040: ie::find(ies, ID_2040_COEX).and_then(|b| b.first().copied()),
        })
    }

    pub fn ssid_lossy(&self) -> String {
        String::from_utf8_lossy(&self.ssid).into_owned()
    }

    pub fn is_5ghz(&self) -> bool {
        self.channel > 14
    }

    /// Widest operating bandwidth (up to 80 MHz) the BSS uses that a 1x1
    /// 20/40/80 STA can follow. On 2.4 GHz, 40 MHz needs the AP to operate
    /// HT40 (secondary above/below in HT Operation, STA channel width "any")
    /// with the secondary inside channels 1-13, and nobody asking for 20 MHz
    /// (Forty MHz Intolerant in the AP's HT caps, or 40 MHz intolerant / 20 MHz
    /// BSS width request in its 20/40 BSS Coexistence element).
    pub fn op_width(&self) -> ChanWidth {
        if !self.is_5ghz() {
            return if self.ht40_2g_allowed() { ChanWidth::W40 } else { ChanWidth::W20 };
        }
        let p = self.channel;
        if self.vht_caps.is_some()
            && self.vht_oper.is_some_and(|v| v.width >= 1)
            && ChanWidth::W80.valid_for(p)
        {
            return ChanWidth::W80;
        }
        if let Some(h) = self.ht_oper
            && h.any_width
            && ChanWidth::W40.valid_for(p)
        {
            // 5 GHz 40 MHz pairs are fixed: the lower channel has secondary above.
            let lower = ChanWidth::W40.center(p) > p;
            if (lower && h.sec_offset == 1) || (!lower && h.sec_offset == 3) {
                return ChanWidth::W40;
            }
        }
        ChanWidth::W20
    }

    /// 2.4 GHz HT40 rules of [`op_width`](Self::op_width).
    fn ht40_2g_allowed(&self) -> bool {
        let Some(h) = self.ht_oper.filter(|h| self.ht && h.any_width) else { return false };
        let p = self.channel;
        let sec_ok = match h.sec_offset {
            1 => p + 4 <= 13,
            3 => (5..=13).contains(&p),
            _ => false,
        };
        let intolerant = self.ht_caps.is_some_and(|c| c.cap_info & HT_CAP_40_INTOLERANT != 0)
            || self.coex_2040.is_some_and(|c| c & 0x06 != 0);
        sec_ok && !intolerant
    }

    /// Center channel of the `w`-wide operating channel around the primary:
    /// 5 GHz uses the fixed blocks, 2.4 GHz 40 MHz follows the HT Operation
    /// secondary offset (primary +/- 2).
    pub fn center_for(&self, w: ChanWidth) -> u8 {
        if self.is_5ghz() {
            return w.center(self.channel);
        }
        match (w, self.ht_oper.map(|h| h.sec_offset)) {
            (ChanWidth::W40, Some(1)) => self.channel + 2,
            (ChanWidth::W40, Some(3)) => self.channel - 2,
            _ => self.channel,
        }
    }

    /// The AP supports 802.11k neighbor reports.
    pub fn neighbor_reports(&self) -> bool {
        self.rrm.is_some_and(|r| r & RRM_NEIGHBOR_REPORT != 0)
    }

    /// Can we join this BSS with WPA2-PSK + CCMP (no PMF)?
    pub fn wpa2_psk_usable(&self) -> bool {
        match (&self.rsn, self.security) {
            (Some(r), Security::Wpa2Psk | Security::Wpa2Wpa3Transition) => {
                r.has_akm(ie::AKM_PSK)
                    && r.pairwise.contains(&ie::CIPHER_CCMP)
                    && r.group == ie::CIPHER_CCMP
                    && !r.mfpr()
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Beacon captured from a hostapd WPA2-PSK AP on channel 6 (header +
    /// fixed fields + SSID, rates, DS, TIM, ERP, RSN, ext rates, HT cap/op,
    /// WMM param element).
    pub(crate) fn sample_beacon() -> Vec<u8> {
        let mut f = vec![
            0x80, 0x00, 0x00, 0x00, // FC, duration
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // DA
            0x02, 0x11, 0x22, 0x33, 0x44, 0x55, // SA
            0x02, 0x11, 0x22, 0x33, 0x44, 0x55, // BSSID
            0x30, 0x7c, // seq
            0x6b, 0x2a, 0x10, 0x05, 0x00, 0x00, 0x00, 0x00, // timestamp
            0x64, 0x00, // interval 100 TU
            0x11, 0x04, // ESS | privacy | short slot
        ];
        f.extend_from_slice(&[0x00, 0x08, b'r', b't', b'w', b'-', b't', b'e', b's', b't']);
        f.extend_from_slice(&[0x01, 0x08, 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24]);
        f.extend_from_slice(&[0x03, 0x01, 0x06]);
        f.extend_from_slice(&[0x05, 0x04, 0x00, 0x02, 0x00, 0x00]);
        f.extend_from_slice(&[0x2a, 0x01, 0x04]);
        f.extend_from_slice(&[
            0x30, 0x14, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04,
            0x01, 0x00, 0x00, 0x0f, 0xac, 0x02, 0x0c, 0x00,
        ]);
        f.extend_from_slice(&[0x32, 0x04, 0x30, 0x48, 0x60, 0x6c]);
        let mut ht = vec![0x2d, 0x1a, 0xef, 0x11, 0x1b, 0xff, 0xff];
        ht.resize(28, 0);
        f.extend_from_slice(&ht);
        let mut htop = vec![0x3d, 0x16, 0x06, 0x00, 0x00];
        htop.resize(24, 0);
        f.extend_from_slice(&htop);
        f.extend_from_slice(&[
            0xdd, 0x18, 0x00, 0x50, 0xf2, 0x02, 0x01, 0x01, 0x80, 0x00, 0x03, 0xa4, 0x00, 0x00,
            0x27, 0xa4, 0x00, 0x00, 0x42, 0x43, 0x5e, 0x00, 0x62, 0x32, 0x2f, 0x00,
        ]);
        f
    }

    #[test]
    fn parse_wpa2_beacon() {
        let b = Bss::from_frame(&sample_beacon(), -42, 7).unwrap();
        assert_eq!(b.bssid, [0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
        assert_eq!(b.ssid, b"rtw-test");
        assert_eq!(b.channel, 6); // DS param wins over rx channel
        assert_eq!(b.rssi, -42);
        assert_eq!(b.beacon_interval, 100);
        assert_eq!(b.security, Security::Wpa2Psk);
        assert!(b.ht && !b.vht && b.wmm);
        assert_eq!(b.rates.len(), 12);
        assert!(b.wpa2_psk_usable());
        assert_eq!(b.rsn_ie.as_ref().unwrap().len(), 22);
    }

    #[test]
    fn probe_resp_5ghz_no_ds_uses_ht_op() {
        let mut f = sample_beacon();
        f[0] = 0x50; // probe response
        // replace DS param (ch 6) with HT op primary channel 44 by removing DS
        let pos = f.windows(3).position(|w| w == [0x03, 0x01, 0x06]).unwrap();
        f.drain(pos..pos + 3);
        let ht = f.windows(3).position(|w| w == [0x3d, 0x16, 0x06]).unwrap();
        f[ht + 2] = 44;
        let b = Bss::from_frame(&f, -60, 40).unwrap();
        assert_eq!(b.channel, 44);
        assert!(b.is_5ghz());
    }

    #[test]
    fn widths_and_centers() {
        assert_eq!(ChanWidth::W80.center(157), 155);
        assert_eq!(ChanWidth::W80.center(149), 155);
        assert_eq!(ChanWidth::W80.center(36), 42);
        assert_eq!(ChanWidth::W80.center(112), 106);
        assert_eq!(ChanWidth::W80.center(132), 138);
        assert_eq!(ChanWidth::W40.center(157), 159);
        assert_eq!(ChanWidth::W40.center(153), 151);
        assert_eq!(ChanWidth::W40.center(40), 38);
        assert_eq!(ChanWidth::W80.center(165), 165);
        assert_eq!(ChanWidth::W40.center(6), 6);
        assert!(!ChanWidth::W80.valid_for(165));
        // 2.4 GHz beacon with 40 MHz HT op (secondary above, any width): HT40+.
        let mut f = sample_beacon();
        let ht = f.windows(3).position(|w| w == [0x3d, 0x16, 0x06]).unwrap();
        f[ht + 3] = 0x05;
        let b = Bss::from_frame(&f, -40, 6).unwrap();
        assert_eq!(b.ht_oper.unwrap().sec_offset, 1);
        assert_eq!(b.op_width(), ChanWidth::W40);
        assert_eq!(b.center_for(ChanWidth::W40), 8);
        assert_eq!(b.center_for(ChanWidth::W20), 6);
        // secondary below
        f[ht + 3] = 0x07;
        let b = Bss::from_frame(&f, -40, 6).unwrap();
        assert_eq!((b.op_width(), b.center_for(ChanWidth::W40)), (ChanWidth::W40, 4));
        // STA channel width 20 only: stay 20
        f[ht + 3] = 0x03;
        assert_eq!(Bss::from_frame(&f, -40, 6).unwrap().op_width(), ChanWidth::W20);
        // secondary outside 1-13 (ch 11 above): 20
        let mut g = f.clone();
        g[ht + 3] = 0x05;
        let ds = g.windows(3).position(|w| w == [0x03, 0x01, 0x06]).unwrap();
        g[ds + 2] = 11;
        g[ht + 2] = 11;
        assert_eq!(Bss::from_frame(&g, -40, 11).unwrap().op_width(), ChanWidth::W20);
        // 40 MHz intolerant AP (HT caps bit 14): 20
        let mut i = f.clone();
        i[ht + 3] = 0x05;
        let hc = i.windows(2).position(|w| w == [0x2d, 0x1a]).unwrap();
        i[hc + 3] |= 0x40;
        assert_eq!(Bss::from_frame(&i, -40, 6).unwrap().op_width(), ChanWidth::W20);
        // 20/40 coexistence element asking for 20 MHz: 20
        let mut c = f.clone();
        c[ht + 3] = 0x05;
        c.extend_from_slice(&[ID_2040_COEX, 1, 0x04]);
        assert_eq!(Bss::from_frame(&c, -40, 6).unwrap().op_width(), ChanWidth::W20);
    }

    #[test]
    fn rrm_and_neighbor_report() {
        let mut f = sample_beacon();
        assert!(!Bss::from_frame(&f, -40, 6).unwrap().neighbor_reports());
        f.extend_from_slice(&[ID_RM_ENABLED_CAPS, 5, 0x73, 0, 0, 0, 0]);
        assert!(Bss::from_frame(&f, -40, 6).unwrap().neighbor_reports());
        let mut body = vec![rm::CATEGORY, rm::NEIGHBOR_RESP, 9];
        for (mac, ch) in [([0x02, 0x00, 0x00, 0x00, 0x54, 0x0f], 157u8), ([0x02, 0x00, 0x00, 0x00, 0x2a, 0x5a], 36)] {
            body.extend_from_slice(&[ID_NEIGHBOR_REPORT, 16]);
            body.extend_from_slice(&mac);
            body.extend_from_slice(&[0x8f, 0x09, 0, 0, 125, ch, 9]);
            body.extend_from_slice(&[3, 1, 0]); // optional subelement
        }
        let (tok, n) = parse_neighbor_report(&body).unwrap();
        assert_eq!(tok, 9);
        assert_eq!(n.len(), 2);
        assert_eq!((n[0].channel, n[0].op_class, n[1].channel), (157, 125, 36));
        assert_eq!(n[1].bssid, [0x02, 0x00, 0x00, 0x00, 0x2a, 0x5a]);
        assert!(parse_neighbor_report(&[5, 4, 1]).is_none());
    }

    #[test]
    fn classify_variants() {
        assert_eq!(classify(false, None, false), Security::Open);
        assert_eq!(classify(true, None, false), Security::Wep);
        assert_eq!(classify(true, None, true), Security::Wpa1);
        let mut r = ie::parse_rsn(&ie::build_rsn_psk(ie::CIPHER_CCMP)[2..]).unwrap();
        r.akms = vec![ie::AKM_SAE];
        assert_eq!(classify(true, Some(&r), false), Security::Wpa3Sae);
        r.akms = vec![ie::AKM_PSK, ie::AKM_SAE];
        assert_eq!(classify(true, Some(&r), false), Security::Wpa2Wpa3Transition);
        r.akms = vec![ie::AKM_8021X];
        assert_eq!(classify(true, Some(&r), false), Security::Enterprise);
    }

    #[test]
    fn transition_mfpc_usable_mfpr_not() {
        let mut f = sample_beacon();
        let pos = f.windows(2).position(|w| w == [0x30, 0x14]).unwrap();
        // AKM list -> PSK + SAE, caps MFPC
        let rsn = [
            0x30, 0x18, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 2, 0, 0, 0x0f, 0xac, 2, 0,
            0x0f, 0xac, 8, 0x80, 0,
        ];
        f.splice(pos..pos + 22, rsn);
        let b = Bss::from_frame(&f, -50, 6).unwrap();
        assert_eq!(b.security, Security::Wpa2Wpa3Transition);
        assert!(b.wpa2_psk_usable());
        let mut f2 = f.clone();
        f2[pos + 24] = 0xc0; // MFPR + MFPC
        assert!(!Bss::from_frame(&f2, -50, 6).unwrap().wpa2_psk_usable());
    }

    #[test]
    fn rejects_non_beacons() {
        let mut f = sample_beacon();
        f[0] = 0x40;
        assert!(Bss::from_frame(&f, 0, 1).is_none());
        assert!(Bss::from_frame(&f[..30], 0, 1).is_none());
    }
}

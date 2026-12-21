//! Information element (IE) iteration and RSN / WPA IE parsing.

/// Element IDs used by this crate.
pub mod id {
    pub const SSID: u8 = 0;
    pub const SUPP_RATES: u8 = 1;
    pub const DS_PARAMS: u8 = 3;
    pub const POWER_CAP: u8 = 33;
    pub const SUPP_CHANNELS: u8 = 36;
    pub const HT_CAP: u8 = 45;
    pub const RSN: u8 = 48;
    pub const EXT_RATES: u8 = 50;
    pub const HT_OP: u8 = 61;
    pub const VHT_CAP: u8 = 191;
    pub const VHT_OP: u8 = 192;
    pub const VENDOR: u8 = 221;
}

/// Iterator over `(id, body)` pairs of a tagged-parameter buffer. Stops at the
/// first truncated element.
#[derive(Clone)]
pub struct IeIter<'a> {
    buf: &'a [u8],
}

pub fn iter(buf: &[u8]) -> IeIter<'_> {
    IeIter { buf }
}

impl<'a> Iterator for IeIter<'a> {
    type Item = (u8, &'a [u8]);
    fn next(&mut self) -> Option<Self::Item> {
        if self.buf.len() < 2 {
            return None;
        }
        let id = self.buf[0];
        let len = self.buf[1] as usize;
        if self.buf.len() < 2 + len {
            self.buf = &[];
            return None;
        }
        let body = &self.buf[2..2 + len];
        self.buf = &self.buf[2 + len..];
        Some((id, body))
    }
}

/// First element with `id`, returning its body.
pub fn find(ies: &[u8], want: u8) -> Option<&[u8]> {
    iter(ies).find(|(i, _)| *i == want).map(|(_, b)| b)
}

/// First element with `id`, returning the full element (id, len, body).
pub fn find_raw(ies: &[u8], want: u8) -> Option<&[u8]> {
    let mut off = 0;
    for (i, b) in iter(ies) {
        if i == want {
            return Some(&ies[off..off + 2 + b.len()]);
        }
        off += 2 + b.len();
    }
    None
}

/// Vendor-specific element matching `oui` + `vtype`; returns the body after OUI+type.
pub fn find_vendor(ies: &[u8], oui: [u8; 3], vtype: u8) -> Option<&[u8]> {
    iter(ies)
        .filter(|(i, b)| *i == id::VENDOR && b.len() >= 4 && b[..3] == oui && b[3] == vtype)
        .map(|(_, b)| &b[4..])
        .next()
}

pub const OUI_IEEE: [u8; 3] = [0x00, 0x0f, 0xac];
pub const OUI_MS: [u8; 3] = [0x00, 0x50, 0xf2];

pub type Suite = [u8; 4];
pub const CIPHER_TKIP: Suite = [0x00, 0x0f, 0xac, 2];
pub const CIPHER_CCMP: Suite = [0x00, 0x0f, 0xac, 4];
pub const CIPHER_BIP_CMAC: Suite = [0x00, 0x0f, 0xac, 6];
pub const AKM_8021X: Suite = [0x00, 0x0f, 0xac, 1];
pub const AKM_PSK: Suite = [0x00, 0x0f, 0xac, 2];
pub const AKM_FT_PSK: Suite = [0x00, 0x0f, 0xac, 4];
pub const AKM_PSK_SHA256: Suite = [0x00, 0x0f, 0xac, 6];
pub const AKM_SAE: Suite = [0x00, 0x0f, 0xac, 8];
pub const AKM_FT_SAE: Suite = [0x00, 0x0f, 0xac, 9];
pub const AKM_SAE_EXT: Suite = [0x00, 0x0f, 0xac, 24];

/// RSN capabilities bits.
pub const RSN_CAP_MFPR: u16 = 1 << 6;
pub const RSN_CAP_MFPC: u16 = 1 << 7;

/// Parsed RSN (or WPA1 vendor) element.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RsnInfo {
    pub version: u16,
    pub group: Suite,
    pub pairwise: Vec<Suite>,
    pub akms: Vec<Suite>,
    pub caps: u16,
    pub group_mgmt: Option<Suite>,
}

impl RsnInfo {
    pub fn mfpc(&self) -> bool {
        self.caps & RSN_CAP_MFPC != 0
    }
    pub fn mfpr(&self) -> bool {
        self.caps & RSN_CAP_MFPR != 0
    }
    pub fn has_akm(&self, akm: Suite) -> bool {
        self.akms.contains(&akm)
    }
}

fn suite_list(b: &[u8], off: &mut usize) -> Option<Vec<Suite>> {
    if b.len() < *off + 2 {
        return None;
    }
    let n = u16::from_le_bytes([b[*off], b[*off + 1]]) as usize;
    *off += 2;
    if b.len() < *off + 4 * n {
        return None;
    }
    let v = (0..n)
        .map(|i| b[*off + 4 * i..*off + 4 * i + 4].try_into().unwrap())
        .collect();
    *off += 4 * n;
    Some(v)
}

/// Parse an RSN element body (without id/len). Missing trailing fields take
/// the defaults from IEEE 802.11-2020 9.4.2.24.
pub fn parse_rsn(b: &[u8]) -> Option<RsnInfo> {
    if b.len() < 2 {
        return None;
    }
    let version = u16::from_le_bytes([b[0], b[1]]);
    if version != 1 {
        return None;
    }
    let mut r = RsnInfo {
        version,
        group: CIPHER_CCMP,
        pairwise: vec![CIPHER_CCMP],
        akms: vec![AKM_8021X],
        caps: 0,
        group_mgmt: None,
    };
    if b.len() < 6 {
        return Some(r);
    }
    r.group = b[2..6].try_into().unwrap();
    let mut off = 6;
    if b.len() == off {
        return Some(r);
    }
    r.pairwise = suite_list(b, &mut off)?;
    if b.len() == off {
        return Some(r);
    }
    r.akms = suite_list(b, &mut off)?;
    if b.len() >= off + 2 {
        r.caps = u16::from_le_bytes([b[off], b[off + 1]]);
        off += 2;
    }
    // PMKID list
    if b.len() >= off + 2 {
        let n = u16::from_le_bytes([b[off], b[off + 1]]) as usize;
        off += 2 + 16 * n;
    }
    if b.len() >= off + 4 {
        r.group_mgmt = Some(b[off..off + 4].try_into().unwrap());
    }
    Some(r)
}

/// Parse a WPA1 vendor element body (after OUI 00:50:F2 type 1).
pub fn parse_wpa1(b: &[u8]) -> Option<RsnInfo> {
    if b.len() < 6 || u16::from_le_bytes([b[0], b[1]]) != 1 {
        return None;
    }
    let mut off = 6;
    let pairwise = suite_list(b, &mut off).unwrap_or_default();
    let akms = suite_list(b, &mut off).unwrap_or_default();
    Some(RsnInfo {
        version: 1,
        group: b[2..6].try_into().unwrap(),
        pairwise,
        akms,
        caps: 0,
        group_mgmt: None,
    })
}

/// RSN element we advertise for WPA2-PSK with CCMP pairwise and the AP's
/// group cipher. No MFPC/MFPR (no 802.11w support yet).
pub fn build_rsn_psk(group: Suite) -> Vec<u8> {
    let mut v = vec![id::RSN, 20, 1, 0];
    v.extend_from_slice(&group);
    v.extend_from_slice(&[1, 0]);
    v.extend_from_slice(&CIPHER_CCMP);
    v.extend_from_slice(&[1, 0]);
    v.extend_from_slice(&AKM_PSK);
    v.extend_from_slice(&[0, 0]); // RSN capabilities
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iter_stops_on_truncation() {
        let b = [0, 3, b'a', b'b', b'c', 1, 2, 0x82, 0x84, 3, 5, 1];
        let v: Vec<_> = iter(&b).collect();
        assert_eq!(v.len(), 2);
        assert_eq!(v[0], (0, &b"abc"[..]));
        assert_eq!(find(&b, 1), Some(&[0x82, 0x84][..]));
        assert_eq!(find_raw(&b, 1), Some(&[1, 2, 0x82, 0x84][..]));
        assert_eq!(find(&b, 3), None);
    }

    #[test]
    fn rsn_roundtrip_and_transition() {
        let ie = build_rsn_psk(CIPHER_CCMP);
        let r = parse_rsn(&ie[2..]).unwrap();
        assert_eq!(r.pairwise, vec![CIPHER_CCMP]);
        assert_eq!(r.akms, vec![AKM_PSK]);
        assert!(!r.mfpc());
        // WPA2/WPA3 transition with MFPC, BIP group mgmt cipher.
        let body = [
            1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 2, 0, 0, 0x0f, 0xac, 2, 0, 0x0f,
            0xac, 8, 0x80, 0, 0, 0, 0, 0x0f, 0xac, 6,
        ];
        let r = parse_rsn(&body).unwrap();
        assert!(r.has_akm(AKM_PSK) && r.has_akm(AKM_SAE));
        assert!(r.mfpc() && !r.mfpr());
        assert_eq!(r.group_mgmt, Some(CIPHER_BIP_CMAC));
    }

    #[test]
    fn rsn_bad_version() {
        assert!(parse_rsn(&[2, 0]).is_none());
        assert!(parse_rsn(&[1, 0, 0, 0x0f, 0xac, 4, 5, 0]).is_none());
    }
}

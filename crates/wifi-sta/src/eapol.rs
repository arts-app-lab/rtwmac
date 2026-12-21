//! EAPOL-Key frames (IEEE 802.11 12.7.2), KDE parsing, and the WPA2-PSK
//! supplicant for the 4-way and group-key handshakes.

use crate::MacAddr;
use crate::crypto::{self, Ptk};
use crate::ie::{self, id};

pub const ETHERTYPE_EAPOL: u16 = 0x888e;
pub const EAPOL_TYPE_KEY: u8 = 3;
pub const DESC_TYPE_RSN: u8 = 2;
/// Fixed EAPOL header (4) + key descriptor up to key data length (95).
pub const KEY_HDR_LEN: usize = 99;
const MIC_OFF: usize = 81;

pub mod key_info {
    pub const VER_MASK: u16 = 0x0007;
    /// HMAC-SHA1-128 MIC, AES key wrap.
    pub const VER_AES_HMAC_SHA1: u16 = 2;
    pub const PAIRWISE: u16 = 1 << 3;
    pub const INSTALL: u16 = 1 << 6;
    pub const ACK: u16 = 1 << 7;
    pub const MIC: u16 = 1 << 8;
    pub const SECURE: u16 = 1 << 9;
    pub const ERROR: u16 = 1 << 10;
    pub const REQUEST: u16 = 1 << 11;
    pub const ENC_KEY_DATA: u16 = 1 << 12;
}

/// Parsed EAPOL-Key frame (borrowing the key data).
#[derive(Debug, Clone)]
pub struct EapolKey<'a> {
    pub version: u8,
    pub key_info: u16,
    pub key_len: u16,
    pub replay: u64,
    pub nonce: [u8; 32],
    pub rsc: [u8; 8],
    pub mic: [u8; 16],
    pub key_data: &'a [u8],
}

/// Parse an EAPOL frame (starting at the EAPOL version byte).
pub fn parse(e: &[u8]) -> Option<EapolKey<'_>> {
    if e.len() < KEY_HDR_LEN || e[1] != EAPOL_TYPE_KEY || e[4] != DESC_TYPE_RSN {
        return None;
    }
    let body_len = u16::from_be_bytes([e[2], e[3]]) as usize;
    if e.len() < 4 + body_len || body_len < KEY_HDR_LEN - 4 {
        return None;
    }
    let kd_len = u16::from_be_bytes([e[97], e[98]]) as usize;
    if KEY_HDR_LEN + kd_len > 4 + body_len {
        return None;
    }
    Some(EapolKey {
        version: e[0],
        key_info: u16::from_be_bytes([e[5], e[6]]),
        key_len: u16::from_be_bytes([e[7], e[8]]),
        replay: u64::from_be_bytes(e[9..17].try_into().unwrap()),
        nonce: e[17..49].try_into().unwrap(),
        rsc: e[65..73].try_into().unwrap(),
        mic: e[MIC_OFF..MIC_OFF + 16].try_into().unwrap(),
        key_data: &e[KEY_HDR_LEN..KEY_HDR_LEN + kd_len],
    })
}

/// Build an EAPOL-Key frame (version 1 header), computing the MIC with `kck`
/// when given.
#[allow(clippy::too_many_arguments)]
pub fn build(key_info: u16, key_len: u16, replay: u64, nonce: &[u8; 32], rsc: &[u8; 8], key_data: &[u8], kck: Option<&[u8; 16]>) -> Vec<u8> {
    let body_len = KEY_HDR_LEN - 4 + key_data.len();
    let mut e = Vec::with_capacity(4 + body_len);
    e.extend_from_slice(&[1, EAPOL_TYPE_KEY]);
    e.extend_from_slice(&(body_len as u16).to_be_bytes());
    e.push(DESC_TYPE_RSN);
    e.extend_from_slice(&key_info.to_be_bytes());
    e.extend_from_slice(&key_len.to_be_bytes());
    e.extend_from_slice(&replay.to_be_bytes());
    e.extend_from_slice(nonce);
    e.extend_from_slice(&[0u8; 16]); // IV
    e.extend_from_slice(rsc);
    e.extend_from_slice(&[0u8; 8]); // reserved
    e.extend_from_slice(&[0u8; 16]); // MIC
    e.extend_from_slice(&(key_data.len() as u16).to_be_bytes());
    e.extend_from_slice(key_data);
    if let Some(kck) = kck {
        let mic = crypto::eapol_mic(kck, &e);
        e[MIC_OFF..MIC_OFF + 16].copy_from_slice(&mic);
    }
    e
}

/// Verify the MIC of a received EAPOL-Key frame.
pub fn verify_mic(kck: &[u8; 16], e: &[u8]) -> bool {
    if e.len() < KEY_HDR_LEN {
        return false;
    }
    let body_len = u16::from_be_bytes([e[2], e[3]]) as usize;
    let e = &e[..(4 + body_len).min(e.len())];
    let mut tmp = e.to_vec();
    tmp[MIC_OFF..MIC_OFF + 16].fill(0);
    crypto::ct_eq(&crypto::eapol_mic(kck, &tmp), &e[MIC_OFF..MIC_OFF + 16])
}

/// Items found in (decrypted) key data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyDataItem<'a> {
    /// A full element (e.g. RSN IE), including id and length.
    Ie(&'a [u8]),
    Gtk { key_id: u8, tx: bool, key: &'a [u8] },
    /// Other KDE: (type, data).
    Kde(u8, &'a [u8]),
}

/// Parse key data: elements and KDEs; stops at padding (0xdd followed by
/// zeros / a truncated element).
pub fn parse_key_data(d: &[u8]) -> Vec<KeyDataItem<'_>> {
    let mut v = Vec::new();
    let mut off = 0;
    while off + 2 <= d.len() {
        let t = d[off];
        let l = d[off + 1] as usize;
        if t == id::VENDOR && l == 0 {
            break; // padding
        }
        if off + 2 + l > d.len() {
            break;
        }
        let body = &d[off + 2..off + 2 + l];
        if t == id::VENDOR && l >= 4 && body[..3] == ie::OUI_IEEE {
            let kt = body[3];
            let kd = &body[4..];
            if kt == 1 && kd.len() >= 2 {
                v.push(KeyDataItem::Gtk { key_id: kd[0] & 3, tx: kd[0] & 4 != 0, key: &kd[2..] });
            } else {
                v.push(KeyDataItem::Kde(kt, kd));
            }
        } else {
            v.push(KeyDataItem::Ie(&d[off..off + 2 + l]));
        }
        off += 2 + l;
    }
    v
}

/// Build a GTK KDE (used by the test AP and tests).
pub fn gtk_kde(key_id: u8, tx: bool, gtk: &[u8]) -> Vec<u8> {
    let mut v = vec![id::VENDOR, (6 + gtk.len()) as u8, 0x00, 0x0f, 0xac, 1, key_id & 3 | if tx { 4 } else { 0 }, 0];
    v.extend_from_slice(gtk);
    v
}

/// Pad key data for AES key wrap: 0xdd then zeros to a multiple of 8, min 16.
pub fn pad_key_data(d: &mut Vec<u8>) {
    if !d.len().is_multiple_of(8) || d.len() < 16 {
        d.push(0xdd);
        while !d.len().is_multiple_of(8) || d.len() < 16 {
            d.push(0);
        }
    }
}

/// Events produced by the supplicant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SuppEvent {
    /// Send this EAPOL frame to the AP (ethertype 0x888e).
    Send(Vec<u8>),
    /// Install the pairwise TK (after the preceding Send has been queued).
    InstallPtk([u8; 16]),
    /// Install a group key with its RX sequence counter (little-endian PN).
    InstallGtk { key_id: u8, key: [u8; 16], rsc: [u8; 8] },
    /// 4-way handshake done; port open.
    Complete,
    /// Fatal error; caller should deauthenticate with this reason code.
    Fail(u16),
}

/// WPA2-PSK supplicant (key descriptor version 2, CCMP).
///
/// 802.11w (PMF) would hook in here: IGTK KDE (type 9) from msg3 / group msg1
/// and BIP-CMAC for robust management frames; currently IGTK KDEs are ignored
/// because we never advertise MFPC.
#[derive(Debug, Clone)]
pub struct Supplicant {
    pmk: [u8; 32],
    aa: MacAddr,
    spa: MacAddr,
    own_rsn_ie: Vec<u8>,
    ap_rsn_ie: Option<Vec<u8>>,
    snonce: [u8; 32],
    anonce: Option<[u8; 32]>,
    tptk: Option<Ptk>,
    ptk: Option<Ptk>,
    installed_tk: Option<[u8; 16]>,
    last_replay: Option<u64>,
    complete: bool,
}

impl Supplicant {
    pub fn new(pmk: [u8; 32], aa: MacAddr, spa: MacAddr, own_rsn_ie: Vec<u8>, ap_rsn_ie: Option<Vec<u8>>, snonce: [u8; 32]) -> Self {
        Supplicant {
            pmk,
            aa,
            spa,
            own_rsn_ie,
            ap_rsn_ie,
            snonce,
            anonce: None,
            tptk: None,
            ptk: None,
            installed_tk: None,
            last_replay: None,
            complete: false,
        }
    }

    pub fn is_complete(&self) -> bool {
        self.complete
    }

    /// Use a fresh SNonce for the next msg1 (PTK rekey).
    pub fn set_snonce(&mut self, snonce: [u8; 32]) {
        self.snonce = snonce;
    }

    fn replay_ok(&self, r: u64) -> bool {
        self.last_replay.is_none_or(|l| r > l)
    }

    /// Process an EAPOL frame from the AP.
    pub fn on_eapol(&mut self, e: &[u8]) -> Vec<SuppEvent> {
        let Some(k) = parse(e) else { return vec![] };
        let ki = k.key_info;
        if ki & key_info::VER_MASK != key_info::VER_AES_HMAC_SHA1 || ki & key_info::ACK == 0 || ki & key_info::REQUEST != 0 {
            return vec![];
        }
        if !self.replay_ok(k.replay) {
            return vec![];
        }
        if ki & key_info::PAIRWISE != 0 {
            if ki & key_info::MIC == 0 {
                self.msg1(&k)
            } else {
                self.msg3(e, &k)
            }
        } else if ki & key_info::MIC != 0 {
            self.group1(e, &k)
        } else {
            vec![]
        }
    }

    fn msg1(&mut self, k: &EapolKey) -> Vec<SuppEvent> {
        // A PMKID KDE may be present; ignored (no PMKSA caching).
        let tptk = crypto::derive_ptk(&self.pmk, &self.aa, &self.spa, &k.nonce, &self.snonce);
        let msg2 = build(
            key_info::VER_AES_HMAC_SHA1 | key_info::PAIRWISE | key_info::MIC,
            0,
            k.replay,
            &self.snonce,
            &[0; 8],
            &self.own_rsn_ie,
            Some(&tptk.kck),
        );
        self.anonce = Some(k.nonce);
        self.tptk = Some(tptk);
        vec![SuppEvent::Send(msg2)]
    }

    fn msg3(&mut self, e: &[u8], k: &EapolKey) -> Vec<SuppEvent> {
        let need = key_info::INSTALL | key_info::SECURE | key_info::ENC_KEY_DATA;
        if k.key_info & need != need {
            return vec![];
        }
        let Some(tptk) = self.tptk.clone() else { return vec![] };
        if self.anonce != Some(k.nonce) {
            return vec![];
        }
        if !verify_mic(&tptk.kck, e) {
            return vec![];
        }
        self.last_replay = Some(k.replay);
        let Some(kd) = crypto::aes_unwrap(&tptk.kek, k.key_data) else {
            return vec![SuppEvent::Fail(crate::frames::reason::UNSPECIFIED)];
        };
        let items = parse_key_data(&kd);
        let rsn_in_msg3 = items.iter().find_map(|i| match i {
            KeyDataItem::Ie(b) if b[0] == id::RSN => Some(*b),
            _ => None,
        });
        if let (Some(ap), Some(m3)) = (&self.ap_rsn_ie, rsn_in_msg3)
            && ap.as_slice() != m3
        {
            return vec![SuppEvent::Fail(crate::frames::reason::IE_IN_4WAY_DIFFERS)];
        }
        let gtk = items.iter().find_map(|i| match i {
            KeyDataItem::Gtk { key_id, key, .. } if key.len() == 16 => Some((*key_id, <[u8; 16]>::try_from(*key).unwrap())),
            _ => None,
        });
        let msg4 = build(
            key_info::VER_AES_HMAC_SHA1 | key_info::PAIRWISE | key_info::MIC | key_info::SECURE,
            0,
            k.replay,
            &[0; 32],
            &[0; 8],
            &[],
            Some(&tptk.kck),
        );
        let mut ev = vec![SuppEvent::Send(msg4)];
        // Key reinstallation protection: never reinstall the same TK.
        if self.installed_tk != Some(tptk.tk) {
            ev.push(SuppEvent::InstallPtk(tptk.tk));
            self.installed_tk = Some(tptk.tk);
        }
        if let Some((key_id, key)) = gtk {
            ev.push(SuppEvent::InstallGtk { key_id, key, rsc: k.rsc });
        }
        self.ptk = Some(tptk);
        if !self.complete {
            self.complete = true;
            ev.push(SuppEvent::Complete);
        }
        ev
    }

    fn group1(&mut self, e: &[u8], k: &EapolKey) -> Vec<SuppEvent> {
        let Some(ptk) = self.ptk.clone() else { return vec![] };
        if k.key_info & key_info::SECURE == 0 || k.key_info & key_info::ENC_KEY_DATA == 0 {
            return vec![];
        }
        if !verify_mic(&ptk.kck, e) {
            return vec![];
        }
        self.last_replay = Some(k.replay);
        let Some(kd) = crypto::aes_unwrap(&ptk.kek, k.key_data) else { return vec![] };
        let gtk = parse_key_data(&kd).into_iter().find_map(|i| match i {
            KeyDataItem::Gtk { key_id, key, .. } if key.len() == 16 => Some((key_id, <[u8; 16]>::try_from(key).unwrap())),
            _ => None,
        });
        let Some((key_id, key)) = gtk else { return vec![] };
        let reply = build(
            key_info::VER_AES_HMAC_SHA1 | key_info::MIC | key_info::SECURE,
            0,
            k.replay,
            &[0; 32],
            &[0; 8],
            &[],
            Some(&ptk.kck),
        );
        vec![SuppEvent::Send(reply), SuppEvent::InstallGtk { key_id, key, rsc: k.rsc }]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_parse_roundtrip() {
        let kck = [5u8; 16];
        let e = build(0x010a, 16, 7, &[9; 32], &[1; 8], b"abc", Some(&kck));
        let k = parse(&e).unwrap();
        assert_eq!(k.key_info, 0x010a);
        assert_eq!(k.key_len, 16);
        assert_eq!(k.replay, 7);
        assert_eq!(k.nonce, [9; 32]);
        assert_eq!(k.rsc, [1; 8]);
        assert_eq!(k.key_data, b"abc");
        assert!(verify_mic(&kck, &e));
        let mut bad = e.clone();
        bad[20] ^= 1;
        assert!(!verify_mic(&kck, &bad));
        assert!(parse(&e[..50]).is_none());
    }

    #[test]
    fn key_data_items() {
        let mut d = ie::build_rsn_psk(ie::CIPHER_CCMP);
        d.extend(gtk_kde(1, true, &[0xaa; 16]));
        pad_key_data(&mut d);
        assert_eq!(d.len() % 8, 0);
        let items = parse_key_data(&d);
        assert_eq!(items.len(), 2);
        assert!(matches!(items[0], KeyDataItem::Ie(b) if b[0] == 48));
        assert_eq!(items[1], KeyDataItem::Gtk { key_id: 1, tx: true, key: &[0xaa; 16] });
    }

    #[test]
    fn padding_rules() {
        let mut d = vec![1u8; 16];
        pad_key_data(&mut d);
        assert_eq!(d.len(), 16);
        let mut d = vec![1u8; 3];
        pad_key_data(&mut d);
        assert_eq!(d.len(), 16);
        assert_eq!(d[3], 0xdd);
    }
}

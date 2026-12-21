//! WPA2-PSK authenticator: the AP side of the 4-way handshake (msg1/msg3
//! out, msg2/msg4 in) for one client, with retransmissions.

use std::time::{Duration, Instant};

use crate::MacAddr;
use crate::crypto::{self, Ptk};
use crate::eapol::{self, key_info as ki, KeyDataItem};
use crate::frames::reason;
use crate::ie::id;

/// Current group key, carried in msg3.
#[derive(Clone, Copy)]
pub struct GtkInfo {
    pub key_id: u8,
    pub key: [u8; 16],
    /// Last PN used with this key (little-endian, 6 significant bytes).
    pub rsc: [u8; 8],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthEvent {
    /// Send this EAPOL frame to the client (plaintext until the PTK is in).
    Send(Vec<u8>),
    /// Install the pairwise TK (after msg4 arrived).
    InstallPtk([u8; 16]),
    /// Handshake done; port open.
    Complete,
    /// Give up; deauthenticate with this reason.
    Fail(u16),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Idle,
    Msg1,
    Msg3,
    Done,
    Failed,
}

pub struct Authenticator {
    pmk: [u8; 32],
    aa: MacAddr,
    spa: MacAddr,
    own_rsn_ie: Vec<u8>,
    client_rsn_ie: Vec<u8>,
    anonce: [u8; 32],
    replay: u64,
    /// First replay counter used in the current stage: replies to any
    /// retransmission of the current message are accepted.
    stage_replay: u64,
    stage: Stage,
    ptk: Option<Ptk>,
    tries: u8,
    until: Instant,
    timeout: Duration,
    max_tries: u8,
}

impl Authenticator {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        pmk: [u8; 32],
        aa: MacAddr,
        spa: MacAddr,
        own_rsn_ie: Vec<u8>,
        client_rsn_ie: Vec<u8>,
        anonce: [u8; 32],
        timeout: Duration,
        max_tries: u8,
        now: Instant,
    ) -> Self {
        Authenticator {
            pmk,
            aa,
            spa,
            own_rsn_ie,
            client_rsn_ie,
            anonce,
            replay: 0,
            stage_replay: 1,
            stage: Stage::Idle,
            ptk: None,
            tries: 0,
            until: now,
            timeout,
            max_tries: max_tries.max(1),
        }
    }

    pub fn is_complete(&self) -> bool {
        self.stage == Stage::Done
    }

    /// Next retransmission / failure deadline while the handshake runs.
    pub fn deadline(&self) -> Option<Instant> {
        matches!(self.stage, Stage::Msg1 | Stage::Msg3).then_some(self.until)
    }

    /// Send msg1.
    pub fn start(&mut self, now: Instant) -> Vec<AuthEvent> {
        self.tries = 0;
        self.stage = Stage::Msg1;
        self.stage_replay = self.replay + 1;
        self.ptk = None;
        vec![self.send_msg1(now)]
    }

    fn send_msg1(&mut self, now: Instant) -> AuthEvent {
        self.replay += 1;
        self.tries += 1;
        self.until = now + self.timeout;
        AuthEvent::Send(eapol::build(ki::VER_AES_HMAC_SHA1 | ki::PAIRWISE | ki::ACK, 16, self.replay, &self.anonce, &[0; 8], &[], None))
    }

    fn send_msg3(&mut self, now: Instant, gtk: &GtkInfo) -> AuthEvent {
        let ptk = self.ptk.clone().expect("ptk before msg3");
        self.replay += 1;
        self.tries += 1;
        self.until = now + self.timeout;
        let mut kd = self.own_rsn_ie.clone();
        kd.extend(eapol::gtk_kde(gtk.key_id, true, &gtk.key));
        eapol::pad_key_data(&mut kd);
        let wrapped = crypto::aes_wrap(&ptk.kek, &kd).expect("key data padded to 8");
        AuthEvent::Send(eapol::build(
            ki::VER_AES_HMAC_SHA1 | ki::PAIRWISE | ki::ACK | ki::MIC | ki::INSTALL | ki::SECURE | ki::ENC_KEY_DATA,
            16,
            self.replay,
            &self.anonce,
            &gtk.rsc,
            &wrapped,
            Some(&ptk.kck),
        ))
    }

    /// Retransmit or give up.
    pub fn tick(&mut self, now: Instant, gtk: &GtkInfo) -> Vec<AuthEvent> {
        if !matches!(self.stage, Stage::Msg1 | Stage::Msg3) || now < self.until {
            return vec![];
        }
        if self.tries >= self.max_tries {
            self.stage = Stage::Failed;
            return vec![AuthEvent::Fail(reason::FOURWAY_TIMEOUT)];
        }
        match self.stage {
            Stage::Msg1 => vec![self.send_msg1(now)],
            _ => vec![self.send_msg3(now, gtk)],
        }
    }

    /// EAPOL frame from the client.
    pub fn on_eapol(&mut self, e: &[u8], now: Instant, gtk: &GtkInfo) -> Vec<AuthEvent> {
        let Some(k) = eapol::parse(e) else { return vec![] };
        let info = k.key_info;
        if info & ki::VER_MASK != ki::VER_AES_HMAC_SHA1
            || info & (ki::ACK | ki::REQUEST) != 0
            || info & (ki::PAIRWISE | ki::MIC) != (ki::PAIRWISE | ki::MIC)
            || k.replay < self.stage_replay
            || k.replay > self.replay
        {
            return vec![];
        }
        match self.stage {
            Stage::Msg1 if info & ki::SECURE == 0 => {
                let ptk = crypto::derive_ptk(&self.pmk, &self.aa, &self.spa, &self.anonce, &k.nonce);
                if !eapol::verify_mic(&ptk.kck, e) {
                    return vec![]; // wrong passphrase (or garbage): keep retrying, then time out
                }
                let rsn = eapol::parse_key_data(k.key_data).into_iter().find_map(|i| match i {
                    KeyDataItem::Ie(b) if b[0] == id::RSN => Some(b),
                    _ => None,
                });
                if rsn != Some(self.client_rsn_ie.as_slice()) {
                    self.stage = Stage::Failed;
                    return vec![AuthEvent::Fail(reason::IE_IN_4WAY_DIFFERS)];
                }
                self.ptk = Some(ptk);
                self.stage = Stage::Msg3;
                self.stage_replay = self.replay + 1;
                self.tries = 0;
                vec![self.send_msg3(now, gtk)]
            }
            Stage::Msg3 if info & ki::SECURE != 0 => {
                let ptk = self.ptk.clone().unwrap();
                if !eapol::verify_mic(&ptk.kck, e) {
                    return vec![];
                }
                self.stage = Stage::Done;
                vec![AuthEvent::InstallPtk(ptk.tk), AuthEvent::Complete]
            }
            _ => vec![],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eapol::{SuppEvent, Supplicant};
    use crate::ie;

    #[test]
    fn handshake_against_supplicant() {
        let t0 = Instant::now();
        let aa = [2, 0, 0, 0, 0, 1];
        let spa = [2, 0, 0, 0, 0, 2];
        let pmk = crypto::pmk_from_passphrase(b"password123", b"net");
        let rsn = ie::build_rsn_psk(ie::CIPHER_CCMP);
        let gtk = GtkInfo { key_id: 1, key: [9; 16], rsc: [3, 0, 0, 0, 0, 0, 0, 0] };
        let mut a = Authenticator::new(pmk, aa, spa, rsn.clone(), rsn.clone(), [7; 32], Duration::from_secs(1), 3, t0);
        let mut s = Supplicant::new(pmk, aa, spa, rsn.clone(), Some(rsn.clone()), [8; 32]);
        let AuthEvent::Send(m1) = a.start(t0).remove(0) else { panic!() };
        // msg1 retransmitted once (new replay counter) before the client answers
        let AuthEvent::Send(m1b) = a.tick(t0 + Duration::from_secs(1), &gtk).remove(0) else { panic!() };
        assert_ne!(m1, m1b);
        let ev = s.on_eapol(&m1b);
        let SuppEvent::Send(m2) = &ev[0] else { panic!() };
        let ev = a.on_eapol(m2, t0, &gtk);
        let AuthEvent::Send(m3) = &ev[0] else { panic!("{ev:?}") };
        let ev = s.on_eapol(m3);
        let SuppEvent::Send(m4) = &ev[0] else { panic!() };
        let tk = ev.iter().find_map(|e| if let SuppEvent::InstallPtk(t) = e { Some(*t) } else { None }).unwrap();
        assert!(ev.contains(&SuppEvent::InstallGtk { key_id: 1, key: [9; 16], rsc: gtk.rsc }));
        assert!(ev.contains(&SuppEvent::Complete));
        let ev = a.on_eapol(m4, t0, &gtk);
        assert_eq!(ev, vec![AuthEvent::InstallPtk(tk), AuthEvent::Complete]);
        assert!(a.is_complete());
    }

    #[test]
    fn wrong_psk_times_out_and_rsn_mismatch_fails() {
        let t0 = Instant::now();
        let aa = [2, 0, 0, 0, 0, 1];
        let spa = [2, 0, 0, 0, 0, 2];
        let rsn = ie::build_rsn_psk(ie::CIPHER_CCMP);
        let gtk = GtkInfo { key_id: 1, key: [9; 16], rsc: [0; 8] };
        let pmk = crypto::pmk_from_passphrase(b"right-pass", b"net");
        let bad = crypto::pmk_from_passphrase(b"wrong-pass", b"net");
        let mut a = Authenticator::new(pmk, aa, spa, rsn.clone(), rsn.clone(), [7; 32], Duration::from_secs(1), 2, t0);
        let mut s = Supplicant::new(bad, aa, spa, rsn.clone(), Some(rsn.clone()), [8; 32]);
        let AuthEvent::Send(m1) = a.start(t0).remove(0) else { panic!() };
        let SuppEvent::Send(m2) = s.on_eapol(&m1).remove(0) else { panic!() };
        assert!(a.on_eapol(&m2, t0, &gtk).is_empty());
        assert_eq!(a.tick(t0 + Duration::from_secs(1), &gtk).len(), 1);
        assert_eq!(a.tick(t0 + Duration::from_secs(2), &gtk), vec![AuthEvent::Fail(reason::FOURWAY_TIMEOUT)]);

        // RSN IE in msg2 differs from the one in the association request.
        let mut other = rsn.clone();
        let n = other.len();
        other[n - 2] = 0x80;
        let mut a = Authenticator::new(pmk, aa, spa, rsn.clone(), other, [7; 32], Duration::from_secs(1), 2, t0);
        let mut s = Supplicant::new(pmk, aa, spa, rsn.clone(), Some(rsn), [8; 32]);
        let AuthEvent::Send(m1) = a.start(t0).remove(0) else { panic!() };
        let SuppEvent::Send(m2) = s.on_eapol(&m1).remove(0) else { panic!() };
        assert_eq!(a.on_eapol(&m2, t0, &gtk), vec![AuthEvent::Fail(reason::IE_IN_4WAY_DIFFERS)]);
    }
}

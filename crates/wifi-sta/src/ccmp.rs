//! CCMP (AES-128-CCM, 8-byte MIC) for 802.11 data frames, in place.
//!
//! Key schedules are computed once when a key is installed ([`CcmpKey::new`]);
//! the per-packet path does no heap allocation as long as the frame `Vec`
//! has 16 bytes of spare capacity on encrypt.

use aes::Aes128;
use ccm::{Ccm, KeyInit, AeadInOut, consts::{U13, U8}};

use crate::frames::{self, flags, TYPE_DATA, TYPE_MGMT};

pub type Aes128Ccm8 = Ccm<Aes128, U8, U13>;

pub const CCMP_HDR_LEN: usize = 8;
pub const CCMP_MIC_LEN: usize = 8;
/// Extra bytes CCMP adds to a frame.
pub const CCMP_OVERHEAD: usize = CCMP_HDR_LEN + CCMP_MIC_LEN;
const PN_MAX: u64 = (1 << 48) - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CcmpError {
    Malformed,
    NotProtected,
    WrongKeyId,
    Mic,
    Replay,
    PnExhausted,
}

/// Construct AAD and nonce for a frame whose MAC header is `f[..hdr_len]`.
/// Returns (aad buffer, aad length, nonce).
fn aad_nonce(f: &[u8], hdr_len: usize, pn: u64) -> ([u8; 32], usize, [u8; 13]) {
    let mut aad = [0u8; 32];
    let data = frames::frame_type(f) == TYPE_DATA;
    let qos = frames::is_qos_data(f);
    // FC: data frames mask subtype bits 4-6 (keep QoS bit 7).
    aad[0] = if data { f[0] & 0x8f } else { f[0] };
    // Mask Retry, PwrMgt, MoreData; set Protected; Order masked in QoS data.
    let mut b1 = (f[1] & !(flags::RETRY | flags::PWR_MGT | flags::MORE_DATA)) | flags::PROTECTED;
    if qos {
        b1 &= !flags::ORDER;
    }
    aad[1] = b1;
    aad[2..20].copy_from_slice(&f[4..22]); // A1 A2 A3
    aad[20] = f[22] & 0x0f; // fragment number only
    aad[21] = 0;
    let mut n = 22;
    let a4 = data && f[1] & (flags::TO_DS | flags::FROM_DS) == (flags::TO_DS | flags::FROM_DS);
    if a4 {
        aad[n..n + 6].copy_from_slice(&f[24..30]);
        n += 6;
    }
    let mut prio = 0u8;
    if qos {
        let qc = if a4 { 30 } else { 24 };
        prio = f[qc] & 0x0f;
        aad[n] = prio;
        aad[n + 1] = 0;
        n += 2;
    }
    debug_assert!(n <= hdr_len);
    let mut nonce = [0u8; 13];
    nonce[0] = prio | if frames::frame_type(f) == TYPE_MGMT { 0x10 } else { 0 };
    nonce[1..7].copy_from_slice(&f[10..16]); // A2
    nonce[7..13].copy_from_slice(&pn.to_be_bytes()[2..8]);
    (aad, n, nonce)
}

/// Encrypt `frame` (MAC header + plaintext body) in place with an explicit PN.
/// Inserts the CCMP header, appends the MIC and sets the Protected bit.
pub fn encrypt_with_pn(cipher: &Aes128Ccm8, frame: &mut Vec<u8>, key_id: u8, pn: u64) -> Result<(), CcmpError> {
    let h = frames::hdr_len(frame).ok_or(CcmpError::Malformed)?;
    frame[1] |= flags::PROTECTED;
    let p = pn.to_le_bytes();
    let hdr = [p[0], p[1], 0, 0x20 | (key_id << 6), p[2], p[3], p[4], p[5]];
    let body_len = frame.len() - h;
    frame.reserve(CCMP_OVERHEAD);
    frame.resize(frame.len() + CCMP_HDR_LEN, 0);
    frame.copy_within(h..h + body_len, h + CCMP_HDR_LEN);
    frame[h..h + CCMP_HDR_LEN].copy_from_slice(&hdr);
    let (aad, aad_len, nonce) = aad_nonce(frame, h, pn);
    let body = &mut frame[h + CCMP_HDR_LEN..];
    let tag = cipher
        .encrypt_inout_detached(&nonce.into(), &aad[..aad_len], body.into())
        .map_err(|_| CcmpError::Malformed)?;
    frame.extend_from_slice(&tag);
    Ok(())
}

/// Read PN and key id from a protected frame's CCMP header.
pub fn read_pn(frame: &[u8]) -> Result<(u64, u8), CcmpError> {
    let h = frames::hdr_len(frame).ok_or(CcmpError::Malformed)?;
    if frame.len() < h + CCMP_OVERHEAD {
        return Err(CcmpError::Malformed);
    }
    let c = &frame[h..h + 8];
    if c[3] & 0x20 == 0 {
        return Err(CcmpError::Malformed);
    }
    let pn = u64::from_le_bytes([c[0], c[1], c[4], c[5], c[6], c[7], 0, 0]);
    Ok((pn, c[3] >> 6))
}

/// Decrypt in place without replay checking; on success the frame is the
/// plaintext MAC header + body with the Protected bit cleared.
pub fn decrypt_raw(cipher: &Aes128Ccm8, frame: &mut Vec<u8>) -> Result<u64, CcmpError> {
    if frame.len() < 2 || frame[1] & flags::PROTECTED == 0 {
        return Err(CcmpError::NotProtected);
    }
    let h = frames::hdr_len(frame).ok_or(CcmpError::Malformed)?;
    let (pn, _) = read_pn(frame)?;
    let (aad, aad_len, nonce) = aad_nonce(frame, h, pn);
    let end = frame.len() - CCMP_MIC_LEN;
    let tag: [u8; 8] = frame[end..].try_into().unwrap();
    cipher
        .decrypt_inout_detached(&nonce.into(), &aad[..aad_len], (&mut frame[h + CCMP_HDR_LEN..end]).into(), &tag.into())
        .map_err(|_| CcmpError::Mic)?;
    frame.copy_within(h + CCMP_HDR_LEN..end, h);
    frame.truncate(end - CCMP_HDR_LEN);
    frame[1] &= !flags::PROTECTED;
    Ok(pn)
}

/// An installed CCMP key with TX PN and per-TID RX replay counters.
pub struct CcmpKey {
    cipher: Aes128Ccm8,
    key_id: u8,
    tx_pn: u64,
    /// Last accepted PN per TID 0..15, index 16 for non-QoS frames.
    rx_pn: [u64; 17],
    rx_seen: [bool; 17],
}

impl core::fmt::Debug for CcmpKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CcmpKey").field("key_id", &self.key_id).field("tx_pn", &self.tx_pn).finish()
    }
}

impl CcmpKey {
    pub fn new(tk: &[u8; 16], key_id: u8) -> Self {
        CcmpKey { cipher: Aes128Ccm8::new(&(*tk).into()), key_id, tx_pn: 0, rx_pn: [0; 17], rx_seen: [false; 17] }
    }

    /// Initialise RX replay counters from a key RSC (little-endian PN); frames
    /// must have PN > rsc.
    pub fn with_rsc(mut self, rsc: &[u8; 8]) -> Self {
        let pn = u64::from_le_bytes(*rsc) & PN_MAX;
        self.rx_pn = [pn; 17];
        self.rx_seen = [true; 17];
        self
    }

    pub fn key_id(&self) -> u8 {
        self.key_id
    }

    pub fn tx_pn(&self) -> u64 {
        self.tx_pn
    }

    /// Encrypt in place with the next PN.
    pub fn encrypt(&mut self, frame: &mut Vec<u8>) -> Result<(), CcmpError> {
        if self.tx_pn >= PN_MAX {
            return Err(CcmpError::PnExhausted);
        }
        self.tx_pn += 1;
        encrypt_with_pn(&self.cipher, frame, self.key_id, self.tx_pn)
    }

    /// Decrypt in place, then enforce per-TID PN replay protection.
    pub fn decrypt(&mut self, frame: &mut Vec<u8>) -> Result<(), CcmpError> {
        let (pn, idx) = self.decrypt_no_replay(frame)?;
        if self.check_replay(idx, pn) { Ok(()) } else { Err(CcmpError::Replay) }
    }

    /// Decrypt and verify the MIC, but do not advance the replay counter
    /// (frames that are reordered first, then checked with
    /// [`check_replay`](Self::check_replay) in delivery order). Frames whose
    /// PN is not above the last accepted one are still rejected up front.
    /// Returns (PN, replay counter index: TID 0..15 or 16 for non-QoS).
    pub fn decrypt_no_replay(&mut self, frame: &mut Vec<u8>) -> Result<(u64, usize), CcmpError> {
        let (pn, kid) = read_pn(frame)?;
        if kid != self.key_id {
            return Err(CcmpError::WrongKeyId);
        }
        let idx = Self::replay_index(frame)?;
        if self.rx_seen[idx] && pn <= self.rx_pn[idx] {
            return Err(CcmpError::Replay);
        }
        let pn = decrypt_raw(&self.cipher, frame)?;
        Ok((pn, idx))
    }

    /// Replay counter index for a frame: QoS TID, or 16 for non-QoS frames.
    pub fn replay_index(frame: &[u8]) -> Result<usize, CcmpError> {
        Ok(if frames::is_qos_data(frame) {
            let qc = frames::hdr_len(frame).ok_or(CcmpError::Malformed)? - 2
                - if frame[1] & flags::ORDER != 0 { 4 } else { 0 };
            (frame[qc] & 0x0f) as usize
        } else {
            16
        })
    }

    /// Accept `pn` on counter `idx` if it is above the last accepted one.
    pub fn check_replay(&mut self, idx: usize, pn: u64) -> bool {
        let idx = idx.min(16);
        if self.rx_seen[idx] && pn <= self.rx_pn[idx] {
            return false;
        }
        self.rx_pn[idx] = pn;
        self.rx_seen[idx] = true;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::hex;

    // IEEE Std 802.11-2012 M.6.4 CCMP test vector.
    #[test]
    fn ieee_vector() {
        let tk: [u8; 16] = hex("c97c1f67ce371185514a8a19f2bdd52f").try_into().unwrap();
        let pn = 0xB5039776E70C;
        let plain = hex("0848c32c0fd2e128a57c5030f1844408abaea5b8fcba8033 f8ba1a55d02f85ae967bb62fb6cda8eb7e78a050");
        let expect = hex(
            "0848c32c0fd2e128a57c5030f1844408abaea5b8fcba8033 0ce70020769703b5 \
             f3d0a2fe9a3dbf2342a643e43246e80c3c04d019 7845ce0b16f97623",
        );
        let c = Aes128Ccm8::new(&tk.into());
        let mut f = plain.clone();
        encrypt_with_pn(&c, &mut f, 0, pn).unwrap();
        assert_eq!(f, expect);
        let got = decrypt_raw(&c, &mut f).unwrap();
        assert_eq!(got, pn);
        let mut p = plain.clone();
        p[1] &= !flags::PROTECTED;
        assert_eq!(f, p);
    }

    fn qos_frame(tid: u8, len: usize) -> Vec<u8> {
        let mut f = vec![0x88, 0x02, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 0x10, 0x00, tid, 0];
        f.extend((0..len).map(|i| i as u8));
        f
    }

    #[test]
    fn roundtrip_and_replay() {
        let mut tx = CcmpKey::new(&[3; 16], 0);
        let mut rx = CcmpKey::new(&[3; 16], 0);
        let orig = qos_frame(5, 100);
        let mut f = orig.clone();
        tx.encrypt(&mut f).unwrap();
        assert_eq!(f.len(), orig.len() + CCMP_OVERHEAD);
        let replay = f.clone();
        rx.decrypt(&mut f).unwrap();
        assert_eq!(f[2..], orig[2..]);
        let mut r = replay.clone();
        assert_eq!(rx.decrypt(&mut r), Err(CcmpError::Replay));
        // Different TID has its own counter: an old PN on TID 6 is accepted.
        let mut tx2 = CcmpKey::new(&[3; 16], 0);
        let mut g = qos_frame(6, 10);
        tx2.encrypt(&mut g).unwrap();
        rx.decrypt(&mut g).unwrap();
        // Tamper -> MIC failure.
        let mut t = qos_frame(5, 10);
        tx.encrypt(&mut t).unwrap();
        let n = t.len();
        t[n - 10] ^= 1;
        assert_eq!(rx.decrypt(&mut t), Err(CcmpError::Mic));
        // Retry bit changes are allowed (masked in AAD).
        let mut u = qos_frame(5, 10);
        tx.encrypt(&mut u).unwrap();
        u[1] |= flags::RETRY;
        rx.decrypt(&mut u).unwrap();
    }

    #[test]
    fn group_rsc_and_keyid() {
        let mut tx = CcmpKey::new(&[4; 16], 1);
        let mut rx = CcmpKey::new(&[4; 16], 1).with_rsc(&[5, 0, 0, 0, 0, 0, 0, 0]);
        let mut wrong = CcmpKey::new(&[4; 16], 2);
        let mut f = qos_frame(0, 20);
        tx.encrypt(&mut f).unwrap(); // PN 1 <= RSC 5
        assert_eq!(rx.decrypt(&mut f.clone()), Err(CcmpError::Replay));
        assert_eq!(wrong.decrypt(&mut f.clone()), Err(CcmpError::WrongKeyId));
        for _ in 0..5 {
            tx.encrypt(&mut qos_frame(0, 1)).unwrap();
        }
        let mut g = qos_frame(0, 20);
        tx.encrypt(&mut g).unwrap(); // PN 7
        rx.decrypt(&mut g).unwrap();
    }

    /// Throughput: `cargo test -p wifi-sta --release -- --ignored bench --nocapture`
    #[test]
    #[ignore]
    fn bench_ccmp_1500() {
        let mut tx = CcmpKey::new(&[3; 16], 0);
        let mut rx = CcmpKey::new(&[3; 16], 0);
        let base = qos_frame(0, 1500);
        let mut f = Vec::with_capacity(base.len() + CCMP_OVERHEAD);
        let n = 100_000;
        let t = std::time::Instant::now();
        for _ in 0..n {
            f.clear();
            f.extend_from_slice(&base);
            tx.encrypt(&mut f).unwrap();
            rx.decrypt(&mut f).unwrap();
        }
        let s = t.elapsed().as_secs_f64();
        let mbit = (n as f64 * 1500.0 * 8.0) / s / 1e6;
        println!("CCMP encrypt+decrypt 1500B x {n}: {s:.3}s = {mbit:.0} Mbit/s (each direction)");
    }
}

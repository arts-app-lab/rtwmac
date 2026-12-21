//! WPA2 key derivation: PBKDF2 PMK, PRF (HMAC-SHA1), PTK, EAPOL MIC, AES key wrap.

use aes_kw::KwAes128;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

use crate::MacAddr;

type HmacSha1 = Hmac<Sha1>;

/// PMK = PBKDF2-HMAC-SHA1(passphrase, ssid, 4096, 32).
pub fn pmk_from_passphrase(passphrase: &[u8], ssid: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha1>(passphrase, ssid, 4096, &mut out);
    out
}

/// IEEE 802.11 PRF-n (HMAC-SHA1): `out.len()` bytes of
/// HMAC(K, label || 0 || data || i) for i = 0, 1, ...
pub fn prf(key: &[u8], label: &[u8], data: &[u8], out: &mut [u8]) {
    let base = <HmacSha1 as KeyInit>::new_from_slice(key).expect("hmac takes any key length");
    let mut pos = 0;
    let mut i = 0u8;
    while pos < out.len() {
        let mut m = base.clone();
        m.update(label);
        m.update(&[0]);
        m.update(data);
        m.update(&[i]);
        let d = m.finalize().into_bytes();
        let n = (out.len() - pos).min(d.len());
        out[pos..pos + n].copy_from_slice(&d[..n]);
        pos += n;
        i += 1;
    }
}

/// Pairwise transient key for CCMP (PRF-384).
#[derive(Clone, PartialEq, Eq)]
pub struct Ptk {
    pub kck: [u8; 16],
    pub kek: [u8; 16],
    pub tk: [u8; 16],
}

impl core::fmt::Debug for Ptk {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Ptk { .. }")
    }
}

/// PTK = PRF-384(PMK, "Pairwise key expansion", min(AA,SPA) || max(AA,SPA) ||
/// min(ANonce,SNonce) || max(ANonce,SNonce)).
pub fn derive_ptk(pmk: &[u8; 32], aa: &MacAddr, spa: &MacAddr, anonce: &[u8; 32], snonce: &[u8; 32]) -> Ptk {
    let mut data = [0u8; 76];
    let (a1, a2) = if aa < spa { (aa, spa) } else { (spa, aa) };
    data[..6].copy_from_slice(a1);
    data[6..12].copy_from_slice(a2);
    let (n1, n2) = if anonce < snonce { (anonce, snonce) } else { (snonce, anonce) };
    data[12..44].copy_from_slice(n1);
    data[44..76].copy_from_slice(n2);
    let mut out = [0u8; 48];
    prf(pmk, b"Pairwise key expansion", &data, &mut out);
    Ptk {
        kck: out[..16].try_into().unwrap(),
        kek: out[16..32].try_into().unwrap(),
        tk: out[32..48].try_into().unwrap(),
    }
}

/// EAPOL-Key MIC for key descriptor version 2: HMAC-SHA1-128(KCK, frame).
/// `eapol` must have its MIC field zeroed.
pub fn eapol_mic(kck: &[u8; 16], eapol: &[u8]) -> [u8; 16] {
    let mut m = <HmacSha1 as KeyInit>::new_from_slice(kck).unwrap();
    m.update(eapol);
    m.finalize().into_bytes()[..16].try_into().unwrap()
}

/// Constant-time-ish equality for MIC comparison.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// RFC 3394 AES key unwrap. Returns `None` on integrity failure / bad length.
pub fn aes_unwrap(kek: &[u8; 16], data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 24 || !data.len().is_multiple_of(8) {
        return None;
    }
    let kw = KwAes128::new(&(*kek).into());
    let mut buf = vec![0u8; data.len()];
    let n = kw.unwrap_key(data, &mut buf).ok()?.len();
    buf.truncate(n);
    Some(buf)
}

/// RFC 3394 AES key wrap (used by the test AP; data length multiple of 8, >= 16).
pub fn aes_wrap(kek: &[u8; 16], data: &[u8]) -> Option<Vec<u8>> {
    let kw = KwAes128::new(&(*kek).into());
    let mut buf = vec![0u8; data.len() + 8];
    let n = kw.wrap_key(data, &mut buf).ok()?.len();
    buf.truncate(n);
    Some(buf)
}

/// Nonce generator: PRF-256(seed, "Init Counter", mac || counter). The seed
/// must come from the OS CSPRNG.
pub fn gen_nonce(seed: &[u8; 32], mac: &MacAddr, counter: u64) -> [u8; 32] {
    let mut data = [0u8; 14];
    data[..6].copy_from_slice(mac);
    data[6..].copy_from_slice(&counter.to_be_bytes());
    let mut out = [0u8; 32];
    prf(seed, b"Init Counter", &data, &mut out);
    out
}

#[cfg(test)]
pub(crate) fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // IEEE 802.11-2020 Annex J.4 (PSK mapping) test vectors.
    #[test]
    fn pmk_vectors() {
        assert_eq!(
            pmk_from_passphrase(b"password", b"IEEE").to_vec(),
            hex("f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e")
        );
        assert_eq!(
            pmk_from_passphrase(b"ThisIsAPassword", b"ThisIsASSID").to_vec(),
            hex("0dc0d6eb90555ed6419756b9a15ec3e3209b63df707dd508d14581f8982721af")
        );
        assert_eq!(
            pmk_from_passphrase(&[b'a'; 32], &[b'Z'; 32]).to_vec(),
            hex("becb93866bb8c3832cb777c2f559807c8c59afcb6eae734885001300a981cc62")
        );
    }

    // IEEE 802.11 Annex J.3 PRF test vectors (PRF-512, label "prefix").
    #[test]
    fn prf_vectors() {
        let mut out = [0u8; 64];
        prf(&[0x0b; 20], b"prefix", b"Hi There", &mut out);
        assert_eq!(out.to_vec(), hex("bcd4c650b30b9684951829e0d75f9d54b862175ed9f00606e17d8da35402ffee75df78c3d31e0f889f012120c0862beb67753e7439ae242edb8373698356cf5a"));
        prf(b"Jefe", b"prefix", b"what do ya want for nothing?", &mut out);
        assert_eq!(out.to_vec(), hex("51f4de5b33f249adf81aeb713a3c20f4fe631446fabdfa58244759ae58ef9009a99abf4eac2ca5fa87e692c440eb40023e7babb206d61de7b92f41529092b8fc"));
        prf(&[0xaa; 20], b"prefix", &[0xdd; 50], &mut out);
        assert_eq!(out.to_vec(), hex("e1ac546ec4cb636f9976487be5c86be17a0252ca5d8d8df12cfb0473525249ce9dd8d177ead710bc9b590547239107aef7b4abd43d87f0a68f1cbd9e2b6f7607"));
    }

    // RFC 3394 section 4.1: 128-bit KEK, 128-bit key data.
    #[test]
    fn aes_kw_rfc3394() {
        let kek: [u8; 16] = hex("000102030405060708090A0B0C0D0E0F").try_into().unwrap();
        let key = hex("00112233445566778899AABBCCDDEEFF");
        let wrapped = hex("1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5");
        assert_eq!(aes_wrap(&kek, &key).unwrap(), wrapped);
        assert_eq!(aes_unwrap(&kek, &wrapped).unwrap(), key);
        let mut bad = wrapped.clone();
        bad[5] ^= 1;
        assert!(aes_unwrap(&kek, &bad).is_none());
        assert!(aes_unwrap(&kek, &wrapped[..20]).is_none());
    }

    #[test]
    fn ptk_symmetric_in_order() {
        let pmk = [7u8; 32];
        let a = [1u8; 6];
        let s = [2u8; 6];
        let an = [3u8; 32];
        let sn = [4u8; 32];
        let p1 = derive_ptk(&pmk, &a, &s, &an, &sn);
        let p2 = derive_ptk(&pmk, &s, &a, &sn, &an);
        assert_eq!(p1, p2);
        assert_ne!(p1.kck, p1.kek);
    }

    #[test]
    fn nonces_differ() {
        let s = [9u8; 32];
        assert_ne!(gen_nonce(&s, &[1; 6], 0), gen_nonce(&s, &[1; 6], 1));
    }
}

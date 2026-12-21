//! 802.11 data frames <-> Ethernet II with RFC 1042 LLC/SNAP (and 802.1H
//! bridge-tunnel for AARP/IPX), including A-MSDU de-aggregation.

use crate::MacAddr;
use crate::ccmp::CCMP_OVERHEAD;
use crate::frames::{self, flags, subtype, TYPE_DATA};

const RFC1042: [u8; 6] = [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00];
const BRIDGE_TUNNEL: [u8; 6] = [0xaa, 0xaa, 0x03, 0x00, 0x00, 0xf8];
pub const SNAP_LEN: usize = 8;

/// Build a ToDS data frame (A1=BSSID, A2=own MAC, A3=DA) from an Ethernet II
/// frame. `tid = Some(t)` produces a QoS Data frame. The returned Vec has
/// spare capacity for CCMP so encryption does not reallocate.
pub fn eth_to_80211(eth: &[u8], bssid: &MacAddr, own: &MacAddr, tid: Option<u8>, seq_ctrl: u16) -> Option<Vec<u8>> {
    if eth.len() < 14 {
        return None;
    }
    let ethertype = u16::from_be_bytes([eth[12], eth[13]]);
    if ethertype < 0x0600 {
        return None; // 802.3 length frames: not bridged
    }
    let hdr = if tid.is_some() { 26 } else { 24 };
    let payload = &eth[14..];
    let mut f = Vec::with_capacity(hdr + SNAP_LEN + payload.len() + CCMP_OVERHEAD);
    let st = if tid.is_some() { subtype::QOS_DATA } else { subtype::DATA };
    f.extend_from_slice(&[frames::fc0(TYPE_DATA, st), flags::TO_DS, 0, 0]);
    f.extend_from_slice(bssid);
    f.extend_from_slice(own);
    f.extend_from_slice(&eth[0..6]);
    f.extend_from_slice(&seq_ctrl.to_le_bytes());
    if let Some(t) = tid {
        f.extend_from_slice(&[t & 0x0f, 0]);
    }
    f.extend_from_slice(if ethertype == 0x80f3 || ethertype == 0x8137 { &BRIDGE_TUNNEL } else { &RFC1042 });
    f.extend_from_slice(&eth[12..14]);
    f.extend_from_slice(payload);
    Some(f)
}

/// Largest A-MSDU we build (MPDU body before CCMP). Matches the HT max
/// A-MSDU length we advertise and keeps the encrypted MPDU (header + CCMP +
/// A-MSDU) under the 4000-byte frame limit of the USB TX path.
pub const OWN_MAX_AMSDU: usize = 3839;

/// The peer's max A-MSDU length from its HT capabilities (3839 / 7935), also
/// bounded by its VHT max MPDU length (3895 / 7991 / 11454) minus the QoS
/// data header, CCMP and FCS, since an A-MSDU must fit in one MPDU. 0 when
/// the peer has no HT capabilities.
pub fn peer_max_amsdu(ht: Option<&crate::parse::HtCaps>, vht: Option<&crate::parse::VhtCaps>) -> usize {
    let Some(h) = ht else { return 0 };
    let mut m = if h.cap_info & 0x0800 != 0 { 7935 } else { 3839 };
    if let Some(v) = vht {
        let mpdu = match v.cap_info & 3 {
            1 => 7991,
            2 => 11454,
            _ => 3895,
        };
        m = m.min(mpdu - 26 - CCMP_OVERHEAD - 4);
    }
    m
}

/// Length of `eth` as an A-MSDU subframe (14-byte DA/SA/length header,
/// LLC/SNAP, payload), without padding.
#[inline]
pub fn amsdu_subframe_len(eth: &[u8]) -> usize {
    eth.len() + SNAP_LEN
}

/// Can this Ethernet frame go into an A-MSDU (Ethernet II, not EAPOL)?
pub fn amsdu_eligible(eth: &[u8]) -> bool {
    if eth.len() < 14 {
        return false;
    }
    let et = u16::from_be_bytes([eth[12], eth[13]]);
    et >= 0x0600 && et != crate::eapol::ETHERTYPE_EAPOL
}

/// QoS data frame carrying an A-MSDU (A-MSDU present bit set) of `eths`
/// (Ethernet II frames, each [`amsdu_eligible`]). `fc1` = ToDS/FromDS flags;
/// A3 should be the BSSID. Subframe DA/SA come from each Ethernet header,
/// SA replaced by `sa` if given. Subframes are padded to 4 bytes except the
/// last. Spare capacity for CCMP is reserved.
#[allow(clippy::too_many_arguments)]
pub fn amsdu_to_80211(
    fc1: u8,
    a1: &MacAddr,
    a2: &MacAddr,
    a3: &MacAddr,
    tid: u8,
    seq_ctrl: u16,
    sa: Option<&MacAddr>,
    eths: &[&[u8]],
) -> Vec<u8> {
    let body: usize = eths.iter().map(|e| (amsdu_subframe_len(e) + 3) & !3).sum();
    let mut f = Vec::with_capacity(26 + body + CCMP_OVERHEAD);
    f.extend_from_slice(&[frames::fc0(TYPE_DATA, subtype::QOS_DATA), fc1, 0, 0]);
    f.extend_from_slice(a1);
    f.extend_from_slice(a2);
    f.extend_from_slice(a3);
    f.extend_from_slice(&seq_ctrl.to_le_bytes());
    f.extend_from_slice(&[(tid & 0x0f) | 0x80, 0]);
    for (k, e) in eths.iter().enumerate() {
        if k > 0 {
            let pad = (4 - (f.len() - 26) % 4) % 4;
            f.extend_from_slice(&[0u8; 3][..pad]);
        }
        let ethertype = u16::from_be_bytes([e[12], e[13]]);
        f.extend_from_slice(&e[0..6]);
        f.extend_from_slice(match sa {
            Some(s) => s,
            None => &e[6..12],
        });
        f.extend_from_slice(&((e.len() - 14 + SNAP_LEN) as u16).to_be_bytes());
        f.extend_from_slice(if ethertype == 0x80f3 || ethertype == 0x8137 { &BRIDGE_TUNNEL } else { &RFC1042 });
        f.extend_from_slice(&e[12..]);
    }
    f
}

/// One transmission unit of a TX batch planned by [`plan_amsdu`].
#[derive(Debug, PartialEq, Eq)]
pub enum TxUnit<'a, K> {
    Single(&'a [u8]),
    /// Two or more frames for the same receiver + TID (`K`).
    Amsdu(K, Vec<&'a [u8]>),
}

/// Group a batch of outbound Ethernet frames into A-MSDUs. `class(eth)`
/// returns the frame's (receiver, TID) key, if it is QoS data to a known
/// receiver, and the max A-MSDU length if the frame may be aggregated (0 =
/// send alone). Only frames already in the batch are combined; per-key order
/// is preserved (a non-aggregatable frame closes the open A-MSDU of its key
/// first), across keys the order may change.
pub fn plan_amsdu<'a, K: Copy + PartialEq>(
    frames: impl IntoIterator<Item = &'a [u8]>,
    mut class: impl FnMut(&[u8]) -> (Option<K>, usize),
) -> Vec<TxUnit<'a, K>> {
    fn emit<'a, K>(out: &mut Vec<TxUnit<'a, K>>, k: K, mut v: Vec<&'a [u8]>) {
        out.push(if v.len() == 1 { TxUnit::Single(v.pop().unwrap()) } else { TxUnit::Amsdu(k, v) });
    }
    let mut out = Vec::new();
    // (key, frames, A-MSDU length so far)
    let mut open: Vec<(K, Vec<&'a [u8]>, usize)> = Vec::new();
    for e in frames {
        let (key, max) = class(e);
        let pos = key.and_then(|k| open.iter().position(|o| o.0 == k));
        let sub = amsdu_subframe_len(e);
        let pad4 = |n: usize| (n + 3) & !3;
        let agg = key.is_some() && max > 0 && amsdu_eligible(e) && pad4(sub) + sub <= max;
        if let Some(p) = pos {
            if agg && pad4(open[p].2) + sub <= max {
                let o = &mut open[p];
                o.1.push(e);
                o.2 = pad4(o.2) + sub;
                continue;
            }
            let (k, v, _) = open.remove(p);
            emit(&mut out, k, v);
        }
        if agg {
            open.push((key.unwrap(), vec![e], sub));
        } else {
            out.push(TxUnit::Single(e));
        }
    }
    for (k, v, _) in open {
        emit(&mut out, k, v);
    }
    out
}

/// 802.1D user priority (0-7) of an outbound Ethernet II frame: VLAN PCP,
/// else IPv4/IPv6 DSCP >> 3 (precedence bits), else 0.
pub fn eth_priority(eth: &[u8]) -> u8 {
    if eth.len() < 16 {
        return 0;
    }
    match u16::from_be_bytes([eth[12], eth[13]]) {
        0x8100 => eth[14] >> 5,
        0x0800 if eth[14] >> 4 == 4 => eth[15] >> 5,
        0x86dd => (((eth[14] & 0x0f) << 4) | (eth[15] >> 4)) >> 5,
        _ => 0,
    }
}

/// (DA, SA) of a data frame according to ToDS/FromDS.
pub fn data_addrs(f: &[u8]) -> Option<(MacAddr, MacAddr)> {
    match f[1] & (flags::TO_DS | flags::FROM_DS) {
        0 => Some((frames::addr(f, 1), frames::addr(f, 2))),
        flags::FROM_DS => Some((frames::addr(f, 1), frames::addr(f, 3))),
        flags::TO_DS => Some((frames::addr(f, 3), frames::addr(f, 2))),
        _ => (f.len() >= 30).then(|| (frames::addr(f, 3), f[24..30].try_into().unwrap())),
    }
}

/// Is the (decrypted) frame's LLC/SNAP payload an EAPOL frame? Returns the
/// EAPOL slice.
pub fn eapol_payload(f: &[u8]) -> Option<&[u8]> {
    let h = frames::hdr_len(f)?;
    let b = &f[h..];
    (b.len() >= SNAP_LEN && b[..6] == RFC1042 && b[6..8] == [0x88, 0x8e]).then(|| &b[SNAP_LEN..])
}

fn snap_ok(b: &[u8]) -> bool {
    b.len() >= SNAP_LEN && (b[..6] == RFC1042 || b[..6] == BRIDGE_TUNNEL)
}

/// Convert a plaintext data frame (owned, Protected bit clear) into one or more
/// Ethernet II frames. The single-MSDU case reuses `f`'s buffer in place.
/// Null / QoS-null frames and frames without LLC/SNAP yield nothing.
pub fn data_to_eth(mut f: Vec<u8>, out: &mut Vec<Vec<u8>>) {
    if f.len() < 24 || frames::frame_type(&f) != TYPE_DATA || frames::frame_subtype(&f) & 0x4 != 0 {
        return;
    }
    let Some(h) = frames::hdr_len(&f) else { return };
    let Some((da, sa)) = data_addrs(&f) else { return };
    let amsdu = frames::is_qos_data(&f) && f[h - 2 - if f[1] & flags::ORDER != 0 { 4 } else { 0 }] & 0x80 != 0;
    if amsdu {
        let mut off = h;
        while off + 14 <= f.len() {
            let len = u16::from_be_bytes([f[off + 12], f[off + 13]]) as usize;
            let s = off + 14;
            if s + len > f.len() {
                break;
            }
            let sub = &f[s..s + len];
            if snap_ok(sub) {
                let mut e = Vec::with_capacity(12 + len - 6);
                e.extend_from_slice(&f[off..off + 12]);
                e.extend_from_slice(&sub[6..]);
                out.push(e);
            }
            off = h + ((s + len - h + 3) & !3); // subframes are 4-byte aligned within the MSDU
        }
        return;
    }
    if !snap_ok(&f[h..]) {
        return;
    }
    // Eth header (14 bytes) goes right before the payload; the ethertype is
    // already in place at the end of the SNAP header.
    let start = h + SNAP_LEN - 14; // = h - 6; ethertype stays at h+6..h+8
    f[start..start + 6].copy_from_slice(&da);
    f[start + 6..start + 12].copy_from_slice(&sa);
    f.drain(..start);
    out.push(f);
}

#[cfg(test)]
mod tests {
    use super::*;
    const AP: MacAddr = [2, 0, 0, 0, 0, 1];
    const ME: MacAddr = [2, 0, 0, 0, 0, 2];
    const PEER: MacAddr = [2, 0, 0, 0, 0, 3];

    fn eth(dst: MacAddr, src: MacAddr, et: u16, p: &[u8]) -> Vec<u8> {
        let mut e = dst.to_vec();
        e.extend_from_slice(&src);
        e.extend_from_slice(&et.to_be_bytes());
        e.extend_from_slice(p);
        e
    }

    /// Turn our ToDS frame into the FromDS frame the AP would forward.
    fn as_from_ds(mut f: Vec<u8>, sa: MacAddr, da: MacAddr) -> Vec<u8> {
        f[1] = flags::FROM_DS;
        f[4..10].copy_from_slice(&da);
        f[10..16].copy_from_slice(&AP);
        f[16..22].copy_from_slice(&sa);
        f
    }

    #[test]
    fn eth_roundtrip_plain_and_qos() {
        for tid in [None, Some(0)] {
            let e = eth(PEER, ME, 0x0800, b"hello ip");
            let f = eth_to_80211(&e, &AP, &ME, tid, 0x20).unwrap();
            assert!(f.capacity() >= f.len() + CCMP_OVERHEAD);
            assert_eq!(frames::addr(&f, 1), AP);
            assert_eq!(frames::addr(&f, 3), PEER);
            assert_eq!(f[1], flags::TO_DS);
            assert_eq!(data_addrs(&f), Some((PEER, ME)));
            let back = as_from_ds(f, ME, PEER);
            let mut out = vec![];
            data_to_eth(back, &mut out);
            assert_eq!(out, vec![e]);
        }
    }

    #[test]
    fn bridge_tunnel_for_ipx() {
        let e = eth(PEER, ME, 0x8137, b"x");
        let f = eth_to_80211(&e, &AP, &ME, None, 0).unwrap();
        assert_eq!(f[24..30], BRIDGE_TUNNEL);
        let mut out = vec![];
        data_to_eth(as_from_ds(f, ME, PEER), &mut out);
        assert_eq!(out[0], e);
    }

    #[test]
    fn eapol_detect() {
        let e = eth(AP, ME, 0x888e, &[1, 3, 0, 0]);
        let f = eth_to_80211(&e, &AP, &ME, None, 0).unwrap();
        assert_eq!(eapol_payload(&f), Some(&[1, 3, 0, 0][..]));
    }

    #[test]
    fn amsdu_deagg() {
        let mut f = vec![0x88, flags::FROM_DS, 0, 0];
        f.extend_from_slice(&ME);
        f.extend_from_slice(&AP);
        f.extend_from_slice(&AP);
        f.extend_from_slice(&[0, 0, 0x80, 0]); // seq, QoS ctrl with A-MSDU bit
        for (i, p) in [&b"abc"[..], &b"defgh"[..]].iter().enumerate() {
            let start = f.len();
            f.extend_from_slice(&ME);
            f.extend_from_slice(&PEER);
            let mut sub = RFC1042.to_vec();
            sub.extend_from_slice(&[0x08, 0x00]);
            sub.extend_from_slice(p);
            f.extend_from_slice(&(sub.len() as u16).to_be_bytes());
            f.extend_from_slice(&sub);
            if i == 0 {
                while (f.len() - start) % 4 != 0 {
                    f.push(0);
                }
            }
        }
        let mut out = vec![];
        data_to_eth(f, &mut out);
        assert_eq!(out, vec![eth(ME, PEER, 0x0800, b"abc"), eth(ME, PEER, 0x0800, b"defgh")]);
    }

    #[test]
    fn amsdu_build_roundtrip_and_padding() {
        let e: Vec<Vec<u8>> = vec![eth(PEER, ME, 0x0800, b"abc"), eth(PEER, ME, 0x86dd, b"defgh"), eth(AP, ME, 0x8137, b"ipx!")];
        let refs: Vec<&[u8]> = e.iter().map(|x| x.as_slice()).collect();
        let f = amsdu_to_80211(flags::TO_DS, &AP, &ME, &AP, 5, 0x30, None, &refs);
        assert!(f.capacity() >= f.len() + CCMP_OVERHEAD);
        assert_eq!(f[24], 0x85); // TID 5 + A-MSDU present
        // subframes: 14+8+3=25 -> pad 28, 14+8+5=27 -> pad 28, last 26 unpadded
        assert_eq!(f.len(), 26 + 28 + 28 + 26);
        assert_eq!(&f[26 + 28 + 28 + 14..26 + 28 + 28 + 20], &BRIDGE_TUNNEL);
        let mut out = vec![];
        data_to_eth(as_from_ds(f, ME, PEER), &mut out);
        assert_eq!(out, e);
        // SA override
        let f = amsdu_to_80211(flags::FROM_DS, &PEER, &AP, &AP, 0, 0, Some(&AP), &refs[..1]);
        let mut out = vec![];
        data_to_eth(f, &mut out);
        assert_eq!(out, vec![eth(PEER, AP, 0x0800, b"abc")]);
    }

    #[test]
    fn amsdu_plan_groups_by_key_and_size() {
        let big = eth(PEER, ME, 0x0800, &[0; 1500]); // subframe 1522
        let small = eth(PEER, ME, 0x0800, &[1; 40]);
        let eapol = eth(AP, ME, 0x888e, &[1, 3]);
        let mcast = eth([1, 0, 0x5e, 0, 0, 1], ME, 0x0800, &[2; 40]);
        let other = eth(AP, ME, 0x0800, &[3; 40]);
        let frames: Vec<&[u8]> = vec![&big, &big, &big, &small, &eapol, &small, &other, &mcast, &other, &small];
        // key: DA; multicast not aggregatable but still a key.
        let plan = plan_amsdu(frames.iter().copied(), |e| {
            let da: MacAddr = e[0..6].try_into().unwrap();
            (Some(da), if frames::is_multicast(&da) { 0 } else { OWN_MAX_AMSDU })
        });
        use TxUnit::*;
        assert_eq!(
            plan,
            vec![
                Amsdu(PEER, vec![&big[..], &big[..]]),          // a third 1522 B subframe does not fit 3839
                Single(&eapol),                                 // EAPOL is never aggregated
                Single(&mcast),
                Amsdu(PEER, vec![&big[..], &small[..], &small[..], &small[..]]),
                Amsdu(AP, vec![&other[..], &other[..]]),
            ]
        );
        // Non-aggregatable frame of the same key closes the open A-MSDU first.
        let plan = plan_amsdu([&small[..], &small[..], &big[..], &small[..]], |e| (Some(0u8), if e.len() > 100 { 0 } else { 3839 }));
        assert_eq!(plan, vec![Amsdu(0, vec![&small[..], &small[..]]), Single(&big), Single(&small)]);
        // Frames too big for two per A-MSDU, or no key: singles.
        let plan = plan_amsdu([&big[..], &big[..]], |_| (Some(0u8), 3000));
        assert_eq!(plan, vec![Single(&big), Single(&big)]);
        let plan = plan_amsdu([&small[..], &small[..]], |_| (None::<u8>, 3839));
        assert_eq!(plan, vec![Single(&small), Single(&small)]);
    }

    #[test]
    fn peer_amsdu_limits() {
        use crate::parse::{HtCaps, VhtCaps};
        let ht = |cap| HtCaps { cap_info: cap, ampdu_params: 0, rx_mcs: [0; 10] };
        let vht = |cap| VhtCaps { cap_info: cap, rx_mcs_map: 0, tx_mcs_map: 0 };
        assert_eq!(peer_max_amsdu(None, None), 0);
        assert_eq!(peer_max_amsdu(Some(&ht(0)), None), 3839);
        assert_eq!(peer_max_amsdu(Some(&ht(0x0800)), None), 7935);
        assert_eq!(peer_max_amsdu(Some(&ht(0x0800)), Some(&vht(0))), 3895 - 46);
        assert_eq!(peer_max_amsdu(Some(&ht(0x0800)), Some(&vht(2))), 7935);
        assert_eq!(peer_max_amsdu(Some(&ht(0)), Some(&vht(1))), 3839);
    }

    #[test]
    fn null_and_short_frames_dropped() {
        let mut out = vec![];
        data_to_eth(frames::null_data(&AP, &ME, false, 0), &mut out);
        data_to_eth(vec![0x08, 0x02], &mut out);
        assert!(out.is_empty());
        assert!(eth_to_80211(&[0; 10], &AP, &ME, None, 0).is_none());
    }
}

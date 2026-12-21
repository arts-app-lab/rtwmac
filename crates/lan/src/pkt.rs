//! Ethernet II / IPv4 / UDP parsing and building, plus the Internet checksum
//! (RFC 791 header checksum, RFC 768 UDP checksum with pseudo-header).

use std::net::Ipv4Addr;

use crate::MacAddr;

pub const ETH_HDR_LEN: usize = 14;
/// Minimum Ethernet frame length without FCS.
pub const ETH_MIN_FRAME: usize = 60;
pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const IPPROTO_ICMP: u8 = 1;
pub const IPPROTO_UDP: u8 = 17;
pub const IPV4_HDR_LEN: usize = 20;
pub const UDP_HDR_LEN: usize = 8;
pub const BROADCAST_MAC: MacAddr = [0xff; 6];
pub const DHCP_SERVER_PORT: u16 = 67;
pub const DHCP_CLIENT_PORT: u16 = 68;

fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

fn ip_at(b: &[u8], at: usize) -> Ipv4Addr {
    Ipv4Addr::new(b[at], b[at + 1], b[at + 2], b[at + 3])
}

/// A parsed Ethernet II frame (no VLAN tag support).
#[derive(Debug, Clone, Copy)]
pub struct Eth<'a> {
    pub dst: MacAddr,
    pub src: MacAddr,
    pub ethertype: u16,
    pub payload: &'a [u8],
}

pub fn parse_eth(frame: &[u8]) -> Option<Eth<'_>> {
    if frame.len() < ETH_HDR_LEN {
        return None;
    }
    Some(Eth {
        dst: frame[0..6].try_into().ok()?,
        src: frame[6..12].try_into().ok()?,
        ethertype: be16(frame, 12),
        payload: &frame[ETH_HDR_LEN..],
    })
}

/// A parsed IPv4 packet. `payload` is trimmed to the IP total length, so
/// Ethernet padding is dropped.
#[derive(Debug, Clone, Copy)]
pub struct Ipv4<'a> {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub protocol: u8,
    pub ttl: u8,
    pub ident: u16,
    /// Flags (top 3 bits) and fragment offset.
    pub flags_frag: u16,
    pub header: &'a [u8],
    pub payload: &'a [u8],
}

impl Ipv4<'_> {
    /// True if this is a fragment (MF set or non-zero offset).
    pub fn is_fragment(&self) -> bool {
        self.flags_frag & 0x3fff != 0
    }
}

/// Parse an IPv4 packet, validating version, lengths and the header checksum.
pub fn parse_ipv4(buf: &[u8]) -> Option<Ipv4<'_>> {
    if buf.len() < IPV4_HDR_LEN || buf[0] >> 4 != 4 {
        return None;
    }
    let hdr_len = usize::from(buf[0] & 0x0f) * 4;
    let total = usize::from(be16(buf, 2));
    if hdr_len < IPV4_HDR_LEN || total < hdr_len || total > buf.len() {
        return None;
    }
    let header = &buf[..hdr_len];
    if internet_checksum(header) != 0 {
        return None;
    }
    Some(Ipv4 {
        src: ip_at(buf, 12),
        dst: ip_at(buf, 16),
        protocol: buf[9],
        ttl: buf[8],
        ident: be16(buf, 4),
        flags_frag: be16(buf, 6),
        header,
        payload: &buf[hdr_len..total],
    })
}

/// A parsed UDP datagram; `payload` is trimmed to the UDP length.
#[derive(Debug, Clone, Copy)]
pub struct Udp<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub checksum: u16,
    /// The whole segment (header + payload), for checksum verification.
    pub segment: &'a [u8],
    pub payload: &'a [u8],
}

pub fn parse_udp(seg: &[u8]) -> Option<Udp<'_>> {
    if seg.len() < UDP_HDR_LEN {
        return None;
    }
    let len = usize::from(be16(seg, 4));
    if len < UDP_HDR_LEN || len > seg.len() {
        return None;
    }
    Some(Udp {
        src_port: be16(seg, 0),
        dst_port: be16(seg, 2),
        checksum: be16(seg, 6),
        segment: &seg[..len],
        payload: &seg[UDP_HDR_LEN..len],
    })
}

/// One's-complement partial sum of big-endian 16-bit words (odd trailing byte
/// padded with zero).
fn sum16(data: &[u8]) -> u64 {
    let (words, rest) = data.as_chunks::<2>();
    let mut sum: u64 = words.iter().map(|w| u64::from(u16::from_be_bytes(*w))).sum();
    if let [last] = rest {
        sum += u64::from(*last) << 8;
    }
    sum
}

fn fold(mut sum: u64) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// The Internet checksum of `data`. Over data that already contains a correct
/// checksum field this yields 0.
pub fn internet_checksum(data: &[u8]) -> u16 {
    fold(sum16(data))
}

/// Checksum for an IPv4 header; the checksum field (bytes 10..12) is ignored.
pub fn ipv4_header_checksum(header: &[u8]) -> u16 {
    fold(sum16(&header[..10]) + sum16(&header[12..]))
}

fn pseudo_sum(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, len: usize) -> u64 {
    sum16(&src.octets()) + sum16(&dst.octets()) + u64::from(proto) + len as u64
}

/// UDP checksum over the IPv4 pseudo-header and `udp` (header + payload); the
/// checksum field (bytes 6..8) is ignored. Never returns 0 (0 means "none").
pub fn udp_checksum(src: Ipv4Addr, dst: Ipv4Addr, udp: &[u8]) -> u16 {
    let sum = pseudo_sum(src, dst, IPPROTO_UDP, udp.len()) + sum16(&udp[..6]) + sum16(&udp[8..]);
    match fold(sum) {
        0 => 0xffff,
        c => c,
    }
}

/// Verify a UDP segment's checksum; a zero checksum field means "not computed"
/// and is accepted.
pub fn verify_udp_checksum(src: Ipv4Addr, dst: Ipv4Addr, udp: &[u8]) -> bool {
    if udp.len() < UDP_HDR_LEN || be16(udp, 6) == 0 {
        return udp.len() >= UDP_HDR_LEN;
    }
    fold(pseudo_sum(src, dst, IPPROTO_UDP, udp.len()) + sum16(udp)) == 0
}

/// Build an Ethernet II frame.
pub fn build_eth(dst: MacAddr, src: MacAddr, ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(ETH_HDR_LEN + payload.len());
    f.extend_from_slice(&dst);
    f.extend_from_slice(&src);
    f.extend_from_slice(&ethertype.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

/// Build an IPv4 packet (20-byte header, DF clear, no options) around `payload`.
pub fn build_ipv4(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, ttl: u8, ident: u16, payload: &[u8]) -> Vec<u8> {
    let total = (IPV4_HDR_LEN + payload.len()) as u16;
    let mut p = Vec::with_capacity(usize::from(total));
    p.extend_from_slice(&[0x45, 0x00]);
    p.extend_from_slice(&total.to_be_bytes());
    p.extend_from_slice(&ident.to_be_bytes());
    p.extend_from_slice(&[0x00, 0x00, ttl, protocol, 0x00, 0x00]);
    p.extend_from_slice(&src.octets());
    p.extend_from_slice(&dst.octets());
    let c = ipv4_header_checksum(&p);
    p[10..12].copy_from_slice(&c.to_be_bytes());
    p.extend_from_slice(payload);
    p
}

/// Build a UDP segment with a real checksum.
pub fn build_udp(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let len = (UDP_HDR_LEN + payload.len()) as u16;
    let mut u = Vec::with_capacity(usize::from(len));
    u.extend_from_slice(&src_port.to_be_bytes());
    u.extend_from_slice(&dst_port.to_be_bytes());
    u.extend_from_slice(&len.to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend_from_slice(payload);
    let c = udp_checksum(src, dst, &u);
    u[6..8].copy_from_slice(&c.to_be_bytes());
    u
}

/// Build a full Ethernet/IPv4/UDP frame (TTL 64).
pub fn build_udp_frame(
    src_mac: MacAddr,
    dst_mac: MacAddr,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp = build_udp(src_ip, dst_ip, src_port, dst_port, payload);
    let ip = build_ipv4(src_ip, dst_ip, IPPROTO_UDP, 64, 0, &udp);
    build_eth(dst_mac, src_mac, ETHERTYPE_IPV4, &ip)
}

/// Pad a frame with zeros to the 60-byte Ethernet minimum.
pub fn pad_min(mut frame: Vec<u8>) -> Vec<u8> {
    if frame.len() < ETH_MIN_FRAME {
        frame.resize(ETH_MIN_FRAME, 0);
    }
    frame
}

/// Parse a frame down to a DHCP client->server message: returns the IPv4 and
/// UDP views if it is an unfragmented IPv4 UDP datagram from port 68 to 67
/// with a valid checksum and room for a BOOTP header plus magic cookie.
pub fn parse_dhcp_client(eth: &[u8]) -> Option<(Ipv4<'_>, Udp<'_>)> {
    let e = parse_eth(eth)?;
    if e.ethertype != ETHERTYPE_IPV4 {
        return None;
    }
    let ip = parse_ipv4(e.payload)?;
    if ip.protocol != IPPROTO_UDP || ip.is_fragment() {
        return None;
    }
    let udp = parse_udp(ip.payload)?;
    if udp.src_port != DHCP_CLIENT_PORT || udp.dst_port != DHCP_SERVER_PORT {
        return None;
    }
    if udp.payload.len() < crate::dhcp::BOOTP_FIXED_LEN + 4
        || !verify_udp_checksum(ip.src, ip.dst, udp.segment)
    {
        return None;
    }
    Some((ip, udp))
}

/// True if `eth` is an IPv4 UDP datagram from port 68 to port 67 with valid
/// lengths (a DHCP/BOOTP client packet).
pub fn is_dhcp_client_packet(eth: &[u8]) -> bool {
    parse_dhcp_client(eth).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdata::{IPHONE_DISCOVER, PING_REQUEST};

    #[test]
    fn dhcp_client_packet_detection() {
        assert!(is_dhcp_client_packet(&IPHONE_DISCOVER));
        // Checksums in the capture verify.
        let (ip, udp) = parse_dhcp_client(&IPHONE_DISCOVER).unwrap();
        assert_eq!(ipv4_header_checksum(ip.header), u16::from_be_bytes([ip.header[10], ip.header[11]]));
        assert_eq!(udp_checksum(ip.src, ip.dst, udp.segment), udp.checksum);

        // Ethernet padding after the IP packet is fine.
        let mut padded = IPHONE_DISCOVER.to_vec();
        padded.extend_from_slice(&[0; 4]);
        assert!(is_dhcp_client_packet(&padded));

        assert!(!is_dhcp_client_packet(&PING_REQUEST));
        assert!(!is_dhcp_client_packet(&IPHONE_DISCOVER[..100]));
        assert!(!is_dhcp_client_packet(&[]));
        // Server->client direction (ports swapped).
        let mut swapped = IPHONE_DISCOVER;
        swapped[14 + 20..14 + 24].copy_from_slice(&[0, 67, 0, 68]);
        assert!(!is_dhcp_client_packet(&swapped));
        // Corrupt UDP checksum.
        let mut bad = IPHONE_DISCOVER;
        bad[14 + 20 + 8 + 4] ^= 1;
        assert!(!is_dhcp_client_packet(&bad));
        // Corrupt IP header checksum.
        let mut bad = IPHONE_DISCOVER;
        bad[14 + 8] = 64; // TTL
        assert!(!is_dhcp_client_packet(&bad));
        // Not IPv4.
        let mut arp = IPHONE_DISCOVER;
        arp[12..14].copy_from_slice(&ETHERTYPE_ARP.to_be_bytes());
        assert!(!is_dhcp_client_packet(&arp));
        // Too short for BOOTP + cookie.
        let short = build_udp_frame([2; 6], BROADCAST_MAC, Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST, 68, 67, &[0; 200]);
        assert!(!is_dhcp_client_packet(&short));
    }

    #[test]
    fn checksum_known_vector() {
        // RFC 1071 example words: 0001 f203 f4f5 f6f7 -> sum ddf2, checksum 220d.
        assert_eq!(internet_checksum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]), 0x220d);
        // Odd length pads with zero.
        assert_eq!(internet_checksum(&[0xff]), !0xff00);
    }

    #[test]
    fn built_frames_roundtrip() {
        let src = Ipv4Addr::new(192, 168, 50, 1);
        let dst = Ipv4Addr::new(192, 168, 50, 100);
        let f = build_udp_frame([2; 6], [4; 6], src, dst, 67, 68, b"hello");
        let e = parse_eth(&f).unwrap();
        let ip = parse_ipv4(e.payload).unwrap();
        let udp = parse_udp(ip.payload).unwrap();
        assert!(verify_udp_checksum(src, dst, udp.segment));
        assert_eq!(udp.payload, b"hello");
        assert_eq!((ip.src, ip.dst, ip.ttl), (src, dst, 64));
    }
}

//! Tiny gateway responder: answers ARP requests (RFC 826) and ICMP echo
//! requests (RFC 792) for one IPv4 address. Used in the no-root test mode where
//! no macOS interface owns the gateway address.

use std::net::Ipv4Addr;

use crate::MacAddr;
use crate::pkt::{self, ETHERTYPE_ARP, ETHERTYPE_IPV4, IPPROTO_ICMP};

const ARP_LEN: usize = 28;
const ARP_HTYPE_ETHERNET: u16 = 1;
const ARP_OP_REQUEST: u16 = 1;
const ARP_OP_REPLY: u16 = 2;
const ICMP_ECHO_REPLY: u8 = 0;
const ICMP_ECHO_REQUEST: u8 = 8;
const REPLY_TTL: u8 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gateway {
    pub mac: MacAddr,
    pub ip: Ipv4Addr,
}

impl Gateway {
    pub fn new(mac: MacAddr, ip: Ipv4Addr) -> Gateway {
        Gateway { mac, ip }
    }

    /// Returns a reply frame for an ARP request or ICMP echo request aimed at
    /// our address; `None` for everything else.
    pub fn handle(&self, eth: &[u8]) -> Option<Vec<u8>> {
        let e = pkt::parse_eth(eth)?;
        match e.ethertype {
            ETHERTYPE_ARP => self.arp(e.payload),
            ETHERTYPE_IPV4 => self.icmp_echo(&e),
            _ => None,
        }
    }

    fn arp(&self, p: &[u8]) -> Option<Vec<u8>> {
        if p.len() < ARP_LEN {
            return None;
        }
        let be16 = |at: usize| u16::from_be_bytes([p[at], p[at + 1]]);
        if be16(0) != ARP_HTYPE_ETHERNET
            || be16(2) != ETHERTYPE_IPV4
            || p[4] != 6
            || p[5] != 4
            || be16(6) != ARP_OP_REQUEST
        {
            return None;
        }
        let sha: MacAddr = p[8..14].try_into().ok()?;
        let spa = &p[14..18];
        let tpa = Ipv4Addr::new(p[24], p[25], p[26], p[27]);
        if tpa != self.ip || sha == self.mac {
            return None;
        }
        let mut r = Vec::with_capacity(ARP_LEN);
        r.extend_from_slice(&ARP_HTYPE_ETHERNET.to_be_bytes());
        r.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        r.extend_from_slice(&[6, 4]);
        r.extend_from_slice(&ARP_OP_REPLY.to_be_bytes());
        r.extend_from_slice(&self.mac);
        r.extend_from_slice(&self.ip.octets());
        r.extend_from_slice(&sha);
        r.extend_from_slice(spa);
        Some(pkt::pad_min(pkt::build_eth(sha, self.mac, ETHERTYPE_ARP, &r)))
    }

    fn icmp_echo(&self, e: &pkt::Eth<'_>) -> Option<Vec<u8>> {
        let ip = pkt::parse_ipv4(e.payload)?;
        if ip.dst != self.ip || ip.protocol != IPPROTO_ICMP || ip.is_fragment() {
            return None;
        }
        let icmp = ip.payload;
        if icmp.len() < 8
            || icmp[0] != ICMP_ECHO_REQUEST
            || icmp[1] != 0
            || pkt::internet_checksum(icmp) != 0
        {
            return None;
        }
        let mut reply = icmp.to_vec();
        reply[0] = ICMP_ECHO_REPLY;
        reply[2..4].fill(0);
        let c = pkt::internet_checksum(&reply);
        reply[2..4].copy_from_slice(&c.to_be_bytes());
        let ipv4 = pkt::build_ipv4(self.ip, ip.src, IPPROTO_ICMP, REPLY_TTL, ip.ident, &reply);
        Some(pkt::pad_min(pkt::build_eth(e.src, self.mac, ETHERTYPE_IPV4, &ipv4)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdata::PING_REQUEST;

    const GW_MAC: MacAddr = [0x02, 0x00, 0x00, 0x00, 0x50, 0x01];
    const PHONE: MacAddr = [0x3a, 0x5c, 0x10, 0x22, 0x7b, 0x9e];

    fn gw() -> Gateway {
        Gateway::new(GW_MAC, Ipv4Addr::new(192, 168, 50, 1))
    }

    /// "Who has 192.168.50.1? Tell 192.168.50.100", broadcast, padded to 60.
    fn arp_request(target: [u8; 4]) -> Vec<u8> {
        let mut f = vec![
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3a, 0x5c, 0x10, 0x22, 0x7b, 0x9e, 0x08, 0x06, // eth
            0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01, // htype ptype hlen plen op=request
            0x3a, 0x5c, 0x10, 0x22, 0x7b, 0x9e, 192, 168, 50, 100, // sha spa
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // tha
        ];
        f.extend_from_slice(&target);
        f.resize(60, 0);
        f
    }

    #[test]
    fn arp_request_gets_reply() {
        let r = gw().handle(&arp_request([192, 168, 50, 1])).expect("arp reply");
        assert_eq!(r.len(), 60);
        let expected: [u8; 42] = [
            0x3a, 0x5c, 0x10, 0x22, 0x7b, 0x9e, 0x02, 0x00, 0x00, 0x00, 0x50, 0x01, 0x08, 0x06, //
            0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x02, //
            0x02, 0x00, 0x00, 0x00, 0x50, 0x01, 192, 168, 50, 1, //
            0x3a, 0x5c, 0x10, 0x22, 0x7b, 0x9e, 192, 168, 50, 100,
        ];
        assert_eq!(&r[..42], &expected);
        assert!(r[42..].iter().all(|&b| b == 0));
    }

    #[test]
    fn arp_for_other_address_or_reply_ignored() {
        assert!(gw().handle(&arp_request([192, 168, 50, 2])).is_none());
        let mut reply = arp_request([192, 168, 50, 1]);
        reply[21] = 2; // op = reply
        assert!(gw().handle(&reply).is_none());
        assert!(gw().handle(&reply[..30]).is_none());
    }

    #[test]
    fn ping_gets_echo_reply() {
        let r = gw().handle(&PING_REQUEST).expect("echo reply");
        assert_eq!(r.len(), PING_REQUEST.len());
        let e = pkt::parse_eth(&r).unwrap();
        assert_eq!((e.dst, e.src, e.ethertype), (PHONE, GW_MAC, ETHERTYPE_IPV4));
        let ip = pkt::parse_ipv4(e.payload).expect("valid IPv4 checksum");
        assert_eq!(ip.src, Ipv4Addr::new(192, 168, 50, 1));
        assert_eq!(ip.dst, Ipv4Addr::new(192, 168, 50, 123));
        assert_eq!(ip.ttl, 64);
        assert_eq!(ip.protocol, IPPROTO_ICMP);
        let icmp = ip.payload;
        assert_eq!(icmp.len(), 64);
        assert_eq!((icmp[0], icmp[1]), (0, 0));
        assert_eq!(pkt::internet_checksum(icmp), 0);
        // id, seq and payload preserved.
        assert_eq!(&icmp[4..], &PING_REQUEST[14 + 20 + 4..]);
        // Only the type changed: the checksum moves by exactly 0x0800.
        assert_eq!(u16::from_be_bytes([icmp[2], icmp[3]]), 0x92f0 + 0x0800);
    }

    #[test]
    fn non_echo_traffic_ignored() {
        let g = gw();
        let mut other_dst = PING_REQUEST;
        other_dst[14 + 19] = 2; // dst .2 (header checksum now wrong too)
        assert!(g.handle(&other_dst).is_none());
        let mut bad_icmp = PING_REQUEST;
        bad_icmp[14 + 20 + 30] ^= 0xff; // corrupt payload
        assert!(g.handle(&bad_icmp).is_none());
        let mut reply = PING_REQUEST;
        reply[14 + 20] = 0; // already a reply (bad checksum, but also wrong type)
        assert!(g.handle(&reply).is_none());
        assert!(g.handle(&crate::testdata::IPHONE_DISCOVER).is_none());
        assert!(g.handle(&[0u8; 10]).is_none());
    }
}

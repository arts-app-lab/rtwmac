use super::*;
use crate::pkt::{parse_eth, parse_ipv4, parse_udp, verify_udp_checksum};
use crate::testdata::IPHONE_DISCOVER;

const SERVER_MAC: MacAddr = [0x02, 0x00, 0x00, 0x00, 0x50, 0x01];
const IPHONE: MacAddr = [0x3a, 0x5c, 0x10, 0x22, 0x7b, 0x9e];
const OTHER: MacAddr = [0x8e, 0x11, 0x22, 0x33, 0x44, 0x55];
const SERVER_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 50, 1);

fn ip(last: u8) -> Ipv4Addr {
    Ipv4Addr::new(192, 168, 50, last)
}

/// A decoded reply: Ethernet dst, IPv4 dst, raw BOOTP payload. Asserts all
/// header checksums and fixed addressing fields.
struct Reply {
    eth_dst: MacAddr,
    ip_dst: Ipv4Addr,
    bootp: Vec<u8>,
}

impl Reply {
    fn msg(&self) -> Message<'_> {
        Message::parse(&self.bootp).expect("reply parses")
    }
}

fn decode(frame: &[u8]) -> Reply {
    let e = parse_eth(frame).unwrap();
    assert_eq!(e.src, SERVER_MAC);
    assert_eq!(e.ethertype, pkt::ETHERTYPE_IPV4);
    let ipv4 = parse_ipv4(e.payload).expect("valid IPv4 header + checksum");
    assert_eq!(pkt::internet_checksum(ipv4.header), 0);
    assert_eq!(ipv4.src, SERVER_IP);
    assert_eq!(ipv4.protocol, pkt::IPPROTO_UDP);
    let udp = parse_udp(ipv4.payload).unwrap();
    assert_eq!((udp.src_port, udp.dst_port), (67, 68));
    assert_ne!(udp.checksum, 0, "replies carry a real UDP checksum");
    assert!(verify_udp_checksum(ipv4.src, ipv4.dst, udp.segment));
    assert!(udp.payload.len() >= MIN_BOOTP_LEN);
    Reply { eth_dst: e.dst, ip_dst: ipv4.dst, bootp: udp.payload.to_vec() }
}

/// Build a client message the way a real client would (src port 68 -> 67).
fn client(mac: MacAddr, kind: MessageType, flags: u16, ciaddr: Ipv4Addr, opts: &[(u8, &[u8])]) -> Vec<u8> {
    let mut b = vec![1, 1, 6, 0];
    b.extend_from_slice(&0x1234_5678u32.to_be_bytes());
    b.extend_from_slice(&[0, 3]);
    b.extend_from_slice(&flags.to_be_bytes());
    b.extend_from_slice(&ciaddr.octets());
    b.extend_from_slice(&[0; 12]);
    b.extend_from_slice(&mac);
    b.resize(BOOTP_FIXED_LEN, 0);
    b.extend_from_slice(&MAGIC_COOKIE);
    b.extend_from_slice(&[opt::MSG_TYPE, 1, kind as u8]);
    for (c, d) in opts {
        b.push(*c);
        b.push(d.len() as u8);
        b.extend_from_slice(d);
    }
    b.push(opt::END);
    b.resize(MIN_BOOTP_LEN, 0);
    let (src, dst) = if ciaddr.is_unspecified() {
        (Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST)
    } else {
        (ciaddr, SERVER_IP)
    };
    let dst_mac = if ciaddr.is_unspecified() { BROADCAST_MAC } else { SERVER_MAC };
    pkt::build_udp_frame(mac, dst_mac, src, dst, 68, 67, &b)
}

fn server() -> Dhcp {
    Dhcp::default_subnet(SERVER_MAC)
}

fn sid() -> [u8; 4] {
    SERVER_IP.octets()
}

/// DISCOVER + selecting REQUEST for `mac`; returns the bound address.
fn bind(d: &mut Dhcp, mac: MacAddr, now: Instant) -> Ipv4Addr {
    let offer = decode(&d.handle(&client(mac, MessageType::Discover, 0, Ipv4Addr::UNSPECIFIED, &[]), now).unwrap());
    let yi = offer.msg().yiaddr;
    let req = client(mac, MessageType::Request, 0, Ipv4Addr::UNSPECIFIED, &[(opt::REQUESTED_IP, &yi.octets()), (opt::SERVER_ID, &sid())]);
    let ack = decode(&d.handle(&req, now).unwrap());
    assert_eq!(ack.msg().msg_type(), Some(MessageType::Ack));
    assert_eq!(ack.msg().yiaddr, yi);
    yi
}

#[test]
fn iphone_discover_gets_unicast_offer() {
    let mut d = server();
    let now = Instant::now();
    let r = decode(&d.handle(&IPHONE_DISCOVER, now).expect("offer"));
    let m = r.msg();
    assert_eq!(m.op, 2);
    assert_eq!((m.htype, m.hlen), (1, 6));
    assert_eq!(m.xid, 0x3903_f326);
    assert_eq!(m.mac(), IPHONE);
    assert_eq!(m.ciaddr, Ipv4Addr::UNSPECIFIED);
    assert_eq!(m.yiaddr, ip(100));
    assert_eq!(m.msg_type(), Some(MessageType::Offer));
    assert_eq!(m.option_ip(opt::SERVER_ID), Some(SERVER_IP));
    assert_eq!(m.option_u32(opt::LEASE_TIME), Some(43_200));
    assert_eq!(m.option_u32(opt::RENEWAL_T1), Some(21_600));
    assert_eq!(m.option_u32(opt::REBINDING_T2), Some(37_800));
    assert_eq!(m.option_ip(opt::SUBNET_MASK), Some(Ipv4Addr::new(255, 255, 255, 0)));
    assert_eq!(m.option_ip(opt::ROUTER), Some(SERVER_IP));
    assert_eq!(m.option(opt::DNS), Some(&[192, 168, 50, 1][..]));
    assert_eq!(m.option_ip(opt::BROADCAST_ADDR), Some(ip(255)));
    assert_eq!(m.option(opt::DOMAIN_NAME), None);
    // Options are terminated by END.
    let end = r.bootp[OPTIONS_OFFSET..].iter().position(|&b| b == opt::END);
    assert!(end.is_some());
    // Broadcast flag clear: unicast to yiaddr at chaddr.
    assert_eq!(r.eth_dst, IPHONE);
    assert_eq!(r.ip_dst, ip(100));
    // An offer is not a lease.
    assert_eq!(d.lookup_ip(IPHONE), None);
}

#[test]
fn broadcast_flag_gets_broadcast_offer() {
    let mut f = IPHONE_DISCOVER;
    f[14 + 20 + 8 + 10] = 0x80; // flags: broadcast
    f[14 + 20 + 6] = 0; // UDP checksum "not computed"
    f[14 + 20 + 7] = 0;
    let r = decode(&server().handle(&f, Instant::now()).unwrap());
    assert!(r.msg().broadcast_flag());
    assert_eq!(r.eth_dst, BROADCAST_MAC);
    assert_eq!(r.ip_dst, Ipv4Addr::BROADCAST);
}

#[test]
fn selecting_request_gets_ack_for_offered_ip() {
    let mut d = server();
    let now = Instant::now();
    let offer = decode(&d.handle(&IPHONE_DISCOVER, now).unwrap());
    let yi = offer.msg().yiaddr;
    let req = client(IPHONE, MessageType::Request, 0, Ipv4Addr::UNSPECIFIED, &[(opt::REQUESTED_IP, &yi.octets()), (opt::SERVER_ID, &sid()), (opt::HOSTNAME, b"iPhone")]);
    let ack = decode(&d.handle(&req, now).unwrap());
    let m = ack.msg();
    assert_eq!(m.msg_type(), Some(MessageType::Ack));
    assert_eq!(m.yiaddr, yi);
    assert_eq!(m.xid, 0x1234_5678);
    assert_eq!(m.option_u32(opt::LEASE_TIME), Some(43_200));
    assert_eq!((ack.eth_dst, ack.ip_dst), (IPHONE, yi));
    assert_eq!(d.lookup_ip(IPHONE), Some(yi));
    assert_eq!(d.hostname(IPHONE), Some("iPhone"));
    let leases = d.leases();
    assert_eq!(leases.len(), 1);
    assert_eq!(leases[0].0, IPHONE);
    assert_eq!(leases[0].1, yi);
    assert_eq!(leases[0].2, now + Duration::from_secs(43_200));
    // A returning client gets the same address.
    let again = decode(&d.handle(&IPHONE_DISCOVER, now + Duration::from_secs(5)).unwrap());
    assert_eq!(again.msg().yiaddr, yi);
}

#[test]
fn request_for_other_server_is_ignored() {
    let mut d = server();
    let now = Instant::now();
    let yi = decode(&d.handle(&IPHONE_DISCOVER, now).unwrap()).msg().yiaddr;
    let req = client(IPHONE, MessageType::Request, 0, Ipv4Addr::UNSPECIFIED, &[(opt::REQUESTED_IP, &yi.octets()), (opt::SERVER_ID, &[192, 168, 50, 2])]);
    assert!(d.handle(&req, now).is_none());
    assert_eq!(d.lookup_ip(IPHONE), None);
    // The offer hold was dropped: another client may take that address now.
    let other = client(OTHER, MessageType::Discover, 0, Ipv4Addr::UNSPECIFIED, &[(opt::REQUESTED_IP, &yi.octets())]);
    assert_eq!(decode(&d.handle(&other, now).unwrap()).msg().yiaddr, yi);
}

#[test]
fn offer_holds_address_from_other_clients() {
    let mut d = server();
    let now = Instant::now();
    let yi = decode(&d.handle(&IPHONE_DISCOVER, now).unwrap()).msg().yiaddr;
    let other = client(OTHER, MessageType::Discover, 0, Ipv4Addr::UNSPECIFIED, &[(opt::REQUESTED_IP, &yi.octets())]);
    assert_ne!(decode(&d.handle(&other, now).unwrap()).msg().yiaddr, yi);
}

#[test]
fn init_reboot_outside_subnet_gets_broadcast_nak() {
    let mut d = server();
    let req = client(IPHONE, MessageType::Request, 0, Ipv4Addr::UNSPECIFIED, &[(opt::REQUESTED_IP, &[10, 0, 0, 7])]);
    let nak = decode(&d.handle(&req, Instant::now()).expect("nak"));
    let m = nak.msg();
    assert_eq!(m.msg_type(), Some(MessageType::Nak));
    assert_eq!(m.yiaddr, Ipv4Addr::UNSPECIFIED);
    assert_eq!(m.option_ip(opt::SERVER_ID), Some(SERVER_IP));
    assert_eq!(m.option(opt::LEASE_TIME), None);
    assert_eq!(nak.eth_dst, BROADCAST_MAC);
    assert_eq!(nak.ip_dst, Ipv4Addr::BROADCAST);
    assert_eq!(d.lookup_ip(IPHONE), None);
}

#[test]
fn init_reboot_known_and_taken_addresses() {
    let mut d = server();
    let now = Instant::now();
    let a = bind(&mut d, IPHONE, now);
    // The owner rebooting gets its address back.
    let req = client(IPHONE, MessageType::Request, 0, Ipv4Addr::UNSPECIFIED, &[(opt::REQUESTED_IP, &a.octets())]);
    assert_eq!(decode(&d.handle(&req, now).unwrap()).msg().msg_type(), Some(MessageType::Ack));
    // Someone else asking for it is NAKed.
    let req = client(OTHER, MessageType::Request, 0, Ipv4Addr::UNSPECIFIED, &[(opt::REQUESTED_IP, &a.octets())]);
    assert_eq!(decode(&d.handle(&req, now).unwrap()).msg().msg_type(), Some(MessageType::Nak));
}

#[test]
fn renew_via_ciaddr_gets_unicast_ack() {
    let mut d = server();
    let t0 = Instant::now();
    let a = bind(&mut d, IPHONE, t0);
    let t1 = t0 + Duration::from_secs(6 * 3600);
    let renew = client(IPHONE, MessageType::Request, 0x8000, a, &[]);
    let ack = decode(&d.handle(&renew, t1).unwrap());
    let m = ack.msg();
    assert_eq!(m.msg_type(), Some(MessageType::Ack));
    assert_eq!(m.ciaddr, a);
    assert_eq!(m.yiaddr, a);
    // ciaddr set: unicast to ciaddr even with the broadcast flag.
    assert_eq!((ack.eth_dst, ack.ip_dst), (IPHONE, a));
    assert_eq!(d.leases()[0].2, t1 + Duration::from_secs(43_200));
}

#[test]
fn release_frees_address_for_another_client() {
    let mut d = server();
    let now = Instant::now();
    let a = bind(&mut d, IPHONE, now);
    let rel = client(IPHONE, MessageType::Release, 0, a, &[(opt::SERVER_ID, &sid())]);
    assert!(d.handle(&rel, now).is_none());
    assert_eq!(d.lookup_ip(IPHONE), None);
    assert!(d.leases().is_empty());
    let disc = client(OTHER, MessageType::Discover, 0, Ipv4Addr::UNSPECIFIED, &[(opt::REQUESTED_IP, &a.octets())]);
    assert_eq!(decode(&d.handle(&disc, now).unwrap()).msg().yiaddr, a);
}

#[test]
fn inform_gets_ack_without_lease() {
    let mut d = server();
    let ciaddr = ip(42);
    let inf = client(OTHER, MessageType::Inform, 0, ciaddr, &[(opt::PARAM_LIST, &[1, 3, 6, 15])]);
    let ack = decode(&d.with_domain_ref("lan").handle(&inf, Instant::now()).unwrap());
    let m = ack.msg();
    assert_eq!(m.msg_type(), Some(MessageType::Ack));
    assert_eq!(m.yiaddr, Ipv4Addr::UNSPECIFIED);
    assert_eq!(m.ciaddr, ciaddr);
    assert_eq!(m.option(opt::LEASE_TIME), None);
    assert_eq!(m.option(opt::RENEWAL_T1), None);
    assert_eq!(m.option(opt::REBINDING_T2), None);
    assert_eq!(m.option_ip(opt::ROUTER), Some(SERVER_IP));
    assert_eq!(m.option(opt::DOMAIN_NAME), Some(&b"lan"[..]));
    assert_eq!((ack.eth_dst, ack.ip_dst), (OTHER, ciaddr));
    assert!(d.leases().is_empty());
}

impl Dhcp {
    fn with_domain_ref(&mut self, name: &str) -> &mut Dhcp {
        self.domain = Some(name.into());
        self
    }
}

#[test]
fn leases_expire() {
    let mut d = server();
    let t0 = Instant::now();
    let a = bind(&mut d, IPHONE, t0);
    // Before expiry the address is not handed to someone else.
    let disc = client(OTHER, MessageType::Discover, 0, Ipv4Addr::UNSPECIFIED, &[(opt::REQUESTED_IP, &a.octets())]);
    assert_ne!(decode(&d.handle(&disc, t0 + Duration::from_secs(3600)).unwrap()).msg().yiaddr, a);
    // After expiry it is (a fresh client; OTHER would get its own previous offer back).
    let late = t0 + Duration::from_secs(12 * 3600 + 1);
    let third = client([2, 0, 0, 0, 0, 3], MessageType::Discover, 0, Ipv4Addr::UNSPECIFIED, &[(opt::REQUESTED_IP, &a.octets())]);
    assert_eq!(decode(&d.handle(&third, late).unwrap()).msg().yiaddr, a);
    assert_eq!(d.lookup_ip(IPHONE), None);
    // Renewing an expired, reused address is refused.
    let renew = client(IPHONE, MessageType::Request, 0, a, &[]);
    assert_eq!(decode(&d.handle(&renew, late).unwrap()).msg().msg_type(), Some(MessageType::Nak));
}

#[test]
fn expired_client_gets_same_address_back() {
    let mut d = server();
    let t0 = Instant::now();
    let a = bind(&mut d, IPHONE, t0);
    let _ = bind(&mut d, OTHER, t0);
    let late = t0 + Duration::from_secs(13 * 3600);
    d.expire(late);
    assert!(d.leases().is_empty());
    assert_eq!(bind(&mut d, IPHONE, late), a);
}

#[test]
fn pool_exhaustion_means_no_offer() {
    let mut d = Dhcp::new(SERVER_MAC, SERVER_IP, Ipv4Addr::new(255, 255, 255, 0), ip(100), ip(101), SERVER_IP, vec![SERVER_IP], Duration::from_secs(3600));
    let now = Instant::now();
    let a = bind(&mut d, [2, 0, 0, 0, 0, 1], now);
    let b = bind(&mut d, [2, 0, 0, 0, 0, 2], now);
    assert_ne!(a, b);
    let disc = client([2, 0, 0, 0, 0, 3], MessageType::Discover, 0, Ipv4Addr::UNSPECIFIED, &[]);
    assert!(d.handle(&disc, now).is_none());
}

#[test]
fn declined_address_is_skipped() {
    let mut d = server();
    let now = Instant::now();
    let a = bind(&mut d, IPHONE, now);
    let dec = client(IPHONE, MessageType::Decline, 0, Ipv4Addr::UNSPECIFIED, &[(opt::REQUESTED_IP, &a.octets()), (opt::SERVER_ID, &sid())]);
    assert!(d.handle(&dec, now).is_none());
    assert_eq!(d.lookup_ip(IPHONE), None);
    let again = decode(&d.handle(&IPHONE_DISCOVER, now).unwrap());
    assert_ne!(again.msg().yiaddr, a);
}

#[test]
fn ignores_relayed_and_server_messages() {
    let mut d = server();
    let mut f = client(IPHONE, MessageType::Discover, 0, Ipv4Addr::UNSPECIFIED, &[]);
    // Rebuild with giaddr set (relay) -> ignored.
    let bootp_at = 14 + 20 + 8;
    let mut bootp = f[bootp_at..].to_vec();
    bootp[24..28].copy_from_slice(&[10, 0, 0, 1]);
    f = pkt::build_udp_frame(IPHONE, BROADCAST_MAC, Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST, 68, 67, &bootp);
    assert!(d.handle(&f, Instant::now()).is_none());
    // A BOOTREPLY (op 2) is ignored.
    bootp[24..28].fill(0);
    bootp[0] = 2;
    f = pkt::build_udp_frame(IPHONE, BROADCAST_MAC, Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST, 68, 67, &bootp);
    assert!(d.handle(&f, Instant::now()).is_none());
}

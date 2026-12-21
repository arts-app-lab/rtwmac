//! A small DHCPv4 server (RFC 2131 / RFC 2132) for one directly attached
//! subnet. Relayed messages (non-zero giaddr) are ignored.

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use crate::MacAddr;
use crate::pkt::{self, BROADCAST_MAC, DHCP_CLIENT_PORT, DHCP_SERVER_PORT};

/// Length of the fixed BOOTP header (op .. file).
pub const BOOTP_FIXED_LEN: usize = 236;
pub const MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
/// Replies are padded to at least this BOOTP length (RFC 2131 section 2).
pub const MIN_BOOTP_LEN: usize = 300;
const OPTIONS_OFFSET: usize = BOOTP_FIXED_LEN + 4;
const BOOTREQUEST: u8 = 1;
const BOOTREPLY: u8 = 2;
const FLAG_BROADCAST: u16 = 0x8000;
/// How long an offered address is held for the client.
const OFFER_HOLD: Duration = Duration::from_secs(60);
/// How long a declined address is kept out of the pool.
const DECLINE_HOLD: Duration = Duration::from_secs(600);

/// DHCP option codes (RFC 2132).
pub mod opt {
    pub const PAD: u8 = 0;
    pub const SUBNET_MASK: u8 = 1;
    pub const ROUTER: u8 = 3;
    pub const DNS: u8 = 6;
    pub const HOSTNAME: u8 = 12;
    pub const DOMAIN_NAME: u8 = 15;
    pub const BROADCAST_ADDR: u8 = 28;
    pub const REQUESTED_IP: u8 = 50;
    pub const LEASE_TIME: u8 = 51;
    pub const MSG_TYPE: u8 = 53;
    pub const SERVER_ID: u8 = 54;
    pub const PARAM_LIST: u8 = 55;
    pub const MESSAGE: u8 = 56;
    pub const MAX_MSG_SIZE: u8 = 57;
    pub const RENEWAL_T1: u8 = 58;
    pub const REBINDING_T2: u8 = 59;
    pub const CLIENT_ID: u8 = 61;
    pub const END: u8 = 255;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    Discover = 1,
    Offer = 2,
    Request = 3,
    Decline = 4,
    Ack = 5,
    Nak = 6,
    Release = 7,
    Inform = 8,
}

impl MessageType {
    pub fn from_u8(v: u8) -> Option<MessageType> {
        use MessageType::*;
        Some(match v {
            1 => Discover,
            2 => Offer,
            3 => Request,
            4 => Decline,
            5 => Ack,
            6 => Nak,
            7 => Release,
            8 => Inform,
            _ => return None,
        })
    }
}

fn ip_at(b: &[u8], at: usize) -> Ipv4Addr {
    Ipv4Addr::new(b[at], b[at + 1], b[at + 2], b[at + 3])
}

/// A parsed DHCP message (BOOTP header + options), borrowing the packet.
#[derive(Debug, Clone)]
pub struct Message<'a> {
    pub op: u8,
    pub htype: u8,
    pub hlen: u8,
    pub hops: u8,
    pub xid: u32,
    pub secs: u16,
    pub flags: u16,
    pub ciaddr: Ipv4Addr,
    pub yiaddr: Ipv4Addr,
    pub siaddr: Ipv4Addr,
    pub giaddr: Ipv4Addr,
    pub chaddr: [u8; 16],
    /// Options in order of appearance (pad/end excluded).
    pub options: Vec<(u8, &'a [u8])>,
}

impl<'a> Message<'a> {
    /// Parse a BOOTP payload (the UDP payload). Requires the magic cookie;
    /// a truncated option makes the whole message invalid.
    pub fn parse(b: &'a [u8]) -> Option<Message<'a>> {
        if b.len() < OPTIONS_OFFSET || b[BOOTP_FIXED_LEN..OPTIONS_OFFSET] != MAGIC_COOKIE {
            return None;
        }
        let mut options = Vec::new();
        let mut i = OPTIONS_OFFSET;
        while i < b.len() {
            match b[i] {
                opt::PAD => i += 1,
                opt::END => break,
                code => {
                    let len = usize::from(*b.get(i + 1)?);
                    let data = b.get(i + 2..i + 2 + len)?;
                    options.push((code, data));
                    i += 2 + len;
                }
            }
        }
        Some(Message {
            op: b[0],
            htype: b[1],
            hlen: b[2],
            hops: b[3],
            xid: u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
            secs: u16::from_be_bytes([b[8], b[9]]),
            flags: u16::from_be_bytes([b[10], b[11]]),
            ciaddr: ip_at(b, 12),
            yiaddr: ip_at(b, 16),
            siaddr: ip_at(b, 20),
            giaddr: ip_at(b, 24),
            chaddr: b[28..44].try_into().ok()?,
            options,
        })
    }

    /// First occurrence of an option.
    pub fn option(&self, code: u8) -> Option<&'a [u8]> {
        self.options.iter().find(|(c, _)| *c == code).map(|(_, d)| *d)
    }

    pub fn option_ip(&self, code: u8) -> Option<Ipv4Addr> {
        match self.option(code)? {
            [a, b, c, d] => Some(Ipv4Addr::new(*a, *b, *c, *d)),
            _ => None,
        }
    }

    pub fn option_u32(&self, code: u8) -> Option<u32> {
        Some(u32::from_be_bytes(self.option(code)?.try_into().ok()?))
    }

    pub fn msg_type(&self) -> Option<MessageType> {
        match self.option(opt::MSG_TYPE)? {
            [t] => MessageType::from_u8(*t),
            _ => None,
        }
    }

    /// Client hardware address (first 6 bytes of chaddr).
    pub fn mac(&self) -> MacAddr {
        let mut m = [0u8; 6];
        m.copy_from_slice(&self.chaddr[..6]);
        m
    }

    pub fn broadcast_flag(&self) -> bool {
        self.flags & FLAG_BROADCAST != 0
    }
}

#[derive(Debug, Clone)]
struct Lease {
    ip: Ipv4Addr,
    /// For bound leases: lease end. For unbound records: until when an offer
    /// holds the address (in the past = just a memory, for address stability).
    expiry: Instant,
    bound: bool,
    hostname: Option<String>,
}

/// The DHCP server state: configuration plus the lease table keyed by client
/// MAC (chaddr).
#[derive(Debug, Clone)]
pub struct Dhcp {
    server_mac: MacAddr,
    server_ip: Ipv4Addr,
    netmask: Ipv4Addr,
    pool_start: u32,
    pool_end: u32,
    router: Ipv4Addr,
    dns: Vec<Ipv4Addr>,
    lease: Duration,
    domain: Option<String>,
    leases: HashMap<MacAddr, Lease>,
    declined: HashMap<Ipv4Addr, Instant>,
}

impl Dhcp {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        server_mac: MacAddr,
        server_ip: Ipv4Addr,
        netmask: Ipv4Addr,
        pool_start: Ipv4Addr,
        pool_end: Ipv4Addr,
        router: Ipv4Addr,
        dns: Vec<Ipv4Addr>,
        lease: Duration,
    ) -> Dhcp {
        Dhcp {
            server_mac,
            server_ip,
            netmask,
            pool_start: pool_start.into(),
            pool_end: pool_end.into(),
            router,
            dns,
            lease,
            domain: None,
            leases: HashMap::new(),
            declined: HashMap::new(),
        }
    }

    /// 192.168.50.0/24, server and gateway .1, pool .100-.200, DNS .1, 12h leases.
    pub fn default_subnet(server_mac: MacAddr) -> Dhcp {
        let gw = Ipv4Addr::new(192, 168, 50, 1);
        Dhcp::new(
            server_mac,
            gw,
            Ipv4Addr::new(255, 255, 255, 0),
            Ipv4Addr::new(192, 168, 50, 100),
            Ipv4Addr::new(192, 168, 50, 200),
            gw,
            vec![gw],
            Duration::from_secs(12 * 3600),
        )
    }

    /// Also hand out option 15 (domain name).
    pub fn with_domain(mut self, domain: impl Into<String>) -> Dhcp {
        self.domain = Some(domain.into());
        self
    }

    pub fn server_ip(&self) -> Ipv4Addr {
        self.server_ip
    }

    pub fn server_mac(&self) -> MacAddr {
        self.server_mac
    }

    /// Bound leases: (client MAC, address, lease expiry). Leases past their
    /// expiry are dropped at the next `handle`/`expire` call.
    pub fn leases(&self) -> Vec<(MacAddr, Ipv4Addr, Instant)> {
        let mut v: Vec<_> = self
            .leases
            .iter()
            .filter(|(_, l)| l.bound)
            .map(|(m, l)| (*m, l.ip, l.expiry))
            .collect();
        v.sort_by_key(|(_, ip, _)| u32::from(*ip));
        v
    }

    /// Address bound to `mac`, if any.
    pub fn lookup_ip(&self, mac: MacAddr) -> Option<Ipv4Addr> {
        self.leases.get(&mac).filter(|l| l.bound).map(|l| l.ip)
    }

    /// Hostname (option 12) the client sent, if any.
    pub fn hostname(&self, mac: MacAddr) -> Option<&str> {
        self.leases.get(&mac).and_then(|l| l.hostname.as_deref())
    }

    /// Unbind expired leases (the MAC->IP memory is kept so a returning client
    /// gets the same address) and forget expired declines.
    pub fn expire(&mut self, now: Instant) {
        for l in self.leases.values_mut() {
            if l.bound && l.expiry <= now {
                l.bound = false;
            }
        }
        self.declined.retain(|_, until| *until > now);
    }

    /// Handle one Ethernet II frame; returns an Ethernet II reply frame.
    pub fn handle(&mut self, eth_frame: &[u8], now: Instant) -> Option<Vec<u8>> {
        let (_, udp) = pkt::parse_dhcp_client(eth_frame)?;
        let msg = Message::parse(udp.payload)?;
        if msg.op != BOOTREQUEST || msg.htype != 1 || msg.hlen != 6 || !msg.giaddr.is_unspecified() {
            return None;
        }
        self.expire(now);
        match msg.msg_type()? {
            MessageType::Discover => self.discover(&msg, now),
            MessageType::Request => self.request(&msg, now),
            MessageType::Release => self.release(&msg, now),
            MessageType::Decline => self.decline(&msg, now),
            MessageType::Inform => self.inform(&msg),
            _ => None,
        }
    }

    fn other_server(&self, msg: &Message<'_>) -> bool {
        msg.option_ip(opt::SERVER_ID).is_some_and(|sid| sid != self.server_ip)
    }

    fn in_subnet(&self, ip: Ipv4Addr) -> bool {
        let m = u32::from(self.netmask);
        u32::from(ip) & m == u32::from(self.server_ip) & m
    }

    fn in_pool(&self, ip: Ipv4Addr) -> bool {
        let v = u32::from(ip);
        (self.pool_start..=self.pool_end).contains(&v)
            && self.in_subnet(ip)
            && ip != self.server_ip
            && ip != self.router
            && ip != self.broadcast_addr()
    }

    fn broadcast_addr(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.server_ip) | !u32::from(self.netmask))
    }

    /// Can `ip` be given to `mac` right now?
    fn available(&self, ip: Ipv4Addr, mac: MacAddr, now: Instant) -> bool {
        self.in_pool(ip)
            && !self.declined.get(&ip).is_some_and(|until| *until > now)
            && !self
                .leases
                .iter()
                .any(|(m, l)| *m != mac && l.ip == ip && (l.bound || l.expiry > now))
    }

    fn allocate(&self, mac: MacAddr, requested: Option<Ipv4Addr>, now: Instant) -> Option<Ipv4Addr> {
        if let Some(l) = self.leases.get(&mac)
            && self.available(l.ip, mac, now)
        {
            return Some(l.ip);
        }
        if let Some(r) = requested
            && self.available(r, mac, now)
        {
            return Some(r);
        }
        let pool = || (self.pool_start..=self.pool_end).map(Ipv4Addr::from);
        // Prefer addresses nobody has ever had, then reclaim stale records.
        let remembered: HashSet<Ipv4Addr> = self.leases.values().map(|l| l.ip).collect();
        pool()
            .find(|ip| !remembered.contains(ip) && self.available(*ip, mac, now))
            .or_else(|| pool().find(|ip| self.available(*ip, mac, now)))
    }

    /// Record `ip` for `mac`, dropping any stale record of another client.
    fn record(&mut self, mac: MacAddr, ip: Ipv4Addr, expiry: Instant, bound: bool, msg: &Message<'_>) {
        self.leases.retain(|m, l| *m == mac || l.ip != ip);
        let hostname = msg
            .option(opt::HOSTNAME)
            .map(|h| String::from_utf8_lossy(h).into_owned())
            .or_else(|| self.leases.get(&mac).and_then(|l| l.hostname.clone()));
        self.leases.insert(mac, Lease { ip, expiry, bound, hostname });
    }

    fn bind(&mut self, msg: &Message<'_>, ip: Ipv4Addr, now: Instant) -> Option<Vec<u8>> {
        self.record(msg.mac(), ip, now + self.lease, true, msg);
        Some(self.reply(msg, MessageType::Ack, ip))
    }

    fn discover(&mut self, msg: &Message<'_>, now: Instant) -> Option<Vec<u8>> {
        let mac = msg.mac();
        let ip = self.allocate(mac, msg.option_ip(opt::REQUESTED_IP), now)?;
        match self.leases.get_mut(&mac) {
            // Still bound to this address: keep the binding while offering.
            Some(l) if l.bound && l.ip == ip => {}
            _ => self.record(mac, ip, now + OFFER_HOLD, false, msg),
        }
        Some(self.reply(msg, MessageType::Offer, ip))
    }

    fn request(&mut self, msg: &Message<'_>, now: Instant) -> Option<Vec<u8>> {
        let mac = msg.mac();
        let requested = msg.option_ip(opt::REQUESTED_IP);
        if let Some(sid) = msg.option_ip(opt::SERVER_ID) {
            // SELECTING.
            if sid != self.server_ip {
                // The client picked another server: release our offer.
                if let Some(l) = self.leases.get_mut(&mac)
                    && !l.bound
                {
                    l.expiry = now;
                }
                return None;
            }
            let ip = requested.or(Some(msg.ciaddr).filter(|a| !a.is_unspecified()))?;
            return if self.available(ip, mac, now) { self.bind(msg, ip, now) } else { self.nak(msg) };
        }
        if let Some(ip) = requested {
            // INIT-REBOOT. RFC 2131 lets a server without a record stay silent;
            // we are authoritative for this subnet, so ACK any free pool address
            // (fast reconnect after a daemon restart) and NAK everything else.
            return if self.available(ip, mac, now) { self.bind(msg, ip, now) } else { self.nak(msg) };
        }
        let ip = msg.ciaddr;
        if ip.is_unspecified() || !self.in_subnet(ip) {
            return None;
        }
        // RENEWING / REBINDING.
        if self.available(ip, mac, now) { self.bind(msg, ip, now) } else { self.nak(msg) }
    }

    fn release(&mut self, msg: &Message<'_>, now: Instant) -> Option<Vec<u8>> {
        if self.other_server(msg) {
            return None;
        }
        if let Some(l) = self.leases.get_mut(&msg.mac())
            && l.ip == msg.ciaddr
        {
            // Keep the memory (stable address if it comes back) but free it.
            // (an unbound record holds its address only while expiry > now).
            l.bound = false;
            l.expiry = now;
        }
        None
    }

    fn decline(&mut self, msg: &Message<'_>, now: Instant) -> Option<Vec<u8>> {
        if self.other_server(msg) {
            return None;
        }
        let ip = msg.option_ip(opt::REQUESTED_IP)?;
        let mac = msg.mac();
        if self.in_pool(ip) {
            self.declined.insert(ip, now + DECLINE_HOLD);
        }
        if self.leases.get(&mac).is_some_and(|l| l.ip == ip) {
            self.leases.remove(&mac);
        }
        None
    }

    fn inform(&mut self, msg: &Message<'_>) -> Option<Vec<u8>> {
        if msg.ciaddr.is_unspecified() || !self.in_subnet(msg.ciaddr) {
            return None;
        }
        Some(self.reply(msg, MessageType::Ack, Ipv4Addr::UNSPECIFIED))
    }

    fn nak(&self, msg: &Message<'_>) -> Option<Vec<u8>> {
        Some(self.reply(msg, MessageType::Nak, Ipv4Addr::UNSPECIFIED))
    }

    /// Build the full Ethernet reply frame.
    fn reply(&self, msg: &Message<'_>, kind: MessageType, yiaddr: Ipv4Addr) -> Vec<u8> {
        let is_inform = msg.msg_type() == Some(MessageType::Inform);
        let ciaddr = match kind {
            MessageType::Ack => msg.ciaddr,
            _ => Ipv4Addr::UNSPECIFIED,
        };

        let mut b = Vec::with_capacity(MIN_BOOTP_LEN);
        b.extend_from_slice(&[BOOTREPLY, 1, 6, 0]);
        b.extend_from_slice(&msg.xid.to_be_bytes());
        b.extend_from_slice(&[0, 0]); // secs
        b.extend_from_slice(&msg.flags.to_be_bytes());
        b.extend_from_slice(&ciaddr.octets());
        b.extend_from_slice(&yiaddr.octets());
        b.extend_from_slice(&[0; 4]); // siaddr: no boot server
        b.extend_from_slice(&msg.giaddr.octets());
        b.extend_from_slice(&msg.chaddr);
        b.resize(BOOTP_FIXED_LEN, 0); // sname + file
        b.extend_from_slice(&MAGIC_COOKIE);

        let mut put = |code: u8, data: &[u8]| {
            b.push(code);
            b.push(data.len() as u8);
            b.extend_from_slice(data);
        };
        put(opt::MSG_TYPE, &[kind as u8]);
        put(opt::SERVER_ID, &self.server_ip.octets());
        if kind == MessageType::Nak {
            put(opt::MESSAGE, b"requested address not available");
        } else {
            if !is_inform {
                let secs = |d: Duration| u32::try_from(d.as_secs()).unwrap_or(u32::MAX).to_be_bytes();
                put(opt::LEASE_TIME, &secs(self.lease));
                put(opt::RENEWAL_T1, &secs(self.lease / 2));
                put(opt::REBINDING_T2, &secs(self.lease * 7 / 8));
            }
            put(opt::SUBNET_MASK, &self.netmask.octets());
            put(opt::ROUTER, &self.router.octets());
            if !self.dns.is_empty() {
                let dns: Vec<u8> = self.dns.iter().take(63).flat_map(|d| d.octets()).collect();
                put(opt::DNS, &dns);
            }
            put(opt::BROADCAST_ADDR, &self.broadcast_addr().octets());
            if let Some(d) = &self.domain {
                put(opt::DOMAIN_NAME, &d.as_bytes()[..d.len().min(255)]);
            }
        }
        b.push(opt::END);
        if b.len() < MIN_BOOTP_LEN {
            b.resize(MIN_BOOTP_LEN, opt::PAD);
        }

        // RFC 2131 4.1 (giaddr == 0 here).
        let (dst_mac, dst_ip) = if kind == MessageType::Nak {
            (BROADCAST_MAC, Ipv4Addr::BROADCAST)
        } else if !msg.ciaddr.is_unspecified() {
            (msg.mac(), msg.ciaddr)
        } else if msg.broadcast_flag() {
            (BROADCAST_MAC, Ipv4Addr::BROADCAST)
        } else {
            (msg.mac(), yiaddr)
        };
        pkt::build_udp_frame(
            self.server_mac,
            dst_mac,
            self.server_ip,
            dst_ip,
            DHCP_SERVER_PORT,
            DHCP_CLIENT_PORT,
            &b,
        )
    }
}

#[cfg(test)]
mod tests;

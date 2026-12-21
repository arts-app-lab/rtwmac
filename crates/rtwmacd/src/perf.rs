//! Throughput test for `rtwmac ap --no-net` (no root on either side).
//!
//! Server: the AP daemon answers UDP port 5201 on the gateway address. Client:
//! `rtwmac perf` on a machine joined to the AP. All datagrams start with `RTWP` + an op:
//!
//!   client -> AP   'D' secs:u32      stream datagrams to me for `secs` (AP -> client)
//!                  'S'               stop the stream
//!                  'Z'               reset upload counters
//!                  'U' seq:u64 ...   upload datagram (client -> AP), counted
//!                  'R'               report upload counters -> 'r'
//!                  'E' ...           echo (latency probe; the reply goes through the TX queue)
//!   AP -> client   'd' seq:u64 ...   stream datagram
//!                  'r' pkts bytes span_us max_seq down_sent (u64 each)
//!                  'e' ...           echo reply

use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

use lan::pkt;

pub const PORT: u16 = 5201;
const MAGIC: &[u8; 4] = b"RTWP";
/// UDP payload of a stream datagram: 1500-byte IP packets.
const DGRAM: usize = 1472;

struct Down {
    until: Instant,
    seq: u64,
    template: Vec<u8>,
}

#[derive(Default)]
struct Up {
    pkts: u64,
    bytes: u64,
    first: Option<Instant>,
    last: Option<Instant>,
    max_seq: u64,
}

pub struct Server {
    mac: [u8; 6],
    ip: Ipv4Addr,
    down: Option<Down>,
    up: Up,
    pub down_sent: u64,
}

impl Server {
    pub fn new(mac: [u8; 6], ip: Ipv4Addr) -> Server {
        Server { mac, ip, down: None, up: Up::default(), down_sent: 0 }
    }

    fn reply(&self, dst_mac: [u8; 6], dst_ip: Ipv4Addr, dst_port: u16, payload: &[u8]) -> Vec<u8> {
        pkt::build_udp_frame(self.mac, dst_mac, self.ip, dst_ip, PORT, dst_port, payload)
    }

    /// Handles a frame from a client. None = not a perf datagram; Some(replies) otherwise.
    pub fn handle(&mut self, eth: &[u8], now: Instant) -> Option<Vec<Vec<u8>>> {
        let e = pkt::parse_eth(eth)?;
        if e.ethertype != 0x0800 {
            return None;
        }
        let ip = pkt::parse_ipv4(e.payload)?;
        if ip.dst != self.ip || ip.protocol != 17 || ip.is_fragment() {
            return None;
        }
        let u = pkt::parse_udp(ip.payload)?;
        if u.dst_port != PORT {
            return None;
        }
        let p = u.payload;
        if p.len() < 5 || &p[..4] != MAGIC {
            return Some(vec![]);
        }
        let mut out = vec![];
        match p[4] {
            b'U' => {
                self.up.pkts += 1;
                self.up.bytes += p.len() as u64;
                self.up.first.get_or_insert(now);
                self.up.last = Some(now);
                if p.len() >= 13 {
                    self.up.max_seq = self.up.max_seq.max(u64::from_be_bytes(p[5..13].try_into().unwrap()));
                }
            }
            b'D' if p.len() >= 9 => {
                let secs = u32::from_be_bytes(p[5..9].try_into().unwrap()).min(120);
                let mut body = vec![0u8; DGRAM];
                body[..4].copy_from_slice(MAGIC);
                body[4] = b'd';
                let mut t = self.reply(e.src, ip.src, u.src_port, &body);
                t[14 + 20 + 6..14 + 20 + 8].fill(0); // UDP checksum 0 (none), seq is patched per frame
                self.down = Some(Down { until: now + Duration::from_secs(secs as u64), seq: 0, template: t });
            }
            b'S' => self.down = None,
            b'Z' => self.up = Up::default(),
            b'R' => {
                let span = match (self.up.first, self.up.last) {
                    (Some(a), Some(b)) => b.duration_since(a).as_micros() as u64,
                    _ => 0,
                };
                let mut r = MAGIC.to_vec();
                r.push(b'r');
                for v in [self.up.pkts, self.up.bytes, span, self.up.max_seq, self.down_sent] {
                    r.extend_from_slice(&v.to_be_bytes());
                }
                out.push(self.reply(e.src, ip.src, u.src_port, &r));
            }
            b'E' => {
                let mut r = p.to_vec();
                r[4] = b'e';
                out.push(self.reply(e.src, ip.src, u.src_port, &r));
            }
            _ => {}
        }
        Some(out)
    }

    /// True while an AP -> client stream is running.
    pub fn streaming(&mut self, now: Instant) -> bool {
        if self.down.as_ref().is_some_and(|d| now >= d.until) {
            self.down = None;
        }
        self.down.is_some()
    }

    /// Up to `n` stream datagrams (Ethernet frames).
    pub fn generate(&mut self, n: usize) -> Vec<Vec<u8>> {
        let Some(d) = self.down.as_mut() else { return vec![] };
        let off = 14 + 20 + 8 + 5;
        (0..n)
            .map(|_| {
                let mut f = d.template.clone();
                f[off..off + 8].copy_from_slice(&d.seq.to_be_bytes());
                d.seq += 1;
                self.down_sent += 1;
                f
            })
            .collect()
    }
}

// ---------------------------------------------------------------- client

struct Rtt(Vec<f64>);

impl Rtt {
    fn summary(&mut self) -> String {
        if self.0.is_empty() {
            return "rtt n/a".into();
        }
        self.0.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let q = |x: f64| self.0[((self.0.len() as f64 * x) as usize).min(self.0.len() - 1)];
        format!("rtt under load p50 {:.1} p90 {:.1} max {:.1} ms (n={})", q(0.5), q(0.9), self.0[self.0.len() - 1], self.0.len())
    }
}

fn msg(op: u8, rest: &[u8]) -> Vec<u8> {
    let mut m = MAGIC.to_vec();
    m.push(op);
    m.extend_from_slice(rest);
    m
}

/// Echo probe carrying the send time (ns since `t0`).
fn probe(t0: Instant) -> Vec<u8> {
    msg(b'E', &(t0.elapsed().as_nanos() as u64).to_be_bytes())
}

fn probe_rtt(p: &[u8], t0: Instant) -> Option<f64> {
    if p.len() >= 13 && &p[..4] == MAGIC && p[4] == b'e' {
        let sent = u64::from_be_bytes(p[5..13].try_into().unwrap());
        return Some((t0.elapsed().as_nanos() as u64).saturating_sub(sent) as f64 / 1e6);
    }
    None
}

fn down(sock: &UdpSocket, secs: u32) -> std::io::Result<String> {
    let t0 = Instant::now();
    let mut buf = vec![0u8; 2048];
    sock.set_read_timeout(Some(Duration::from_millis(100)))?;
    let (mut pkts, mut bytes, mut max_seq) = (0u64, 0u64, None::<u64>);
    let (mut first, mut last) = (None::<Instant>, None::<Instant>);
    let mut rtt = Rtt(vec![]);
    let mut asked = None::<Instant>;
    let mut next_probe = Instant::now();
    let (mut sec_bytes, mut sec_t) = (0u64, Instant::now());
    let end = Instant::now() + Duration::from_secs(secs as u64 + 3);
    while Instant::now() < end {
        if first.is_none() && asked.is_none_or(|t| t.elapsed() > Duration::from_millis(300)) {
            sock.send(&msg(b'D', &secs.to_be_bytes()))?;
            asked = Some(Instant::now());
        }
        if first.is_some() && Instant::now() >= next_probe {
            sock.send(&probe(t0))?;
            next_probe += Duration::from_millis(100);
        }
        let n = match sock.recv(&mut buf) {
            Ok(n) => n,
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                if last.is_some_and(|l| l.elapsed() > Duration::from_millis(1500)) {
                    break; // stream over
                }
                continue;
            }
            Err(e) => return Err(e),
        };
        let p = &buf[..n];
        if let Some(r) = probe_rtt(p, t0) {
            rtt.0.push(r);
            continue;
        }
        if n >= 13 && &p[..4] == MAGIC && p[4] == b'd' {
            let now = Instant::now();
            if first.is_none() {
                next_probe = now;
                sec_t = now;
            }
            first.get_or_insert(now);
            last = Some(now);
            pkts += 1;
            bytes += n as u64;
            sec_bytes += n as u64;
            let s = u64::from_be_bytes(p[5..13].try_into().unwrap());
            max_seq = Some(max_seq.map_or(s, |m| m.max(s)));
            if sec_t.elapsed() >= Duration::from_secs(1) {
                eprintln!("  down {:6.1} Mbit/s", sec_bytes as f64 * 8.0 / sec_t.elapsed().as_secs_f64() / 1e6);
                sec_bytes = 0;
                sec_t = Instant::now();
            }
        }
    }
    let _ = sock.send(&msg(b'S', &[]));
    let span = match (first, last) {
        (Some(a), Some(b)) => b.duration_since(a).as_secs_f64().max(1e-3),
        _ => return Ok("DOWN (AP -> client): no data received".into()),
    };
    let expected = max_seq.map_or(0, |m| m + 1);
    Ok(format!(
        "DOWN (AP -> client): {:.1} Mbit/s UDP payload ({:.1} Mbit/s IP) over {:.1} s, {} datagrams, loss {:.2}% | {}",
        bytes as f64 * 8.0 / span / 1e6,
        (bytes + 28 * pkts) as f64 * 8.0 / span / 1e6,
        span,
        pkts,
        if expected > 0 { (expected.saturating_sub(pkts)) as f64 * 100.0 / expected as f64 } else { 0.0 },
        rtt.summary()
    ))
}

fn up(sock: &UdpSocket, secs: u32) -> std::io::Result<String> {
    let t0 = Instant::now();
    let mut buf = vec![0u8; 2048];
    for _ in 0..3 {
        sock.send(&msg(b'Z', &[]))?;
    }
    std::thread::sleep(Duration::from_millis(50));
    sock.set_nonblocking(true)?;
    let mut d = msg(b'U', &[0u8; 8]);
    d.resize(DGRAM, 0);
    let mut seq = 0u64;
    let mut rtt = Rtt(vec![]);
    let mut next_probe = Instant::now();
    let (mut enobufs, mut sec_t, mut sec_n) = (0u64, Instant::now(), 0u64);
    let end = Instant::now() + Duration::from_secs(secs as u64);
    while Instant::now() < end {
        d[5..13].copy_from_slice(&seq.to_be_bytes());
        match sock.send(&d) {
            Ok(_) => {
                seq += 1;
                sec_n += 1;
            }
            Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) || e.kind() == std::io::ErrorKind::WouldBlock => {
                enobufs += 1;
                std::thread::sleep(Duration::from_micros(200));
            }
            Err(e) => return Err(e),
        }
        if Instant::now() >= next_probe {
            let _ = sock.send(&probe(t0));
            next_probe += Duration::from_millis(100);
        }
        while let Ok(n) = sock.recv(&mut buf) {
            if let Some(r) = probe_rtt(&buf[..n], t0) {
                rtt.0.push(r);
            }
        }
        if sec_t.elapsed() >= Duration::from_secs(1) {
            eprintln!("  up sent {:6.1} Mbit/s", sec_n as f64 * DGRAM as f64 * 8.0 / sec_t.elapsed().as_secs_f64() / 1e6);
            sec_n = 0;
            sec_t = Instant::now();
        }
    }
    sock.set_nonblocking(false)?;
    sock.set_read_timeout(Some(Duration::from_millis(300)))?;
    std::thread::sleep(Duration::from_millis(200));
    for _ in 0..10 {
        // the interface queue may still be full from the blast (ENOBUFS): retry
        if let Err(e) = sock.send(&msg(b'R', &[])) {
            if e.raw_os_error() != Some(libc::ENOBUFS) {
                return Err(e.into());
            }
            std::thread::sleep(Duration::from_millis(100));
            continue;
        }
        let deadline = Instant::now() + Duration::from_millis(300);
        while Instant::now() < deadline {
            let Ok(n) = sock.recv(&mut buf) else { break };
            let p = &buf[..n];
            if let Some(r) = probe_rtt(p, t0) {
                rtt.0.push(r);
                continue;
            }
            if n >= 45 && &p[..4] == MAGIC && p[4] == b'r' {
                let v = |i: usize| u64::from_be_bytes(p[5 + i * 8..13 + i * 8].try_into().unwrap());
                let (pkts, bytes, span_us) = (v(0), v(1), v(2));
                let span = (span_us as f64 / 1e6).max(1e-3);
                return Ok(format!(
                    "UP (client -> AP): {:.1} Mbit/s UDP payload ({:.1} Mbit/s IP) over {:.1} s, sent {seq} received {pkts}, loss {:.2}%, ENOBUFS {enobufs} | {}",
                    bytes as f64 * 8.0 / span / 1e6,
                    (bytes + 28 * pkts) as f64 * 8.0 / span / 1e6,
                    span,
                    seq.saturating_sub(pkts) as f64 * 100.0 / seq.max(1) as f64,
                    rtt.summary()
                ));
            }
        }
    }
    Ok("UP (client -> AP): no report from the AP".into())
}

/// `rtwmac perf [--server IP] [--secs N] [--down|--up|--both]`
pub fn client(args: &[String]) -> crate::Res<()> {
    let mut server = Ipv4Addr::new(192, 168, 50, 1);
    let mut secs = 10u32;
    let (mut do_down, mut do_up) = (true, true);
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--server" => {
                server = args.get(i + 1).ok_or("--server IP")?.parse()?;
                i += 1;
            }
            "--secs" => {
                secs = args.get(i + 1).ok_or("--secs N")?.parse()?;
                i += 1;
            }
            "--down" => (do_down, do_up) = (true, false),
            "--up" => (do_down, do_up) = (false, true),
            "--both" => (do_down, do_up) = (true, true),
            a => return Err(format!("unknown option {a}").into()),
        }
        i += 1;
    }
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.connect(SocketAddrV4::new(server, PORT))?;
    // big socket buffers so the client is not the bottleneck
    let fd = std::os::fd::AsRawFd::as_raw_fd(&sock);
    for opt in [libc::SO_RCVBUF, libc::SO_SNDBUF] {
        let v: libc::c_int = 4 << 20;
        unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, opt, (&v as *const libc::c_int).cast(), 4) };
    }
    if do_down {
        println!("{}", down(&sock, secs)?);
    }
    if do_up {
        if do_down {
            std::thread::sleep(Duration::from_millis(500));
        }
        println!("{}", up(&sock, secs)?);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_echo_and_report() {
        let ap_mac = [2, 0, 0, 0, 0, 1];
        let cl_mac = [2, 0, 0, 0, 0, 2];
        let gw = Ipv4Addr::new(192, 168, 50, 1);
        let cl = Ipv4Addr::new(192, 168, 50, 100);
        let mut s = Server::new(ap_mac, gw);
        let t = Instant::now();
        let f = |p: &[u8]| pkt::build_udp_frame(cl_mac, ap_mac, cl, gw, 40000, PORT, p);
        assert!(s.handle(&pkt::build_udp_frame(cl_mac, ap_mac, cl, gw, 40000, 53, b"x"), t).is_none());
        assert_eq!(s.handle(&f(&msg(b'D', &2u32.to_be_bytes())), t).unwrap().len(), 0);
        assert!(s.streaming(t));
        let g = s.generate(3);
        assert_eq!(g.len(), 3);
        assert_eq!(g[2].len(), 14 + 20 + 8 + DGRAM);
        let e = pkt::parse_eth(&g[2]).unwrap();
        assert_eq!(e.dst, cl_mac);
        let ip = pkt::parse_ipv4(e.payload).unwrap();
        let u = pkt::parse_udp(ip.payload).unwrap();
        assert_eq!((u.src_port, u.dst_port), (PORT, 40000));
        assert_eq!(&u.payload[5..13], &2u64.to_be_bytes());
        assert!(!s.streaming(t + Duration::from_secs(3)));
        // upload accounting + report
        let mut d = msg(b'U', &7u64.to_be_bytes());
        d.resize(DGRAM, 0);
        s.handle(&f(&d), t);
        s.handle(&f(&d), t + Duration::from_millis(10));
        let r = s.handle(&f(&msg(b'R', &[])), t).unwrap();
        let ip = pkt::parse_ipv4(&r[0][14..]).unwrap();
        let p = pkt::parse_udp(ip.payload).unwrap().payload;
        assert_eq!(p[4], b'r');
        assert_eq!(u64::from_be_bytes(p[5..13].try_into().unwrap()), 2);
        assert_eq!(u64::from_be_bytes(p[21..29].try_into().unwrap()), 10_000);
        // echo
        let r = s.handle(&f(&msg(b'E', &[1, 2, 3])), t).unwrap();
        let ip = pkt::parse_ipv4(&r[0][14..]).unwrap();
        assert_eq!(pkt::parse_udp(ip.payload).unwrap().payload, &msg(b'e', &[1, 2, 3])[..]);
    }
}

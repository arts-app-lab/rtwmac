//! Hardware test harness for bandwidth + firmware rate adaptation: associate
//! (wifi-sta, no host networking), widen the channel, register the peer, then
//! DHCP-discover + ping the router with big packets and report RX/TX rates.
//! cargo run --release -p rtw-usb --example link -- <ssid> <psk-file> [secs] [20|40|80|max] [fixed]
//! Extra flags: ch=N (scan only N), blast, tcp=IP[/host/path], echo=IP, rate=MS (one small
//! ping every MS ms instead of the flood), roam_rssi=DBM, roam_hyst=DB, noroam,
//! roamtest=SECS (every SECS avoid the current BSSID -> forced roam), avoid=MAC,
//! noht40 (no 40 MHz on 2.4 GHz).
use std::collections::BTreeMap;
use std::io::Read;
use std::time::{Duration, Instant};

use rtw_usb::{Bandwidth, ChanOpts, Device, PeerCaps, Rate, TxOpts};
use wifi_sta::{Action, Station, StationConfig, TxKind};

fn bw_of(w: wifi_sta::ChanWidth) -> Bandwidth {
    match w {
        wifi_sta::ChanWidth::W20 => Bandwidth::Bw20,
        wifi_sta::ChanWidth::W40 => Bandwidth::Bw40,
        wifi_sta::ChanWidth::W80 => Bandwidth::Bw80,
    }
}

fn peer_caps(p: &wifi_sta::PeerInfo, b: Option<&wifi_sta::Bss>) -> PeerCaps {
    let ht = b.and_then(|b| b.ht_caps);
    PeerCaps {
        bssid: p.bssid,
        aid: p.aid,
        bw: bw_of(p.width),
        legacy_rates: p.legacy_rates.clone(),
        ht: p.ht,
        ht_mcs_mask: p.ht_mcs_mask,
        vht: p.vht,
        vht_max_mcs_1ss: p.vht_max_mcs_1ss,
        sgi20: p.sgi20,
        sgi40: p.sgi40,
        sgi80: p.sgi80,
        ampdu_factor: ht.map(|h| h.ampdu_params & 3).unwrap_or(0),
        ampdu_density: ht.map(|h| (h.ampdu_params >> 2) & 7).unwrap_or(0),
        ldpc: p.ldpc,
    }
}

fn fmt_mac(m: &[u8; 6]) -> String {
    m.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

fn csum(d: &[u8]) -> u16 {
    let mut s: u32 = 0;
    for c in d.chunks(2) {
        s += u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32;
    }
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

fn ipv4(src: [u8; 4], dst: [u8; 4], proto: u8, payload: &[u8]) -> Vec<u8> {
    let mut h = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, proto, 0, 0];
    h[2..4].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
    h.extend_from_slice(&src);
    h.extend_from_slice(&dst);
    let c = csum(&h);
    h[10..12].copy_from_slice(&c.to_be_bytes());
    h.extend_from_slice(payload);
    h
}

fn eth(dst: [u8; 6], src: [u8; 6], ty: u16, p: &[u8]) -> Vec<u8> {
    let mut e = dst.to_vec();
    e.extend_from_slice(&src);
    e.extend_from_slice(&ty.to_be_bytes());
    e.extend_from_slice(p);
    e
}

fn dhcp_discover(mac: [u8; 6]) -> Vec<u8> {
    let mut d = vec![0u8; 236];
    d[0] = 1;
    d[1] = 1;
    d[2] = 6;
    d[4..8].copy_from_slice(&[0x12, 0x34, 0x56, 0x78]);
    d[10] = 0x80;
    d[28..34].copy_from_slice(&mac);
    d.extend_from_slice(&[99, 130, 83, 99, 53, 1, 1, 55, 2, 1, 3, 255]);
    let mut udp = vec![0, 68, 0, 67, 0, 0, 0, 0];
    udp[4..6].copy_from_slice(&((8 + d.len()) as u16).to_be_bytes());
    udp.extend_from_slice(&d);
    eth([0xff; 6], mac, 0x0800, &ipv4([0; 4], [255; 4], 17, &udp))
}

fn tcp_seg(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, seq: u32, ack: u32, flags: u8, opts: &[u8], data: &[u8]) -> Vec<u8> {
    let hl = 20 + opts.len();
    let mut t = Vec::with_capacity(hl + data.len());
    t.extend_from_slice(&sport.to_be_bytes());
    t.extend_from_slice(&dport.to_be_bytes());
    t.extend_from_slice(&seq.to_be_bytes());
    t.extend_from_slice(&ack.to_be_bytes());
    t.push(((hl / 4) as u8) << 4);
    t.push(flags);
    t.extend_from_slice(&0xffffu16.to_be_bytes());
    t.extend_from_slice(&[0, 0, 0, 0]);
    t.extend_from_slice(opts);
    t.extend_from_slice(data);
    let mut ph = src.to_vec();
    ph.extend_from_slice(&dst);
    ph.extend_from_slice(&[0, 6]);
    ph.extend_from_slice(&(t.len() as u16).to_be_bytes());
    ph.extend_from_slice(&t);
    let c = csum(&ph);
    t[16..18].copy_from_slice(&c.to_be_bytes());
    ipv4(src, dst, 6, &t)
}

struct Tcp {
    server: [u8; 4],
    host: String,
    path: String,
    sport: u16,
    iss: u32,
    rcv_nxt: Option<u32>,
    started: Option<Instant>,
    bytes: u64,
    total: u64,
    ooo: u64,
    done: bool,
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let ssid = a.get(1).cloned().unwrap_or("MyNetwork".into());
    let psk_file = a.get(2).cloned().unwrap_or(format!("{}/.rtwmac-psk", std::env::var("HOME").unwrap()));
    let secs: u64 = a.get(3).and_then(|s| s.parse().ok()).unwrap_or(15);
    let want_bw = a.get(4).cloned().unwrap_or("max".into());
    let fixed = a.get(5).is_some_and(|s| s == "fixed");
    // extra flag: "blast" = UDP flood instead of pings (wifi-sta runs ADDBA itself)
    let blast = a.iter().any(|s| s == "blast");
    let noagg = a.iter().any(|s| s == "noagg");
    // "nousbagg": one bulk transfer per frame (no USB TX aggregation)
    let usbagg = !a.iter().any(|s| s == "nousbagg");
    let mut tx_bytes = 0u64;
    let psk = std::fs::read_to_string(&psk_file).expect("psk file");
    let psk = psk.lines().next().unwrap_or("").trim().to_string();

    let fw = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../firmware/rtw8821a_fw.bin")).unwrap();
    let mut dev = Device::open().unwrap();
    dev.init(&fw).unwrap();
    let me = dev.mac_addr();
    // "rxagg=SIZE/TIMEOUT": USB RX aggregation threshold / timeout override (hex ok)
    if let Some(v) = a.iter().find_map(|s| s.strip_prefix("rxagg=")) {
        let p = |x: &str| if let Some(h) = x.strip_prefix("0x") { u8::from_str_radix(h, 16).unwrap() } else { x.parse().unwrap() };
        let (sz, to) = v.split_once('/').unwrap();
        dev.set_rx_aggregation_params(p(sz), p(to));
    }
    let mut seed = [0u8; 32];
    std::fs::File::open("/dev/urandom").unwrap().read_exact(&mut seed).unwrap();
    let mut cfg = StationConfig::new(me, seed);
    cfg.rx_ampdu = !a.iter().any(|s| s == "norxagg");
    // "noamsdu": no TX A-MSDU (blast sends each loop's frames as one batch)
    cfg.tx_amsdu = !a.iter().any(|s| s == "noamsdu");
    // "ch=157": scan only that channel (repeatable band/channel for A/B runs)
    if let Some(c) = a.iter().find_map(|s| s.strip_prefix("ch=")).and_then(|s| s.parse::<u8>().ok()) {
        cfg.channels = vec![wifi_sta::ScanChannel { channel: c, passive: false }];
    }
    cfg.auth_timeout = Duration::from_millis(900);
    cfg.assoc_timeout = Duration::from_millis(600);
    cfg.ht40_2g = !a.iter().any(|s| s == "noht40");
    // "noprobe": use A-MSDU without checking that the AP de-aggregates it
    cfg.amsdu_probe = !a.iter().any(|s| s == "noprobe");
    cfg.roam.enabled = !a.iter().any(|s| s == "noroam");
    if let Some(v) = a.iter().find_map(|s| s.strip_prefix("roam_rssi=")).and_then(|s| s.parse().ok()) {
        cfg.roam.rssi_threshold = v;
        cfg.roam.weak_scan_interval = Duration::from_secs(5);
        cfg.roam.min_interval = Duration::from_secs(5);
    }
    if let Some(v) = a.iter().find_map(|s| s.strip_prefix("roam_hyst=")).and_then(|s| s.parse().ok()) {
        cfg.roam.hysteresis = v;
    }
    let parse_mac = |m: &str| -> [u8; 6] {
        let v: Vec<u8> = m.split(':').map(|x| u8::from_str_radix(x, 16).unwrap()).collect();
        v.try_into().unwrap()
    };
    cfg.roam.avoid = a.iter().filter_map(|s| s.strip_prefix("avoid=")).map(|m| parse_mac(m)).collect();
    let roamtest: Option<u64> = a.iter().find_map(|s| s.strip_prefix("roamtest=")).and_then(|s| s.parse().ok());
    let ping_every: Option<u64> = a.iter().find_map(|s| s.strip_prefix("rate=")).and_then(|s| s.parse().ok());
    let mut sta = Station::new(cfg, Instant::now());
    sta.connect(ssid.as_bytes(), Some(psk.as_bytes()));
    let t0 = Instant::now();
    let log = |m: String| eprintln!("[{:>7.3}] {m}", t0.elapsed().as_secs_f64());

    let mut up_at: Option<Instant> = None;
    let mut my_ip: Option<[u8; 4]> = None;
    let mut router: Option<([u8; 4], Option<[u8; 6]>)> = None;
    let mut rx_rates: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let (mut pings, mut pongs, mut rx_bytes) = (0u64, 0u64, 0u64);
    let mut last_ping = Instant::now();
    let mut last_disc = Instant::now() - Duration::from_secs(10);
    let mut bssid = [0u8; 6];
    let mut last_report = Instant::now();
    let mut sent_at: std::collections::HashMap<u16, Instant> = Default::default();
    let mut rtts: Vec<f64> = Vec::new();
    let mut all_rtts: Vec<f64> = Vec::new();
    let mut tcp: Option<Tcp> = a.iter().find_map(|s| s.strip_prefix("tcp=")).map(|v| {
        let mut it = v.splitn(3, '/');
        let ip = it.next().unwrap();
        let host = it.next().unwrap_or("ipv4.download.thinkbroadband.com");
        let path = format!("/{}", it.next().unwrap_or("1GB.zip"));
        let o: Vec<u8> = ip.split('.').map(|x| x.parse().unwrap()).collect();
        Tcp { server: [o[0], o[1], o[2], o[3]], host: host.to_string(), path, sport: 40000 + (std::process::id() % 20000) as u16,
               iss: 0x1000_0000, rcv_nxt: None, started: None, bytes: 0, total: 0, ooo: 0, done: false }
    });
    let mut tcp_rtt_ping = Instant::now();
    // firmware TX rate (last RA report) sampled every 100 ms while the link is up
    let mut ra_hist: BTreeMap<String, u64> = BTreeMap::new();
    let mut last_ra_sample = Instant::now();
    let inflight: u64 = a.iter().find_map(|s| s.strip_prefix("inflight=")).and_then(|s| s.parse().ok()).unwrap_or(32);
    // ping accounting: in flight = sent_at.len(); unanswered after 1 s = lost
    let mut lost = 0u64;
    let mut last_pong_at: Option<Instant> = None;
    let mut max_gap = Duration::ZERO;
    let mut gaps: Vec<(f64, f64)> = Vec::new(); // (at s, gap ms) for gaps > 100 ms
    let mut last_avoid = Instant::now();
    let mut roam_log: Vec<String> = Vec::new();
    // every ping: (seq, sent at s, rtt ms) for the per-roam timeline
    let mut ping_hist: Vec<(u16, f64, Option<f64>)> = Vec::new();
    let mut roam_times: Vec<f64> = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(60 + secs);
    while Instant::now() < deadline {
        if let Some(t) = up_at {
            if t.elapsed() > Duration::from_secs(secs) {
                break;
            }
        }
        let mut n = 0;
        while let Some(f) = dev.recv(if n == 0 { Duration::from_millis(2) } else { Duration::ZERO }).unwrap() {
            n += 1;
            if !f.fcs_ok {
                continue;
            }
            if up_at.is_some() && f.data.len() > 200 && f.data[10..16] == bssid && (f.data[0] >> 2) & 3 == 2 {
                let e = rx_rates.entry(format!("{:?} {}MHz", f.rate, f.bw.mhz())).or_default();
                e.0 += 1;
                e.1 += f.data.len() as u64;
                rx_bytes += f.data.len() as u64;
            }
            if sta.is_roaming() && f.data.len() >= 24 && matches!(f.data[0], 0xb0 | 0x10 | 0x30 | 0xc0 | 0xa0) && f.data[4..10] == me {
                log(format!("RX mgmt {:#04x} from {} body {:02x?}", f.data[0], fmt_mac(&f.data[10..16].try_into().unwrap()), &f.data[24..f.data.len().min(32)]));
            }
            if f.data.len() >= 27 && f.data[0] == 0xd0 && f.data[24] == 5 {
                log(format!("RM action {} from {} len {}: {:02x?}", f.data[25], fmt_mac(&f.data[10..16].try_into().unwrap()), f.data.len(), &f.data[24..f.data.len().min(60)]));
            }
            // log ADDBA responses (action, category 3, action 1) from the AP
            if f.data.len() >= 24 + 9 && f.data[0] == 0xd0 && f.data[24] == 3 && f.data[25] == 1 && f.data[10..16] == bssid {
                let status = u16::from_le_bytes([f.data[27], f.data[28]]);
                let params = u16::from_le_bytes([f.data[29], f.data[30]]);
                log(format!("ADDBA response: status {status} tid {} buf {} amsdu {}", (params >> 2) & 0xf, params >> 6, params & 1));
            }
            sta.rx_owned(f.data, f.rssi_dbm, f.channel);
        }
        sta.tick(Instant::now());
        while let Some(act) = sta.poll_action() {
            match act {
                Action::Tx(f, h) => {
                    let rate = match h.kind {
                        TxKind::Data if !fixed => Rate::Auto,
                        TxKind::Data => Rate::Mcs(4),
                        _ => Rate::lowest_for_channel(dev.channel()),
                    };
                    if sta.is_roaming() && f.len() >= 24 && matches!(f[0], 0xb0 | 0x20 | 0x00 | 0xc0 | 0xa0) {
                        log(format!("TX mgmt {:#04x} to {} ({} bytes)", f[0], fmt_mac(&f[4..10].try_into().unwrap()), f.len()));
                    }
                    if f.len() >= 27 && f[0] == 0xd0 && f[24] == 5 {
                        log(format!("TX RM action {} token {} to {}", f[25], f[26], fmt_mac(&f[4..10].try_into().unwrap())));
                    }
                    if h.kind == TxKind::Data && f.len() >= 24 {
                        tx_bytes += f.len() as u64;
                    }
                    let _ = if usbagg { dev.send_queued(&f, TxOpts { rate, no_ack: h.no_ack, retries: 8, ampdu: h.ampdu && !noagg }) } else { dev.send(&f, TxOpts { rate, no_ack: h.no_ack, retries: 8, ampdu: h.ampdu && !noagg }) };
                }
                Action::SetChannel { primary, width, center, scan } => {
                    let mut bw = bw_of(width);
                    if want_bw == "20" { bw = Bandwidth::Bw20 }
                    if want_bw == "40" { bw = bw.min(Bandwidth::Bw40) }
                    let center = (bw == bw_of(width)).then_some(center);
                    if bw != Bandwidth::Bw20 { log(format!("set_channel({primary}, {bw:?}, center {center:?})")); }
                    if scan && up_at.is_some() && std::env::var_os("LINK_LOG_SCAN").is_some() { log(format!("scan visit ch {primary}")); }
                    let t = Instant::now();
                    dev.set_channel_opts(primary, bw, ChanOpts { center, scan }).unwrap();
                    if t.elapsed() > Duration::from_millis(30) { log(format!("set_channel took {} ms", t.elapsed().as_millis())); }
                }
                Action::Roamed { from, to } => {
                    let r = sta.roam_stats();
                    let b = sta.bss().unwrap();
                    let m = format!("ROAMED {} -> {} ch {} rssi {} in {} ms (roams {} failed {} bg scans {} visits {} held drops {})",
                        fmt_mac(&from), fmt_mac(&to), b.channel, b.rssi, r.last.map(|l| l.2.as_millis()).unwrap_or(0),
                        r.roams, r.roam_failures, r.bg_scans, r.off_channel_visits, r.held_drops);
                    log(m.clone());
                    roam_log.push(format!("[{:>7.3}] {m}", t0.elapsed().as_secs_f64()));
                    roam_times.push(t0.elapsed().as_secs_f64());
                    bssid = to;
                }
                Action::PeerCaps(info) => {
                    let mut caps = peer_caps(&info, sta.bss());
                    caps.bw = caps.bw.min(dev.bandwidth());
                    log(format!("set_peer: bw {:?} vht {:?} ht {} mcs {:#x} sgi {}/{}/{} ldpc {} ampdu f{} d{} rates {:?}", caps.bw, caps.vht_max_mcs_1ss,
                        caps.ht, caps.ht_mcs_mask, caps.sgi20, caps.sgi40, caps.sgi80, caps.ldpc, caps.ampdu_factor, caps.ampdu_density, caps.legacy_rates));
                    dev.set_peer(&caps).unwrap();
                }
                Action::SetBssid(b) => dev.set_bssid(b).unwrap(),
                Action::LinkUp => {
                    let b = sta.bss().unwrap();
                    bssid = b.bssid;
                    log(format!("link up {} ch {} rssi {} bw {:?} (rrm {:?}, ht op {:?}, 20/40 coex {:?})", fmt_mac(&b.bssid), b.channel, b.rssi, dev.bandwidth(), b.rrm, b.ht_oper, b.coex_2040));
                    up_at = Some(Instant::now());
                }
                Action::LinkDown(r) => {
                    log(format!("link down {r:?}"));
                    up_at = None;
                }
                Action::DeliverEth(e) => {
                    if e.len() < 14 {
                        continue;
                    }
                    let ty = u16::from_be_bytes([e[12], e[13]]);
                    let p = &e[14..];
                    if ty == 0x0800 && p.len() > 28 && p[9] == 17 && p[22..24] == [0, 68] && my_ip.is_none() {
                        let d = &p[28..];
                        if d.len() > 240 && d[4..8] == [0x12, 0x34, 0x56, 0x78] {
                            let ip = [d[16], d[17], d[18], d[19]];
                            let mut o = &d[240..];
                            while o.len() >= 2 && o[0] != 255 {
                                if o[0] == 3 && o[1] >= 4 {
                                    router = Some(([o[2], o[3], o[4], o[5]], None));
                                }
                                o = &o[(2 + o[1] as usize).min(o.len())..];
                            }
                            my_ip = Some(ip);
                            // "direct": the TCP server is on the LAN; ARP for it instead of the router
                            if let (true, Some(t)) = (a.iter().any(|s| s == "direct"), tcp.as_ref()) {
                                router = Some((t.server, None));
                            }
                            // "echo=IP": ping / blast a LAN host instead of the router
                            if let Some(v) = a.iter().find_map(|s| s.strip_prefix("echo=")) {
                                let o: Vec<u8> = v.split('.').map(|x| x.parse().unwrap()).collect();
                                router = Some(([o[0], o[1], o[2], o[3]], None));
                            }
                            log(format!("dhcp offer: ip {ip:?} router {:?}", router.map(|r| r.0)));
                        }
                    } else if ty == 0x0806 && p.len() >= 28 {
                        let op = u16::from_be_bytes([p[6], p[7]]);
                        let spa = [p[14], p[15], p[16], p[17]];
                        let tpa = [p[24], p[25], p[26], p[27]];
                        if op == 2 {
                            if let Some(r) = router.as_mut() {
                                if r.0 == spa && r.1.is_none() {
                                    r.1 = Some(p[8..14].try_into().unwrap());
                                    log("router arp resolved".into());
                                }
                            }
                        } else if op == 1 && Some(tpa) == my_ip {
                            let mut rep = p[..8].to_vec();
                            rep[7] = 2;
                            rep.extend_from_slice(&me);
                            rep.extend_from_slice(&tpa);
                            rep.extend_from_slice(&p[8..14]);
                            rep.extend_from_slice(&spa);
                            let f = eth(p[8..14].try_into().unwrap(), me, 0x0806, &rep);
                            sta.send_eth(&f);
                        }
                    } else if ty == 0x0800 && p.len() > 40 && p[9] == 6 && tcp.is_some() {
                        let t = tcp.as_mut().unwrap();
                        let ihl = (p[0] & 0xf) as usize * 4;
                        let tl = u16::from_be_bytes([p[2], p[3]]) as usize;
                        let th = &p[ihl..tl.min(p.len())];
                        if u16::from_be_bytes([th[2], th[3]]) != t.sport { continue; }
                        let seq = u32::from_be_bytes([th[4], th[5], th[6], th[7]]);
                        let fl = th[13];
                        let doff = (th[12] >> 4) as usize * 4;
                        let data_len = th.len().saturating_sub(doff) as u32;
                        let (Some(ip), Some((_, Some(rmac)))) = (my_ip, router) else { continue };
                        if fl & 0x12 == 0x12 && t.rcv_nxt.is_none() {
                            t.rcv_nxt = Some(seq.wrapping_add(1));
                            let req = format!("GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: curl/8.7.1\r\nAccept: */*\r\nConnection: close\r\n\r\n", t.path, t.host);
                            sta.send_eth(&eth(rmac, me, 0x0800, &tcp_seg(ip, t.server, t.sport, 80, t.iss.wrapping_add(1), seq.wrapping_add(1), 0x18, &[], req.as_bytes())));
                            t.started = Some(Instant::now());
                            t.iss = t.iss.wrapping_add(req.len() as u32);
                            log("tcp connected, GET sent".into());
                        } else if let Some(nxt) = t.rcv_nxt {
                            if data_len > 0 || fl & 1 != 0 {
                                if seq == nxt && t.total == 0 && data_len > 0 {
                                    log(format!("http: {:?}", String::from_utf8_lossy(&th[doff..]).lines().next()));
                                }
                                if seq == nxt {
                                    let adv = data_len + (fl & 1) as u32;
                                    t.rcv_nxt = Some(nxt.wrapping_add(adv));
                                    t.bytes += data_len as u64;
                                    t.total += data_len as u64;
                                    if fl & 1 != 0 { t.done = true; log("tcp FIN".into()); }
                                } else {
                                    t.ooo += 1;
                                }
                                let a = t.rcv_nxt.unwrap();
                                sta.send_eth(&eth(rmac, me, 0x0800, &tcp_seg(ip, t.server, t.sport, 80, t.iss.wrapping_add(1 + 0), a, 0x10, &[], &[])));
                            }
                        }
                    } else if ty == 0x0800 && p.len() > 28 && p[9] == 1 && p[20] == 0 {
                        let sq = u16::from_be_bytes([p[26], p[27]]);
                        if let Some(t) = sent_at.remove(&sq) {
                            pongs += 1;
                            rtts.push(t.elapsed().as_secs_f64() * 1e3);
                            if let Some(e) = ping_hist.iter_mut().rev().take(200).find(|e| e.0 == sq) {
                                e.2 = Some(t.elapsed().as_secs_f64() * 1e3);
                            }
                            if let Some(l) = last_pong_at {
                                let g = l.elapsed();
                                max_gap = max_gap.max(g);
                                if g > Duration::from_millis(100) {
                                    gaps.push((t0.elapsed().as_secs_f64(), g.as_secs_f64() * 1e3));
                                }
                            }
                            last_pong_at = Some(Instant::now());
                        }
                    }
                }
                _ => {}
            }
        }
        dev.flush_tx();
        if let (Some(secs), Some(_)) = (roamtest, up_at) {
            if last_avoid.elapsed() > Duration::from_secs(secs) && !sta.is_roaming() && sta.state() == wifi_sta::State::Connected {
                last_avoid = Instant::now();
                let cur = sta.bss().unwrap().bssid;
                log(format!("roamtest: avoiding current {}", fmt_mac(&cur)));
                sta.set_avoid(vec![cur]);
            }
        }
        if up_at.is_some() {
            if my_ip.is_none() && last_disc.elapsed() > Duration::from_secs(2) {
                last_disc = Instant::now();
                sta.send_eth(&dhcp_discover(me));
            }
            if let (Some(ip), Some((rip, rmac))) = (my_ip, router) {
                match rmac {
                    None if last_ping.elapsed() > Duration::from_millis(500) => {
                        last_ping = Instant::now();
                        let mut arp = vec![0, 1, 8, 0, 6, 4, 0, 1];
                        arp.extend_from_slice(&me);
                        arp.extend_from_slice(&ip);
                        arp.extend_from_slice(&[0; 6]);
                        arp.extend_from_slice(&rip);
                        sta.send_eth(&eth([0xff; 6], me, 0x0806, &arp));
                    }
                    Some(rmac) if tcp.is_some() => {
                        let t = tcp.as_mut().unwrap();
                        if t.rcv_nxt.is_none() && last_ping.elapsed() > Duration::from_secs(1) {
                            last_ping = Instant::now();
                            // SYN: MSS 1460, NOP, window scale 8
                            let opts = [2, 4, 0x05, 0xb4, 1, 3, 3, 8];
                            sta.send_eth(&eth(rmac, me, 0x0800, &tcp_seg(ip, t.server, t.sport, 80, t.iss, 0, 0x02, &opts, &[])));
                            log("tcp SYN".into());
                        }
                        // latency probe to the router every 100 ms
                        if tcp_rtt_ping.elapsed() > Duration::from_millis(100) {
                            tcp_rtt_ping = Instant::now();
                            pings += 1;
                            sent_at.insert(pings as u16, Instant::now());
                            let mut icmp = vec![8, 0, 0, 0, 0x42, 0x42];
                            icmp.extend_from_slice(&(pings as u16).to_be_bytes());
                            icmp.extend(std::iter::repeat_n(0xa5, 56));
                            let c = csum(&icmp);
                            icmp[2..4].copy_from_slice(&c.to_be_bytes());
                            sta.send_eth(&eth(rmac, me, 0x0800, &ipv4(ip, rip, 1, &icmp)));
                        }
                        if t.done { break; }
                    }
                    Some(rmac) if blast => {
                        let mut udp = vec![0x30, 0x39, 0, 9, 0, 0, 0, 0];
                        udp.extend(std::iter::repeat_n(0x5a, 1472));
                        let l = udp.len() as u16;
                        udp[4..6].copy_from_slice(&l.to_be_bytes());
                        let f = eth(rmac, me, 0x0800, &ipv4(ip, rip, 17, &udp));
                        // one batch per loop, like a feth read: A-MSDU packs it
                        sta.send_eth_batch(std::iter::repeat_n(f.as_slice(), 64));
                    }
                    Some(rmac) => {
                        // Unanswered for 1 s = lost. (The old accounting only reopened the
                        // window while no pong had ever arrived, so after 32 losses on a
                        // lossy link the flood stopped for good: the "ping stall".)
                        let n0 = sent_at.len();
                        sent_at.retain(|_, t| t.elapsed() < Duration::from_secs(1));
                        lost += (n0 - sent_at.len()) as u64;
                        let mut send = |pings: &mut u64, sent_at: &mut std::collections::HashMap<u16, Instant>, size: usize| {
                            *pings += 1;
                            sent_at.insert(*pings as u16, Instant::now());
                            ping_hist.push((*pings as u16, t0.elapsed().as_secs_f64(), None));
                            let mut icmp = vec![8, 0, 0, 0, 0x42, 0x42];
                            icmp.extend_from_slice(&(*pings as u16).to_be_bytes());
                            icmp.extend(std::iter::repeat_n(0xa5, size));
                            let c = csum(&icmp);
                            icmp[2..4].copy_from_slice(&c.to_be_bytes());
                            sta.send_eth(&eth(rmac, me, 0x0800, &ipv4(ip, rip, 1, &icmp)));
                        };
                        match ping_every {
                            // one small ping every N ms (roam continuity)
                            Some(ms) => {
                                if last_ping.elapsed() >= Duration::from_millis(ms) {
                                    last_ping = Instant::now();
                                    send(&mut pings, &mut sent_at, 56);
                                }
                            }
                            // keep `inflight` 1400-byte pings outstanding
                            None => {
                                while (sent_at.len() as u64) < inflight {
                                    send(&mut pings, &mut sent_at, 1400);
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            if last_ra_sample.elapsed() > Duration::from_millis(100) {
                last_ra_sample = Instant::now();
                let s = dev.stats();
                if let Some(r) = s.last_tx_rate {
                    *ra_hist.entry(format!("{r:?}{} {}MHz", if s.last_tx_sgi { " sgi" } else { "" }, s.last_tx_bw.mhz())).or_default() += 1;
                }
            }
            if last_report.elapsed() > Duration::from_secs(3) {
                last_report = Instant::now();
                let s = dev.stats();
                log(format!("tx {:.1} Mbit/s, tx {} rx {} pings {pings} rx_data {:.1} Mbit/s ra_rate {:?} sgi {} bw {:?} rssi {} c2h {} ra_rpts {}",
                    tx_bytes as f64 * 8.0 / 3e6, s.tx_frames, s.rx_frames, rx_bytes as f64 * 8.0 / 3e6, s.last_tx_rate, s.last_tx_sgi, s.last_tx_bw, s.peer_rssi, s.rx_c2h, s.ra_reports));
                let c = sta.rx_counters();
                rtts.sort_by(|a, b| a.partial_cmp(b).unwrap());
                let pct = |q: f64| rtts.get(((rtts.len() as f64 * q) as usize).min(rtts.len().saturating_sub(1))).copied().unwrap_or(0.0);
                log(format!("  rtt n={} p50 {:.1} p90 {:.1} p99 {:.1} max {:.1} ms | pings {pings} pongs {pongs} lost {lost} max gap {} ms | crc {} usb_err {} drop {} | sta {:?}",
                    rtts.len(), pct(0.5), pct(0.9), pct(0.99), rtts.last().copied().unwrap_or(0.0), max_gap.as_millis(), s.rx_crc_errors, s.usb_rx_errors, s.rx_dropped, c));
                let r = sta.roam_stats();
                log(format!("  amsdu verified {:?} (probes back {:#08b}) | roam: bss {} avg rssi {:?} bg scans {} visits {} roams {} failed {} cands {:?} neighbors {:?}",
                    sta.amsdu_verified(), sta.amsdu_probe_seen(), sta.bss().map(|b| format!("{} ch {}", fmt_mac(&b.bssid), b.channel)).unwrap_or_default(), sta.rssi_avg(), r.bg_scans, r.off_channel_visits, r.roams, r.roam_failures,
                    sta.roam_candidates().iter().map(|(b, _)| format!("{} ch{} {}", fmt_mac(&b.bssid), b.channel, b.rssi)).collect::<Vec<_>>(),
                    sta.neighbors().iter().map(|n| format!("{} ch{}", fmt_mac(&n.bssid), n.channel)).collect::<Vec<_>>()));
                all_rtts.extend(rtts.drain(..));
                if let Some(t) = tcp.as_mut() {
                    log(format!("  tcp goodput {:.1} Mbit/s (total {:.1} MB, out-of-order segs {})", t.bytes as f64 * 8.0 / 3e6, t.total as f64 / 1e6, t.ooo));
                    t.bytes = 0;
                }
                rx_bytes = 0;
                tx_bytes = 0;
            }
        }
    }
    eprintln!("pings {pings} pongs {pongs} lost {lost} (unanswered now {}), max pong gap {} ms", sent_at.len(), max_gap.as_millis());
    for (at, g) in &gaps {
        eprintln!("  pong gap at {at:.3}s: {g:.0} ms");
    }
    for l in &roam_log {
        eprintln!("{l}");
    }
    let lost_at: Vec<String> = ping_hist.iter().filter(|e| e.2.is_none()).map(|e| format!("{:.3}", e.1)).collect();
    eprintln!("lost pings sent at: {}", lost_at.join(" "));
    if std::env::var_os("LINK_LOG_SCAN").is_some() {
        for e in &ping_hist {
            eprintln!("  ping {} at {:.3} rtt {:?}", e.0, e.1, e.2);
        }
    }
    for rt in &roam_times {
        let line: Vec<String> = ping_hist
            .iter()
            .filter(|e| e.1 > rt - 0.6 && e.1 < rt + 1.2)
            .map(|e| format!("{:+.0}:{}", (e.1 - rt) * 1e3, e.2.map(|r| format!("{r:.0}")).unwrap_or("X".into())))
            .collect();
        eprintln!("pings around roam at {rt:.3} (sent ms rel. to Roamed : rtt ms | X lost): {}", line.join(" "));
    }
    eprintln!("data frames from AP (>200 B) by rate/bw:");
    for (k, (n, b)) in rx_rates {
        eprintln!("  {k}: {n} frames, {b} bytes");
    }
    let n: u64 = ra_hist.values().sum();
    eprintln!("firmware TX rate (RA report) samples, 100 ms apart:");
    for (k, v) in &ra_hist {
        eprintln!("  {k}: {v} ({:.0}%)", *v as f64 * 100.0 / n.max(1) as f64);
    }
    if std::env::var_os("RTWMAC_RF_DEBUG").is_some() {
        let r = dev.rf_status();
        eprintln!("rf: iqk {:?} thermal {}/{} (efuse {}) igi {:#x} fa ofdm {} cck {} cca {}", r.iqk, r.thermal, r.thermal_avg, r.thermal_efuse, r.igi, r.fa_ofdm, r.fa_cck, r.cca);
    }
    eprintln!("final stats: {:?}", dev.stats());
    sta.disconnect();
    for a in sta.drain_actions().collect::<Vec<_>>() {
        if let Action::Tx(f, h) = a {
            let _ = dev.send(&f, TxOpts { rate: Rate::lowest_for_channel(dev.channel()), no_ack: h.no_ack, retries: 2, ampdu: false });
        }
    }
    std::thread::sleep(Duration::from_millis(100));
}

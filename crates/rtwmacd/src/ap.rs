//! `rtwmac ap`: run the dongle as a WPA2 access point.
//!
//!   rtwmac ap --ssid NAME [--psk-file F | --open] [--channel 36] [--width 20|40|80]
//!             [--uplink en0] [--no-net] [--sw-beacon]
//!
//! Normal mode (root): a feth interface carries the AP's LAN to macOS as
//! 192.168.50.1/24, the daemon serves DHCP on it, and pf NATs the subnet out
//! of the uplink. `--no-net` (no root): the daemon answers DHCP and ARP/ping
//! for 192.168.50.1 itself, nothing reaches the host.

use std::collections::HashMap;
use std::io::Read;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use feth_net::{EthIface, fmt_mac};
use rtw_usb::{Bandwidth, PeerCaps, Rate, TxOpts};
use wifi_sta::{AccessPoint, ApAction, ApConfig, ApTxHint, ChanWidth, PeerInfo, TxKind};

use super::txq::{self, Codel, TxQueue};
use super::{DevCmd, Ev, Res, STOP, admit, cpu_percent, bandwidth, log, on_signal, open_device, read_psk, spawn_feth_reader, spawn_tx_thread, txq_report};

pub(crate) const GW: Ipv4Addr = Ipv4Addr::new(192, 168, 50, 1);
pub(crate) const SUBNET: &str = "192.168.50.0/24";

pub(crate) struct Opts {
    pub(crate) ssid: String,
    pub(crate) psk_file: Option<String>,
    pub(crate) open: bool,
    pub(crate) channel: u8,
    pub(crate) width: Option<u32>,
    pub(crate) uplink: String,
    pub(crate) no_net: bool,
    pub(crate) sw_beacon: bool,
    pub(crate) tx_amsdu: bool,
}

fn parse(args: &[String]) -> Res<Opts> {
    let mut o = Opts {
        ssid: String::new(),
        psk_file: None,
        open: false,
        channel: 36,
        width: None,
        uplink: "en0".into(),
        no_net: false,
        sw_beacon: false,
        tx_amsdu: true,
    };
    let mut i = 0;
    let val = |i: &mut usize| -> Res<String> {
        *i += 1;
        args.get(*i).cloned().ok_or_else(|| format!("{} needs a value", args[*i - 1]).into())
    };
    while i < args.len() {
        match args[i].as_str() {
            "--ssid" => o.ssid = val(&mut i)?,
            "--psk-file" => o.psk_file = Some(val(&mut i)?),
            "--open" => o.open = true,
            "--channel" => o.channel = val(&mut i)?.parse()?,
            "--width" => o.width = Some(val(&mut i)?.parse()?),
            "--uplink" => o.uplink = val(&mut i)?,
            "--no-net" => o.no_net = true,
            "--sw-beacon" => o.sw_beacon = true,
            "--no-amsdu" => o.tx_amsdu = false,
            a => return Err(format!("unknown option {a}").into()),
        }
        i += 1;
    }
    if o.ssid.is_empty() || o.ssid.len() > 32 {
        return Err("--ssid NAME (1-32 bytes) is required".into());
    }
    Ok(o)
}

fn chan_width(mhz: u32) -> Res<ChanWidth> {
    Ok(match mhz {
        20 => ChanWidth::W20,
        40 => ChanWidth::W40,
        80 => ChanWidth::W80,
        _ => return Err("--width must be 20, 40 or 80".into()),
    })
}

/// Client capabilities (from wifi-sta, plus the HT A-MPDU parameters we saw
/// in its association request) -> firmware rate adaptation input.
pub(crate) fn client_caps(p: &PeerInfo, ampdu_params: Option<u8>, chan_bw: Bandwidth) -> PeerCaps {
    PeerCaps {
        bssid: p.bssid,
        aid: p.aid,
        bw: bandwidth(p.width).min(chan_bw),
        legacy_rates: p.legacy_rates.clone(),
        ht: p.ht,
        ht_mcs_mask: p.ht_mcs_mask,
        vht: p.vht,
        vht_max_mcs_1ss: p.vht_max_mcs_1ss,
        sgi20: p.sgi20,
        sgi40: p.sgi40,
        sgi80: p.sgi80,
        ampdu_factor: ampdu_params.map(|a| a & 3).unwrap_or(0),
        ampdu_density: ampdu_params.map(|a| (a >> 2) & 7).unwrap_or(7),
        ldpc: p.ldpc,
    }
}

/// HT capabilities A-MPDU parameters byte from an (re)association request.
pub(crate) fn assoc_req_ampdu(f: &[u8]) -> Option<([u8; 6], u8)> {
    let fc = u16::from_le_bytes([*f.first()?, *f.get(1)?]);
    let (ty, st) = ((fc >> 2) & 3, (fc >> 4) & 0xf);
    if ty != 0 || !(st == 0 || st == 2) {
        return None;
    }
    let sa: [u8; 6] = f.get(10..16)?.try_into().ok()?;
    let mut i = 24 + 4 + if st == 2 { 6 } else { 0 };
    while i + 2 <= f.len() {
        let (id, len) = (f[i], f[i + 1] as usize);
        if i + 2 + len > f.len() {
            break;
        }
        if id == 45 && len >= 3 {
            return Some((sa, f[i + 4]));
        }
        i += 2 + len;
    }
    None
}

pub(crate) fn tx_opts(ch: u8, h: ApTxHint) -> TxOpts {
    let unicast_data = h.kind == TxKind::Data && h.aid.is_some();
    TxOpts {
        rate: if unicast_data { Rate::Auto } else { Rate::lowest_for_channel(ch) },
        no_ack: h.no_ack,
        retries: 8,
        ampdu: h.ampdu && unicast_data,
    }
}

pub(crate) fn is_dhcp_or_gw(lan: &lan::Lan, eth: &[u8]) -> bool {
    lan::pkt::is_dhcp_client_packet(eth) || lan.gw.is_some()
}

pub fn run(args: &[String]) -> Res<()> {
    let o = parse(args)?;
    let psk = if o.open { None } else { Some(read_psk(o.psk_file.as_deref())?) };
    run_opts(o, psk)
}

/// The AP run loop; returns after STOP is set (deauth, pf/forwarding/feth teardown) or on a fatal error.
pub(crate) fn run_opts(o: Opts, psk: Option<Vec<u8>>) -> Res<()> {
    let width = match o.width {
        Some(w) => chan_width(w)?,
        None if o.channel > 14 => ChanWidth::W80,
        None => ChanWidth::W20,
    };
    if !o.no_net && unsafe { libc::geteuid() } != 0 {
        return Err("rtwmac ap needs root for the network (feth + NAT); use --no-net for a root-free test".into());
    }

    let dev = Arc::new(open_device()?);
    let mac = dev.mac_addr();

    let mut seed = [0u8; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut seed)?;
    let mut cfg = ApConfig::new(mac, o.ssid.as_bytes(), psk.as_deref(), o.channel);
    cfg.width = width;
    cfg.software_beacons = o.sw_beacon;
    cfg.tx_amsdu = o.tx_amsdu;
    cfg.max_clients = 8;
    // Apple clients doze for a few ms at a time even mid-download (off-channel AWDL /
    // scans); 64 frames is under 3 ms at full rate, so buffer more before dropping.
    cfg.ps_queue_len = 512;
    let t0 = Instant::now();
    let mut ap = AccessPoint::new(cfg, seed, t0);
    let op_bw = bandwidth(ap.op_width());
    dev.set_channel_bw(o.channel, op_bw)?;
    dev.start_ap(ap.config().beacon_interval_tu)?;
    log(&format!(
        "AP {:?} on channel {} @ {} MHz, bssid {}, {}, {} beacons",
        o.ssid,
        o.channel,
        op_bw.mhz(),
        fmt_mac(&mac),
        if psk.is_some() { "WPA2-PSK" } else { "open" },
        if o.sw_beacon { "software" } else { "hardware" }
    ));

    // LAN services: DHCP always in the daemon; ARP/ping for the gateway only
    // when no host interface owns 192.168.50.1.
    let mut dns = Vec::new();
    let mut eth: Option<Arc<Mutex<EthIface>>> = None;
    let mut nat = None;
    if !o.no_net {
        let e = EthIface::create(mac, 1500)?;
        crate::nat::set_static_ip(e.name(), &GW.to_string(), "255.255.255.0")?;
        log(&format!("interface {} up as {GW}/24", e.name()));
        eth = Some(Arc::new(Mutex::new(e)));
        dns = crate::nat::uplink_dns(&o.uplink).into_iter().map(Ipv4Addr::from).collect();
        if dns.is_empty() {
            dns.push(Ipv4Addr::new(1, 1, 1, 1));
        }
        nat = Some(crate::nat::Nat::setup(SUBNET, &o.uplink)?);
    } else {
        dns.push(Ipv4Addr::new(1, 1, 1, 1));
    }
    let dhcp = lan::Dhcp::new(
        mac,
        GW,
        Ipv4Addr::new(255, 255, 255, 0),
        Ipv4Addr::new(192, 168, 50, 100),
        Ipv4Addr::new(192, 168, 50, 200),
        GW,
        dns.clone(),
        Duration::from_secs(12 * 3600),
    );
    let gw = if o.no_net { Some(lan::Gateway::new(mac, GW)) } else { None };
    let mut lan = lan::Lan::new(dhcp, gw);
    log(&format!(
        "DHCP {SUBNET}: pool .100-.200, router {GW}, DNS {}",
        dns.iter().map(|d| d.to_string()).collect::<Vec<_>>().join(", ")
    ));

    unsafe {
        libc::signal(libc::SIGINT, on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t);
        libc::signal(libc::SIGTERM, on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t);
    }

    let (ev_tx, ev_rx) = mpsc::channel::<Ev>();
    let usb_thread = {
        let dev = dev.clone();
        let ev_tx = ev_tx.clone();
        std::thread::Builder::new().name("usb-rx".into()).spawn(move || {
            while !STOP.load(Ordering::Relaxed) {
                let mut batch = Vec::new();
                match dev.recv_batch(Duration::from_millis(100), &mut batch, 256) {
                    Ok(0) => {}
                    Ok(_) => {
                        batch.retain(|f| f.fcs_ok);
                        if !batch.is_empty() && ev_tx.send(Ev::Rx(batch, Instant::now())).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = ev_tx.send(Ev::Fatal(format!("usb: {e}")));
                        break;
                    }
                }
            }
        })?
    };
    let txq = Arc::new(TxQueue::<DevCmd>::new());
    let eth_thread = eth.as_ref().map(|eth| spawn_feth_reader(eth.clone(), ev_tx.clone(), txq.clone()));
    let beacon_gen = Arc::new(AtomicU64::new(0));
    let beacons_loaded = Arc::new(AtomicU64::new(0));
    let tx_thread = spawn_tx_thread(dev.clone(), txq.clone(), ev_tx.clone(), beacon_gen.clone(), beacons_loaded.clone())?;
    let mut codel = Codel::default();
    // `--no-net`: built-in throughput test server for `rtwmac perf`
    let mut perf = o.no_net.then(|| crate::perf::Server::new(mac, GW));
    drop(ev_tx);

    let ch = o.channel;
    let mut ampdu_params: HashMap<[u8; 6], u8> = HashMap::new();
    let mut joined: HashMap<[u8; 6], u16> = HashMap::new();
    let mut leased: HashMap<[u8; 6], Ipv4Addr> = HashMap::new();
    let (mut to_host, mut from_host, mut lan_replies) = (0u64, 0u64, 0u64);
    let (mut rx_mgmt, mut probe_req) = (0u64, 0u64);
    let mut last_stats = Instant::now();
    let mut shutting_down: Option<Instant> = None;
    const TICK: Duration = Duration::from_millis(5);
    let mut next_tick = Instant::now();
    let mut streaming = false;
    // test knob: reload the hardware beacon every N ms (power-save clients cause TIM
    // reloads; this measures what they cost the data path)
    let beacon_stress = std::env::var("RTWMAC_BEACON_STRESS_MS").ok().and_then(|v| v.parse::<u64>().ok()).map(Duration::from_millis);
    let mut last_beacon: Option<(Vec<u8>, Instant)> = None;
    let mut dozing: std::collections::HashSet<u16> = Default::default();
    let mut ps_events = 0u64;
    let mut cpu_last = None;
    cpu_percent(&mut cpu_last);
    // test knob "PERIOD,LEN" (ms): pause hardware TX to aid 1 for LEN ms every PERIOD ms
    // while a perf stream runs, to check that MACID sleep holds frames instead of losing them
    let fake_doze = std::env::var("RTWMAC_FAKE_DOZE_MS").ok().and_then(|v| {
        let (a, b) = v.split_once(',')?;
        Some((Duration::from_millis(a.parse().ok()?), Duration::from_millis(b.parse().ok()?)))
    });
    let mut fake_doze_at: Option<(Instant, bool)> = None;

    loop {
        if STOP.load(Ordering::SeqCst) && shutting_down.is_none() {
            log("stopping: deauthenticating clients");
            ap.disconnect_all();
            shutting_down = Some(Instant::now());
        }
        if let Some(t) = shutting_down {
            if t.elapsed() > Duration::from_millis(300) {
                break;
            }
        }

        let mut wait = next_tick.saturating_duration_since(Instant::now());
        if streaming {
            // keep the TX queue topped up while a perf stream runs
            wait = wait.min(Duration::from_millis(1));
        }
        let ev = match ev_rx.recv_timeout(wait) {
            Ok(e) => Some(e),
            Err(mpsc::RecvTimeoutError::Timeout) => None,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };
        if let Some(e) = ev {
            match e {
                Ev::Rx(frames, _) => {
                    for f in frames {
                        if f.data.len() >= 24 && f.data[0] & 0x0c == 0 {
                            rx_mgmt += 1;
                            if f.data[0] == 0x40 {
                                probe_req += 1;
                            }
                            if let Some((sa, a)) = assoc_req_ampdu(&f.data) {
                                ampdu_params.insert(sa, a);
                            }
                        }
                        ap.rx_owned(f.data, f.rssi_dbm, f.channel);
                    }
                }
                Ev::Eth(frames) => {
                    if shutting_down.is_none() {
                        // One batch: frames for the same client + TID share A-MSDUs.
                        let frames = admit(frames, &mut codel, &txq);
                        from_host += frames.len() as u64;
                        ap.send_eth_batch(frames.iter().map(|f| f.as_slice()));
                    }
                }
                Ev::Fatal(m) => return Err(m.into()),
            }
        }
        let now = Instant::now();
        if now >= next_tick {
            ap.tick(now);
            next_tick = now + TICK;
        }

        if let Some(p) = perf.as_mut() {
            streaming = p.streaming(now) && shutting_down.is_none();
            if let Some((period, len)) = fake_doze {
                match fake_doze_at {
                    Some((t, true)) if now >= t + len || !streaming => {
                        dev.set_client_sleep(1, false);
                        fake_doze_at = Some((t, false));
                    }
                    Some((t, false)) if streaming && now >= t + period => {
                        dev.set_client_sleep(1, true);
                        fake_doze_at = Some((now, true));
                    }
                    None if streaming => fake_doze_at = Some((now, false)),
                    _ => {}
                }
            }
            // a dozing client gets nothing new: like TCP without ACKs, the stream waits
            if streaming && dozing.is_empty() {
                // paced by the TX queue: top it up to the backpressure watermark
                let room = txq::HIGH_BYTES.saturating_sub(txq.data_bytes()) / 1514;
                if room > 0 {
                    let frames = p.generate(room.min(256));
                    ap.send_eth_batch(frames.iter().map(|f| f.as_slice()));
                }
            }
        }

        crate::status::ap(&ap, &dev, &lan, &o.ssid, ch, op_bw, eth.as_ref(), to_host, from_host);
        while let Some(a) = ap.poll_action() {
            match a {
                ApAction::Tx(f, h) => {
                    let o = tx_opts(ch, h);
                    if h.kind == TxKind::Data {
                        let n = f.len();
                        txq.push_data(DevCmd::Tx(f, o), n);
                    } else {
                        txq.push_ctrl(DevCmd::Tx(f, o));
                    }
                }
                ApAction::Beacon(b) => {
                    if !o.sw_beacon {
                        let g = beacon_gen.fetch_add(1, Ordering::Relaxed) + 1;
                        if beacon_stress.is_some() {
                            last_beacon = Some((b.clone(), Instant::now()));
                        }
                        txq.push_ctrl(DevCmd::Beacon(b, g))
                    }
                }
                ApAction::ClientJoined { mac: cm, aid, caps } => {
                    let c = client_caps(&caps, ampdu_params.get(&cm).copied(), op_bw);
                    log(&format!(
                        "client joined: {} aid {aid}, {} MHz, {}, LDPC {}, A-MPDU exp {} density {}",
                        fmt_mac(&cm),
                        c.bw.mhz(),
                        match (c.vht_max_mcs_1ss, c.ht) {
                            (Some(m), _) if c.vht => format!("VHT MCS0-{m}"),
                            (_, true) => format!("HT MCS mask {:#04x}", c.ht_mcs_mask),
                            _ => "legacy".to_string(),
                        },
                        c.ldpc,
                        c.ampdu_factor,
                        c.ampdu_density
                    ));
                    joined.insert(cm, aid);
                    txq.push_ctrl(DevCmd::AddClient(aid as u8, c));
                }
                ApAction::ClientLeft { mac: cm, aid, reason } => {
                    log(&format!("client left: {} aid {aid} ({reason:?})", fmt_mac(&cm)));
                    dozing.remove(&aid);
                    joined.remove(&cm);
                    txq.push_ctrl(DevCmd::RemoveClient(aid as u8));
                }
                ApAction::PowerSave { aid, dozing: d } => {
                    // Straight to the chip, not through the TX queue: the queue may be
                    // blocked behind frames the MAC keeps retrying into the dozing client.
                    dev.set_client_sleep(aid as u8, d);
                    ps_events += 1;
                    if d {
                        dozing.insert(aid);
                    } else {
                        dozing.remove(&aid);
                    }
                }
                ApAction::DeliverEth(f) => {
                    to_host += 1;
                    if let Some(replies) = perf.as_mut().and_then(|p| p.handle(&f, Instant::now())) {
                        for r in replies {
                            ap.send_eth(&r);
                        }
                        continue;
                    }
                    let mut handled = false;
                    if is_dhcp_or_gw(&lan, &f) {
                        let replies = lan.handle(&f, Instant::now());
                        if lan::pkt::is_dhcp_client_packet(&f) || !replies.is_empty() {
                            handled = true;
                        }
                        for r in replies {
                            lan_replies += 1;
                            ap.send_eth(&r);
                        }
                        for (m, ip, _) in lan.dhcp.leases() {
                            if leased.get(&m) != Some(&ip) {
                                leased.insert(m, ip);
                                let name = lan.dhcp.hostname(m).map(|h| format!(" ({h})")).unwrap_or_default();
                                log(&format!("DHCP lease: {} -> {ip}{name}", fmt_mac(&m)));
                            }
                        }
                    }
                    if !handled {
                        if let Some(e) = eth.as_ref() {
                            e.lock().unwrap().send(&f)?;
                        }
                    }
                }
            }
        }

        if let (Some(every), Some((b, at))) = (beacon_stress, last_beacon.as_mut()) {
            if at.elapsed() >= every {
                *at = Instant::now();
                let g = beacon_gen.fetch_add(1, Ordering::Relaxed) + 1;
                txq.push_ctrl(DevCmd::Beacon(b.clone(), g));
            }
        }

        if last_stats.elapsed() > Duration::from_secs(5) {
            let s = dev.stats();
            let clients = ap.clients();
            let mut per = String::new();
            for c in &clients {
                let ps = dev.peer_stats(c.aid as u8);
                per.push_str(&format!(
                    " | {} aid {}{}{} rssi {} dBm tx {:?}{} {} MHz",
                    fmt_mac(&c.mac),
                    c.aid,
                    if c.joined { "" } else { " (assoc)" },
                    if c.power_save { format!(" PS q{}", c.buffered) } else { String::new() },
                    if ps.rssi > 0 { ps.rssi as i32 - 100 } else { c.rssi as i32 },
                    ps.tx_rate,
                    if ps.tx_sgi { " SGI" } else { "" },
                    ps.tx_bw.mhz()
                ));
            }
            log(&format!(
                "clients {} | eth to-host {to_host} from-host {from_host} lan-replies {lan_replies} | mgmt rx {rx_mgmt} probe-req {probe_req} | usb rx {} drop {} crc {} err {} tx {} ({} xfers) err {} | {} | beacon loads {} ps events {ps_events} | cpu {:.0}%{per}{}",
                clients.len(),
                s.rx_frames,
                s.rx_dropped,
                s.rx_crc_errors,
                s.usb_rx_errors,
                s.tx_frames,
                s.tx_transfers,
                s.tx_errors + txq.stats.errors.load(Ordering::Relaxed),
                txq_report(&txq, eth.as_ref()),
                beacons_loaded.load(Ordering::Relaxed),
                cpu_percent(&mut cpu_last),
                perf.as_ref().map(|p| format!(" | perf sent {}", p.down_sent)).unwrap_or_default(),
            ));
            last_stats = Instant::now();
        }
    }
    STOP.store(true, Ordering::SeqCst);
    txq.close();
    let _ = tx_thread.join();
    let _ = dev.stop_ap();
    let _ = usb_thread.join();
    if let Some(t) = eth_thread {
        let _ = t.join();
    }
    drop(nat);
    drop(eth);
    log("stopped");
    Ok(())
}

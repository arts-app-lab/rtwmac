//! `rtwmac run repeater`: the dongle is a station on the home network AND a WPA2 hotspot
//! at the same time, on the same channel; hotspot clients reach the internet through the
//! dongle's own uplink (the built-in Wi-Fi is not involved).
//!
//!   rtwmac run repeater --ssid S [--psk-file F] --uplink-ssid U [--uplink-psk-file G | --uplink-open]
//!                       [--no-net] [--no-amsdu]
//!
//! Hardware (rtw-usb port.rs): station on MAC port 1 with the dongle's address, AP on port 0
//! (beacons) with a locally-administered second address, one shared firmware mac_id space
//! (home AP = 0, hotspot clients = AID 1..8). Received frames are steered to the station or
//! the AP state machine by address ([`route`]).
//!
//! Sequence: the station scans and associates first (the only full scan); the AP starts on
//! the station's channel and width once the link is up. When the station changes channel
//! (link lost -> rescan, roam) the AP's beacons and TX pause; on the next link-up the AP
//! resumes if the channel is the same, else it restarts on the new one (clients rejoin;
//! no channel-switch announcement: the station decides and moves in one step). The AP never
//! runs on DFS channels (no radar detection).
//!
//! Networking (root): the station keeps the macOS network service on feth60 (macOS DHCP
//! from the home router); the AP side gets its own feth (192.168.50.1/24) with our DHCP
//! server, and pf NATs 192.168.50.0/24 out of feth60, with a route-to rule so hotspot
//! traffic leaves through feth60 whatever the Mac's default route is. `--no-net`: no host
//! interfaces; the daemon answers DHCP, ARP/ping for .1 and `rtwmac perf` on the AP side.
//! Test knob: RTWMAC_REPEATER_PROBE=IP sends an ARP probe for IP through the station
//! every 2 s and logs the replies (round trip through the home AP while the AP serves).

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use feth_net::{EthIface, fmt_mac};
use rtw_usb::{Bandwidth, ChanOpts, Device};
use wifi_sta::frames::is_multicast;
use wifi_sta::{AccessPoint, Action, ApAction, ApConfig, ChanWidth, TxKind};

use super::ap::{GW, SUBNET, assoc_req_ampdu, client_caps, is_dhcp_or_gw, tx_opts as ap_tx_opts};
use super::txq::{self, Codel, TxQueue};
use super::{
    DevCmd, Ev, Res, STOP, admit, bandwidth, cpu_percent, log, netsvc, new_station, on_signal, open_device, peer_caps,
    read_psk, spawn_feth_reader, spawn_tx_thread, status, tx_opts as sta_tx_opts, txq_report,
};

pub(crate) struct Opts {
    pub(crate) ssid: String,
    pub(crate) psk_file: Option<String>,
    pub(crate) uplink_ssid: String,
    pub(crate) uplink_psk_file: Option<String>,
    pub(crate) uplink_open: bool,
    pub(crate) no_net: bool,
    pub(crate) tx_amsdu: bool,
}

fn parse(args: &[String]) -> Res<Opts> {
    let mut o = Opts {
        ssid: String::new(),
        psk_file: None,
        uplink_ssid: String::new(),
        uplink_psk_file: None,
        uplink_open: false,
        no_net: false,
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
            "--uplink-ssid" => o.uplink_ssid = val(&mut i)?,
            "--uplink-psk-file" => o.uplink_psk_file = Some(val(&mut i)?),
            "--uplink-open" => o.uplink_open = true,
            "--no-net" => o.no_net = true,
            "--no-amsdu" => o.tx_amsdu = false,
            a => return Err(format!("unknown option {a}").into()),
        }
        i += 1;
    }
    if o.ssid.is_empty() || o.ssid.len() > 32 {
        return Err("--ssid NAME (1-32 bytes) is required".into());
    }
    if o.uplink_ssid.is_empty() || o.uplink_ssid.len() > 32 {
        return Err("--uplink-ssid NAME (1-32 bytes) is required".into());
    }
    if o.uplink_ssid == o.ssid {
        return Err("the hotspot SSID must differ from the uplink SSID".into());
    }
    Ok(o)
}

pub fn run(args: &[String]) -> Res<()> {
    let o = parse(args)?;
    let psk = read_psk(o.psk_file.as_deref())?;
    let up = if o.uplink_open {
        None
    } else {
        if o.uplink_psk_file.is_none() && o.psk_file.is_none() {
            return Err("give --psk-file and --uplink-psk-file (two passphrases)".into());
        }
        Some(read_psk(o.uplink_psk_file.as_deref())?)
    };
    run_opts(o, psk, up)
}

/// Where a received frame goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum To {
    Sta,
    Ap,
    Drop,
}

/// RX demux: unicast by receiver address (port 1 = station, port 0 = AP); group frames:
/// probe requests to the AP, the home BSS's group data (FromDS) and other group management
/// (beacons, broadcast deauth) to the station, except our own AP's.
pub(crate) fn route(f: &[u8], sta: &[u8; 6], ap: &[u8; 6]) -> To {
    if f.len() < 10 {
        return To::Drop;
    }
    let a1: [u8; 6] = f[4..10].try_into().unwrap();
    if &a1 == sta {
        return To::Sta;
    }
    if &a1 == ap {
        return To::Ap;
    }
    if !is_multicast(&a1) || f.len() < 24 {
        return To::Drop;
    }
    let a2 = &f[10..16];
    if a2 == ap || a2 == sta {
        return To::Drop;
    }
    match (f[0] >> 2) & 3 {
        // management: probe requests are for the AP, beacons etc. for the station
        0 if f[0] >> 4 == 4 => To::Ap,
        0 => To::Sta,
        // data: group traffic from the home AP (FromDS only)
        2 if f[1] & 3 == 2 => To::Sta,
        _ => To::Drop,
    }
}

/// DFS channels: no radar detection here, so never beacon on them.
fn is_dfs(ch: u8) -> bool {
    (52..=144).contains(&ch)
}

/// The running hotspot.
struct Hotspot {
    ap: AccessPoint,
    ch: u8,
    bw: Bandwidth,
    center: u8,
    /// Beacons and AP TX stopped while the station is off the AP's channel.
    paused: bool,
    ampdu_params: HashMap<[u8; 6], u8>,
    dozing: HashSet<u16>,
    started: Instant,
}

fn ap_width(ch: u8, bw: Bandwidth) -> ChanWidth {
    match bw {
        // the AP does no 2.4 GHz 40 MHz: beacon 20 MHz on the primary
        _ if ch <= 14 => ChanWidth::W20,
        Bandwidth::Bw20 => ChanWidth::W20,
        Bandwidth::Bw40 => ChanWidth::W40,
        Bandwidth::Bw80 => ChanWidth::W80,
    }
}

/// ARP request "who has `ip`" from `mac` with sender IP 0.0.0.0 (an ARP probe).
fn arp_probe(mac: [u8; 6], ip: Ipv4Addr) -> Vec<u8> {
    let mut f = Vec::with_capacity(42);
    f.extend_from_slice(&[0xff; 6]);
    f.extend_from_slice(&mac);
    f.extend_from_slice(&[0x08, 0x06, 0, 1, 0x08, 0, 6, 4, 0, 1]);
    f.extend_from_slice(&mac);
    f.extend_from_slice(&[0; 4]);
    f.extend_from_slice(&[0; 6]);
    f.extend_from_slice(&ip.octets());
    f
}

/// ARP reply from `ip`?
fn is_arp_reply_from(eth: &[u8], ip: Ipv4Addr) -> bool {
    eth.len() >= 42 && eth[12..14] == [0x08, 0x06] && eth[20..22] == [0, 2] && eth[28..32] == ip.octets()
}

/// The repeater run loop; returns after STOP is set or on a fatal error.
pub(crate) fn run_opts(o: Opts, psk: Vec<u8>, uplink_psk: Option<Vec<u8>>) -> Res<()> {
    let root = unsafe { libc::geteuid() } == 0;
    if !o.no_net && !root {
        return Err("rtwmac repeater needs root for the network (feth + NAT); use --no-net for a root-free test".into());
    }
    let dev = Arc::new(open_device()?);
    let sta_mac = dev.mac_addr();
    let ap_mac = dev.enable_concurrent()?;
    log(&format!("repeater: station {} on port 1, hotspot {} on port 0", fmt_mac(&sta_mac), fmt_mac(&ap_mac)));
    let mut sta = new_station(&dev, o.tx_amsdu)?;

    // host side: station = the persistent "rtwmac Wi-Fi" service on feth60, AP = its own feth
    let mut sta_eth: Option<Arc<Mutex<EthIface>>> = None;
    let mut ap_eth: Option<Arc<Mutex<EthIface>>> = None;
    if !o.no_net {
        netsvc::ensure()?;
        let mut e = EthIface::create_pinned(sta_mac, 1500, feth_net::SERVICE_UNIT)?;
        e.set_link(false)?;
        log(&format!("uplink interface {} (link down until associated)", e.name()));
        sta_eth = Some(Arc::new(Mutex::new(e)));
        let a = EthIface::create(ap_mac, 1500)?;
        crate::nat::set_static_ip(a.name(), &GW.to_string(), "255.255.255.0")?;
        log(&format!("hotspot interface {} up as {GW}/24", a.name()));
        ap_eth = Some(Arc::new(Mutex::new(a)));
    }
    let uplink_if = netsvc::bsd_name();
    let ap_ifname = ap_eth.as_ref().map(|e| e.lock().unwrap().name().to_string());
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
    // Both host interfaces feed Ev::Eth; frames are told apart by source MAC (macOS sends
    // with the interface's own address: dongle MAC on feth60, AP address on the AP's feth).
    let eth_threads: Vec<_> = [&sta_eth, &ap_eth]
        .into_iter()
        .flatten()
        .map(|e| spawn_feth_reader(e.clone(), ev_tx.clone(), txq.clone()))
        .collect();
    let beacon_gen = Arc::new(AtomicU64::new(0));
    let beacons_loaded = Arc::new(AtomicU64::new(0));
    let tx_thread = spawn_tx_thread(dev.clone(), txq.clone(), ev_tx.clone(), beacon_gen.clone(), beacons_loaded.clone())?;
    drop(ev_tx);
    let mut codel = Codel::default();
    let mut perf = o.no_net.then(|| crate::perf::Server::new(ap_mac, GW));
    let probe_ip: Option<Ipv4Addr> = std::env::var("RTWMAC_REPEATER_PROBE").ok().and_then(|v| v.parse().ok());
    let (mut probes_sent, mut probe_replies) = (0u64, 0u64);
    let mut probe_at: Option<Instant> = None;
    let mut probe_rtt_max = Duration::ZERO;

    sta.connect(o.uplink_ssid.as_bytes(), uplink_psk.as_deref());
    log(&format!("repeater: connecting to {:?}; hotspot {:?} starts on its channel once associated", o.uplink_ssid, o.ssid));

    let mut hs: Option<Hotspot> = None;
    let mut lan: Option<lan::Lan> = None;
    let mut leased: HashMap<[u8; 6], Ipv4Addr> = HashMap::new();
    let mut nat: Option<(crate::nat::Nat, Option<Ipv4Addr>)> = None;
    let mut nat_check = Instant::now();
    let (mut cur_ch, mut cur_bw) = (dev.channel(), Bandwidth::Bw20);
    let mut cur_center = cur_ch;
    let (mut uplink_ready, mut resume) = (false, false);
    let mut roams = 0u64;
    // log every background-scan pause/resume (they are short and frequent on 2.4 GHz)
    let verbose_pause = std::env::var_os("RTWMAC_REPEATER_VERBOSE").is_some();
    let mut last_state = sta.state();
    let (mut sta_in, mut sta_out, mut ap_to_host, mut ap_from_host, mut lan_replies) = (0u64, 0u64, 0u64, 0u64, 0u64);
    let (mut rx_sta, mut rx_ap, mut rx_drop) = (0u64, 0u64, 0u64);
    let (mut link_ups, mut link_downs, mut ap_restarts, mut pauses) = (0u64, 0u64, 0u64, 0u64);
    let mut dfs_warned = false;
    let mut last_stats = Instant::now();
    let mut shutting_down: Option<Instant> = None;
    const TICK: Duration = Duration::from_millis(5);
    let mut next_tick = Instant::now();
    let mut streaming = false;
    let mut cpu_last = None;
    cpu_percent(&mut cpu_last);

    loop {
        if STOP.load(Ordering::SeqCst) && shutting_down.is_none() {
            log("stopping: deauthenticating hotspot clients, leaving the uplink");
            if let Some(h) = hs.as_mut() {
                h.ap.disconnect_all();
            }
            sta.disconnect();
            shutting_down = Some(Instant::now());
        }
        if let Some(t) = shutting_down {
            if t.elapsed() > Duration::from_millis(300) {
                break;
            }
        }

        let mut wait = next_tick.saturating_duration_since(Instant::now());
        if streaming {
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
                        match route(&f.data, &sta_mac, &ap_mac) {
                            To::Sta => {
                                rx_sta += 1;
                                sta.rx_owned(f.data, f.rssi_dbm, f.channel);
                            }
                            To::Ap => {
                                rx_ap += 1;
                                if let Some(h) = hs.as_mut() {
                                    if let Some((sa, a)) = assoc_req_ampdu(&f.data) {
                                        h.ampdu_params.insert(sa, a);
                                    }
                                    h.ap.rx_owned(f.data, f.rssi_dbm, f.channel);
                                }
                            }
                            To::Drop => rx_drop += 1,
                        }
                    }
                }
                Ev::Eth(frames) => {
                    if shutting_down.is_none() {
                        let frames = admit(frames, &mut codel, &txq);
                        let (to_ap, to_sta): (Vec<_>, Vec<_>) = frames.into_iter().partition(|f| f.len() >= 12 && f[6..12] == ap_mac);
                        if !to_sta.is_empty() && sta.is_link_up() {
                            sta_out += to_sta.len() as u64;
                            sta.send_eth_batch(to_sta.iter().map(|f| f.as_slice()));
                        }
                        if let Some(h) = hs.as_mut().filter(|h| !h.paused && !to_ap.is_empty()) {
                            ap_from_host += to_ap.len() as u64;
                            h.ap.send_eth_batch(to_ap.iter().map(|f| f.as_slice()));
                        }
                    }
                }
                Ev::Fatal(m) => return Err(m.into()),
            }
        }
        let now = Instant::now();
        if now >= next_tick {
            sta.tick(now);
            if let Some(h) = hs.as_mut() {
                h.ap.tick(now);
            }
            next_tick = now + TICK;
        }

        // ---- station ----
        if sta.state() != last_state {
            last_state = sta.state();
            let target = sta
                .bss()
                .map(|b| format!(" ({} ch {} {} dBm)", fmt_mac(&b.bssid), b.channel, b.rssi))
                .unwrap_or_default();
            log(&format!("uplink state: {last_state:?}{target}"));
        }
        while let Some(a) = sta.poll_action() {
            match a {
                Action::Tx(f, h) => {
                    let op = sta_tx_opts(cur_ch, h);
                    if h.kind == TxKind::Data {
                        let n = f.len();
                        txq.push_data(DevCmd::Tx(f, op), n);
                    } else {
                        txq.push_ctrl(DevCmd::Tx(f, op));
                    }
                }
                Action::SetChannel { primary, width, center, scan } => {
                    let bw = bandwidth(width);
                    // cur_ch picks the management rate, also on scan visits
                    cur_ch = primary;
                    if !scan {
                        cur_bw = bw;
                        cur_center = center;
                    }
                    if let Some(h) = hs.as_mut() {
                        let on_ap = (primary, bw, center) == (h.ch, h.bw, h.center);
                        if !h.paused && !on_ap {
                            // leaving the AP's channel (scan visit / rescan / roam): beacons off first
                            let _ = dev.set_beacon(None);
                            h.paused = true;
                            pauses += 1;
                            if !scan || verbose_pause {
                                log(&format!("hotspot paused: uplink tuning to ch {primary} @ {} MHz", bw.mhz()));
                            }
                        } else if h.paused && on_ap && !scan && sta.is_link_up() {
                            // back from a background-scan visit
                            resume = true;
                        }
                    }
                    txq.push_ctrl(DevCmd::SetChannelOpts(primary, bw, ChanOpts { center: Some(center), scan }));
                }
                Action::SetBssid(b) => txq.push_ctrl(DevCmd::SetBssid(b)),
                Action::PeerCaps(p) => {
                    let mut caps = peer_caps(&p, sta.bss());
                    caps.bw = caps.bw.min(cur_bw);
                    txq.push_ctrl(DevCmd::SetPeer(caps));
                }
                Action::LinkUp | Action::Roamed { .. } => {
                    let (bssid, rssi) = sta.bss().map(|b| (b.bssid, b.rssi)).unwrap_or_default();
                    if matches!(a, Action::Roamed { .. }) {
                        roams += 1;
                        log(&format!("uplink roamed to {} ch {cur_ch} @ {} MHz, {rssi} dBm", fmt_mac(&bssid), cur_bw.mhz()));
                    } else {
                        link_ups += 1;
                        log(&format!("uplink associated: {} ch {cur_ch} @ {} MHz, {rssi} dBm", fmt_mac(&bssid), cur_bw.mhz()));
                        if let Some(e) = sta_eth.as_ref() {
                            e.lock().unwrap().set_link(true)?;
                            netsvc::link(true);
                        }
                    }
                    dev.set_sta_aid(sta.aid());
                    uplink_ready = true;
                }
                Action::LinkDown(r) => {
                    log(&format!("uplink down: {r:?}"));
                    link_downs += 1;
                    txq.push_ctrl(DevCmd::ClearPeer);
                    if let Some(e) = sta_eth.as_ref() {
                        e.lock().unwrap().set_link(false)?;
                        netsvc::link(false);
                    }
                }
                Action::DeliverEth(f) => {
                    sta_in += 1;
                    if let (Some(ip), Some(t)) = (probe_ip, probe_at) {
                        if is_arp_reply_from(&f, ip) {
                            probe_replies += 1;
                            probe_rtt_max = probe_rtt_max.max(t.elapsed());
                        }
                    }
                    if let Some(e) = sta_eth.as_ref() {
                        e.lock().unwrap().send(&f)?;
                    }
                }
                Action::ScanDone => {}
            }
        }

        // hotspot: start, resume or move to the uplink's channel
        if std::mem::take(&mut uplink_ready) {
            let same = hs.as_ref().is_some_and(|h| (h.ch, h.bw, h.center) == (cur_ch, cur_bw, cur_center));
            if same {
                resume = true;
            } else if is_dfs(cur_ch) {
                if !dfs_warned {
                    log(&format!("hotspot NOT started: uplink is on DFS channel {cur_ch} (no radar detection); station only"));
                    dfs_warned = true;
                }
                if let Some(mut h) = hs.take() {
                    stop_hotspot(&dev, &mut h, &txq);
                }
                status::clear_ap();
            } else {
                if let Some(mut h) = hs.take() {
                    log(&format!("hotspot moving from ch {} to ch {cur_ch}: clients have to rejoin", h.ch));
                    stop_hotspot(&dev, &mut h, &txq);
                    ap_restarts += 1;
                }
                if lan.is_none() {
                    lan = Some(new_lan(ap_mac, o.no_net, &uplink_if));
                }
                hs = Some(start_hotspot(&dev, &o, &psk, ap_mac, cur_ch, cur_bw, cur_center, &beacon_gen, &txq)?);
            }
        }
        if std::mem::take(&mut resume) {
            if let Some(h) = hs.as_mut().filter(|h| h.paused) {
                h.paused = false;
                if verbose_pause {
                    log(&format!("hotspot resumed on ch {}", h.ch));
                }
                let g = beacon_gen.fetch_add(1, Ordering::Relaxed) + 1;
                txq.push_ctrl(DevCmd::Beacon(h.ap.beacon_template(), g));
            }
        }

        // ---- hotspot ----
        if let Some(h) = hs.as_mut() {
            if let Some(p) = perf.as_mut() {
                streaming = p.streaming(now) && shutting_down.is_none() && !h.paused;
                if streaming && h.dozing.is_empty() {
                    let room = txq::HIGH_BYTES.saturating_sub(txq.data_bytes()) / 1514;
                    if room > 0 {
                        let frames = p.generate(room.min(256));
                        h.ap.send_eth_batch(frames.iter().map(|f| f.as_slice()));
                    }
                }
            }
            let op_bw = bandwidth(h.ap.op_width());
            while let Some(a) = h.ap.poll_action() {
                match a {
                    ApAction::Tx(f, th) => {
                        if h.paused {
                            continue; // off the AP's channel
                        }
                        let op = ap_tx_opts(h.ch, th);
                        if th.kind == TxKind::Data {
                            let n = f.len();
                            txq.push_data(DevCmd::Tx(f, op), n);
                        } else {
                            txq.push_ctrl(DevCmd::Tx(f, op));
                        }
                    }
                    ApAction::Beacon(b) => {
                        if !h.paused {
                            let g = beacon_gen.fetch_add(1, Ordering::Relaxed) + 1;
                            txq.push_ctrl(DevCmd::Beacon(b, g));
                        }
                    }
                    ApAction::ClientJoined { mac: cm, aid, caps } => {
                        let c = client_caps(&caps, h.ampdu_params.get(&cm).copied(), op_bw);
                        log(&format!(
                            "hotspot client joined: {} aid {aid} (mac_id {aid}), {} MHz, {}",
                            fmt_mac(&cm),
                            c.bw.mhz(),
                            match (c.vht_max_mcs_1ss, c.ht) {
                                (Some(m), _) if c.vht => format!("VHT MCS0-{m}"),
                                (_, true) => format!("HT MCS mask {:#04x}", c.ht_mcs_mask),
                                _ => "legacy".to_string(),
                            }
                        ));
                        txq.push_ctrl(DevCmd::AddClient(aid as u8, c));
                    }
                    ApAction::ClientLeft { mac: cm, aid, reason } => {
                        log(&format!("hotspot client left: {} aid {aid} ({reason:?})", fmt_mac(&cm)));
                        h.dozing.remove(&aid);
                        txq.push_ctrl(DevCmd::RemoveClient(aid as u8));
                    }
                    ApAction::PowerSave { aid, dozing } => {
                        dev.set_client_sleep(aid as u8, dozing);
                        if dozing {
                            h.dozing.insert(aid);
                        } else {
                            h.dozing.remove(&aid);
                        }
                    }
                    ApAction::DeliverEth(f) => {
                        ap_to_host += 1;
                        if let Some(replies) = perf.as_mut().and_then(|p| p.handle(&f, Instant::now())) {
                            for r in replies {
                                h.ap.send_eth(&r);
                            }
                            continue;
                        }
                        let mut handled = false;
                        if let Some(l) = lan.as_mut() {
                            if is_dhcp_or_gw(l, &f) {
                                let replies = l.handle(&f, Instant::now());
                                if lan::pkt::is_dhcp_client_packet(&f) || !replies.is_empty() {
                                    handled = true;
                                }
                                for r in replies {
                                    lan_replies += 1;
                                    h.ap.send_eth(&r);
                                }
                                for (m, ip, _) in l.dhcp.leases() {
                                    if leased.get(&m) != Some(&ip) {
                                        leased.insert(m, ip);
                                        let name = l.dhcp.hostname(m).map(|n| format!(" ({n})")).unwrap_or_default();
                                        log(&format!("DHCP lease: {} -> {ip}{name}", fmt_mac(&m)));
                                    }
                                }
                            }
                        }
                        if !handled {
                            if let Some(e) = ap_eth.as_ref() {
                                e.lock().unwrap().send(&f)?;
                            }
                        }
                    }
                }
            }
        } else {
            streaming = false;
        }

        // ---- host NAT (root): 192.168.50.0/24 out of feth60 once it has a router ----
        if ap_eth.is_some() && sta.is_link_up() && now >= nat_check {
            nat_check = now + Duration::from_secs(if nat.is_some() { 10 } else { 2 });
            let router = crate::nat::uplink_router(&uplink_if);
            let stale = nat.as_ref().is_some_and(|(_, r)| *r != router && router.is_some());
            if stale {
                log("uplink router changed: reloading pf rules");
                nat = None;
            }
            if nat.is_none() && router.is_some() {
                let lan_if = ap_ifname.as_deref().unwrap_or_default();
                let rules = crate::nat::repeater_rules(SUBNET, lan_if, &uplink_if, router);
                let what = format!("NAT {SUBNET} -> ({uplink_if}), route-to {uplink_if} via {}", router.map(|r| r.to_string()).unwrap_or_default());
                match crate::nat::Nat::setup_rules(&rules, &what) {
                    Ok(n) => nat = Some((n, router)),
                    Err(e) => log(&format!("pf setup failed: {e}")),
                }
            }
        }

        // ---- test probe through the uplink ----
        if let Some(ip) = probe_ip {
            if sta.is_link_up() && shutting_down.is_none() && probe_at.is_none_or(|t| t.elapsed() >= Duration::from_secs(2)) {
                sta.send_eth(&arp_probe(sta_mac, ip));
                probes_sent += 1;
                probe_at = Some(Instant::now());
            }
        }

        status::repeater(&sta, &dev, cur_bw, &o.uplink_ssid, sta_eth.as_ref(), sta_in, sta_out, |f| {
            if let (Some(h), Some(l)) = (hs.as_ref(), lan.as_ref()) {
                f(&h.ap, l, &o.ssid, h.ch, bandwidth(h.ap.op_width()), ap_eth.as_ref(), ap_to_host, ap_from_host);
            }
        });

        if last_stats.elapsed() > Duration::from_secs(5) {
            let s = dev.stats();
            let c = sta.rx_counters();
            let mut per = String::new();
            if let Some(h) = hs.as_ref() {
                for cl in h.ap.clients() {
                    let ps = dev.peer_stats(cl.aid as u8);
                    per.push_str(&format!(
                        " | {} aid {}{}{} rssi {} dBm tx {:?} {} MHz",
                        fmt_mac(&cl.mac),
                        cl.aid,
                        if cl.joined { "" } else { " (assoc)" },
                        if cl.power_save { " PS" } else { "" },
                        if ps.rssi > 0 { ps.rssi as i32 - 100 } else { cl.rssi as i32 },
                        ps.tx_rate,
                        ps.tx_bw.mhz()
                    ));
                }
            }
            let ports = dev.port_status();
            log(&format!(
                "uplink {:?} ch {cur_ch} @ {} MHz tx {:?} rssi {} | data rx {} delivered {} | eth in {sta_in} out {sta_out}{} | link ups {link_ups} downs {link_downs} roams {roams}",
                sta.state(),
                cur_bw.mhz(),
                s.last_tx_rate,
                s.peer_rssi as i32 - 100,
                c.data_rx,
                c.delivered,
                probe_ip.map(|ip| format!(" | probe {ip}: {probe_replies}/{probes_sent} replies, max rtt {:.1} ms", probe_rtt_max.as_secs_f64() * 1e3)).unwrap_or_default(),
            ));
            log(&format!(
                "hotspot {} | clients {} | to-host {ap_to_host} from-host {ap_from_host} lan-replies {lan_replies} | rx sta {rx_sta} ap {rx_ap} drop {rx_drop} | usb rx {} drop {} tx {} err {} | beacon loads {} pauses {pauses} restarts {ap_restarts} | ports: p0 {} bssid {} nt {} tsf {}s, p1 {} bssid {} nt {} | {} | cpu {:.0}%{per}{}",
                match hs.as_ref() {
                    Some(h) => format!("ch {} @ {} MHz{} up {} s", h.ch, bandwidth(h.ap.op_width()).mhz(), if h.paused { " PAUSED" } else { "" }, h.started.elapsed().as_secs()),
                    None => "not running".into(),
                },
                hs.as_ref().map(|h| h.ap.clients().len()).unwrap_or(0),
                s.rx_frames,
                s.rx_dropped,
                s.tx_frames,
                s.tx_errors + txq.stats.errors.load(Ordering::Relaxed),
                beacons_loaded.load(Ordering::Relaxed),
                fmt_mac(&ports[0].0),
                fmt_mac(&ports[0].1),
                ports[0].2,
                ports[0].4 / 1_000_000,
                fmt_mac(&ports[1].0),
                fmt_mac(&ports[1].1),
                ports[1].2,
                txq_report(&txq, None),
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
    for t in eth_threads {
        let _ = t.join();
    }
    drop(nat);
    drop(ap_eth);
    drop(sta_eth);
    log("stopped");
    Ok(())
}

/// DHCP (and in `--no-net` the gateway's ARP/ping) for the hotspot's subnet.
fn new_lan(ap_mac: [u8; 6], no_net: bool, uplink_if: &str) -> lan::Lan {
    let mut dns: Vec<Ipv4Addr> = if no_net { Vec::new() } else { crate::nat::uplink_dns(uplink_if).into_iter().map(Ipv4Addr::from).collect() };
    if dns.is_empty() {
        dns = vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)];
    }
    let dhcp = lan::Dhcp::new(
        ap_mac,
        GW,
        Ipv4Addr::new(255, 255, 255, 0),
        Ipv4Addr::new(192, 168, 50, 100),
        Ipv4Addr::new(192, 168, 50, 200),
        GW,
        dns.clone(),
        Duration::from_secs(12 * 3600),
    );
    log(&format!(
        "DHCP {SUBNET}: pool .100-.200, router {GW}, DNS {}",
        dns.iter().map(|d| d.to_string()).collect::<Vec<_>>().join(", ")
    ));
    lan::Lan::new(dhcp, no_net.then(|| lan::Gateway::new(ap_mac, GW)))
}

#[allow(clippy::too_many_arguments)]
fn start_hotspot(
    dev: &Device,
    o: &Opts,
    psk: &[u8],
    ap_mac: [u8; 6],
    ch: u8,
    bw: Bandwidth,
    center: u8,
    beacon_gen: &AtomicU64,
    txq: &TxQueue<DevCmd>,
) -> Res<Hotspot> {
    let mut seed = [0u8; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut seed)?;
    let mut cfg = ApConfig::new(ap_mac, o.ssid.as_bytes(), Some(psk), ch);
    cfg.width = ap_width(ch, bw);
    cfg.software_beacons = false;
    cfg.tx_amsdu = o.tx_amsdu;
    cfg.max_clients = 8;
    cfg.ps_queue_len = 512;
    let mut ap = AccessPoint::new(cfg, seed, Instant::now());
    // the station already tuned the channel; port 0 becomes the AP (BSSID, MSR, beacon
    // interval, IQK)
    dev.start_ap(ap.config().beacon_interval_tu)?;
    // the initial template from AccessPoint::new
    while let Some(a) = ap.poll_action() {
        if let ApAction::Beacon(b) = a {
            let g = beacon_gen.fetch_add(1, Ordering::Relaxed) + 1;
            txq.push_ctrl(DevCmd::Beacon(b, g));
        }
    }
    log(&format!(
        "hotspot {:?} on ch {ch} @ {} MHz (uplink channel), bssid {}, WPA2-PSK, hardware beacons",
        o.ssid,
        bandwidth(ap.op_width()).mhz(),
        fmt_mac(&ap_mac)
    ));
    Ok(Hotspot {
        ap,
        ch,
        bw,
        center,
        paused: false,
        ampdu_params: HashMap::new(),
        dozing: HashSet::new(),
        started: Instant::now(),
    })
}

/// Drop every client (firmware mac_ids 1..N) and stop beaconing. The station's peer
/// (mac_id 0) stays registered, so `Device::stop_ap` (which forgets all peers) is not used.
fn stop_hotspot(dev: &Device, h: &mut Hotspot, txq: &TxQueue<DevCmd>) {
    let _ = dev.set_beacon(None);
    h.ap.disconnect_all();
    while let Some(a) = h.ap.poll_action() {
        if let ApAction::ClientLeft { aid, .. } = a {
            txq.push_ctrl(DevCmd::RemoveClient(aid as u8));
        }
    }
    for aid in h.dozing.drain() {
        txq.push_ctrl(DevCmd::RemoveClient(aid as u8));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STA: [u8; 6] = [0x00, 0xe0, 0x4c, 0x00, 0x00, 0x01];
    const AP: [u8; 6] = [0x02, 0xe0, 0x4c, 0x00, 0x00, 0x01];
    const HOME: [u8; 6] = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60];
    const CLIENT: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x58];
    const BC: [u8; 6] = [0xff; 6];

    fn frame(fc0: u8, fc1: u8, a1: [u8; 6], a2: [u8; 6], a3: [u8; 6]) -> Vec<u8> {
        let mut f = vec![fc0, fc1, 0, 0];
        f.extend_from_slice(&a1);
        f.extend_from_slice(&a2);
        f.extend_from_slice(&a3);
        f.extend_from_slice(&[0, 0]);
        f.extend_from_slice(&[0; 8]);
        f
    }

    #[test]
    fn demux_by_address() {
        // home AP -> station (FromDS data), client -> AP (ToDS data)
        assert_eq!(route(&frame(0x88, 0x02, STA, HOME, HOME), &STA, &AP), To::Sta);
        assert_eq!(route(&frame(0x88, 0x01, AP, CLIENT, BC), &STA, &AP), To::Ap);
        // group data from the home AP; a client's ToDS broadcast has A1 = BSSID (AP)
        assert_eq!(route(&frame(0x08, 0x02, BC, HOME, HOME), &STA, &AP), To::Sta);
        // management: beacons -> station, probe requests -> AP, auth to the AP
        assert_eq!(route(&frame(0x80, 0, BC, HOME, HOME), &STA, &AP), To::Sta);
        assert_eq!(route(&frame(0x40, 0, BC, CLIENT, BC), &STA, &AP), To::Ap);
        assert_eq!(route(&frame(0xb0, 0, AP, CLIENT, AP), &STA, &AP), To::Ap);
        assert_eq!(route(&frame(0xb0, 0, STA, HOME, HOME), &STA, &AP), To::Sta);
        // our own AP's group frames never reach the station (it would "see" the hotspot)
        assert_eq!(route(&frame(0x80, 0, BC, AP, AP), &STA, &AP), To::Drop);
        // ctrl: block ack to either port by RA
        assert_eq!(route(&[0x94, 0, 0, 0, STA[0], STA[1], STA[2], STA[3], STA[4], STA[5], 1, 2, 3, 4, 5, 6], &STA, &AP), To::Sta);
        assert_eq!(route(&[0x94, 0, 0, 0, AP[0], AP[1], AP[2], AP[3], AP[4], AP[5], 1, 2, 3, 4, 5, 6], &STA, &AP), To::Ap);
        // someone else's unicast
        assert_eq!(route(&frame(0x88, 0x02, CLIENT, HOME, HOME), &STA, &AP), To::Drop);
        assert_eq!(route(&[0; 8], &STA, &AP), To::Drop);
    }

    #[test]
    fn options() {
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let o = parse(&a(&["--ssid", "hot", "--uplink-ssid", "home", "--no-net"])).unwrap();
        assert!(o.no_net && o.ssid == "hot" && o.uplink_ssid == "home");
        assert!(parse(&a(&["--ssid", "hot"])).is_err());
        assert!(parse(&a(&["--ssid", "x", "--uplink-ssid", "x"])).is_err());
    }

    #[test]
    fn widths_and_dfs() {
        assert_eq!(ap_width(6, Bandwidth::Bw40), ChanWidth::W20);
        assert_eq!(ap_width(36, Bandwidth::Bw80), ChanWidth::W80);
        assert!(is_dfs(100) && !is_dfs(36) && !is_dfs(149));
    }

    #[test]
    fn arp() {
        let ip = Ipv4Addr::new(192, 168, 1, 1);
        let p = arp_probe(STA, ip);
        assert_eq!(p.len(), 42);
        let mut r = p.clone();
        r[20..22].copy_from_slice(&[0, 2]);
        r[28..32].copy_from_slice(&ip.octets());
        assert!(is_arp_reply_from(&r, ip));
        assert!(!is_arp_reply_from(&p, ip));
    }
}

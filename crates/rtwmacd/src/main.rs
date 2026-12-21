//! rtwmac: userspace Wi-Fi for RTL8811AU/8821AU USB dongles on macOS.
//!
//!   rtwmac status | scan | connect SSID [--save] | disconnect | forget SSID | ap start|stop | log [-f]
//!       client commands for the daemon (cli.rs, ctl.rs)
//!   rtwmac daemon ...                     the launchd service (service.rs)
//!   rtwmac run scan
//!   rtwmac run connect <ssid> [--psk-file FILE] [--no-net]
//!   rtwmac run ap --ssid NAME --psk-file FILE [--channel 36] [--width 20|40|80] [--uplink en0] [--no-net]
//!   rtwmac run repeater --ssid NAME --psk-file FILE --uplink-ssid HOME --uplink-psk-file FILE2 [--no-net]
//!
//! Foreground (`run`): the passphrase comes from --psk-file, else $RTWMAC_PSK, else the first
//! line of stdin. `run connect` needs root (it creates a feth interface) unless --no-net is given.

mod ap;
mod cli;
mod config;
mod ctl;
mod keychain;
mod nat;
mod netsvc;
mod perf;
mod repeater;
mod service;
mod session;
mod status;
mod syspower;
mod txq;

use std::io::{BufRead, Read};
use std::process::ExitCode;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant, SystemTime};

use feth_net::EthIface;
use rtw_usb::{Bandwidth, ChanOpts, Device, PeerCaps, Rate, TxOpts};
use wifi_sta::{Action, ChanWidth, PeerInfo, Station, StationConfig, TxHint, TxKind};

use txq::{Codel, TxQueue};

static FIRMWARE: &[u8] = include_bytes!("../../../firmware/rtw8821a_fw.bin");
static STOP: AtomicBool = AtomicBool::new(false);
/// Set by SIGINT/SIGTERM (STOP is also set by the daemon to switch modes).
static SIGNALED: AtomicBool = AtomicBool::new(false);

type Res<T> = Result<T, Box<dyn std::error::Error>>;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let res = cli::dispatch(&args);
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            log(&format!("error: {e}"));
            ExitCode::FAILURE
        }
    }
}

fn log(msg: &str) {
    use std::sync::OnceLock;
    static START: OnceLock<Instant> = OnceLock::new();
    let t = START.get_or_init(Instant::now).elapsed();
    if let Some(ts) = service::wallclock_prefix() {
        eprintln!("{ts} {msg}");
        return;
    }
    eprintln!("[{:>8.3}] {msg}", t.as_secs_f64());
}

fn open_device() -> Res<Device> {
    let mut dev = Device::open()?;
    dev.init(FIRMWARE)?;
    log(&format!(
        "dongle up: mac {} firmware {}",
        feth_net::fmt_mac(&dev.mac_addr()),
        dev.fw_version().map(|v| v.to_string()).unwrap_or_default()
    ));
    Ok(dev)
}

fn new_station(dev: &Device, tx_amsdu: bool) -> Res<Station> {
    new_station_with(dev, tx_amsdu, None)
}

/// Station roaming / 2.4 GHz settings for `new_station_with`, from `[station]` in the
/// config (or `rtwmac run connect` flags), then environment overrides.
#[derive(Clone, Debug)]
struct StaTuning {
    roam: config::RoamCfg,
    ht40_2g: bool,
}

impl StaTuning {
    fn from_cfg(c: &config::StationCfg) -> Self {
        StaTuning { roam: c.roam.clone(), ht40_2g: c.ht40_2g }.with_env()
    }

    /// RTWMAC_ROAM=0|1, RTWMAC_ROAM_RSSI, RTWMAC_ROAM_HYST, RTWMAC_ROAM_AVOID=mac,..,
    /// RTWMAC_HT40_2G=0|1.
    fn with_env(mut self) -> Self {
        let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        if let Some(v) = env("RTWMAC_ROAM") {
            self.roam.enabled = v != "0";
        }
        if let Some(v) = env("RTWMAC_ROAM_RSSI").and_then(|v| v.parse().ok()) {
            self.roam.rssi = v;
        }
        if let Some(v) = env("RTWMAC_ROAM_HYST").and_then(|v| v.parse().ok()) {
            self.roam.hysteresis = v;
        }
        if let Some(v) = env("RTWMAC_ROAM_AVOID") {
            self.roam.avoid = v.split(',').map(|s| s.trim().to_string()).collect();
        }
        if let Some(v) = env("RTWMAC_HT40_2G") {
            self.ht40_2g = v != "0";
        }
        self
    }
}

/// `tuning: None`: no roaming (scans, and the repeater uplink, which shares the radio
/// with its hotspot).
fn new_station_with(dev: &Device, tx_amsdu: bool, tuning: Option<&StaTuning>) -> Res<Station> {
    let mut seed = [0u8; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut seed)?;
    let mut cfg = StationConfig::new(dev.mac_addr(), seed);
    // The first unicast frame after a channel switch waits for IQK (up to ~450 ms) in rtw-usb,
    // so allow for it before retrying auth/assoc.
    cfg.auth_timeout = Duration::from_millis(900);
    cfg.assoc_timeout = Duration::from_millis(600);
    cfg.tx_amsdu = tx_amsdu;
    // verify the AP really de-aggregates A-MSDUs before using them (one MyNetwork mesh
    // node, 02:00:00:00:4d:6d on ch 1, accepts A-MSDU in ADDBA and drops every A-MSDU)
    cfg.amsdu_probe = true;
    cfg.roam.enabled = false;
    if let Some(t) = tuning {
        let r = &t.roam;
        cfg.ht40_2g = t.ht40_2g;
        cfg.roam.enabled = r.enabled;
        cfg.roam.rssi_threshold = r.rssi;
        cfg.roam.hysteresis = r.hysteresis;
        if !r.prefer_5ghz {
            cfg.roam.band_scan_interval = None;
        }
        cfg.roam.avoid = r.avoid.iter().filter_map(|m| config::parse_mac(m)).collect();
    }
    Ok(Station::new(cfg, Instant::now()))
}

fn bandwidth(w: ChanWidth) -> Bandwidth {
    match w {
        ChanWidth::W20 => Bandwidth::Bw20,
        ChanWidth::W40 => Bandwidth::Bw40,
        ChanWidth::W80 => Bandwidth::Bw80,
    }
}

/// wifi-sta's negotiated peer capabilities -> firmware rate adaptation input.
fn peer_caps(p: &PeerInfo, bss: Option<&wifi_sta::Bss>) -> PeerCaps {
    let ht = bss.and_then(|b| b.ht_caps);
    PeerCaps {
        bssid: p.bssid,
        aid: p.aid,
        bw: bandwidth(p.width),
        legacy_rates: p.legacy_rates.clone(),
        ht: p.ht,
        ht_mcs_mask: p.ht_mcs_mask,
        vht: p.vht,
        vht_max_mcs_1ss: p.vht_max_mcs_1ss,
        sgi20: p.sgi20,
        sgi40: p.sgi40,
        sgi80: p.sgi80,
        // AP's HT A-MPDU parameters: max length exponent, min MPDU start spacing
        ampdu_factor: ht.map(|h| h.ampdu_params & 3).unwrap_or(0),
        ampdu_density: ht.map(|h| (h.ampdu_params >> 2) & 7).unwrap_or(0),
        ldpc: p.ldpc,
    }
}

/// Data: firmware rate adaptation (falls back to the lowest basic rate until the
/// peer is registered), A-MPDU when the station has a BA session for the TID.
/// Management and EAPOL: lowest basic rate.
fn tx_opts(ch: u8, h: TxHint) -> TxOpts {
    let rate = match h.kind {
        TxKind::Data => Rate::Auto,
        _ => Rate::lowest_for_channel(ch),
    };
    TxOpts { rate, no_ack: h.no_ack, retries: 8, ampdu: h.ampdu && h.kind == TxKind::Data }
}

/// Apply the device-side actions shared by scan and connect.
fn apply(dev: &Device, a: &Action) -> Res<()> {
    match a {
        Action::Tx(f, h) => dev.send(f, tx_opts(dev.channel(), *h))?,
        Action::SetChannel { primary, width, center, scan } => {
            dev.set_channel_opts(*primary, bandwidth(*width), ChanOpts { center: Some(*center), scan: *scan })?
        }
        Action::SetBssid(b) => dev.set_bssid(*b)?,
        _ => {}
    }
    Ok(())
}

/// Pump device RX into the station; returns after at most `wait`.
fn pump_rx(dev: &Device, sta: &mut Station, wait: Duration) -> Res<()> {
    let mut timeout = wait;
    while let Some(f) = dev.recv(timeout)? {
        if f.fcs_ok {
            sta.rx(&f.data, f.rssi_dbm, f.channel);
        }
        timeout = Duration::ZERO;
    }
    Ok(())
}

fn scan() -> Res<()> {
    let dev = open_device()?;
    let mut sta = new_station(&dev, true)?;
    sta.scan();
    let deadline = Instant::now() + Duration::from_secs(30);
    'outer: while Instant::now() < deadline {
        pump_rx(&dev, &mut sta, Duration::from_millis(5))?;
        sta.tick(Instant::now());
        while let Some(a) = sta.poll_action() {
            match a {
                Action::ScanDone => break 'outer,
                a @ (Action::Tx(..) | Action::SetChannel { .. } | Action::SetBssid(_)) => apply(&dev, &a)?,
                _ => {}
            }
        }
    }
    let mut res: Vec<_> = sta.scan_results().to_vec();
    res.sort_by_key(|b| std::cmp::Reverse(b.rssi));
    println!("{:<17}  {:>3}  {:>4}  {:<18}  SSID", "BSSID", "CH", "RSSI", "SECURITY");
    for b in res {
        println!(
            "{}  {:>3}  {:>4}  {:<18}  {}",
            feth_net::fmt_mac(&b.bssid),
            b.channel,
            b.rssi,
            format!("{:?}", b.security),
            String::from_utf8_lossy(&b.ssid)
        );
    }
    Ok(())
}

fn read_psk(file: Option<&str>) -> Res<Vec<u8>> {
    let raw = if let Some(f) = file {
        std::fs::read_to_string(f)?
    } else if let Ok(p) = std::env::var("RTWMAC_PSK") {
        p
    } else {
        eprint!("passphrase: ");
        let mut l = String::new();
        std::io::stdin().lock().read_line(&mut l)?;
        l
    };
    let p = raw.trim_end_matches(['\r', '\n']).as_bytes().to_vec();
    if !(8..=63).contains(&p.len()) {
        return Err("WPA2 passphrase must be 8-63 characters".into());
    }
    Ok(p)
}

extern "C" fn on_signal(_: libc::c_int) {
    SIGNALED.store(true, Ordering::SeqCst);
    STOP.store(true, Ordering::SeqCst);
}

/// What `run_connect` needs (from the command line or the daemon).
struct ConnectParams {
    ssid: String,
    psk: Option<Vec<u8>>,
    no_net: bool,
    tx_amsdu: bool,
    tuning: StaTuning,
}

fn connect(args: &[String]) -> Res<()> {
    let ssid = args.first().ok_or("connect needs an SSID")?.clone();
    let mut psk_file = None;
    let mut no_net = false;
    let mut open = false;
    let mut tx_amsdu = true;
    let mut st = config::StationCfg::default();
    let mut i = 1;
    while i < args.len() {
        let val = |i: usize| args.get(i + 1).cloned().ok_or_else(|| format!("{} needs a value", args[i]));
        match args[i].as_str() {
            "--psk-file" => {
                psk_file = args.get(i + 1).cloned();
                i += 1;
            }
            "--no-net" => no_net = true,
            "--open" => open = true,
            "--no-amsdu" => tx_amsdu = false,
            "--no-roam" => st.roam.enabled = false,
            "--no-ht40-2g" => st.ht40_2g = false,
            "--roam-rssi" => {
                st.roam.rssi = val(i)?.parse()?;
                i += 1;
            }
            "--avoid" => {
                let m = val(i)?;
                config::parse_mac(&m).ok_or(format!("--avoid {m}: not a MAC address"))?;
                st.roam.avoid.push(m);
                i += 1;
            }
            a => return Err(format!("unknown option {a}").into()),
        }
        i += 1;
    }
    let psk = if open { None } else { Some(read_psk(psk_file.as_deref())?) };
    run_connect(ConnectParams { ssid, psk, no_net, tx_amsdu, tuning: StaTuning::from_cfg(&st) })
}

/// The station run loop; returns after STOP is set (clean deauth + teardown) or on a fatal error.
fn run_connect(p: ConnectParams) -> Res<()> {
    let ConnectParams { ssid, psk, no_net, tx_amsdu, tuning } = p;
    let dev = Arc::new(open_device()?);
    let mut sta = new_station_with(&dev, tx_amsdu, Some(&tuning))?;
    if tuning.roam.enabled {
        log(&format!(
            "roaming on: rssi < {} dBm, hysteresis {} dB{}{}",
            tuning.roam.rssi,
            tuning.roam.hysteresis,
            if tuning.roam.prefer_5ghz { ", 5 GHz preferred" } else { "" },
            if tuning.roam.avoid.is_empty() { String::new() } else { format!(", avoid {}", tuning.roam.avoid.join(" ")) }
        ));
    }

    let eth: Option<Arc<Mutex<EthIface>>> = if no_net {
        None
    } else {
        // persistent network service on the pinned feth60: macOS runs DHCP/IPv6 on it
        netsvc::ensure()?;
        let mut e = EthIface::create_pinned(dev.mac_addr(), 1500, feth_net::SERVICE_UNIT)?;
        e.set_link(false)?;
        log(&format!("interface {} created (link down until associated)", e.name()));
        Some(Arc::new(Mutex::new(e)))
    };
    // Installed after EthIface::create so we run a clean shutdown (deauth + teardown via Drop)
    // instead of feth-net's emergency handler.
    unsafe {
        libc::signal(libc::SIGINT, on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t);
        libc::signal(libc::SIGTERM, on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t);
    }

    // Event sources feed one channel so the main loop sleeps until there is work:
    // a USB RX thread, and a feth thread that waits on the BPF fd with poll(2).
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
    // USB TX and device configuration run on their own thread behind a byte-accounted
    // queue (txq.rs): the feth reader waits while it is full (backpressure), CoDel at
    // admission keeps the standing queue short, so a busy TX endpoint never stalls RX
    // processing and uploads are not tail-dropped.
    let txq = Arc::new(TxQueue::<DevCmd>::new());
    let eth_thread = eth.as_ref().map(|eth| spawn_feth_reader(eth.clone(), ev_tx.clone(), txq.clone()));
    let tx_thread = spawn_tx_thread(dev.clone(), txq.clone(), ev_tx.clone(), Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)))?;
    let mut codel = Codel::default();
    drop(ev_tx);

    sta.connect(ssid.as_bytes(), psk.as_deref());
    log(&format!("connecting to {ssid:?}"));
    let (mut rx_eth, mut tx_eth) = (0u64, 0u64);
    let mut last_stats = Instant::now();
    let mut shutting_down: Option<Instant> = None;
    let mut last_state = sta.state();
    const TICK: Duration = Duration::from_millis(10);
    let mut next_tick = Instant::now() + TICK;
    let (mut cur_ch, mut cur_bw) = (dev.channel(), Bandwidth::Bw20);
    let mut max_rx_age_us = 0u64;
    let mut cpu_last = None;
    cpu_percent(&mut cpu_last);

    loop {
        if STOP.load(Ordering::SeqCst) && shutting_down.is_none() {
            log("stopping: disconnecting");
            sta.disconnect();
            shutting_down = Some(Instant::now());
        }
        if let Some(t) = shutting_down {
            if t.elapsed() > Duration::from_millis(200) {
                break;
            }
        }

        // Sleep until an event arrives or the next station tick is due, then take everything queued.
        // Handle one event batch, then the station's actions, so RX delivery and
        // TX never wait for the whole event queue to drain.
        let wait = next_tick.saturating_duration_since(Instant::now());
        let ev = match ev_rx.try_recv() {
            Ok(e) => Some(e),
            Err(mpsc::TryRecvError::Disconnected) => break,
            Err(mpsc::TryRecvError::Empty) => match ev_rx.recv_timeout(wait) {
                Ok(e) => Some(e),
                Err(mpsc::RecvTimeoutError::Timeout) => None,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            },
        };
        if let Some(e) = ev {
            match e {
                Ev::Rx(frames, t) => {
                    max_rx_age_us = max_rx_age_us.max(t.elapsed().as_micros() as u64);
                    for f in frames {
                        sta.rx_owned(f.data, f.rssi_dbm, f.channel);
                    }
                }
                Ev::Eth(frames) => {
                    if sta.is_link_up() {
                        // One batch: frames for the same TID share A-MSDUs.
                        let frames = admit(frames, &mut codel, &txq);
                        tx_eth += frames.len() as u64;
                        sta.send_eth_batch(frames.iter().map(|f| f.as_slice()));
                    }
                }
                Ev::Fatal(m) => return Err(m.into()),
            }
        }

        let now = Instant::now();
        if now >= next_tick {
            sta.tick(now);
            next_tick = now + TICK;
        }
        status::station(&sta, &dev, cur_bw, &ssid, eth.as_ref(), rx_eth, tx_eth);
        if sta.state() != last_state {
            last_state = sta.state();
            let target = sta
                .bss()
                .map(|b| format!(" ({} ch {} {} dBm)", feth_net::fmt_mac(&b.bssid), b.channel, b.rssi))
                .unwrap_or_default();
            log(&format!("state: {last_state:?}{target}"));
        }

        while let Some(a) = sta.poll_action() {
            match a {
                Action::Tx(f, h) => {
                    if h.kind == TxKind::Data {
                        let n = f.len();
                        txq.push_data(DevCmd::Tx(f, tx_opts(cur_ch, h)), n);
                    } else {
                        txq.push_ctrl(DevCmd::Tx(f, tx_opts(cur_ch, h)));
                    }
                }
                Action::SetChannel { primary, width, center, scan } => {
                    // cur_ch picks the management rate (CCK on 2.4 GHz), also on scan visits
                    cur_ch = primary;
                    if !scan {
                        cur_bw = bandwidth(width);
                    }
                    let o = ChanOpts { center: Some(center), scan };
                    txq.push_ctrl(DevCmd::SetChannelOpts(primary, bandwidth(width), o))
                }
                Action::SetBssid(b) => txq.push_ctrl(DevCmd::SetBssid(b)),
                Action::Roamed { from, to } => {
                    let b = sta.bss().expect("bss after roam");
                    let r = sta.roam_stats();
                    log(&format!(
                        "roamed: {} -> {} ch {} @ {} MHz, {} dBm, in {} ms (roams {}, failed {}, bg scans {})",
                        feth_net::fmt_mac(&from),
                        feth_net::fmt_mac(&to),
                        b.channel,
                        cur_bw.mhz(),
                        b.rssi,
                        r.last.map(|l| l.2.as_millis()).unwrap_or(0),
                        r.roams,
                        r.roam_failures,
                        r.bg_scans,
                    ));
                }
                Action::PeerCaps(p) => {
                    let mut caps = peer_caps(&p, sta.bss());
                    caps.bw = caps.bw.min(cur_bw);
                    txq.push_ctrl(DevCmd::SetPeer(caps.clone()));
                    log(&format!(
                        "peer: {} MHz, {}, SGI {}, LDPC {}, A-MPDU exp {} density {}",
                        caps.bw.mhz(),
                        match (caps.vht_max_mcs_1ss, caps.ht) {
                            (Some(m), _) if caps.vht => format!("VHT MCS0-{m}"),
                            (_, true) => format!("HT MCS mask {:#04x}", caps.ht_mcs_mask),
                            _ => "legacy".to_string(),
                        },
                        [caps.sgi20, caps.sgi40, caps.sgi80][caps.bw as usize],
                        caps.ldpc,
                        caps.ampdu_factor,
                        caps.ampdu_density
                    ));
                }
                Action::LinkUp => {
                    let b = sta.bss().expect("bss when link up");
                    log(&format!(
                        "associated: {} ch {} @ {} MHz, {} dBm, data rate: firmware RA",
                        feth_net::fmt_mac(&b.bssid),
                        b.channel,
                        cur_bw.mhz(),
                        b.rssi,
                    ));
                    if let Some(e) = eth.as_ref() {
                        e.lock().unwrap().set_link(true)?;
                        netsvc::link(true);
                    }
                }
                Action::LinkDown(r) => {
                    log(&format!("link down: {r:?}"));
                    txq.push_ctrl(DevCmd::ClearPeer);
                    if let Some(e) = eth.as_ref() {
                        e.lock().unwrap().set_link(false)?;
                        netsvc::link(false);
                    }
                }
                Action::DeliverEth(f) => {
                    rx_eth += 1;
                    if let Some(e) = eth.as_ref() {
                        e.lock().unwrap().send(&f)?;
                    }
                }
                Action::ScanDone => {}
            }
        }

        if last_stats.elapsed() > Duration::from_secs(5) && sta.is_link_up() {
            let s = dev.stats();
            let c = sta.rx_counters();
            log(&format!(
                "eth in {rx_eth} out {tx_eth} | tx rate {:?}{} {} MHz, rssi {} | usb rx {} ({} xfers) drop {} crc {} err {} tx {} ({} xfers) err {} | {} | rx max age {}us | cpu {:.0}%",
                s.last_tx_rate,
                if s.last_tx_sgi { " SGI" } else { "" },
                s.last_tx_bw.mhz(),
                s.peer_rssi as i32 - 100,
                s.rx_frames,
                s.rx_transfers,
                s.rx_dropped,
                s.rx_crc_errors,
                s.usb_rx_errors,
                s.tx_frames,
                s.tx_transfers,
                s.tx_errors + txq.stats.errors.load(Ordering::Relaxed),
                txq_report(&txq, eth.as_ref()),
                std::mem::take(&mut max_rx_age_us),
                cpu_percent(&mut cpu_last),
            ));
            log(&format!(
                "  sta: data {} delivered {} dup {} reorder-old {} replay {} decrypt-fail {} | reorder timeouts {} (frames {}, holes {}) | BAR {} (holes {})",
                c.data_rx,
                c.delivered,
                c.dup_drops,
                c.reorder_old_drops,
                c.replay_drops,
                c.decrypt_fails,
                c.reorder_timeouts,
                c.reorder_timeout_frames,
                c.reorder_holes,
                c.bars,
                c.bar_holes
            ));
            let r = sta.roam_stats();
            if r.bg_scans > 0 || r.roams > 0 {
                log(&format!(
                    "  roam: avg rssi {} dBm, bg scans {} ({} visits), roams {} ({} on beacon loss), failed {}, held drops {}, candidates {}, neighbors {}",
                    sta.rssi_avg().map(|r| r.to_string()).unwrap_or("-".into()),
                    r.bg_scans,
                    r.off_channel_visits,
                    r.roams,
                    r.loss_roams,
                    r.roam_failures,
                    r.held_drops,
                    sta.roam_candidates().len(),
                    sta.neighbors().len(),
                ));
            }
            last_stats = Instant::now();
        }
    }
    STOP.store(true, Ordering::SeqCst);
    // flush queued frames (deauth) before the device goes away
    txq.close();
    let _ = tx_thread.join();
    let _ = usb_thread.join();
    if let Some(t) = eth_thread {
        let _ = t.join();
    }
    drop(eth);
    log("stopped");
    Ok(())
}

/// Work for the `usb-tx` thread, in order.
enum DevCmd {
    Tx(Vec<u8>, TxOpts),
    /// Channel switch with center channel / scan-visit flag.
    SetChannelOpts(u8, Bandwidth, ChanOpts),
    SetBssid(Option<[u8; 6]>),
    SetPeer(PeerCaps),
    ClearPeer,
    /// Hardware beacon template with its generation (older ones are skipped).
    Beacon(Vec<u8>, u64),
    AddClient(u8, PeerCaps),
    RemoveClient(u8),
}

/// The `usb-tx` thread: runs queued commands in order. Data frames are packed for USB TX
/// aggregation (several frames per bulk transfer) and flushed as soon as the queue is
/// empty, or before any other command, so nothing waits for more traffic.
fn spawn_tx_thread(
    dev: Arc<Device>,
    q: Arc<TxQueue<DevCmd>>,
    ev_tx: mpsc::Sender<Ev>,
    beacon_gen: Arc<AtomicU64>,
    beacons_loaded: Arc<AtomicU64>,
) -> Res<std::thread::JoinHandle<()>> {
    Ok(std::thread::Builder::new().name("usb-tx".into()).spawn(move || {
        let mut next = q.pop();
        while let Some(cmd) = next.take() {
            if !matches!(cmd, DevCmd::Tx(..)) {
                dev.flush_tx();
            }
            let t = Instant::now();
            let r = match cmd {
                DevCmd::Tx(f, o) => dev.send_queued(&f, o),
                DevCmd::SetChannelOpts(c, bw, o) => dev.set_channel_opts(c, bw, o),
                DevCmd::SetBssid(b) => dev.set_bssid(b),
                DevCmd::SetPeer(p) => dev.set_peer(&p),
                DevCmd::ClearPeer => dev.clear_peer(),
                DevCmd::Beacon(b, g) => {
                    if g < beacon_gen.load(Ordering::Relaxed) {
                        Ok(()) // superseded by a newer template already queued
                    } else {
                        // Inline on purpose: downloading the beacon from a separate thread
                        // while data flows stalled bulk-OUT for up to 1.4 s in testing,
                        // and inline loads cost no measurable throughput (10 loads/s, 282 Mbit/s).
                        let t = Instant::now();
                        beacons_loaded.fetch_add(1, Ordering::Relaxed);
                        let r = dev.set_beacon(Some(&b));
                        q.stats.max_beacon_us.fetch_max(t.elapsed().as_micros() as u64, Ordering::Relaxed);
                        r
                    }
                }
                DevCmd::AddClient(id, c) => dev.add_client(id, &c),
                DevCmd::RemoveClient(id) => dev.remove_client(id),
            };
            q.stats.max_cmd_us.fetch_max(t.elapsed().as_micros() as u64, Ordering::Relaxed);
            if let Err(e) = r {
                if matches!(e, rtw_usb::Error::Disconnected) {
                    let _ = ev_tx.send(Ev::Fatal(format!("usb: {e}")));
                    break;
                }
                if q.stats.errors.fetch_add(1, Ordering::Relaxed) < 5 {
                    log(&format!("usb tx: {e}"));
                }
            }
            next = match q.try_pop() {
                Some(c) => Some(c),
                None => {
                    dev.flush_tx();
                    q.pop()
                }
            };
        }
        dev.flush_tx();
    })?)
}

/// Reads what macOS sends on the feth interface. While the TX queue is above its high
/// watermark it stops reading, so frames wait in the kernel's BPF buffer instead of
/// being dropped here.
fn spawn_feth_reader(eth: Arc<Mutex<EthIface>>, ev_tx: mpsc::Sender<Ev>, q: Arc<TxQueue<DevCmd>>) -> std::thread::JoinHandle<()> {
    let fd = eth.lock().unwrap().as_raw_fd();
    std::thread::Builder::new()
        .name("feth-rx".into())
        .spawn(move || {
            while !STOP.load(Ordering::Relaxed) {
                if !q.wait_room(Duration::from_millis(100)) {
                    continue;
                }
                let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
                if unsafe { libc::poll(&mut pfd, 1, 100) } <= 0 {
                    continue;
                }
                let mut frames = Vec::new();
                let r = eth.lock().unwrap().drain_ts(|f, t| frames.push(EthIn { data: f.to_vec(), captured: t }));
                if let Err(e) = r {
                    let _ = ev_tx.send(Ev::Fatal(format!("feth: {e}")));
                    break;
                }
                if !frames.is_empty() && ev_tx.send(Ev::Eth(frames)).is_err() {
                    break;
                }
            }
        })
        .expect("spawn feth thread")
}

/// AQM at admission: CoDel on (time in the BPF buffer + current TX queue delay).
/// Dropping here, before wifi-sta assigns sequence numbers and encrypts, leaves no
/// holes in the receiver's block-ack window.
fn admit(frames: Vec<EthIn>, codel: &mut Codel, q: &TxQueue<DevCmd>) -> Vec<Vec<u8>> {
    let now = Instant::now();
    let now_sys = SystemTime::now();
    let qd = q.head_delay(now);
    let mut out = Vec::with_capacity(frames.len());
    for f in frames {
        let upstream = now_sys.duration_since(f.captured).unwrap_or_default().min(Duration::from_secs(1));
        if f.data.len() > txq::AQM_MIN_FRAME && codel.should_drop(now, upstream + qd) {
            q.stats.aqm_drops.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        out.push(f.data);
    }
    out
}

/// One-line TX queue summary for the periodic stats log (max values reset each call).
fn txq_report(q: &TxQueue<DevCmd>, eth: Option<&Arc<Mutex<EthIface>>>) -> String {
    let s = &q.stats;
    let bpf = eth
        .and_then(|e| e.lock().unwrap().bpf_stats().ok())
        .map(|(seen, drop)| format!(" | bpf seen {seen} drop {drop}"))
        .unwrap_or_default();
    format!(
        "txq max {} KiB / {} cmds, max wait {:.1} ms, backpressure {}, aqm drops {}, hard drops {}, max_cmd {}us{}{bpf}",
        s.max_bytes.swap(0, Ordering::Relaxed) / 1024,
        s.max_len.swap(0, Ordering::Relaxed),
        s.max_sojourn_us.swap(0, Ordering::Relaxed) as f64 / 1000.0,
        s.waits.load(Ordering::Relaxed),
        s.aqm_drops.load(Ordering::Relaxed),
        s.hard_drops.load(Ordering::Relaxed),
        s.max_cmd_us.swap(0, Ordering::Relaxed),
        match s.max_beacon_us.swap(0, Ordering::Relaxed) {
            0 => String::new(),
            us => format!(", max beacon load {us}us"),
        },
    )
}

/// Process CPU use (user + system, % of one core) since the previous call.
fn cpu_percent(last: &mut Option<(Instant, Duration)>) -> f64 {
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) };
    let tv = |t: libc::timeval| Duration::from_secs(t.tv_sec as u64) + Duration::from_micros(t.tv_usec as u64);
    let cpu = tv(ru.ru_utime) + tv(ru.ru_stime);
    let now = Instant::now();
    let pct = match *last {
        Some((t, c)) => cpu.saturating_sub(c).as_secs_f64() * 100.0 / now.duration_since(t).as_secs_f64().max(1e-3),
        None => 0.0,
    };
    *last = Some((now, cpu));
    pct
}

/// A frame macOS sent, with its BPF capture time.
struct EthIn {
    data: Vec<u8>,
    captured: SystemTime,
}

enum Ev {
    /// Batch of good-FCS frames and when the RX thread queued them.
    Rx(Vec<rtw_usb::RxFrame>, Instant),
    Eth(Vec<EthIn>),
    Fatal(String),
}

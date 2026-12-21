//! `rtwmac daemon`: the always-on service (run by launchd as root).
//!
//!   rtwmac daemon [--config FILE] [--socket PATH] [--log FILE] [--keychain FILE] [--no-net]
//!
//! One supervisor thread owns the dongle. It waits for the dongle to appear (USB poll every
//! 2 s), starts the configured mode (station: best known network in range; ap: the
//! configured AP) on a worker thread that runs the same loop as `rtwmac run connect|ap`, and
//! restarts it with exponential backoff (1 s .. 30 s) when it fails. Control-socket requests
//! change the desired state and bump a generation counter; the supervisor stops the worker
//! (the run loops' global STOP flag: clean deauth + feth/pf/forwarding teardown) and starts
//! the new mode. SIGTERM/SIGINT stop the worker the same way and exit.

use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::time::{Duration, Instant, SystemTime};

use nusb::MaybeFuture;
use serde_json::{Value, json};
use wifi_sta::Action;

use super::config::{Config, Mode};
use super::keychain::{self, Keychain};
use super::{
    Res, SIGNALED, STOP, apply, ctl, log, new_station, on_signal, open_device, pump_rx, status,
};

pub const DEFAULT_LOG: &str = "/Library/Logs/rtwmac/rtwmac.log";
/// Rotate the log at this size (one old generation kept: rtwmac.log.1).
const LOG_MAX: u64 = 5 * 1024 * 1024;
const BACKOFF_MAX: Duration = Duration::from_secs(30);
/// A station that has not had a link for this long gives up on the network and rescans.
const STA_LINK_TIMEOUT: Duration = Duration::from_secs(45);
/// A network that failed is skipped (if others are around) for this long.
const STA_FAIL_SKIP: Duration = Duration::from_secs(300);
/// Set when the service itself asks the running mode to stop (reconfigure, link timeout, signal),
/// as opposed to session::run_once stopping it because of a health problem.
static MODE_STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A mode that ran this long resets the backoff.
const STABLE: Duration = Duration::from_secs(60);

static WALLCLOCK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Log prefix for daemon mode: local wall-clock time (None outside the daemon).
pub fn wallclock_prefix() -> Option<String> {
    if !WALLCLOCK.load(Ordering::Relaxed) {
        return None;
    }
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    let t = now.as_secs() as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe { libc::localtime_r(&t, &mut tm) };
    Some(format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec,
        now.subsec_millis()
    ))
}

struct Opts {
    config: PathBuf,
    socket: PathBuf,
    log: Option<PathBuf>,
    keychain: Option<PathBuf>,
    no_net: bool,
}

fn parse(args: &[String]) -> Res<Opts> {
    let mut o = Opts {
        config: super::config::DEFAULT_PATH.into(),
        socket: ctl::socket_path(None),
        log: None,
        keychain: None,
        no_net: false,
    };
    let mut i = 0;
    while i < args.len() {
        let val = |i: &mut usize| -> Res<String> {
            *i += 1;
            args.get(*i)
                .cloned()
                .ok_or_else(|| format!("{} needs a value", args[*i - 1]).into())
        };
        match args[i].as_str() {
            "--config" => o.config = val(&mut i)?.into(),
            "--socket" => o.socket = val(&mut i)?.into(),
            "--log" => o.log = Some(val(&mut i)?.into()),
            "--keychain" => o.keychain = Some(val(&mut i)?.into()),
            "--no-net" => o.no_net = true,
            a => return Err(format!("daemon: unknown option {a}").into()),
        }
        i += 1;
    }
    Ok(o)
}

/// Network seen by a scan (what `rtwmac scan` prints).
#[derive(Clone, Debug, serde::Serialize)]
pub struct ScanEntry {
    pub bssid: String,
    pub ssid: String,
    pub channel: u8,
    pub rssi: i8,
    pub security: String,
}

/// A connection the user asked for with `rtwmac connect` (overrides the priority list).
#[derive(Clone)]
struct Target {
    ssid: String,
    /// None: from the keychain (or an open network).
    psk: Option<Vec<u8>>,
    open: bool,
}

struct Running {
    mode: Mode,
    ssid: String,
    since: Instant,
}

type ScanReply = mpsc::Sender<Result<Vec<ScanEntry>, String>>;

struct Inner {
    cfg: Config,
    target: Option<Target>,
    generation: u64,
    phase: String,
    dongle: bool,
    last_error: Option<String>,
    running: Option<Running>,
    scan_cache: Option<(Instant, Vec<ScanEntry>)>,
    scan_waiters: Vec<ScanReply>,
    failed: HashMap<String, Instant>,
}

struct Daemon {
    opts: Opts,
    kc: Keychain,
    st: Mutex<Inner>,
    cv: Condvar,
    started: Instant,
}

pub fn run(args: &[String]) -> Res<()> {
    let opts = parse(args)?;
    if let Some(p) = &opts.log {
        open_log(p)?;
    }
    WALLCLOCK.store(true, Ordering::Relaxed);
    status::enable(true);
    unsafe {
        libc::signal(
            libc::SIGINT,
            on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGTERM,
            on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t,
        );
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
    // panic hook + atexit chip power-off, sleep/wake notifications, debug signals
    super::session::install();
    let root = unsafe { libc::geteuid() } == 0;
    log(&format!(
        "rtwmac daemon {} starting (pid {}, {}), config {}",
        env!("CARGO_PKG_VERSION"),
        std::process::id(),
        if root { "root" } else { "not root" },
        opts.config.display()
    ));
    if !root && !opts.no_net {
        log(
            "warning: not root: station/AP networking (feth, NAT) will fail; use --no-net for a root-free test",
        );
    }
    if root && !opts.no_net {
        // station mode's macOS network service (feth60); kept for the daemon's lifetime
        if let Err(e) = super::netsvc::ensure() {
            log(&format!("warning: {e} (retried when station mode starts)"));
        }
    }
    let cfg = Config::load(&opts.config)?;
    log(&format!(
        "mode {}, {} known network(s)",
        cfg.mode.as_str(),
        cfg.station.networks.len()
    ));
    let kc = Keychain::new(opts.keychain.as_deref());
    log(&format!(
        "passphrases: keychain {} (service \"{}\")",
        kc.path().display(),
        keychain::SERVICE
    ));
    let d = Arc::new(Daemon {
        kc,
        st: Mutex::new(Inner {
            cfg,
            target: None,
            generation: 0,
            phase: "starting".into(),
            dongle: false,
            last_error: None,
            running: None,
            scan_cache: None,
            scan_waiters: Vec::new(),
            failed: HashMap::new(),
        }),
        cv: Condvar::new(),
        started: Instant::now(),
        opts,
    });
    {
        let d2 = d.clone();
        ctl::serve(&d.opts.socket, Arc::new(move |req| d2.handle(req)))?;
    }
    if let Some(p) = d.opts.log.clone() {
        std::thread::Builder::new()
            .name("log-rotate".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(Duration::from_secs(30));
                    if std::fs::metadata(&p)
                        .map(|m| m.len() > LOG_MAX)
                        .unwrap_or(false)
                    {
                        let _ = std::fs::rename(&p, p.with_extension("log.1"));
                        let _ = open_log(&p);
                        log("log rotated");
                    }
                }
            })?;
    }
    // Wake the supervisor promptly on a signal.
    {
        let d2 = d.clone();
        std::thread::Builder::new()
            .name("signal-watch".into())
            .spawn(move || {
                while !SIGNALED.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(100));
                }
                d2.cv.notify_all();
            })?;
    }
    d.supervise();
    let _ = std::fs::remove_file(&d.opts.socket);
    log("daemon stopped");
    Ok(())
}

/// Point stdout and stderr at the (append-only) log file.
fn open_log(p: &Path) -> Res<()> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(dir) = p.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o644)
        .open(p)?;
    unsafe {
        libc::dup2(f.as_raw_fd(), 1);
        libc::dup2(f.as_raw_fd(), 2);
    }
    Ok(())
}

/// `RTWMAC_IGNORE_DONGLE=1` hides the dongle (exercise the daemon without touching it).
pub fn dongle_present() -> bool {
    if std::env::var_os("RTWMAC_IGNORE_DONGLE").is_some() {
        return false;
    }
    nusb::list_devices()
        .wait()
        .map(|mut it| it.any(|d| rtw_usb::USB_IDS.contains(&(d.vendor_id(), d.product_id()))))
        .unwrap_or(false)
}

/// Scan all channels; stops early (empty result) when STOP is set.
pub fn scan_bss() -> Res<Vec<wifi_sta::Bss>> {
    let dev = open_device()?;
    let mut sta = new_station(&dev, true)?;
    sta.scan();
    let deadline = Instant::now() + Duration::from_secs(30);
    'outer: while Instant::now() < deadline && !STOP.load(Ordering::Relaxed) {
        pump_rx(&dev, &mut sta, Duration::from_millis(5))?;
        sta.tick(Instant::now());
        while let Some(a) = sta.poll_action() {
            match a {
                Action::ScanDone => break 'outer,
                a @ (Action::Tx(..) | Action::SetChannel { .. } | Action::SetBssid(_)) => {
                    apply(&dev, &a)?
                }
                _ => {}
            }
        }
    }
    let mut res: Vec<_> = sta.scan_results().to_vec();
    res.sort_by_key(|b| std::cmp::Reverse(b.rssi));
    Ok(res)
}

pub fn scan_entries(bss: &[wifi_sta::Bss]) -> Vec<ScanEntry> {
    bss.iter()
        .map(|b| ScanEntry {
            bssid: feth_net::fmt_mac(&b.bssid),
            ssid: String::from_utf8_lossy(&b.ssid).into_owned(),
            channel: b.channel,
            rssi: b.rssi,
            security: format!("{:?}", b.security),
        })
        .collect()
}

/// 12 characters without look-alikes (0/O, 1/l/I), easy to type on a phone.
pub fn generate_passphrase() -> Res<String> {
    const A: &[u8] = b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut out = String::new();
    let mut f = std::fs::File::open("/dev/urandom")?;
    while out.len() < 12 {
        let mut b = [0u8; 1];
        f.read_exact(&mut b)?;
        // rejection sampling: no modulo bias
        if (b[0] as usize) < 256 - 256 % A.len() {
            out.push(A[b[0] as usize % A.len()] as char);
        }
    }
    Ok(out)
}

fn valid_psk(p: &[u8]) -> Result<(), String> {
    let hex64 = p.len() == 64 && p.iter().all(u8::is_ascii_hexdigit);
    if (8..=63).contains(&p.len()) || hex64 {
        Ok(())
    } else {
        Err("WPA2 passphrase must be 8-63 characters".into())
    }
}

/// What the supervisor decided to run.
enum Plan {
    Station {
        ssid: String,
        psk: Option<Vec<u8>>,
        station: super::config::StationCfg,
    },
    Ap {
        cfg: super::config::ApCfg,
        psk: Vec<u8>,
    },
    Repeater {
        ssid: String,
        psk: Vec<u8>,
        uplink_ssid: String,
        uplink_psk: Option<Vec<u8>>,
    },
}

impl Daemon {
    fn generation(&self) -> u64 {
        self.st.lock().unwrap().generation
    }

    fn set_phase(&self, p: impl Into<String>) {
        let p = p.into();
        let mut st = self.st.lock().unwrap();
        if st.phase != p {
            log(&format!("daemon: {p}"));
            st.phase = p;
        }
    }

    /// Change the desired state: the supervisor restarts the mode.
    fn bump(&self, st: &mut Inner) {
        st.generation += 1;
        st.last_error = None;
        self.cv.notify_all();
    }

    fn save_config(&self, cfg: &Config) -> Result<(), String> {
        cfg.save(&self.opts.config)
            .map_err(|e| format!("saving {}: {e}", self.opts.config.display()))
    }

    /// Wait up to `dur`, serving scan requests while the radio is free. Returns early when
    /// the desired state changes or on a signal.
    fn idle_wait(&self, dur: Duration, want_gen: u64) {
        let until = Instant::now() + dur;
        loop {
            if SIGNALED.load(Ordering::SeqCst) || self.generation() != want_gen {
                return;
            }
            let pending = !self.st.lock().unwrap().scan_waiters.is_empty();
            if pending {
                if dongle_present() {
                    let _ = self.do_scan();
                } else {
                    for w in std::mem::take(&mut self.st.lock().unwrap().scan_waiters) {
                        let _ = w.send(Err("no dongle".into()));
                    }
                }
                continue;
            }
            let now = Instant::now();
            if now >= until {
                return;
            }
            let st = self.st.lock().unwrap();
            let _ = self
                .cv
                .wait_timeout(st, (until - now).min(Duration::from_secs(1)));
        }
    }

    /// Scan now (radio must be free), fill the cache and answer waiters.
    fn do_scan(&self) -> Result<Vec<ScanEntry>, String> {
        let prev = std::mem::replace(&mut self.st.lock().unwrap().phase, "scanning".into());
        let r = scan_bss()
            .map(|b| scan_entries(&b))
            .map_err(|e| friendly_error(&e.to_string()));
        let mut st = self.st.lock().unwrap();
        st.phase = prev;
        if let Ok(v) = &r {
            st.scan_cache = Some((Instant::now(), v.clone()));
        }
        for w in std::mem::take(&mut st.scan_waiters) {
            let _ = w.send(r.clone());
        }
        r
    }

    fn supervise(self: &Arc<Self>) {
        let mut backoff = Duration::from_secs(1);
        let mut last_logged_dongle = None;
        while !SIGNALED.load(Ordering::SeqCst) {
            let want_gen = self.generation();
            let present = dongle_present();
            self.st.lock().unwrap().dongle = present;
            if last_logged_dongle != Some(present) {
                log(if present {
                    "dongle present"
                } else {
                    "waiting for the dongle"
                });
                last_logged_dongle = Some(present);
            }
            if !present {
                self.set_phase("waiting for the dongle");
                self.idle_wait(Duration::from_secs(2), want_gen);
                continue;
            }
            let plan = match self.plan(want_gen) {
                Ok(Some(p)) => p,
                Ok(None) => continue, // plan() already waited
                Err(e) => {
                    self.fail(&e, &mut backoff, want_gen);
                    continue;
                }
            };
            let started = Instant::now();
            let r = self.run_worker(plan, want_gen);
            if SIGNALED.load(Ordering::SeqCst) {
                break;
            }
            if started.elapsed() > STABLE {
                backoff = Duration::from_secs(1);
            }
            match r {
                // stopped because the desired state changed: start the new one right away
                Ok(()) if self.generation() != want_gen => backoff = Duration::from_secs(1),
                Ok(()) => self.fail("mode exited", &mut backoff, want_gen),
                Err(e) => self.fail(&e, &mut backoff, want_gen),
            }
        }
    }

    fn fail(&self, e: &str, backoff: &mut Duration, want_gen: u64) {
        let e = &friendly_error(e);
        log(&format!("daemon: {e}; retrying in {} s", backoff.as_secs()));
        {
            let mut st = self.st.lock().unwrap();
            st.last_error = Some(e.to_string());
        }
        self.set_phase(format!("retrying in {} s", backoff.as_secs()));
        self.idle_wait(*backoff, want_gen);
        *backoff = (*backoff * 2).min(BACKOFF_MAX);
    }

    /// Decide what to run. Ok(None): nothing to do now (already waited).
    fn plan(&self, want_gen: u64) -> Result<Option<Plan>, String> {
        let (mode, target, cfg) = {
            let st = self.st.lock().unwrap();
            (st.cfg.mode, st.target.clone(), st.cfg.clone())
        };
        match mode {
            Mode::Off => {
                self.set_phase("off");
                self.idle_wait(Duration::from_secs(3600), want_gen);
                Ok(None)
            }
            Mode::Ap => {
                let acct = keychain::ap_account(&cfg.ap.ssid);
                let psk = match self.kc.get(&acct).map_err(|e| e.to_string())? {
                    Some(p) => p,
                    None => {
                        let p = generate_passphrase().map_err(|e| e.to_string())?;
                        self.kc
                            .set(&acct, p.as_bytes())
                            .map_err(|e| e.to_string())?;
                        log(
                            "AP passphrase generated and stored in the keychain (`rtwmac ap start` prints it)",
                        );
                        p.into_bytes()
                    }
                };
                Ok(Some(Plan::Ap { cfg: cfg.ap, psk }))
            }
            Mode::Repeater => {
                let acct = keychain::ap_account(&cfg.repeater.ssid);
                let psk = match self.kc.get(&acct).map_err(|e| e.to_string())? {
                    Some(p) => p,
                    None => {
                        let p = generate_passphrase().map_err(|e| e.to_string())?;
                        self.kc.set(&acct, p.as_bytes()).map_err(|e| e.to_string())?;
                        p.into_bytes()
                    }
                };
                // the uplink: the configured network, else the best known one in range
                // (this scan is the only full scan; the hotspot starts on its channel)
                let net = match &cfg.repeater.uplink_ssid {
                    Some(u) => cfg.network(u).cloned().unwrap_or(super::config::Network { ssid: u.clone(), priority: 0, open: false }),
                    None => {
                        let mut known = cfg.clone();
                        known.station.networks.retain(|n| n.ssid != cfg.repeater.ssid);
                        if known.station.networks.is_empty() {
                            self.set_phase("repeater: no known uplink network (rtwmac connect SSID --save)");
                            self.idle_wait(Duration::from_secs(3600), want_gen);
                            return Ok(None);
                        }
                        self.set_phase("repeater: scanning for a known uplink network");
                        let seen = self.do_scan()?;
                        if self.generation() != want_gen || SIGNALED.load(Ordering::SeqCst) {
                            return Ok(None);
                        }
                        let pick = pick_network(&known, &seen, &self.st.lock().unwrap().failed);
                        match pick {
                            Some(n) => n,
                            None => {
                                self.set_phase("repeater: no known uplink network in range");
                                self.idle_wait(Duration::from_secs(30), want_gen);
                                return Ok(None);
                            }
                        }
                    }
                };
                let uplink_psk = if net.open {
                    None
                } else {
                    Some(self.kc.get(&net.ssid).map_err(|e| e.to_string())?.ok_or_else(|| {
                        format!("no passphrase for uplink {:?} in the keychain (rtwmac connect {:?} --save)", net.ssid, net.ssid)
                    })?)
                };
                Ok(Some(Plan::Repeater { ssid: cfg.repeater.ssid.clone(), psk, uplink_ssid: net.ssid, uplink_psk }))
            }
            Mode::Station => {
                if let Some(t) = target {
                    let psk = match (t.psk, t.open) {
                        (_, true) => None,
                        (Some(p), _) => Some(p),
                        (None, false) => Some(
                            self.kc
                                .get(&t.ssid)
                                .map_err(|e| e.to_string())?
                                .ok_or_else(|| {
                                    format!("no passphrase for {:?} in the keychain", t.ssid)
                                })?,
                        ),
                    };
                    return Ok(Some(Plan::Station { ssid: t.ssid, psk, station: cfg.station.clone() }));
                }
                if cfg.station.networks.is_empty() {
                    self.set_phase("station: no known networks (rtwmac connect SSID --save)");
                    self.idle_wait(Duration::from_secs(3600), want_gen);
                    return Ok(None);
                }
                self.set_phase("station: scanning for known networks");
                let seen = self.do_scan()?;
                if self.generation() != want_gen || SIGNALED.load(Ordering::SeqCst) {
                    return Ok(None);
                }
                let pick = {
                    let st = self.st.lock().unwrap();
                    pick_network(&cfg, &seen, &st.failed)
                };
                let Some(n) = pick else {
                    self.set_phase("station: no known network in range");
                    self.idle_wait(Duration::from_secs(30), want_gen);
                    return Ok(None);
                };
                let psk = if n.open {
                    None
                } else {
                    match self.kc.get(&n.ssid).map_err(|e| e.to_string())? {
                        Some(p) => Some(p),
                        None => {
                            self.st
                                .lock()
                                .unwrap()
                                .failed
                                .insert(n.ssid.clone(), Instant::now());
                            return Err(format!(
                                "no passphrase for {:?} in the keychain (rtwmac connect {:?} --save)",
                                n.ssid, n.ssid
                            ));
                        }
                    }
                };
                Ok(Some(Plan::Station { ssid: n.ssid, psk, station: cfg.station.clone() }))
            }
        }
    }

    /// Run the mode on a worker thread until it fails, the desired state changes or a
    /// signal arrives.
    fn run_worker(&self, plan: Plan, want_gen: u64) -> Result<(), String> {
        status::reset();
        let no_net = self.opts.no_net;
        let (mode, ssid) = match &plan {
            Plan::Station { ssid, .. } => (Mode::Station, ssid.clone()),
            Plan::Ap { cfg, .. } => (Mode::Ap, cfg.ssid.clone()),
            // the station side's network: link supervision below works on it
            Plan::Repeater { uplink_ssid, .. } => (Mode::Repeater, uplink_ssid.clone()),
        };
        self.set_phase(match mode {
            Mode::Ap => format!("ap: starting {ssid:?}"),
            Mode::Repeater => format!("repeater: connecting to uplink {ssid:?}"),
            _ => format!("station: connecting to {ssid:?}"),
        });
        {
            let mut st = self.st.lock().unwrap();
            st.running = Some(Running {
                mode,
                ssid: ssid.clone(),
                since: Instant::now(),
            });
            // scan requests that arrived after the last scan: the radio is busy from here on
            let cached = st.scan_cache.as_ref().map(|(_, v)| v.clone());
            for w in std::mem::take(&mut st.scan_waiters) {
                let _ = w.send(
                    cached
                        .clone()
                        .ok_or_else(|| "the radio is busy".to_string()),
                );
            }
        }
        let worker = std::thread::Builder::new()
            .name(format!("mode-{}", mode.as_str()))
            .spawn(move || -> Result<(), String> {
                // run the mode under the session supervisor: it watches adapter health
                // (unplug, wedge, firmware hang), system sleep and panics, and powers the chip off
                let mut plan = Some(plan);
                let mut run =
                    || -> Res<()> { run_plan(plan.take().ok_or("mode already ran")?, no_net) };
                let user_stop =
                    || MODE_STOP.load(Ordering::SeqCst) || SIGNALED.load(Ordering::SeqCst);
                match super::session::run_once(&mut run, &user_stop) {
                    super::session::Exit::Stopped => Ok(()),
                    super::session::Exit::Sleep => {
                        while super::session::is_asleep() && !user_stop() {
                            std::thread::sleep(Duration::from_millis(500));
                        }
                        Err("system slept; restarting after wake".into())
                    }
                    other => Err(format!("{other:?}")),
                }
            })
            .map_err(|e| e.to_string())?;

        let start = Instant::now();
        let mut was_up = false;
        let mut stop_reason: Option<String> = None;
        while !worker.is_finished() {
            {
                let st = self.st.lock().unwrap();
                let _ = self.cv.wait_timeout(st, Duration::from_millis(200));
            }
            if stop_reason.is_some() {
                continue;
            }
            if SIGNALED.load(Ordering::SeqCst) {
                stop_reason = Some("signal".into()); // STOP is already set by the handler
                continue;
            }
            if self.generation() != want_gen {
                log("daemon: configuration changed, stopping the current mode");
                stop_reason = Some("reconfigure".into());
                MODE_STOP.store(true, Ordering::SeqCst);
                STOP.store(true, Ordering::SeqCst);
                continue;
            }
            if mode == Mode::Station || mode == Mode::Repeater {
                let live = status::snapshot();
                let (up, down_for) = match &live.station {
                    Some(s) => (s.link_up, Duration::from_secs(s.link_change_s)),
                    None => (false, start.elapsed()),
                };
                if mode == Mode::Repeater {
                    if up {
                        self.set_phase(match &live.ap {
                            Some(a) => format!("repeater: uplink {ssid:?}, hotspot {:?} on ch {}", a.ssid, a.channel),
                            None => format!("repeater: uplink {ssid:?} connected, hotspot starting"),
                        });
                    } else if was_up {
                        self.set_phase(format!("repeater: uplink lost, reconnecting to {ssid:?}"));
                    }
                }
                if up && !was_up && mode == Mode::Station {
                    self.set_phase(format!("station: connected to {ssid:?}"));
                    self.st.lock().unwrap().failed.remove(&ssid);
                } else if !up && was_up && mode == Mode::Station {
                    self.set_phase(format!("station: link lost, reconnecting to {ssid:?}"));
                }
                was_up = up;
                if !up && down_for > STA_LINK_TIMEOUT {
                    let msg = format!("no link to {ssid:?} for {} s", down_for.as_secs());
                    log(&format!("daemon: {msg}, giving up on it for now"));
                    let mut st = self.st.lock().unwrap();
                    st.failed.insert(ssid.clone(), Instant::now());
                    // a one-off target that keeps failing falls back to the priority list
                    if st.target.as_ref().is_some_and(|t| t.ssid == ssid)
                        && !st.cfg.station.networks.is_empty()
                    {
                        st.target = None;
                    }
                    drop(st);
                    stop_reason = Some(msg);
                    MODE_STOP.store(true, Ordering::SeqCst);
                    STOP.store(true, Ordering::SeqCst);
                }
            } else if mode == Mode::Ap && status::snapshot().ap.is_some() {
                self.set_phase(format!("ap: running {ssid:?}"));
            }
        }
        let r = worker
            .join()
            .unwrap_or_else(|_| Err("mode thread panicked".into()));
        // ready for the next mode (a signal keeps STOP set so nothing else starts)
        if !SIGNALED.load(Ordering::SeqCst) {
            STOP.store(false, Ordering::SeqCst);
        }
        MODE_STOP.store(false, Ordering::SeqCst);
        self.st.lock().unwrap().running = None;
        match (r, stop_reason) {
            (Err(e), _) => Err(e),
            (Ok(()), Some(reason)) if reason != "signal" && reason != "reconfigure" => Err(reason),
            (Ok(()), _) => Ok(()),
        }
    }

    // ---- control socket ----

    fn handle(&self, req: Value) -> Value {
        let cmd = req["cmd"].as_str().unwrap_or_default();
        let r = match cmd {
            "status" => Ok(self.status()),
            "scan" => self.scan_req(),
            "connect" => self.connect_req(&req),
            "disconnect" => self.disconnect_req(),
            "forget" => self.forget_req(&req),
            "ap_start" => self.ap_start_req(&req),
            "ap_stop" => self.ap_stop_req(),
            "repeater_start" => self.repeater_start_req(&req),
            "repeater_stop" => self.ap_stop_req(),
            "ap_info" => self.ap_info_req(),
            "priority" => super::netsvc::move_to(req["where"].as_str().unwrap_or_default())
                .map(|m| json!({ "msg": m }))
                .map_err(|e| e.to_string()),
            _ => Err(format!("unknown command {cmd:?}")),
        };
        match r {
            Ok(mut v) => {
                v["ok"] = json!(true);
                v
            }
            Err(e) => ctl::err(e),
        }
    }

    fn status(&self) -> Value {
        let live = status::snapshot();
        let st = self.st.lock().unwrap();
        let mut sta = live
            .station
            .map(|s| serde_json::to_value(s).unwrap_or_default());
        let mut ap = live.ap.map(|s| serde_json::to_value(s).unwrap_or_default());
        let running = st.running.as_ref().map(|r| json!({"mode": r.mode.as_str(), "ssid": r.ssid, "running_s": r.since.elapsed().as_secs()}));
        let rmode = st.running.as_ref().map(|r| r.mode);
        if !matches!(rmode, Some(Mode::Station | Mode::Repeater)) {
            sta = None;
        }
        if !matches!(rmode, Some(Mode::Ap | Mode::Repeater)) {
            ap = None;
        }
        let v = json!({
            "mode": st.cfg.mode.as_str(),
            "phase": st.phase,
            "dongle": st.dongle,
            "running": running,
            "last_error": st.last_error,
            "target": st.target.as_ref().map(|t| t.ssid.clone()),
            "known": st.cfg.station.networks,
            "ap_config": st.cfg.ap,
            "uptime_s": self.started.elapsed().as_secs(),
            "pid": std::process::id(),
            "config": self.opts.config.display().to_string(),
            "log": self.opts.log.as_ref().map(|p| p.display().to_string()),
            "no_net": self.opts.no_net,
        });
        let uplink = if rmode == Some(Mode::Repeater) { super::netsvc::bsd_name() } else { st.cfg.ap.uplink.clone() };
        drop(st);
        let mut v = v;
        if let Some(mut s) = sta {
            if let Some(ifn) = s["iface"].as_str() {
                s["ip"] = json!(iface_ip(ifn));
            }
            v["station"] = s;
        }
        if let Some(ss) = super::netsvc::status() {
            v["service"] = json!({
                "name": super::netsvc::name(),
                "iface": super::netsvc::bsd_name(),
                "link_active": ss.link_active,
                "ipv4": ss.ipv4.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
                "router": ss.router.map(|r| r.to_string()),
                "ipv6": ss.ipv6.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
                "dns": ss.dns,
                "primary_v4": ss.primary_v4,
                "primary_v6": ss.primary_v6,
                "order": super::netsvc::order_position(),
            });
        }
        if let Some(mut a) = ap {
            if !self.opts.no_net {
                a["uplink"] = json!(uplink);
            }
            v["ap"] = a;
        }
        v
    }

    /// SSID + passphrase of the configured hotspot (AP or repeater), for the menu's QR code.
    fn ap_info_req(&self) -> Result<Value, String> {
        let cfg = self.st.lock().unwrap().cfg.clone();
        let ssid = match cfg.mode {
            Mode::Repeater => cfg.repeater.ssid.clone(),
            _ => cfg.ap.ssid.clone(),
        };
        let psk = self
            .kc
            .get(&keychain::ap_account(&ssid))
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("no saved passphrase for hotspot {ssid:?} (start it once)"))?;
        Ok(json!({ "ssid": ssid, "psk": String::from_utf8_lossy(&psk) }))
    }

    fn scan_req(&self) -> Result<Value, String> {
        let rx = {
            let mut st = self.st.lock().unwrap();
            match st.running.as_ref().map(|r| r.mode) {
                Some(Mode::Ap) => {
                    return Err(
                        "the AP is running; scanning needs the radio (rtwmac ap stop first)".into(),
                    );
                }
                Some(_) => {
                    // connected: the radio stays on the network; answer from the last scan
                    return match &st.scan_cache {
                        Some((t, v)) => Ok(json!({"networks": v, "cached": true, "age_s": t.elapsed().as_secs()})),
                        None => Err("connected and no scan results cached yet (rtwmac disconnect, then scan)".into()),
                    };
                }
                None => {}
            }
            let (tx, rx) = mpsc::channel();
            st.scan_waiters.push(tx);
            self.cv.notify_all();
            rx
        };
        match rx.recv_timeout(Duration::from_secs(90)) {
            Ok(Ok(v)) => Ok(json!({"networks": v, "cached": false, "age_s": 0})),
            Ok(Err(e)) => Err(format!("scan failed: {e}")),
            Err(_) => Err("scan timed out".into()),
        }
    }

    fn connect_req(&self, req: &Value) -> Result<Value, String> {
        let ssid = req["ssid"]
            .as_str()
            .ok_or("connect needs \"ssid\"")?
            .to_string();
        if ssid.is_empty() || ssid.len() > 32 {
            return Err("SSID must be 1-32 bytes".into());
        }
        let save = req["save"].as_bool().unwrap_or(false);
        let psk = req["psk"].as_str().map(|s| s.as_bytes().to_vec());
        let mut st = self.st.lock().unwrap();
        let known_open = st.cfg.network(&ssid).is_some_and(|n| n.open);
        let open = req["open"].as_bool().unwrap_or(known_open);
        let priority = req["priority"].as_i64().map(|p| p as i32);
        if let Some(p) = &psk {
            valid_psk(p)?;
        } else if !open && self.kc.get(&ssid).map_err(|e| e.to_string())?.is_none() {
            return Ok(
                json!({"ok": false, "need_psk": true, "error": format!("no passphrase stored for {ssid:?}")}),
            );
        }
        let mut stored = false;
        if save {
            if let Some(p) = &psk {
                self.kc.set(&ssid, p).map_err(|e| e.to_string())?;
                stored = true;
            }
            let mut cfg = st.cfg.clone();
            cfg.upsert_network(&ssid, open, priority);
            cfg.mode = Mode::Station;
            self.save_config(&cfg)?;
            st.cfg = cfg;
        } else if st.cfg.mode != Mode::Station {
            // a one-off connection switches the running mode but does not persist it
            st.cfg.mode = Mode::Station;
        }
        st.failed.remove(&ssid);
        st.target = Some(Target {
            ssid: ssid.clone(),
            psk: if save { None } else { psk },
            open,
        });
        self.bump(&mut st);
        log(&format!(
            "ctl: connect {ssid:?}{}",
            if save { " (saved)" } else { "" }
        ));
        Ok(json!({"ssid": ssid, "saved": save, "psk_stored": stored}))
    }

    fn disconnect_req(&self) -> Result<Value, String> {
        let mut st = self.st.lock().unwrap();
        let mut cfg = st.cfg.clone();
        cfg.mode = Mode::Off;
        self.save_config(&cfg)?;
        st.cfg = cfg;
        st.target = None;
        self.bump(&mut st);
        log("ctl: disconnect (mode off)");
        Ok(json!({"mode": "off"}))
    }

    fn forget_req(&self, req: &Value) -> Result<Value, String> {
        let ssid = req["ssid"]
            .as_str()
            .ok_or("forget needs \"ssid\"")?
            .to_string();
        let mut st = self.st.lock().unwrap();
        let mut cfg = st.cfg.clone();
        let in_cfg = cfg.remove_network(&ssid);
        let in_kc = self.kc.delete(&ssid).map_err(|e| e.to_string())?;
        if !in_cfg && !in_kc {
            return Err(format!("{ssid:?} is not a known network"));
        }
        self.save_config(&cfg)?;
        st.cfg = cfg;
        let active = st
            .running
            .as_ref()
            .is_some_and(|r| r.mode == Mode::Station && r.ssid == ssid);
        if st.target.as_ref().is_some_and(|t| t.ssid == ssid) {
            st.target = None;
        }
        if active || st.cfg.mode == Mode::Station {
            self.bump(&mut st);
        }
        log(&format!("ctl: forget {ssid:?}"));
        Ok(json!({"ssid": ssid, "removed_config": in_cfg, "removed_keychain": in_kc}))
    }

    fn ap_start_req(&self, req: &Value) -> Result<Value, String> {
        let mut st = self.st.lock().unwrap();
        let mut cfg = st.cfg.clone();
        if let Some(s) = req["ssid"].as_str() {
            cfg.ap.ssid = s.to_string();
        }
        if let Some(c) = req["channel"].as_u64() {
            cfg.ap.channel = u8::try_from(c).map_err(|_| "bad channel")?;
        }
        if let Some(w) = req["width"].as_u64() {
            cfg.ap.width = Some(w as u32);
        }
        if let Some(u) = req["uplink"].as_str() {
            cfg.ap.uplink = u.to_string();
        }
        cfg.mode = Mode::Ap;
        cfg.validate().map_err(|e| e.to_string())?;
        let acct = keychain::ap_account(&cfg.ap.ssid);
        let existing = if req["new_psk"].as_bool().unwrap_or(false) {
            None
        } else {
            self.kc.get(&acct).map_err(|e| e.to_string())?
        };
        let psk = match existing {
            Some(p) => String::from_utf8_lossy(&p).into_owned(),
            None => {
                let p = generate_passphrase().map_err(|e| e.to_string())?;
                self.kc
                    .set(&acct, p.as_bytes())
                    .map_err(|e| e.to_string())?;
                p
            }
        };
        self.save_config(&cfg)?;
        st.cfg = cfg.clone();
        st.target = None;
        self.bump(&mut st);
        log(&format!(
            "ctl: ap start {:?} ch {}",
            cfg.ap.ssid, cfg.ap.channel
        ));
        let width = cfg
            .ap
            .width
            .unwrap_or(if cfg.ap.channel > 14 { 80 } else { 20 });
        Ok(
            json!({"ssid": cfg.ap.ssid, "psk": psk, "channel": cfg.ap.channel, "width": width, "uplink": cfg.ap.uplink, "no_net": self.opts.no_net}),
        )
    }

    fn repeater_start_req(&self, req: &Value) -> Result<Value, String> {
        let mut st = self.st.lock().unwrap();
        let mut cfg = st.cfg.clone();
        if let Some(s) = req["ssid"].as_str() {
            cfg.repeater.ssid = s.to_string();
        }
        if let Some(u) = req["uplink_ssid"].as_str() {
            cfg.repeater.uplink_ssid = Some(u.to_string());
        }
        cfg.mode = Mode::Repeater;
        cfg.validate().map_err(|e| e.to_string())?;
        if let Some(u) = &cfg.repeater.uplink_ssid {
            let open = cfg.network(u).is_some_and(|n| n.open);
            if !open && self.kc.get(u).map_err(|e| e.to_string())?.is_none() {
                return Err(format!("no passphrase for uplink {u:?} (rtwmac connect {u:?} --save first)"));
            }
        } else if cfg.station.networks.iter().all(|n| n.ssid == cfg.repeater.ssid) {
            return Err("no known uplink network: rtwmac connect HOME --save first, or --uplink-ssid".into());
        }
        let acct = keychain::ap_account(&cfg.repeater.ssid);
        let existing = if req["new_psk"].as_bool().unwrap_or(false) { None } else { self.kc.get(&acct).map_err(|e| e.to_string())? };
        let psk = match existing {
            Some(p) => String::from_utf8_lossy(&p).into_owned(),
            None => {
                let p = generate_passphrase().map_err(|e| e.to_string())?;
                self.kc.set(&acct, p.as_bytes()).map_err(|e| e.to_string())?;
                p
            }
        };
        self.save_config(&cfg)?;
        st.cfg = cfg.clone();
        st.target = None;
        self.bump(&mut st);
        log(&format!("ctl: repeater start {:?} uplink {:?}", cfg.repeater.ssid, cfg.repeater.uplink_ssid));
        Ok(json!({"ssid": cfg.repeater.ssid, "psk": psk, "uplink_ssid": cfg.repeater.uplink_ssid, "uplink_if": super::netsvc::bsd_name(), "no_net": self.opts.no_net}))
    }

    fn ap_stop_req(&self) -> Result<Value, String> {
        let mut st = self.st.lock().unwrap();
        let mut cfg = st.cfg.clone();
        cfg.mode = if cfg.station.networks.is_empty() {
            Mode::Off
        } else {
            Mode::Station
        };
        self.save_config(&cfg)?;
        st.cfg = cfg;
        self.bump(&mut st);
        log(&format!("ctl: ap stop (mode {})", st.cfg.mode.as_str()));
        Ok(json!({"mode": st.cfg.mode.as_str()}))
    }
}

fn iface_ip(ifname: &str) -> Option<String> {
    let out = std::process::Command::new("/usr/sbin/ipconfig")
        .args(["getifaddr", ifname])
        .output()
        .ok()?;
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && !s.is_empty()).then_some(s)
}

/// Best known network in range: highest priority, then strongest signal. Networks that
/// failed recently are only tried when nothing else is around.
fn pick_network(
    cfg: &Config,
    seen: &[ScanEntry],
    failed: &HashMap<String, Instant>,
) -> Option<super::config::Network> {
    let best_rssi = |ssid: &str| seen.iter().filter(|b| b.ssid == ssid).map(|b| b.rssi).max();
    let mut cands: Vec<_> = cfg
        .station
        .networks
        .iter()
        .filter_map(|n| best_rssi(&n.ssid).map(|r| (n, r)))
        .collect();
    cands.sort_by_key(|(n, r)| {
        let recent_fail = failed
            .get(&n.ssid)
            .is_some_and(|t| t.elapsed() < STA_FAIL_SKIP);
        (
            recent_fail,
            std::cmp::Reverse(n.priority),
            std::cmp::Reverse(*r),
        )
    });
    cands.first().map(|(n, _)| (*n).clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(ssid: &str, rssi: i8) -> ScanEntry {
        ScanEntry {
            bssid: String::new(),
            ssid: ssid.into(),
            channel: 1,
            rssi,
            security: "Wpa2Psk".into(),
        }
    }

    #[test]
    fn picks_priority_then_rssi_skipping_failures() {
        let cfg = Config::parse(
            "[[station.networks]]\nssid = \"A\"\npriority = 1\n[[station.networks]]\nssid = \"B\"\npriority = 5\n[[station.networks]]\nssid = \"C\"\npriority = 5\n[[station.networks]]\nssid = \"Z\"\npriority = 99\n",
        )
        .unwrap();
        let seen = [
            e("A", -40),
            e("B", -80),
            e("C", -60),
            e("C", -70),
            e("X", -30),
        ];
        let mut failed = HashMap::new();
        assert_eq!(pick_network(&cfg, &seen, &failed).unwrap().ssid, "C");
        failed.insert("C".to_string(), Instant::now());
        assert_eq!(pick_network(&cfg, &seen, &failed).unwrap().ssid, "B");
        failed.insert("B".to_string(), Instant::now());
        failed.insert("A".to_string(), Instant::now());
        // everything failed: still try the best one
        assert_eq!(pick_network(&cfg, &seen, &failed).unwrap().ssid, "C");
        assert!(pick_network(&cfg, &[e("X", -30)], &failed).is_none());
    }

    #[test]
    fn passphrases() {
        let p = generate_passphrase().unwrap();
        assert_eq!(p.len(), 12);
        assert!(!p.contains(['0', 'O', '1', 'l', 'I']));
        assert!(valid_psk(p.as_bytes()).is_ok());
        assert!(valid_psk(b"short").is_err());
        assert!(valid_psk(&[b'a'; 64]).is_ok());
        assert!(valid_psk(&[b'g'; 64]).is_err());
    }
}

fn run_plan(plan: Plan, no_net: bool) -> Res<()> {
    match plan {
        Plan::Station { ssid, psk, station } => super::run_connect(super::ConnectParams {
            ssid,
            psk,
            no_net,
            tx_amsdu: true,
            tuning: super::StaTuning::from_cfg(&station),
        }),
        Plan::Ap { cfg, psk } => {
            let o = super::ap::Opts {
                ssid: cfg.ssid,
                psk_file: None,
                open: false,
                channel: cfg.channel,
                width: cfg.width,
                uplink: cfg.uplink,
                no_net,
                sw_beacon: false,
                tx_amsdu: true,
            };
            super::ap::run_opts(o, Some(psk))
        }
        Plan::Repeater { ssid, psk, uplink_ssid, uplink_psk } => {
            let o = super::repeater::Opts {
                ssid,
                psk_file: None,
                uplink_open: uplink_psk.is_none(),
                uplink_ssid,
                uplink_psk_file: None,
                no_net,
                tx_amsdu: true,
            };
            super::repeater::run_opts(o, psk, uplink_psk)
        }
    }
}

/// Turn low-level USB errors into something a person can act on.
pub fn friendly_error(e: &str) -> String {
    if e.contains("exclusive access") {
        "the dongle is in use by another program (only one can use it at a time)".into()
    } else if e.contains("does not respond even after USB reset") {
        "the dongle stopped responding; unplug it and plug it back in".into()
    } else {
        e.to_string()
    }
}

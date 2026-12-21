//! Live status of the running mode, shared between the run loops (`connect`, `ap::run`)
//! and the daemon's control socket.
//!
//! The run loops call [`station`] / [`ap`] once per iteration; both return at once unless
//! the daemon enabled reporting and the last snapshot is older than [`EVERY`], so the
//! foreground commands (`rtwmac run ...`) and the data path pay nothing for it.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use feth_net::{EthIface, fmt_mac};
use rtw_usb::{Bandwidth, Device};
use serde::Serialize;
use wifi_sta::{AccessPoint, Station};

const EVERY: Duration = Duration::from_millis(250);

static ENABLED: AtomicBool = AtomicBool::new(false);
static LAST_MS: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, Default, Serialize)]
pub struct StaStatus {
    pub ssid: String,
    pub state: String,
    pub link_up: bool,
    pub bssid: Option<String>,
    pub channel: Option<u8>,
    pub width_mhz: Option<u32>,
    pub rssi_dbm: Option<i32>,
    pub tx_rate: Option<String>,
    pub iface: Option<String>,
    pub ip: Option<String>,
    pub eth_in: u64,
    pub eth_out: u64,
    pub usb_rx_frames: u64,
    pub usb_tx_frames: u64,
    pub usb_errors: u64,
    /// Seconds since the link last went up (None while down).
    pub link_up_s: Option<u64>,
    /// Seconds since the link last changed (up or down) or the mode started.
    pub link_change_s: u64,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ApClient {
    pub mac: String,
    pub aid: u16,
    pub joined: bool,
    pub power_save: bool,
    pub rssi_dbm: i32,
    pub tx_rate: Option<String>,
    pub ip: Option<String>,
    pub hostname: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ApLease {
    pub mac: String,
    pub ip: String,
    pub hostname: Option<String>,
    pub expires_in_s: u64,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ApStatus {
    pub ssid: String,
    pub channel: u8,
    pub width_mhz: u32,
    pub bssid: String,
    pub iface: Option<String>,
    pub uplink: Option<String>,
    pub clients: Vec<ApClient>,
    pub leases: Vec<ApLease>,
    pub to_host: u64,
    pub from_host: u64,
    pub usb_rx_frames: u64,
    pub usb_tx_frames: u64,
    pub usb_errors: u64,
}

/// What the run loops report. The daemon adds its own fields (mode, supervisor state)
/// when it answers `status`.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Live {
    pub station: Option<StaStatus>,
    pub ap: Option<ApStatus>,
}

struct Shared {
    live: Mutex<Live>,
    /// When the station link last changed, and whether it was up.
    link: Mutex<(Instant, bool)>,
    start: Instant,
}

fn shared() -> &'static Shared {
    static S: OnceLock<Shared> = OnceLock::new();
    S.get_or_init(|| Shared {
        live: Mutex::new(Live::default()),
        link: Mutex::new((Instant::now(), false)),
        start: Instant::now(),
    })
}

/// Turn reporting on (daemon) or off.
pub fn enable(on: bool) {
    ENABLED.store(on, Ordering::SeqCst);
    let _ = shared();
}

/// Forget the previous mode's snapshot (called before a mode starts).
pub fn reset() {
    let s = shared();
    *s.live.lock().unwrap() = Live::default();
    *s.link.lock().unwrap() = (Instant::now(), false);
    LAST_MS.store(0, Ordering::Relaxed);
}

pub fn snapshot() -> Live {
    shared().live.lock().unwrap().clone()
}

/// True when a snapshot is due (cheap: one atomic load when disabled).
fn due() -> bool {
    if !ENABLED.load(Ordering::Relaxed) {
        return false;
    }
    let s = shared();
    let now = s.start.elapsed().as_millis() as u64;
    let last = LAST_MS.load(Ordering::Relaxed);
    if last != 0 && now.saturating_sub(last) < EVERY.as_millis() as u64 {
        return false;
    }
    LAST_MS.store(now.max(1), Ordering::Relaxed);
    true
}

fn iface_name(eth: Option<&Arc<Mutex<EthIface>>>) -> Option<String> {
    eth.and_then(|e| e.lock().ok().map(|e| e.name().to_string()))
}

/// Station hook: called from the `connect` loop.
pub fn station(sta: &Station, dev: &Device, bw: Bandwidth, ssid: &str, eth: Option<&Arc<Mutex<EthIface>>>, eth_in: u64, eth_out: u64) {
    let link_up = sta.is_link_up();
    {
        // link transitions are tracked on every call so the supervisor's timers are exact
        if !ENABLED.load(Ordering::Relaxed) {
            return;
        }
        let mut l = shared().link.lock().unwrap();
        if l.1 != link_up {
            *l = (Instant::now(), link_up);
            LAST_MS.store(0, Ordering::Relaxed);
        }
    }
    if !due() {
        return;
    }
    station_snapshot(sta, dev, bw, ssid, eth, eth_in, eth_out);
}

fn station_snapshot(sta: &Station, dev: &Device, bw: Bandwidth, ssid: &str, eth: Option<&Arc<Mutex<EthIface>>>, eth_in: u64, eth_out: u64) {
    let link_up = sta.is_link_up();
    let (changed, up) = *shared().link.lock().unwrap();
    let s = dev.stats();
    let bss = sta.bss();
    let st = StaStatus {
        ssid: ssid.to_string(),
        state: format!("{:?}", sta.state()),
        link_up,
        bssid: bss.map(|b| fmt_mac(&b.bssid)),
        channel: bss.map(|b| b.channel),
        width_mhz: bss.map(|_| bw.mhz()),
        rssi_dbm: bss.map(|b| if link_up && s.peer_rssi > 0 { s.peer_rssi as i32 - 100 } else { b.rssi as i32 }),
        tx_rate: if link_up { s.last_tx_rate.map(|r| format!("{r:?}{}", if s.last_tx_sgi { " SGI" } else { "" })) } else { None },
        iface: iface_name(eth),
        ip: None,
        eth_in,
        eth_out,
        usb_rx_frames: s.rx_frames,
        usb_tx_frames: s.tx_frames,
        usb_errors: s.usb_rx_errors + s.tx_errors,
        link_up_s: up.then(|| changed.elapsed().as_secs()),
        link_change_s: changed.elapsed().as_secs(),
    };
    shared().live.lock().unwrap().station = Some(st);
}

/// AP hook: called from the `ap` loop.
#[allow(clippy::too_many_arguments)]
pub fn ap(ap: &AccessPoint, dev: &Device, lan: &lan::Lan, ssid: &str, ch: u8, bw: Bandwidth, eth: Option<&Arc<Mutex<EthIface>>>, to_host: u64, from_host: u64) {
    if !due() {
        return;
    }
    ap_snapshot(ap, dev, lan, ssid, ch, bw, eth, to_host, from_host);
}

/// Repeater hook: the station part (as [`station`]) and, when the AP runs, the AP part
/// (`ap_part` calls the closure it is given with the AP's state) in one snapshot.
#[allow(clippy::too_many_arguments)]
pub fn repeater(
    sta: &Station,
    dev: &Device,
    bw: Bandwidth,
    uplink_ssid: &str,
    sta_eth: Option<&Arc<Mutex<EthIface>>>,
    eth_in: u64,
    eth_out: u64,
    ap_part: impl FnOnce(&dyn Fn(&AccessPoint, &lan::Lan, &str, u8, Bandwidth, Option<&Arc<Mutex<EthIface>>>, u64, u64)),
) {
    if !ENABLED.load(Ordering::Relaxed) {
        return;
    }
    {
        let link_up = sta.is_link_up();
        let mut l = shared().link.lock().unwrap();
        if l.1 != link_up {
            *l = (Instant::now(), link_up);
            LAST_MS.store(0, Ordering::Relaxed);
        }
    }
    if !due() {
        return;
    }
    station_snapshot(sta, dev, bw, uplink_ssid, sta_eth, eth_in, eth_out);
    ap_part(&|ap, lan, ssid, ch, abw, eth, to_host, from_host| {
        ap_snapshot(ap, dev, lan, ssid, ch, abw, eth, to_host, from_host);
    });
}

/// Drop the AP part of the snapshot (repeater: AP stopped while the station runs).
pub fn clear_ap() {
    shared().live.lock().unwrap().ap = None;
}

#[allow(clippy::too_many_arguments)]
fn ap_snapshot(ap: &AccessPoint, dev: &Device, lan: &lan::Lan, ssid: &str, ch: u8, bw: Bandwidth, eth: Option<&Arc<Mutex<EthIface>>>, to_host: u64, from_host: u64) {
    let s = dev.stats();
    let now = Instant::now();
    let leases: Vec<ApLease> = lan
        .dhcp
        .leases()
        .into_iter()
        .map(|(m, ip, exp)| ApLease {
            mac: fmt_mac(&m),
            ip: ip.to_string(),
            hostname: lan.dhcp.hostname(m).map(str::to_string),
            expires_in_s: exp.saturating_duration_since(now).as_secs(),
        })
        .collect();
    let clients = ap
        .clients()
        .into_iter()
        .map(|c| {
            let ps = dev.peer_stats(c.aid as u8);
            let mac = fmt_mac(&c.mac);
            let lease = leases.iter().find(|l| l.mac == mac);
            ApClient {
                aid: c.aid,
                joined: c.joined,
                power_save: c.power_save,
                rssi_dbm: if ps.rssi > 0 { ps.rssi as i32 - 100 } else { c.rssi as i32 },
                tx_rate: ps.tx_rate.map(|r| format!("{r:?}{} {} MHz", if ps.tx_sgi { " SGI" } else { "" }, ps.tx_bw.mhz())),
                ip: lease.map(|l| l.ip.clone()),
                hostname: lease.and_then(|l| l.hostname.clone()),
                mac,
            }
        })
        .collect();
    shared().live.lock().unwrap().ap = Some(ApStatus {
        ssid: ssid.to_string(),
        channel: ch,
        width_mhz: bw.mhz(),
        bssid: fmt_mac(&ap.bssid()),
        iface: iface_name(eth),
        uplink: None,
        clients,
        leases,
        to_host,
        from_host,
        usb_rx_frames: s.rx_frames,
        usb_tx_frames: s.tx_frames,
        usb_errors: s.usb_rx_errors + s.tx_errors,
    });
}

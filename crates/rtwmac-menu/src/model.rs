//! Pure mapping from daemon state to what the menu bar shows: icon state, tooltip and the
//! menu tree. The AppKit side (main.rs) only renders this model and dispatches [`Action`]s.

use crate::client::ClientErr;
use crate::status::{Scan, Status};

/// What the last `status` poll returned.
#[derive(Clone, Debug, PartialEq)]
pub enum Daemon {
    /// Not polled yet.
    Unknown,
    Up(Box<Status>),
    Down,
    NoAccess,
    Error(String),
}

impl Daemon {
    pub fn from_result(r: Result<serde_json::Value, ClientErr>) -> Daemon {
        match r {
            Ok(v) => Daemon::Up(Box::new(Status::parse(&v))),
            Err(ClientErr::NotRunning) => Daemon::Down,
            Err(ClientErr::PermissionDenied) => Daemon::NoAccess,
            Err(ClientErr::Other(e)) => Daemon::Error(e),
        }
    }

    pub fn status(&self) -> Option<&Status> {
        match self {
            Daemon::Up(s) => Some(s),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IconState {
    DaemonDown,
    NoDongle,
    Off,
    /// `frame` cycles 0..=3 while connecting (the app animates it).
    Connecting,
    /// 1..=3 bars.
    Connected(u8),
    Hotspot,
}

/// Signal bars for an RSSI in dBm.
pub fn bars(rssi: i32) -> u8 {
    match rssi {
        r if r >= -60 => 3,
        r if r >= -72 => 2,
        _ => 1,
    }
}

pub fn icon_state(d: &Daemon) -> IconState {
    let s = match d {
        Daemon::Up(s) => s,
        Daemon::Unknown => return IconState::Off,
        _ => return IconState::DaemonDown,
    };
    if !s.dongle {
        return IconState::NoDongle;
    }
    match (s.mode.as_str(), s.running_mode()) {
        ("ap", Some("ap")) if s.ap.is_some() => IconState::Hotspot,
        ("ap", _) => IconState::Connecting,
        ("station", Some("station")) => match &s.station {
            Some(st) if st.link_up => IconState::Connected(bars(st.rssi_dbm.unwrap_or(-90))),
            _ => IconState::Connecting,
        },
        // station mode but idle: scanning for / waiting on known networks
        ("station", _) if s.phase.contains("scanning") || s.phase.contains("retrying") || s.target.is_some() => {
            IconState::Connecting
        }
        _ => IconState::Off,
    }
}

/// A network from a scan, deduplicated by SSID (strongest BSS wins).
#[derive(Clone, Debug, PartialEq)]
pub struct Network {
    pub ssid: String,
    pub rssi: i32,
    pub channel: u8,
    pub security: Security,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Security {
    Open,
    /// WPA2/WPA3 personal: needs a passphrase.
    Psk,
    /// WEP, WPA1, Enterprise: the driver cannot join these.
    Unsupported(String),
}

impl Security {
    pub fn parse(s: &str) -> Security {
        match s {
            "Open" => Security::Open,
            "Wpa2Psk" | "Wpa3Sae" | "Wpa2Wpa3Transition" => Security::Psk,
            "Wep" => Security::Unsupported("WEP".into()),
            "Wpa1" => Security::Unsupported("WPA1".into()),
            "Enterprise" => Security::Unsupported("802.1X".into()),
            o => Security::Unsupported(o.into()),
        }
    }
}

/// Dedupe by SSID, drop hidden networks, strongest first.
pub fn networks(scan: &Scan) -> Vec<Network> {
    let mut out: Vec<Network> = Vec::new();
    for b in &scan.networks {
        if b.ssid.is_empty() || b.ssid.chars().all(|c| c == '\0') {
            continue;
        }
        match out.iter_mut().find(|n| n.ssid == b.ssid) {
            Some(n) if n.rssi >= b.rssi => {}
            Some(n) => {
                n.rssi = b.rssi;
                n.channel = b.channel;
            }
            None => out.push(Network { ssid: b.ssid.clone(), rssi: b.rssi, channel: b.channel, security: Security::parse(&b.security) }),
        }
    }
    out.sort_by(|a, b| b.rssi.cmp(&a.rssi).then_with(|| a.ssid.cmp(&b.ssid)));
    out
}

/// Scan results as the app holds them.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ScanView {
    pub networks: Vec<Network>,
    pub scanning: bool,
    pub error: Option<String>,
    /// Set when results came from the daemon's cache (while connected).
    pub cached_age_s: Option<u64>,
    pub done: bool,
}

/// Everything the menu depends on.
#[derive(Clone, Debug, PartialEq)]
pub struct Ctx {
    pub daemon: Daemon,
    pub scan: ScanView,
    /// An action in flight, shown as a header line ("Connecting to X…").
    pub busy: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Action {
    Connect { ssid: String, open: bool },
    Scan,
    Disconnect,
    HotspotStart,
    HotspotStop,
    ShowQr,
    Priority(&'static str),
    Forget(String),
    OpenLog,
    Quit,
}

impl Action {
    /// Stable menu id (the same action keeps the same id across rebuilds).
    pub fn id(&self) -> String {
        match self {
            Action::Connect { ssid, .. } => format!("connect:{ssid}"),
            Action::Scan => "scan".into(),
            Action::Disconnect => "disconnect".into(),
            Action::HotspotStart => "hotspot".into(),
            Action::HotspotStop => "hotspot".into(),
            Action::ShowQr => "qr".into(),
            Action::Priority(w) => format!("priority:{w}"),
            Action::Forget(s) => format!("forget:{s}"),
            Action::OpenLog => "log".into(),
            Action::Quit => "quit".into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Entry {
    /// Disabled text line.
    Info(String),
    Sep,
    Item { action: Action, text: String, enabled: bool },
    Check { action: Action, text: String, enabled: bool, checked: bool },
    Sub { key: String, text: String, enabled: bool, items: Vec<Entry> },
}

impl Entry {
    fn item(action: Action, text: impl Into<String>, enabled: bool) -> Entry {
        Entry::Item { action, text: text.into(), enabled }
    }

    /// Kind + id only: two trees with the same shape can be updated in place.
    pub fn shape(&self) -> String {
        match self {
            Entry::Info(_) => "i".into(),
            Entry::Sep => "-".into(),
            Entry::Item { action, .. } => format!("m{}", action.id()),
            Entry::Check { action, .. } => format!("c{}", action.id()),
            Entry::Sub { key, items, .. } => format!("s{key}[{}]", shape(items)),
        }
    }
}

pub fn shape(items: &[Entry]) -> String {
    items.iter().map(Entry::shape).collect::<Vec<_>>().join(",")
}

/// Every action reachable in the tree, by menu id.
pub fn actions(items: &[Entry]) -> Vec<(String, Action)> {
    let mut out = Vec::new();
    for e in items {
        match e {
            Entry::Item { action, .. } | Entry::Check { action, .. } => out.push((action.id(), action.clone())),
            Entry::Sub { items, .. } => out.extend(actions(items)),
            _ => {}
        }
    }
    out
}

/// Human rate: "VHT MCS 9 SGI · 433 Mb/s" from the daemon's Debug-formatted rate
/// ("Vht1ss(9) SGI", "Mcs(7)", "Ofdm54", "Vht1ss(2) 80 MHz").
pub fn pretty_rate(raw: &str, width_mhz: Option<u32>) -> String {
    let mut parts = raw.split_whitespace();
    let Some(rate) = parts.next() else { return String::new() };
    let rest: Vec<&str> = parts.collect();
    let sgi = rest.contains(&"SGI");
    // "80 MHz" in the string wins over the link width
    let width = rest.iter().position(|p| *p == "MHz").and_then(|i| i.checked_sub(1)).and_then(|i| rest[i].parse().ok()).or(width_mhz);
    let idx = |p: &str| rate.strip_prefix(p).and_then(|r| r.strip_prefix('(')).and_then(|r| r.strip_suffix(')')).and_then(|r| r.parse::<usize>().ok());
    // 1 spatial stream, long GI, Mb/s ×10
    const VHT: [[u32; 10]; 3] = [
        [65, 130, 195, 260, 390, 520, 585, 650, 780, 0],
        [135, 270, 405, 540, 810, 1080, 1215, 1350, 1620, 1800],
        [293, 585, 878, 1170, 1755, 2340, 2633, 2925, 3510, 3900],
    ];
    let col = match width {
        Some(40) => 1,
        Some(80) => 2,
        _ => 0,
    };
    let mbps = |tenths: u32| {
        let t = if sgi { tenths * 10 / 9 } else { tenths };
        format!("{} Mb/s", t / 10)
    };
    let g = if sgi { " SGI" } else { "" };
    if let Some(m) = idx("Vht1ss") {
        let r = VHT[col].get(m).copied().filter(|r| *r > 0);
        return match r {
            Some(r) => format!("VHT MCS {m}{g} · {}", mbps(r)),
            None => format!("VHT MCS {m}{g}"),
        };
    }
    if let Some(m) = idx("Mcs") {
        let r = (m < 8 && col < 2).then(|| VHT[col][m]);
        return match r {
            Some(r) => format!("HT MCS {m}{g} · {}", mbps(r)),
            None => format!("HT MCS {m}{g}"),
        };
    }
    if let Some(r) = rate.strip_prefix("Ofdm").or_else(|| rate.strip_prefix("Cck")) {
        return format!("{} Mb/s", r.replace('_', "."));
    }
    raw.to_string()
}

fn dbm(r: i32) -> String {
    // real minus sign reads better in a menu
    if r < 0 { format!("\u{2212}{} dBm", -r) } else { format!("{r} dBm") }
}

fn quoted(s: &str) -> String {
    format!("\u{201c}{s}\u{201d}")
}

/// Header lines (disabled items at the top of the menu).
pub fn header(ctx: &Ctx) -> Vec<String> {
    let mut l = Vec::new();
    let s = match &ctx.daemon {
        Daemon::Unknown => return vec!["rtwmac: checking\u{2026}".into()],
        Daemon::Down => {
            return vec!["rtwmac daemon not running".into(), "Install it with scripts/install.sh".into()];
        }
        Daemon::NoAccess => {
            return vec!["No access to the rtwmac daemon".into(), "Your user must be an administrator".into()];
        }
        Daemon::Error(e) => return vec!["rtwmac daemon error".into(), truncate(e, 60)],
        Daemon::Up(s) => s,
    };
    if let Some(b) = &ctx.busy {
        l.push(b.clone());
    }
    if !s.dongle {
        l.push("No Wi-Fi dongle (plug in the RTL8811AU)".into());
        return l;
    }
    match (s.mode.as_str(), s.running_mode()) {
        ("ap", Some("ap")) if s.ap.is_some() => {
            let a = s.ap.as_ref().unwrap();
            l.push(format!("Hotspot {} on", quoted(&a.ssid)));
            l.push(format!("Channel {} @ {} MHz", a.channel, a.width_mhz));
            if let Some(u) = a.uplink.as_deref().filter(|u| !u.is_empty()) {
                l.push(format!("Sharing {u}, clients on 192.168.50.0/24"));
            }
            let n = a.clients.len();
            l.push(match n {
                0 => "No clients".into(),
                1 => "1 client".into(),
                n => format!("{n} clients"),
            });
            for c in &a.clients {
                let name = c.hostname.clone().unwrap_or_else(|| c.mac.clone());
                let ip = c.ip.clone().or_else(|| a.leases.iter().find(|x| x.mac == c.mac).map(|x| x.ip.clone()));
                let mut t = format!("    {name}");
                if let Some(ip) = ip {
                    t.push_str(&format!("  {ip}"));
                }
                t.push_str(&format!("  {}", dbm(c.rssi_dbm)));
                if !c.joined {
                    t.push_str("  (joining)");
                }
                l.push(t);
            }
        }
        ("ap", _) => l.push(format!("Hotspot {} starting\u{2026}", quoted(&s.ap_config.as_ref().map(|a| a.ssid.clone()).unwrap_or_default()))),
        ("station", Some("station")) => {
            let st = s.station.clone().unwrap_or_default();
            let ssid = if st.ssid.is_empty() { s.running.as_ref().map(|r| r.ssid.clone()).unwrap_or_default() } else { st.ssid.clone() };
            if st.link_up {
                l.push(format!("Connected to {}", quoted(&ssid)));
                if let (Some(ch), Some(w)) = (st.channel, st.width_mhz) {
                    let mut t = format!("Channel {ch} @ {w} MHz");
                    if let Some(r) = st.rssi_dbm {
                        t.push_str(&format!(", {}", dbm(r)));
                    }
                    l.push(t);
                }
                if let Some(r) = st.tx_rate.as_deref() {
                    l.push(format!("Rate {}", pretty_rate(r, st.width_mhz)));
                }
                let ip = st.ip.clone().or_else(|| s.service.as_ref().and_then(|v| v.ipv4.first().cloned()));
                l.push(match ip {
                    Some(ip) => format!("IP {ip}"),
                    None => "IP: waiting for DHCP\u{2026}".into(),
                });
            } else {
                l.push(format!("Connecting to {}\u{2026}", quoted(&ssid)));
            }
        }
        ("station", _) => l.push(station_idle(&s.phase)),
        _ => l.push("Wi-Fi off".into()),
    }
    if let (None, Some(e)) = (&s.running, s.last_error.as_deref().filter(|e| !e.is_empty())) {
        l.push(format!("Error: {}", truncate(e, 60)));
    }
    l
}

fn station_idle(phase: &str) -> String {
    if phase.contains("no known networks") {
        "No saved networks: pick one below".into()
    } else if phase.contains("no known network in range") {
        "No saved network in range".into()
    } else if phase.contains("scanning") {
        "Looking for saved networks\u{2026}".into()
    } else if phase.contains("retrying") || phase.contains("waiting") {
        let p = phase.trim_start_matches("station: ");
        let mut c = p.chars();
        c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default()
    } else {
        "Not connected".into()
    }
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n { s.to_string() } else { s.chars().take(n - 1).collect::<String>() + "\u{2026}" }
}

/// One-line tooltip for the status item.
pub fn tooltip(ctx: &Ctx) -> String {
    let h = header(ctx);
    format!("rtwmac: {}", h.first().cloned().unwrap_or_default())
}

/// The full menu.
pub fn build(ctx: &Ctx) -> Vec<Entry> {
    let mut m: Vec<Entry> = header(ctx).into_iter().map(Entry::Info).collect();
    m.push(Entry::Sep);
    let tail = |m: &mut Vec<Entry>| {
        m.push(Entry::Sep);
        m.push(Entry::item(Action::OpenLog, "Open Log", true));
        m.push(Entry::item(Action::Quit, "Quit rtwmac Menu", true));
    };
    let Some(s) = ctx.daemon.status() else {
        tail(&mut m);
        return m;
    };
    let ap_running = s.running_mode() == Some("ap") && s.ap.is_some();
    let ap_mode = s.mode == "ap";
    let current = match (s.mode.as_str(), &s.station) {
        ("station", Some(st)) => Some(st.ssid.clone()),
        _ => None,
    }
    .or_else(|| s.target.clone());

    m.push(Entry::Sub { key: "networks".into(), text: "Networks".into(), enabled: s.dongle, items: network_items(ctx, s, ap_mode, current.as_deref()) });
    m.push(Entry::item(Action::Disconnect, "Disconnect", s.mode == "station"));
    m.push(Entry::Sep);
    m.push(Entry::Check {
        action: if ap_mode { Action::HotspotStop } else { Action::HotspotStart },
        text: "Hotspot".into(),
        enabled: s.dongle,
        checked: ap_mode,
    });
    m.push(Entry::item(Action::ShowQr, "Show QR Code\u{2026}", ap_running));
    m.push(Entry::Sep);
    m.push(Entry::Sub {
        key: "priority".into(),
        text: "Priority".into(),
        enabled: s.service.is_some(),
        items: {
            let order = s.service.as_ref().and_then(|v| v.order.as_deref());
            vec![
                Entry::Check { action: Action::Priority("above-wifi"), text: "Above Wi-Fi".into(), enabled: true, checked: order == Some("above-wifi") },
                Entry::Check { action: Action::Priority("below-wifi"), text: "Below Wi-Fi".into(), enabled: true, checked: order == Some("below-wifi") },
            ]
        },
    });
    let mut known: Vec<_> = s.known.iter().collect();
    known.sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.ssid.cmp(&b.ssid)));
    m.push(Entry::Sub {
        key: "forget".into(),
        text: "Forget Network".into(),
        enabled: !known.is_empty(),
        items: if known.is_empty() {
            vec![Entry::Info("No saved networks".into())]
        } else {
            known.iter().map(|k| Entry::item(Action::Forget(k.ssid.clone()), k.ssid.clone(), true)).collect()
        },
    });
    tail(&mut m);
    m
}

fn network_items(ctx: &Ctx, s: &crate::status::Status, ap_mode: bool, current: Option<&str>) -> Vec<Entry> {
    let mut v = Vec::new();
    if ap_mode {
        v.push(Entry::Info("Turn the hotspot off to join a network".into()));
        return v;
    }
    let sc = &ctx.scan;
    for n in &sc.networks {
        let saved = s.is_known(&n.ssid);
        let mut text = n.ssid.clone();
        let mut enabled = true;
        match &n.security {
            Security::Open => text.push_str("  (open)"),
            Security::Psk => {}
            Security::Unsupported(w) => {
                text.push_str(&format!("  ({w}, unsupported)"));
                enabled = false;
            }
        }
        text.push_str(&format!("  \u{2014} {}, ch {}", dbm(n.rssi), n.channel));
        if saved {
            text.push_str("  \u{2022} saved");
        }
        let action = Action::Connect { ssid: n.ssid.clone(), open: n.security == Security::Open };
        v.push(Entry::Check { action, text, enabled, checked: current == Some(n.ssid.as_str()) });
    }
    if sc.networks.is_empty() {
        v.push(Entry::Info(if sc.scanning {
            "Scanning\u{2026}".into()
        } else if sc.done {
            "No networks found".into()
        } else {
            "Not scanned yet".into()
        }));
    }
    if let Some(e) = &sc.error {
        v.push(Entry::Info(truncate(e, 60)));
    }
    v.push(Entry::Sep);
    if sc.scanning {
        v.push(Entry::Info("Scanning\u{2026}".into()));
    } else {
        let label = match sc.cached_age_s {
            Some(a) if sc.done => format!("Scan Again (results {a} s old)"),
            _ => "Scan Again".into(),
        };
        v.push(Entry::item(Action::Scan, label, true));
    }
    v
}

/// Whether the app should start a scan on its own: never with the hotspot up (the daemon
/// refuses), cheap while connected (the daemon answers from its cache).
pub fn auto_scan_due(d: &Daemon, scan: &ScanView, since_last_s: Option<u64>) -> bool {
    let Some(s) = d.status() else { return false };
    if !s.dongle || s.mode == "ap" || scan.scanning {
        return false;
    }
    match since_last_s {
        None => true,
        // connected: cached results, refresh every minute
        Some(t) if s.running_mode() == Some("station") => t >= 60,
        // idle radio: a real scan; only when stale (the app also scans on menu open)
        Some(t) => t >= 300,
    }
}

/// `WIFI:` payload for the hotspot QR code (escaping per the ZXing Wi-Fi spec).
pub fn wifi_qr_payload(ssid: &str, psk: &str) -> String {
    let esc = |s: &str| {
        s.chars().fold(String::new(), |mut o, c| {
            if matches!(c, '\\' | ';' | ',' | ':' | '"') {
                o.push('\\');
            }
            o.push(c);
            o
        })
    };
    format!("WIFI:T:WPA;S:{};P:{};;", esc(ssid), esc(psk))
}

//! Status JSON -> menu model / icon state. `status_ap.json` and `scan_ap_error.json` are real
//! daemon answers captured on this Mac; the station fixtures follow the same daemon structs.

use rtwmac_menu::client::ClientErr;
use rtwmac_menu::model::{self, Action, Ctx, Daemon, Entry, IconState, ScanView, Security};
use rtwmac_menu::status::{Scan, Status};
use serde_json::Value;

fn fixture(name: &str) -> Value {
    let p = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap()
}

fn daemon(name: &str) -> Daemon {
    Daemon::from_result(Ok(fixture(name)))
}

fn ctx(d: Daemon) -> Ctx {
    Ctx { daemon: d, scan: ScanView::default(), busy: None }
}

fn texts(items: &[Entry]) -> Vec<String> {
    items
        .iter()
        .filter_map(|e| match e {
            Entry::Info(t) => Some(t.clone()),
            Entry::Item { text, .. } | Entry::Check { text, .. } | Entry::Sub { text, .. } => Some(text.clone()),
            Entry::Sep => None,
        })
        .collect()
}

fn find<'a>(items: &'a [Entry], label: &str) -> &'a Entry {
    items
        .iter()
        .find(|e| match e {
            Entry::Item { text, .. } | Entry::Check { text, .. } | Entry::Sub { text, .. } => text == label,
            _ => false,
        })
        .unwrap_or_else(|| panic!("no {label:?} in {:?}", texts(items)))
}

fn enabled(e: &Entry) -> bool {
    match e {
        Entry::Item { enabled, .. } | Entry::Check { enabled, .. } | Entry::Sub { enabled, .. } => *enabled,
        _ => false,
    }
}

fn sub_items(e: &Entry) -> &[Entry] {
    match e {
        Entry::Sub { items, .. } => items,
        _ => panic!("not a submenu"),
    }
}

#[test]
fn real_ap_status_parses() {
    let s = Status::parse(&fixture("status_ap.json"));
    assert_eq!(s.mode, "ap");
    assert!(s.dongle);
    assert_eq!(s.running_mode(), Some("ap"));
    let ap = s.ap.as_ref().unwrap();
    assert_eq!((ap.ssid.as_str(), ap.channel, ap.width_mhz), ("rtwmac", 36, 80));
    assert_eq!(ap.clients[0].hostname.as_deref(), Some("iPhone"));
    assert_eq!(ap.clients[0].ip.as_deref(), Some("192.168.50.100"));
    assert_eq!(s.known[0].ssid, "MyNetwork");
    assert_eq!(s.log.as_deref(), Some("/Library/Logs/rtwmac/rtwmac.log"));
}

#[test]
fn ap_menu() {
    let c = ctx(daemon("status_ap.json"));
    assert_eq!(model::icon_state(&c.daemon), IconState::Hotspot);
    let h = model::header(&c);
    assert_eq!(h[0], "Hotspot \u{201c}rtwmac\u{201d} on");
    assert_eq!(h[1], "Channel 36 @ 80 MHz");
    assert!(h.contains(&"Sharing en0, clients on 192.168.50.0/24".to_string()), "{h:?}");
    assert!(h.contains(&"1 client".to_string()), "{h:?}");
    assert!(h.contains(&"    iPhone  192.168.50.100  \u{2212}75 dBm".to_string()), "{h:?}");

    let m = model::build(&c);
    match find(&m, "Hotspot") {
        Entry::Check { action, checked, enabled, .. } => {
            assert_eq!(*action, Action::HotspotStop);
            assert!(*checked && *enabled);
        }
        e => panic!("{e:?}"),
    }
    assert!(enabled(find(&m, "Show QR Code\u{2026}")));
    assert!(!enabled(find(&m, "Disconnect")));
    // the radio is busy: no scan offered, just a hint
    let nets = sub_items(find(&m, "Networks"));
    assert_eq!(nets, &[Entry::Info("Turn the hotspot off to join a network".into())]);
    let forget = sub_items(find(&m, "Forget Network"));
    assert_eq!(forget[0], Entry::Item { action: Action::Forget("MyNetwork".into()), text: "MyNetwork".into(), enabled: true });
    // the service exists, so priority is offered
    let prio = find(&m, "Priority");
    assert!(enabled(prio));
    let ids: Vec<_> = model::actions(sub_items(prio)).into_iter().map(|(id, _)| id).collect();
    assert_eq!(ids, ["priority:above-wifi", "priority:below-wifi"]);
    assert!(enabled(find(&m, "Open Log")) && enabled(find(&m, "Quit rtwmac Menu")));
    assert_eq!(model::tooltip(&c), "rtwmac: Hotspot \u{201c}rtwmac\u{201d} on");
}

#[test]
fn station_menu_with_scan() {
    let mut c = ctx(daemon("status_station.json"));
    assert_eq!(model::icon_state(&c.daemon), IconState::Connected(3));
    let h = model::header(&c);
    assert_eq!(
        h,
        [
            "Connected to \u{201c}MyNetwork\u{201d}",
            "Channel 149 @ 80 MHz, \u{2212}58 dBm",
            "Rate VHT MCS 9 SGI \u{b7} 433 Mb/s",
            "IP 192.168.1.57",
        ]
    );
    let scan = Scan::parse(&fixture("scan_station.json"));
    assert!(scan.cached);
    c.scan = ScanView { networks: model::networks(&scan), cached_age_s: Some(scan.age_s), done: true, ..Default::default() };
    // deduped by SSID (strongest BSS kept), hidden dropped, strongest first
    let names: Vec<_> = c.scan.networks.iter().map(|n| (n.ssid.as_str(), n.rssi, n.channel)).collect();
    assert_eq!(names, [("MyNetwork", -49, 6), ("Corp", -66, 36), ("Neighbor 5G", -70, 44), ("CoffeeShop", -77, 11)]);
    assert_eq!(c.scan.networks[1].security, Security::Unsupported("802.1X".into()));

    let m = model::build(&c);
    let nets = sub_items(find(&m, "Networks"));
    match &nets[0] {
        Entry::Check { action, text, enabled, checked } => {
            assert_eq!(*action, Action::Connect { ssid: "MyNetwork".into(), open: false });
            assert_eq!(text, "MyNetwork  \u{2014} \u{2212}49 dBm, ch 6  \u{2022} saved");
            assert!(*enabled && *checked);
        }
        e => panic!("{e:?}"),
    }
    match &nets[1] {
        Entry::Check { text, enabled, .. } => {
            assert!(text.starts_with("Corp  (802.1X, unsupported)"), "{text}");
            assert!(!enabled);
        }
        e => panic!("{e:?}"),
    }
    match &nets[3] {
        Entry::Check { action, .. } => assert_eq!(*action, Action::Connect { ssid: "CoffeeShop".into(), open: true }),
        e => panic!("{e:?}"),
    }
    assert!(texts(nets).contains(&"Scan Again (results 42 s old)".to_string()));
    assert!(enabled(find(&m, "Disconnect")));
    match find(&m, "Hotspot") {
        Entry::Check { action, checked, .. } => assert!(*action == Action::HotspotStart && !checked),
        e => panic!("{e:?}"),
    }
    assert!(!enabled(find(&m, "Show QR Code\u{2026}")));
}

#[test]
fn other_states() {
    let c = ctx(daemon("status_connecting.json"));
    assert_eq!(model::icon_state(&c.daemon), IconState::Connecting);
    assert_eq!(model::header(&c), ["Connecting to \u{201c}MyNetwork\u{201d}\u{2026}"]);

    let c = ctx(daemon("status_off.json"));
    assert_eq!(model::icon_state(&c.daemon), IconState::Off);
    assert_eq!(model::header(&c), ["Wi-Fi off"]);
    assert!(!enabled(find(&model::build(&c), "Disconnect")));
    assert_eq!(texts(sub_items(find(&model::build(&c), "Networks")))[0], "Not scanned yet");

    let c = ctx(daemon("status_no_dongle.json"));
    assert_eq!(model::icon_state(&c.daemon), IconState::NoDongle);
    assert_eq!(model::header(&c), ["No Wi-Fi dongle (plug in the RTL8811AU)"]);
    let m = model::build(&c);
    assert!(!enabled(find(&m, "Networks")) && !enabled(find(&m, "Hotspot")));

    let c = ctx(Daemon::from_result(Err(ClientErr::NotRunning)));
    assert_eq!(model::icon_state(&c.daemon), IconState::DaemonDown);
    let m = model::build(&c);
    assert_eq!(texts(&m), ["rtwmac daemon not running", "Install it with scripts/install.sh", "Open Log", "Quit rtwmac Menu"]);

    let c = ctx(Daemon::from_result(Err(ClientErr::PermissionDenied)));
    assert_eq!(model::icon_state(&c.daemon), IconState::DaemonDown);
    assert_eq!(model::header(&c)[0], "No access to the rtwmac daemon");
}

#[test]
fn busy_line_and_errors() {
    let mut v = fixture("status_off.json");
    v["mode"] = "station".into();
    v["phase"] = "retrying in 8 s".into();
    v["last_error"] = "4-way handshake timed out".into();
    let mut c = ctx(Daemon::from_result(Ok(v)));
    c.busy = Some("Joining \u{201c}X\u{201d}\u{2026}".into());
    assert_eq!(model::icon_state(&c.daemon), IconState::Connecting);
    assert_eq!(model::header(&c), ["Joining \u{201c}X\u{201d}\u{2026}", "Retrying in 8 s", "Error: 4-way handshake timed out"]);
}

#[test]
fn scan_error_from_real_daemon() {
    let v = fixture("scan_ap_error.json");
    assert_eq!(v["ok"], false);
    let mut c = ctx(daemon("status_off.json"));
    c.scan = ScanView { error: Some(v["error"].as_str().unwrap().into()), done: true, ..Default::default() };
    let t = texts(sub_items(find(&model::build(&c), "Networks")));
    assert_eq!(t[0], "No networks found");
    assert!(t[1].starts_with("the AP is running; scanning needs the radio"), "{t:?}");
}

#[test]
fn shape_is_stable_across_live_counters() {
    // RSSI / rate changes must update in place, not rebuild the menu
    let a = model::build(&ctx(daemon("status_station.json")));
    let mut v = fixture("status_station.json");
    v["station"]["rssi_dbm"] = (-75).into();
    v["station"]["tx_rate"] = "Vht1ss(3)".into();
    let b = model::build(&ctx(Daemon::from_result(Ok(v))));
    assert_ne!(a, b);
    assert_eq!(model::shape(&a), model::shape(&b));
    // mode change: different shape
    let c = model::build(&ctx(daemon("status_ap.json")));
    assert_ne!(model::shape(&a), model::shape(&c));
}

#[test]
fn bars_and_rates() {
    assert_eq!((model::bars(-40), model::bars(-60), model::bars(-61), model::bars(-72), model::bars(-73), model::bars(-95)), (3, 3, 2, 2, 1, 1));
    assert_eq!(model::pretty_rate("Vht1ss(2) 80 MHz", None), "VHT MCS 2 \u{b7} 87 Mb/s");
    assert_eq!(model::pretty_rate("Vht1ss(9) SGI", Some(20)), "VHT MCS 9 SGI");
    assert_eq!(model::pretty_rate("Mcs(7)", Some(20)), "HT MCS 7 \u{b7} 65 Mb/s");
    assert_eq!(model::pretty_rate("Ofdm54", Some(20)), "54 Mb/s");
    assert_eq!(model::pretty_rate("Cck5_5", None), "5.5 Mb/s");
    assert_eq!(model::pretty_rate("Auto", None), "Auto");
}

#[test]
fn auto_scan_policy() {
    let ap = daemon("status_ap.json");
    let sta = daemon("status_station.json");
    let off = daemon("status_off.json");
    let idle = ScanView::default();
    assert!(!model::auto_scan_due(&ap, &idle, None));
    assert!(model::auto_scan_due(&sta, &idle, None));
    assert!(!model::auto_scan_due(&sta, &idle, Some(30)));
    assert!(model::auto_scan_due(&sta, &idle, Some(60)));
    assert!(!model::auto_scan_due(&off, &idle, Some(120)));
    assert!(model::auto_scan_due(&off, &idle, Some(300)));
    let busy = ScanView { scanning: true, ..Default::default() };
    assert!(!model::auto_scan_due(&sta, &busy, None));
    assert!(!model::auto_scan_due(&Daemon::Down, &idle, None));
}

#[test]
fn qr_payload_escapes() {
    assert_eq!(model::wifi_qr_payload("rtwmac", "abcDEF234567"), "WIFI:T:WPA;S:rtwmac;P:abcDEF234567;;");
    assert_eq!(model::wifi_qr_payload("a;b,c", r#"p:q"\"#), r#"WIFI:T:WPA;S:a\;b\,c;P:p\:q\"\\;;"#);
}

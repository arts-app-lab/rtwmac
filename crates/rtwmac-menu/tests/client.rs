//! Socket client against a mock daemon speaking the same line-delimited JSON protocol.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rtwmac_menu::client::{self, Client, ClientErr, Connect};
use serde_json::{Value, json};

struct Mock {
    path: PathBuf,
    seen: Arc<Mutex<Vec<Value>>>,
}

impl Drop for Mock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Serve `handler` on a fresh socket; records every request.
fn mock(name: &str, handler: impl Fn(&Value) -> Option<Value> + Send + Sync + 'static) -> Mock {
    let path = std::env::temp_dir().join(format!("rtwmac-menu-{name}-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let l = UnixListener::bind(&path).unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (seen2, h) = (seen.clone(), Arc::new(handler));
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(s) = s else { continue };
            let (seen, h) = (seen2.clone(), h.clone());
            std::thread::spawn(move || {
                let mut w = s.try_clone().unwrap();
                let mut r = BufReader::new(s);
                let mut line = String::new();
                while r.read_line(&mut line).unwrap_or(0) > 0 {
                    let req: Value = serde_json::from_str(line.trim()).unwrap();
                    seen.lock().unwrap().push(req.clone());
                    match h(&req) {
                        Some(resp) => {
                            let mut out = serde_json::to_vec(&resp).unwrap();
                            out.push(b'\n');
                            w.write_all(&out).unwrap();
                        }
                        // simulate a wedged daemon
                        None => std::thread::sleep(Duration::from_secs(30)),
                    }
                    line.clear();
                }
            });
        }
    });
    Mock { path, seen }
}

fn real_status() -> Value {
    let p = format!("{}/tests/fixtures/status_ap.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

#[test]
fn status_roundtrip() {
    let m = mock("status", |req| (req["cmd"] == "status").then(real_status));
    let c = Client::new(&m.path);
    let v = c.status().unwrap();
    assert_eq!(v["ap"]["ssid"], "rtwmac");
    assert_eq!(m.seen.lock().unwrap()[0], json!({"cmd": "status"}));
}

#[test]
fn not_running() {
    let c = Client::new(std::env::temp_dir().join("rtwmac-menu-nonexistent.sock"));
    assert_eq!(c.status(), Err(ClientErr::NotRunning));
    // stale socket file, nobody listening
    let p = std::env::temp_dir().join(format!("rtwmac-menu-stale-{}.sock", std::process::id()));
    drop(UnixListener::bind(&p).unwrap());
    assert_eq!(Client::new(&p).status(), Err(ClientErr::NotRunning));
    let _ = std::fs::remove_file(&p);
}

#[test]
fn ok_false_is_an_error() {
    let m = mock("err", |_| Some(json!({"ok": false, "error": "the AP is running; scanning needs the radio (rtwmac ap stop first)"})));
    let e = Client::new(&m.path).scan().unwrap_err();
    assert_eq!(e, ClientErr::Other("the AP is running; scanning needs the radio (rtwmac ap stop first)".into()));
}

#[test]
fn connect_asks_for_psk_then_sends_it() {
    let m = mock("connect", |req| {
        Some(if req.get("psk").is_some() {
            json!({"ok": true, "ssid": req["ssid"], "saved": true, "psk_stored": true})
        } else {
            json!({"ok": false, "need_psk": true, "error": "no passphrase stored for \"Home\""})
        })
    });
    let c = Client::new(&m.path);
    assert_eq!(c.connect("Home", None, false), Ok(Connect::NeedPsk));
    assert_eq!(c.connect("Home", Some("hunter2hunter2"), false), Ok(Connect::Started));
    let seen = m.seen.lock().unwrap();
    assert_eq!(seen[0], json!({"cmd": "connect", "ssid": "Home", "save": true}));
    assert_eq!(seen[1], json!({"cmd": "connect", "ssid": "Home", "save": true, "psk": "hunter2hunter2"}));
    assert_eq!(client::connect_request("Cafe", None, true), json!({"cmd": "connect", "ssid": "Cafe", "save": true, "open": true}));
}

#[test]
fn every_command_on_the_wire() {
    let m = mock("cmds", |req| {
        Some(match req["cmd"].as_str() {
            Some("ap_start") => json!({"ok": true, "ssid": "rtwmac", "psk": "abcDEF234567", "channel": 36, "width": 80}),
            Some("ap_info") => json!({"ok": false, "error": "unknown command \"ap_info\""}),
            _ => json!({"ok": true}),
        })
    });
    let c = Client::new(&m.path);
    assert_eq!(c.ap_start().unwrap(), ("rtwmac".to_string(), "abcDEF234567".to_string()));
    c.ap_stop().unwrap();
    c.disconnect().unwrap();
    c.forget("MyNetwork").unwrap();
    c.priority("above-wifi").unwrap();
    c.priority("below-wifi").unwrap();
    // today's daemon has no ap_info: the client degrades to None
    assert_eq!(c.ap_info(), None);
    let seen = m.seen.lock().unwrap();
    assert_eq!(
        *seen,
        [
            json!({"cmd": "ap_start"}),
            json!({"cmd": "ap_stop"}),
            json!({"cmd": "disconnect"}),
            json!({"cmd": "forget", "ssid": "MyNetwork"}),
            json!({"cmd": "priority", "where": "above-wifi"}),
            json!({"cmd": "priority", "where": "below-wifi"}),
            json!({"cmd": "ap_info"}),
        ]
    );
}

#[test]
fn wedged_daemon_times_out() {
    let m = mock("wedged", |_| None);
    let t = Instant::now();
    let r = client::request(&m.path, &json!({"cmd": "status"}), Duration::from_millis(300));
    assert!(matches!(r, Err(ClientErr::Other(ref e)) if e.contains("did not answer")), "{r:?}");
    assert!(t.elapsed() < Duration::from_secs(3));
}

#[test]
fn psk_rules() {
    assert!(!client::valid_psk("short"));
    assert!(client::valid_psk("12345678"));
    assert!(client::valid_psk(&"x".repeat(63)));
    assert!(!client::valid_psk(&"x".repeat(64)));
    assert!(client::valid_psk(&"a".repeat(64)));
}

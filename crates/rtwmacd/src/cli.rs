//! Command line: client commands that talk to the daemon over the control socket, plus the
//! foreground commands (`rtwmac run ...`) and the daemon itself.

use std::io::{BufRead, Write};
use std::path::PathBuf;

use serde_json::{Value, json};

use super::ctl::{self, ClientErr};
use super::{Res, ap, perf, repeater, service};

const USAGE: &str = "\
usage: rtwmac <command>

Service (talks to the rtwmac daemon; no sudo needed for admin users):
  rtwmac status [--json]                  mode, link, channel, rate, IP, counters / AP clients + leases
  rtwmac scan [--json]                    nearby networks (direct scan if no daemon is running)
  rtwmac connect SSID [--save] [--open] [--priority N]
                                          join a network; asks for the passphrase if none is stored,
                                          --save keeps it (keychain + known networks)
  rtwmac disconnect                       turn the radio off (mode = off)
  rtwmac forget SSID                      remove a known network and its passphrase
  rtwmac ap start [--ssid S] [--channel C] [--width 20|40|80] [--uplink IF] [--new-passphrase] [--qr]
  rtwmac ap stop
  rtwmac repeater start [--ssid S] [--uplink-ssid U] [--new-passphrase] [--qr]
                                          hotspot S on the dongle while it stays on the known network U
                                          (default: best known network in range), same channel, NAT via feth60
  rtwmac repeater stop
  rtwmac log [-f] [-n LINES]              daemon log (/Library/Logs/rtwmac/rtwmac.log)

Foreground (own the dongle directly; sudo for networking):
  rtwmac run scan
  rtwmac run connect SSID [--psk-file FILE] [--open] [--no-net] [--no-amsdu]
  rtwmac run ap --ssid NAME [--psk-file FILE | --open] [--channel 36] [--width 20|40|80] [--uplink en0] [--no-net] [--sw-beacon] [--no-amsdu]
  rtwmac run repeater --ssid NAME --psk-file FILE --uplink-ssid HOME [--uplink-psk-file FILE2 | --uplink-open] [--no-net]
  rtwmac perf [--server 192.168.50.1] [--secs 10] [--up|--down|--both]   (client for `run ap --no-net`)

Daemon (launchd runs this as root):
  rtwmac daemon [--config FILE] [--socket PATH] [--log FILE] [--keychain FILE] [--no-net]

Global: --socket PATH (or $RTWMAC_SOCK) selects the control socket, $RTWMAC_LOG the log file.";

pub fn dispatch(args: &[String]) -> Res<()> {
    // global --socket PATH before the command
    let (sock, args) = match args {
        [flag, p, rest @ ..] if flag == "--socket" => (ctl::socket_path(Some(p)), rest),
        _ => (ctl::socket_path(None), args),
    };
    let cmd = args.first().map(String::as_str);
    let rest = if args.is_empty() { &[][..] } else { &args[1..] };
    let c = Client { sock };
    match cmd {
        Some("run") => match rest.first().map(String::as_str) {
            Some("scan") => super::scan(),
            Some("connect") => super::connect(&rest[1..]),
            Some("ap") => ap::run(&rest[1..]),
            Some("repeater") => repeater::run(&rest[1..]),
            Some("supervised") => super::session::cli(&rest[1..]),
            _ => usage(),
        },
        Some("daemon") => service::run(rest),
        // used by scripts/uninstall.sh --purge (root)
        Some("remove-service") => super::netsvc::remove(),
        Some("perf") => perf::client(rest),
        Some("status") => c.status(has(rest, "--json")),
        Some("scan") => c.scan(has(rest, "--json")),
        Some("connect") if rest.iter().any(|a| ["--psk-file", "--no-net", "--no-amsdu"].contains(&a.as_str())) => {
            eprintln!("note: foreground mode is now `rtwmac run connect ...`");
            super::connect(rest)
        }
        Some("connect") => c.connect(rest),
        Some("priority") => {
            let w = rest.first().ok_or("usage: rtwmac priority first|last|above-wifi|below-wifi")?;
            c.simple(json!({"cmd": "priority", "where": w}), &format!("\"rtwmac Wi-Fi\" moved {w} in the network service order"))
        }
        Some("disconnect") => c.simple(json!({"cmd": "disconnect"}), "radio off (mode off)"),
        Some("forget") => {
            let ssid = rest.first().ok_or("forget needs an SSID")?;
            c.simple(json!({"cmd": "forget", "ssid": ssid}), &format!("forgot {ssid:?}"))
        }
        Some("ap") => match rest.first().map(String::as_str) {
            Some("start") => c.ap_start(&rest[1..]),
            Some("stop") => c.simple(json!({"cmd": "ap_stop"}), "AP stopped"),
            Some(a) if a.starts_with("--") => {
                eprintln!("note: foreground mode is now `rtwmac run ap ...`");
                ap::run(rest)
            }
            _ => usage(),
        },
        Some("repeater") => match rest.first().map(String::as_str) {
            Some("start") => c.repeater_start(&rest[1..]),
            Some("stop") => c.simple(json!({"cmd": "repeater_stop"}), "repeater stopped"),
            _ => usage(),
        },
        Some("log") => log_cmd(rest),
        Some("help" | "--help" | "-h") => {
            println!("{USAGE}");
            Ok(())
        }
        _ => usage(),
    }
}

fn usage() -> Res<()> {
    eprintln!("{USAGE}");
    std::process::exit(2);
}

fn has(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

struct Client {
    sock: PathBuf,
}

const NOT_RUNNING: &str = "the rtwmac daemon is not running (install: scripts/install.sh; foreground: rtwmac run ...)";

impl Client {
    fn call(&self, req: Value) -> Result<Value, ClientErr> {
        ctl::request(&self.sock, &req)
    }

    /// Call and turn `ok:false` / unreachable into errors.
    fn call_ok(&self, req: Value) -> Res<Value> {
        match self.call(req) {
            Ok(v) if v["ok"] == json!(true) => Ok(v),
            Ok(v) => Err(v["error"].as_str().unwrap_or("request failed").to_string().into()),
            Err(ClientErr::NotRunning) => Err(NOT_RUNNING.into()),
            Err(ClientErr::Other(e)) => Err(e.into()),
        }
    }

    fn simple(&self, req: Value, done: &str) -> Res<()> {
        self.call_ok(req)?;
        println!("{done}");
        Ok(())
    }

    fn status(&self, as_json: bool) -> Res<()> {
        let v = self.call_ok(json!({"cmd": "status"}))?;
        if as_json {
            println!("{}", serde_json::to_string_pretty(&v)?);
            return Ok(());
        }
        print!("{}", format_status(&v));
        Ok(())
    }

    fn scan(&self, as_json: bool) -> Res<()> {
        let v = match self.call(json!({"cmd": "scan"})) {
            Ok(v) if v["ok"] == json!(true) => v,
            Ok(v) => return Err(v["error"].as_str().unwrap_or("scan failed").to_string().into()),
            Err(ClientErr::NotRunning) => {
                // no daemon: the radio is free, scan directly
                let bss = service::scan_bss()?;
                let v = json!({"networks": service::scan_entries(&bss), "cached": false});
                return print_scan(&v, as_json);
            }
            Err(ClientErr::Other(e)) => return Err(e.into()),
        };
        print_scan(&v, as_json)
    }

    fn connect(&self, args: &[String]) -> Res<()> {
        let ssid = args.first().ok_or("connect needs an SSID")?.clone();
        let (mut save, mut open, mut priority) = (false, false, None);
        let mut i = 1;
        while i < args.len() {
            match args[i].as_str() {
                "--save" => save = true,
                "--open" => open = true,
                "--priority" => {
                    i += 1;
                    priority = Some(args.get(i).ok_or("--priority needs a number")?.parse::<i64>()?);
                }
                a => return Err(format!("unknown option {a}").into()),
            }
            i += 1;
        }
        let mut req = json!({"cmd": "connect", "ssid": ssid, "save": save});
        if open {
            req["open"] = json!(true);
        }
        if let Some(p) = priority {
            req["priority"] = json!(p);
        }
        let mut v = match self.call(req.clone()) {
            Ok(v) => v,
            Err(ClientErr::NotRunning) => return Err(NOT_RUNNING.into()),
            Err(ClientErr::Other(e)) => return Err(e.into()),
        };
        if v["need_psk"] == json!(true) {
            let psk = read_passphrase(&format!("Wi-Fi passphrase for {ssid:?}: "))?;
            req["psk"] = json!(psk);
            v = self.call(req).map_err(|e| match e {
                ClientErr::NotRunning => NOT_RUNNING.to_string(),
                ClientErr::Other(e) => e,
            })?;
        }
        if v["ok"] != json!(true) {
            return Err(v["error"].as_str().unwrap_or("connect failed").to_string().into());
        }
        println!(
            "connecting to {ssid:?}{} (rtwmac status / rtwmac log -f to follow)",
            if save { ", saved" } else { "" }
        );
        Ok(())
    }

    fn ap_start(&self, args: &[String]) -> Res<()> {
        let mut req = json!({"cmd": "ap_start"});
        let mut qr = false;
        let mut i = 0;
        while i < args.len() {
            let val = |i: &mut usize| -> Res<String> {
                *i += 1;
                args.get(*i).cloned().ok_or_else(|| format!("{} needs a value", args[*i - 1]).into())
            };
            match args[i].as_str() {
                "--ssid" => req["ssid"] = json!(val(&mut i)?),
                "--channel" => req["channel"] = json!(val(&mut i)?.parse::<u8>()?),
                "--width" => req["width"] = json!(val(&mut i)?.parse::<u32>()?),
                "--uplink" => req["uplink"] = json!(val(&mut i)?),
                "--new-passphrase" => req["new_psk"] = json!(true),
                "--qr" => qr = true,
                a => return Err(format!("unknown option {a}").into()),
            }
            i += 1;
        }
        let v = self.call_ok(req)?;
        let ssid = v["ssid"].as_str().unwrap_or_default();
        let psk = v["psk"].as_str().unwrap_or_default();
        println!();
        println!("  Wi-Fi network : {ssid}");
        println!("  Passphrase    : {psk}");
        println!(
            "  Channel       : {} @ {} MHz, clients get 192.168.50.100-200{}",
            v["channel"],
            v["width"],
            if v["no_net"] == json!(true) { String::new() } else { format!(", NAT out of {}", v["uplink"].as_str().unwrap_or("?")) }
        );
        if qr {
            print_qr(ssid, psk);
        }
        println!();
        println!("AP starting (rtwmac status shows clients, rtwmac log -f follows the log)");
        Ok(())
    }
}

impl Client {
    fn repeater_start(&self, args: &[String]) -> Res<()> {
        let mut req = json!({"cmd": "repeater_start"});
        let mut qr = false;
        let mut i = 0;
        while i < args.len() {
            let val = |i: &mut usize| -> Res<String> {
                *i += 1;
                args.get(*i).cloned().ok_or_else(|| format!("{} needs a value", args[*i - 1]).into())
            };
            match args[i].as_str() {
                "--ssid" => req["ssid"] = json!(val(&mut i)?),
                "--uplink-ssid" => req["uplink_ssid"] = json!(val(&mut i)?),
                "--new-passphrase" => req["new_psk"] = json!(true),
                "--qr" => qr = true,
                a => return Err(format!("unknown option {a}").into()),
            }
            i += 1;
        }
        let v = self.call_ok(req)?;
        let ssid = v["ssid"].as_str().unwrap_or_default();
        let psk = v["psk"].as_str().unwrap_or_default();
        println!();
        println!("  Wi-Fi network : {ssid}");
        println!("  Passphrase    : {psk}");
        println!(
            "  Uplink        : {} (the hotspot uses its channel), clients get 192.168.50.100-200{}",
            v["uplink_ssid"].as_str().unwrap_or("best known network in range"),
            if v["no_net"] == json!(true) { String::new() } else { format!(", NAT out of {}", v["uplink_if"].as_str().unwrap_or("feth60")) }
        );
        if qr {
            print_qr(ssid, psk);
        }
        println!();
        println!("repeater starting: the hotspot comes up once the uplink is associated (rtwmac status, rtwmac log -f)");
        Ok(())
    }
}

fn print_qr(ssid: &str, psk: &str) {
    let esc = |s: &str| s.chars().fold(String::new(), |mut o, c| {
        if matches!(c, '\\' | ';' | ',' | ':' | '"') {
            o.push('\\');
        }
        o.push(c);
        o
    });
    let payload = format!("WIFI:T:WPA;S:{};P:{};;", esc(ssid), esc(psk));
    let bin = ["/opt/homebrew/bin/qrencode", "/usr/local/bin/qrencode"].into_iter().find(|p| std::path::Path::new(p).exists()).unwrap_or("qrencode");
    match std::process::Command::new(bin).args(["-t", "ansiutf8", &payload]).status() {
        Ok(s) if s.success() => println!("  (scan with the iPhone camera to join)"),
        _ => println!("  (brew install qrencode for a QR code)"),
    }
}

fn print_scan(v: &Value, as_json: bool) -> Res<()> {
    if as_json {
        println!("{}", serde_json::to_string_pretty(v)?);
        return Ok(());
    }
    if v["cached"] == json!(true) {
        eprintln!("(connected: results from the scan {} s ago)", v["age_s"]);
    }
    println!("{:<17}  {:>3}  {:>4}  {:<18}  SSID", "BSSID", "CH", "RSSI", "SECURITY");
    for b in v["networks"].as_array().into_iter().flatten() {
        println!(
            "{}  {:>3}  {:>4}  {:<18}  {}",
            b["bssid"].as_str().unwrap_or_default(),
            b["channel"],
            b["rssi"],
            b["security"].as_str().unwrap_or_default(),
            b["ssid"].as_str().unwrap_or_default()
        );
    }
    Ok(())
}

fn opt<'a>(v: &'a Value, k: &str) -> Option<&'a Value> {
    v.get(k).filter(|x| !x.is_null())
}

fn s(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "-".into(),
        o => o.to_string(),
    }
}

pub fn format_status(v: &Value) -> String {
    let mut o = String::new();
    let mut line = |k: &str, val: String| o.push_str(&format!("{k:<11} {val}\n"));
    line("mode", s(&v["mode"]));
    line("state", s(&v["phase"]));
    line("dongle", if v["dongle"] == json!(true) { "present".into() } else { "not found".into() });
    if let Some(e) = opt(v, "last_error") {
        line("last error", s(e));
    }
    if let Some(st) = opt(v, "station") {
        line("network", format!("{} ({})", s(&st["ssid"]), s(&st["state"])));
        if st["link_up"] == json!(true) {
            line(
                "bss",
                format!("{} ch {} @ {} MHz, {} dBm", s(&st["bssid"]), s(&st["channel"]), s(&st["width_mhz"]), s(&st["rssi_dbm"])),
            );
            line("tx rate", s(&st["tx_rate"]));
            line("link up", format!("{} s", s(&st["link_up_s"])));
        }
        line("interface", format!("{}  ip {}", s(&st["iface"]), s(&st["ip"])));
        line(
            "counters",
            format!(
                "eth in {} out {} | usb rx {} tx {} err {}",
                st["eth_in"], st["eth_out"], st["usb_rx_frames"], st["usb_tx_frames"], st["usb_errors"]
            ),
        );
    }
    if let Some(sv) = opt(v, "service") {
        let list = |k: &str| sv[k].as_array().map(|a| a.iter().map(s).collect::<Vec<_>>().join(", ")).filter(|x| !x.is_empty()).unwrap_or("-".into());
        line(
            "service",
            format!(
            "{:?} on {}, link {}{}",
            s(&sv["name"]),
            s(&sv["iface"]),
            match sv["link_active"].as_bool() { Some(true) => "active", Some(false) => "inactive", None => "-" },
            if sv["primary_v4"] == json!(true) { ", primary (default route)" } else { "" }
        ));
        line("ip", format!("{} via {} | IPv6 {} | DNS {}", list("ipv4"), s(&sv["router"]), list("ipv6"), list("dns")));
    }
    if let Some(a) = opt(v, "ap") {
        line("ap", format!("{} ch {} @ {} MHz, bssid {}", s(&a["ssid"]), a["channel"], a["width_mhz"], s(&a["bssid"])));
        if let Some(i) = opt(a, "iface") {
            line("interface", format!("{} 192.168.50.1/24, NAT out of {}", s(i), s(&a["uplink"])));
        }
        line(
            "counters",
            format!(
                "to-host {} from-host {} | usb rx {} tx {} err {}",
                a["to_host"], a["from_host"], a["usb_rx_frames"], a["usb_tx_frames"], a["usb_errors"]
            ),
        );
        let clients = a["clients"].as_array().cloned().unwrap_or_default();
        line("clients", clients.len().to_string());
        for c in &clients {
            o.push_str(&format!(
                "  {} aid {}{}{} {} dBm, tx {}, ip {}{}\n",
                s(&c["mac"]),
                c["aid"],
                if c["joined"] == json!(true) { "" } else { " (associating)" },
                if c["power_save"] == json!(true) { " PS" } else { "" },
                c["rssi_dbm"],
                s(&c["tx_rate"]),
                s(&c["ip"]),
                opt(c, "hostname").map(|h| format!(" ({})", s(h))).unwrap_or_default()
            ));
        }
        let leases = a["leases"].as_array().cloned().unwrap_or_default();
        o.push_str(&format!("{:<11} {}\n", "leases", leases.len()));
        for l in &leases {
            o.push_str(&format!(
                "  {} -> {}{}, expires in {} min\n",
                s(&l["mac"]),
                s(&l["ip"]),
                opt(l, "hostname").map(|h| format!(" ({})", s(h))).unwrap_or_default(),
                l["expires_in_s"].as_u64().unwrap_or(0) / 60
            ));
        }
    }
    let known = v["known"].as_array().cloned().unwrap_or_default();
    if !known.is_empty() {
        let names: Vec<String> = known
            .iter()
            .map(|n| format!("{} (prio {}{})", s(&n["ssid"]), n["priority"], if n["open"] == json!(true) { ", open" } else { "" }))
            .collect();
        o.push_str(&format!("{:<11} {}\n", "known", names.join(", ")));
    }
    o
}

/// Passphrase from $RTWMAC_PSK, else the terminal with echo off, else a line of stdin.
fn read_passphrase(prompt: &str) -> Res<String> {
    if let Ok(p) = std::env::var("RTWMAC_PSK") {
        return Ok(p);
    }
    let p = match tty_read_noecho(prompt) {
        Some(r) => r?,
        None => {
            let mut l = String::new();
            std::io::stdin().lock().read_line(&mut l)?;
            l
        }
    };
    let p = p.trim_end_matches(['\r', '\n']).to_string();
    if p.is_empty() {
        return Err("no passphrase given".into());
    }
    Ok(p)
}

static mut SAVED_TERMIOS: Option<(libc::c_int, libc::termios)> = None;

extern "C" fn restore_tty_and_exit(_: libc::c_int) {
    unsafe {
        if let Some((fd, t)) = *(&raw const SAVED_TERMIOS) {
            libc::tcsetattr(fd, libc::TCSANOW, &t);
        }
        libc::write(2, b"\n".as_ptr().cast(), 1);
        libc::_exit(130);
    }
}

/// None when there is no controlling terminal.
fn tty_read_noecho(prompt: &str) -> Option<Res<String>> {
    use std::os::fd::AsRawFd;
    let tty = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty").ok()?;
    let fd = tty.as_raw_fd();
    Some((|| -> Res<String> {
        let mut t: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &mut t) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let orig = t;
        unsafe {
            SAVED_TERMIOS = Some((fd, orig));
            libc::signal(libc::SIGINT, restore_tty_and_exit as extern "C" fn(libc::c_int) as libc::sighandler_t);
        }
        t.c_lflag &= !(libc::ECHO | libc::ECHONL);
        t.c_lflag |= libc::ICANON;
        (&tty).write_all(prompt.as_bytes())?;
        unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &t) };
        let mut line = String::new();
        let r = std::io::BufReader::new(&tty).read_line(&mut line);
        unsafe {
            libc::tcsetattr(fd, libc::TCSAFLUSH, &orig);
            libc::signal(libc::SIGINT, libc::SIG_DFL);
            SAVED_TERMIOS = None;
        }
        let _ = (&tty).write_all(b"\n");
        r?;
        Ok(line)
    })())
}

fn log_cmd(args: &[String]) -> Res<()> {
    use std::os::unix::process::CommandExt;
    let path = std::env::var("RTWMAC_LOG").unwrap_or_else(|_| service::DEFAULT_LOG.into());
    let mut follow = false;
    let mut lines = "50".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-f" | "--follow" => follow = true,
            "-n" => {
                i += 1;
                lines = args.get(i).ok_or("-n needs a number")?.clone();
            }
            a => return Err(format!("unknown option {a}").into()),
        }
        i += 1;
    }
    let mut cmd = std::process::Command::new("/usr/bin/tail");
    cmd.args(["-n", &lines]);
    if follow {
        cmd.arg("-F");
    }
    cmd.arg(&path);
    Err(format!("tail: {}", cmd.exec()).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_text() {
        let v = json!({
            "mode": "ap", "phase": "ap: running \"lab\"", "dongle": true, "last_error": null,
            "ap": {"ssid": "lab", "channel": 36, "width_mhz": 80, "bssid": "00:e0:4c:00:00:01", "iface": "feth0", "uplink": "en0",
                   "to_host": 5, "from_host": 7, "usb_rx_frames": 1, "usb_tx_frames": 2, "usb_errors": 0,
                   "clients": [{"mac": "aa:bb:cc:dd:ee:ff", "aid": 1, "joined": true, "power_save": false, "rssi_dbm": -40,
                                "tx_rate": "VhtMcs9 80 MHz", "ip": "192.168.50.100", "hostname": "phone"}],
                   "leases": [{"mac": "aa:bb:cc:dd:ee:ff", "ip": "192.168.50.100", "hostname": "phone", "expires_in_s": 3600}]},
            "known": [{"ssid": "Home", "priority": 3}]
        });
        let t = format_status(&v);
        assert!(t.contains("lab ch 36 @ 80 MHz"), "{t}");
        assert!(t.contains("aa:bb:cc:dd:ee:ff aid 1 -40 dBm, tx VhtMcs9 80 MHz, ip 192.168.50.100 (phone)"), "{t}");
        assert!(t.contains("expires in 60 min"), "{t}");
        assert!(t.contains("Home (prio 3)"), "{t}");
        assert!(!t.contains("last error"), "{t}");
    }
}

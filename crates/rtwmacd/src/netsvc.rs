//! Station mode's persistent macOS network service ("rtwmac Wi-Fi" on feth60, see
//! feth_net::service). Created once per process before the first station interface and
//! kept for the process lifetime (the daemon's, or `rtwmac run connect`'s); macOS's
//! IPConfiguration runs DHCP + IPv6 on it, so the station never calls `enable_dhcp`.
//! When nothing runs, the service shows "Not Connected" like an unplugged adapter.
//! It is only deleted by `scripts/uninstall.sh --purge` (`rtwmac remove-service`).

use std::sync::Mutex;

use feth_net::{DEFAULT_SERVICE_NAME, NetService, Rank, SERVICE_UNIT, ServiceStatus};

use super::{Res, log};

static SVC: Mutex<Option<NetService>> = Mutex::new(None);

pub fn bsd_name() -> String {
    format!("feth{SERVICE_UNIT}")
}

/// Make sure the service exists (idempotent; needs root the first time).
pub fn ensure() -> Res<()> {
    let mut g = SVC.lock().unwrap();
    if g.is_none() {
        let s = NetService::ensure(DEFAULT_SERVICE_NAME, &bsd_name()).map_err(|e| format!("network service: {e}"))?;
        log(&format!("network service {:?} ({}) on {}", s.name(), s.id(), s.bsd_name()));
        *g = Some(s);
    }
    Ok(())
}

/// Link up: normal rank; link down: never primary (instant failover). Errors are logged.
pub fn link(up: bool) {
    if let Some(s) = SVC.lock().unwrap().as_mut() {
        if let Err(e) = s.set_rank(if up { Rank::Default } else { Rank::Never }) {
            log(&format!("network service rank: {e}"));
        }
    }
}

/// Live state (address, router, DNS, primary) if the service is in use.
pub fn status() -> Option<ServiceStatus> {
    SVC.lock().unwrap().as_ref().and_then(|s| s.status().ok())
}

pub fn name() -> Option<String> {
    SVC.lock().unwrap().as_ref().map(|s| s.name().to_string())
}

/// Delete the service from the network preferences (uninstall --purge). Root.
pub fn remove() -> Res<()> {
    *SVC.lock().unwrap() = None;
    let found = NetService::remove_device(&bsd_name()).map_err(|e| format!("network service: {e}"))?;
    println!("{}", if found { format!("removed the network service on {}", bsd_name()) } else { "no rtwmac network service".into() });
    Ok(())
}

/// Move "rtwmac Wi-Fi" in the macOS service order (System Settings can't show feth services,
/// so this is the way to make it primary or a fallback). Root (the daemon runs it).
/// `where_`: first | last | above-wifi | below-wifi.
pub fn move_to(where_: &str) -> Res<String> {
    ensure()?;
    let wifi = wifi_device();
    let pos = match where_ {
        "first" => feth_net::Position::First,
        "last" => feth_net::Position::Last,
        "above-wifi" => feth_net::Position::BeforeDevice(wifi.clone()),
        "below-wifi" => feth_net::Position::AfterDevice(wifi.clone()),
        w => return Err(format!("unknown position {w:?} (first | last | above-wifi | below-wifi)").into()),
    };
    let g = SVC.lock().unwrap();
    let s = g.as_ref().ok_or("network service missing")?;
    s.move_to(pos).map_err(|e| format!("network service order: {e}"))?;
    let msg = format!("{:?} moved {where_} (built-in Wi-Fi is {wifi})", s.name());
    log(&msg);
    Ok(msg)
}

/// BSD name of the built-in Wi-Fi port (normally en0).
fn wifi_device() -> String {
    let out = std::process::Command::new("/usr/sbin/networksetup").arg("-listallhardwareports").output();
    if let Ok(o) = out {
        let text = String::from_utf8_lossy(&o.stdout);
        let mut lines = text.lines();
        while let Some(l) = lines.next() {
            if l.trim() == "Hardware Port: Wi-Fi" {
                if let Some(d) = lines.next().and_then(|d| d.strip_prefix("Device: ")) {
                    return d.trim().to_string();
                }
            }
        }
    }
    "en0".into()
}

/// Where "rtwmac Wi-Fi" sits relative to the built-in Wi-Fi service in the saved order:
/// "above-wifi" | "below-wifi" (None if either is missing from the order).
pub fn order_position() -> Option<&'static str> {
    let list = NetService::list().ok()?;
    let wifi = wifi_device();
    let ours = list.iter().find(|s| s.bsd_name.as_deref() == Some(&bsd_name()))?.order?;
    let theirs = list.iter().find(|s| s.bsd_name.as_deref() == Some(wifi.as_str()))?.order?;
    Some(if ours < theirs { "above-wifi" } else { "below-wifi" })
}

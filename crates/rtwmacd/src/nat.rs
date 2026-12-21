//! Host-side routing for AP mode (root): IPv4 forwarding sysctl and a pf NAT
//! rule in the `com.apple/rtwmac` anchor (macOS's default /etc/pf.conf has
//! `nat-anchor "com.apple/*"`, the same hook Internet Sharing uses). Every
//! change is undone by `Drop`, so an early return or a clean signal-driven
//! shutdown restores the host.

use std::process::{Command, Stdio};

use super::{Res, log};

pub const ANCHOR: &str = "com.apple/rtwmac";

fn run(cmd: &str, args: &[&str]) -> Res<String> {
    let out = Command::new(cmd).args(args).stdin(Stdio::null()).output()?;
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    if !out.status.success() {
        return Err(format!("{cmd} {}: {}", args.join(" "), text.trim()).into());
    }
    Ok(text)
}

fn run_stdin(cmd: &str, args: &[&str], input: &str) -> Res<String> {
    use std::io::Write;
    let mut child = Command::new(cmd)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child.stdin.take().unwrap().write_all(input.as_bytes())?;
    let out = child.wait_with_output()?;
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    if !out.status.success() {
        return Err(format!("{cmd} {}: {}", args.join(" "), text.trim()).into());
    }
    Ok(text)
}

/// The uplink's IPv4 router from DHCP (`ipconfig getoption <if> router`).
pub fn uplink_router(uplink: &str) -> Option<std::net::Ipv4Addr> {
    run("/usr/sbin/ipconfig", &["getoption", uplink, "router"]).ok()?.trim().parse().ok()
}

/// pf rules for repeater mode: NAT `subnet` out of `uplink`, and steer the subnet's
/// outbound traffic (arriving on `lan_if`) to `uplink` via `router` with route-to, so
/// it leaves through the uplink whatever the host's default route is.
pub fn repeater_rules(subnet: &str, lan_if: &str, uplink: &str, router: Option<std::net::Ipv4Addr>) -> String {
    let mut r = format!("nat on {uplink} inet from {subnet} to any -> ({uplink})\n");
    if let Some(gw) = router {
        r.push_str(&format!(
            "pass in quick on {lan_if} route-to ({uplink} {gw}) inet from {subnet} to ! {subnet} keep state\n"
        ));
    }
    r
}

/// DNS servers the uplink got from DHCP (`ipconfig getoption <if> domain_name_server`).
pub fn uplink_dns(uplink: &str) -> Vec<[u8; 4]> {
    let Ok(out) = run("/usr/sbin/ipconfig", &["getoption", uplink, "domain_name_server"]) else {
        return Vec::new();
    };
    out.split_whitespace()
        .filter_map(|s| s.parse::<std::net::Ipv4Addr>().ok())
        .map(|a| a.octets())
        .collect()
}

pub struct Nat {
    forwarding_was: Option<String>,
    pf_token: Option<String>,
    anchor_loaded: bool,
}

impl Nat {
    /// Enable forwarding and NAT `subnet` (e.g. "192.168.50.0/24") out of `uplink`.
    pub fn setup(subnet: &str, uplink: &str) -> Res<Nat> {
        let rules = format!("nat on {uplink} inet from {subnet} to any -> ({uplink})\n");
        Self::setup_rules(&rules, &format!("NAT {subnet} -> ({uplink})"))
    }

    /// Enable forwarding and load `rules` (pf syntax, nat + filter rules) into the anchor.
    pub fn setup_rules(rules: &str, what: &str) -> Res<Nat> {
        let mut nat = Nat { forwarding_was: None, pf_token: None, anchor_loaded: false };
        let cur = run("/usr/sbin/sysctl", &["-n", "net.inet.ip.forwarding"])?.trim().to_string();
        if cur != "1" {
            run("/usr/sbin/sysctl", &["-w", "net.inet.ip.forwarding=1"])?;
            nat.forwarding_was = Some(cur);
            log("ip forwarding enabled (net.inet.ip.forwarding=1)");
        }
        // Our anchor is only evaluated through the main ruleset's `nat-anchor "com.apple/*"`
        // (/etc/pf.conf, loaded at boot by com.apple.pfctl). Load it if it is missing.
        let main_nat = run("/sbin/pfctl", &["-s", "nat"]).unwrap_or_default();
        if !main_nat.contains("com.apple/*") {
            log("pf: main ruleset has no com.apple nat-anchor; loading /etc/pf.conf");
            run("/sbin/pfctl", &["-f", "/etc/pf.conf"])?;
        }
        run_stdin("/sbin/pfctl", &["-a", ANCHOR, "-f", "-"], rules)?;
        nat.anchor_loaded = true;
        // pfctl -E: enable pf with a reference token (released with -X on exit)
        let out = run("/sbin/pfctl", &["-E"])?;
        nat.pf_token = out
            .lines()
            .find_map(|l| l.strip_prefix("Token : ").map(|t| t.trim().to_string()));
        let loaded = run("/sbin/pfctl", &["-a", ANCHOR, "-s", "nat"]).unwrap_or_default();
        log(&format!("pf: anchor {ANCHOR}: {}", loaded.lines().find(|l| l.starts_with("nat")).unwrap_or("(no nat rule?)")));
        log(&format!(
            "pf: {what} in anchor {ANCHOR}, pf enabled (token {})",
            nat.pf_token.as_deref().unwrap_or("?")
        ));
        Ok(nat)
    }
}

impl Drop for Nat {
    fn drop(&mut self) {
        if self.anchor_loaded {
            match run("/sbin/pfctl", &["-a", ANCHOR, "-F", "all"]) {
                Ok(_) => log(&format!("pf: anchor {ANCHOR} flushed")),
                Err(e) => log(&format!("pf: flush failed: {e}")),
            }
        }
        if let Some(t) = self.pf_token.take() {
            let _ = run("/sbin/pfctl", &["-X", &t]);
            log("pf: enable reference released");
        }
        if let Some(v) = self.forwarding_was.take() {
            match run("/usr/sbin/sysctl", &["-w", &format!("net.inet.ip.forwarding={v}")]) {
                Ok(_) => log(&format!("ip forwarding restored to {v}")),
                Err(e) => log(&format!("restoring ip forwarding failed: {e}")),
            }
        }
    }
}

/// Give the feth interface its static gateway address (no DHCP client on it).
pub fn set_static_ip(ifname: &str, ip: &str, mask: &str) -> Res<()> {
    run("/sbin/ifconfig", &[ifname, "inet", ip, "netmask", mask, "up"])?;
    Ok(())
}

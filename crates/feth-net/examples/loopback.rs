//! Root-only smoke test for feth-net: creates the pair and pretends to be a host at
//! 10.99.0.2 on the wire, answering ARP and ICMP echo. With 10.99.0.1/24 on the
//! user-facing interface, `ping 10.99.0.2` exercises both directions.
//! Driven by scripts/test-feth.sh.
//!
//! loopback [--mac M] [--peer-mac M] [--ip A.B.C.D] [--mtu N] [--name-file PATH] [--seconds N]
//! SIGUSR1 toggles the link (set_link) so the script can test link state.

use std::net::Ipv4Addr;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use feth_net::{EthIface, fmt_mac, parse_mac};

#[path = "common/responder.rs"]
mod responder;
use responder::respond;

static TOGGLE: AtomicBool = AtomicBool::new(false);
extern "C" fn on_usr1(_: libc::c_int) {
    TOGGLE.store(true, Ordering::Relaxed);
}

struct Args {
    mac: [u8; 6],
    peer_mac: [u8; 6],
    ip: Ipv4Addr,
    mtu: u16,
    name_file: Option<String>,
    seconds: Option<u64>,
}

fn parse_args() -> Result<Args, String> {
    let mut a = Args {
        mac: [0x02, 0x72, 0x74, 0x77, 0x00, 0x01],
        peer_mac: [0x02, 0x72, 0x74, 0x77, 0x00, 0x02],
        ip: Ipv4Addr::new(10, 99, 0, 2),
        mtu: 1500,
        name_file: None,
        seconds: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(k) = it.next() {
        let v = it.next().ok_or(format!("{k} needs a value"))?;
        match k.as_str() {
            "--mac" => a.mac = parse_mac(&v).ok_or("bad --mac")?,
            "--peer-mac" => a.peer_mac = parse_mac(&v).ok_or("bad --peer-mac")?,
            "--ip" => a.ip = v.parse().map_err(|_| "bad --ip")?,
            "--mtu" => a.mtu = v.parse().map_err(|_| "bad --mtu")?,
            "--name-file" => a.name_file = Some(v),
            "--seconds" => a.seconds = Some(v.parse().map_err(|_| "bad --seconds")?),
            _ => return Err(format!("unknown argument {k}")),
        }
    }
    Ok(a)
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("loopback: {e}");
            return ExitCode::from(2);
        }
    };
    let mut iface = match EthIface::create(args.mac, args.mtu) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("loopback: {e}");
            return ExitCode::from(1);
        }
    };
    unsafe { libc::signal(libc::SIGUSR1, on_usr1 as *const () as libc::sighandler_t) };
    println!(
        "IFACE {} peer={} mac={} mtu={} bpf_buf={} kernel_peer={:?}",
        iface.name(),
        iface.peer_name(),
        fmt_mac(&iface.mac()),
        iface.mtu(),
        iface.rx_buffer_size(),
        iface.kernel_peer()
    );
    if let Some(p) = &args.name_file
        && let Err(e) = std::fs::write(p, format!("{}\n", iface.name()))
    {
        eprintln!("loopback: write {p}: {e}");
        return ExitCode::from(1);
    }
    let me_ip = args.ip.octets();
    let deadline = args.seconds.map(|s| Instant::now() + Duration::from_secs(s));
    let mut out = vec![0u8; 16 * 1024]; // reply scratch, allocated once
    let (mut rx, mut tx) = (0u64, 0u64);
    loop {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            break;
        }
        if TOGGLE.swap(false, Ordering::Relaxed) {
            let up = !iface.link();
            match iface.set_link(up) {
                Ok(()) => eprintln!("link {} (kernel peer {:?})", if up { "UP" } else { "DOWN" }, iface.kernel_peer()),
                Err(e) => eprintln!("set_link({up}): {e}"),
            }
        }
        let frame = match iface.recv(Some(Duration::from_millis(250))) {
            Ok(Some(f)) => f,
            Ok(None) => continue,
            Err(e) => {
                eprintln!("loopback: recv: {e}");
                return ExitCode::from(1);
            }
        };
        rx += 1;
        let reply = respond(frame, args.peer_mac, me_ip, &mut out);
        let summary = format!(
            "rx #{rx} {} > {} type {:04x} len {}",
            fmt_mac(frame[6..12].try_into().unwrap_or(&[0; 6])),
            fmt_mac(frame[0..6].try_into().unwrap_or(&[0; 6])),
            u16::from_be_bytes([frame.get(12).copied().unwrap_or(0), frame.get(13).copied().unwrap_or(0)]),
            frame.len()
        );
        match reply {
            Some((n, what)) => match iface.send(&out[..n]) {
                Ok(()) => {
                    tx += 1;
                    eprintln!("{summary} -> sent {what} ({n} bytes)");
                }
                Err(e) => eprintln!("{summary} -> send failed: {e}"),
            },
            None => eprintln!("{summary}"),
        }
    }
    eprintln!("loopback: done, rx={rx} tx={tx}; destroying {} via Drop", iface.name());
    drop(iface);
    ExitCode::SUCCESS
}

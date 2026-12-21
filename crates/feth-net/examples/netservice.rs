//! Registers a pinned feth interface as a persistent macOS network service and exercises
//! ordering, rank, link failover and removal. Driven by scripts/test-netservice.sh.
//!
//! netservice list                          service order of the current set (any user)
//! netservice plan   [--name N] [--unit U]  what `up` would write to preferences (any user)
//! netservice status [--unit U]             live state of the service (any user)
//! netservice up     [--name N] [--unit U] [--mac M] [--static A.B.C.D/P] [--router R]
//!                   [--dns D] [--position P] [--rank R] [--name-file F] [--seconds S]  (root)
//!     Creates feth<U>/feth<U+1>, ensures the service, optionally sets a static IPv4 address
//!     and DNS, then answers ARP/ping for the router address on the wire until SIGTERM/SIGINT
//!     or --seconds. SIGUSR1 toggles the link (association), SIGUSR2 toggles rank Never.
//!     Leaves the service in place on exit (only the interfaces go away).
//! netservice move   <P> [--unit U]          P = first | last | before:<dev> | after:<dev>  (root)
//! netservice remove [--unit U]                                                             (root)

use std::net::{IpAddr, Ipv4Addr};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use feth_net::{
    DEFAULT_SERVICE_NAME, EthIface, Ipv4Config, NetService, Position, Rank, SERVICE_UNIT, fmt_mac, parse_mac,
};

#[path = "common/responder.rs"]
mod responder;

static LINK_TOGGLE: AtomicBool = AtomicBool::new(false);
static RANK_TOGGLE: AtomicBool = AtomicBool::new(false);
static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn on_usr1(_: libc::c_int) {
    LINK_TOGGLE.store(true, Ordering::Relaxed);
}
extern "C" fn on_usr2(_: libc::c_int) {
    RANK_TOGGLE.store(true, Ordering::Relaxed);
}
extern "C" fn on_stop(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

#[derive(Default)]
struct Args {
    cmd: String,
    pos_arg: Option<String>,
    name: Option<String>,
    unit: Option<u32>,
    mac: Option<[u8; 6]>,
    static_v4: Option<(Ipv4Addr, Ipv4Addr)>,
    router: Option<Ipv4Addr>,
    dns: Vec<IpAddr>,
    position: Option<Position>,
    rank: Option<Rank>,
    name_file: Option<String>,
    seconds: Option<u64>,
}

fn parse_position(s: &str) -> Result<Position, String> {
    Ok(match s {
        "first" => Position::First,
        "last" => Position::Last,
        _ => match s.split_once(':') {
            Some(("before", d)) => Position::BeforeDevice(d.into()),
            Some(("after", d)) => Position::AfterDevice(d.into()),
            _ => return Err(format!("bad position {s:?} (first|last|before:DEV|after:DEV)")),
        },
    })
}

fn parse_rank(s: &str) -> Result<Rank, String> {
    Ok(match s {
        "default" => Rank::Default,
        "first" => Rank::First,
        "last" => Rank::Last,
        "never" => Rank::Never,
        "scoped" => Rank::Scoped,
        _ => return Err(format!("bad rank {s:?}")),
    })
}

fn prefix_mask(p: u8) -> Result<Ipv4Addr, String> {
    if p > 32 {
        return Err(format!("bad prefix /{p}"));
    }
    Ok(Ipv4Addr::from(if p == 0 { 0 } else { u32::MAX << (32 - p) }))
}

fn parse_args() -> Result<Args, String> {
    let mut it = std::env::args().skip(1);
    let mut a = Args { cmd: it.next().ok_or("missing command (list|plan|status|up|move|remove)")?, ..Default::default() };
    while let Some(k) = it.next() {
        if !k.starts_with("--") {
            if a.pos_arg.replace(k.clone()).is_some() {
                return Err(format!("unexpected argument {k}"));
            }
            continue;
        }
        let v = it.next().ok_or(format!("{k} needs a value"))?;
        match k.as_str() {
            "--name" => a.name = Some(v),
            "--unit" => a.unit = Some(v.parse().map_err(|_| "bad --unit")?),
            "--mac" => a.mac = Some(parse_mac(&v).ok_or("bad --mac")?),
            "--static" => {
                let (ip, p) = v.split_once('/').ok_or("--static wants A.B.C.D/prefix")?;
                let ip = ip.parse().map_err(|_| "bad --static address")?;
                a.static_v4 = Some((ip, prefix_mask(p.parse().map_err(|_| "bad --static prefix")?)?));
            }
            "--router" => a.router = Some(v.parse().map_err(|_| "bad --router")?),
            "--dns" => a.dns.push(v.parse().map_err(|_| "bad --dns")?),
            "--position" => a.position = Some(parse_position(&v)?),
            "--rank" => a.rank = Some(parse_rank(&v)?),
            "--name-file" => a.name_file = Some(v),
            "--seconds" => a.seconds = Some(v.parse().map_err(|_| "bad --seconds")?),
            _ => return Err(format!("unknown option {k}")),
        }
    }
    Ok(a)
}

fn main() -> ExitCode {
    let a = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("netservice: {e}");
            return ExitCode::from(2);
        }
    };
    match run(a) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("netservice: {e}");
            ExitCode::from(1)
        }
    }
}

type R = Result<(), Box<dyn std::error::Error>>;

fn run(a: Args) -> R {
    let unit = a.unit.unwrap_or(SERVICE_UNIT);
    let dev = format!("feth{unit}");
    let name = a.name.clone().unwrap_or_else(|| DEFAULT_SERVICE_NAME.into());
    match a.cmd.as_str() {
        "list" => {
            for s in NetService::list()? {
                println!(
                    "{:>4} {:<32} dev={:<14} hw={:<10} {}{}",
                    s.order.map(|o| format!("({o})")).unwrap_or_else(|| "(-)".into()),
                    s.name,
                    s.bsd_name.as_deref().unwrap_or("-"),
                    s.hardware.as_deref().unwrap_or("-"),
                    s.id,
                    if s.enabled { "" } else { " [disabled]" },
                );
            }
        }
        "plan" => {
            let plan = NetService::plan_ensure(&name, &dev)?;
            if plan.is_empty() {
                println!("service for {dev} already registered; nothing to write");
            }
            for l in plan {
                println!("{l}");
            }
        }
        "status" => match NetService::find(&dev)? {
            Some(s) => print_status(&s)?,
            None => {
                println!("no service for {dev}");
                return Err("not registered".into());
            }
        },
        "move" => {
            let p = parse_position(a.pos_arg.as_deref().ok_or("move needs a position")?)?;
            let s = NetService::find(&dev)?.ok_or("no service registered")?;
            s.move_to(p)?;
            println!("moved {} ({})", s.name(), s.id());
        }
        "remove" => {
            let removed = NetService::remove_device(&dev)?;
            println!("{}", if removed { format!("removed service for {dev}") } else { format!("no service for {dev}") });
        }
        "up" => up(&a, unit, &dev, &name)?,
        other => return Err(format!("unknown command {other}").into()),
    }
    Ok(())
}

fn print_status(s: &NetService) -> R {
    let st = s.status()?;
    println!(
        "SERVICE {:?} id={} dev={} link={} ipv4={:?} router={:?} ipv6={:?} dns={:?} primary_v4={} primary_v6={}",
        s.name(),
        s.id(),
        s.bsd_name(),
        st.link_active.map(|b| if b { "active" } else { "inactive" }).unwrap_or("unknown"),
        st.ipv4,
        st.router,
        st.ipv6,
        st.dns,
        st.primary_v4,
        st.primary_v6
    );
    Ok(())
}

fn up(a: &Args, unit: u32, dev: &str, name: &str) -> R {
    let mac = a.mac.unwrap_or([0x02, 0x72, 0x74, 0x77, 0x00, 0x01]);
    let peer_mac = [0x02, 0x72, 0x74, 0x77, 0x00, 0x02];
    // Service first: then IPConfiguration picks the interface up the moment it appears.
    let mut svc = NetService::ensure(name, dev)?;
    println!("SERVICE {:?} id={} dev={}", svc.name(), svc.id(), dev);
    if let Some((addr, mask)) = a.static_v4 {
        svc.set_ipv4(&Ipv4Config::Manual { addr, mask, router: a.router })?;
    }
    if !a.dns.is_empty() {
        svc.set_dns_servers(&a.dns)?;
    }
    if let Some(p) = &a.position {
        svc.move_to(p.clone())?;
    }
    let mut iface = EthIface::create_pinned(mac, 1500, unit)?;
    unsafe {
        libc::signal(libc::SIGUSR1, on_usr1 as *const () as libc::sighandler_t);
        libc::signal(libc::SIGUSR2, on_usr2 as *const () as libc::sighandler_t);
        // Our own handlers so Drop runs (and the rank key goes away with the session).
        libc::signal(libc::SIGTERM, on_stop as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, on_stop as *const () as libc::sighandler_t);
    }
    if let Some(r) = a.rank {
        svc.set_rank(r)?;
    }
    println!("IFACE {} peer={} mac={}", iface.name(), iface.peer_name(), fmt_mac(&iface.mac()));
    if let Some(p) = &a.name_file {
        std::fs::write(p, format!("{}\n", iface.name()))?;
    }
    let router = a.router.map(|r| r.octets());
    let deadline = a.seconds.map(|s| Instant::now() + Duration::from_secs(s));
    let mut out = vec![0u8; 16 * 1024];
    while !STOP.load(Ordering::Relaxed) && !deadline.is_some_and(|d| Instant::now() >= d) {
        if LINK_TOGGLE.swap(false, Ordering::Relaxed) {
            let up = !iface.link();
            iface.set_link(up)?;
            eprintln!("link {}", if up { "UP" } else { "DOWN" });
        }
        if RANK_TOGGLE.swap(false, Ordering::Relaxed) {
            let r = if svc.rank() == Rank::Never { Rank::Default } else { Rank::Never };
            svc.set_rank(r)?;
            eprintln!("rank {r:?}");
        }
        let Some(frame) = iface.recv(Some(Duration::from_millis(200)))? else { continue };
        if let Some(ip) = router
            && let Some((n, what)) = responder::respond(frame, peer_mac, ip, &mut out)
        {
            iface.send(&out[..n])?;
            eprintln!("sent {what}");
        }
    }
    eprintln!("netservice: stopping; destroying {} (service stays registered)", iface.name());
    drop(iface);
    drop(svc);
    Ok(())
}

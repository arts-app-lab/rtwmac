//! macOS layer-2 network interface backed by this process, built on the `feth` pair.
//!
//! ```text
//!  macOS IP stack (DHCP, ARP, IPv6) ── fethA (user-facing, dongle MAC)
//!                                         │  kernel feth peering (like a veth pair)
//!                                      fethB (peer) ── /dev/bpfN ── EthIface::send / recv
//! ```
//! Frames macOS sends on `fethA` arrive as input on `fethB`, where our BPF fd reads them;
//! frames we write to the BPF fd go out of `fethB` and arrive as input on `fethA`.
//! Everything except DHCP control is raw ioctls; `ipconfig` is shelled out because
//! IPConfiguration's control interface is private.
//!
//! Requires root: interface creation (SIOCIFCREATE2), peering (SIOCSDRVSPEC checks
//! `proc_suser`), and /dev/bpf* (root-only by default) all fail with EPERM/EACCES otherwise,
//! surfaced as [`Error::PermissionDenied`].

mod bpf;
mod plist;
mod sc;
pub mod service;
mod sys;
mod teardown;

use std::fmt;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::process::Command;
use std::time::Duration;

pub use bpf::BpfFrames;
pub use service::{
    DEFAULT_SERVICE_NAME, Ipv4Config, Ipv6Config, NetService, Position, Rank, SERVICE_UNIT, ServiceInfo,
    ServiceStatus,
};

#[derive(Debug)]
pub enum Error {
    /// Not root (or missing BPF access). `op` names what was refused.
    PermissionDenied { op: String },
    Io { op: String, source: io::Error },
    Invalid(String),
}

impl Error {
    fn io(op: impl Into<String>, source: io::Error) -> Self {
        let op = op.into();
        match source.raw_os_error() {
            Some(libc::EPERM) | Some(libc::EACCES) => Error::PermissionDenied { op },
            _ => Error::Io { op, source },
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::PermissionDenied { op } => write!(
                f,
                "permission denied: {op}. Creating feth interfaces, opening /dev/bpf and changing network services need root; run with sudo"
            ),
            Error::Io { op, source } => write!(f, "{op}: {source}"),
            Error::Invalid(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// Control socket for interface ioctls.
struct Ctl(OwnedFd);

impl Ctl {
    fn new() -> Result<Self> {
        // SAFETY: plain socket(2).
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if fd < 0 {
            return Err(Error::io("socket(AF_INET)", io::Error::last_os_error()));
        }
        // SAFETY: fresh fd we own.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
        Ok(Ctl(fd))
    }

    fn ioctl<T>(&self, req: libc::c_ulong, arg: &mut T, op: impl FnOnce() -> String) -> Result<()> {
        // SAFETY: callers pass the struct type matching `req`.
        let r = unsafe { libc::ioctl(self.0.as_raw_fd(), req, arg as *mut T) };
        if r < 0 { Err(Error::io(op(), io::Error::last_os_error())) } else { Ok(()) }
    }

    /// SIOCIFCREATE2 with a bare cloner name: the kernel picks the unit and writes the
    /// full name back, so concurrent creators never race on a unit number.
    fn create(&self, cloner: &str) -> Result<String> {
        let mut ifr = sys::IfReq::new(cloner);
        ifr.u.data = std::ptr::null_mut(); // feth ignores create params
        self.ioctl(sys::SIOCIFCREATE2, &mut ifr, || format!("SIOCIFCREATE2 {cloner}"))?;
        Ok(sys::ifname_str(&ifr.name))
    }

    /// `create`, but if a fixed-unit name already exists (left by a killed process),
    /// destroy it and try once more. Bare cloner names never collide.
    fn create_or_reclaim(&self, name: &str) -> Result<String> {
        match self.create(name) {
            Err(Error::Io { source, .. }) if source.raw_os_error() == Some(libc::EEXIST) && name != "feth" => {
                self.destroy(name)?;
                self.create(name)
            }
            r => r,
        }
    }

    fn destroy(&self, name: &str) -> Result<()> {
        let mut ifr = sys::IfReq::new(name);
        self.ioctl(sys::SIOCIFDESTROY, &mut ifr, || format!("SIOCIFDESTROY {name}"))
    }

    fn set_lladdr(&self, name: &str, mac: [u8; 6]) -> Result<()> {
        // As ifconfig's `lladdr`: sa_len = 6, sa_family = AF_LINK, address in sa_data.
        let mut ifr = sys::IfReq::new(name);
        let mut raw = [0u8; 16];
        raw[0] = 6;
        raw[1] = libc::AF_LINK as u8;
        raw[2..8].copy_from_slice(&mac);
        ifr.u.raw = raw;
        self.ioctl(sys::SIOCSIFLLADDR, &mut ifr, || format!("SIOCSIFLLADDR {name}"))
    }

    fn set_mtu(&self, name: &str, mtu: u16) -> Result<()> {
        let mut ifr = sys::IfReq::new(name);
        ifr.u.mtu = mtu as i32;
        self.ioctl(sys::SIOCSIFMTU, &mut ifr, || {
            format!("SIOCSIFMTU {name} {mtu} (feth max is sysctl net.link.fake.max_mtu, default 2048)")
        })
    }

    fn set_up(&self, name: &str, up: bool) -> Result<()> {
        let mut ifr = sys::IfReq::new(name);
        self.ioctl(sys::SIOCGIFFLAGS, &mut ifr, || format!("SIOCGIFFLAGS {name}"))?;
        // SAFETY: kernel filled the flags member.
        let flags = unsafe { ifr.u.flags };
        let new = if up { flags | sys::IFF_UP } else { flags & !sys::IFF_UP };
        if new == flags {
            return Ok(());
        }
        ifr.u.flags = new;
        self.ioctl(sys::SIOCSIFFLAGS, &mut ifr, || format!("SIOCSIFFLAGS {name}"))
    }

    /// `ifconfig <name> peer <peer>`; empty `peer` disconnects. Connecting/disconnecting
    /// posts KEV_DL_LINK_ON/OFF on both ends and flips SIOCGIFMEDIA status to active/inactive.
    fn set_peer(&self, name: &str, peer: &str) -> Result<()> {
        let mut req = sys::IfFakeRequest::with_peer(peer);
        let mut drv = sys::IfDrv {
            name: sys::ifname(name),
            cmd: sys::IF_FAKE_S_CMD_SET_PEER,
            len: std::mem::size_of::<sys::IfFakeRequest>(),
            data: (&mut req as *mut sys::IfFakeRequest).cast(),
        };
        self.ioctl(sys::SIOCSDRVSPEC, &mut drv, || {
            if peer.is_empty() { format!("SIOCSDRVSPEC {name} unpeer") } else { format!("SIOCSDRVSPEC {name} peer {peer}") }
        })
    }

    fn get_peer(&self, name: &str) -> Result<String> {
        let mut req = sys::IfFakeRequest::zeroed();
        let mut drv = sys::IfDrv {
            name: sys::ifname(name),
            cmd: sys::IF_FAKE_G_CMD_GET_PEER,
            len: std::mem::size_of::<sys::IfFakeRequest>(),
            data: (&mut req as *mut sys::IfFakeRequest).cast(),
        };
        self.ioctl(sys::SIOCGDRVSPEC, &mut drv, || format!("SIOCGDRVSPEC {name}"))?;
        Ok(req.peer_name())
    }
}

/// Owns the created interfaces; destroys them on drop (also on a failed `create`).
struct Pair {
    ctl: Ctl,
    user: String,
    user_slot: Option<usize>,
    peer: Option<(String, Option<usize>)>,
}

impl Drop for Pair {
    fn drop(&mut self) {
        // Destroying either end unpeers; destroy peer first so the user side sees link-off.
        if let Some((peer, slot)) = self.peer.take() {
            let _ = self.ctl.destroy(&peer);
            teardown::unregister(slot);
        }
        let _ = self.ctl.destroy(&self.user);
        teardown::unregister(self.user_slot.take());
    }
}

/// A user-facing Ethernet interface (`name()`) whose wire is this process.
pub struct EthIface {
    // Field order matters: the BPF fd closes before the interfaces are destroyed.
    bpf: bpf::Bpf,
    pair: Pair,
    mac: [u8; 6],
    mtu: u16,
    linked: bool,
    dhcp: bool,
}

impl EthIface {
    /// Creates and peers a feth pair, sets `mac`/`mtu` on the user-facing end, brings both up
    /// (link up), and opens a non-blocking BPF fd on the peer. Also installs
    /// SIGINT/SIGTERM/SIGHUP handlers (once per process) that destroy the interfaces.
    pub fn create(mac: [u8; 6], mtu: u16) -> Result<EthIface> {
        Self::create_inner(mac, mtu, None)
    }

    /// Like `create`, but with fixed names: `feth<unit>` (user-facing) and `feth<unit+1>`
    /// (peer), so the interface keeps its BSD name across restarts. A persistent network
    /// service ([`NetService`]) is bound to that name; use [`SERVICE_UNIT`] for it.
    /// Leftover interfaces with those names (from a killed process) are destroyed first, so
    /// a unit must be reserved for one owner.
    pub fn create_pinned(mac: [u8; 6], mtu: u16, unit: u32) -> Result<EthIface> {
        if unit >= 9999 {
            return Err(Error::Invalid(format!("feth unit {unit} too large")));
        }
        Self::create_inner(mac, mtu, Some(unit))
    }

    fn create_inner(mac: [u8; 6], mtu: u16, unit: Option<u32>) -> Result<EthIface> {
        if mac[0] & 1 != 0 || mac == [0; 6] {
            return Err(Error::Invalid(format!("{} is not a unicast MAC", fmt_mac(&mac))));
        }
        if mtu < 576 {
            return Err(Error::Invalid(format!("MTU {mtu} too small")));
        }
        teardown::install();
        let ctl = Ctl::new()?;
        let (user_req, peer_req) = match unit {
            Some(u) => (format!("feth{u}"), format!("feth{}", u + 1)),
            None => ("feth".to_owned(), "feth".to_owned()),
        };
        let user = ctl.create_or_reclaim(&user_req)?;
        let user_slot = teardown::register(&user);
        let mut pair = Pair { ctl, user, user_slot, peer: None };
        let peer = pair.ctl.create_or_reclaim(&peer_req)?;
        let peer_slot = teardown::register(&peer);
        pair.peer = Some((peer.clone(), peer_slot));
        let user = pair.user.clone();

        let ctl = &pair.ctl;
        ctl.set_lladdr(&user, mac)?;
        ctl.set_mtu(&user, mtu)?;
        ctl.set_mtu(&peer, mtu)?;
        ctl.set_peer(&user, &peer)?;
        ctl.set_up(&peer, true)?;
        ctl.set_up(&user, true)?;
        let bpf = bpf::Bpf::open(&peer)?;
        Ok(EthIface { bpf, pair, mac, mtu, linked: true, dhcp: false })
    }

    /// User-facing interface name (what macOS configures), e.g. `feth0`.
    pub fn name(&self) -> &str {
        &self.pair.user
    }
    /// Peer interface name (our side of the wire).
    pub fn peer_name(&self) -> &str {
        &self.pair.peer.as_ref().expect("peer exists while EthIface lives").0
    }
    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }
    pub fn mtu(&self) -> u16 {
        self.mtu
    }
    /// BPF read buffer size the kernel granted (bytes per read()).
    pub fn rx_buffer_size(&self) -> usize {
        self.bpf.buffer_size()
    }

    /// Injects one Ethernet frame (dst MAC, src MAC, ethertype, payload; no FCS) so that
    /// macOS receives it on `name()`. One write(2), no copy.
    pub fn send(&self, frame: &[u8]) -> Result<()> {
        self.bpf.send(frame)
    }

    /// Next frame macOS transmitted on `name()`, borrowed from the internal read buffer
    /// (valid until the next `recv`/`drain`). `None` timeout blocks; `Some(Duration::ZERO)`
    /// never blocks. Ok(None) on timeout or EINTR.
    pub fn recv(&mut self, timeout: Option<Duration>) -> Result<Option<&[u8]>> {
        self.bpf.recv(timeout)
    }

    /// Non-blocking: delivers every pending frame to `f` (one read(2) of up to
    /// `rx_buffer_size()` bytes, walked in place). Call when poll/kqueue reports the fd
    /// readable. Returns the number of frames delivered.
    pub fn drain(&mut self, f: impl FnMut(&[u8])) -> Result<usize> {
        self.bpf.drain(f)
    }

    /// `drain` plus each frame's capture time (when macOS transmitted it on `name()`).
    pub fn drain_ts(&mut self, f: impl FnMut(&[u8], std::time::SystemTime)) -> Result<usize> {
        self.bpf.drain_ts(f)
    }

    /// (frames macOS sent, frames the kernel dropped because the BPF buffers were full).
    pub fn bpf_stats(&self) -> Result<(u32, u32)> {
        self.bpf.stats()
    }

    /// Link (carrier) state, i.e. "associated". Implemented by peering/unpeering the pair,
    /// which the kernel reports exactly like a cable pull: KEV_DL_LINK_OFF/ON events and
    /// SIOCGIFMEDIA status inactive/active. IPConfiguration reacts to that the way it does
    /// for Ethernet: keeps the lease while down and re-validates it (DHCP INIT-REBOOT) when
    /// the link comes back, so a roam/reconnect re-DHCPs. While down, frames are dropped.
    pub fn set_link(&mut self, up: bool) -> Result<()> {
        if up == self.linked {
            return Ok(());
        }
        let peer = if up { self.peer_name().to_owned() } else { String::new() };
        self.pair.ctl.set_peer(&self.pair.user, &peer)?;
        self.linked = up;
        Ok(())
    }
    pub fn link(&self) -> bool {
        self.linked
    }

    /// Administrative IFF_UP on the user-facing interface. Prefer `set_link` for
    /// association changes; this is for taking the interface out of service entirely.
    pub fn set_admin_up(&self, up: bool) -> Result<()> {
        self.pair.ctl.set_up(&self.pair.user, up)
    }

    /// Kernel's view of who the user-facing interface is peered with ("" when link down).
    pub fn kernel_peer(&self) -> Result<String> {
        self.pair.ctl.get_peer(&self.pair.user)
    }

    /// `ipconfig set <name> DHCP`: IPConfiguration runs DHCP (and publishes router/DNS to
    /// configd). The service is temporary; it ends at teardown (`ipconfig set <name> NONE`).
    pub fn enable_dhcp(&mut self) -> Result<()> {
        ipconfig(self.name(), "DHCP")?;
        self.dhcp = true;
        Ok(())
    }

    /// `ipconfig set <name> NONE`.
    pub fn disable_ipconfig(&mut self) -> Result<()> {
        self.dhcp = false;
        ipconfig(self.name(), "NONE")
    }

    /// Explicit teardown with error reporting (Drop does the same, ignoring errors).
    pub fn destroy(mut self) -> Result<()> {
        if self.dhcp {
            self.disable_ipconfig()?;
        }
        Ok(())
    }
}

impl Drop for EthIface {
    fn drop(&mut self) {
        if self.dhcp {
            let _ = ipconfig(self.name(), "NONE");
        }
        // Then fields drop: bpf fd closes, Pair destroys both interfaces.
    }
}

impl AsRawFd for EthIface {
    /// The BPF fd (non-blocking). Readable (POLLIN / EVFILT_READ) when frames are pending.
    fn as_raw_fd(&self) -> RawFd {
        self.bpf.raw_fd()
    }
}

impl AsFd for EthIface {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.bpf.fd().as_fd()
    }
}

fn ipconfig(name: &str, method: &str) -> Result<()> {
    let out = Command::new("/usr/sbin/ipconfig")
        .args(["set", name, method])
        .output()
        .map_err(|e| Error::io("spawn /usr/sbin/ipconfig", e))?;
    if out.status.success() {
        return Ok(());
    }
    let msg = String::from_utf8_lossy(&out.stderr).trim().to_owned();
    let op = format!("ipconfig set {name} {method}");
    if msg.contains("ermission") || msg.contains("privilege") {
        return Err(Error::PermissionDenied { op });
    }
    Err(Error::Io { op, source: io::Error::other(format!("{} {msg}", out.status)) })
}

/// Destroys every interface this process created and still owns. For callers that handle
/// signals themselves and want to tear down before exiting without unwinding.
pub fn destroy_all_now() {
    teardown::destroy_all_registered();
}

pub fn fmt_mac(m: &[u8; 6]) -> String {
    format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", m[0], m[1], m[2], m[3], m[4], m[5])
}

pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut parts = s.split(':');
    for b in out.iter_mut() {
        let p = parts.next()?;
        if p.is_empty() || p.len() > 2 {
            return None;
        }
        *b = u8::from_str_radix(p, 16).ok()?;
    }
    parts.next().is_none().then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_roundtrip() {
        let m = [0x02, 0x72, 0x74, 0x77, 0x00, 0x01];
        assert_eq!(parse_mac(&fmt_mac(&m)), Some(m));
        assert_eq!(parse_mac("00:e0:4c:00:00:01"), Some([0x00, 0xe0, 0x4c, 0x00, 0x00, 0x01]));
        assert_eq!(parse_mac("00:e0:4c:00:00"), None);
        assert_eq!(parse_mac("00:e0:4c:00:00:01:00"), None);
        assert_eq!(parse_mac("zz:4e:06:56:64:27"), None);
    }

    #[test]
    fn rejects_bad_args_before_touching_kernel() {
        assert!(matches!(EthIface::create([1, 0, 0, 0, 0, 1], 1500), Err(Error::Invalid(_))));
        assert!(matches!(EthIface::create([2, 0, 0, 0, 0, 1], 100), Err(Error::Invalid(_))));
    }

    #[test]
    fn non_root_create_pinned_fails_cleanly() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        match EthIface::create_pinned([0x02, 0x72, 0x74, 0x77, 0x00, 0x01], 1500, 97) {
            Err(Error::PermissionDenied { op }) => assert!(op.contains("feth97"), "{op}"),
            Err(e) => panic!("expected PermissionDenied, got {e}"),
            Ok(i) => panic!("created {} without root?", i.name()),
        }
        assert!(matches!(EthIface::create_pinned([2, 0, 0, 0, 0, 1], 1500, 9999), Err(Error::Invalid(_))));
    }

    /// Without root, creation must fail with PermissionDenied and leave nothing behind.
    #[test]
    fn non_root_create_fails_cleanly() {
        if unsafe { libc::geteuid() } == 0 {
            return; // root: covered by scripts/test-feth.sh instead
        }
        match EthIface::create([0x02, 0x72, 0x74, 0x77, 0x00, 0x01], 1500) {
            Err(Error::PermissionDenied { op }) => assert!(op.contains("SIOCIFCREATE2"), "{op}"),
            Err(e) => panic!("expected PermissionDenied, got {e}"),
            Ok(i) => panic!("created {} without root?", i.name()),
        }
    }
}

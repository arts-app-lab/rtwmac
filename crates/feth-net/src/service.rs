//! The dongle as a first-class macOS network service.
//!
//! # Why a persistent preferences service
//!
//! `ipconfig set fethN DHCP` makes IPConfiguration run DHCP on a service that exists only
//! in configd's dynamic store, and IPMonitor ranks every service that is not in the saved
//! `ServiceOrder` after all those that are, so such an interface only gets the default
//! route when nothing else is up. Instead we add a real service to the current network
//! set in `/Library/Preferences/SystemConfiguration/preferences.plist`, exactly the shape
//! macOS writes for a USB Ethernet adapter:
//!
//! ```text
//! /NetworkServices/<UUID>  { UserDefinedName, Interface { DeviceName = feth60,
//!                            Hardware = Ethernet, Type = Ethernet, UserDefinedName },
//!                            IPv4 { ConfigMethod = DHCP }, IPv6 { ConfigMethod = Automatic },
//!                            DNS, Proxies, SMB }
//! /Sets/<current>/Network/Service/<UUID> -> link to the above
//! /Sets/<current>/Network/Global/IPv4/ServiceOrder += <UUID>
//! ```
//!
//! This works for a `feth` interface even though it has no IOKit node (so it is missing
//! from `SCNetworkInterfaceCopyAll` / `networksetup -listallhardwareports` and
//! `networksetup -createnetworkservice` refuses it): `_SCNetworkInterfaceCreateWithEntity`
//! (configd SCNetworkInterface.c) turns an `Ethernet` interface entity whose device is not
//! in IOKit into a "device not present" placeholder, which is the same path an unplugged
//! USB adapter's service takes. The consumers only look at the BSD name:
//! - PreferencesMonitor flattens the set into `Setup:/Network/Service/<UUID>/...`.
//! - IPConfiguration (bootp ipconfigd.c) starts the service's IPv4/IPv6 methods on whatever
//!   interface `Interface.DeviceName` names, as soon as it exists: DHCP (router + DNS
//!   published to `State:/Network/Service/<UUID>/{IPv4,DNS}`) and RTSOL/SLAAC for IPv6.
//!   On media inactive (our `EthIface::set_link(false)`) it unpublishes the service after
//!   0.1 s (`LINK_INACTIVE_WAIT_SECS`), so IPMonitor fails over at once.
//! - IPMonitor (ip_plugin.c) ranks it by its index in `ServiceOrder`, which is what System
//!   Settings edits when the user drags services ("Set Service Order...").
//!
//! The BSD name is the service's identity, so the daemon must always use the same unit:
//! [`SERVICE_UNIT`] (`feth60`, peer `feth61`) via [`crate::EthIface::create_pinned`].
//! When the daemon is not running the service shows as "Not Connected", like an unplugged
//! adapter. Do not also call `EthIface::enable_dhcp` on that interface: that would start a
//! second, unranked IPConfiguration service.
//!
//! # Rank override (dynamic store)
//!
//! [`NetService::set_rank`] additionally publishes `State:/Network/Service/<UUID>` with
//! `PrimaryRank` (First/Last/Never/Scoped), which IPMonitor merges with the order
//! (`get_rank_changes`). It is a session-owned temporary value: it vanishes when the
//! `NetService` is dropped or the process dies. Setup: keys cannot be used for this:
//! PreferencesMonitor deletes every `Setup:` key that is not in preferences.plist.
//!
//! Root: everything that writes (ensure/move/set_*/remove/set_rank). Reading
//! (find/list/status) works as any user.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::plist::{Dict, Plist, dict};
use crate::sc::{Prefs, Store};
use crate::{Error, Result};

/// feth unit of the user-facing interface the service is bound to (`feth60`); the peer
/// is `feth61`.
pub const SERVICE_UNIT: u32 = 60;
/// Name shown in System Settings -> Network for a newly created service.
pub const DEFAULT_SERVICE_NAME: &str = "rtwmac Wi-Fi";

/// Where to put the service in the saved service order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Position {
    First,
    Last,
    /// Just before the service bound to this BSD name (e.g. "en0" = built-in Wi-Fi).
    BeforeDevice(String),
    /// Just after the service bound to this BSD name.
    AfterDevice(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ipv4Config {
    Dhcp,
    Manual { addr: Ipv4Addr, mask: Ipv4Addr, router: Option<Ipv4Addr> },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ipv6Config {
    /// Router advertisements / SLAAC (and DHCPv6 when the RA asks for it).
    Automatic,
    LinkLocal,
}

/// Dynamic rank assertion (`PrimaryRank`) on top of the service order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rank {
    /// No assertion: the service order decides.
    Default,
    /// Primary whenever it has a default route, regardless of order.
    First,
    /// Below every service without an assertion.
    Last,
    /// Never primary (keeps its address and scoped routes).
    Never,
    /// Only reachable by apps that bind to the interface.
    Scoped,
}

impl Rank {
    fn as_str(self) -> Option<&'static str> {
        match self {
            Rank::Default => None,
            Rank::First => Some("First"),
            Rank::Last => Some("Last"),
            Rank::Never => Some("Never"),
            Rank::Scoped => Some("Scoped"),
        }
    }
}

/// One service of the current network set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceInfo {
    pub id: String,
    pub name: String,
    pub bsd_name: Option<String>,
    /// Interface "Hardware" ("Ethernet", "AirPort", "Modem", ...).
    pub hardware: Option<String>,
    pub enabled: bool,
    /// 1-based position in the saved service order (None: not in the order).
    pub order: Option<usize>,
}

/// Live state from configd's dynamic store.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServiceStatus {
    /// Interface media status (`State:/Network/Interface/<if>/Link`); None if unknown or the
    /// interface does not exist.
    pub link_active: Option<bool>,
    pub ipv4: Vec<Ipv4Addr>,
    pub router: Option<Ipv4Addr>,
    pub ipv6: Vec<Ipv6Addr>,
    pub dns: Vec<String>,
    /// This service is the primary (default route) service.
    pub primary_v4: bool,
    pub primary_v6: bool,
}

/// Handle on the persistent service bound to one BSD interface name.
pub struct NetService {
    id: String,
    name: String,
    bsd_name: String,
    /// Session that owns our temporary rank key; dropping it removes the key.
    store: Option<Store>,
    rank: Rank,
}

impl std::fmt::Debug for NetService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetService")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("bsd_name", &self.bsd_name)
            .field("rank", &self.rank)
            .finish()
    }
}

impl NetService {
    /// Finds the service bound to `bsd_name` in the current set, creating it (named `name`,
    /// DHCP + IPv6 automatic, appended to the service order) if there is none. Idempotent:
    /// an existing service keeps the name, order, IP settings and enabled state the user
    /// gave it. Needs root (writes preferences.plist) unless nothing has to change.
    /// The interface does not have to exist yet.
    pub fn ensure(name: &str, bsd_name: &str) -> Result<NetService> {
        validate(name, bsd_name)?;
        let new_id = new_uuid();
        let id = edit(&format!("create network service {name:?} on {bsd_name}"), |snap| {
            Ok(plan_ensure(snap, name, bsd_name, &new_id))
        })?;
        Self::open(&id, bsd_name)
    }

    /// The service bound to `bsd_name` in the current set, if any. Read-only.
    pub fn find(bsd_name: &str) -> Result<Option<NetService>> {
        let snap = Snapshot::read(&Prefs::open()?)?;
        Ok(find_by_device(&snap, bsd_name).map(|id| NetService::from_snapshot(&snap, &id, bsd_name)))
    }

    /// What `ensure` would change, one line per preferences write (empty: nothing).
    /// Read-only, works without root.
    pub fn plan_ensure(name: &str, bsd_name: &str) -> Result<Vec<String>> {
        validate(name, bsd_name)?;
        let snap = Snapshot::read(&Prefs::open()?)?;
        let (_, ops) = plan_ensure(&snap, name, bsd_name, &new_uuid());
        Ok(ops.iter().map(Op::describe).collect())
    }

    /// All services of the current set, in service order (unordered ones last).
    pub fn list() -> Result<Vec<ServiceInfo>> {
        Ok(list(&Snapshot::read(&Prefs::open()?)?))
    }

    /// Removes the service bound to `bsd_name` (from every set). Ok(false) if none.
    pub fn remove_device(bsd_name: &str) -> Result<bool> {
        let mut found = false;
        edit(&format!("remove network service on {bsd_name}"), |snap| {
            let id = find_by_device_any(snap, bsd_name);
            found = id.is_some();
            let ops = id.map(|id| plan_remove(snap, &id)).unwrap_or_default();
            Ok(((), ops))
        })?;
        Ok(found)
    }

    fn open(id: &str, bsd_name: &str) -> Result<NetService> {
        let snap = Snapshot::read(&Prefs::open()?)?;
        Ok(NetService::from_snapshot(&snap, id, bsd_name))
    }

    fn from_snapshot(snap: &Snapshot, id: &str, bsd_name: &str) -> NetService {
        let name = snap.services.get(id).and_then(|s| s.str_at(&["UserDefinedName"])).unwrap_or(bsd_name).to_owned();
        NetService { id: id.to_owned(), name, bsd_name: bsd_name.to_owned(), store: None, rank: Rank::Default }
    }

    /// Service ID (UUID) as used in preferences and `State:/Network/Service/<id>`.
    pub fn id(&self) -> &str {
        &self.id
    }
    /// User-visible name at the time this handle was made.
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn bsd_name(&self) -> &str {
        &self.bsd_name
    }

    /// Moves the service in the saved service order (what dragging in System Settings
    /// does). Persistent. Root.
    pub fn move_to(&self, pos: Position) -> Result<()> {
        edit(&format!("reorder network service {}", self.name), |snap| Ok(((), plan_move(snap, &self.id, &pos)?)))
    }

    /// Persistent IPv4 configuration. Root.
    pub fn set_ipv4(&self, cfg: &Ipv4Config) -> Result<()> {
        let v = match cfg {
            Ipv4Config::Dhcp => dict! { "ConfigMethod" => Plist::str("DHCP") },
            Ipv4Config::Manual { addr, mask, router } => {
                let mut d = dict! {
                    "ConfigMethod" => Plist::str("Manual"),
                    "Addresses" => Plist::Array(vec![Plist::str(addr.to_string())]),
                    "SubnetMasks" => Plist::Array(vec![Plist::str(mask.to_string())]),
                };
                if let (Plist::Dict(m), Some(r)) = (&mut d, router) {
                    m.insert("Router".into(), Plist::str(r.to_string()));
                }
                d
            }
        };
        self.set_entity("IPv4", v)
    }

    /// Persistent IPv6 configuration. Root.
    pub fn set_ipv6(&self, cfg: Ipv6Config) -> Result<()> {
        let m = match cfg {
            Ipv6Config::Automatic => "Automatic",
            Ipv6Config::LinkLocal => "LinkLocal",
        };
        self.set_entity("IPv6", dict! { "ConfigMethod" => Plist::str(m) })
    }

    /// Persistent DNS servers that override DHCP's (empty: use DHCP's). Root.
    pub fn set_dns_servers(&self, servers: &[IpAddr]) -> Result<()> {
        let v = if servers.is_empty() {
            dict! {}
        } else {
            dict! { "ServerAddresses" => Plist::Array(servers.iter().map(|s| Plist::str(s.to_string())).collect()) }
        };
        self.set_entity("DNS", v)
    }

    fn set_entity(&self, entity: &str, value: Plist) -> Result<()> {
        edit(&format!("set {entity} of network service {}", self.name), |snap| {
            if !snap.services.contains_key(&self.id) {
                return Err(Error::Invalid(format!("network service {} no longer exists", self.id)));
            }
            let cur = snap.services.get(&self.id).and_then(|s| s.at(&[entity]));
            let ops = if cur == Some(&value) {
                Vec::new()
            } else {
                vec![Op::Set(format!("/NetworkServices/{}/{entity}", self.id), value.clone())]
            };
            Ok(((), ops))
        })
    }

    /// Dynamic rank assertion (`PrimaryRank` in `State:/Network/Service/<id>`), applied on
    /// top of the service order until changed, until this handle is dropped, or until the
    /// process exits. Root. E.g. `Rank::Never` on link loss for instant failover even
    /// before IPConfiguration notices, `Rank::Default` when associated again.
    pub fn set_rank(&mut self, rank: Rank) -> Result<()> {
        if rank == self.rank && self.store.is_some() {
            return Ok(());
        }
        require_root("set network service rank (configd dynamic store)")?;
        if self.store.is_none() {
            self.store = Some(Store::open()?);
        }
        let store = self.store.as_ref().expect("opened above");
        let key = format!("State:/Network/Service/{}", self.id);
        match rank.as_str() {
            Some(r) => store.set_temporary(&key, &dict! { "PrimaryRank" => Plist::str(r) })?,
            None => store.remove(&key)?,
        }
        self.rank = rank;
        Ok(())
    }
    pub fn rank(&self) -> Rank {
        self.rank
    }

    /// Live state from configd (address, router, DNS, primary). Read-only.
    pub fn status(&self) -> Result<ServiceStatus> {
        let store = Store::open()?;
        let svc = |e: &str| store.get(&format!("State:/Network/Service/{}/{e}", self.id));
        let mut st = ServiceStatus {
            link_active: store
                .get(&format!("State:/Network/Interface/{}/Link", self.bsd_name))
                .and_then(|l| match l.at(&["Active"]) {
                    Some(Plist::Bool(b)) => Some(*b),
                    _ => None,
                }),
            ..Default::default()
        };
        if let Some(v4) = svc("IPv4") {
            st.ipv4 = parse_all(&v4, "Addresses");
            st.router = v4.str_at(&["Router"]).and_then(|r| r.parse().ok());
        }
        if let Some(v6) = svc("IPv6") {
            st.ipv6 = parse_all(&v6, "Addresses");
        }
        if let Some(dns) = svc("DNS") {
            st.dns = dns.at(&["ServerAddresses"]).map(Plist::strings).unwrap_or_default();
        }
        let primary = |af: &str| {
            store.get(&format!("State:/Network/Global/{af}")).and_then(|g| g.str_at(&["PrimaryService"]).map(str::to_owned))
        };
        st.primary_v4 = primary("IPv4").as_deref() == Some(self.id.as_str());
        st.primary_v6 = primary("IPv6").as_deref() == Some(self.id.as_str());
        Ok(st)
    }

    /// Deletes the service from the preferences (all sets). Root.
    pub fn remove(mut self) -> Result<()> {
        self.store = None; // drops our rank key
        let id = self.id.clone();
        edit(&format!("remove network service {}", self.name), |snap| Ok(((), plan_remove(snap, &id))))
    }
}

fn parse_all<T: std::str::FromStr>(d: &Plist, key: &str) -> Vec<T> {
    d.at(&[key]).map(Plist::strings).unwrap_or_default().iter().filter_map(|s| s.parse().ok()).collect()
}

fn validate(name: &str, bsd_name: &str) -> Result<()> {
    if name.trim().is_empty() {
        return Err(Error::Invalid("service name is empty".into()));
    }
    let ok = !bsd_name.is_empty()
        && bsd_name.len() < crate::sys::IFNAMSIZ
        && bsd_name.bytes().all(|b| b.is_ascii_alphanumeric())
        && bsd_name.as_bytes()[0].is_ascii_alphabetic();
    if !ok {
        return Err(Error::Invalid(format!("{bsd_name:?} is not a BSD interface name")));
    }
    Ok(())
}

fn require_root(op: &str) -> Result<()> {
    // SAFETY: plain syscall.
    if unsafe { libc::geteuid() } != 0 {
        return Err(Error::PermissionDenied { op: op.to_owned() });
    }
    Ok(())
}

/// Locked read-modify-write of preferences.plist. `plan` runs once unlocked (so a no-op
/// needs no root) and again on the snapshot taken under the lock, whose ops are applied.
/// Nothing is committed when it returns no ops.
fn edit<T>(what: &str, mut plan: impl FnMut(&Snapshot) -> Result<(T, Vec<Op>)>) -> Result<T> {
    let mut prefs = Prefs::open()?;
    let (val, ops) = plan(&Snapshot::read(&prefs)?)?;
    if ops.is_empty() {
        return Ok(val);
    }
    require_root(what)?;
    prefs.lock()?;
    let (val, ops) = plan(&Snapshot::read(&prefs)?)?;
    if ops.is_empty() {
        prefs.unlock();
        return Ok(val);
    }
    for op in &ops {
        match op {
            Op::Set(path, v) => prefs.path_set(path, v)?,
            Op::Link(path, target) => prefs.path_set_link(path, target)?,
            Op::Remove(path) => prefs.path_remove(path)?,
        }
    }
    prefs.commit_and_apply()?;
    Ok(val)
}

// ---------------------------------------------------------------------------------------
// Pure planning over a snapshot of the preferences (unit-tested below).

#[derive(Clone, Debug, PartialEq)]
struct Snapshot {
    /// "/Sets/<id>"
    current_set: String,
    services: Dict,
    sets: Dict,
}

impl Snapshot {
    fn read(prefs: &Prefs) -> Result<Snapshot> {
        let current_set = prefs
            .get("CurrentSet")
            .and_then(|p| p.as_str().map(str::to_owned))
            .ok_or_else(|| Error::Invalid("network preferences have no CurrentSet".into()))?;
        let dict_of = |k: &str| match prefs.get(k) {
            Some(Plist::Dict(d)) => d,
            _ => BTreeMap::new(),
        };
        Ok(Snapshot { current_set, services: dict_of("NetworkServices"), sets: dict_of("Sets") })
    }

    fn set_id(&self) -> &str {
        self.current_set.trim_start_matches("/Sets/")
    }
    fn set(&self, set_id: &str) -> Option<&Plist> {
        self.sets.get(set_id)
    }
    fn order_of(&self, set_id: &str) -> Vec<String> {
        self.set(set_id)
            .and_then(|s| s.at(&["Network", "Global", "IPv4", "ServiceOrder"]))
            .map(Plist::strings)
            .unwrap_or_default()
    }
    fn global_ipv4(&self, set_id: &str) -> Dict {
        self.set(set_id)
            .and_then(|s| s.at(&["Network", "Global", "IPv4"]))
            .and_then(Plist::as_dict)
            .cloned()
            .unwrap_or_default()
    }
    fn linked_in(&self, set_id: &str, id: &str) -> bool {
        self.set(set_id).and_then(|s| s.at(&["Network", "Service", id])).is_some()
    }
    fn device_of(&self, id: &str) -> Option<&str> {
        self.services.get(id)?.str_at(&["Interface", "DeviceName"])
    }
    /// Services linked into the current set.
    fn current_ids(&self) -> Vec<String> {
        self.set(self.set_id())
            .and_then(|s| s.at(&["Network", "Service"]))
            .and_then(Plist::as_dict)
            .map(|d| d.keys().cloned().collect())
            .unwrap_or_default()
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Op {
    Set(String, Plist),
    Link(String, String),
    Remove(String),
}

impl Op {
    fn describe(&self) -> String {
        match self {
            Op::Set(p, v) => format!("set {p} = {v:?}"),
            Op::Link(p, t) => format!("link {p} -> {t}"),
            Op::Remove(p) => format!("remove {p}"),
        }
    }
}

/// Service bound to `bsd` in the current set.
fn find_by_device(snap: &Snapshot, bsd: &str) -> Option<String> {
    snap.current_ids().into_iter().find(|id| snap.device_of(id) == Some(bsd))
}

/// Same, falling back to any service in the file (e.g. orphaned or in another location).
fn find_by_device_any(snap: &Snapshot, bsd: &str) -> Option<String> {
    find_by_device(snap, bsd).or_else(|| snap.services.keys().find(|id| snap.device_of(id) == Some(bsd)).cloned())
}

fn new_service(name: &str, bsd: &str) -> Plist {
    dict! {
        "UserDefinedName" => Plist::str(name),
        "Interface" => dict! {
            "DeviceName" => Plist::str(bsd),
            // Not "AirPort": that would make airportd/IO80211 clients treat it as Apple Wi-Fi.
            "Hardware" => Plist::str("Ethernet"),
            "Type" => Plist::str("Ethernet"),
            "UserDefinedName" => Plist::str(name),
        },
        "IPv4" => dict! { "ConfigMethod" => Plist::str("DHCP") },
        "IPv6" => dict! { "ConfigMethod" => Plist::str("Automatic") },
        "DNS" => dict! {},
        "Proxies" => dict! {
            "ExceptionsList" => Plist::Array(vec![Plist::str("*.local"), Plist::str("169.254/16")]),
            "FTPPassive" => Plist::Int(1),
        },
        "SMB" => dict! {},
    }
}

fn set_order_op(snap: &Snapshot, set_id: &str, order: Vec<String>) -> Op {
    let mut g = snap.global_ipv4(set_id);
    g.insert("ServiceOrder".into(), Plist::Array(order.into_iter().map(Plist::String).collect()));
    Op::Set(format!("/Sets/{set_id}/Network/Global/IPv4"), Plist::Dict(g))
}

fn plan_ensure(snap: &Snapshot, name: &str, bsd: &str, new_id: &str) -> (String, Vec<Op>) {
    let set = snap.set_id().to_owned();
    let mut ops = Vec::new();
    let id = match find_by_device_any(snap, bsd) {
        Some(id) => id,
        None => {
            ops.push(Op::Set(format!("/NetworkServices/{new_id}"), new_service(name, bsd)));
            new_id.to_owned()
        }
    };
    if !snap.linked_in(&set, &id) {
        ops.push(Op::Link(format!("/Sets/{set}/Network/Service/{id}"), format!("/NetworkServices/{id}")));
    }
    let mut order = snap.order_of(&set);
    if !order.contains(&id) {
        order.push(id.clone());
        ops.push(set_order_op(snap, &set, order));
    }
    (id, ops)
}

fn plan_move(snap: &Snapshot, id: &str, pos: &Position) -> Result<Vec<Op>> {
    let set = snap.set_id().to_owned();
    let old = snap.order_of(&set);
    let mut order: Vec<String> = old.iter().filter(|s| *s != id).cloned().collect();
    let anchor = |dev: &str| -> Result<String> {
        find_by_device(snap, dev).ok_or_else(|| Error::Invalid(format!("no network service for {dev}")))
    };
    let idx = match pos {
        Position::First => 0,
        Position::Last => order.len(),
        Position::BeforeDevice(d) | Position::AfterDevice(d) => {
            let a = anchor(d)?;
            if a == id {
                return Err(Error::Invalid(format!("cannot order the service relative to itself ({d})")));
            }
            let i = match order.iter().position(|s| *s == a) {
                Some(i) => i,
                None => {
                    // Anchor not in the saved order (ranked last); pin it there first.
                    order.push(a);
                    order.len() - 1
                }
            };
            if matches!(pos, Position::AfterDevice(_)) { i + 1 } else { i }
        }
    };
    order.insert(idx, id.to_owned());
    Ok(if order == old { Vec::new() } else { vec![set_order_op(snap, &set, order)] })
}

fn plan_remove(snap: &Snapshot, id: &str) -> Vec<Op> {
    let mut ops = Vec::new();
    for set in snap.sets.keys() {
        if snap.linked_in(set, id) {
            ops.push(Op::Remove(format!("/Sets/{set}/Network/Service/{id}")));
        }
        let order = snap.order_of(set);
        if order.iter().any(|s| s == id) {
            ops.push(set_order_op(snap, set, order.into_iter().filter(|s| s != id).collect()));
        }
    }
    if snap.services.contains_key(id) {
        ops.push(Op::Remove(format!("/NetworkServices/{id}")));
    }
    ops
}

fn list(snap: &Snapshot) -> Vec<ServiceInfo> {
    let order = snap.order_of(snap.set_id());
    let mut ids = snap.current_ids();
    ids.sort_by_key(|id| order.iter().position(|s| s == id).unwrap_or(usize::MAX));
    ids.into_iter()
        .map(|id| {
            let s = snap.services.get(&id);
            let get = |p: &[&str]| s.and_then(|s| s.str_at(p)).map(str::to_owned);
            ServiceInfo {
                name: get(&["UserDefinedName"]).unwrap_or_else(|| id.clone()),
                bsd_name: get(&["Interface", "DeviceName"]),
                hardware: get(&["Interface", "Hardware"]).or_else(|| get(&["Interface", "Type"])),
                enabled: s.and_then(|s| s.at(&["__INACTIVE__"])).is_none(),
                order: order.iter().position(|s| *s == id).map(|i| i + 1),
                id,
            }
        })
        .collect()
}

/// Random (v4) UUID in the uppercase form configd uses for service IDs.
fn new_uuid() -> String {
    let mut b = [0u8; 16];
    // SAFETY: buffer of the given length; getentropy allows up to 256 bytes.
    if unsafe { libc::getentropy(b.as_mut_ptr().cast(), b.len()) } != 0 {
        // Practically impossible; fall back to time + pid entropy.
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
        b[..8].copy_from_slice(&(t.as_nanos() as u64).to_le_bytes());
        b[8..12].copy_from_slice(&std::process::id().to_le_bytes());
    }
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02X}")).collect();
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

#[cfg(test)]
mod tests {
    use super::*;

    const SET: &str = "SET-1";

    fn svc(name: &str, dev: &str, hw: &str) -> Plist {
        dict! {
            "UserDefinedName" => Plist::str(name),
            "Interface" => dict! { "DeviceName" => Plist::str(dev), "Hardware" => Plist::str(hw), "Type" => Plist::str("Ethernet") },
        }
    }

    /// Wi-Fi (en0) and iPhone USB (en10) ordered, Thunderbolt Bridge linked but unordered.
    fn snap() -> Snapshot {
        let mut services = Dict::new();
        services.insert("WIFI".into(), svc("Wi-Fi", "en0", "AirPort"));
        services.insert("IPHONE".into(), svc("iPhone USB", "en10", "Ethernet"));
        services.insert("TB".into(), svc("Thunderbolt Bridge", "bridge0", "Ethernet"));
        let link = |id: &str| dict! { "__LINK__" => Plist::str(format!("/NetworkServices/{id}")) };
        let set = dict! {
            "UserDefinedName" => Plist::str("Automatic"),
            "Network" => dict! {
                "Global" => dict! { "IPv4" => dict! {
                    "ServiceOrder" => Plist::Array(vec![Plist::str("WIFI"), Plist::str("IPHONE")]),
                    "Keep" => Plist::Int(7),
                } },
                "Service" => dict! { "WIFI" => link("WIFI"), "IPHONE" => link("IPHONE"), "TB" => link("TB") },
            },
        };
        let mut sets = Dict::new();
        sets.insert(SET.into(), set);
        Snapshot { current_set: format!("/Sets/{SET}"), services, sets }
    }

    /// Applies ops to a snapshot the way SCPreferencesPath* would (for chained plans).
    fn apply(s: &mut Snapshot, ops: &[Op]) {
        for op in ops {
            match op {
                Op::Set(p, v) => put(s, p, Some(v.clone())),
                Op::Link(p, t) => put(s, p, Some(dict! { "__LINK__" => Plist::str(t.clone()) })),
                Op::Remove(p) => put(s, p, None),
            }
        }
    }
    fn put(s: &mut Snapshot, path: &str, v: Option<Plist>) {
        let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        let root = match parts[0] {
            "NetworkServices" => &mut s.services,
            "Sets" => &mut s.sets,
            other => panic!("unexpected root {other}"),
        };
        let mut cur = root;
        for k in &parts[1..parts.len() - 1] {
            let e = cur.entry(k.to_string()).or_insert_with(|| Plist::Dict(Dict::new()));
            cur = match e {
                Plist::Dict(d) => d,
                _ => panic!("not a dict at {k}"),
            };
        }
        let last = parts[parts.len() - 1].to_string();
        match v {
            Some(v) => {
                cur.insert(last, v);
            }
            None => {
                cur.remove(&last);
            }
        }
    }

    fn order(s: &Snapshot) -> Vec<String> {
        s.order_of(SET)
    }

    #[test]
    fn ensure_creates_links_and_appends() {
        let mut s = snap();
        let (id, ops) = plan_ensure(&s, "rtwmac Wi-Fi", "feth60", "NEW");
        assert_eq!(id, "NEW");
        assert_eq!(ops.len(), 3, "{ops:?}");
        apply(&mut s, &ops);
        assert_eq!(order(&s), ["WIFI", "IPHONE", "NEW"]);
        assert_eq!(s.device_of("NEW"), Some("feth60"));
        assert_eq!(s.services["NEW"].str_at(&["Interface", "Hardware"]), Some("Ethernet"));
        assert_eq!(s.services["NEW"].str_at(&["IPv4", "ConfigMethod"]), Some("DHCP"));
        assert_eq!(s.services["NEW"].str_at(&["IPv6", "ConfigMethod"]), Some("Automatic"));
        assert!(s.services["NEW"].at(&["Interface", "HiddenConfiguration"]).is_none());
        // Other Global/IPv4 keys survive.
        assert_eq!(s.sets[SET].at(&["Network", "Global", "IPv4", "Keep"]), Some(&Plist::Int(7)));
        assert!(s.linked_in(SET, "NEW"));
        // Second run: nothing to do, same id.
        let (id2, ops2) = plan_ensure(&s, "other name", "feth60", "NEWER");
        assert_eq!(id2, "NEW");
        assert!(ops2.is_empty(), "{ops2:?}");
    }

    #[test]
    fn ensure_relinks_orphan() {
        let mut s = snap();
        s.services.insert("OLD".into(), svc("rtwmac Wi-Fi", "feth60", "Ethernet"));
        let (id, ops) = plan_ensure(&s, "x", "feth60", "NEW");
        assert_eq!(id, "OLD");
        assert!(matches!(&ops[0], Op::Link(p, _) if p.ends_with("/Service/OLD")));
        apply(&mut s, &ops);
        assert_eq!(order(&s), ["WIFI", "IPHONE", "OLD"]);
    }

    #[test]
    fn move_positions() {
        let mut s = snap();
        let (id, ops) = plan_ensure(&s, "r", "feth60", "NEW");
        apply(&mut s, &ops);
        let mv = |s: &mut Snapshot, p: Position| {
            let ops = plan_move(s, &id, &p).unwrap();
            apply(s, &ops);
            order(s)
        };
        assert_eq!(mv(&mut s, Position::First), ["NEW", "WIFI", "IPHONE"]);
        assert!(plan_move(&s, &id, &Position::First).unwrap().is_empty());
        assert_eq!(mv(&mut s, Position::AfterDevice("en0".into())), ["WIFI", "NEW", "IPHONE"]);
        assert_eq!(mv(&mut s, Position::BeforeDevice("en10".into())), ["WIFI", "NEW", "IPHONE"]);
        assert_eq!(mv(&mut s, Position::Last), ["WIFI", "IPHONE", "NEW"]);
        assert_eq!(mv(&mut s, Position::BeforeDevice("en0".into())), ["NEW", "WIFI", "IPHONE"]);
        // Anchor not in the order gets pinned at the end.
        assert_eq!(mv(&mut s, Position::AfterDevice("bridge0".into())), ["WIFI", "IPHONE", "TB", "NEW"]);
        assert!(plan_move(&s, &id, &Position::AfterDevice("en99".into())).is_err());
        assert!(plan_move(&s, &id, &Position::AfterDevice("feth60".into())).is_err());
    }

    #[test]
    fn remove_cleans_everything() {
        let mut s = snap();
        let (id, ops) = plan_ensure(&s, "r", "feth60", "NEW");
        apply(&mut s, &ops);
        let before = snap();
        let ops = plan_remove(&s, &id);
        apply(&mut s, &ops);
        assert_eq!(s, before);
        assert!(plan_remove(&s, &id).is_empty());
    }

    #[test]
    fn list_in_order() {
        let mut s = snap();
        let (_, ops) = plan_ensure(&s, "rtwmac Wi-Fi", "feth60", "NEW");
        apply(&mut s, &ops);
        let l = list(&s);
        let names: Vec<_> = l.iter().map(|i| (i.name.as_str(), i.order)).collect();
        assert_eq!(
            names,
            [("Wi-Fi", Some(1)), ("iPhone USB", Some(2)), ("rtwmac Wi-Fi", Some(3)), ("Thunderbolt Bridge", None)]
        );
        assert_eq!(l[0].hardware.as_deref(), Some("AirPort"));
        assert!(l.iter().all(|i| i.enabled));
    }

    #[test]
    fn uuid_shape() {
        let u = new_uuid();
        assert_eq!(u.len(), 36);
        assert_eq!(&u[14..15], "4");
        assert!(u.chars().all(|c| c == '-' || c.is_ascii_digit() || c.is_ascii_uppercase()));
        assert_ne!(u, new_uuid());
    }

    #[test]
    fn validates_names() {
        assert!(validate("x", "feth60").is_ok());
        assert!(validate("", "feth60").is_err());
        assert!(validate("x", "feth60; rm").is_err());
        assert!(validate("x", "0feth").is_err());
        assert!(validate("x", "").is_err());
    }

    /// Read-only against the real system preferences: must work without root.
    #[test]
    fn reads_live_preferences() {
        let l = NetService::list().expect("list services");
        assert!(!l.is_empty());
        assert!(NetService::find("feth-not-a-device").unwrap().is_none());
        let plan = NetService::plan_ensure("rtwmac test", "feth99").unwrap();
        if NetService::find("feth99").unwrap().is_none() {
            assert_eq!(plan.len(), 3, "{plan:?}");
        }
    }

    #[test]
    fn writes_need_root() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        match NetService::ensure("rtwmac test", "feth98") {
            Err(Error::PermissionDenied { .. }) => {}
            other => panic!("expected PermissionDenied, got {other:?}"),
        }
    }
}

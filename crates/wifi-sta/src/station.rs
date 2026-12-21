//! Sans-IO 802.11 station: scan -> auth -> assoc -> 4-way -> connected.
//!
//! Drive it with [`Station::rx`], [`Station::tick`], [`Station::send_eth`] and
//! drain [`Action`]s with [`Station::poll_action`] after every call.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::MacAddr;
use crate::ccmp::CcmpKey;
use crate::crypto;
use crate::data;
use crate::eapol::{SuppEvent, Supplicant, ETHERTYPE_EAPOL};
use crate::frames::{self, ba, flags, reason, subtype, Addba, SeqNum, TYPE_CTRL, TYPE_DATA, TYPE_MGMT};
use crate::ie;
use crate::parse::{self as bssparse, Bss, ChanWidth, HtCaps, Neighbor, Security, VhtCaps};
use crate::reorder::ReorderBuf;

/// What kind of frame a [`Action::Tx`] carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxKind {
    /// Management frame: send at a basic rate (1 Mb/s on 2.4 GHz, 6 Mb/s on 5 GHz).
    Mgmt,
    /// EAPOL handshake frame (data frame): send at a basic rate with retries.
    Eapol,
    /// Regular data.
    Data,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxHint {
    pub kind: TxKind,
    /// Group-addressed frame: do not wait for an ACK.
    pub no_ack: bool,
    /// QoS data frame on a TID with an established TX block-ack session:
    /// the hardware may aggregate it into an A-MPDU.
    pub ampdu: bool,
    /// TID of a QoS data frame (0 for management / non-QoS frames).
    pub tid: u8,
}

impl TxHint {
    pub fn mgmt(no_ack: bool) -> Self {
        TxHint { kind: TxKind::Mgmt, no_ack, ampdu: false, tid: 0 }
    }
}

/// What the hardware needs for firmware rate adaptation, derived from the
/// AP's beacon / association response intersected with our capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerInfo {
    pub bssid: MacAddr,
    pub aid: u16,
    /// Operating channel width of the link.
    pub width: ChanWidth,
    /// Common legacy rates in 500 kb/s units (no basic bit), ascending.
    pub legacy_rates: Vec<u8>,
    pub ht: bool,
    /// HT MCS 0-7 supported by both (bit n = MCS n).
    pub ht_mcs_mask: u8,
    pub vht: bool,
    /// Highest common 1SS VHT MCS (7, 8 or 9).
    pub vht_max_mcs_1ss: Option<u8>,
    pub sgi20: bool,
    pub sgi40: bool,
    pub sgi80: bool,
    /// The peer decodes LDPC (VHT RXLDPC, or HT LDPC coding for HT-only peers), so we
    /// may transmit LDPC-coded frames to it (rtw88: si->ldpc_en).
    pub ldpc: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkDownReason {
    UserDisconnect,
    /// Deauthenticated by the AP (reason code).
    Deauth(u16),
    /// Disassociated by the AP (reason code).
    Disassoc(u16),
    BeaconLoss,
    /// No matching BSS found during the scan.
    NotFound,
    /// SSID found, but only with a security mode we cannot do.
    Unsupported(Security),
    AuthRejected(u16),
    AuthTimeout,
    AssocRejected(u16),
    AssocTimeout,
    HandshakeTimeout,
    HandshakeFailed(u16),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Tx(Vec<u8>, TxHint),
    /// Tune to `primary` with a `width`-wide channel centered on `center`
    /// (== `primary` at 20 MHz; 5 GHz blocks: [`ChanWidth::center`]; 2.4 GHz
    /// 40 MHz: primary +/- 2 from the AP's HT Operation secondary offset).
    /// `scan`: a scan visit (also the return to the operating channel in
    /// between background-scan visits): no RF calibration for it, and beacons /
    /// probe responses of other BSSs must pass the RX filter. A switch with
    /// `scan = false` restores the BSSID filter.
    SetChannel { primary: u8, width: ChanWidth, center: u8, scan: bool },
    SetBssid(Option<MacAddr>),
    /// Peer capabilities for rate adaptation; emitted right before LinkUp.
    PeerCaps(PeerInfo),
    LinkUp,
    /// Emitted when a link goes down and also when a connection attempt fails
    /// (then without a preceding LinkUp). While a target network is set, the
    /// station retries on its own after `reconnect_delay`.
    LinkDown(LinkDownReason),
    /// Ethernet II frame for the host.
    DeliverEth(Vec<u8>),
    /// A scan pass finished; see [`Station::scan_results`].
    ScanDone,
    /// Moved to another AP of the same network (reassociation + fresh 4-way
    /// handshake) without taking the link down: same SSID, same subnet
    /// assumed, so the host keeps its addresses. Preceded by `PeerCaps` for
    /// the new AP.
    Roamed { from: MacAddr, to: MacAddr },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanChannel {
    pub channel: u8,
    /// DFS / restricted: listen only, never send probe requests.
    pub passive: bool,
}

/// 2.4 GHz 1-11 active, 12-13 passive; 5 GHz UNII-1/3 active, DFS passive.
pub fn default_channels() -> Vec<ScanChannel> {
    let mut v = Vec::new();
    for c in 1..=13u8 {
        v.push(ScanChannel { channel: c, passive: c > 11 });
    }
    for c in [36u8, 40, 44, 48] {
        v.push(ScanChannel { channel: c, passive: false });
    }
    for c in [52u8, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144] {
        v.push(ScanChannel { channel: c, passive: true });
    }
    for c in [149u8, 153, 157, 161, 165] {
        v.push(ScanChannel { channel: c, passive: false });
    }
    v
}

#[derive(Debug, Clone)]
pub struct StationConfig {
    pub mac: MacAddr,
    /// 32 bytes from the OS CSPRNG; used to derive SNonces.
    pub rng_seed: [u8; 32],
    pub channels: Vec<ScanChannel>,
    pub active_dwell: Duration,
    pub passive_dwell: Duration,
    pub auth_timeout: Duration,
    pub assoc_timeout: Duration,
    /// Attempts per auth/assoc step.
    pub max_tries: u8,
    pub handshake_timeout: Duration,
    /// No frame from the AP for this long while connected -> LinkDown.
    pub beacon_loss_timeout: Duration,
    pub reconnect_delay: Duration,
    /// Give up on a missing MPDU in an RX block-ack window after this long.
    pub reorder_timeout: Duration,
    /// Request TX block-ack sessions (A-MPDU) with HT APs.
    pub tx_ampdu: bool,
    /// Accept the AP's ADDBA requests (RX A-MPDU with reordering).
    pub rx_ampdu: bool,
    /// Pack frames of one [`Station::send_eth_batch`] for the same TID into
    /// A-MSDUs (inside A-MPDUs) when the AP agreed to A-MSDU in the TID's
    /// block-ack session (we offer it in our ADDBA requests).
    pub tx_amsdu: bool,
    /// Use 40 MHz on 2.4 GHz when the AP operates HT40 there and 20/40
    /// coexistence allows it (see [`Bss::op_width`]).
    pub ht40_2g: bool,
    pub roam: RoamConfig,
    /// Before using TX A-MSDU with an AP, check that it really de-aggregates
    /// them: send a broadcast probe once as a plain MSDU and once inside an
    /// A-MSDU; the AP relays both back to the BSS. If only the plain one comes
    /// back, A-MSDU stays off for this association. (Seen on a mesh node that
    /// accepts A-MSDU in ADDBA and silently drops every A-MSDU.) Off by
    /// default: the probes are visible on the LAN (ethertype 0x88b5).
    pub amsdu_probe: bool,
}

/// Roaming between APs of the network we are connected to.
///
/// While connected, the station smooths the AP's RSSI (beacons + data). When
/// it is below `rssi_threshold` (every `weak_scan_interval`), when the link is
/// on 2.4 GHz (every `band_scan_interval`, looking for a usable 5 GHz AP), or
/// when the current AP is in `avoid`, it scans in the background: a few
/// channels per visit (`chans_per_visit` x `dwell`) with `home_time` on the
/// operating channel in between. Before each visit it sends a null-data frame
/// with the power-management bit set so the AP buffers our traffic, and one
/// with PM clear when it is back; outbound frames are held meanwhile. With
/// 802.11k the channels come from the AP's neighbor report. A candidate of
/// the same SSID whose score ([`bss_score`]: RSSI + 5 GHz / width bonus) beats
/// the current AP by `hysteresis` gets a reassociation + new 4-way handshake
/// ([`Action::Roamed`], no LinkDown). On beacon loss the station roams to the
/// best fresh candidate, or scans all channels first, before giving up.
#[derive(Debug, Clone)]
pub struct RoamConfig {
    pub enabled: bool,
    /// Smoothed RSSI (dBm) below which background scans run.
    pub rssi_threshold: i8,
    /// Score margin (dB) a candidate needs over the current AP.
    pub hysteresis: i32,
    pub weak_scan_interval: Duration,
    /// Background scan interval while on 2.4 GHz (None: never).
    pub band_scan_interval: Option<Duration>,
    /// Off-channel time per active channel.
    pub dwell: Duration,
    /// Off-channel time per passive (DFS) channel; these are visited only
    /// when a neighbor report lists them.
    pub passive_dwell: Duration,
    pub chans_per_visit: usize,
    /// Time on the operating channel between off-channel visits.
    pub home_time: Duration,
    /// Wait after the PM=1 null frame before leaving the channel.
    pub pm_settle: Duration,
    /// No roaming decisions this soon after a join or roam (except for
    /// beacon loss and `avoid`).
    pub min_interval: Duration,
    /// Candidates seen longer ago than this are forgotten.
    pub cand_max_age: Duration,
    /// BSSIDs never joined; being on one starts a roam right away.
    pub avoid: Vec<MacAddr>,
    /// Outbound frames held while away from the channel / roaming.
    pub hold_max: usize,
}

impl Default for RoamConfig {
    fn default() -> Self {
        RoamConfig {
            enabled: true,
            rssi_threshold: -70,
            hysteresis: 8,
            weak_scan_interval: Duration::from_secs(10),
            band_scan_interval: Some(Duration::from_secs(60)),
            dwell: Duration::from_millis(40),
            passive_dwell: Duration::from_millis(110),
            chans_per_visit: 2,
            home_time: Duration::from_millis(300),
            pm_settle: Duration::from_millis(10),
            min_interval: Duration::from_secs(15),
            cand_max_age: Duration::from_secs(30),
            avoid: Vec::new(),
            hold_max: 512,
        }
    }
}

/// Roaming counters (cumulative) and the last roam.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoamStats {
    pub bg_scans: u64,
    pub off_channel_visits: u64,
    pub roams: u64,
    pub roam_failures: u64,
    /// Roams started by beacon loss.
    pub loss_roams: u64,
    /// (from, to, time from the roam decision to the end of the 4-way).
    pub last: Option<(MacAddr, MacAddr, Duration)>,
    /// Frames dropped because the hold queue was full.
    pub held_drops: u64,
}

impl StationConfig {
    pub fn new(mac: MacAddr, rng_seed: [u8; 32]) -> Self {
        StationConfig {
            mac,
            rng_seed,
            channels: default_channels(),
            active_dwell: Duration::from_millis(60),
            passive_dwell: Duration::from_millis(130),
            auth_timeout: Duration::from_millis(300),
            assoc_timeout: Duration::from_millis(300),
            max_tries: 3,
            handshake_timeout: Duration::from_secs(5),
            beacon_loss_timeout: Duration::from_secs(8),
            reconnect_delay: Duration::from_secs(2),
            reorder_timeout: Duration::from_millis(100),
            tx_ampdu: true,
            rx_ampdu: true,
            tx_amsdu: true,
            ht40_2g: true,
            roam: RoamConfig::default(),
            amsdu_probe: false,
        }
    }
}

/// Coarse public state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Idle,
    Scanning,
    Authenticating,
    Associating,
    Handshake,
    Connected,
    /// Waiting to retry a connection.
    Backoff,
}

#[derive(Debug)]
enum St {
    Idle,
    Scanning { idx: usize, until: Instant },
    Auth { tries: u8, until: Instant },
    Assoc { tries: u8, until: Instant },
    Handshake { until: Instant },
    Connected,
    Backoff { until: Instant },
}

/// Our receive buffer size for RX block-ack sessions.
const RX_BA_BUF: u16 = 64;
const TX_BA_BUF: u16 = 64;
const ADDBA_TIMEOUT: Duration = Duration::from_secs(1);
const ADDBA_TRIES: u8 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TxBa {
    Off,
    Pending { token: u8, tries: u8, until: Instant },
    Active,
    Declined,
}

/// TX A-MSDU check with the current AP (see `StationConfig::amsdu_probe`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AmsduCheck {
    Untested,
    /// `seen`: bit n = probe n came back (see `send_amsdu_probe`).
    Probing { tid: u8, tries: u8, until: Instant, seen: u8 },
    Works,
    Broken,
}

/// Ethertype (IEEE 802 local experimental) + magic of the A-MSDU probe.
const PROBE_ETHERTYPE: u16 = 0x88b5;
const PROBE_MAGIC: &[u8; 12] = b"rtwmac-amsdu";
const PROBE_TIMEOUT: Duration = Duration::from_millis(500);

/// A-MSDU verdict from the probes that came back: the unicast pair decides if
/// the AP relays unicast to us, else the broadcast pair; None = nothing to
/// compare against (yet).
fn probe_verdict(seen: u8) -> Option<bool> {
    if seen & (1 << 3) != 0 {
        Some(seen & 0b11_0000 != 0)
    } else if seen & 1 != 0 {
        Some(seen & 0b110 != 0)
    } else {
        None
    }
}

/// Background scan in progress (while connected).
#[derive(Debug)]
struct BgScan {
    /// Channels still to visit.
    chans: VecDeque<ScanChannel>,
    phase: BgPhase,
    /// Beacon loss: no PM frames, no returns to the (dead) operating channel.
    lost: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BgPhase {
    /// On the operating channel until the next visit.
    Home { until: Instant },
    /// PM=1 null sent; leave at `until`.
    Leaving { until: Instant },
    /// Off channel; `left` more channels in this visit.
    Away { left: usize, until: Instant },
}

/// Decrypted unicast data frame waiting for in-order delivery, with its
/// CCMP PN (None if it was not protected) and replay counter index.
type RxItem = (Vec<u8>, Option<(u64, usize)>);

#[derive(Debug, Clone)]
struct Target {
    ssid: Vec<u8>,
    pmk: Option<[u8; 32]>,
}

pub struct Station {
    cfg: StationConfig,
    now: Instant,
    st: St,
    actions: VecDeque<Action>,
    seq: SeqNum,
    target: Option<Target>,
    scan_for_connect: bool,
    scan_results: Vec<Bss>,
    bss: Option<Bss>,
    aid: u16,
    qos: bool,
    supp: Option<Supplicant>,
    ptk: Option<CcmpKey>,
    gtk: [Option<CcmpKey>; 4],
    gtk_raw: [Option<[u8; 16]>; 4],
    last_from_ap: Instant,
    last_rx_seq: Option<u16>,
    link_up: bool,
    nonce_ctr: u64,
    width: ChanWidth,
    /// Per-TID QoS data sequence counters.
    tid_seq: [SeqNum; 8],
    rx_ba: [Option<ReorderBuf<RxItem>>; 8],
    tx_ba: [TxBa; 8],
    /// The AP accepted A-MSDU in the TID's TX block-ack session.
    tx_ba_amsdu: [bool; 8],
    ba_token: u8,
    ctr: RxCounters,
    /// Smoothed RSSI of the current AP, dBm x 16.
    rssi_avg: Option<i32>,
    bg: Option<BgScan>,
    /// Same-SSID BSSs seen by background scans, with when.
    roam_cands: Vec<(Bss, Instant)>,
    neighbors: Vec<Neighbor>,
    rm_token: u8,
    /// Next check whether a background scan is due.
    next_roam_check: Instant,
    /// Last background scan start by trigger: weak signal / band.
    last_bg_scan: Option<Instant>,
    /// Join or roam completed (link up) at.
    joined_at: Instant,
    force_bg_scan: bool,
    /// Roam in progress: (AP we left, decision time, beacon-loss roam).
    roaming: Option<(MacAddr, Instant, bool)>,
    /// Outbound Ethernet frames held while off channel / roaming.
    held: VecDeque<Vec<u8>>,
    avoid: Vec<MacAddr>,
    /// BSSIDs a roam to failed, until when.
    roam_fail: Vec<(MacAddr, Instant)>,
    roam_stats: RoamStats,
    amsdu_check: AmsduCheck,
    probe_nonce: u32,
    amsdu_seen: u8,
}

/// RX path debug counters (cumulative).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RxCounters {
    /// Data frames from our AP addressed to us (unicast + group).
    pub data_rx: u64,
    /// Non-BA unicast retransmissions dropped as duplicates.
    pub dup_drops: u64,
    /// Frames dropped by the reorder buffer as old / duplicate.
    pub reorder_old_drops: u64,
    /// CCMP PN replay drops (retransmissions of already released frames,
    /// before or after reordering).
    pub replay_drops: u64,
    /// MIC / decrypt failures (unicast + group) and frames without a key.
    pub decrypt_fails: u64,
    /// Length of the last frame that failed decryption (debug).
    pub decrypt_fail_last_len: u64,
    /// Times the reorder timeout skipped a hole.
    pub reorder_timeouts: u64,
    /// Frames released because of a reorder timeout.
    pub reorder_timeout_frames: u64,
    /// Sequence numbers given up (holes skipped) by timeouts.
    pub reorder_holes: u64,
    /// Block Ack Requests received / holes skipped because of them.
    pub bars: u64,
    pub bar_holes: u64,
    /// Ethernet frames handed to the host.
    pub delivered: u64,
}

impl Station {
    pub fn new(cfg: StationConfig, now: Instant) -> Self {
        Station {
            now,
            st: St::Idle,
            actions: VecDeque::new(),
            seq: SeqNum::new(0),
            target: None,
            scan_for_connect: false,
            scan_results: Vec::new(),
            bss: None,
            aid: 0,
            qos: false,
            supp: None,
            ptk: None,
            gtk: Default::default(),
            gtk_raw: [None; 4],
            last_from_ap: now,
            last_rx_seq: None,
            link_up: false,
            nonce_ctr: 0,
            width: ChanWidth::W20,
            tid_seq: Default::default(),
            rx_ba: Default::default(),
            tx_ba: [TxBa::Off; 8],
            tx_ba_amsdu: [false; 8],
            ba_token: 0,
            ctr: RxCounters::default(),
            rssi_avg: None,
            bg: None,
            roam_cands: Vec::new(),
            neighbors: Vec::new(),
            rm_token: 0,
            next_roam_check: now,
            last_bg_scan: None,
            joined_at: now,
            force_bg_scan: false,
            roaming: None,
            held: VecDeque::new(),
            avoid: Vec::new(),
            roam_fail: Vec::new(),
            roam_stats: RoamStats::default(),
            amsdu_check: AmsduCheck::Untested,
            probe_nonce: 0,
            amsdu_seen: 0,
            cfg,
        }
        .init_avoid()
    }

    fn init_avoid(mut self) -> Self {
        self.avoid = self.cfg.roam.avoid.clone();
        self
    }

    pub fn mac(&self) -> MacAddr {
        self.cfg.mac
    }

    pub fn state(&self) -> State {
        match self.st {
            St::Idle => State::Idle,
            St::Scanning { .. } => State::Scanning,
            St::Auth { .. } => State::Authenticating,
            St::Assoc { .. } => State::Associating,
            St::Handshake { .. } => State::Handshake,
            St::Connected => State::Connected,
            St::Backoff { .. } => State::Backoff,
        }
    }

    pub fn is_link_up(&self) -> bool {
        self.link_up
    }

    /// The BSS we are joining / joined.
    pub fn bss(&self) -> Option<&Bss> {
        self.bss.as_ref()
    }

    pub fn aid(&self) -> u16 {
        self.aid
    }

    /// RX path counters.
    pub fn rx_counters(&self) -> RxCounters {
        self.ctr
    }

    /// Smoothed RSSI (dBm) of the current AP from its beacons and data frames.
    pub fn rssi_avg(&self) -> Option<i8> {
        self.rssi_avg.map(|r| (r / 16) as i8)
    }

    pub fn roam_stats(&self) -> RoamStats {
        self.roam_stats.clone()
    }

    /// 802.11k neighbors reported by the current (or last) AP.
    pub fn neighbors(&self) -> &[Neighbor] {
        &self.neighbors
    }

    /// Same-SSID BSSs seen by background scans (with when).
    pub fn roam_candidates(&self) -> &[(Bss, Instant)] {
        &self.roam_cands
    }

    /// Run a background scan (and roam if it finds a better AP) as soon as
    /// possible, ignoring the RSSI threshold and `min_interval`.
    pub fn request_roam_scan(&mut self) {
        self.force_bg_scan = true;
        self.next_roam_check = self.now;
    }

    /// Replace the avoid list (BSSIDs never joined). If the current AP is on
    /// it, the station scans and roams away right away.
    pub fn set_avoid(&mut self, avoid: Vec<MacAddr>) {
        self.avoid = avoid;
        self.next_roam_check = self.now;
    }

    /// Background scan running or roam in progress.
    pub fn is_roaming(&self) -> bool {
        self.roaming.is_some()
    }

    /// Operating channel width of the current BSS (W20 when not joined).
    pub fn chan_width(&self) -> ChanWidth {
        self.width
    }

    /// Is a TX block-ack session (A-MPDU) up on `tid`?
    pub fn tx_ampdu_active(&self, tid: u8) -> bool {
        self.tx_ba.get(tid as usize) == Some(&TxBa::Active)
    }

    /// Is A-MSDU TX (inside A-MPDU) enabled on `tid`: an active TX block-ack
    /// session in which the AP accepted A-MSDUs, and `tx_amsdu` configured?
    pub fn tx_amsdu_active(&self, tid: u8) -> bool {
        self.cfg.tx_amsdu
            && self.tx_ampdu_active(tid)
            && self.tx_ba_amsdu[tid as usize & 7]
            && (self.amsdu_check == AmsduCheck::Works || !self.cfg.amsdu_probe)
    }

    /// Result of the A-MSDU check with the current AP: Some(true) works,
    /// Some(false) the AP drops A-MSDUs (A-MSDU TX off), None not known yet.
    pub fn amsdu_verified(&self) -> Option<bool> {
        match self.amsdu_check {
            AmsduCheck::Works => Some(true),
            AmsduCheck::Broken => Some(false),
            _ => None,
        }
    }

    /// Largest A-MSDU we may send to the AP (0 = none): our own limit and
    /// the AP's HT / VHT limits.
    pub fn tx_amsdu_max(&self) -> usize {
        let Some(b) = self.bss.as_ref() else { return 0 };
        let vht = b.vht_caps.filter(|_| b.is_5ghz());
        data::OWN_MAX_AMSDU.min(data::peer_max_amsdu(b.ht_caps.as_ref().filter(|_| b.ht), vht.as_ref()))
    }

    /// Window start of the RX block-ack session on `tid`, if one is up.
    pub fn rx_ba_head(&self, tid: u8) -> Option<u16> {
        self.rx_ba.get(tid as usize)?.as_ref().map(|r| r.head())
    }

    /// BSSes collected by the last (or current) scan.
    pub fn scan_results(&self) -> &[Bss] {
        &self.scan_results
    }

    pub fn poll_action(&mut self) -> Option<Action> {
        self.actions.pop_front()
    }

    pub fn drain_actions(&mut self) -> impl Iterator<Item = Action> + '_ {
        self.actions.drain(..)
    }

    /// Scan all configured channels without connecting; ends with
    /// [`Action::ScanDone`]. Ignored while connected/connecting.
    pub fn scan(&mut self) {
        if matches!(self.st, St::Idle | St::Backoff { .. }) && self.target.is_none() {
            self.start_scan(false);
        }
    }

    /// Connect to `ssid`; `passphrase = None` for an open network. Derives the
    /// PMK (4096 PBKDF2 iterations) synchronously.
    pub fn connect(&mut self, ssid: &[u8], passphrase: Option<&[u8]>) {
        let pmk = passphrase.map(|p| crypto::pmk_from_passphrase(p, ssid));
        self.connect_with_pmk(ssid, pmk);
    }

    /// Like [`connect`](Self::connect) with a precomputed PMK (e.g. a 64-hex-digit PSK).
    pub fn connect_with_pmk(&mut self, ssid: &[u8], pmk: Option<[u8; 32]>) {
        self.leave(reason::DEAUTH_LEAVING, Some(LinkDownReason::UserDisconnect));
        if self.target.as_ref().is_none_or(|t| t.ssid != ssid) {
            self.roam_cands.clear();
            self.neighbors.clear();
        }
        self.target = Some(Target { ssid: ssid.to_vec(), pmk });
        self.start_scan(true);
    }

    /// Leave the network (deauth) and stop reconnecting.
    pub fn disconnect(&mut self) {
        self.target = None;
        self.leave(reason::DEAUTH_LEAVING, Some(LinkDownReason::UserDisconnect));
        self.st = St::Idle;
    }

    /// Advance timers.
    pub fn tick(&mut self, now: Instant) {
        self.now = now;
        if matches!(self.st, St::Handshake { .. } | St::Connected) {
            self.tick_ba();
        }
        match self.st {
            St::Scanning { idx, until } if now >= until => {
                if idx + 1 < self.cfg.channels.len() {
                    self.enter_scan_channel(idx + 1);
                } else {
                    self.finish_scan();
                }
            }
            St::Auth { tries, until } if now >= until => {
                if tries < self.cfg.max_tries {
                    self.send_auth(tries + 1);
                } else {
                    self.fail(LinkDownReason::AuthTimeout, None);
                }
            }
            St::Assoc { tries, until } if now >= until => {
                if tries < self.cfg.max_tries {
                    self.send_assoc(tries + 1);
                } else {
                    self.fail(LinkDownReason::AssocTimeout, Some(reason::DEAUTH_LEAVING));
                }
            }
            St::Handshake { until } if now >= until => {
                self.fail(LinkDownReason::HandshakeTimeout, Some(reason::FOURWAY_TIMEOUT));
            }
            St::Connected => self.tick_connected(),
            St::Backoff { until } if now >= until => {
                if self.target.is_some() {
                    self.start_scan(true);
                } else {
                    self.st = St::Idle;
                }
            }
            _ => {}
        }
    }

    /// Outbound Ethernet II frame from the host. Dropped unless connected.
    pub fn send_eth(&mut self, eth: &[u8]) {
        if self.holding() {
            return self.hold(eth);
        }
        if !matches!(self.st, St::Connected) {
            return;
        }
        let Some(bssid) = self.bss.as_ref().map(|b| b.bssid) else { return };
        let tid = self.qos.then(|| data::eth_priority(eth));
        // Start a TX BA session before numbering the frame so its SSN covers it.
        if let Some(t) = tid
            && self.tx_ba[t as usize] == TxBa::Off
        {
            self.start_tx_ba(t);
        }
        let seq = match tid {
            Some(t) => self.tid_seq[t as usize].next_ctrl(),
            None => self.seq.next_ctrl(),
        };
        let Some(mut f) = data::eth_to_80211(eth, &bssid, &self.cfg.mac, tid, seq) else { return };
        if let Some(k) = self.ptk.as_mut() {
            if k.encrypt(&mut f).is_err() {
                return;
            }
        } else if self.target.as_ref().is_some_and(|t| t.pmk.is_some()) {
            return;
        }
        let (ampdu, t) = match tid {
            Some(t) => (self.tx_ba[t as usize] == TxBa::Active, t),
            None => (false, 0),
        };
        self.actions.push_back(Action::Tx(f, TxHint { kind: TxKind::Data, no_ack: false, ampdu, tid: t }));
    }

    /// Several outbound Ethernet II frames that are ready now (e.g. one read
    /// from the host interface). With `tx_amsdu`, frames for the same TID are
    /// packed into A-MSDUs (one CCMP-protected QoS data MPDU each) where the
    /// TID's block-ack session allows it; nothing is held back for later
    /// traffic. EAPOL, multicast-DA and oversized frames go out alone.
    pub fn send_eth_batch<'a>(&mut self, frames: impl IntoIterator<Item = &'a [u8]>) {
        if self.holding() {
            for f in frames {
                self.hold(f);
            }
            return;
        }
        let max = if self.cfg.tx_amsdu && self.qos && matches!(self.st, St::Connected) { self.tx_amsdu_max() } else { 0 };
        let keyed = self.ptk.is_some() || self.target.as_ref().is_some_and(|t| t.pmk.is_none());
        if max == 0 || !keyed {
            for f in frames {
                self.send_eth(f);
            }
            return;
        }
        let plan = data::plan_amsdu(frames, |e| {
            if e.len() < 14 {
                return (None, 0);
            }
            let tid = data::eth_priority(e);
            let da: MacAddr = e[0..6].try_into().unwrap();
            let ok = !frames::is_multicast(&da) && self.tx_amsdu_active(tid);
            (Some(tid), if ok { max } else { 0 })
        });
        for u in plan {
            match u {
                data::TxUnit::Single(f) => self.send_eth(f),
                data::TxUnit::Amsdu(tid, v) => self.send_amsdu(tid, &v),
            }
        }
    }

    fn send_amsdu(&mut self, tid: u8, eths: &[&[u8]]) {
        let Some(bssid) = self.bss.as_ref().map(|b| b.bssid) else { return };
        let seq = self.tid_seq[tid as usize].next_ctrl();
        let own = self.cfg.mac;
        let mut f = data::amsdu_to_80211(flags::TO_DS, &bssid, &own, &bssid, tid, seq, Some(&own), eths);
        if let Some(k) = self.ptk.as_mut()
            && k.encrypt(&mut f).is_err()
        {
            return;
        }
        self.actions.push_back(Action::Tx(f, TxHint { kind: TxKind::Data, no_ack: false, ampdu: true, tid }));
    }

    /// Received 802.11 frame (no FCS).
    pub fn rx(&mut self, f: &[u8], rssi: i8, channel: u8) {
        self.note_rssi(f, rssi);
        if f.len() >= 24 && frames::frame_type(f) == TYPE_DATA {
            return self.rx_data(std::borrow::Cow::Borrowed(f));
        }
        self.rx_other(f, rssi, channel);
    }

    /// Like [`Station::rx`], taking ownership of the frame buffer: data frames
    /// are decrypted and converted to Ethernet in place without a copy.
    pub fn rx_owned(&mut self, f: Vec<u8>, rssi: i8, channel: u8) {
        self.note_rssi(&f, rssi);
        if f.len() >= 24 && frames::frame_type(&f) == TYPE_DATA {
            return self.rx_data(std::borrow::Cow::Owned(f));
        }
        self.rx_other(&f, rssi, channel);
    }

    fn rx_other(&mut self, f: &[u8], rssi: i8, channel: u8) {
        if f.len() < 16 {
            return;
        }
        match frames::frame_type(f) {
            TYPE_MGMT if f.len() >= 24 => self.rx_mgmt(f, rssi, channel),
            TYPE_CTRL => self.rx_ctrl(f),
            _ => {}
        }
    }

    // ---- scanning ----

    fn start_scan(&mut self, for_connect: bool) {
        self.scan_for_connect = for_connect;
        self.scan_results.clear();
        self.actions.push_back(Action::SetBssid(None));
        if self.cfg.channels.is_empty() {
            self.st = St::Scanning { idx: 0, until: self.now };
            self.finish_scan();
            return;
        }
        self.enter_scan_channel(0);
    }

    fn enter_scan_channel(&mut self, idx: usize) {
        let sc = self.cfg.channels[idx];
        self.actions.push_back(Action::SetChannel { primary: sc.channel, width: ChanWidth::W20, center: sc.channel, scan: true });
        let dwell = if sc.passive {
            self.cfg.passive_dwell
        } else {
            let band5 = sc.channel > 14;
            let p = frames::probe_request(&self.cfg.mac, None, None, band5, self.seq.next_ctrl());
            self.actions.push_back(Action::Tx(p, TxHint::mgmt(true)));
            if let Some(t) = self.target.as_ref().filter(|_| self.scan_for_connect) {
                let p = frames::probe_request(&self.cfg.mac, None, Some(&t.ssid), band5, self.seq.next_ctrl());
                self.actions.push_back(Action::Tx(p, TxHint::mgmt(true)));
            }
            self.cfg.active_dwell
        };
        self.st = St::Scanning { idx, until: self.now + dwell };
    }

    fn record_bss(&mut self, mut b: Bss) {
        if let Some(e) = self.scan_results.iter_mut().find(|e| e.bssid == b.bssid) {
            if b.ssid.iter().all(|&c| c == 0) && !e.ssid.is_empty() {
                b.ssid = std::mem::take(&mut e.ssid); // hidden SSID beacon after probe resp
            }
            *e = b;
        } else {
            self.scan_results.push(b);
        }
    }

    fn finish_scan(&mut self) {
        self.actions.push_back(Action::ScanDone);
        if !self.scan_for_connect {
            self.st = St::Idle;
            return;
        }
        let Some(t) = self.target.clone() else {
            self.st = St::Idle;
            return;
        };
        let usable = |b: &Bss| match t.pmk {
            Some(_) => b.wpa2_psk_usable(),
            None => b.security == Security::Open,
        };
        let now = self.now;
        self.roam_fail.retain(|(_, until)| *until > now);
        let ok = |b: &&Bss| b.ssid == t.ssid && usable(b);
        let allowed = |b: &&Bss| !self.avoid.contains(&b.bssid) && !self.roam_fail.iter().any(|(m, _)| *m == b.bssid);
        // Avoided / recently failed BSSs only when nothing else is there.
        let best = self
            .scan_results
            .iter()
            .filter(ok)
            .filter(allowed)
            .max_by_key(|b| bss_score(b))
            .or_else(|| self.scan_results.iter().filter(ok).max_by_key(|b| bss_score(b)))
            .cloned();
        match best {
            Some(b) => self.start_join(b),
            None => {
                let r = match self.scan_results.iter().find(|b| b.ssid == t.ssid) {
                    Some(b) => LinkDownReason::Unsupported(b.security),
                    None => LinkDownReason::NotFound,
                };
                self.fail(r, None);
            }
        }
    }

    // ---- join ----

    fn start_join(&mut self, b: Bss) {
        self.width = b.op_width();
        if !b.is_5ghz() && !self.cfg.ht40_2g {
            self.width = ChanWidth::W20;
        }
        let center = b.center_for(self.width);
        self.actions.push_back(Action::SetChannel { primary: b.channel, width: self.width, center, scan: false });
        self.actions.push_back(Action::SetBssid(Some(b.bssid)));
        self.qos = b.wmm;
        self.bss = Some(b);
        self.last_from_ap = self.now;
        self.send_auth(1);
    }

    fn send_auth(&mut self, tries: u8) {
        let bssid = self.bss.as_ref().unwrap().bssid;
        let f = frames::auth_open(&bssid, &self.cfg.mac, self.seq.next_ctrl());
        self.tx_mgmt(f);
        self.st = St::Auth { tries, until: self.now + self.cfg.auth_timeout };
    }

    fn own_rsn_ie(&self) -> Option<Vec<u8>> {
        let t = self.target.as_ref()?;
        t.pmk?;
        let b = self.bss.as_ref()?;
        Some(ie::build_rsn_psk(b.rsn.as_ref()?.group))
    }

    fn send_assoc(&mut self, tries: u8) {
        let rsn = self.own_rsn_ie();
        let b = self.bss.as_ref().unwrap();
        let ssid = self.target.as_ref().map(|t| t.ssid.clone()).unwrap_or_default();
        let f = frames::assoc_request(&frames::AssocParams {
            bssid: b.bssid,
            sa: self.cfg.mac,
            ssid: &ssid,
            band5: b.is_5ghz(),
            ap_rates: &b.rates,
            rsn_ie: rsn.as_deref(),
            ht: b.ht,
            ht40: b.is_5ghz() || self.width >= ChanWidth::W40,
            vht: b.is_5ghz() && b.vht,
            wmm: b.wmm,
            spectrum_mgmt: b.is_5ghz() && b.capability & frames::CAP_SPECTRUM_MGMT != 0,
            listen_interval: 10,
            seq_ctrl: self.seq.next_ctrl(),
            current_ap: self.roaming.map(|(from, _, _)| from),
            rrm: b.neighbor_reports(),
        });
        self.tx_mgmt(f);
        self.st = St::Assoc { tries, until: self.now + self.cfg.assoc_timeout };
    }

    fn associated(&mut self, aid: u16) {
        self.aid = aid & 0x3fff;
        self.last_rx_seq = None;
        let pmk = self.target.as_ref().and_then(|t| t.pmk);
        match pmk {
            Some(pmk) => {
                let b = self.bss.as_ref().unwrap();
                self.nonce_ctr += 1;
                let snonce = crypto::gen_nonce(&self.cfg.rng_seed, &self.cfg.mac, self.nonce_ctr);
                let own = self.own_rsn_ie().unwrap_or_default();
                self.supp = Some(Supplicant::new(pmk, b.bssid, self.cfg.mac, own, b.rsn_ie.clone(), snonce));
                self.st = St::Handshake { until: self.now + self.cfg.handshake_timeout };
            }
            None => self.set_connected(),
        }
    }

    fn set_connected(&mut self) {
        self.st = St::Connected;
        self.last_from_ap = self.now;
        let roamed = self.roaming.take();
        if !self.link_up || roamed.is_some() {
            if let Some(p) = self.peer_info() {
                self.actions.push_back(Action::PeerCaps(p));
            }
            let to = self.bss.as_ref().map(|b| b.bssid).unwrap_or_default();
            match roamed {
                Some((from, t0, _)) if self.link_up => {
                    self.roam_stats.roams += 1;
                    self.roam_stats.last = Some((from, to, self.now.saturating_duration_since(t0)));
                    self.actions.push_back(Action::Roamed { from, to });
                    self.send_l2_update();
                }
                _ => self.actions.push_back(Action::LinkUp),
            }
            self.link_up = true;
            self.joined_at = self.now;
            self.next_roam_check = self.now + Duration::from_secs(1);
            self.rssi_avg = self.bss.as_ref().map(|b| b.rssi as i32 * 16);
            if self.qos {
                self.start_tx_ba(0);
            }
            self.request_neighbors();
            self.release_held();
        }
    }

    /// Capabilities shared with the current AP (see [`PeerInfo`]).
    pub fn peer_info(&self) -> Option<PeerInfo> {
        let b = self.bss.as_ref()?;
        let ours: &[u8] = if b.is_5ghz() { &frames::RATES_5G } else { &frames::RATES_2G };
        let mut legacy_rates: Vec<u8> =
            ours.iter().copied().filter(|r| b.rates.iter().any(|a| a & 0x7f == *r)).collect();
        legacy_rates.sort_unstable();
        let htc = b.ht_caps.filter(|_| b.ht);
        let ht_mcs_mask = htc.map(|h| h.rx_mcs[0]).unwrap_or(0);
        let ht = htc.is_some() && ht_mcs_mask != 0;
        let cap = htc.map(|h| h.cap_info).unwrap_or(0);
        let vhtc = b.vht_caps.filter(|_| ht && b.is_5ghz());
        let vht_max_mcs_1ss = vhtc.and_then(|v| v.max_mcs_1ss());
        let vht = vht_max_mcs_1ss.is_some();
        Some(PeerInfo {
            bssid: b.bssid,
            aid: self.aid,
            width: self.width,
            legacy_rates,
            ht,
            ht_mcs_mask,
            vht,
            vht_max_mcs_1ss,
            sgi20: ht && cap & bssparse::HT_CAP_SGI20 != 0,
            sgi40: ht && self.width >= ChanWidth::W40 && cap & bssparse::HT_CAP_SGI40 != 0,
            sgi80: vht
                && self.width == ChanWidth::W80
                && vhtc.is_some_and(|v| v.cap_info & bssparse::VHT_CAP_SGI80 != 0),
            ldpc: if vht {
                vhtc.is_some_and(|v| v.cap_info & bssparse::VHT_CAP_RXLDPC != 0)
            } else {
                ht && cap & bssparse::HT_CAP_LDPC != 0
            },
        })
    }

    // ---- block ack ----

    fn start_tx_ba(&mut self, tid: u8) {
        if !self.cfg.tx_ampdu || !self.qos || !self.bss.as_ref().is_some_and(|b| b.ht) || tid > 7 {
            self.tx_ba[tid as usize & 7] = TxBa::Declined;
            return;
        }
        self.send_addba_req(tid, 1);
    }

    fn send_addba_req(&mut self, tid: u8, tries: u8) {
        let Some(bssid) = self.bss.as_ref().map(|b| b.bssid) else { return };
        self.ba_token = self.ba_token.wrapping_add(1).max(1);
        let token = self.ba_token;
        // SSN: the next sequence number this TID will use.
        let ssn = self.tid_seq[tid as usize].clone().next_ctrl() >> 4;
        let a = Addba { token, status: 0, amsdu: self.cfg.tx_amsdu, tid, buf_size: TX_BA_BUF, timeout: 0, ssn };
        let f = frames::addba_request(&bssid, &self.cfg.mac, &a, self.seq.next_ctrl());
        self.tx_mgmt(f);
        self.tx_ba_amsdu[tid as usize] = false;
        self.tx_ba[tid as usize] = TxBa::Pending { token, tries, until: self.now + ADDBA_TIMEOUT };
    }

    fn tick_ba(&mut self) {
        if let AmsduCheck::Probing { tid, tries, until, seen } = self.amsdu_check
            && self.now >= until
        {
            self.amsdu_seen = seen;
            self.amsdu_check = if let Some(ok) = probe_verdict(seen) {
                if ok { AmsduCheck::Works } else { AmsduCheck::Broken }
            } else if tries < 3 {
                self.send_amsdu_probe(tid, tries + 1);
                self.amsdu_check
            } else {
                // nothing comes back at all (client isolation?): cannot tell, keep A-MSDU
                AmsduCheck::Works
            };
        }
        for tid in 0..8u8 {
            if let TxBa::Pending { tries, until, .. } = self.tx_ba[tid as usize]
                && self.now >= until
            {
                if tries < ADDBA_TRIES {
                    self.send_addba_req(tid, tries + 1);
                } else {
                    self.tx_ba[tid as usize] = TxBa::Declined;
                }
            }
        }
        let mut out = Vec::new();
        for tid in 0..8 {
            if let Some(r) = self.rx_ba[tid].as_mut() {
                let (flushes, holes) = r.flush_timed_out(self.now, self.cfg.reorder_timeout, &mut out);
                self.ctr.reorder_timeouts += flushes as u64;
                self.ctr.reorder_holes += holes as u64;
            }
        }
        self.ctr.reorder_timeout_frames += out.len() as u64;
        for item in out {
            self.rx_release(item);
        }
    }

    fn rx_action(&mut self, body: &[u8]) {
        let Some(bssid) = self.bss.as_ref().map(|b| b.bssid) else { return };
        if let Some((tok, n)) = bssparse::parse_neighbor_report(body) {
            if tok == self.rm_token {
                self.neighbors = n;
            }
            return;
        }
        if body.len() < 2 || body[0] != ba::CATEGORY {
            return;
        }
        match body[1] {
            ba::ADDBA_REQ => {
                let Some(req) = frames::parse_addba_req(body) else { return };
                let ok = self.cfg.rx_ampdu && req.tid < 8 && body[3] & 0x02 != 0; // immediate policy only
                let buf_size = if req.buf_size == 0 || req.buf_size > RX_BA_BUF { RX_BA_BUF } else { req.buf_size };
                let resp = Addba {
                    status: if ok { ba::STATUS_SUCCESS } else { ba::STATUS_DECLINED },
                    // A-MSDUs inside A-MPDUs are de-aggregated on RX.
                    amsdu: req.amsdu && ok,
                    buf_size,
                    ..req
                };
                if ok {
                    let mut out = Vec::new();
                    if let Some(mut old) = self.rx_ba[req.tid as usize].take() {
                        old.flush_all(&mut out);
                    }
                    self.rx_ba[req.tid as usize] = Some(ReorderBuf::new(req.ssn, buf_size));
                    for item in out {
                        self.rx_release(item);
                    }
                }
                let f = frames::addba_response(&bssid, &self.cfg.mac, &resp, self.seq.next_ctrl());
                self.tx_mgmt(f);
            }
            ba::ADDBA_RESP => {
                let Some(r) = frames::parse_addba_resp(body) else { return };
                let i = r.tid as usize & 7;
                if let TxBa::Pending { token, .. } = self.tx_ba[i]
                    && token == r.token
                {
                    self.tx_ba[i] = if r.status == ba::STATUS_SUCCESS { TxBa::Active } else { TxBa::Declined };
                    self.tx_ba_amsdu[i] = r.status == ba::STATUS_SUCCESS && r.amsdu && self.cfg.tx_amsdu;
                    if self.tx_ba_amsdu[i] && self.cfg.amsdu_probe && self.amsdu_check == AmsduCheck::Untested {
                        self.send_amsdu_probe(r.tid & 7, 1);
                    }
                }
            }
            ba::DELBA => {
                let Some((tid, initiator, _)) = frames::parse_delba(body) else { return };
                let i = tid as usize & 7;
                if initiator {
                    // AP tears down its TX (our RX) session.
                    let mut out = Vec::new();
                    if let Some(mut r) = self.rx_ba[i].take() {
                        r.flush_all(&mut out);
                    }
                    for item in out {
                        self.rx_release(item);
                    }
                } else {
                    self.tx_ba[i] = TxBa::Declined;
                    self.tx_ba_amsdu[i] = false;
                }
            }
            _ => {}
        }
    }

    fn rx_ctrl(&mut self, f: &[u8]) {
        if !matches!(self.st, St::Handshake { .. } | St::Connected) {
            return;
        }
        let Some((ra, ta, tid, ssn)) = frames::parse_bar(f) else { return };
        if ra != self.cfg.mac || !self.bss.as_ref().is_some_and(|b| b.bssid == ta) {
            return;
        }
        let mut out = Vec::new();
        self.ctr.bars += 1;
        if let Some(r) = self.rx_ba.get_mut(tid as usize).and_then(|r| r.as_mut()) {
            self.ctr.bar_holes += r.move_head(ssn, &mut out) as u64;
        }
        for item in out {
            self.rx_release(item);
        }
    }

    /// Tear down the association (optionally sending deauth) and clear keys.
    /// Emits LinkDown(`why`) if the link was up.
    fn leave(&mut self, deauth_reason: u16, why: Option<LinkDownReason>) {
        self.roaming = None;
        self.held.clear();
        let joined = matches!(self.st, St::Assoc { .. } | St::Handshake { .. } | St::Connected);
        if let (true, Some(b)) = (joined, self.bss.as_ref()) {
            let bssid = b.bssid;
            let f = frames::deauth(&bssid, &self.cfg.mac, &bssid, deauth_reason, self.seq.next_ctrl());
            self.tx_mgmt(f);
        }
        let had_bss = self.bss.is_some();
        self.clear_assoc();
        if had_bss {
            self.actions.push_back(Action::SetBssid(None));
        }
        if self.link_up {
            self.link_up = false;
            if let Some(w) = why {
                self.actions.push_back(Action::LinkDown(w));
            }
        }
    }

    fn clear_assoc(&mut self) {
        self.bss = None;
        self.aid = 0;
        self.supp = None;
        self.ptk = None;
        self.gtk = Default::default();
        self.gtk_raw = [None; 4];
        self.last_rx_seq = None;
        self.width = ChanWidth::W20;
        self.tid_seq = Default::default();
        self.rx_ba = Default::default();
        self.tx_ba = [TxBa::Off; 8];
        self.tx_ba_amsdu = [false; 8];
        self.rssi_avg = None;
        self.bg = None;
        self.amsdu_check = AmsduCheck::Untested;
    }

    /// Connection failed or dropped: report and back off (reconnect if a
    /// target is still set).
    fn fail(&mut self, why: LinkDownReason, deauth_reason: Option<u16>) {
        if self.roaming.take().is_some() {
            self.roam_stats.roam_failures += 1;
            if let Some(b) = self.bss.as_ref() {
                self.roam_fail.push((b.bssid, self.now + Duration::from_secs(60)));
            }
        }
        self.held.clear();
        match deauth_reason {
            Some(r) => self.leave(r, None),
            None => {
                let had_bss = self.bss.is_some();
                self.clear_assoc();
                if had_bss {
                    self.actions.push_back(Action::SetBssid(None));
                }
            }
        }
        self.link_up = false;
        self.actions.push_back(Action::LinkDown(why));
        self.st = if self.target.is_some() {
            St::Backoff { until: self.now + self.cfg.reconnect_delay }
        } else {
            St::Idle
        };
    }

    fn tx_mgmt(&mut self, f: Vec<u8>) {
        let no_ack = frames::is_multicast(&frames::addr(&f, 1));
        self.actions.push_back(Action::Tx(f, TxHint::mgmt(no_ack)));
    }

    // ---- roaming ----

    fn note_rssi(&mut self, f: &[u8], rssi: i8) {
        // 0 = no PHY status (later MPDUs of an A-MPDU)
        if rssi >= 0 || rssi < -110 || f.len() < 16 || self.bg_away() || !self.is_from_ap(f) {
            return;
        }
        let r = rssi as i32 * 16;
        self.rssi_avg = Some(match self.rssi_avg {
            Some(a) => a + (r - a) / 8,
            None => r,
        });
    }

    /// Off the operating channel (or about to leave it).
    fn bg_away(&self) -> bool {
        self.bg.as_ref().is_some_and(|b| !matches!(b.phase, BgPhase::Home { .. }))
    }

    /// Outbound frames wait (link up, but away from the AP or mid-roam).
    fn holding(&self) -> bool {
        self.link_up && (self.roaming.is_some() || self.bg_away())
    }

    fn hold(&mut self, eth: &[u8]) {
        if self.held.len() >= self.cfg.roam.hold_max {
            self.roam_stats.held_drops += 1;
            return;
        }
        self.held.push_back(eth.to_vec());
    }

    fn release_held(&mut self) {
        if self.held.is_empty() || self.holding() {
            return;
        }
        let held: Vec<Vec<u8>> = self.held.drain(..).collect();
        self.send_eth_batch(held.iter().map(|f| f.as_slice()));
    }

    /// IEEE 802.11F / hostapd-style "Layer 2 Update" frame after a roam: an
    /// 802.3 broadcast from our MAC with an LLC XID response, so learning
    /// bridges behind the new AP (mesh backhaul, switches) move our MAC to it
    /// right away instead of sending our traffic to the old AP.
    fn send_l2_update(&mut self) {
        let Some(bssid) = self.bss.as_ref().map(|b| b.bssid) else { return };
        let tid = self.qos.then_some(0u8);
        let seq = match tid {
            Some(t) => self.tid_seq[t as usize].next_ctrl(),
            None => self.seq.next_ctrl(),
        };
        let st = if tid.is_some() { subtype::QOS_DATA } else { subtype::DATA };
        let mut f = vec![frames::fc0(TYPE_DATA, st), flags::TO_DS, 0, 0];
        f.extend_from_slice(&bssid);
        f.extend_from_slice(&self.cfg.mac);
        f.extend_from_slice(&frames::BROADCAST);
        f.extend_from_slice(&seq.to_le_bytes());
        if tid.is_some() {
            f.extend_from_slice(&[0, 0]);
        }
        // LLC: null DSAP, SSAP 1 (response), XID; XID info: format 0x81, class 1, window 0
        f.extend_from_slice(&[0x00, 0x01, 0xaf, 0x81, 0x01, 0x00]);
        if let Some(k) = self.ptk.as_mut()
            && k.encrypt(&mut f).is_err()
        {
            return;
        }
        self.actions.push_back(Action::Tx(f, TxHint { kind: TxKind::Data, no_ack: false, ampdu: false, tid: 0 }));
    }

    fn probe_eth(&self, idx: u8) -> Vec<u8> {
        // 0-2 broadcast, 3-5 addressed to ourselves (relayed back by the AP)
        let mut e = if idx < 3 { frames::BROADCAST.to_vec() } else { self.cfg.mac.to_vec() };
        e.extend_from_slice(&self.cfg.mac);
        e.extend_from_slice(&PROBE_ETHERTYPE.to_be_bytes());
        e.extend_from_slice(PROBE_MAGIC);
        e.extend_from_slice(&self.probe_nonce.to_be_bytes());
        e.push(idx);
        e
    }

    /// Probes on `tid`: 0 = plain broadcast, 1+2 = broadcasts in one A-MSDU,
    /// 3 = plain frame to ourselves, 4+5 = frames to ourselves in one A-MSDU.
    /// The AP relays all of them back to us (group / intra-BSS unicast).
    fn send_amsdu_probe(&mut self, tid: u8, tries: u8) {
        let until = self.now + PROBE_TIMEOUT;
        self.amsdu_check = AmsduCheck::Probing { tid, tries, until, seen: 0 };
        if !matches!(self.st, St::Connected) || self.holding() {
            return; // try again at `until`
        }
        self.probe_nonce = self.probe_nonce.wrapping_add(1);
        let p: Vec<Vec<u8>> = (0..6).map(|i| self.probe_eth(i)).collect();
        self.send_eth(&p[0]);
        self.send_amsdu(tid, &[&p[1], &p[2]]);
        self.send_eth(&p[3]);
        self.send_amsdu(tid, &[&p[4], &p[5]]);
    }

    /// Probe bits that came back in the last finished A-MSDU check (debug).
    pub fn amsdu_probe_seen(&self) -> u8 {
        self.amsdu_seen
    }

    /// A reflected group frame from ourselves: is it an A-MSDU probe? Returns
    /// true if it was one (consumed).
    fn rx_probe_reflection(&mut self, buf: &[u8]) -> bool {
        let Some(h) = frames::hdr_len(buf) else { return false };
        let body = &buf[h..];
        let off = 8; // RFC 1042 SNAP header + ethertype
        if body.len() < off + PROBE_MAGIC.len() + 5
            || body[6..8] != PROBE_ETHERTYPE.to_be_bytes()
            || &body[off..off + PROBE_MAGIC.len()] != PROBE_MAGIC
        {
            return false;
        }
        let p = &body[off + PROBE_MAGIC.len()..];
        let nonce = u32::from_be_bytes([p[0], p[1], p[2], p[3]]);
        if let AmsduCheck::Probing { seen, .. } = &mut self.amsdu_check
            && nonce == self.probe_nonce
            && p[4] < 6
        {
            *seen |= 1 << p[4];
        }
        true
    }

    fn request_neighbors(&mut self) {
        let Some(b) = self.bss.as_ref().filter(|b| b.neighbor_reports()) else { return };
        let bssid = b.bssid;
        self.rm_token = self.rm_token.wrapping_add(1).max(1);
        let f = frames::neighbor_report_request(&bssid, &self.cfg.mac, self.rm_token, self.seq.next_ctrl());
        self.tx_mgmt(f);
    }

    fn record_cand(&mut self, b: Bss) {
        let Some(t) = self.target.as_ref() else { return };
        if b.ssid != t.ssid {
            return;
        }
        let now = self.now;
        match self.roam_cands.iter_mut().find(|(e, _)| e.bssid == b.bssid) {
            Some(e) => *e = (b, now),
            None => self.roam_cands.push((b, now)),
        }
    }

    fn usable(&self, b: &Bss) -> bool {
        match self.target.as_ref() {
            Some(t) if b.ssid == t.ssid => match t.pmk {
                Some(_) => b.wpa2_psk_usable(),
                None => b.security == Security::Open,
            },
            _ => false,
        }
    }

    /// Best fresh roam candidate (not the current AP unless `allow_current`,
    /// not avoided, no recent failure) and its score.
    fn best_candidate(&self, allow_current: bool) -> Option<(Bss, i32)> {
        let cur = self.bss.as_ref().map(|b| b.bssid);
        self.roam_cands
            .iter()
            .filter(|(b, at)| {
                self.now.saturating_duration_since(*at) <= self.cfg.roam.cand_max_age
                    && (allow_current || Some(b.bssid) != cur)
                    && !self.avoid.contains(&b.bssid)
                    && !self.roam_fail.iter().any(|(m, u)| *m == b.bssid && *u > self.now)
                    && self.usable(b)
            })
            .map(|(b, _)| (b.clone(), bss_score(b)))
            .max_by_key(|(_, s)| *s)
    }

    /// Score of the current AP with its smoothed RSSI (very low if avoided).
    fn current_score(&self) -> Option<i32> {
        let b = self.bss.as_ref()?;
        if self.avoid.contains(&b.bssid) {
            return Some(i32::MIN / 2);
        }
        let mut c = b.clone();
        if let Some(r) = self.rssi_avg() {
            c.rssi = r;
        }
        Some(bss_score(&c))
    }

    fn tick_connected(&mut self) {
        let now = self.now;
        let lost = self.bg.as_ref().is_some_and(|b| b.lost);
        if !lost && now.duration_since(self.last_from_ap) >= self.cfg.beacon_loss_timeout {
            return self.on_beacon_loss();
        }
        if self.bg.is_some() {
            return self.tick_bg();
        }
        if !self.cfg.roam.enabled || self.target.is_none() || now < self.next_roam_check {
            return;
        }
        self.next_roam_check = now + Duration::from_secs(1);
        let r = &self.cfg.roam;
        let avoided = self.bss.as_ref().is_some_and(|b| self.avoid.contains(&b.bssid));
        let settled = now.saturating_duration_since(self.joined_at) >= r.min_interval;
        let since_scan = |iv: Duration| self.last_bg_scan.is_none_or(|t| now.saturating_duration_since(t) >= iv);
        let weak = self.rssi_avg().is_some_and(|x| x < r.rssi_threshold) && since_scan(r.weak_scan_interval);
        let band = self.bss.as_ref().is_some_and(|b| !b.is_5ghz())
            && r.band_scan_interval.is_some_and(|iv| since_scan(iv));
        if avoided || self.force_bg_scan || (settled && (weak || band)) {
            self.force_bg_scan = false;
            self.start_bg_scan(false);
        }
    }

    /// Channels for a background scan: from the 802.11k neighbor report when
    /// we have one, else every active channel of the scan list.
    fn bg_channels(&self, all: bool) -> VecDeque<ScanChannel> {
        let mut v: VecDeque<ScanChannel> = VecDeque::new();
        let listed = |c: u8| self.cfg.channels.iter().find(|s| s.channel == c).copied();
        if !all && !self.neighbors.is_empty() {
            for n in &self.neighbors {
                if v.iter().any(|s| s.channel == n.channel) {
                    continue;
                }
                let passive = listed(n.channel).map(|s| s.passive).unwrap_or(matches!(n.channel, 12..=14 | 52..=144));
                v.push_back(ScanChannel { channel: n.channel, passive });
            }
        } else {
            v.extend(self.cfg.channels.iter().filter(|s| !s.passive).copied());
        }
        v
    }

    fn start_bg_scan(&mut self, lost: bool) {
        let chans = self.bg_channels(lost);
        if chans.is_empty() || self.bss.is_none() {
            return;
        }
        self.roam_stats.bg_scans += 1;
        self.last_bg_scan = Some(self.now);
        self.request_neighbors();
        let now = self.now;
        self.roam_cands.retain(|(_, at)| now.saturating_duration_since(*at) <= Duration::from_secs(120));
        self.bg = Some(BgScan { chans, phase: BgPhase::Home { until: now }, lost });
        self.tick_bg();
    }

    fn tick_bg(&mut self) {
        let Some(bg) = self.bg.as_ref() else { return };
        let (phase, lost, empty) = (bg.phase, bg.lost, bg.chans.is_empty());
        let now = self.now;
        match phase {
            BgPhase::Home { until } if now >= until => {
                if empty {
                    return self.finish_bg();
                }
                if lost {
                    return self.bg_visit(self.cfg.roam.chans_per_visit.max(1));
                }
                let bssid = self.bss.as_ref().unwrap().bssid;
                let f = frames::null_data(&bssid, &self.cfg.mac, true, self.seq.next_ctrl());
                self.actions.push_back(Action::Tx(f, TxHint::mgmt(false)));
                self.bg.as_mut().unwrap().phase = BgPhase::Leaving { until: now + self.cfg.roam.pm_settle };
            }
            BgPhase::Leaving { until } if now >= until => self.bg_visit(self.cfg.roam.chans_per_visit.max(1)),
            BgPhase::Away { left, until } if now >= until => {
                if left > 0 && !empty {
                    return self.bg_visit(left);
                }
                if lost {
                    if empty {
                        return self.finish_bg();
                    }
                    return self.bg_visit(self.cfg.roam.chans_per_visit.max(1));
                }
                // Scan done while away: if it ends in a roam, go straight to the new
                // AP. Returning first would release held frames to the old AP right
                // before leaving it, and their replies would be lost.
                if empty && let Some(b) = self.roam_choice(false) {
                    self.bg = None;
                    return self.start_roam(b, false);
                }
                // back on the operating channel: PM=0, release held frames
                let b = self.bss.as_ref().unwrap();
                let (bssid, primary) = (b.bssid, b.channel);
                let center = b.center_for(self.width);
                self.actions.push_back(Action::SetChannel { primary, width: self.width, center, scan: false });
                let f = frames::null_data(&bssid, &self.cfg.mac, false, self.seq.next_ctrl());
                self.actions.push_back(Action::Tx(f, TxHint::mgmt(false)));
                self.bg.as_mut().unwrap().phase = BgPhase::Home { until: now + self.cfg.roam.home_time };
                self.release_held();
                if empty {
                    self.finish_bg();
                }
            }
            _ => {}
        }
    }

    /// Visit the next channel; `left` channels (including this one) remain in
    /// this off-channel visit.
    fn bg_visit(&mut self, left: usize) {
        let Some(sc) = self.bg.as_mut().and_then(|b| b.chans.pop_front()) else {
            return self.finish_bg();
        };
        self.roam_stats.off_channel_visits += 1;
        self.actions.push_back(Action::SetChannel { primary: sc.channel, width: ChanWidth::W20, center: sc.channel, scan: true });
        let dwell = if sc.passive {
            self.cfg.roam.passive_dwell
        } else {
            let band5 = sc.channel > 14;
            let ssid = self.target.as_ref().map(|t| t.ssid.clone());
            let p = frames::probe_request(&self.cfg.mac, None, ssid.as_deref(), band5, self.seq.next_ctrl());
            self.actions.push_back(Action::Tx(p, TxHint::mgmt(true)));
            self.cfg.roam.dwell
        };
        self.bg.as_mut().unwrap().phase = BgPhase::Away { left: left - 1, until: self.now + dwell };
    }

    /// The candidate to roam to after a background scan, if any.
    fn roam_choice(&self, lost: bool) -> Option<Bss> {
        let (b, s) = self.best_candidate(lost)?;
        let cur = self.current_score();
        (lost || cur.is_none_or(|c| s >= c.saturating_add(self.cfg.roam.hysteresis))).then_some(b)
    }

    fn finish_bg(&mut self) {
        let Some(bg) = self.bg.take() else { return };
        match self.roam_choice(bg.lost) {
            Some(b) => self.start_roam(b, bg.lost),
            None if bg.lost => self.fail(LinkDownReason::BeaconLoss, None),
            None => {}
        }
    }

    fn on_beacon_loss(&mut self) {
        if !self.cfg.roam.enabled || self.target.is_none() || self.bss.is_none() {
            return self.fail(LinkDownReason::BeaconLoss, None);
        }
        self.bg = None;
        if let Some((b, _)) = self.best_candidate(false) {
            return self.start_roam(b, true);
        }
        // Scan everything (no PM frames: the AP is gone), then roam or give up.
        self.start_bg_scan(true);
        if self.bg.is_none() {
            self.fail(LinkDownReason::BeaconLoss, None);
        }
    }

    /// Reassociate with `b` (same SSID) keeping the link up.
    fn start_roam(&mut self, b: Bss, lost: bool) {
        let Some(from) = self.bss.as_ref().map(|x| x.bssid) else { return };
        // In-order delivery of what the old AP's reorder windows still hold
        // (its PTK is still installed for the replay check), then fresh state:
        // keys, PN/replay counters, BA sessions, sequence numbers.
        let mut out = Vec::new();
        for r in self.rx_ba.iter_mut() {
            if let Some(mut r) = r.take() {
                r.flush_all(&mut out);
            }
        }
        for item in out {
            self.rx_release(item);
        }
        if lost {
            self.roam_stats.loss_roams += 1;
        }
        self.roaming = Some((from, self.now, lost));
        self.clear_assoc();
        self.start_join(b);
    }

    // ---- rx ----

    fn is_from_ap(&self, f: &[u8]) -> bool {
        self.bss.as_ref().is_some_and(|b| frames::addr(f, 2) == b.bssid)
    }

    fn to_us(&self, f: &[u8]) -> bool {
        let a1 = frames::addr(f, 1);
        a1 == self.cfg.mac || frames::is_multicast(&a1)
    }

    fn rx_mgmt(&mut self, f: &[u8], rssi: i8, channel: u8) {
        let st = frames::frame_subtype(f);
        if st == subtype::BEACON || st == subtype::PROBE_RESP {
            if self.is_from_ap(f) {
                self.last_from_ap = self.now;
            }
            if matches!(self.st, St::Scanning { .. })
                && let Some(b) = Bss::from_frame(f, rssi, channel)
            {
                self.record_bss(b);
            } else if self.bg.is_some()
                && let Some(b) = Bss::from_frame(f, rssi, channel)
            {
                self.record_cand(b);
            }
            return;
        }
        if !self.is_from_ap(f) || !self.to_us(f) {
            return;
        }
        self.last_from_ap = self.now;
        let body = frames::mgmt_body(f);
        match st {
            subtype::AUTH if matches!(self.st, St::Auth { .. }) => {
                if body.len() < 6 {
                    return;
                }
                let alg = u16::from_le_bytes([body[0], body[1]]);
                let tseq = u16::from_le_bytes([body[2], body[3]]);
                let status = u16::from_le_bytes([body[4], body[5]]);
                if alg != 0 || tseq != 2 {
                    return;
                }
                if status == 0 {
                    self.send_assoc(1);
                } else {
                    self.fail(LinkDownReason::AuthRejected(status), None);
                }
            }
            subtype::ASSOC_RESP | subtype::REASSOC_RESP if matches!(self.st, St::Assoc { .. }) => {
                if body.len() < 6 {
                    return;
                }
                let status = u16::from_le_bytes([body[2], body[3]]);
                let aid = u16::from_le_bytes([body[4], body[5]]);
                if status == 0 {
                    // The association response's HT/VHT caps are authoritative.
                    let ies = frames::assoc_resp_ies(f);
                    if let Some(b) = self.bss.as_mut() {
                        if let Some(h) = crate::ie::find(ies, ie::id::HT_CAP).and_then(HtCaps::parse) {
                            b.ht_caps = Some(h);
                        }
                        if let Some(v) = crate::ie::find(ies, ie::id::VHT_CAP).and_then(VhtCaps::parse) {
                            b.vht_caps = Some(v);
                        }
                    }
                    self.associated(aid);
                } else {
                    self.fail(LinkDownReason::AssocRejected(status), None);
                }
            }
            subtype::DEAUTH | subtype::DISASSOC => {
                if matches!(self.st, St::Idle | St::Scanning { .. } | St::Backoff { .. }) {
                    return;
                }
                let r = if body.len() >= 2 { u16::from_le_bytes([body[0], body[1]]) } else { 0 };
                let why = if st == subtype::DEAUTH { LinkDownReason::Deauth(r) } else { LinkDownReason::Disassoc(r) };
                self.fail(why, None);
            }
            subtype::ACTION => {
                if frames::addr(f, 1) != self.cfg.mac
                    || !matches!(self.st, St::Handshake { .. } | St::Connected)
                {
                    return;
                }
                let body = body.to_vec();
                self.rx_action(&body);
            }
            _ => {}
        }
    }

    fn rx_data(&mut self, frame: std::borrow::Cow<'_, [u8]>) {
        let f: &[u8] = &frame;
        if !matches!(self.st, St::Handshake { .. } | St::Connected) {
            return;
        }
        if f[1] & (flags::TO_DS | flags::FROM_DS) != flags::FROM_DS || !self.is_from_ap(f) || !self.to_us(f) {
            return;
        }
        self.last_from_ap = self.now;
        self.ctr.data_rx += 1;
        let group = frames::is_multicast(&frames::addr(f, 1));
        // Unicast QoS data (not QoS-null) on a TID with an RX BA session goes
        // through the reorder buffer.
        let ba_tid = if !group && frames::is_qos_data(f) && frames::frame_subtype(f) & 0x4 == 0 {
            frames::hdr_len(f)
                .map(|h| f[h - 2 - if f[1] & flags::ORDER != 0 { 4 } else { 0 }] & 0x0f)
                .filter(|&t| t < 8 && self.rx_ba[t as usize].is_some())
        } else {
            None
        };
        let sc = frames::seq_ctrl(f);
        if ba_tid.is_none() && !group {
            if f[1] & flags::RETRY != 0 && self.last_rx_seq == Some(sc) {
                self.ctr.dup_drops += 1;
                return;
            }
            self.last_rx_seq = Some(sc);
        }
        let flen = f.len() as u64;
        let mut buf = frame.into_owned();
        let mut pn = None;
        if buf[1] & flags::PROTECTED != 0 {
            if group {
                let key = match crate::ccmp::read_pn(&buf) {
                    Ok((_, kid)) => self.gtk[kid as usize].as_mut(),
                    Err(_) => None,
                };
                let Some(key) = key else {
                    self.ctr.decrypt_fails += 1;
                    return;
                };
                if key.decrypt(&mut buf).is_err() {
                    self.ctr.decrypt_fails += 1;
                    return;
                }
            } else {
                // MIC now; PN replay check after reordering (rx_release).
                let Some(key) = self.ptk.as_mut() else {
                    self.ctr.decrypt_fails += 1;
                    return;
                };
                match key.decrypt_no_replay(&mut buf) {
                    Ok(p) => pn = Some(p),
                    Err(crate::ccmp::CcmpError::Replay) => {
                        // retransmission of a frame we already released
                        self.ctr.replay_drops += 1;
                        return;
                    }
                    Err(_) => {
                        self.ctr.decrypt_fails += 1;
                        self.ctr.decrypt_fail_last_len = flen;
                        return;
                    }
                }
            }
        } else if data::eapol_payload(&buf).is_none()
            && (self.ptk.is_some() || self.target.as_ref().is_some_and(|t| t.pmk.is_some()))
        {
            // Unprotected EAPOL is accepted (it is MIC-protected); other
            // plaintext data is dropped on a protected network.
            return;
        }
        if let Some(tid) = ba_tid {
            let mut out = Vec::new();
            let now = self.now;
            if !self.rx_ba[tid as usize].as_mut().unwrap().insert(sc >> 4, (buf, pn), now, &mut out) {
                self.ctr.reorder_old_drops += 1;
            }
            for item in out {
                self.rx_release(item);
            }
        } else if group {
            self.rx_deliver(buf, true);
        } else {
            self.rx_release((buf, pn));
        }
    }

    /// In-order unicast frame out of the reorder buffer: replay check, deliver.
    fn rx_release(&mut self, (buf, pn): RxItem) {
        if let Some((pn, idx)) = pn {
            let Some(key) = self.ptk.as_mut() else { return };
            if !key.check_replay(idx, pn) {
                self.ctr.replay_drops += 1;
                return;
            }
        }
        self.rx_deliver(buf, false);
    }

    fn rx_deliver(&mut self, buf: Vec<u8>, group: bool) {
        if let Some(e) = data::eapol_payload(&buf) {
            if !group {
                let e = e.to_vec();
                self.rx_eapol(&e);
            }
            return;
        }
        if !matches!(self.st, St::Connected) {
            return;
        }
        // Drop our own group frames reflected by the AP (A-MSDU probes are checked).
        if group && frames::addr(&buf, 3) == self.cfg.mac {
            self.rx_probe_reflection(&buf);
            return;
        }
        if !group && frames::addr(&buf, 3) == self.cfg.mac && self.rx_probe_reflection(&buf) {
            return;
        }
        let mut out = Vec::new();
        data::data_to_eth(buf, &mut out);
        for e in out {
            self.ctr.delivered += 1;
            self.actions.push_back(Action::DeliverEth(e));
        }
    }

    fn rx_eapol(&mut self, e: &[u8]) {
        let Some(supp) = self.supp.as_mut() else { return };
        let events = supp.on_eapol(e);
        for ev in events {
            match ev {
                SuppEvent::Send(m) => self.send_eapol(&m),
                SuppEvent::InstallPtk(tk) => self.ptk = Some(CcmpKey::new(&tk, 0)),
                SuppEvent::InstallGtk { key_id, key, rsc } => {
                    let i = key_id as usize & 3;
                    if self.gtk_raw[i] != Some(key) {
                        self.gtk[i] = Some(CcmpKey::new(&key, key_id).with_rsc(&rsc));
                        self.gtk_raw[i] = Some(key);
                    }
                }
                SuppEvent::Complete => self.set_connected(),
                SuppEvent::Fail(r) => {
                    self.fail(LinkDownReason::HandshakeFailed(r), Some(r));
                    return;
                }
            }
        }
    }

    fn send_eapol(&mut self, eapol: &[u8]) {
        let Some(bssid) = self.bss.as_ref().map(|b| b.bssid) else { return };
        let mut eth = Vec::with_capacity(14 + eapol.len());
        eth.extend_from_slice(&bssid);
        eth.extend_from_slice(&self.cfg.mac);
        eth.extend_from_slice(&ETHERTYPE_EAPOL.to_be_bytes());
        eth.extend_from_slice(eapol);
        let tid = self.qos.then_some(7);
        let seq = match tid {
            Some(t) => self.tid_seq[t as usize].next_ctrl(),
            None => self.seq.next_ctrl(),
        };
        let Some(mut f) = data::eth_to_80211(&eth, &bssid, &self.cfg.mac, tid, seq) else { return };
        if let Some(k) = self.ptk.as_mut()
            && k.encrypt(&mut f).is_err()
        {
            return;
        }
        let t = tid.unwrap_or(0);
        self.actions.push_back(Action::Tx(f, TxHint { kind: TxKind::Eapol, no_ack: false, ampdu: false, tid: t }));
    }
}

#[cfg(test)]
mod tests;

/// Rank candidate BSSs of one SSID: signal strength, plus a bonus for 5 GHz and wide channels,
/// as long as the 5 GHz signal is usable (stronger than about -75 dBm).
fn bss_score(b: &Bss) -> i32 {
    let mut s = b.rssi as i32;
    if b.channel > 14 && b.rssi > -75 {
        s += 20;
        s += match b.op_width() {
            crate::ChanWidth::W80 => 6,
            crate::ChanWidth::W40 => 3,
            crate::ChanWidth::W20 => 0,
        };
    }
    s
}

//! Sans-IO 802.11 access point (WPA2-PSK / open): beacons, probe responses,
//! open-system auth, (re)association, the WPA2 authenticator (4-way
//! handshake + GTK), CCMP data, intra-BSS relay, block-ack (RX reordering and
//! TX A-MPDU sessions) and legacy power save (PS-Poll, TIM, DTIM buffering).
//!
//! Drive it like [`crate::Station`]: [`AccessPoint::rx`], [`AccessPoint::tick`],
//! [`AccessPoint::send_eth`], then drain [`ApAction`]s with
//! [`AccessPoint::poll_action`] after every call.
//!
//! Not supported: PMF (802.11w), WPA3-SAE, U-APSD (not advertised), group
//! rekeying, PTK rekeying, 2.4 GHz 40 MHz.

pub mod auth;
pub mod elems;

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::MacAddr;
use crate::ccmp::CcmpKey;
use crate::crypto;
use crate::data;
use crate::eapol::ETHERTYPE_EAPOL;
use crate::frames::{self, ba, flags, subtype, Addba, SeqNum, TYPE_CTRL, TYPE_DATA, TYPE_MGMT};
use crate::ie::{self, id};
use crate::parse::{self as bssparse, ChanWidth, HtCaps, VhtCaps};
use crate::reorder::ReorderBuf;
use crate::station::{PeerInfo, TxKind};

use auth::{AuthEvent, Authenticator, GtkInfo};
use elems::BssParams;

/// Status codes we send in auth / assoc responses.
pub mod status {
    pub const SUCCESS: u16 = 0;
    pub const UNSPECIFIED: u16 = 1;
    pub const UNSUPPORTED_AUTH_ALG: u16 = 13;
    pub const AP_FULL: u16 = 17;
    pub const ROBUST_MGMT_POLICY: u16 = 31;
    pub const INVALID_IE: u16 = 40;
    pub const INVALID_GROUP_CIPHER: u16 = 41;
    pub const INVALID_PAIRWISE_CIPHER: u16 = 42;
    pub const INVALID_AKMP: u16 = 43;
}

/// Reason codes the AP sends (in addition to [`frames::reason`]).
pub mod ap_reason {
    pub const INACTIVITY: u16 = 4;
    pub const CLASS2_FROM_NONAUTH: u16 = 6;
    pub const CLASS3_FROM_NONASSOC: u16 = 7;
}

#[derive(Debug, Clone)]
pub struct ApConfig {
    /// Our MAC address = BSSID.
    pub mac: MacAddr,
    pub ssid: Vec<u8>,
    /// WPA2-PSK passphrase (8-63 chars); `None` = open network.
    pub passphrase: Option<Vec<u8>>,
    pub channel: u8,
    /// Operating width; 40/80 MHz only on 5 GHz (falls back to 20 MHz).
    pub width: ChanWidth,
    pub beacon_interval_tu: u16,
    pub dtim_period: u8,
    pub max_clients: usize,
    /// Emit a beacon as [`ApAction::Tx`] every beacon interval from
    /// [`AccessPoint::tick`]. Off when the hardware beacons from the
    /// [`ApAction::Beacon`] template.
    pub software_beacons: bool,
    /// No frame from an associated client for this long -> deauth.
    pub inactivity_timeout: Duration,
    /// EAPOL retransmission interval and sends per handshake message.
    pub eapol_timeout: Duration,
    pub eapol_tries: u8,
    /// Frames buffered per dozing client (oldest dropped beyond this).
    pub ps_queue_len: usize,
    pub reorder_timeout: Duration,
    /// Request TX block-ack sessions (A-MPDU) with HT/WMM clients.
    pub tx_ampdu: bool,
    /// Accept clients' ADDBA requests (RX reordering).
    pub rx_ampdu: bool,
    /// Pack frames of one [`AccessPoint::send_eth_batch`] for the same
    /// client and TID into A-MSDUs (inside A-MPDUs) when the client agreed to
    /// A-MSDU in the TID's block-ack session (we offer it in our ADDBA requests).
    pub tx_amsdu: bool,
    /// Relay client-to-client traffic inside the AP.
    pub intra_bss: bool,
    pub country: [u8; 2],
}

impl ApConfig {
    pub fn new(mac: MacAddr, ssid: &[u8], passphrase: Option<&[u8]>, channel: u8) -> Self {
        ApConfig {
            mac,
            ssid: ssid.to_vec(),
            passphrase: passphrase.map(|p| p.to_vec()),
            channel,
            width: ChanWidth::W20,
            beacon_interval_tu: 100,
            dtim_period: 1,
            max_clients: 8,
            software_beacons: true,
            inactivity_timeout: Duration::from_secs(300),
            eapol_timeout: Duration::from_secs(1),
            eapol_tries: 4,
            ps_queue_len: 64,
            reorder_timeout: Duration::from_millis(100),
            tx_ampdu: true,
            rx_ampdu: true,
            tx_amsdu: true,
            intra_bss: true,
            country: *b"US",
        }
    }
}

/// TX metadata for [`ApAction::Tx`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApTxHint {
    pub kind: TxKind,
    /// Group-addressed (or beacon): no ACK, no retries.
    pub no_ack: bool,
    /// QoS data on a TID with an active TX block-ack session.
    pub ampdu: bool,
    pub tid: u8,
    /// AID of the destination client (`None` for group-addressed frames and
    /// frames to stations that are not associated).
    pub aid: Option<u16>,
}

impl ApTxHint {
    fn mgmt(aid: Option<u16>, no_ack: bool) -> Self {
        ApTxHint { kind: TxKind::Mgmt, no_ack, ampdu: false, tid: 0, aid }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientLeaveReason {
    /// The client sent a deauthentication (reason code).
    Deauth(u16),
    /// The client sent a disassociation (reason code).
    Disassoc(u16),
    Inactivity,
    /// 4-way handshake failed (the reason code we deauthenticated with).
    HandshakeFailed(u16),
    /// The client authenticated / associated again from scratch.
    Rejoin,
    /// [`AccessPoint::disconnect_all`].
    ApShutdown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApAction {
    Tx(Vec<u8>, ApTxHint),
    /// Current beacon template (seq/timestamp zero), emitted at start and
    /// whenever its contents change (TIM).
    Beacon(Vec<u8>),
    /// Port open (after the 4-way handshake). `caps.bssid` holds the client MAC.
    ClientJoined { mac: MacAddr, aid: u16, caps: PeerInfo },
    /// Emitted only for clients that had a ClientJoined.
    ClientLeft { mac: MacAddr, aid: u16, reason: ClientLeaveReason },
    /// Ethernet II frame from a client for the host.
    DeliverEth(Vec<u8>),
    /// A joined client entered (`dozing`) or left power save. Emitted before the frames
    /// buffered for it are released, so the driver can pause / resume hardware TX to it.
    PowerSave { aid: u16, dozing: bool },
}

/// Snapshot of a client for status displays.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientStatus {
    pub mac: MacAddr,
    pub aid: u16,
    pub joined: bool,
    pub power_save: bool,
    pub buffered: usize,
    pub rssi: i8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum CState {
    Authed,
    Assoc,
    Joined,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TxBa {
    Off,
    Pending { token: u8, until: Instant },
    Active,
    Declined,
}

type RxItem = (Vec<u8>, Option<(u64, usize)>);

const RX_BA_BUF: u16 = 64;
const TX_BA_BUF: u16 = 64;
const ADDBA_TIMEOUT: Duration = Duration::from_secs(1);
const AUTH_ONLY_TIMEOUT: Duration = Duration::from_secs(10);
const MCAST_QUEUE_LEN: usize = 64;

struct Client {
    mac: MacAddr,
    aid: u16,
    st: CState,
    last_rx: Instant,
    rssi: i8,
    qos: bool,
    ht: bool,
    info: Option<PeerInfo>,
    rsn_ie: Option<Vec<u8>>,
    auth: Option<Authenticator>,
    ptk: Option<CcmpKey>,
    tid_seq: [SeqNum; 8],
    /// Last received sequence control per TID (index 8: non-QoS).
    last_rx_seq: [Option<u16>; 9],
    rx_ba: [Option<ReorderBuf<RxItem>>; 8],
    tx_ba: [TxBa; 8],
    /// The client accepted A-MSDU in the TID's TX block-ack session.
    tx_ba_amsdu: [bool; 8],
    /// Largest A-MSDU the client accepts (HT / VHT caps), 0 = none.
    max_amsdu: usize,
    ps: bool,
    psq: VecDeque<(Vec<u8>, ApTxHint)>,
}

impl Client {
    fn new(mac: MacAddr, now: Instant) -> Self {
        Client {
            mac,
            aid: 0,
            st: CState::Authed,
            last_rx: now,
            rssi: 0,
            qos: false,
            ht: false,
            info: None,
            rsn_ie: None,
            auth: None,
            ptk: None,
            tid_seq: Default::default(),
            last_rx_seq: [None; 9],
            rx_ba: Default::default(),
            tx_ba: [TxBa::Off; 8],
            tx_ba_amsdu: [false; 8],
            max_amsdu: 0,
            ps: false,
            psq: VecDeque::new(),
        }
    }
}

pub struct AccessPoint {
    cfg: ApConfig,
    now: Instant,
    start: Instant,
    bss: BssParams,
    pmk: Option<[u8; 32]>,
    seed: [u8; 32],
    nonce_ctr: u64,
    actions: VecDeque<ApAction>,
    seq: SeqNum,
    clients: Vec<Client>,
    gtk: GtkInfo,
    gtk_key: Option<CcmpKey>,
    mcast_q: VecDeque<Vec<u8>>,
    next_beacon: Instant,
    dtim_count: u8,
    tim_state: (Vec<u16>, bool),
    ba_token: u8,
}

impl AccessPoint {
    /// Derives the PMK (4096 PBKDF2 iterations) synchronously. `rng_seed`
    /// must come from the OS CSPRNG (ANonces and the GTK derive from it).
    pub fn new(cfg: ApConfig, rng_seed: [u8; 32], now: Instant) -> Self {
        let pmk = cfg.passphrase.as_ref().map(|p| crypto::pmk_from_passphrase(p, &cfg.ssid));
        let bss = BssParams {
            bssid: cfg.mac,
            ssid: cfg.ssid.clone(),
            channel: cfg.channel,
            width: cfg.width,
            beacon_interval_tu: cfg.beacon_interval_tu.max(1),
            dtim_period: cfg.dtim_period.max(1),
            rsn_ie: pmk.map(|_| elems::rsn_ie()),
            country: cfg.country,
        };
        let g = crypto::gen_nonce(&rng_seed, &cfg.mac, u64::MAX);
        let gtk = GtkInfo { key_id: 1, key: g[..16].try_into().unwrap(), rsc: [0; 8] };
        let gtk_key = pmk.map(|_| CcmpKey::new(&gtk.key, gtk.key_id));
        let mut ap = AccessPoint {
            cfg,
            now,
            start: now,
            bss,
            pmk,
            seed: rng_seed,
            nonce_ctr: 0,
            actions: VecDeque::new(),
            seq: SeqNum::new(0),
            clients: Vec::new(),
            gtk,
            gtk_key,
            mcast_q: VecDeque::new(),
            next_beacon: now,
            dtim_count: 0,
            tim_state: (Vec::new(), false),
            ba_token: 0,
        };
        let t = ap.beacon_template();
        ap.actions.push_back(ApAction::Beacon(t));
        ap
    }

    pub fn config(&self) -> &ApConfig {
        &self.cfg
    }

    pub fn bssid(&self) -> MacAddr {
        self.cfg.mac
    }

    /// Effective operating width (W20 where the configured width is invalid).
    pub fn op_width(&self) -> ChanWidth {
        self.bss.op_width()
    }

    pub fn poll_action(&mut self) -> Option<ApAction> {
        self.actions.pop_front()
    }

    pub fn drain_actions(&mut self) -> impl Iterator<Item = ApAction> + '_ {
        self.actions.drain(..)
    }

    pub fn clients(&self) -> Vec<ClientStatus> {
        self.clients
            .iter()
            .filter(|c| c.st >= CState::Assoc)
            .map(|c| ClientStatus {
                mac: c.mac,
                aid: c.aid,
                joined: c.st == CState::Joined,
                power_save: c.ps,
                buffered: c.psq.len(),
                rssi: c.rssi,
            })
            .collect()
    }

    /// Beacon frame with the current TIM (sequence number and timestamp 0).
    pub fn beacon_template(&self) -> Vec<u8> {
        let (aids, mc) = self.tim_now();
        let mut tim = Vec::new();
        elems::push_tim(&mut tim, 0, self.bss.dtim_period, &aids, mc);
        elems::beacon(&self.bss, 0, 0, &tim)
    }

    /// Group key RX sequence counter (last PN used), e.g. for diagnostics.
    pub fn gtk_tx_pn(&self) -> u64 {
        self.gtk_key.as_ref().map(|k| k.tx_pn()).unwrap_or(0)
    }

    /// Advance timers: beacons, DTIM multicast release, handshake retries,
    /// inactivity, block-ack timeouts.
    pub fn tick(&mut self, now: Instant) {
        self.now = now;
        if now >= self.next_beacon {
            let iv = Duration::from_micros(self.bss.beacon_interval_tu as u64 * 1024);
            self.next_beacon += iv;
            if self.next_beacon <= now {
                self.next_beacon = now + iv;
            }
            self.beacon_event();
        }
        let mut i = 0;
        while i < self.clients.len() {
            let c = &self.clients[i];
            let idle = now.saturating_duration_since(c.last_rx);
            if c.st >= CState::Assoc && idle >= self.cfg.inactivity_timeout {
                self.drop_client(i, Some(ap_reason::INACTIVITY), ClientLeaveReason::Inactivity);
                continue;
            }
            if c.st == CState::Authed && idle >= AUTH_ONLY_TIMEOUT {
                self.clients.remove(i);
                continue;
            }
            let gtk = self.current_gtk();
            if let Some(a) = self.clients[i].auth.as_mut() {
                let ev = a.tick(now, &gtk);
                if self.auth_events(i, ev) {
                    continue; // client removed
                }
            }
            if self.tick_ba(i) {
                continue;
            }
            i += 1;
        }
        self.refresh_tim();
    }

    /// Outbound Ethernet II frame from the host: unicast to the client that
    /// owns the destination MAC, group-addressed to every client.
    pub fn send_eth(&mut self, eth: &[u8]) {
        self.send_eth_one(eth);
        self.refresh_tim();
    }

    /// Several outbound Ethernet II frames that are ready now (e.g. one read
    /// from the host interface). With `tx_amsdu`, unicast frames for the same
    /// client + TID are packed into A-MSDUs (one CCMP-protected QoS data MPDU
    /// each) where the TID's block-ack session allows it; nothing is held
    /// back for later traffic. Group, EAPOL and oversized frames and frames
    /// to dozing clients go out (or into the PS queue) alone.
    pub fn send_eth_batch<'a>(&mut self, frames: impl IntoIterator<Item = &'a [u8]>) {
        if !self.cfg.tx_amsdu {
            for f in frames {
                self.send_eth_one(f);
            }
            self.refresh_tim();
            return;
        }
        let plan = data::plan_amsdu(frames, |e| {
            if e.len() < 14 {
                return (None, 0);
            }
            let da: MacAddr = e[0..6].try_into().unwrap();
            if frames::is_multicast(&da) {
                return (None, 0);
            }
            let Some(i) = self.find_joined(&da) else { return (None, 0) };
            let c = &self.clients[i];
            if !c.qos {
                return (None, 0);
            }
            let tid = data::eth_priority(e);
            let ok = c.tx_ba[tid as usize] == TxBa::Active
                && c.tx_ba_amsdu[tid as usize]
                && !c.ps
                && (c.ptk.is_some() || self.pmk.is_none());
            (Some((i, tid)), if ok { data::OWN_MAX_AMSDU.min(c.max_amsdu) } else { 0 })
        });
        for u in plan {
            match u {
                data::TxUnit::Single(f) => self.send_eth_one(f),
                data::TxUnit::Amsdu((i, tid), v) => self.send_amsdu(i, tid, &v),
            }
        }
        self.refresh_tim();
    }

    fn send_eth_one(&mut self, eth: &[u8]) {
        if eth.len() < 14 {
            return;
        }
        let da: MacAddr = eth[0..6].try_into().unwrap();
        if frames::is_multicast(&da) {
            self.send_group(eth);
        } else if let Some(i) = self.find_joined(&da) {
            self.send_unicast(i, eth);
        }
    }

    /// Is A-MSDU TX enabled to client `mac` on `tid` (active TX block-ack
    /// session with A-MSDU accepted, `tx_amsdu` configured)?
    pub fn tx_amsdu_active(&self, mac: &MacAddr, tid: u8) -> bool {
        let t = tid as usize & 7;
        self.cfg.tx_amsdu
            && self.find(mac).is_some_and(|i| self.clients[i].tx_ba[t] == TxBa::Active && self.clients[i].tx_ba_amsdu[t])
    }

    /// Deauthenticate everyone (AP shutting down).
    pub fn disconnect_all(&mut self) {
        while !self.clients.is_empty() {
            let deauth = (self.clients[0].st >= CState::Assoc).then_some(frames::reason::DEAUTH_LEAVING);
            self.drop_client(0, deauth, ClientLeaveReason::ApShutdown);
        }
        self.mcast_q.clear();
        self.refresh_tim();
    }

    /// Received 802.11 frame (no FCS).
    pub fn rx(&mut self, f: &[u8], rssi: i8, channel: u8) {
        self.rx_cow(std::borrow::Cow::Borrowed(f), rssi, channel)
    }

    /// Like [`AccessPoint::rx`], taking ownership of the frame buffer: data
    /// frames are decrypted and converted to Ethernet in place without a copy.
    pub fn rx_owned(&mut self, f: Vec<u8>, rssi: i8, channel: u8) {
        self.rx_cow(std::borrow::Cow::Owned(f), rssi, channel)
    }

    fn rx_cow(&mut self, frame: std::borrow::Cow<'_, [u8]>, rssi: i8, _channel: u8) {
        let f: &[u8] = &frame;
        if f.len() < 10 {
            return;
        }
        match frames::frame_type(f) {
            TYPE_MGMT if f.len() >= 24 => self.rx_mgmt(f, rssi),
            TYPE_DATA if f.len() >= 24 => self.rx_data(frame, rssi),
            TYPE_CTRL if f.len() >= 16 => self.rx_ctrl(f),
            _ => {}
        }
        self.refresh_tim();
    }

    // ---- helpers ----

    fn find(&self, mac: &MacAddr) -> Option<usize> {
        self.clients.iter().position(|c| &c.mac == mac)
    }

    fn find_joined(&self, mac: &MacAddr) -> Option<usize> {
        self.clients.iter().position(|c| &c.mac == mac && c.st == CState::Joined)
    }

    fn current_gtk(&self) -> GtkInfo {
        let mut g = self.gtk;
        g.rsc = self.gtk_tx_pn().to_le_bytes();
        g
    }

    fn tsf(&self) -> u64 {
        self.now.saturating_duration_since(self.start).as_micros() as u64
    }

    fn tx_mgmt(&mut self, mut f: Vec<u8>, aid: Option<u16>) {
        let no_ack = frames::is_multicast(&frames::addr(&f, 1));
        // A3 = BSSID for everything the AP sends.
        f[16..22].copy_from_slice(&self.cfg.mac);
        self.actions.push_back(ApAction::Tx(f, ApTxHint::mgmt(aid, no_ack)));
    }

    fn tim_now(&self) -> (Vec<u16>, bool) {
        let aids = self.clients.iter().filter(|c| c.ps && !c.psq.is_empty()).map(|c| c.aid).collect();
        (aids, !self.mcast_q.is_empty())
    }

    fn refresh_tim(&mut self) {
        let t = self.tim_now();
        if t != self.tim_state {
            self.tim_state = t;
            let b = self.beacon_template();
            self.actions.push_back(ApAction::Beacon(b));
        }
    }

    fn beacon_event(&mut self) {
        let dtim = self.dtim_count == 0;
        if self.cfg.software_beacons {
            let (aids, mc) = self.tim_now();
            let mut tim = Vec::new();
            elems::push_tim(&mut tim, self.dtim_count, self.bss.dtim_period, &aids, mc && dtim);
            let seq = self.seq.next_ctrl();
            let b = elems::beacon(&self.bss, seq, self.tsf(), &tim);
            self.actions.push_back(ApAction::Tx(b, ApTxHint::mgmt(None, true)));
        }
        if dtim {
            let n = self.mcast_q.len();
            for (k, mut f) in self.mcast_q.drain(..).enumerate() {
                if k + 1 < n {
                    f[1] |= flags::MORE_DATA;
                }
                self.actions.push_back(ApAction::Tx(f, ApTxHint { kind: TxKind::Data, no_ack: true, ampdu: false, tid: 0, aid: None }));
            }
        }
        self.dtim_count = if self.dtim_count == 0 { self.bss.dtim_period - 1 } else { self.dtim_count - 1 };
    }

    /// Remove client `i`, optionally sending a deauth; ClientLeft if it had joined.
    fn drop_client(&mut self, i: usize, deauth: Option<u16>, why: ClientLeaveReason) {
        let c = self.clients.remove(i);
        if let Some(r) = deauth {
            let f = frames::deauth(&c.mac, &self.cfg.mac, &self.cfg.mac, r, self.seq.next_ctrl());
            self.tx_mgmt(f, Some(c.aid).filter(|a| *a != 0));
        }
        if c.st == CState::Joined {
            self.actions.push_back(ApAction::ClientLeft { mac: c.mac, aid: c.aid, reason: why });
        }
    }

    fn alloc_aid(&self) -> Option<u16> {
        let max = self.cfg.max_clients.clamp(1, 2007) as u16;
        (1..=max).find(|a| !self.clients.iter().any(|c| c.aid == *a))
    }

    /// FromDS data frame to `eth`'s DA.
    fn build_from_ds(&self, eth: &[u8], tid: Option<u8>, seq: u16) -> Option<Vec<u8>> {
        let mut f = data::eth_to_80211(eth, &self.cfg.mac, &self.cfg.mac, tid, seq)?;
        f[1] = flags::FROM_DS;
        f[4..10].copy_from_slice(&eth[0..6]);
        f[10..16].copy_from_slice(&self.cfg.mac);
        f[16..22].copy_from_slice(&eth[6..12]);
        Some(f)
    }

    fn queue_or_tx(&mut self, i: usize, f: Vec<u8>, hint: ApTxHint) {
        let cap = self.cfg.ps_queue_len.max(1);
        let c = &mut self.clients[i];
        if c.ps {
            if c.psq.len() >= cap {
                c.psq.pop_front();
            }
            c.psq.push_back((f, hint));
        } else {
            self.actions.push_back(ApAction::Tx(f, hint));
        }
    }

    fn send_unicast(&mut self, i: usize, eth: &[u8]) {
        let tid = self.clients[i].qos.then(|| data::eth_priority(eth));
        // (Not while dozing: the ADDBA exchange would need the client awake.)
        if let Some(t) = tid
            && self.clients[i].tx_ba[t as usize] == TxBa::Off
            && !self.clients[i].ps
        {
            self.start_tx_ba(i, t);
        }
        let seq = match tid {
            Some(t) => self.clients[i].tid_seq[t as usize].next_ctrl(),
            None => self.seq.next_ctrl(),
        };
        let Some(mut f) = self.build_from_ds(eth, tid, seq) else { return };
        let c = &mut self.clients[i];
        match c.ptk.as_mut() {
            Some(k) => {
                if k.encrypt(&mut f).is_err() {
                    return;
                }
            }
            None if self.pmk.is_some() => return,
            None => {}
        }
        let (ampdu, t) = match tid {
            Some(t) => (c.tx_ba[t as usize] == TxBa::Active, t),
            None => (false, 0),
        };
        let hint = ApTxHint { kind: TxKind::Data, no_ack: false, ampdu, tid: t, aid: Some(c.aid) };
        self.queue_or_tx(i, f, hint);
    }

    /// A-MSDU of `eths` (all to client `i`, TID `tid`), FromDS with A3 = BSSID.
    fn send_amsdu(&mut self, i: usize, tid: u8, eths: &[&[u8]]) {
        let seq = self.clients[i].tid_seq[tid as usize].next_ctrl();
        let c = &mut self.clients[i];
        let mut f = data::amsdu_to_80211(flags::FROM_DS, &c.mac, &self.cfg.mac, &self.cfg.mac, tid, seq, None, eths);
        match c.ptk.as_mut() {
            Some(k) => {
                if k.encrypt(&mut f).is_err() {
                    return;
                }
            }
            None if self.pmk.is_some() => return,
            None => {}
        }
        let hint = ApTxHint { kind: TxKind::Data, no_ack: false, ampdu: true, tid, aid: Some(c.aid) };
        self.queue_or_tx(i, f, hint);
    }

    fn send_group(&mut self, eth: &[u8]) {
        if !self.clients.iter().any(|c| c.st == CState::Joined) {
            return;
        }
        let seq = self.seq.next_ctrl();
        let Some(mut f) = self.build_from_ds(eth, None, seq) else { return };
        if let Some(k) = self.gtk_key.as_mut()
            && k.encrypt(&mut f).is_err()
        {
            return;
        }
        if self.clients.iter().any(|c| c.st == CState::Joined && c.ps) {
            if self.mcast_q.len() >= MCAST_QUEUE_LEN {
                self.mcast_q.pop_front();
            }
            self.mcast_q.push_back(f);
        } else {
            self.actions.push_back(ApAction::Tx(f, ApTxHint { kind: TxKind::Data, no_ack: true, ampdu: false, tid: 0, aid: None }));
        }
    }

    fn send_eapol(&mut self, i: usize, eapol: &[u8]) {
        let c = &self.clients[i];
        let mut eth = Vec::with_capacity(14 + eapol.len());
        eth.extend_from_slice(&c.mac);
        eth.extend_from_slice(&self.cfg.mac);
        eth.extend_from_slice(&ETHERTYPE_EAPOL.to_be_bytes());
        eth.extend_from_slice(eapol);
        let tid = c.qos.then_some(7u8);
        let seq = match tid {
            Some(t) => self.clients[i].tid_seq[t as usize].next_ctrl(),
            None => self.seq.next_ctrl(),
        };
        let Some(mut f) = self.build_from_ds(&eth, tid, seq) else { return };
        let c = &mut self.clients[i];
        if let Some(k) = c.ptk.as_mut()
            && k.encrypt(&mut f).is_err()
        {
            return;
        }
        let hint = ApTxHint { kind: TxKind::Eapol, no_ack: false, ampdu: false, tid: tid.unwrap_or(0), aid: Some(c.aid) };
        self.actions.push_back(ApAction::Tx(f, hint));
    }

    /// Apply authenticator events; returns true if the client was removed.
    fn auth_events(&mut self, i: usize, ev: Vec<AuthEvent>) -> bool {
        for e in ev {
            match e {
                AuthEvent::Send(m) => self.send_eapol(i, &m),
                AuthEvent::InstallPtk(tk) => self.clients[i].ptk = Some(CcmpKey::new(&tk, 0)),
                AuthEvent::Complete => self.joined(i),
                AuthEvent::Fail(r) => {
                    self.drop_client(i, Some(r), ClientLeaveReason::HandshakeFailed(r));
                    return true;
                }
            }
        }
        false
    }

    fn joined(&mut self, i: usize) {
        let c = &mut self.clients[i];
        c.st = CState::Joined;
        c.auth = None;
        let caps = c.info.clone().unwrap();
        let (mac, aid) = (c.mac, c.aid);
        self.actions.push_back(ApAction::ClientJoined { mac, aid, caps });
    }

    // ---- power save ----

    fn set_pm(&mut self, i: usize, pm: bool) {
        let c = &mut self.clients[i];
        if c.st < CState::Assoc || c.ps == pm {
            return;
        }
        c.ps = pm;
        if c.st == CState::Joined {
            self.actions.push_back(ApAction::PowerSave { aid: c.aid, dozing: pm });
        }
        let c = &mut self.clients[i];
        if !pm {
            for (mut f, h) in c.psq.drain(..) {
                f[1] &= !flags::MORE_DATA;
                self.actions.push_back(ApAction::Tx(f, h));
            }
        }
    }

    fn ps_poll(&mut self, i: usize) {
        let c = &mut self.clients[i];
        match c.psq.pop_front() {
            Some((mut f, h)) => {
                if c.psq.is_empty() {
                    f[1] &= !flags::MORE_DATA;
                } else {
                    f[1] |= flags::MORE_DATA;
                }
                self.actions.push_back(ApAction::Tx(f, h));
            }
            None => {
                // Nothing buffered: null data frame.
                let (mac, aid) = (c.mac, c.aid);
                let mut f = Vec::with_capacity(24);
                f.extend_from_slice(&[frames::fc0(TYPE_DATA, subtype::NULL), flags::FROM_DS, 0, 0]);
                f.extend_from_slice(&mac);
                f.extend_from_slice(&self.cfg.mac);
                f.extend_from_slice(&self.cfg.mac);
                f.extend_from_slice(&self.seq.next_ctrl().to_le_bytes());
                self.actions.push_back(ApAction::Tx(f, ApTxHint { kind: TxKind::Data, no_ack: false, ampdu: false, tid: 0, aid: Some(aid) }));
            }
        }
    }

    // ---- block ack ----

    fn start_tx_ba(&mut self, i: usize, tid: u8) {
        let c = &self.clients[i];
        if !self.cfg.tx_ampdu || !c.qos || !c.ht || tid > 7 {
            self.clients[i].tx_ba[tid as usize & 7] = TxBa::Declined;
            return;
        }
        self.ba_token = self.ba_token.wrapping_add(1).max(1);
        let token = self.ba_token;
        let ssn = c.tid_seq[tid as usize].clone().next_ctrl() >> 4;
        let a = Addba { token, status: 0, amsdu: self.cfg.tx_amsdu, tid, buf_size: TX_BA_BUF, timeout: 0, ssn };
        let f = frames::addba_request(&c.mac, &self.cfg.mac, &a, self.seq.next_ctrl());
        let aid = c.aid;
        self.clients[i].tx_ba[tid as usize] = TxBa::Pending { token, until: self.now + ADDBA_TIMEOUT };
        self.clients[i].tx_ba_amsdu[tid as usize] = false;
        self.tx_mgmt(f, Some(aid));
    }

    /// Returns true if the client was removed.
    fn tick_ba(&mut self, i: usize) -> bool {
        let now = self.now;
        let to = self.cfg.reorder_timeout;
        let c = &mut self.clients[i];
        for t in c.tx_ba.iter_mut() {
            if let TxBa::Pending { until, .. } = *t
                && now >= until
            {
                *t = TxBa::Declined;
            }
        }
        let mut out = Vec::new();
        for r in c.rx_ba.iter_mut().flatten() {
            r.flush_timed_out(now, to, &mut out);
        }
        self.release_all(i, out)
    }

    /// Release in-order frames; stops (returns true) if the client was removed.
    fn release_all(&mut self, i: usize, out: Vec<RxItem>) -> bool {
        for item in out {
            if self.rx_release(i, item) {
                return true;
            }
        }
        false
    }

    fn rx_action(&mut self, i: usize, body: &[u8]) {
        if body.len() < 2 || body[0] != ba::CATEGORY {
            return;
        }
        let (mac, aid) = (self.clients[i].mac, self.clients[i].aid);
        match body[1] {
            ba::ADDBA_REQ => {
                let Some(req) = frames::parse_addba_req(body) else { return };
                let ok = self.cfg.rx_ampdu && req.tid < 8 && body[3] & 0x02 != 0;
                let buf_size = if req.buf_size == 0 || req.buf_size > RX_BA_BUF { RX_BA_BUF } else { req.buf_size };
                // A-MSDUs inside A-MPDUs are de-aggregated on RX.
                let resp = Addba { status: if ok { ba::STATUS_SUCCESS } else { ba::STATUS_DECLINED }, amsdu: req.amsdu && ok, buf_size, ..req };
                if ok {
                    let mut out = Vec::new();
                    if let Some(mut old) = self.clients[i].rx_ba[req.tid as usize].take() {
                        old.flush_all(&mut out);
                    }
                    self.clients[i].rx_ba[req.tid as usize] = Some(ReorderBuf::new(req.ssn, buf_size));
                    if self.release_all(i, out) {
                        return;
                    }
                }
                let f = frames::addba_response(&mac, &self.cfg.mac, &resp, self.seq.next_ctrl());
                self.tx_mgmt(f, Some(aid));
            }
            ba::ADDBA_RESP => {
                let Some(r) = frames::parse_addba_resp(body) else { return };
                let t = r.tid as usize & 7;
                if let TxBa::Pending { token, .. } = self.clients[i].tx_ba[t]
                    && token == r.token
                {
                    self.clients[i].tx_ba[t] = if r.status == ba::STATUS_SUCCESS { TxBa::Active } else { TxBa::Declined };
                    self.clients[i].tx_ba_amsdu[t] = r.status == ba::STATUS_SUCCESS && r.amsdu && self.cfg.tx_amsdu;
                }
            }
            ba::DELBA => {
                let Some((tid, initiator, _)) = frames::parse_delba(body) else { return };
                let t = tid as usize & 7;
                if initiator {
                    let mut out = Vec::new();
                    if let Some(mut r) = self.clients[i].rx_ba[t].take() {
                        r.flush_all(&mut out);
                    }
                    self.release_all(i, out);
                } else {
                    self.clients[i].tx_ba[t] = TxBa::Declined;
                    self.clients[i].tx_ba_amsdu[t] = false;
                }
            }
            _ => {}
        }
    }

    // ---- rx: control ----

    fn rx_ctrl(&mut self, f: &[u8]) {
        let st = frames::frame_subtype(f);
        let ra = frames::addr(f, 1);
        let ta = frames::addr(f, 2);
        if ra != self.cfg.mac {
            return;
        }
        let Some(i) = self.find(&ta) else { return };
        if self.clients[i].st < CState::Assoc {
            return;
        }
        match st {
            // PS-Poll
            10 => {
                let aid = u16::from_le_bytes([f[2], f[3]]) & 0x3fff;
                if aid != self.clients[i].aid {
                    return;
                }
                self.clients[i].last_rx = self.now;
                self.ps_poll(i);
            }
            frames::CTRL_BAR => {
                let Some((_, _, tid, ssn)) = frames::parse_bar(f) else { return };
                let mut out = Vec::new();
                if let Some(r) = self.clients[i].rx_ba.get_mut(tid as usize).and_then(|r| r.as_mut()) {
                    r.move_head(ssn, &mut out);
                }
                self.release_all(i, out);
            }
            _ => {}
        }
    }

    // ---- rx: management ----

    fn rx_mgmt(&mut self, f: &[u8], rssi: i8) {
        let st = frames::frame_subtype(f);
        let a1 = frames::addr(f, 1);
        let sa = frames::addr(f, 2);
        if sa == self.cfg.mac || frames::is_multicast(&sa) {
            return;
        }
        let body = frames::mgmt_body(f).to_vec();
        if st == subtype::PROBE_REQ {
            if a1 != self.cfg.mac && !frames::is_multicast(&a1) {
                return;
            }
            let ies = &body;
            let ssid_ok = match ie::find(ies, id::SSID) {
                Some(s) => s.is_empty() || s == self.cfg.ssid.as_slice(),
                None => false,
            };
            if ssid_ok {
                let aid = self.find(&sa).map(|i| self.clients[i].aid).filter(|a| *a != 0);
                let p = elems::probe_response(&self.bss, &sa, self.seq.next_ctrl(), self.tsf());
                self.tx_mgmt(p, aid);
            }
            return;
        }
        if a1 != self.cfg.mac || frames::addr(f, 3) != self.cfg.mac {
            return;
        }
        if let Some(i) = self.find(&sa) {
            self.clients[i].last_rx = self.now;
            self.clients[i].rssi = rssi;
            if !matches!(st, subtype::AUTH | subtype::ASSOC_REQ | subtype::REASSOC_REQ) {
                self.set_pm(i, f[1] & flags::PWR_MGT != 0);
            }
        }
        match st {
            subtype::AUTH => self.rx_auth(sa, &body),
            subtype::ASSOC_REQ => self.rx_assoc(sa, &body, false),
            subtype::REASSOC_REQ => self.rx_assoc(sa, &body, true),
            subtype::DEAUTH | subtype::DISASSOC => {
                let Some(i) = self.find(&sa) else { return };
                let r = if body.len() >= 2 { u16::from_le_bytes([body[0], body[1]]) } else { 0 };
                let why = if st == subtype::DEAUTH { ClientLeaveReason::Deauth(r) } else { ClientLeaveReason::Disassoc(r) };
                self.drop_client(i, None, why);
            }
            subtype::ACTION => {
                if let Some(i) = self.find(&sa)
                    && self.clients[i].st >= CState::Assoc
                {
                    self.rx_action(i, &body);
                }
            }
            _ => {}
        }
    }

    fn rx_auth(&mut self, sa: MacAddr, body: &[u8]) {
        if body.len() < 6 {
            return;
        }
        let alg = u16::from_le_bytes([body[0], body[1]]);
        let tseq = u16::from_le_bytes([body[2], body[3]]);
        if tseq != 1 {
            return;
        }
        if alg != 0 {
            let f = elems::auth_response(&self.bss, &sa, alg, status::UNSUPPORTED_AUTH_ALG, self.seq.next_ctrl());
            self.tx_mgmt(f, None);
            return;
        }
        if let Some(i) = self.find(&sa) {
            // Fresh authentication: forget the old association.
            self.drop_client(i, None, ClientLeaveReason::Rejoin);
        }
        let st = if self.clients.len() >= self.cfg.max_clients * 2 + 8 {
            status::AP_FULL
        } else {
            self.clients.push(Client::new(sa, self.now));
            status::SUCCESS
        };
        let f = elems::auth_response(&self.bss, &sa, 0, st, self.seq.next_ctrl());
        self.tx_mgmt(f, None);
    }

    /// Validate the client's RSN element for WPA2-PSK/CCMP without required PMF.
    fn check_rsn(&self, ies: &[u8]) -> Result<Vec<u8>, u16> {
        let raw = ie::find_raw(ies, id::RSN).ok_or(status::INVALID_IE)?;
        let r = ie::parse_rsn(&raw[2..]).ok_or(status::INVALID_IE)?;
        if r.group != ie::CIPHER_CCMP {
            return Err(status::INVALID_GROUP_CIPHER);
        }
        if r.pairwise.len() != 1 || r.pairwise[0] != ie::CIPHER_CCMP {
            return Err(status::INVALID_PAIRWISE_CIPHER);
        }
        if r.akms.len() != 1 || r.akms[0] != ie::AKM_PSK {
            return Err(status::INVALID_AKMP);
        }
        if r.mfpr() {
            return Err(status::ROBUST_MGMT_POLICY);
        }
        Ok(raw.to_vec())
    }

    fn peer_info(&self, mac: MacAddr, aid: u16, ies: &[u8]) -> (PeerInfo, bool) {
        let band5 = self.bss.band5();
        let ours: &[u8] = if band5 { &frames::RATES_5G } else { &frames::RATES_2G };
        let mut theirs = ie::find(ies, id::SUPP_RATES).unwrap_or(&[]).to_vec();
        theirs.extend_from_slice(ie::find(ies, id::EXT_RATES).unwrap_or(&[]));
        let mut legacy_rates: Vec<u8> = ours.iter().copied().filter(|r| theirs.iter().any(|t| t & 0x7f == *r)).collect();
        legacy_rates.sort_unstable();
        let htc = ie::find(ies, id::HT_CAP).and_then(HtCaps::parse);
        let ht_mcs_mask = htc.map(|h| h.rx_mcs[0]).unwrap_or(0);
        let ht = htc.is_some() && ht_mcs_mask != 0;
        let cap = htc.map(|h| h.cap_info).unwrap_or(0);
        let vhtc = ie::find(ies, id::VHT_CAP).and_then(VhtCaps::parse).filter(|_| ht && self.bss.vht());
        let vht_max_mcs_1ss = vhtc.and_then(|v| v.max_mcs_1ss());
        let vht = vht_max_mcs_1ss.is_some();
        let ow = self.bss.op_width();
        let width = if vht && ow == ChanWidth::W80 {
            ChanWidth::W80
        } else if ht && ow >= ChanWidth::W40 && cap & bssparse::HT_CAP_WIDTH_40 != 0 {
            ChanWidth::W40
        } else {
            ChanWidth::W20
        };
        let info = PeerInfo {
            bssid: mac,
            aid,
            width,
            legacy_rates,
            ht,
            ht_mcs_mask,
            vht,
            vht_max_mcs_1ss,
            sgi20: ht && cap & bssparse::HT_CAP_SGI20 != 0,
            sgi40: ht && width >= ChanWidth::W40 && cap & bssparse::HT_CAP_SGI40 != 0,
            sgi80: vht && width == ChanWidth::W80 && vhtc.is_some_and(|v| v.cap_info & bssparse::VHT_CAP_SGI80 != 0),
            ldpc: if vht {
                vhtc.is_some_and(|v| v.cap_info & bssparse::VHT_CAP_RXLDPC != 0)
            } else {
                ht && cap & bssparse::HT_CAP_LDPC != 0
            },
        };
        (info, vht)
    }

    fn rx_assoc(&mut self, sa: MacAddr, body: &[u8], reassoc: bool) {
        let Some(i) = self.find(&sa) else {
            let f = frames::deauth(&sa, &self.cfg.mac, &self.cfg.mac, ap_reason::CLASS2_FROM_NONAUTH, self.seq.next_ctrl());
            self.tx_mgmt(f, None);
            return;
        };
        let fixed = if reassoc { 10 } else { 4 };
        if body.len() < fixed {
            return;
        }
        let ies = &body[fixed..];
        let mut st = status::SUCCESS;
        if ie::find(ies, id::SSID) != Some(self.cfg.ssid.as_slice()) {
            st = status::UNSPECIFIED;
        }
        let mut rsn = None;
        if st == status::SUCCESS && self.pmk.is_some() {
            match self.check_rsn(ies) {
                Ok(r) => rsn = Some(r),
                Err(s) => st = s,
            }
        }
        // Re-association of a joined client: start over.
        if self.clients[i].st == CState::Joined {
            let mac = self.clients[i].mac;
            let aid = self.clients[i].aid;
            self.actions.push_back(ApAction::ClientLeft { mac, aid, reason: ClientLeaveReason::Rejoin });
        }
        let aid = match self.clients[i].aid {
            0 => self.alloc_aid(),
            a => Some(a),
        };
        let aid = match aid {
            Some(a) if st == status::SUCCESS => a,
            Some(_) => 0,
            None => {
                st = status::AP_FULL;
                0
            }
        };
        let (info, vht) = self.peer_info(sa, aid, ies);
        let wmm = ie::find_vendor(ies, ie::OUI_MS, 2).is_some();
        let opts = elems::AssocRespOpts { reassoc, status: st, aid, ht: info.ht, vht, wmm };
        let resp = elems::assoc_response(&self.bss, &sa, &opts, self.seq.next_ctrl());
        if st != status::SUCCESS {
            self.tx_mgmt(resp, None);
            let mut c = Client::new(sa, self.now);
            c.st = CState::Authed;
            self.clients[i] = c;
            return;
        }
        let now = self.now;
        let mut c = Client::new(sa, now);
        c.aid = aid;
        c.st = CState::Assoc;
        c.rssi = self.clients[i].rssi;
        c.qos = wmm;
        c.ht = info.ht;
        c.max_amsdu = data::peer_max_amsdu(
            ie::find(ies, id::HT_CAP).and_then(HtCaps::parse).filter(|_| info.ht).as_ref(),
            ie::find(ies, id::VHT_CAP).and_then(VhtCaps::parse).filter(|_| vht).as_ref(),
        );
        c.info = Some(info);
        c.rsn_ie = rsn.clone();
        self.clients[i] = c;
        self.tx_mgmt(resp, Some(aid));
        match (self.pmk, rsn) {
            (Some(pmk), Some(client_rsn)) => {
                self.nonce_ctr += 1;
                let anonce = crypto::gen_nonce(&self.seed, &self.cfg.mac, self.nonce_ctr);
                let own = self.bss.rsn_ie.clone().unwrap();
                let mut a = Authenticator::new(pmk, self.cfg.mac, sa, own, client_rsn, anonce, self.cfg.eapol_timeout, self.cfg.eapol_tries, now);
                let ev = a.start(now);
                self.clients[i].auth = Some(a);
                self.auth_events(i, ev);
            }
            _ => self.joined(i),
        }
    }

    // ---- rx: data ----

    fn rx_data(&mut self, frame: std::borrow::Cow<'_, [u8]>, rssi: i8) {
        let f: &[u8] = &frame;
        if f[1] & (flags::TO_DS | flags::FROM_DS) != flags::TO_DS || frames::addr(f, 1) != self.cfg.mac {
            return;
        }
        let sa = frames::addr(f, 2);
        let i = match self.find(&sa) {
            Some(i) if self.clients[i].st >= CState::Assoc => i,
            _ => {
                let fr = frames::deauth(&sa, &self.cfg.mac, &self.cfg.mac, ap_reason::CLASS3_FROM_NONASSOC, self.seq.next_ctrl());
                self.tx_mgmt(fr, None);
                return;
            }
        };
        self.clients[i].last_rx = self.now;
        self.clients[i].rssi = rssi;
        self.set_pm(i, f[1] & flags::PWR_MGT != 0);
        if frames::frame_subtype(f) & 0x4 != 0 {
            return; // (QoS) null
        }
        let h = match frames::hdr_len(f) {
            Some(h) => h,
            None => return,
        };
        let qos_tid = frames::is_qos_data(f).then(|| f[h - 2 - if f[1] & flags::ORDER != 0 { 4 } else { 0 }] & 0x0f);
        let ba_tid = qos_tid.filter(|&t| t < 8 && self.clients[i].rx_ba[t as usize].is_some());
        let sc = frames::seq_ctrl(f);
        if ba_tid.is_none() {
            let k = qos_tid.map(|t| (t as usize).min(7)).unwrap_or(8);
            let c = &mut self.clients[i];
            if f[1] & flags::RETRY != 0 && c.last_rx_seq[k] == Some(sc) {
                return;
            }
            c.last_rx_seq[k] = Some(sc);
        }
        let mut buf = frame.into_owned();
        let mut pn = None;
        if buf[1] & flags::PROTECTED != 0 {
            let Some(key) = self.clients[i].ptk.as_mut() else { return };
            match key.decrypt_no_replay(&mut buf) {
                Ok(p) => pn = Some(p),
                Err(_) => return,
            }
        } else if self.pmk.is_some() && data::eapol_payload(&buf).is_none() {
            return;
        }
        if let Some(t) = ba_tid {
            let mut out = Vec::new();
            let now = self.now;
            self.clients[i].rx_ba[t as usize].as_mut().unwrap().insert(sc >> 4, (buf, pn), now, &mut out);
            self.release_all(i, out);
        } else {
            self.rx_release(i, (buf, pn));
        }
    }

    /// Deliver one in-order frame; returns true if the client was removed.
    fn rx_release(&mut self, i: usize, (buf, pn): RxItem) -> bool {
        if let Some((pn, idx)) = pn {
            let Some(key) = self.clients[i].ptk.as_mut() else { return false };
            if !key.check_replay(idx, pn) {
                return false;
            }
        }
        if let Some(e) = data::eapol_payload(&buf) {
            let e = e.to_vec();
            let gtk = self.current_gtk();
            let now = self.now;
            if let Some(a) = self.clients[i].auth.as_mut() {
                let ev = a.on_eapol(&e, now, &gtk);
                return self.auth_events(i, ev);
            }
            return false;
        }
        if self.clients[i].st != CState::Joined {
            return false;
        }
        let mut out = Vec::new();
        data::data_to_eth(buf, &mut out);
        for eth in out {
            self.route(i, eth);
        }
        false
    }

    /// Ethernet frame from client `from`: to the host, another client, or both.
    fn route(&mut self, from: usize, eth: Vec<u8>) {
        let da: MacAddr = eth[0..6].try_into().unwrap();
        if frames::is_multicast(&da) {
            if self.cfg.intra_bss && self.clients.iter().enumerate().any(|(k, c)| k != from && c.st == CState::Joined) {
                self.send_group(&eth);
            }
            self.actions.push_back(ApAction::DeliverEth(eth));
        } else if da == self.cfg.mac {
            self.actions.push_back(ApAction::DeliverEth(eth));
        } else if let Some(j) = self.find_joined(&da) {
            if self.cfg.intra_bss {
                self.send_unicast(j, &eth);
            }
        } else {
            self.actions.push_back(ApAction::DeliverEth(eth));
        }
    }
}

#[cfg(test)]
mod tests;

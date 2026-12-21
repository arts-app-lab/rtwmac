//! AccessPoint tests with real [`Station`]s as clients, wired over a
//! simulated (lossless) air.

use super::*;
use crate::station::{Action, LinkDownReason, ScanChannel, Station, StationConfig};

const AP: MacAddr = [0x02, 0xaa, 0, 0, 0, 1];
const STA1: MacAddr = [0x02, 0x51, 0, 0, 0, 1];
const STA2: MacAddr = [0x02, 0x51, 0, 0, 0, 2];
const HOST: MacAddr = [0x02, 0x77, 0, 0, 0, 9];
const PASS: &[u8] = b"correct horse battery";

fn eth(dst: MacAddr, src: MacAddr, payload: &[u8]) -> Vec<u8> {
    let mut e = dst.to_vec();
    e.extend_from_slice(&src);
    e.extend_from_slice(&[0x08, 0x00]);
    e.extend_from_slice(payload);
    e
}

struct Net {
    now: Instant,
    ch: u8,
    ap: AccessPoint,
    stas: Vec<Station>,
    /// Non-Tx AP actions.
    ap_ev: Vec<ApAction>,
    /// Every frame the AP put on the air.
    air: Vec<(Vec<u8>, ApTxHint)>,
    templates: Vec<Vec<u8>>,
    sta_ev: Vec<Vec<Action>>,
    /// Every frame the stations put on the air.
    sta_air: Vec<(Vec<u8>, crate::station::TxHint)>,
}

impl Net {
    fn new(cfg: ApConfig, stas: &[MacAddr]) -> Self {
        Self::new_with(cfg, stas, |_| {})
    }

    fn new_with(cfg: ApConfig, stas: &[MacAddr], sta_cfg: impl Fn(&mut StationConfig)) -> Self {
        let now = Instant::now();
        let ch = cfg.channel;
        let ap = AccessPoint::new(cfg, [0x42; 32], now);
        let stas: Vec<Station> = stas
            .iter()
            .map(|m| {
                let mut c = StationConfig::new(*m, [m[5]; 32]);
                c.channels = vec![ScanChannel { channel: ch, passive: false }];
                sta_cfg(&mut c);
                Station::new(c, now)
            })
            .collect();
        let n = stas.len();
        let mut net = Net { now, ch, ap, stas, ap_ev: vec![], air: vec![], templates: vec![], sta_ev: vec![vec![]; n], sta_air: vec![] };
        net.pump();
        net
    }

    fn pump(&mut self) {
        for _ in 0..10_000 {
            let mut any = false;
            while let Some(a) = self.ap.poll_action() {
                any = true;
                match a {
                    ApAction::Tx(f, h) => {
                        for s in self.stas.iter_mut() {
                            s.rx(&f, -40, self.ch);
                        }
                        self.air.push((f, h));
                    }
                    ApAction::Beacon(t) => self.templates.push(t),
                    other => self.ap_ev.push(other),
                }
            }
            for k in 0..self.stas.len() {
                while let Some(a) = self.stas[k].poll_action() {
                    any = true;
                    match a {
                        Action::Tx(f, h) => {
                            self.ap.rx(&f, -45, self.ch);
                            self.sta_air.push((f, h));
                        }
                        other => self.sta_ev[k].push(other),
                    }
                }
            }
            if !any {
                return;
            }
        }
        panic!("pump did not settle");
    }

    fn advance(&mut self, d: Duration) {
        self.now += d;
        self.ap.tick(self.now);
        for s in self.stas.iter_mut() {
            s.tick(self.now);
        }
        self.pump();
    }

    fn run_until(&mut self, max: Duration, mut cond: impl FnMut(&Net) -> bool) -> bool {
        let end = self.now + max;
        while self.now < end {
            if cond(self) {
                return true;
            }
            self.advance(Duration::from_millis(10));
        }
        cond(self)
    }

    fn join(&mut self, k: usize, pass: Option<&[u8]>) {
        let ssid = self.ap.config().ssid.clone();
        self.stas[k].connect(&ssid, pass);
        self.pump();
        assert!(self.run_until(Duration::from_secs(2), |n| n.stas[k].is_link_up()), "station {k} did not join");
    }

    fn sta_eth(&mut self, k: usize) -> Vec<Vec<u8>> {
        let v = std::mem::take(&mut self.sta_ev[k]);
        let (eths, rest): (Vec<_>, Vec<_>) = v.into_iter().partition(|a| matches!(a, Action::DeliverEth(_)));
        self.sta_ev[k] = rest;
        eths.into_iter().map(|a| if let Action::DeliverEth(e) = a { e } else { unreachable!() }).collect()
    }

    fn ap_eth(&mut self) -> Vec<Vec<u8>> {
        let v = std::mem::take(&mut self.ap_ev);
        let (eths, rest): (Vec<_>, Vec<_>) = v.into_iter().partition(|a| matches!(a, ApAction::DeliverEth(_)));
        self.ap_ev = rest;
        eths.into_iter().map(|a| if let ApAction::DeliverEth(e) = a { e } else { unreachable!() }).collect()
    }

    fn joined(&self) -> Vec<(MacAddr, u16, PeerInfo)> {
        self.ap_ev
            .iter()
            .filter_map(|a| match a {
                ApAction::ClientJoined { mac, aid, caps } => Some((*mac, *aid, caps.clone())),
                _ => None,
            })
            .collect()
    }

    fn left(&self) -> Vec<(MacAddr, ClientLeaveReason)> {
        self.ap_ev
            .iter()
            .filter_map(|a| match a {
                ApAction::ClientLeft { mac, reason, .. } => Some((*mac, reason.clone())),
                _ => None,
            })
            .collect()
    }

    /// Data frames to `da` the AP has sent since index `from` of the air log.
    fn data_to(&self, da: MacAddr, from: usize) -> Vec<(Vec<u8>, ApTxHint)> {
        self.air[from..]
            .iter()
            .filter(|(f, _)| frames::frame_type(f) == TYPE_DATA && frames::addr(f, 1) == da)
            .cloned()
            .collect()
    }
}

fn tim_of(beacon: &[u8]) -> Vec<u8> {
    ie::find(&beacon[36..], elems::ID_TIM).unwrap().to_vec()
}

fn ps_poll(aid: u16, sta: MacAddr) -> Vec<u8> {
    let mut f = vec![0xa4, 0x00];
    f.extend_from_slice(&(aid | 0xc000).to_le_bytes());
    f.extend_from_slice(&AP);
    f.extend_from_slice(&sta);
    f
}

#[test]
fn wpa2_join_data_broadcast_and_ampdu() {
    let mut n = Net::new(ApConfig::new(AP, b"rtwmac-test", Some(PASS), 6), &[STA1]);
    assert_eq!(n.templates.len(), 1, "initial beacon template");
    n.join(0, Some(PASS));
    // probe response went to the station
    assert!(n.air.iter().any(|(f, _)| frames::frame_subtype(f) == subtype::PROBE_RESP && frames::addr(f, 1) == STA1));
    let j = n.joined();
    assert_eq!(j.len(), 1);
    let (mac, aid, caps) = &j[0];
    assert_eq!((*mac, *aid), (STA1, 1));
    assert!(caps.ht && !caps.vht && caps.sgi20);
    assert_eq!(caps.width, ChanWidth::W20);
    assert_eq!(caps.legacy_rates.len(), 12);
    assert_eq!(caps.bssid, STA1);
    let cs = n.ap.clients();
    assert!(cs[0].joined && cs[0].aid == 1 && cs[0].rssi == -45);

    // Uplink: station -> host (through the station's RX BA session at the AP).
    assert!(n.stas[0].tx_ampdu_active(0), "AP accepted the station's ADDBA");
    for i in 0..5u8 {
        n.stas[0].send_eth(&eth(HOST, STA1, &[i; 40]));
    }
    n.pump();
    let up = n.ap_eth();
    assert_eq!(up, (0..5u8).map(|i| eth(HOST, STA1, &[i; 40])).collect::<Vec<_>>());

    // Downlink: host -> station, CCMP-protected QoS data with AID hint.
    let mark = n.air.len();
    n.ap.send_eth(&eth(STA1, HOST, b"down-1"));
    n.pump();
    assert_eq!(n.sta_eth(0), vec![eth(STA1, HOST, b"down-1")]);
    let d = n.data_to(STA1, mark);
    assert_eq!(d.len(), 1);
    assert!(d[0].0[1] & flags::PROTECTED != 0 && frames::is_qos_data(&d[0].0));
    assert_eq!(d[0].1.aid, Some(1));
    // The AP opened a TX BA session on TID 0; later frames carry the A-MPDU hint.
    assert!(n.stas[0].rx_ba_head(0).is_some());
    let mark = n.air.len();
    n.ap.send_eth(&eth(STA1, HOST, b"down-2"));
    n.pump();
    assert_eq!(n.sta_eth(0), vec![eth(STA1, HOST, b"down-2")]);
    assert!(n.data_to(STA1, mark)[0].1.ampdu);

    // Broadcast via the GTK (key id 1), no ACK.
    let mark = n.air.len();
    let b = eth(frames::BROADCAST, HOST, b"arp-ish");
    n.ap.send_eth(&b);
    n.pump();
    assert_eq!(n.sta_eth(0), vec![b.clone()]);
    let g = n.data_to(frames::BROADCAST, mark);
    assert_eq!(g.len(), 1);
    assert!(g[0].1.no_ack && g[0].1.aid.is_none());
    assert_eq!(crate::ccmp::read_pn(&g[0].0).unwrap().1, 1);

    // Unknown unicast destination: dropped.
    let mark = n.air.len();
    n.ap.send_eth(&eth([0x02, 9, 9, 9, 9, 9], HOST, b"x"));
    n.pump();
    assert!(n.air.len() == mark);

    // Software beacons every 100 TU keep the station alive.
    let mark = n.air.len();
    for _ in 0..50 {
        n.advance(Duration::from_millis(10));
    }
    let beacons = n.air[mark..].iter().filter(|(f, _)| frames::frame_subtype(f) == subtype::BEACON && frames::frame_type(f) == TYPE_MGMT).count();
    assert!((4..=6).contains(&beacons), "{beacons} beacons");
    assert!(n.stas[0].is_link_up());
}

#[test]
fn power_save_ps_poll_dtim_and_wake() {
    let mut n = Net::new(ApConfig::new(AP, b"rtwmac-test", Some(PASS), 6), &[STA1]);
    n.join(0, Some(PASS));
    // Warm up TID 0 (TX BA session) while awake.
    n.ap.send_eth(&eth(STA1, HOST, b"warm"));
    n.pump();
    n.sta_eth(0);

    // Station dozes.
    n.ap.rx(&frames::null_data(&AP, &STA1, true, 0x500), -40, 6);
    n.pump();
    assert!(n.ap.clients()[0].power_save);
    assert_eq!(n.ap_ev.last(), Some(&ApAction::PowerSave { aid: 1, dozing: true }));
    let mark = n.air.len();
    let tmpl = n.templates.len();
    for i in 0..3u8 {
        n.ap.send_eth(&eth(STA1, HOST, &[i; 20]));
    }
    n.pump();
    assert!(n.data_to(STA1, mark).is_empty(), "buffered while dozing");
    assert_eq!(n.ap.clients()[0].buffered, 3);
    // TIM in the new template: AID 1 set.
    assert_eq!(n.templates.len(), tmpl + 1);
    assert_eq!(tim_of(n.templates.last().unwrap()), [0, 1, 0, 0x02]);
    // Software beacon also carries it.
    let mark_b = n.air.len();
    n.advance(Duration::from_millis(110));
    let bcn = n.air[mark_b..].iter().find(|(f, _)| frames::frame_subtype(f) == subtype::BEACON).unwrap();
    assert_eq!(tim_of(&bcn.0), [0, 1, 0, 0x02]);

    // PS-Poll: one frame at a time, More Data on all but the last.
    let mut more = vec![];
    for _ in 0..3 {
        let mark = n.air.len();
        n.ap.rx(&ps_poll(1, STA1), -40, 6);
        n.pump();
        let d = n.data_to(STA1, mark);
        assert_eq!(d.len(), 1);
        more.push(d[0].0[1] & flags::MORE_DATA != 0);
    }
    assert_eq!(more, [true, true, false]);
    assert_eq!(n.sta_eth(0), (0..3u8).map(|i| eth(STA1, HOST, &[i; 20])).collect::<Vec<_>>());
    assert_eq!(tim_of(n.templates.last().unwrap()), [0, 1, 0, 0]);
    // Nothing left: null data frame.
    let mark = n.air.len();
    n.ap.rx(&ps_poll(1, STA1), -40, 6);
    n.pump();
    let d = n.data_to(STA1, mark);
    assert_eq!(d.len(), 1);
    assert_eq!(frames::frame_subtype(&d[0].0), subtype::NULL);

    // Multicast while a client dozes: held until after the next DTIM beacon.
    let mark = n.air.len();
    let b = eth(frames::BROADCAST, HOST, b"mcast");
    n.ap.send_eth(&b);
    n.pump();
    assert!(n.data_to(frames::BROADCAST, mark).is_empty());
    assert_eq!(tim_of(n.templates.last().unwrap())[2] & 1, 1, "mcast bit in template");
    n.advance(Duration::from_millis(110));
    let after: Vec<_> = n.air[mark..].iter().map(|(f, _)| (frames::frame_type(f), frames::frame_subtype(f))).collect();
    let bi = after.iter().position(|x| *x == (TYPE_MGMT, subtype::BEACON)).unwrap();
    let di = n.air[mark..].iter().position(|(f, _)| frames::frame_type(f) == TYPE_DATA && frames::addr(f, 1) == frames::BROADCAST).unwrap();
    assert!(bi < di, "multicast follows the DTIM beacon");
    let bcn = &n.air[mark + bi].0;
    assert_eq!(tim_of(bcn)[2] & 1, 1);
    assert_eq!(n.sta_eth(0), vec![b]);

    // Wake (PM=0): everything buffered goes out at once, More Data clear.
    for i in 0..2u8 {
        n.ap.send_eth(&eth(STA1, HOST, &[0x80 | i; 10]));
    }
    n.pump();
    let mark = n.air.len();
    let ev = n.ap_ev.len();
    n.ap.rx(&frames::null_data(&AP, &STA1, false, 0x510), -40, 6);
    n.pump();
    assert_eq!(n.ap_ev[ev..], [ApAction::PowerSave { aid: 1, dozing: false }]);
    let d = n.data_to(STA1, mark);
    assert_eq!(d.len(), 2);
    assert!(d.iter().all(|(f, _)| f[1] & flags::MORE_DATA == 0));
    assert_eq!(n.sta_eth(0), (0..2u8).map(|i| eth(STA1, HOST, &[0x80 | i; 10])).collect::<Vec<_>>());
    assert!(!n.ap.clients()[0].power_save);

    // Queue cap: oldest dropped.
    n.ap.rx(&frames::null_data(&AP, &STA1, true, 0x520), -40, 6);
    for i in 0..70u8 {
        n.ap.send_eth(&eth(STA1, HOST, &[i; 4]));
    }
    n.pump();
    assert_eq!(n.ap.clients()[0].buffered, 64);
}

#[test]
fn intra_bss_relay_unicast_and_broadcast() {
    let mut n = Net::new(ApConfig::new(AP, b"rtwmac-test", Some(PASS), 6), &[STA1, STA2]);
    n.join(0, Some(PASS));
    n.join(1, Some(PASS));
    let aids: Vec<u16> = n.joined().iter().map(|j| j.1).collect();
    assert_eq!(aids, [1, 2]);
    n.ap_eth();
    n.sta_eth(0);
    n.sta_eth(1);
    let u = eth(STA2, STA1, b"hi two");
    n.stas[0].send_eth(&u);
    n.pump();
    assert_eq!(n.sta_eth(1), vec![u]);
    assert!(n.ap_eth().is_empty(), "relayed inside the BSS, not to the host");
    let b = eth(frames::BROADCAST, STA1, b"who-has");
    n.stas[0].send_eth(&b);
    n.pump();
    assert_eq!(n.ap_eth(), vec![b.clone()]);
    assert_eq!(n.sta_eth(1), vec![b]);
    assert!(n.sta_eth(0).is_empty(), "sender drops its own reflected broadcast");
}

#[test]
fn deauth_both_directions_and_inactivity() {
    let mut n = Net::new(ApConfig::new(AP, b"rtwmac-test", Some(PASS), 6), &[STA1]);
    n.join(0, Some(PASS));
    n.stas[0].disconnect();
    n.pump();
    assert_eq!(n.left(), vec![(STA1, ClientLeaveReason::Deauth(frames::reason::DEAUTH_LEAVING))]);
    assert!(n.ap.clients().is_empty());

    n.ap_ev.clear();
    n.join(0, Some(PASS));
    assert_eq!(n.joined().len(), 1);
    n.ap.disconnect_all();
    n.pump();
    assert_eq!(n.left(), vec![(STA1, ClientLeaveReason::ApShutdown)]);
    assert!(n.sta_ev[0].contains(&Action::LinkDown(LinkDownReason::Deauth(frames::reason::DEAUTH_LEAVING))));

    // Inactivity: rejoin, then the station goes silent (we stop delivering
    // its frames by removing it from the net).
    n.ap_ev.clear();
    let mut cfg = ApConfig::new(AP, b"rtwmac-test", Some(PASS), 6);
    cfg.inactivity_timeout = Duration::from_secs(2);
    let mut n = Net::new(cfg, &[STA1]);
    n.join(0, Some(PASS));
    n.stas.clear();
    n.advance(Duration::from_millis(2100));
    assert_eq!(n.left(), vec![(STA1, ClientLeaveReason::Inactivity)]);
    let last = n.air.iter().rev().find(|(f, _)| frames::frame_subtype(f) == subtype::DEAUTH).unwrap();
    assert_eq!(&last.0[24..26], &ap_reason::INACTIVITY.to_le_bytes());
}

#[test]
fn wrong_passphrase_is_deauthed() {
    let mut n = Net::new(ApConfig::new(AP, b"rtwmac-test", Some(PASS), 6), &[STA1]);
    n.stas[0].connect(b"rtwmac-test", Some(b"not the password"));
    n.pump();
    n.run_until(Duration::from_millis(4500), |n| n.air.iter().any(|(f, _)| frames::frame_subtype(f) == subtype::DEAUTH && frames::frame_type(f) == TYPE_MGMT));
    let d = n.air.iter().find(|(f, _)| frames::frame_type(f) == TYPE_MGMT && frames::frame_subtype(f) == subtype::DEAUTH).expect("deauth");
    assert_eq!(&d.0[24..26], &frames::reason::FOURWAY_TIMEOUT.to_le_bytes());
    assert!(n.joined().is_empty());
    assert!(!n.stas[0].is_link_up());
    // msg1 was retransmitted (4 sends total).
    let eapol = n.air.iter().filter(|(_, h)| h.kind == TxKind::Eapol).count();
    assert_eq!(eapol, 4);
}

#[test]
fn vht80_on_5ghz_and_open_network() {
    let mut cfg = ApConfig::new(AP, b"rtwmac-5g", Some(PASS), 36);
    cfg.width = ChanWidth::W80;
    let mut n = Net::new(cfg, &[STA1]);
    n.join(0, Some(PASS));
    let caps = n.joined()[0].2.clone();
    assert!(caps.vht && caps.ht && caps.sgi80);
    assert_eq!(caps.width, ChanWidth::W80);
    assert_eq!(caps.vht_max_mcs_1ss, Some(9));
    assert_eq!(n.stas[0].chan_width(), ChanWidth::W80);
    assert_eq!(n.stas[0].bss().unwrap().security, crate::Security::Wpa2Psk);

    let mut n = Net::new(ApConfig::new(AP, b"open-net", None, 11), &[STA1]);
    n.join(0, None);
    assert_eq!(n.joined().len(), 1);
    let mark = n.air.len();
    n.ap.send_eth(&eth(STA1, HOST, b"plain"));
    n.pump();
    assert_eq!(n.sta_eth(0), vec![eth(STA1, HOST, b"plain")]);
    assert_eq!(n.data_to(STA1, mark)[0].0[1] & flags::PROTECTED, 0);
    n.stas[0].send_eth(&eth(HOST, STA1, b"up"));
    n.pump();
    assert_eq!(n.ap_eth(), vec![eth(HOST, STA1, b"up")]);
}

#[test]
fn rejects_bad_auth_and_unassociated_data() {
    let mut n = Net::new(ApConfig::new(AP, b"rtwmac-test", Some(PASS), 6), &[]);
    // Shared-key auth -> unsupported algorithm.
    let mut f = Vec::new();
    frames::mgmt_hdr(&mut f, subtype::AUTH, &AP, &STA1, &AP, 0);
    f.extend_from_slice(&[1, 0, 1, 0, 0, 0]);
    n.ap.rx(&f, -40, 6);
    n.pump();
    let r = n.air.last().unwrap();
    assert_eq!(&r.0[24..30], &[1, 0, 2, 0, status::UNSUPPORTED_AUTH_ALG as u8, 0]);
    // Data from a non-associated station -> deauth reason 7.
    let mut d = frames::null_data(&AP, &STA2, false, 0);
    d[0] = frames::fc0(TYPE_DATA, subtype::DATA);
    d.extend_from_slice(&[0xaa, 0xaa, 3, 0, 0, 0, 8, 0, 1, 2]);
    n.ap.rx(&d, -40, 6);
    n.pump();
    let r = n.air.last().unwrap();
    assert_eq!(frames::frame_subtype(&r.0), subtype::DEAUTH);
    assert_eq!(frames::addr(&r.0, 1), STA2);
    // Assoc without auth -> deauth reason 6.
    let mut a = Vec::new();
    frames::mgmt_hdr(&mut a, subtype::ASSOC_REQ, &AP, &STA1, &AP, 0);
    a.extend_from_slice(&[0x11, 0, 10, 0, 0, 0]);
    n.ap.rx(&a, -40, 6);
    n.pump();
    assert_eq!(&n.air.last().unwrap().0[24..26], &ap_reason::CLASS2_FROM_NONAUTH.to_le_bytes());
}

fn is_amsdu(f: &[u8]) -> bool {
    frames::is_qos_data(f) && f[24] & 0x80 != 0
}

/// Mixed batch: small + MTU-sized frames (2 MTU frames per 3839-byte A-MSDU).
fn batch(da: MacAddr, sa: MacAddr) -> Vec<Vec<u8>> {
    let mut v: Vec<Vec<u8>> = (0..4u8).map(|i| eth(da, sa, &[i; 60])).collect();
    v.extend((0..3u8).map(|i| eth(da, sa, &[0x20 | i; 1500])));
    v.push(eth(da, sa, b"tail"));
    v
}

#[test]
fn amsdu_batches_both_directions() {
    let mut n = Net::new(ApConfig::new(AP, b"rtwmac-test", Some(PASS), 36), &[STA1, STA2]);
    n.join(0, Some(PASS));
    n.join(1, Some(PASS));
    // Station -> AP: the station's ADDBA offered A-MSDU and the AP accepted.
    assert!(n.stas[0].tx_amsdu_active(0));
    let up = batch(HOST, STA1);
    let mark = n.sta_air.len();
    n.stas[0].send_eth_batch(up.iter().map(|e| e.as_slice()));
    n.pump();
    assert_eq!(n.ap_eth(), up);
    let sent: Vec<_> = n.sta_air[mark..].iter().filter(|(f, _)| frames::frame_type(f) == TYPE_DATA).collect();
    // [4 small + 2 MTU] (3382 bytes), [MTU + tail]
    assert_eq!(sent.len(), 2, "{:?}", sent.iter().map(|(f, _)| f.len()).collect::<Vec<_>>());
    assert!(sent.iter().all(|(f, h)| is_amsdu(f) && h.ampdu && f[1] & flags::PROTECTED != 0 && f.len() <= 3839 + 26 + 16));
    // A3 = BSSID for A-MSDUs.
    assert!(sent.iter().all(|(f, _)| frames::addr(f, 3) == AP));

    // AP -> station: the first frame opens the TX BA session (offering A-MSDU).
    n.ap.send_eth(&eth(STA1, HOST, b"warm"));
    n.pump();
    assert_eq!(n.sta_eth(0), vec![eth(STA1, HOST, b"warm")]);
    assert!(n.ap.tx_amsdu_active(&STA1, 0));
    let down = batch(STA1, HOST);
    let mut both = down.clone();
    let other: Vec<Vec<u8>> = (0..3u8).map(|i| eth(STA2, HOST, &[i; 30])).collect();
    let bc = eth(frames::BROADCAST, HOST, b"bcast");
    // Interleave a second client (no BA session yet -> singles) and a broadcast.
    both.insert(2, other[0].clone());
    both.insert(5, bc.clone());
    both.push(other[1].clone());
    let mark = n.air.len();
    n.ap.send_eth_batch(both.iter().map(|e| e.as_slice()));
    n.pump();
    let mut got = n.sta_eth(0);
    got.retain(|e| *e != bc);
    assert_eq!(got, down);
    let d = n.data_to(STA1, mark);
    assert_eq!(d.len(), 2);
    assert!(d.iter().all(|(f, h)| is_amsdu(f) && h.ampdu && h.aid == Some(1) && frames::addr(f, 3) == AP));
    let d2 = n.data_to(STA2, mark);
    assert_eq!(d2.len(), 2);
    assert!(d2.iter().all(|(f, _)| !is_amsdu(f)));
    assert_eq!(n.sta_eth(1), vec![other[0].clone(), bc.clone(), other[1].clone()]);
    assert_eq!(n.data_to(frames::BROADCAST, mark).len(), 1);

    // Dozing client: frames are buffered singly, delivered intact on wake.
    n.ap.rx(&frames::null_data(&AP, &STA1, true, 0x500), -40, 36);
    n.pump();
    let mark = n.air.len();
    let ps: Vec<Vec<u8>> = (0..4u8).map(|i| eth(STA1, HOST, &[i; 50])).collect();
    n.ap.send_eth_batch(ps.iter().map(|e| e.as_slice()));
    n.pump();
    assert!(n.data_to(STA1, mark).is_empty());
    assert_eq!(n.ap.clients()[0].buffered, 4);
    n.ap.rx(&frames::null_data(&AP, &STA1, false, 0x510), -40, 36);
    n.pump();
    let d = n.data_to(STA1, mark);
    assert_eq!(d.len(), 4);
    assert!(d.iter().all(|(f, _)| !is_amsdu(f)));
    assert_eq!(n.sta_eth(0), ps);
}

#[test]
fn amsdu_off_when_not_negotiated() {
    // AP with tx_amsdu off: its ADDBA does not offer A-MSDU -> singles down;
    // station with tx_amsdu off: its ADDBA does not offer it -> singles up.
    let mut cfg = ApConfig::new(AP, b"rtwmac-test", Some(PASS), 6);
    cfg.tx_amsdu = false;
    let mut n = Net::new_with(cfg, &[STA1], |c| c.tx_amsdu = false);
    n.join(0, Some(PASS));
    assert!(n.stas[0].tx_ampdu_active(0) && !n.stas[0].tx_amsdu_active(0));
    let addba: Vec<_> = n.sta_air.iter().filter_map(|(f, _)| frames::parse_addba_req(frames::mgmt_body(f))).collect();
    assert!(!addba.is_empty() && addba.iter().all(|a| !a.amsdu));
    let up = batch(HOST, STA1);
    let mark = n.sta_air.len();
    n.stas[0].send_eth_batch(up.iter().map(|e| e.as_slice()));
    n.pump();
    assert_eq!(n.ap_eth(), up);
    let sent: Vec<_> = n.sta_air[mark..].iter().filter(|(f, _)| frames::frame_type(f) == TYPE_DATA).collect();
    assert_eq!(sent.len(), up.len());
    assert!(sent.iter().all(|(f, h)| !is_amsdu(f) && h.ampdu));

    n.ap.send_eth(&eth(STA1, HOST, b"warm"));
    n.pump();
    n.sta_eth(0);
    let addba: Vec<_> = n.air.iter().filter_map(|(f, _)| frames::parse_addba_req(frames::mgmt_body(f))).collect();
    assert!(!addba.is_empty() && addba.iter().all(|a| !a.amsdu));
    assert!(!n.ap.tx_amsdu_active(&STA1, 0));
    let down = batch(STA1, HOST);
    let mark = n.air.len();
    n.ap.send_eth_batch(down.iter().map(|e| e.as_slice()));
    n.pump();
    assert_eq!(n.sta_eth(0), down);
    let d = n.data_to(STA1, mark);
    assert_eq!(d.len(), down.len());
    assert!(d.iter().all(|(f, h)| !is_amsdu(f) && h.ampdu));
}

//! Station tests against a minimal simulated AP (authenticator side of the
//! 4-way / group-key handshakes, CCMP data path).

use super::*;
use crate::ccmp::CcmpKey;
use crate::crypto::{self, Ptk};
use crate::eapol::{self, key_info as ki};
use crate::frames::{flags, subtype, SeqNum, TYPE_DATA};

const STA: MacAddr = [0x00, 0xe0, 0x4c, 0x00, 0x00, 0x01];
const AP: MacAddr = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
const PEER: MacAddr = [0x02, 0x99, 0, 0, 0, 7];

#[derive(Clone, Copy, PartialEq)]
enum Sec {
    Open,
    Psk,
    /// PSK+SAE transition with MFPC (PMF optional).
    Transition,
}

struct TestAp {
    ssid: Vec<u8>,
    channel: u8,
    sec: Sec,
    pmk: [u8; 32],
    seq: SeqNum,
    rsn_ie: Vec<u8>,
    anonce: [u8; 32],
    replay: u64,
    ptk: Option<Ptk>,
    tk: Option<CcmpKey>,
    gtk: [u8; 16],
    gtk_id: u8,
    gtk_key: CcmpKey,
    associated: bool,
    msg4_ok: bool,
    group_acks: u32,
    rx_eth: Vec<Vec<u8>>,
    /// Drop the first N auth requests (to exercise retries).
    drop_auth: u32,
    /// Corrupt msg3's RSN IE (downgrade attack).
    bad_msg3_rsn: bool,
    assoc_req: Option<Vec<u8>>,
    /// Advertise VHT 80 MHz (5 GHz) with HT secondary above.
    vht80: bool,
    /// ADDBA requests received from the STA (tid, ssn).
    addba_reqs: Vec<(u8, u16)>,
    /// QoS data frames received from the STA (tid, seq, ampdu hint).
    data_tids: Vec<(u8, u16)>,
    /// A-MSDU bit of each ADDBA request.
    addba_amsdu: Vec<bool>,
    /// Refuse A-MSDU in ADDBA responses.
    no_amsdu: bool,
    bssid: MacAddr,
    /// RSSI the station sees for this AP's frames.
    rssi: i8,
    /// Advertise RM Enabled Capabilities (neighbor reports) and answer requests.
    rrm: bool,
    neighbors: Vec<(MacAddr, u8)>,
    neighbor_reqs: u32,
    /// 2.4 GHz HT40 secondary offset in HT Operation (1 above, 3 below).
    ht40_sec: u8,
    /// PM bit of each null-data frame received.
    pm_log: Vec<bool>,
    /// (Re)association requests received: (subtype, current AP field).
    assoc_log: Vec<(u8, Option<MacAddr>)>,
    /// Unicast frames received from the STA while it said it was asleep.
    rx_while_dozing: u32,
    dozing: bool,
    /// Layer 2 Update frames (LLC XID broadcast) received.
    l2_updates: u32,
    /// Drop every A-MSDU (while accepting A-MSDU in ADDBA).
    amsdu_broken: bool,
}

impl TestAp {
    fn new(ssid: &[u8], channel: u8, sec: Sec, pass: &[u8]) -> Self {
        let rsn_ie = match sec {
            Sec::Transition => vec![
                0x30, 0x18, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 2, 0, 0, 0x0f, 0xac, 2, 0, 0x0f, 0xac, 8,
                0x80, 0x00,
            ],
            _ => vec![0x30, 0x14, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 2, 0x0c, 0x00],
        };
        let gtk = [0x5a; 16];
        TestAp {
            ssid: ssid.to_vec(),
            channel,
            sec,
            pmk: crypto::pmk_from_passphrase(pass, ssid),
            seq: SeqNum::new(100),
            rsn_ie,
            anonce: [0x11; 32],
            replay: 0,
            ptk: None,
            tk: None,
            gtk,
            gtk_id: 1,
            gtk_key: CcmpKey::new(&gtk, 1),
            associated: false,
            msg4_ok: false,
            group_acks: 0,
            rx_eth: vec![],
            drop_auth: 0,
            bad_msg3_rsn: false,
            assoc_req: None,
            vht80: false,
            addba_reqs: vec![],
            data_tids: vec![],
            addba_amsdu: vec![],
            no_amsdu: false,
            bssid: AP,
            rssi: -40,
            rrm: false,
            neighbors: vec![],
            neighbor_reqs: 0,
            ht40_sec: 0,
            pm_log: vec![],
            assoc_log: vec![],
            rx_while_dozing: 0,
            dozing: false,
            l2_updates: 0,
            amsdu_broken: false,
        }
    }

    fn beacon_like(&mut self, sub: u8, da: MacAddr) -> Vec<u8> {
        let mut f = Vec::new();
        frames::mgmt_hdr(&mut f, sub, &da, &self.bssid, &self.bssid, self.seq.next_ctrl());
        f.extend_from_slice(&[0; 8]);
        f.extend_from_slice(&100u16.to_le_bytes());
        let cap: u16 = 0x0401 | if self.sec == Sec::Open { 0 } else { 0x0010 };
        f.extend_from_slice(&cap.to_le_bytes());
        f.push(0);
        f.push(self.ssid.len() as u8);
        f.extend_from_slice(&self.ssid);
        frames::push_rates(&mut f, self.channel > 14, &[0x82, 0x84, 0x8b, 0x96]);
        // fix basic bits like a real AP: first four 2.4 rates basic
        f.extend_from_slice(&[3, 1, self.channel]);
        if self.sec != Sec::Open {
            f.extend_from_slice(&self.rsn_ie);
        }
        if self.rrm {
            f.extend_from_slice(&[crate::parse::ID_RM_ENABLED_CAPS, 5, 0x72, 0, 0, 0, 0]);
        }
        frames::push_ht_caps(&mut f, self.channel > 14 || self.ht40_sec != 0);
        let sec = if self.vht80 { 0x05 } else if self.ht40_sec != 0 { 0x04 | self.ht40_sec } else { 0 };
        let mut htop = vec![0x3d, 22, self.channel, sec];
        htop.resize(24, 0);
        f.extend_from_slice(&htop);
        if self.vht80 {
            frames::push_vht_caps(&mut f);
            let c = ChanWidth::W80.center(self.channel);
            f.extend_from_slice(&[crate::ie::id::VHT_OP, 5, 1, c, 0, 0xfc, 0xff]);
        }
        f.extend_from_slice(&[0xdd, 0x18, 0x00, 0x50, 0xf2, 0x02, 0x01, 0x01, 0, 0, 3, 0xa4, 0, 0, 0x27, 0xa4, 0, 0, 0x42, 0x43, 0x5e, 0, 0x62, 0x32, 0x2f, 0]);
        f
    }

    fn beacon(&mut self) -> Vec<u8> {
        self.beacon_like(subtype::BEACON, frames::BROADCAST)
    }

    /// FromDS data frame AP -> STA carrying `eth`.
    fn data_from_ds(&mut self, eth: &[u8], protect: Option<bool>) -> Vec<u8> {
        let seq = self.seq.next_ctrl();
        self.data_from_ds_seq(eth, protect, seq)
    }

    fn data_from_ds_seq(&mut self, eth: &[u8], protect: Option<bool>, seq: u16) -> Vec<u8> {
        let mut f = data::eth_to_80211(eth, &self.bssid, &self.bssid, Some(0), seq).unwrap();
        f[1] = flags::FROM_DS;
        f[4..10].copy_from_slice(&eth[0..6]); // A1 = DA
        f[10..16].copy_from_slice(&self.bssid); // A2 = BSSID
        f[16..22].copy_from_slice(&eth[6..12]); // A3 = SA
        match protect {
            Some(true) => self.gtk_key.encrypt(&mut f).unwrap(),
            Some(false) => {
                if let Some(k) = self.tk.as_mut() {
                    k.encrypt(&mut f).unwrap()
                }
            }
            None => {}
        }
        f
    }

    fn eapol_frame(&mut self, eapol: &[u8]) -> Vec<u8> {
        let mut eth = STA.to_vec();
        eth.extend_from_slice(&self.bssid);
        eth.extend_from_slice(&[0x88, 0x8e]);
        eth.extend_from_slice(eapol);
        self.data_from_ds(&eth, Some(false))
    }

    fn msg1(&mut self) -> Vec<u8> {
        self.replay += 1;
        let m = eapol::build(ki::VER_AES_HMAC_SHA1 | ki::PAIRWISE | ki::ACK, 16, self.replay, &self.anonce.clone(), &[0; 8], &[], None);
        self.eapol_frame(&m)
    }

    fn wrapped_key_data(&self, kek: &[u8; 16], with_rsn: bool) -> Vec<u8> {
        let mut kd = Vec::new();
        if with_rsn {
            let mut rsn = self.rsn_ie.clone();
            if self.bad_msg3_rsn {
                let n = rsn.len();
                rsn[n - 2] ^= 0x01;
            }
            kd.extend_from_slice(&rsn);
        }
        kd.extend(eapol::gtk_kde(self.gtk_id, true, &self.gtk));
        eapol::pad_key_data(&mut kd);
        crypto::aes_wrap(kek, &kd).unwrap()
    }

    fn group_msg1(&mut self) -> Vec<u8> {
        self.gtk = [0x77; 16];
        self.gtk_id = 2;
        self.gtk_key = CcmpKey::new(&self.gtk, 2);
        self.replay += 1;
        let ptk = self.ptk.clone().unwrap();
        let kd = self.wrapped_key_data(&ptk.kek, false);
        let m = eapol::build(
            ki::VER_AES_HMAC_SHA1 | ki::ACK | ki::MIC | ki::SECURE | ki::ENC_KEY_DATA | (2 << 4),
            16,
            self.replay,
            &[0; 32],
            &[0; 8],
            &kd,
            Some(&ptk.kck),
        );
        self.eapol_frame(&m)
    }

    fn handle_eapol(&mut self, e: &[u8]) -> Vec<Vec<u8>> {
        let k = eapol::parse(e).expect("valid eapol-key");
        if k.key_info & ki::PAIRWISE != 0 && k.key_info & ki::SECURE == 0 {
            // msg2
            assert_eq!(k.replay, self.replay);
            let ptk = crypto::derive_ptk(&self.pmk, &self.bssid, &STA, &self.anonce, &k.nonce);
            if !eapol::verify_mic(&ptk.kck, e) {
                return vec![]; // wrong passphrase: AP stays silent
            }
            // STA's RSN IE: WPA2-PSK CCMP, no MFPC.
            let rsn = crate::ie::parse_rsn(&k.key_data[2..]).unwrap();
            assert_eq!(rsn.akms, vec![crate::ie::AKM_PSK]);
            assert!(!rsn.mfpc() && !rsn.mfpr());
            self.replay += 1;
            let kd = self.wrapped_key_data(&ptk.kek, true);
            let m3 = eapol::build(
                ki::VER_AES_HMAC_SHA1 | ki::PAIRWISE | ki::INSTALL | ki::ACK | ki::MIC | ki::SECURE | ki::ENC_KEY_DATA,
                16,
                self.replay,
                &self.anonce.clone(),
                &[3, 0, 0, 0, 0, 0, 0, 0],
                &kd,
                Some(&ptk.kck),
            );
            self.ptk = Some(ptk);
            vec![self.eapol_frame(&m3)]
        } else if k.key_info & ki::PAIRWISE != 0 {
            // msg4
            let ptk = self.ptk.clone().unwrap();
            assert!(eapol::verify_mic(&ptk.kck, e));
            assert_eq!(k.replay, self.replay);
            if self.tk.is_none() {
                self.tk = Some(CcmpKey::new(&ptk.tk, 0));
                // Group key RSC we announced was 3: start group TX PN after it.
                for _ in 0..3 {
                    let mut tmp = vec![0x08, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
                    self.gtk_key.encrypt(&mut tmp).unwrap();
                }
            }
            self.msg4_ok = true;
            vec![]
        } else {
            let ptk = self.ptk.clone().unwrap();
            assert!(eapol::verify_mic(&ptk.kck, e));
            self.group_acks += 1;
            vec![]
        }
    }

    /// React to a frame the STA transmitted.
    fn handle(&mut self, f: &[u8]) -> Vec<Vec<u8>> {
        match (frames::frame_type(f), frames::frame_subtype(f)) {
            (0, subtype::PROBE_REQ) => {
                let ssid = crate::ie::find(&f[24..], crate::ie::id::SSID).unwrap();
                if ssid.is_empty() || ssid == self.ssid.as_slice() {
                    return vec![self.beacon_like(subtype::PROBE_RESP, STA)];
                }
                vec![]
            }
            (0, subtype::AUTH) => {
                if self.drop_auth > 0 {
                    self.drop_auth -= 1;
                    return vec![];
                }
                let mut r = Vec::new();
                frames::mgmt_hdr(&mut r, subtype::AUTH, &STA, &self.bssid, &self.bssid, self.seq.next_ctrl());
                r.extend_from_slice(&[0, 0, 2, 0, 0, 0]);
                vec![r]
            }
            (0, st @ (subtype::ASSOC_REQ | subtype::REASSOC_REQ)) => {
                self.assoc_req = Some(f.to_vec());
                self.assoc_log.push((st, (st == subtype::REASSOC_REQ).then(|| f[28..34].try_into().unwrap())));
                self.associated = true;
                // fresh association: new PTK
                self.ptk = None;
                self.tk = None;
                self.msg4_ok = false;
                let mut r = Vec::new();
                let rsub = if st == subtype::REASSOC_REQ { subtype::REASSOC_RESP } else { subtype::ASSOC_RESP };
                frames::mgmt_hdr(&mut r, rsub, &STA, &self.bssid, &self.bssid, self.seq.next_ctrl());
                r.extend_from_slice(&[0x01, 0x04, 0, 0, 0x01, 0xc0]);
                let mut out = vec![r];
                if self.sec != Sec::Open {
                    out.push(self.msg1());
                }
                out
            }
            (0, subtype::ACTION) if f[24] == crate::parse::rm::CATEGORY => {
                self.neighbor_reqs += 1;
                if !self.rrm {
                    return vec![];
                }
                let mut r = Vec::new();
                frames::mgmt_hdr(&mut r, subtype::ACTION, &STA, &self.bssid, &self.bssid, self.seq.next_ctrl());
                r.extend_from_slice(&[5, 5, f[26]]);
                for (m, ch) in self.neighbors.clone() {
                    r.extend_from_slice(&[crate::parse::ID_NEIGHBOR_REPORT, 13]);
                    r.extend_from_slice(&m);
                    r.extend_from_slice(&[0x8f, 0x09, 0, 0, if ch > 14 { 128 } else { 81 }, ch, 9]);
                }
                vec![r]
            }
            (0, subtype::ACTION) => {
                let body = &f[24..];
                if let Some(req) = frames::parse_addba_req(body) {
                    self.addba_reqs.push((req.tid, req.ssn));
                    self.addba_amsdu.push(req.amsdu);
                    let resp = frames::Addba { status: 0, amsdu: req.amsdu && !self.no_amsdu, ..req };
                    let mut r = frames::addba_response(&STA, &self.bssid, &resp, self.seq.next_ctrl());
                    r[4..10].copy_from_slice(&STA);
                    return vec![r];
                }
                vec![]
            }
            (0, subtype::DEAUTH) => {
                self.associated = false;
                vec![]
            }
            (TYPE_DATA, sub) if sub == subtype::NULL || sub == subtype::QOS_NULL => {
                let pm = f[1] & flags::PWR_MGT != 0;
                self.pm_log.push(pm);
                self.dozing = pm;
                vec![]
            }
            (TYPE_DATA, _) => {
                if self.dozing {
                    self.rx_while_dozing += 1;
                }
                if frames::is_qos_data(f) {
                    self.data_tids.push((f[24] & 0xf, frames::seq_ctrl(f) >> 4));
                }
                let mut buf = f.to_vec();
                if buf[1] & flags::PROTECTED != 0 {
                    self.tk.as_mut().expect("protected before key").decrypt(&mut buf).unwrap();
                } else if self.sec != Sec::Open {
                    assert!(data::eapol_payload(&buf).is_some(), "plaintext non-EAPOL data on protected BSS");
                }
                if let Some(e) = data::eapol_payload(&buf) {
                    let e = e.to_vec();
                    return self.handle_eapol(&e);
                }
                let h = frames::hdr_len(&buf).unwrap();
                if buf[h..].starts_with(&[0x00, 0x01, 0xaf]) && frames::addr(&buf, 3) == frames::BROADCAST {
                    self.l2_updates += 1;
                    return vec![];
                }
                if self.amsdu_broken && frames::is_qos_data(&buf) && buf[24] & 0x80 != 0 {
                    return vec![]; // accepts A-MSDU in ADDBA, drops every A-MSDU
                }
                let mut out = vec![];
                data::data_to_eth(buf, &mut out);
                // relay broadcasts back to the BSS like a real AP
                let reflect: Vec<Vec<u8>> = out.iter().filter(|e| e[0..6] == frames::BROADCAST).cloned().collect();
                self.rx_eth.extend(out);
                reflect.iter().map(|e| self.data_from_ds(e, Some(true))).collect()
            }
            _ => vec![],
        }
    }
}

struct Harness {
    sta: Station,
    ap: TestAp,
    now: Instant,
    ch: u8,
    bssid: Option<MacAddr>,
    events: Vec<Action>,
    tx_log: Vec<(Vec<u8>, TxHint)>,
    delivered: Vec<Vec<u8>>,
    next_beacon: Instant,
}

impl Harness {
    fn new(ap: TestAp) -> Self {
        let now = Instant::now();
        let mut cfg = StationConfig::new(STA, [0x42; 32]);
        cfg.channels = vec![
            ScanChannel { channel: 1, passive: false },
            ScanChannel { channel: 6, passive: false },
            ScanChannel { channel: 36, passive: false },
            ScanChannel { channel: 52, passive: true },
        ];
        Harness {
            sta: Station::new(cfg, now),
            ap,
            now,
            ch: 0,
            bssid: None,
            events: vec![],
            tx_log: vec![],
            delivered: vec![],
            next_beacon: now,
        }
    }

    fn pump(&mut self) {
        while let Some(a) = self.sta.poll_action() {
            match a {
                Action::Tx(f, h) => {
                    self.tx_log.push((f.clone(), h));
                    if self.ch == self.ap.channel {
                        for r in self.ap.handle(&f) {
                            self.sta.rx(&r, -40, self.ch);
                        }
                    }
                }
                Action::SetChannel { primary: c, .. } => {
                    self.ch = c;
                    self.events.push(a);
                }
                Action::SetBssid(b) => {
                    self.bssid = b;
                    self.events.push(a);
                }
                Action::DeliverEth(e) => self.delivered.push(e),
                other => self.events.push(other),
            }
        }
    }

    fn step(&mut self, d: Duration) {
        self.now += d;
        if self.now >= self.next_beacon {
            self.next_beacon = self.now + Duration::from_millis(100);
            if self.ch == self.ap.channel {
                let b = self.ap.beacon();
                self.sta.rx(&b, -40, self.ch);
            }
        }
        self.sta.tick(self.now);
        self.pump();
    }

    fn run_until(&mut self, limit: Duration, mut pred: impl FnMut(&Self) -> bool) -> bool {
        let end = self.now + limit;
        self.pump();
        while self.now < end {
            if pred(self) {
                return true;
            }
            self.step(Duration::from_millis(10));
        }
        pred(self)
    }

    fn has(&self, a: &Action) -> bool {
        self.events.contains(a)
    }
}

fn eth(dst: MacAddr, src: MacAddr, payload: &[u8]) -> Vec<u8> {
    let mut e = dst.to_vec();
    e.extend_from_slice(&src);
    e.extend_from_slice(&[0x08, 0x00]);
    e.extend_from_slice(payload);
    e
}

fn connect_psk(ap: TestAp, pass: &[u8]) -> Harness {
    let mut h = Harness::new(ap);
    let ssid = h.ap.ssid.clone();
    h.sta.connect(&ssid, Some(pass));
    h
}

#[test]
fn wpa2_end_to_end() {
    let mut h = connect_psk(TestAp::new(b"rtw-test", 6, Sec::Psk, b"correct horse"), b"correct horse");
    assert!(h.run_until(Duration::from_secs(3), |h| h.has(&Action::LinkUp)), "events: {:?}", h.events);
    assert_eq!(h.sta.state(), State::Connected);
    assert!(h.ap.msg4_ok);
    assert_eq!(h.bssid, Some(AP));
    assert_eq!(h.ch, 6);
    assert!(h.has(&Action::ScanDone));
    assert_eq!(h.sta.aid(), 1);

    // Assoc request carried our RSN IE, HT caps and WMM.
    let req = h.ap.assoc_req.clone().unwrap();
    let ies = &req[28..];
    assert_eq!(crate::ie::find_raw(ies, crate::ie::id::RSN).unwrap(), &crate::ie::build_rsn_psk(crate::ie::CIPHER_CCMP)[..]);
    assert!(crate::ie::find(ies, crate::ie::id::HT_CAP).is_some());

    // STA -> AP unicast, encrypted.
    let out = eth(PEER, STA, b"ping from sta");
    h.sta.send_eth(&out);
    h.pump();
    let (last, hint) = h.tx_log.last().unwrap();
    assert!(last[1] & flags::PROTECTED != 0);
    assert_eq!(hint.kind, TxKind::Data);
    assert_eq!(h.ap.rx_eth, vec![out]);

    // AP -> STA unicast (PTK) and broadcast (GTK).
    let inb = eth(STA, PEER, b"pong to sta");
    let f = h.ap.data_from_ds(&inb, Some(false));
    assert!(f[1] & flags::PROTECTED != 0);
    h.sta.rx(&f, -40, 6);
    // Replayed frame is dropped.
    h.sta.rx(&f, -40, 6);
    let bc = eth(frames::BROADCAST, PEER, b"arp who-has");
    let g = h.ap.data_from_ds(&bc, Some(true));
    h.sta.rx(&g, -40, 6);
    h.pump();
    assert_eq!(h.delivered, vec![inb.clone(), bc.clone()]);

    // Our own broadcast reflected by the AP is dropped.
    let own = eth(frames::BROADCAST, STA, b"own");
    let g = h.ap.data_from_ds(&own, Some(true));
    h.sta.rx(&g, -40, 6);
    // Plaintext data after keys is dropped.
    let p = h.ap.data_from_ds(&inb, None);
    h.sta.rx(&p, -40, 6);
    h.pump();
    assert_eq!(h.delivered.len(), 2);

    // Group rekey: new GTK in key slot 2; reply is encrypted with the PTK.
    let gm1 = h.ap.group_msg1();
    h.sta.rx(&gm1, -40, 6);
    h.pump();
    assert_eq!(h.ap.group_acks, 1);
    assert!(h.tx_log.last().unwrap().0[1] & flags::PROTECTED != 0);
    assert_eq!(h.tx_log.last().unwrap().1.kind, TxKind::Eapol);
    let bc2 = eth(frames::BROADCAST, PEER, b"after rekey");
    let g = h.ap.data_from_ds(&bc2, Some(true));
    h.sta.rx(&g, -40, 6);
    h.pump();
    assert_eq!(h.delivered.last(), Some(&bc2));

    // Stays up with beacons, then user disconnect sends deauth.
    assert!(!h.run_until(Duration::from_secs(10), |h| h.events.iter().any(|e| matches!(e, Action::LinkDown(_)))));
    h.sta.disconnect();
    h.pump();
    assert!(h.has(&Action::LinkDown(LinkDownReason::UserDisconnect)));
    assert!(!h.ap.associated);
    assert_eq!(h.bssid, None);
    assert_eq!(h.sta.state(), State::Idle);
}

#[test]
fn open_network_end_to_end() {
    let mut h = Harness::new(TestAp::new(b"cafe", 36, Sec::Open, b""));
    h.sta.connect(b"cafe", None);
    assert!(h.run_until(Duration::from_secs(3), |h| h.has(&Action::LinkUp)));
    assert_eq!(h.ch, 36);
    let req = h.ap.assoc_req.clone().unwrap();
    assert!(crate::ie::find(&req[28..], crate::ie::id::RSN).is_none());
    // 5 GHz: OFDM rates only.
    assert_eq!(crate::ie::find(&req[28..], crate::ie::id::SUPP_RATES).unwrap().len(), 8);
    let out = eth(PEER, STA, b"plain");
    h.sta.send_eth(&out);
    h.pump();
    assert_eq!(h.ap.rx_eth, vec![out]);
    let inb = eth(STA, PEER, b"back");
    let f = h.ap.data_from_ds(&inb, None);
    h.sta.rx(&f, -40, 36);
    h.pump();
    assert_eq!(h.delivered, vec![inb]);
}

#[test]
fn transition_ap_with_mfpc_connects_without_pmf() {
    let mut h = connect_psk(TestAp::new(b"mixed", 6, Sec::Transition, b"pw123456"), b"pw123456");
    assert!(h.run_until(Duration::from_secs(3), |h| h.has(&Action::LinkUp)));
}

#[test]
fn wrong_passphrase_times_out_and_retries() {
    let mut h = connect_psk(TestAp::new(b"rtw-test", 6, Sec::Psk, b"right-pass"), b"wrong-pass");
    assert!(h.run_until(Duration::from_secs(8), |h| h.has(&Action::LinkDown(LinkDownReason::HandshakeTimeout))));
    assert!(!h.has(&Action::LinkUp));
    // Deauth with reason 15 sent to the AP.
    let deauth = h.tx_log.iter().rev().find(|(f, _)| f[0] == 0xc0).unwrap();
    assert_eq!(&deauth.0[24..26], &reason::FOURWAY_TIMEOUT.to_le_bytes());
    // Backoff then rescans.
    let n = h.events.len();
    assert!(h.run_until(Duration::from_secs(3), |h| h.events[n..].contains(&Action::ScanDone)));
}

#[test]
fn not_found_and_unsupported() {
    let mut h = connect_psk(TestAp::new(b"other", 6, Sec::Psk, b"x"), b"whatever");
    h.sta.connect(b"missing", Some(b"whatever"));
    assert!(h.run_until(Duration::from_secs(2), |h| h.has(&Action::LinkDown(LinkDownReason::NotFound))));
    assert_eq!(h.sta.state(), State::Backoff);

    // Open network requested, AP is WPA2 -> Unsupported.
    let mut h = Harness::new(TestAp::new(b"secure", 6, Sec::Psk, b"x"));
    h.sta.connect(b"secure", None);
    assert!(h.run_until(Duration::from_secs(2), |h| h.has(&Action::LinkDown(LinkDownReason::Unsupported(Security::Wpa2Psk)))));
}

#[test]
fn auth_retry_then_success() {
    let mut ap = TestAp::new(b"rtw-test", 6, Sec::Psk, b"pass1234");
    ap.drop_auth = 2;
    let mut h = connect_psk(ap, b"pass1234");
    assert!(h.run_until(Duration::from_secs(3), |h| h.has(&Action::LinkUp)));
    let auths = h.tx_log.iter().filter(|(f, _)| f[0] == 0xb0).count();
    assert_eq!(auths, 3);
}

#[test]
fn auth_timeout_after_max_tries() {
    let mut ap = TestAp::new(b"rtw-test", 6, Sec::Open, b"");
    ap.drop_auth = 100;
    let mut h = Harness::new(ap);
    h.sta.connect(b"rtw-test", None);
    assert!(h.run_until(Duration::from_secs(3), |h| h.has(&Action::LinkDown(LinkDownReason::AuthTimeout))));
    assert_eq!(h.tx_log.iter().filter(|(f, _)| f[0] == 0xb0).count(), 3);
}

#[test]
fn msg3_rsn_mismatch_fails() {
    let mut ap = TestAp::new(b"rtw-test", 6, Sec::Psk, b"pass1234");
    ap.bad_msg3_rsn = true;
    let mut h = connect_psk(ap, b"pass1234");
    assert!(h.run_until(Duration::from_secs(3), |h| h
        .has(&Action::LinkDown(LinkDownReason::HandshakeFailed(reason::IE_IN_4WAY_DIFFERS)))));
    assert!(!h.has(&Action::LinkUp));
}

#[test]
fn deauth_from_ap_and_beacon_loss() {
    let mut h = Harness::new(TestAp::new(b"cafe", 6, Sec::Open, b""));
    h.sta.connect(b"cafe", None);
    assert!(h.run_until(Duration::from_secs(3), |h| h.has(&Action::LinkUp)));
    let d = frames::deauth(&STA, &AP, &AP, 7, 0);
    h.sta.rx(&d, -40, 6);
    h.pump();
    assert!(h.has(&Action::LinkDown(LinkDownReason::Deauth(7))));
    assert_eq!(h.bssid, None);
    // Reconnects on its own.
    h.events.clear();
    assert!(h.run_until(Duration::from_secs(5), |h| h.has(&Action::LinkUp)));
    // AP vanishes: move it to another channel so beacons stop.
    h.ap.channel = 11;
    assert!(h.run_until(Duration::from_secs(10), |h| h.has(&Action::LinkDown(LinkDownReason::BeaconLoss))));
}

#[test]
fn scan_only_collects_results() {
    let mut h = Harness::new(TestAp::new(b"rtw-test", 6, Sec::Psk, b"x"));
    h.sta.scan();
    assert!(h.run_until(Duration::from_secs(2), |h| h.has(&Action::ScanDone)));
    assert_eq!(h.sta.state(), State::Idle);
    let r = h.sta.scan_results();
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].ssid, b"rtw-test");
    assert_eq!(r[0].security, Security::Wpa2Psk);
    // Passive channel 52: no probe requests sent there.
    let chans: Vec<u8> = h.events.iter().filter_map(|e| if let Action::SetChannel { primary, width, .. } = e {
        assert_eq!(*width, ChanWidth::W20);
        Some(*primary)
    } else {
        None
    }).collect();
    assert_eq!(chans, vec![1, 6, 36, 52]);
    let probes = h.tx_log.iter().filter(|(f, h)| f[0] == 0x40 && h.no_ack).count();
    assert_eq!(probes, 3);
}

#[test]
fn send_eth_dropped_when_not_connected() {
    let mut h = Harness::new(TestAp::new(b"x", 6, Sec::Open, b""));
    h.sta.send_eth(&eth(PEER, STA, b"x"));
    assert!(h.sta.poll_action().is_none());
}

#[test]
fn addba_request_accepted() {
    let mut h = Harness::new(TestAp::new(b"cafe", 6, Sec::Open, b""));
    h.sta.connect(b"cafe", None);
    assert!(h.run_until(Duration::from_secs(3), |h| h.has(&Action::LinkUp)));
    let mut a = Vec::new();
    frames::mgmt_hdr(&mut a, subtype::ACTION, &STA, &AP, &AP, 0);
    a.extend_from_slice(&[3, 0, 9, 0x02, 0x10, 0, 0, 0x10, 0]); // tid 0, buf 64, ssn 1
    h.sta.rx(&a, -40, 6);
    h.pump();
    let (f, _) = h.tx_log.last().unwrap();
    let r = frames::parse_addba_resp(&f[24..]).unwrap();
    assert_eq!((r.token, r.status, r.tid, r.buf_size, r.amsdu), (9, 0, 0, 64, false));
    assert_eq!(h.sta.rx_ba_head(0), Some(1));
    // Not immediate policy -> declined.
    let mut a = Vec::new();
    frames::mgmt_hdr(&mut a, subtype::ACTION, &STA, &AP, &AP, 0);
    a.extend_from_slice(&[3, 0, 10, 0x04, 0x10, 0, 0, 0, 0]);
    h.sta.rx(&a, -40, 6);
    h.pump();
    let r = frames::parse_addba_resp(&h.tx_log.last().unwrap().0[24..]).unwrap();
    assert_eq!(r.status, 37);
}

/// VHT 80 MHz AP on ch 157: wide channel, VHT assoc, PeerCaps, TX BA, RX
/// BA with out-of-order delivery, BAR, timeout flush, DELBA, CCMP replay.
#[test]
fn vht80_ampdu_reorder() {
    let mut ap = TestAp::new(b"deco", 157, Sec::Psk, b"pass1234");
    ap.vht80 = true;
    let mut h = Harness::new(ap);
    h.sta.cfg.channels.push(ScanChannel { channel: 157, passive: false });
    h.sta.connect(b"deco", Some(b"pass1234"));
    assert!(h.run_until(Duration::from_secs(3), |h| h.has(&Action::LinkUp)), "{:?}", h.events);
    assert!(h.has(&Action::SetChannel { primary: 157, width: ChanWidth::W80, center: 155, scan: false }));
    assert_eq!(h.sta.chan_width(), ChanWidth::W80);

    // Assoc request: HT 40 + SGI, VHT caps.
    let req = h.ap.assoc_req.clone().unwrap();
    let ies = &req[28..];
    let ht = crate::parse::HtCaps::parse(crate::ie::find(ies, crate::ie::id::HT_CAP).unwrap()).unwrap();
    assert_eq!(ht.cap_info & 0x62, 0x62);
    assert!(crate::ie::find(ies, crate::ie::id::VHT_CAP).is_some());

    // PeerCaps right before LinkUp.
    let i = h.events.iter().position(|e| *e == Action::LinkUp).unwrap();
    let Action::PeerCaps(p) = &h.events[i - 1] else { panic!("{:?}", h.events[i - 1]) };
    assert_eq!(p.bssid, AP);
    assert_eq!(p.aid, 1);
    assert_eq!(p.width, ChanWidth::W80);
    assert_eq!(p.legacy_rates, vec![12, 18, 24, 36, 48, 72, 96, 108]);
    assert!(p.ht && p.vht);
    assert_eq!(p.ht_mcs_mask, 0xff);
    assert_eq!(p.vht_max_mcs_1ss, Some(9));
    assert!(p.sgi20 && p.sgi40 && p.sgi80);

    // TX BA on TID 0 requested after LinkUp and accepted.
    assert_eq!(h.ap.addba_reqs, vec![(0, 0)]);
    assert!(h.sta.tx_ampdu_active(0));
    let out = eth(PEER, STA, b"aggregate me");
    h.sta.send_eth(&out);
    h.pump();
    let (f, hint) = h.tx_log.last().unwrap();
    assert!(frames::is_qos_data(f));
    assert_eq!((hint.ampdu, hint.tid, hint.kind), (true, 0, TxKind::Data));
    assert_eq!(h.ap.rx_eth, vec![out]);
    assert_eq!(h.ap.data_tids.last(), Some(&(0, 0)));
    // DSCP EF (46) -> priority 5 -> TID 5, new BA session started lazily.
    let mut ip = vec![0x45, 46 << 2];
    ip.extend_from_slice(&[0; 18]);
    h.sta.send_eth(&eth(PEER, STA, &ip));
    h.pump();
    assert!(h.ap.addba_reqs.contains(&(5, 0)), "{:?} {:?}", h.ap.addba_reqs, h.ap.data_tids);
    assert_eq!(h.ap.data_tids.last(), Some(&(5, 0)));

    // RX BA session from the AP, TID 0, SSN 1000.
    let mut a = Vec::new();
    frames::mgmt_hdr(&mut a, subtype::ACTION, &STA, &AP, &AP, 0);
    a.extend_from_slice(&[3, 0, 1, 0x02, 0x10, 0, 0]);
    a.extend_from_slice(&(1000u16 << 4).to_le_bytes());
    h.sta.rx(&a, -40, 157);
    h.pump();
    assert_eq!(frames::parse_addba_resp(&h.tx_log.last().unwrap().0[24..]).unwrap().status, 0);

    // Frames 1000..1006 encrypted in SN order (increasing PN), delivered shuffled.
    let pk: Vec<Vec<u8>> = (0..7u8).map(|i| eth(STA, PEER, &[b'p', i])).collect();
    let fr: Vec<Vec<u8>> = (0..7).map(|i| h.ap.data_from_ds_seq(&pk[i], Some(false), (1000 + i as u16) << 4)).collect();
    h.delivered.clear();
    for i in [1usize, 2, 0] {
        h.sta.rx(&fr[i], -40, 157);
    }
    h.pump();
    assert_eq!(h.delivered, pk[0..3].to_vec());
    // Duplicate (retransmission) of a released frame is dropped.
    h.sta.rx(&fr[1], -40, 157);
    // 1003 lost; 1004 buffered; BAR moves the window to 1004 -> released.
    h.sta.rx(&fr[4], -40, 157);
    h.pump();
    assert_eq!(h.delivered.len(), 3);
    let mut bar = vec![0x84, 0, 0, 0];
    bar.extend_from_slice(&STA);
    bar.extend_from_slice(&AP);
    bar.extend_from_slice(&[0x04, 0x00]);
    bar.extend_from_slice(&(1004u16 << 4).to_le_bytes());
    h.sta.rx(&bar, -40, 157);
    h.pump();
    assert_eq!(h.delivered.last(), Some(&pk[4]));
    assert_eq!(h.sta.rx_ba_head(0), Some(1005));
    // Late 1003 (older PN, behind window) is dropped.
    h.sta.rx(&fr[3], -40, 157);
    // 1005 lost, 1006 buffered -> released by the 100 ms reorder timeout.
    h.sta.rx(&fr[6], -40, 157);
    h.pump();
    assert_eq!(h.delivered.len(), 4);
    h.step(Duration::from_millis(50));
    assert_eq!(h.delivered.len(), 4);
    h.step(Duration::from_millis(60));
    assert_eq!(h.delivered.last(), Some(&pk[6]));
    assert_eq!(h.delivered.len(), 5);
    // 1005 arriving late: behind the window, dropped.
    h.sta.rx(&fr[5], -40, 157);
    h.pump();
    assert_eq!(h.delivered.len(), 5);

    // Replayed PN (old frame re-sent with an in-window SN) is rejected.
    let mut replay = fr[2].clone();
    replay[22..24].copy_from_slice(&(1007u16 << 4).to_le_bytes()); // SN is not in the CCMP AAD
    h.sta.rx(&replay, -40, 157);
    h.pump();
    assert_eq!(h.delivered.len(), 5);
    // PN is checked in delivery (SN) order, after reordering: SN 1008 carries
    // a lower PN than SN 1007, so it is dropped once 1007 is released.
    let x = h.ap.data_from_ds_seq(&eth(STA, PEER, b"x"), Some(false), 1008 << 4);
    let y = h.ap.data_from_ds_seq(&eth(STA, PEER, b"y"), Some(false), 1007 << 4);
    h.sta.rx(&x, -40, 157);
    h.sta.rx(&y, -40, 157);
    h.pump();
    assert_eq!(h.delivered.last().unwrap(), &eth(STA, PEER, b"y"));
    assert_eq!(h.delivered.len(), 6);
    assert_eq!(h.sta.rx_ba_head(0), Some(1009));

    // DELBA from the AP (initiator) tears down the session and flushes.
    let held = h.ap.data_from_ds_seq(&eth(STA, PEER, b"held"), Some(false), 1010 << 4);
    h.sta.rx(&held, -40, 157);
    h.pump();
    assert_eq!(h.delivered.len(), 6);
    let mut d = Vec::new();
    frames::mgmt_hdr(&mut d, subtype::ACTION, &STA, &AP, &AP, 0);
    d.extend_from_slice(&[3, 2, 0x00, 0x08, 37, 0]); // tid 0, initiator
    h.sta.rx(&d, -40, 157);
    h.pump();
    assert_eq!(h.delivered.last().unwrap(), &eth(STA, PEER, b"held"));
    assert_eq!(h.sta.rx_ba_head(0), None);
}

fn is_amsdu(f: &[u8]) -> bool {
    frames::is_qos_data(f) && f[24] & 0x80 != 0
}

fn amsdu_batch() -> Vec<Vec<u8>> {
    let mut v: Vec<Vec<u8>> = (0..3u8).map(|i| eth(PEER, STA, &[i; 100])).collect();
    v.extend((0..3u8).map(|i| eth(PEER, STA, &[0x20 | i; 1500])));
    v
}

/// A-MSDU TX in a batch (up), A-MSDU RX from the AP (down), CCMP both ways.
#[test]
fn amsdu_batch_roundtrip() {
    let mut h = connect_psk(TestAp::new(b"cafe", 6, Sec::Psk, b"pass1234"), b"pass1234");
    assert!(h.run_until(Duration::from_secs(3), |h| h.has(&Action::LinkUp)));
    assert_eq!(h.ap.addba_amsdu, vec![true]);
    assert!(h.sta.tx_amsdu_active(0));
    assert_eq!(h.sta.tx_amsdu_max(), 3839);
    let b = amsdu_batch();
    let mut batch = b.clone();
    let bc = eth(frames::BROADCAST, STA, b"who-has");
    batch.insert(1, bc.clone());
    let mark = h.tx_log.len();
    h.sta.send_eth_batch(batch.iter().map(|e| e.as_slice()));
    h.pump();
    // Broadcast DA closes the open TID 0 A-MSDU: [0], bc, [1 2 M0 M1], [M2].
    assert_eq!(h.ap.rx_eth, batch);
    let sent: Vec<_> = h.tx_log[mark..].iter().filter(|(f, _)| frames::frame_type(f) == TYPE_DATA).collect();
    assert_eq!(sent.iter().map(|(f, _)| is_amsdu(f)).collect::<Vec<_>>(), [false, false, true, false]);
    assert!(sent.iter().all(|(f, x)| f[1] & flags::PROTECTED != 0 && x.ampdu && x.tid == 0));
    let seqs: Vec<u16> = sent.iter().map(|(f, _)| frames::seq_ctrl(f) >> 4).collect();
    assert!(seqs.windows(2).all(|w| w[1] == w[0] + 1), "{seqs:?}");

    // Down: the AP sends an A-MSDU (A3 = BSSID); the station de-aggregates it.
    let down: Vec<Vec<u8>> = (0..3u8).map(|i| eth(STA, PEER, &[i; 700])).collect();
    let refs: Vec<&[u8]> = down.iter().map(|e| e.as_slice()).collect();
    let seq = h.ap.seq.next_ctrl();
    let mut f = data::amsdu_to_80211(flags::FROM_DS, &STA, &AP, &AP, 0, seq, None, &refs);
    h.ap.tk.as_mut().unwrap().encrypt(&mut f).unwrap();
    h.delivered.clear();
    h.sta.rx(&f, -40, 6);
    h.pump();
    assert_eq!(h.delivered, down);
}

#[test]
fn amsdu_not_used_without_agreement() {
    // AP refuses A-MSDU in its ADDBA response.
    let mut ap = TestAp::new(b"cafe", 6, Sec::Psk, b"pass1234");
    ap.no_amsdu = true;
    let mut h = connect_psk(ap, b"pass1234");
    assert!(h.run_until(Duration::from_secs(3), |h| h.has(&Action::LinkUp)));
    assert!(h.sta.tx_ampdu_active(0) && !h.sta.tx_amsdu_active(0));
    let b = amsdu_batch();
    let mark = h.tx_log.len();
    h.sta.send_eth_batch(b.iter().map(|e| e.as_slice()));
    h.pump();
    assert_eq!(h.ap.rx_eth, b);
    assert!(h.tx_log[mark..].iter().all(|(f, _)| !is_amsdu(f)));

    // tx_amsdu off: not offered in the ADDBA request.
    let mut h = connect_psk(TestAp::new(b"cafe", 6, Sec::Psk, b"pass1234"), b"pass1234");
    h.sta.cfg.tx_amsdu = false;
    assert!(h.run_until(Duration::from_secs(3), |h| h.has(&Action::LinkUp)));
    assert_eq!(h.ap.addba_amsdu, vec![false]);
    assert!(h.sta.tx_ampdu_active(0) && !h.sta.tx_amsdu_active(0));
    let mark = h.tx_log.len();
    h.sta.send_eth_batch(b.iter().map(|e| e.as_slice()));
    h.pump();
    assert_eq!(h.ap.rx_eth, b);
    let n = h.tx_log[mark..].iter().filter(|(f, _)| frames::frame_type(f) == TYPE_DATA).count();
    assert_eq!(n, b.len());
    assert!(h.tx_log[mark..].iter().all(|(f, _)| !is_amsdu(f)));
}

// ---- roaming (two simulated APs) ----

const AP2: MacAddr = [0x02, 0x11, 0x22, 0x33, 0x44, 0x66];

struct Multi {
    sta: Station,
    aps: Vec<TestAp>,
    now: Instant,
    ch: u8,
    events: Vec<Action>,
    delivered: Vec<Vec<u8>>,
    next_beacon: Instant,
    /// (channel, scan flag) of every SetChannel.
    chan_log: Vec<(u8, bool)>,
}

impl Multi {
    fn new(aps: Vec<TestAp>, tweak: impl FnOnce(&mut StationConfig)) -> Self {
        let now = Instant::now();
        let mut cfg = StationConfig::new(STA, [0x42; 32]);
        cfg.channels = vec![
            ScanChannel { channel: 1, passive: false },
            ScanChannel { channel: 6, passive: false },
            ScanChannel { channel: 36, passive: false },
            ScanChannel { channel: 52, passive: true },
            ScanChannel { channel: 149, passive: false },
        ];
        cfg.roam.min_interval = Duration::from_secs(2);
        cfg.roam.weak_scan_interval = Duration::from_secs(2);
        tweak(&mut cfg);
        Multi { sta: Station::new(cfg, now), aps, now, ch: 0, events: vec![], delivered: vec![], next_beacon: now, chan_log: vec![] }
    }

    fn pump(&mut self) {
        while let Some(a) = self.sta.poll_action() {
            match a {
                Action::Tx(f, _) => {
                    let a1 = frames::addr(&f, 1);
                    let mut resp = vec![];
                    for ap in self.aps.iter_mut() {
                        if ap.channel == self.ch && (a1 == ap.bssid || frames::is_multicast(&a1)) {
                            resp.extend(ap.handle(&f).into_iter().map(|r| (r, ap.rssi)));
                        }
                    }
                    for (r, rssi) in resp {
                        self.sta.rx(&r, rssi, self.ch);
                    }
                }
                Action::SetChannel { primary, scan, .. } => {
                    self.ch = primary;
                    self.chan_log.push((primary, scan));
                    self.events.push(a);
                }
                Action::DeliverEth(e) => self.delivered.push(e),
                other => self.events.push(other),
            }
        }
    }

    fn step(&mut self, d: Duration) {
        self.now += d;
        if self.now >= self.next_beacon {
            self.next_beacon = self.now + Duration::from_millis(100);
            let ch = self.ch;
            let bs: Vec<(Vec<u8>, i8)> =
                self.aps.iter_mut().filter(|a| a.channel == ch).map(|a| (a.beacon(), a.rssi)).collect();
            for (b, r) in bs {
                self.sta.rx(&b, r, ch);
            }
        }
        self.sta.tick(self.now);
        self.pump();
    }

    /// Step 10 ms at a time; each step also sends one uplink frame.
    fn run(&mut self, limit: Duration, traffic: bool, mut pred: impl FnMut(&Self) -> bool) -> bool {
        let end = self.now + limit;
        self.pump();
        let mut n = 0u32;
        while self.now < end {
            if pred(self) {
                return true;
            }
            if traffic && self.sta.is_link_up() {
                n += 1;
                self.sta.send_eth(&eth(PEER, STA, &n.to_be_bytes()));
                self.pump();
            }
            self.step(Duration::from_millis(10));
        }
        pred(self)
    }

    fn count(&self, f: impl Fn(&Action) -> bool) -> usize {
        self.events.iter().filter(|e| f(e)).count()
    }
}

fn psk_ap(bssid: MacAddr, channel: u8, rssi: i8) -> TestAp {
    let mut ap = TestAp::new(b"home", channel, Sec::Psk, b"correct horse");
    ap.bssid = bssid;
    ap.rssi = rssi;
    ap
}

fn linkdowns(m: &Multi) -> usize {
    m.count(|e| matches!(e, Action::LinkDown(_)))
}

/// Weak signal -> background scan of the neighbor-report channel (PM=1 before
/// leaving, PM=0 after returning, uplink held meanwhile) -> reassociation
/// with the stronger AP, fresh 4-way, BA re-setup, data both ways; no LinkDown.
#[test]
fn roams_to_stronger_ap_without_link_down() {
    let mut a1 = psk_ap(AP, 36, -50);
    a1.rrm = true;
    a1.neighbors = vec![(AP2, 149)];
    let a2 = psk_ap(AP2, 149, -85);
    let mut m = Multi::new(vec![a1, a2], |_| {});
    m.sta.connect(b"home", Some(b"correct horse"));
    assert!(m.run(Duration::from_secs(3), false, |m| m.sta.is_link_up()));
    assert_eq!(m.sta.bss().unwrap().bssid, AP);
    // the neighbor report arrived
    assert!(m.run(Duration::from_millis(200), false, |m| !m.sta.neighbors().is_empty()));
    assert_eq!(m.sta.neighbors()[0].channel, 149);
    // AP1 fades, AP2 gets strong.
    m.aps[0].rssi = -80;
    m.aps[1].rssi = -45;
    let start = m.chan_log.len();
    assert!(m.run(Duration::from_secs(10), true, |m| m.events.iter().any(|e| matches!(e, Action::Roamed { .. }))), "{:?}", m.events);
    assert!(m.events.contains(&Action::Roamed { from: AP, to: AP2 }));
    assert_eq!(linkdowns(&m), 0);
    assert_eq!(m.count(|e| *e == Action::LinkUp), 1);
    // PeerCaps for the new AP right before Roamed
    let i = m.events.iter().position(|e| matches!(e, Action::Roamed { .. })).unwrap();
    assert!(matches!(&m.events[i - 1], Action::PeerCaps(p) if p.bssid == AP2));
    // background scan only visited the neighbor channel (scan flag), then went home
    let visits: Vec<_> = m.chan_log[start..].iter().filter(|(_, s)| *s).collect();
    assert!(!visits.is_empty() && visits.iter().all(|(c, _)| *c == 149), "{:?}", m.chan_log);
    // PM=1 before each visit, PM=0 after coming back (the visit that ends in
    // the roam goes straight to the new AP); no uplink data while "asleep"
    let pm = &m.aps[0].pm_log;
    assert!(!pm.is_empty() && pm.iter().enumerate().all(|(i, p)| *p == (i % 2 == 0)), "{pm:?}");
    assert_eq!(m.aps[0].rx_while_dozing, 0);
    // reassociation request carried the old AP's address
    assert_eq!(m.aps[1].assoc_log, vec![(subtype::REASSOC_REQ, Some(AP))]);
    assert!(m.aps[1].msg4_ok);
    assert_eq!(m.aps[1].l2_updates, 1);
    assert_eq!(m.sta.bss().unwrap().bssid, AP2);
    assert_eq!(m.sta.roam_stats().roams, 1);
    // uplink continues through AP2 (held frames released after the 4-way), BA renegotiated
    let before = m.aps[1].rx_eth.len();
    assert!(m.run(Duration::from_millis(500), true, |m| m.aps[1].rx_eth.len() > before + 5));
    assert!(m.run(Duration::from_millis(1500), true, |m| !m.aps[1].addba_reqs.is_empty()));
    // downlink with AP2's keys
    let d = m.aps[1].data_from_ds(&eth(STA, PEER, b"after roam"), Some(false));
    m.sta.rx(&d, -45, 149);
    m.pump();
    assert!(m.delivered.iter().any(|e| e.ends_with(b"after roam")));
    // AP1's frames no longer count
    let d = m.aps[0].data_from_ds(&eth(STA, PEER, b"old ap"), Some(false));
    m.sta.rx(&d, -80, 149);
    m.pump();
    assert!(!m.delivered.iter().any(|e| e.ends_with(b"old ap")));
}

/// A candidate only a little better (inside the hysteresis) is not worth a roam.
#[test]
fn hysteresis_prevents_roam() {
    let mut m = Multi::new(vec![psk_ap(AP, 36, -72), psk_ap(AP2, 149, -90)], |_| {});
    m.sta.connect(b"home", Some(b"correct horse"));
    assert!(m.run(Duration::from_secs(3), false, |m| m.sta.is_link_up()));
    m.aps[1].rssi = -68; // only 4 dB better
    m.run(Duration::from_secs(8), true, |_| false);
    assert!(m.sta.roam_stats().bg_scans >= 1);
    assert!(m.sta.roam_candidates().iter().any(|(b, _)| b.bssid == AP2));
    assert_eq!(m.sta.roam_stats().roams, 0);
    assert_eq!(m.sta.bss().unwrap().bssid, AP);
}

/// On 2.4 GHz with a strong signal, a usable 5 GHz AP still wins (band scan).
#[test]
fn prefers_5ghz_via_band_scan() {
    let mut m = Multi::new(vec![psk_ap(AP, 6, -50), psk_ap(AP2, 36, -95)], |c| {
        c.roam.band_scan_interval = Some(Duration::from_secs(3));
    });
    m.sta.connect(b"home", Some(b"correct horse"));
    assert!(m.run(Duration::from_secs(3), false, |m| m.sta.is_link_up()));
    assert_eq!(m.sta.bss().unwrap().channel, 6);
    m.aps[1].rssi = -62;
    assert!(m.run(Duration::from_secs(10), true, |m| m.sta.roam_stats().roams == 1));
    assert_eq!(m.sta.bss().unwrap().bssid, AP2);
    assert_eq!(linkdowns(&m), 0);
}

/// Beacon loss with no known candidate: scan every channel, then roam to
/// the AP found (reassociation) instead of taking the link down.
#[test]
fn beacon_loss_roams_before_link_down() {
    let mut m = Multi::new(vec![psk_ap(AP, 36, -50), psk_ap(AP2, 1, -95)], |_| {});
    m.sta.connect(b"home", Some(b"correct horse"));
    assert!(m.run(Duration::from_secs(3), false, |m| m.sta.is_link_up()));
    m.aps[0].channel = 200; // AP1 vanishes
    m.aps[1].rssi = -60;
    assert!(m.run(Duration::from_secs(15), true, |m| m.sta.roam_stats().roams == 1), "{:?}", m.events);
    assert_eq!(linkdowns(&m), 0);
    assert!(m.events.contains(&Action::Roamed { from: AP, to: AP2 }));
    assert_eq!(m.sta.roam_stats().loss_roams, 1);
    assert_eq!(m.aps[1].assoc_log, vec![(subtype::REASSOC_REQ, Some(AP))]);
    // no PM frames to the dead AP during the loss scan
    assert!(m.aps[0].pm_log.is_empty());
}

/// Beacon loss with nothing else around still ends in LinkDown(BeaconLoss).
#[test]
fn beacon_loss_without_candidates_links_down() {
    let mut m = Multi::new(vec![psk_ap(AP, 36, -50)], |_| {});
    m.sta.connect(b"home", Some(b"correct horse"));
    assert!(m.run(Duration::from_secs(3), false, |m| m.sta.is_link_up()));
    m.aps[0].channel = 200;
    assert!(m.run(Duration::from_secs(15), false, |m| linkdowns(m) == 1));
    assert!(m.events.contains(&Action::LinkDown(LinkDownReason::BeaconLoss)));
}

/// Avoiding the current BSSID moves us right away, even to a weaker AP; the
/// avoided AP is not picked by the next full join either.
#[test]
fn avoid_list_forces_roam() {
    let mut m = Multi::new(vec![psk_ap(AP, 36, -45), psk_ap(AP2, 149, -60)], |_| {});
    m.sta.connect(b"home", Some(b"correct horse"));
    assert!(m.run(Duration::from_secs(3), false, |m| m.sta.is_link_up()));
    assert_eq!(m.sta.bss().unwrap().bssid, AP);
    m.sta.set_avoid(vec![AP]);
    assert!(m.run(Duration::from_secs(8), true, |m| m.sta.roam_stats().roams == 1));
    assert_eq!(m.sta.bss().unwrap().bssid, AP2);
    // a fresh connect skips the avoided AP
    m.sta.connect(b"home", Some(b"correct horse"));
    assert!(m.run(Duration::from_secs(3), false, |m| m.sta.is_link_up()));
    assert_eq!(m.sta.bss().unwrap().bssid, AP2);
}

/// A roam whose authentication fails ends in LinkDown and a normal reconnect
/// that skips the failed AP for a while.
#[test]
fn failed_roam_reconnects() {
    let mut a2 = psk_ap(AP2, 149, -45);
    a2.drop_auth = 100;
    let mut m = Multi::new(vec![psk_ap(AP, 36, -75), a2], |c| c.roam.avoid = vec![]);
    m.aps[1].rssi = -95;
    m.sta.connect(b"home", Some(b"correct horse"));
    assert!(m.run(Duration::from_secs(3), false, |m| m.sta.is_link_up()));
    m.aps[1].rssi = -45;
    assert!(m.run(Duration::from_secs(10), true, |m| m.sta.roam_stats().roam_failures == 1));
    assert!(m.events.contains(&Action::LinkDown(LinkDownReason::AuthTimeout)));
    assert!(m.run(Duration::from_secs(6), false, |m| m.sta.is_link_up()));
    assert_eq!(m.sta.bss().unwrap().bssid, AP);
}

/// 2.4 GHz AP operating HT40 with secondary below: 40 MHz channel centered
/// two channels down, HT40 advertised; with `ht40_2g` off, 20 MHz.
#[test]
fn ht40_on_2ghz() {
    for allow in [true, false] {
        let mut ap = psk_ap(AP, 6, -40);
        ap.ht40_sec = 3;
        let mut m = Multi::new(vec![ap], |c| c.ht40_2g = allow);
        m.sta.connect(b"home", Some(b"correct horse"));
        assert!(m.run(Duration::from_secs(3), false, |m| m.sta.is_link_up()));
        let want = if allow {
            Action::SetChannel { primary: 6, width: ChanWidth::W40, center: 4, scan: false }
        } else {
            Action::SetChannel { primary: 6, width: ChanWidth::W20, center: 6, scan: false }
        };
        assert!(m.events.contains(&want), "{:?}", m.events);
        let req = m.aps[0].assoc_req.clone().unwrap();
        let ht = crate::parse::HtCaps::parse(crate::ie::find(&req[28..], crate::ie::id::HT_CAP).unwrap()).unwrap();
        assert_eq!(ht.cap_info & 0x0002 != 0, allow);
        let p = m.sta.peer_info().unwrap();
        assert_eq!(p.width, if allow { ChanWidth::W40 } else { ChanWidth::W20 });
    }
}

/// An AP that agrees to A-MSDU but drops them: the probe finds out and the
/// station keeps sending plain MSDUs; a working AP gets A-MSDUs.
#[test]
fn amsdu_probe_detects_broken_ap() {
    for broken in [false, true] {
        let mut ap = psk_ap(AP, 36, -40);
        ap.amsdu_broken = broken;
        let mut m = Multi::new(vec![ap], |c| c.amsdu_probe = true);
        m.sta.connect(b"home", Some(b"correct horse"));
        assert!(m.run(Duration::from_secs(3), false, |m| m.sta.is_link_up()));
        assert!(m.run(Duration::from_secs(3), false, |m| m.sta.amsdu_verified().is_some()));
        assert_eq!(m.sta.amsdu_verified(), Some(!broken));
        assert_eq!(m.sta.tx_amsdu_active(0), !broken);
        // a batch gets through either way
        let before = m.aps[0].rx_eth.len();
        let b: Vec<Vec<u8>> = (0..6u8).map(|i| eth(PEER, STA, &[i; 100])).collect();
        m.sta.send_eth_batch(b.iter().map(|e| e.as_slice()));
        m.pump();
        assert_eq!(m.aps[0].rx_eth.len(), before + 6);
        // probes are not delivered to the host
        assert!(!m.delivered.iter().any(|e| e.len() > 14 && e[12..14] == [0x88, 0xb5]));
    }
}

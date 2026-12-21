# rtwmac — userspace macOS driver for Realtek RTL8811AU / RTL8821AU USB Wi-Fi

Target device: `0bda:0811` "802.11ac WLAN Adapter" (RTL8811AU, 1T1R, 2.4 + 5 GHz).
Known-good values from Linux (rtw88_8821au, kernel 6.17): efuse MAC `00:e0:4c:00:00:01`,
firmware `rtw8821a_fw.bin` reports version 42.4.0.

macOS has no driver and third-party Wi-Fi cannot plug into Apple's IO80211 stack, so:

```
 rtwmacd (root daemon) ──────────────────────────────────────────────
   rtw-usb   : USB transport (nusb) + chip bring-up + TX/RX descriptors  (port of Linux rtw88)
   wifi-sta  : sans-IO 802.11 station: scan, auth/assoc, WPA2-PSK, CCMP, 802.11<->802.3
   feth-net  : macOS `feth` pair -> real L2 Ethernet interface; macOS runs DHCP on it
```

Reference source: `vendor/rtw88/` is Linux `drivers/net/wireless/realtek/rtw88`
(commit in `vendor/RTW88_COMMIT`), licensed GPL-2.0 OR BSD-3-Clause. We port under
BSD-3-Clause and keep Realtek's copyright notice in ported files.

## Crate contracts

### rtw-usb (hardware)
```rust
pub struct Device { .. }
impl Device {
    pub fn open() -> Result<Self>;                         // first 0bda:0811 (also accept other 8821AU/8811AU ids from rtw8821au.c)
    pub fn init(&mut self, fw: &[u8]) -> Result<()>;       // power on, fw download, MAC/BB/RF init, RX enabled
    pub fn mac_addr(&self) -> [u8; 6];                     // from efuse
    pub fn set_channel(&mut self, ch: u8) -> Result<()>;   // 20 MHz; 1-14 and 5 GHz chans
    pub fn set_bssid(&mut self, bssid: Option<[u8; 6]>) -> Result<()>; // filter + "associated" state
    pub fn send(&self, frame: &[u8], opts: TxOpts) -> Result<()>;      // full 802.11 frame, no FCS, plaintext or already-encrypted
    pub fn recv(&self, timeout: Duration) -> Result<Option<RxFrame>>;
}
pub struct TxOpts { pub rate: Rate, pub no_ack: bool, pub retries: u8 }
pub struct RxFrame { pub data: Vec<u8> /* 802.11, no FCS */, pub rssi_dbm: i8, pub channel: u8, pub rate: Rate, pub fcs_ok: bool }
```
AP mode (port 0): `start_ap(beacon_interval_tu)` (MSR = AP, BSSID = our MAC, no BSSID
RX check; the MAC ACKs frames to our address), `set_beacon(Some(frame))` downloads the
beacon to the reserved page (rtw_fw_write_data_rsvd_page) and the hardware sends it every
TBTT with the TSF timestamp + hw sequence number, `add_client(mac_id, &PeerCaps)` /
`remove_client(mac_id)` register clients for firmware rate adaptation (mac_id = AID; station
mode's `set_peer` is mac_id 0). TX picks the descriptor mac_id by matching A1 against the
registered peers; group frames go out at the lowest basic rate. `stop_ap()` undoes it.
`set_client_sleep(mac_id, bool)` sets the client's bit in REG_MACID_PKT_SLEEP (0x4d4) while
it dozes, so the MAC holds that client's frames already in the TX FIFO instead of retrying them
into a sleeping client (that stalled all data TX and USB for up to 2 s). Verified with
`RTWMAC_FAKE_DOZE_MS=100,30`: throughput drops by the duty cycle, zero loss.

Concurrent station + AP (`port.rs`, repeater mode): `enable_concurrent()` (call after `init`)
puts the station on MAC port 1 (REG_MACID1 0x700 = efuse MAC, BSSID1 0x708, net type
REG_CR[19:18], BCN_CTRL_CLINT0 0x551) and reserves port 0 for the AP with a second address
(`ap_address(mac)`: bit 1 of byte 0 flipped, e.g. 00:e0:4c:... -> 02:e0:4c:...). This is the layout rtw88 ends up
with after `rtw_core_port_switch` (the AP always moves to port 0: beacon queue / TBTT / reserved
page are port 0's). Afterwards `set_bssid` drives port 1, `start_ap` uses the AP address, the
RCR BSSID checks stay off (software steers frames by address), and the firmware mac_id space is
shared (home AP = 0, hotspot clients = AID 1..8). The MAC hardware-ACKs both addresses.
`port_status()` dumps both ports. Verified on hardware: station associated on port 1 (5 GHz
ch 157 @ 80 MHz) while port 0 beacons and serves a client on the same channel.

Rate adaptation follows rtw_update_sta_info, including LDPC: `PeerCaps::ldpc` (peer VHT
RXLDPC / HT LDPC) sets the RA info LDPC bit and DATA_LDPC in data descriptors. The 8821A does
transmit LDPC; against the home AP at -40..-46 dBm it moved the firmware's rate from mostly
VHT MCS5-7 to MCS8-9 and roughly +40% ping-mode throughput.

RF (ported from rtw88 for the 8821A, same trigger points):
- `calib.rs`: IQK (`rtw8821a_do_iqk`). `set_channel_bw` marks calibration pending
  (rtw_set_channel -> need_rfk); it runs before the next unicast TX frame
  (`Device::prepare_tx`, rtw88's mgd_prepare_tx) and in `start_ap`. ~0.2-0.4 s. Thermal power
  tracking (`rtw8821a_pwr_track`) runs from the 2 s watchdog and re-runs IQK when the
  thermal meter moves >= 8 from the last IQK. The 8821A has no LCK or DPK in rtw88.
- `power.rs`: per-rate TX power index = efuse base (per channel group and bandwidth) +
  min(power-by-rate offset, FCC limit) + power-tracking remnant (rtw_phy_get_tx_power_index),
  re-applied on every channel/bandwidth change. Tables generated from rtw8821a_table.c
  into `power_tables.rs`.
- `dig.rs`: false-alarm counters, DIG (IGI from false alarms + peer RSSI) and CCK PD (2.4 GHz)
  from the watchdog (rtw_phy_dynamic_mechanism).
- `Device::rf_status()` and `examples/rf.rs` print IQK results, thermal, IGI and the per-rate
  power table; `RTWMAC_RF_DEBUG=1` logs each IQK.

Crypto is done in software (wifi-sta) for v1: the chip's security engine stays off, so RX
delivers protected frames still encrypted and TX sends frames that are already encrypted.
Sequence numbers are set by software.

### wifi-sta (pure Rust, no I/O, fully unit-tested)
- `parse::Bss` from beacon/probe response: bssid, ssid, channel, rssi, security (Open / WPA2-PSK / WPA3-SAE / other), RSN IE.
- frame builders: probe request, open auth, assoc request (rates, HT caps, RSN IE), deauth, null data.
- WPA2-PSK: PBKDF2 PMK, PRF-384 PTK, EAPOL-Key 4-way + group-key handshake, MIC, KDE/GTK unwrap (AES key wrap).
- CCMP encrypt/decrypt (PN tracking, replay check).
- 802.11 data <-> Ethernet II conversion (LLC/SNAP).
- `Station` state machine: inputs `connect(ssid, psk)`, `rx(frame)`, `tick(now)`; outputs
  `Action::{Tx(frame, opts), SetChannel(u8), SetBssid(Option<[u8;6]>), LinkUp, LinkDown, DeliverEth(Vec<u8>)}`;
  `send_eth(frame)` for outbound traffic, `send_eth_batch(frames)` for frames that are ready
  together: with `tx_amsdu` (default on) frames for the same receiver + TID are packed into one
  A-MSDU (inside the A-MPDU) when the TID's block-ack session agreed to A-MSDU (ADDBA bit 0,
  offered in our requests and accepted in our responses); size = min(3839, peer HT/VHT limit).
  Nothing is held back waiting for more traffic. `AccessPoint` has the same pair.
- `Action::SetChannel { primary, width, center, scan }`: `center` is the center of the
  40/80 MHz channel (2.4 GHz HT40: primary +/- 2 from the AP's HT Operation secondary
  offset); `scan` marks scan visits (rtw-usb `ChanOpts`: no IQK, no RA refresh, IGI at max
  coverage, RCR CBSSID_BCN lifted so other BSSs' beacons/probe responses pass; the next
  `scan = false` switch undoes it and recalibrates only if the channel differs from the
  last calibrated one, so returning to the operating channel costs no IQK).
- **2.4 GHz 40 MHz**: `Bss::op_width` gives W40 on 2.4 GHz when the AP's HT Operation has a
  secondary offset with STA channel width "any", the secondary stays inside 1-13, and
  neither the AP's HT caps (Forty MHz Intolerant) nor a 20/40 BSS Coexistence element ask
  for 20 MHz; only then do we advertise HT40 in the association request
  (`StationConfig::ht40_2g`, default on). No MyNetwork AP runs HT40 on 2.4 GHz, so this is
  unit-tested plus IQK/channel setup on hardware (`examples/rf.rs`), not throughput-tested.
- **Roaming** (`StationConfig::roam`, `RoamConfig`): smoothed RSSI of the AP (beacons +
  data). Background scans while connected when the RSSI is below -70 dBm (every 10 s),
  every 60 s while on 2.4 GHz (5 GHz preference: `bss_score` gives +20 to a 5 GHz AP above
  -75 dBm), right away when the current BSSID is in `avoid`, or on
  `Station::request_roam_scan`. A scan visits 2 channels per off-channel trip (40 ms each,
  probe request with our SSID) with 300 ms on the operating channel in between; a null-data
  frame with PM=1 goes to the AP 10 ms before leaving and one with PM=0 after returning, and
  outbound frames are held meanwhile (`hold_max` 512). Channels come from the 802.11k
  neighbor report when the AP has one (we advertise RM Enabled Capabilities when the AP
  does; MyNetwork's APs answer with an empty report), else every active channel. A candidate
  of the same SSID with a usable RSN whose score beats the current one by `hysteresis` (8)
  gets a reassociation (current AP address) and a fresh 4-way handshake (no FT; same PMK);
  the reorder windows are flushed under the old PTK first, then keys / PN / replay
  counters / BA sessions / sequence numbers start fresh, the held frames go out after the
  handshake, and an 802.11F Layer 2 Update (LLC XID broadcast) follows. The daemon sees
  `PeerCaps` + `Action::Roamed { from, to }`, no LinkDown, so macOS keeps DHCP. If the
  scan ends in a roam it goes straight from the last off-channel visit to the new AP.
  Beacon loss: roam to the best candidate seen in the last 30 s, else scan every channel
  first (no PM frames), and only then LinkDown(BeaconLoss). A failed roam is a normal
  LinkDown + reconnect that skips that BSSID for 60 s.
- **A-MSDU check** (`StationConfig::amsdu_probe`, on in the daemon): before using TX A-MSDU
  with an AP, the station sends probes (ethertype 0x88b5) as plain MSDUs and inside A-MSDUs,
  broadcast and to itself; the AP relays them back. If plain ones come back but no A-MSDU
  one, A-MSDU TX stays off for the association. The MyNetwork node 02:00:00:00:4d:6d (ch 1)
  accepts A-MSDU in ADDBA and drops every A-MSDU (all batched traffic lost; 0 loss with
  A-MSDU off); the other nodes handle them.

### feth-net (macOS, needs root)
- create a `feth` pair (`fethN` user-facing, `fethN+1` peer), set user-facing MAC to the dongle MAC, bring both up.
- send/receive raw Ethernet frames on the peer (BPF or AF_NDRV).
- `ipconfig set fethN DHCP` to let macOS configure IP; tear down on exit.
- `NetService` (service.rs): the station interface as a persistent network service
  ("rtwmac Wi-Fi") in preferences.plist, bound to the pinned name `feth60`
  (`EthIface::create_pinned(mac, mtu, SERVICE_UNIT)`, peer `feth61`). It is in the saved
  service order (System Settings drag-to-reorder works), IPConfiguration runs DHCP + IPv6
  automatic on it from the service (no `ipconfig set`), and link down (unpeer) makes
  IPConfiguration unpublish it so IPMonitor fails over. `set_rank` adds a temporary
  `PrimaryRank` in the dynamic store. Test: `scripts/test-netservice.sh` (uses feth70).

### rtwmacd
`rtwmac run scan`, `rtwmac run connect <ssid> --psk-file <f>` (foreground; the service mode
below runs the same loops), wires the three together.
`rtwmac run ap --ssid N --psk-file F [--channel 36] [--width 20|40|80] [--uplink en0] [--no-net]`
runs `wifi_sta::AccessPoint` with hardware beacons (`--sw-beacon` for software ones),
serves DHCP from `lan` (192.168.50.0/24, gw .1). Root mode: feth at 192.168.50.1/24,
`net.inet.ip.forwarding=1`, pf `nat on <uplink>` in anchor `com.apple/rtwmac` (all undone on
exit). `--no-net`: the daemon also answers ARP/ping for .1 and runs a UDP throughput test
server on .1:5201 for `rtwmac perf [--secs N] [--down|--up|--both]` (AP->client stream paced by
the TX queue, client->AP counting, echo probes for latency under load). User entry point:
`scripts/ap.sh`; root-free AP benchmark with this Mac's Wi-Fi as the client:
`scripts/ap-perf.sh [ch] [width] [secs]` (always rejoins the home network, < 90 s).

`rtwmac run repeater --ssid S --psk-file F --uplink-ssid U --uplink-psk-file G [--no-net]`
(`repeater.rs`): station and hotspot at once on the same channel. The station scans and
associates first (the only full scan; background roaming scans stay off), then the AP starts on
the station's channel and width (2.4 GHz: 20 MHz beacons on the primary; never on DFS channels).
RX demux by address (`repeater::route`). A station channel change pauses beacons and AP TX; on
link-up / roam the AP resumes if the channel is unchanged, else it restarts on the new channel
(clients rejoin; no CSA since the station moves in one step). Root: the station keeps the
"rtwmac Wi-Fi" service on feth60 (macOS DHCP), the AP gets its own feth at 192.168.50.1/24 with
our DHCP server, pf NATs 192.168.50.0/24 out of feth60 plus a `route-to (feth60 <router>)` rule
so hotspot traffic leaves through the dongle whatever the default route is (installed once
feth60 has a router, reloaded if it changes). Host frames are told apart by source MAC.
`RTWMAC_REPEATER_PROBE=IP` ARP-probes IP through the station every 2 s (uplink health while the
AP serves). Entry points: `scripts/repeater.sh` (root), `scripts/repeater-perf.sh` (root-free
radio test with this Mac's Wi-Fi as the client), daemon `rtwmac repeater start|stop`
(config `[repeater] ssid, uplink_ssid`; default uplink = best known network in range).
Measured (ch 157 @ 80 MHz, uplink -66 dBm, client -41 dBm): 274 Mbit/s down / 295 Mbit/s up
UDP to the hotspot client, 0% loss, while the station answered every probe (max RTT 232 ms
under the upload flood, no link loss).

TX path (`txq.rs`, both modes): the main loop pushes 802.11 frames and device commands into one
byte-accounted FIFO drained by the `usb-tx` thread (USB TX aggregation, flush when idle).
Data above 192 KiB makes the feth reader stop reading (backpressure: frames wait in the BPF
buffer, kernel drops are counted in the stats line as `bpf ... drop`); CoDel (20 ms / 100 ms) on
BPF wait + queue delay drops bulk frames at admission, before sequence numbers and CCMP, so no
block-ack holes; control commands are never dropped. Test knobs (AP): `RTWMAC_BEACON_STRESS_MS`
(reload the beacon every N ms), `RTWMAC_FAKE_DOZE_MS=PERIOD,LEN`. Hardware beacon downloads stay
inline in the TX thread: from a separate thread they stalled bulk-OUT for > 1 s.

### Robustness (`session.rs`, `syspower.rs`, `rtw-usb/src/recover.rs`)

- **Health.** `rtw-usb` tracks USB health per device (`UsbHealth`): a `Disconnected`
  error marks it *gone*; 4 failed transfers in a row mark it *wedged*. Once either is
  set, reads and writes fail fast. `rtw_usb::health_all()` reports `Gone`, `Wedged`, or
  `FirmwareHang` (3 H2C failures in a row, or no USB RX for `RX_HANG` = 15 s).
- **Power-off on every exit.** Every opened device is registered. Drop, the panic hook,
  `atexit`, the sleep handler, and session teardown all call `rtw_usb::shutdown_all()`.
  It is idempotent, skips gone or wedged chips, and never blocks for more than 2 s.
- **Recovery ladder** (`open_healthy`, used by `Device::open`):
  1. Probe a register.
  2. ReEnumerate the device (up to 2 times) on a fresh handle.
  3. Power-cycle the hub port, but only if the hub has per-port power switching
     (the current Genesys hub is ganged, so this step is skipped with a log line).
  4. `Error::Wedged`.
- **Session supervisor.** `session::supervise(name, run_mode, user_stop) -> Exit` runs a
  mode until the user stops it:
  - `DeviceGone`: wait for the dongle and rerun.
  - `Wedged` / `FirmwareHang`: re-init and rerun. After 3 wedges in a row it returns `Fatal`.
  - `Sleep`: park until wake.

  The mode is stopped through `STOP` and `txq::close_all()`. `run_once` runs a single
  attempt and returns the reason. `session::install()` sets up the panic hook, `atexit`,
  debug signals, and `IORegisterForSystemPower`.
- **Sleep/wake.** On will-sleep: deauth or stop the AP, wait up to 20 s for the mode to
  exit, power the adapter off, then allow sleep. On wake: rerun the mode.
- **Debug triggers** (with `rtwmac run supervised connect|ap ...`):

  | Trigger | Effect |
  |---|---|
  | `SIGUSR1` | Hub port reset (simulates an unplug or wedge) |
  | `SIGUSR2` | Simulated sleep: 3 s asleep, then wake |
  | `RTWMAC_SIMULATE_WEDGE=N` | The first N probes fail |
  | `RTWMAC_SIMULATE_RX_HANG=SECS` | RX is ignored after SECS |
  | `RTWMAC_TEST_PANIC_AFTER=SECS` | Panic after SECS |

### Service mode (`rtwmac daemon`, launchd)
Modules in rtwmacd: `service.rs` (supervisor), `ctl.rs` (control socket), `cli.rs` (client
commands), `config.rs`, `keychain.rs`, `status.rs` (live status hooks), `netsvc.rs`.
- launchd runs `/usr/local/bin/rtwmac daemon --log /Library/Logs/rtwmac/rtwmac.log` as root
  (`scripts/launchd/com.arts-app-lab.rtwmac.plist`, KeepAlive + RunAtLoad; installed by
  `scripts/install.sh`, removed by `scripts/uninstall.sh [--purge]`). Log rotated at 5 MB.
- Config `/Library/Application Support/rtwmac/config.toml`: `mode = station|ap|repeater|off`, known
  networks (`[[station.networks]] ssid, priority, open`), `[ap] ssid, channel, width, uplink`.
  Passphrases are in the System keychain, service `rtwmac`, account = SSID (`ap:SSID` for the
  AP), written and read through `/usr/bin/security` (stable ACL identity across rebuilds).
- Supervisor: polls USB for the dongle every 2 s, runs the mode on a worker thread with the
  same `run_connect()` / `ap::run_opts()` as `rtwmac run`, stops it through the global `STOP`
  flag (clean deauth + feth/pf/forwarding teardown) on reconfiguration or SIGTERM, restarts on
  failure with backoff 1 s .. 30 s. Station: scan, pick the best known network in range
  (priority, then RSSI); a network without link for 45 s is skipped for 5 min.
- `[station.roam]`: `enabled` (true), `rssi` (-70), `hysteresis` (8), `prefer_5ghz` (true),
  `avoid = ["aa:bb:cc:dd:ee:ff"]`; `[station] ht40_2g = true`. Environment overrides:
  `RTWMAC_ROAM=0|1`, `RTWMAC_ROAM_RSSI`, `RTWMAC_ROAM_HYST`, `RTWMAC_ROAM_AVOID=mac,mac`,
  `RTWMAC_HT40_2G=0|1`; `rtwmac run connect` takes `--no-roam --roam-rssi N --avoid MAC
  --no-ht40-2g`. The repeater's uplink station does not roam (it shares the radio).
  Hardware test without root: `rtwmac run connect MyNetwork --psk-file F --no-net` with
  `RTWMAC_ROAM_RSSI=-20 RTWMAC_ROAM_HYST=-100` roams at every background scan;
  `examples/link.rs ... rate=20 roamtest=10` forces a roam every 10 s and prints the ping
  timeline around each roam.
- Control socket `/var/run/rtwmac.sock` (root:admin 0660), line-delimited JSON:
  `{"cmd":"status"|"scan"|"connect"|"disconnect"|"forget"|"ap_start"|"ap_stop", ...}` ->
  `{"ok":true,...}` / `{"ok":false,"error":...}`.
- Station mode uses the persistent macOS network service "rtwmac Wi-Fi" on the pinned
  `feth60` (feth-net `NetService`); IPConfiguration runs DHCP/IPv6, the daemon only sets link
  state and rank. AP mode keeps an unpinned feth.
- Test without root or hardware: `RTWMAC_IGNORE_DONGLE=1 rtwmac daemon --no-net --socket /tmp/s
  --config /tmp/c.toml --keychain /tmp/k.keychain-db --log /tmp/l.log`, then
  `RTWMAC_SOCK=/tmp/s rtwmac status`.

## Ground rules for contributors
- Builds: shared target dir (`~/.cache/cargo-target`), run cargo under `nice -n 10` with `-j2`.
- Never open GUI apps. Never run the Mac's Chrome.
- Only one process may own the USB dongle at a time.

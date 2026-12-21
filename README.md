# rtwmac

**A userspace Wi-Fi driver for macOS for Realtek RTL8811AU / RTL8821AU USB adapters.**

macOS has no driver for these cheap 802.11ac USB dongles, and Apple's Wi-Fi stack is closed
to third-party hardware. rtwmac drives the adapter entirely from user space. It runs no kernel
extension and needs no reduced-security mode. It gives macOS a normal network interface,
so the dongle can:

- **join a Wi-Fi network** (WPA2-PSK, 2.4 / 5 GHz, up to 80 MHz VHT) as a second
  radio next to the built-in Wi-Fi, with roaming between access points;
- **run a hotspot** that shares the Mac's existing connection (Wi-Fi → Wi-Fi sharing, which
  macOS's Internet Sharing can't do with one radio);
- **do both at once** (repeater): stay on a network and run a hotspot on the same channel.

Chip support is a Rust port of the Linux [`rtw88`](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/drivers/net/wireless/realtek/rtw88)
driver (dual-licensed GPL-2.0 / BSD-3-Clause; ported under BSD-3-Clause). The 802.11 station,
access point, WPA2, DHCP and NAT pieces are written from scratch in Rust.

> **Status: experimental.** It works well on the hardware it was developed with (an
> RTL8811AU dongle on an Apple Silicon Mac running macOS 27), and it has a large test suite.
> It is still a reverse-engineered, userspace Wi-Fi stack. Expect rough edges, and don't rely
> on it for anything critical. Not affiliated with Realtek or Apple.

## Performance

These are measured on an RTL8811AU (1×1, 802.11ac, USB 2.0) at 80 MHz on 5 GHz, with a strong
signal:

| | Throughput |
|---|---|
| Station, through macOS (TCP download / upload) | ~160 / ~125 Mbit/s |
| Station, raw UDP | ~225 Mbit/s |
| Hotspot → client (UDP) | ~285 Mbit/s |
| Repeater (hotspot + uplink on one channel) | ~275 Mbit/s |
| Latency under load | ~7 ms (p50) |
| CPU | ~10–16 % of one core at ~300 Mbit/s |

The ceiling is the hardware: one spatial stream (433 Mbit/s PHY) behind USB 2.0. Built-in Mac
Wi-Fi (2×2 Wi-Fi 6/6E) is much faster. This driver is for a **second** radio, not for replacing
the built-in one.

## Supported hardware

USB IDs from rtw88's `rtw8821au.c` are accepted. Development and testing used `0bda:0811`
("802.11ac WLAN Adapter", RTL8811AU). Other RTL8821AU/8811AU-based adapters should work.
RTL8812AU, 8821CU, 8822BU and others are **not** supported (they need their own chip layer).

## Install

Requirements: macOS on Apple Silicon (Intel should work but is untested), Rust (stable, edition
2024), an admin account.

```sh
git clone https://github.com/arts-app-lab/rtwmac && cd rtwmac
scripts/install.sh            # builds, installs /usr/local/bin/rtwmac + a LaunchDaemon (asks for sudo once)
rtwmac connect "MyNetwork" --save   # asks for the passphrase, stores it in the System keychain
rtwmac status
```

Optional menu bar app:

```sh
scripts/install-menu.sh       # ~/Applications/rtwmac.app + LaunchAgent, no sudo
```

To uninstall, run `scripts/uninstall.sh [--purge]` and `scripts/uninstall-menu.sh`. `--purge` also removes the config,
logs, saved passphrases and the network service.

## Usage

Admin users need no `sudo`; the CLI talks to the daemon over `/var/run/rtwmac.sock`.

```sh
rtwmac status                      # mode, network, channel/width, signal, rate, IP, counters
rtwmac scan
rtwmac connect "MyNetwork" --save  # join (and remember) a network
rtwmac disconnect                  # radio off
rtwmac forget "MyNetwork"
rtwmac priority above-wifi         # make the dongle the primary connection (or below-wifi, first, last)

rtwmac ap start --qr               # hotspot sharing the Mac's uplink; prints SSID, passphrase, QR code
rtwmac ap stop

rtwmac repeater start --qr         # stay on the known network AND run a hotspot through it
rtwmac repeater stop

rtwmac log -f
```

The daemon (`com.arts-app-lab.rtwmac`) waits for the dongle, joins the best known network from
`/Library/Application Support/rtwmac/config.toml` (or runs the hotspot / repeater), and recovers
on its own from unplugging, sleep/wake and a wedged chip. The log is
`/Library/Logs/rtwmac/rtwmac.log`.

### How it shows up in macOS

In station mode the dongle appears as a network service called **"rtwmac Wi-Fi"**, backed by
a virtual Ethernet interface (`feth60`). macOS runs DHCP, IPv6 and DNS on it and ranks it in
the service order like any adapter, with failover. System Settings doesn't list virtual
interfaces, so set its priority with `rtwmac priority` or the menu bar app. Your saved order
is visible with `networksetup -listnetworkserviceorder`.

The hotspot hands out 192.168.50.0/24 from a built-in DHCP server and NATs through the Mac's
uplink with a pf anchor (`com.apple/rtwmac`). Forwarding and NAT are undone when it stops.

## How it works

```
 rtwmacd (root daemon, launchd) ─────────────────────────────────────────────
   rtw-usb   USB transport (nusb) + chip bring-up: efuse, firmware download, MAC/BB/RF init,
             IQK calibration, per-rate TX power, DIG, firmware rate adaptation, USB TX/RX
             aggregation, AP beacons, multi-port (STA + AP), recovery        ← port of rtw88
   wifi-sta  sans-IO 802.11: scan, auth/assoc, WPA2-PSK (station + authenticator), CCMP,
             A-MPDU/A-MSDU, block-ack reordering, power save, roaming, AP logic
   lan       DHCP server + gateway ARP/ICMP
   feth-net  macOS `feth` pair + BPF → a real L2 interface; network-service registration
   rtwmac-menu  menu bar app over the control socket
```

The chip's security engine stays off: encryption is done in software with AES hardware
acceleration (~5 Gbit/s), so the radio and USB 2.0 remain the bottleneck. See
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the details: crate contracts, the TX queue
(byte-based with backpressure and CoDel), roaming, power save, the recovery ladder and
debugging knobs.

### Why userspace?

Third-party kernel extensions on Apple Silicon require lowering system security, DriverKit has no
Wi-Fi family, and Apple's IO80211 stack is private, so even a kernel driver couldn't appear in
the Wi-Fi menu. In userspace, a crash can't panic the Mac and nothing needs Apple entitlements.
CPU is not the bottleneck at these speeds.

## Limitations

- WPA2-PSK and open networks only: no WPA3-SAE, no 802.11w (PMF), no enterprise (802.1X).
- No DFS (radar) channels for the hotspot; the repeater's hotspot follows the uplink's channel.
- The dongle doesn't appear in the macOS Wi-Fi menu or System Settings (see above).
- Regulatory limits: US/FCC tables only.
- A truly wedged adapter on a hub without per-port power switching may need a replug.

## Building and testing

```sh
cargo build --release              # workspace; binary `rtwmac` (firmware embedded)
cargo test --workspace             # ~180 unit/integration tests, no hardware needed
```

Hardware and root test scripts live in `scripts/`:

| Script | What it does |
|---|---|
| `e2e.sh` | station end to end through macOS |
| `ap.sh` | hotspot |
| `repeater.sh` | repeater |
| `test-feth.sh` | virtual interface |
| `test-netservice.sh` | network-service registration |
| `ap-perf.sh`, `repeater-perf.sh` | throughput without root |

Foreground commands (`rtwmac run scan|connect|ap|repeater ...`) run without the daemon. Hardware
examples are in `crates/rtw-usb/examples/` (`scan`, `link`, `rf`, `beacon`, ...).

## License

- **rtwmac:** BSD-3-Clause. See [`LICENSE`](LICENSE).
- **Ported from rtw88:** files carry Realtek's copyright notice (BSD-3-Clause option of
  rtw88's dual license). The reference source is in [`vendor/rtw88/`](vendor/rtw88), unmodified
  from Linux, with its own SPDX headers.
- **Chip firmware:** `firmware/rtw8821a_fw.bin` is Realtek's, redistributed under
  [`firmware/LICENCE.rtlwifi_firmware.txt`](firmware/LICENCE.rtlwifi_firmware.txt).

## Credits

- The Linux **rtw88** driver and its authors at Realtek and in the community. The chip
  layer here wouldn't exist without it.
- [`nusb`](https://github.com/kevinmehall/nusb) for pure-Rust USB on macOS. The
  [RustCrypto](https://github.com/RustCrypto) crates for AES/CCM/HMAC/PBKDF2.
- XNU's `if_fake` and ZeroTier's macOS tap agent, for showing how to use `feth`.

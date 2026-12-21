#!/bin/bash
# Repeater: the dongle joins your home network as a station AND runs its own WPA2 hotspot
# on the same channel; hotspot clients get internet through the dongle's own uplink
# (macOS service "rtwmac Wi-Fi" on feth60, DHCP from the home router), NATed by pf.
# The built-in Wi-Fi is not needed. Run as yourself:
#   ~/code/rtwmac/scripts/repeater.sh [HOTSPOT_SSID] [UPLINK_SSID]   (defaults: rtwmac-rpt MyNetwork)
#   UPLINK_PSK_FILE=~/.rtwmac-psk   uplink passphrase (else you are asked for it)
# Generates a fresh hotspot passphrase, prints it (and a Wi-Fi QR code if `qrencode` is
# installed), asks for your Mac password (sudo), then follows the log. The hotspot comes
# up on the uplink's channel a few seconds after the uplink associates (never on DFS
# channels). Ctrl-C stops it and restores pf / IP forwarding. Log: /tmp/rtwmac-repeater.log
# The launchd daemon can do the same: `rtwmac repeater start --qr` / `rtwmac repeater stop`.
set -u
SSID="${1:-rtwmac-rpt}"
UPLINK="${2:-MyNetwork}"
UPLINK_PSK_FILE="${UPLINK_PSK_FILE:-$HOME/.rtwmac-psk}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${CARGO_TARGET_DIR:-$HOME/.cache/cargo-target}/release/rtwmac"
LOG=/tmp/rtwmac-repeater.log
PSK_FILE=""
UP_FILE=""
DPID=""
TPID=""
FWD_BEFORE=""

if [ "$(id -u)" -eq 0 ]; then echo "run as yourself, not with sudo"; exit 2; fi
[ "$SSID" = "$UPLINK" ] && { echo "the hotspot SSID must differ from the uplink SSID"; exit 2; }

# The rtwmac service owns the dongle (and feth60) unless its mode is off.
if [ -x "$BIN" ] && DMODE="$("$BIN" status 2>/dev/null | awk '/^mode/{print $2}')" && [ -n "$DMODE" ] && [ "$DMODE" != off ]; then
  echo "the rtwmac daemon is running in $DMODE mode and owns the dongle: run \`rtwmac disconnect\` first"; exit 2
fi

cleanup() {
  trap - EXIT INT TERM
  echo
  echo "== stopping"
  if [ -n "$DPID" ]; then
    sudo pkill -INT -f "$BIN run repeater " 2>/dev/null
    for _ in $(seq 10); do ps -p "$DPID" >/dev/null 2>&1 || break; sleep 0.5; done
    sudo pkill -KILL -f "$BIN run repeater " 2>/dev/null
    wait "$DPID" 2>/dev/null
  fi
  # Belt and braces in case the daemon could not clean up (it normally does).
  sudo -n pfctl -a com.apple/rtwmac -F all >/dev/null 2>&1
  if [ -n "$FWD_BEFORE" ] && [ "$(sysctl -n net.inet.ip.forwarding)" != "$FWD_BEFORE" ]; then
    sudo -n sysctl -w net.inet.ip.forwarding="$FWD_BEFORE" >/dev/null && echo "  ip forwarding restored to $FWD_BEFORE"
  fi
  [ -n "$TPID" ] && kill "$TPID" 2>/dev/null
  [ -n "$PSK_FILE" ] && rm -f "$PSK_FILE"
  [ -n "$UP_FILE" ] && rm -f "$UP_FILE"
  [ -s "$LOG" ] && { echo "  log tail:"; tail -6 "$LOG" | sed 's/^/  | /'; }
  echo "== repeater stopped (full log: $LOG)"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

echo "== build (release)"
(cd "$ROOT" && nice -n 10 cargo build --release -j4 -p rtwmacd 2>&1 | tail -2)
[ -x "$BIN" ] || { echo "build failed"; exit 1; }

UP_FILE="$(mktemp /tmp/rtwmac-uplink-psk.XXXXXX)"
chmod 600 "$UP_FILE"
if [ -r "$UPLINK_PSK_FILE" ]; then
  cat "$UPLINK_PSK_FILE" > "$UP_FILE"
else
  read -r -s -p "Wi-Fi passphrase for $UPLINK: " UPSK; echo
  printf '%s' "$UPSK" > "$UP_FILE"; unset UPSK
fi

echo "== sudo"
sudo -v || exit 1
( while kill -0 $$ 2>/dev/null; do sudo -n true; sleep 30; done ) 2>/dev/null &

FWD_BEFORE="$(sysctl -n net.inet.ip.forwarding)"
PSK="$(LC_ALL=C tr -dc 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789' < /dev/urandom | head -c 12)"
PSK_FILE="$(mktemp /tmp/rtwmac-rpt-psk.XXXXXX)"
chmod 600 "$PSK_FILE"
printf '%s' "$PSK" > "$PSK_FILE"

echo
echo "  Wi-Fi network : $SSID"
echo "  Passphrase    : $PSK"
echo "  Uplink        : $UPLINK via the dongle (feth60); the hotspot uses its channel"
echo "  Clients get 192.168.50.100-200, NAT out of feth60"
if command -v qrencode >/dev/null; then
  esc() { printf '%s' "$1" | sed 's/[\\;,:"]/\\&/g'; }
  qrencode -t ansiutf8 "WIFI:T:WPA;S:$(esc "$SSID");P:$(esc "$PSK");;"
  echo "  (scan with the iPhone camera to join)"
fi
unset PSK
echo

: > "$LOG"
sudo "$BIN" run repeater --ssid "$SSID" --psk-file "$PSK_FILE" --uplink-ssid "$UPLINK" --uplink-psk-file "$UP_FILE" > "$LOG" 2>&1 &
DPID=$!
echo "== repeater running (Ctrl-C to stop). Log:"
tail -n +1 -f "$LOG" &
TPID=$!
wait "$DPID"
DPID=""
echo "== daemon exited"

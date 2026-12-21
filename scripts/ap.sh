#!/bin/bash
# Run the dongle as a WPA2 access point whose clients get internet through this
# Mac's uplink (built-in Wi-Fi stays on its own network). Run as yourself:
#   ~/code/rtwmac/scripts/ap.sh [SSID] [CHANNEL] [WIDTH]      (defaults: rtwmac 36 80)
#   UPLINK=en0 is the interface clients are NATed out of.
# Generates a fresh passphrase, prints it (and a Wi-Fi QR code if `qrencode` is
# installed), asks for your Mac password (sudo), then follows the daemon log.
# Ctrl-C stops the AP and restores pf / IP forwarding. Log: /tmp/rtwmac-ap.log
set -u
SSID="${1:-rtwmac}"
CH="${2:-36}"
WIDTH="${3:-80}"
UPLINK="${UPLINK:-en0}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${CARGO_TARGET_DIR:-$HOME/.cache/cargo-target}/release/rtwmac"
LOG=/tmp/rtwmac-ap.log
PSK_FILE=""
DPID=""
TPID=""
FWD_BEFORE=""

if [ "$(id -u)" -eq 0 ]; then echo "run as yourself, not with sudo"; exit 2; fi

# The rtwmac service owns the dongle unless its mode is off.
if [ -x "$BIN" ] && DMODE="$("$BIN" status 2>/dev/null | awk '/^mode/{print $2}')" && [ -n "$DMODE" ] && [ "$DMODE" != off ]; then
  echo "the rtwmac daemon is running in $DMODE mode and owns the dongle: run \`rtwmac disconnect\` first"; exit 2
fi

cleanup() {
  trap - EXIT INT TERM
  echo
  echo "== stopping"
  if [ -n "$DPID" ]; then
    sudo pkill -INT -f "$BIN run ap " 2>/dev/null
    for _ in $(seq 10); do ps -p "$DPID" >/dev/null 2>&1 || break; sleep 0.5; done
    sudo pkill -KILL -f "$BIN run ap " 2>/dev/null
    wait "$DPID" 2>/dev/null
  fi
  # Belt and braces in case the daemon could not clean up (it normally does).
  sudo -n pfctl -a com.apple/rtwmac -F all >/dev/null 2>&1
  if [ -n "$FWD_BEFORE" ] && [ "$(sysctl -n net.inet.ip.forwarding)" != "$FWD_BEFORE" ]; then
    sudo -n sysctl -w net.inet.ip.forwarding="$FWD_BEFORE" >/dev/null && echo "  ip forwarding restored to $FWD_BEFORE"
  fi
  [ -n "$TPID" ] && kill "$TPID" 2>/dev/null
  [ -n "$PSK_FILE" ] && rm -f "$PSK_FILE"
  [ -s "$LOG" ] && { echo "  daemon log tail:"; tail -6 "$LOG" | sed 's/^/  | /'; }
  echo "== AP stopped (full log: $LOG)"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

echo "== build (release)"
(cd "$ROOT" && nice -n 10 cargo build --release -j4 -p rtwmacd 2>&1 | tail -2)
[ -x "$BIN" ] || { echo "build failed"; exit 1; }

echo "== sudo"
sudo -v || exit 1
( while kill -0 $$ 2>/dev/null; do sudo -n true; sleep 30; done ) 2>/dev/null &

FWD_BEFORE="$(sysctl -n net.inet.ip.forwarding)"
# 12 characters without look-alikes (0/O, 1/l/I) so it is easy to type on a phone
PSK="$(LC_ALL=C tr -dc 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789' < /dev/urandom | head -c 12)"
PSK_FILE="$(mktemp /tmp/rtwmac-ap-psk.XXXXXX)"
chmod 600 "$PSK_FILE"
printf '%s' "$PSK" > "$PSK_FILE"

echo
echo "  Wi-Fi network : $SSID"
echo "  Passphrase    : $PSK"
echo "  Channel       : $CH @ $WIDTH MHz, clients get 192.168.50.100-200, NAT out of $UPLINK"
if command -v qrencode >/dev/null; then
  esc() { printf '%s' "$1" | sed 's/[\\;,:"]/\\&/g'; }
  qrencode -t ansiutf8 "WIFI:T:WPA;S:$(esc "$SSID");P:$(esc "$PSK");;"
  echo "  (scan with the iPhone camera to join)"
else
  echo "  (brew install qrencode to get a QR code here next time)"
fi
unset PSK
echo

: > "$LOG"
sudo "$BIN" run ap --ssid "$SSID" --psk-file "$PSK_FILE" --channel "$CH" --width "$WIDTH" --uplink "$UPLINK" > "$LOG" 2>&1 &
DPID=$!
echo "== AP running (Ctrl-C to stop). Log:"
tail -n +1 -f "$LOG" &
TPID=$!
wait "$DPID"
DPID=""
echo "== daemon exited"

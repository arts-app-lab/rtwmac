#!/bin/bash
# AP-mode throughput test without root: runs `rtwmac ap --no-net` on the dongle, joins
# this Mac's built-in Wi-Fi to it, runs `rtwmac perf` (UDP AP->client and client->AP
# plus latency probes), then ALWAYS rejoins the home network. Takes < 90 s and cuts the
# Mac's internet while it runs.
#   scripts/ap-perf.sh [CHANNEL] [WIDTH] [SECS]       (defaults: 36 80 8)
#   HOME_SSID=MyNetwork HOME_PSK_FILE=~/.rtwmac-psk     network to rejoin afterwards
# Results: /tmp/rtwmac-ap-perf.out, daemon log: /tmp/rtwmac-ap-perf.log
set -u
CH="${1:-36}"
WIDTH="${2:-80}"
SECS="${3:-8}"
HOME_SSID="${HOME_SSID:-MyNetwork}"
HOME_PSK_FILE="${HOME_PSK_FILE:-$HOME/.rtwmac-psk}"
WIFI="${WIFI:-en0}"
SSID="rtwmac-perf"
BIN="${CARGO_TARGET_DIR:-$HOME/.cache/cargo-target}/release/rtwmac"
LOG=/tmp/rtwmac-ap-perf.log
OUT=/tmp/rtwmac-ap-perf.out
DPID=""
WDPID=""
PSKF="$(mktemp /tmp/rtwmac-perf-psk.XXXXXX)"
chmod 600 "$PSKF"
LC_ALL=C tr -dc 'a-zA-Z0-9' < /dev/urandom | head -c 16 > "$PSKF"

[ -x "$BIN" ] || { echo "build first: cargo build --release -p rtwmacd"; exit 1; }
[ -r "$HOME_PSK_FILE" ] || { echo "no $HOME_PSK_FILE (needed to rejoin $HOME_SSID)"; exit 1; }

cleanup() {
  trap - EXIT INT TERM
  [ -n "$WDPID" ] && kill "$WDPID" 2>/dev/null
  if [ -n "$DPID" ]; then
    kill -INT "$DPID" 2>/dev/null
    for _ in 1 2 3 4 5 6; do kill -0 "$DPID" 2>/dev/null || break; sleep 0.5; done
    kill -KILL "$DPID" 2>/dev/null
  fi
  rm -f "$PSKF"
  networksetup -setairportnetwork "$WIFI" "$HOME_SSID" "$(cat "$HOME_PSK_FILE")" >/dev/null 2>&1 \
    || { sleep 2; networksetup -setairportnetwork "$WIFI" "$HOME_SSID" "$(cat "$HOME_PSK_FILE")" >/dev/null 2>&1; }
  for _ in $(seq 20); do
    case "$(ipconfig getifaddr "$WIFI" 2>/dev/null)" in ""|192.168.50.*) sleep 0.5 ;; *) break ;; esac
  done
  echo "== rejoined $HOME_SSID ($(ipconfig getifaddr "$WIFI" 2>/dev/null || echo 'no IP yet'))" >> "$OUT"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

: > "$OUT"
: > "$LOG"
# hard stop well inside 90 s whatever happens
( sleep 80; echo "== watchdog: timeout" >> "$OUT"; kill -TERM $$ ) 2>/dev/null &
WDPID=$!

"$BIN" ap --ssid "$SSID" --psk-file "$PSKF" --channel "$CH" --width "$WIDTH" --no-net > "$LOG" 2>&1 &
DPID=$!
for _ in $(seq 40); do
  grep -q "DHCP 192.168" "$LOG" && break
  grep -q "error:" "$LOG" && { echo "== daemon failed" >> "$OUT"; exit 1; }
  sleep 0.25
done

networksetup -setairportnetwork "$WIFI" "$SSID" "$(cat "$PSKF")" >> "$OUT" 2>&1
IP=""
for _ in $(seq 40); do
  IP="$(ipconfig getifaddr "$WIFI" 2>/dev/null)"
  case "$IP" in 192.168.50.*) break ;; esac
  sleep 0.5
done
echo "== $WIFI joined $SSID ch $CH/$WIDTH: ip ${IP:-none}" >> "$OUT"
case "$IP" in 192.168.50.*) ;; *) exit 1 ;; esac

ping -c 3 -i 0.2 192.168.50.1 2>&1 | tail -1 >> "$OUT"
"$BIN" perf --secs "$SECS" ${PERF_MODE:---both} >> "$OUT" 2>&1
sleep 5.5 # one more daemon stats line

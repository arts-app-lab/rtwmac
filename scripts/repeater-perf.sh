#!/bin/bash
# Repeater-mode radio test without root: runs `rtwmac run repeater --no-net` (the dongle
# joins the home network as a station AND beacons its own hotspot on the same channel),
# joins this Mac's built-in Wi-Fi to the hotspot, pings the hotspot gateway and runs
# `rtwmac perf`, while the daemon ARP-probes the home router through its station side
# (RTWMAC_REPEATER_PROBE) to show the uplink keeps working. ALWAYS rejoins the home
# network afterwards. < 90 s; cuts the Mac's internet while it runs.
#   scripts/repeater-perf.sh [SECS]                    (default 8)
#   HOME_SSID=MyNetwork HOME_PSK_FILE=~/.rtwmac-psk      uplink network, and what en0 rejoins
#   PROBE_IP=192.168.1.1                               home router (default: en0's router)
# Results: /tmp/rtwmac-repeater-perf.out, daemon log: /tmp/rtwmac-repeater-perf.log
set -u
SECS="${1:-8}"
HOME_SSID="${HOME_SSID:-MyNetwork}"
HOME_PSK_FILE="${HOME_PSK_FILE:-$HOME/.rtwmac-psk}"
WIFI="${WIFI:-en0}"
SSID="rtwmac-rpt"
BIN="${BIN:-${CARGO_TARGET_DIR:-$HOME/.cache/cargo-target}/release/rtwmac}"
LOG=/tmp/rtwmac-repeater-perf.log
OUT=/tmp/rtwmac-repeater-perf.out
PROBE_IP="${PROBE_IP:-$(ipconfig getoption "$WIFI" router 2>/dev/null)}"
DPID=""
WDPID=""
PSKF="$(mktemp /tmp/rtwmac-rpt-psk.XXXXXX)"
chmod 600 "$PSKF"
LC_ALL=C tr -dc 'a-zA-Z0-9' < /dev/urandom | head -c 16 > "$PSKF"

[ -x "$BIN" ] || { echo "build first: cargo build --release -p rtwmacd"; exit 1; }
[ -r "$HOME_PSK_FILE" ] || { echo "no $HOME_PSK_FILE (needed for the uplink and to rejoin $HOME_SSID)"; exit 1; }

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
( sleep 80; echo "== watchdog: timeout" >> "$OUT"; kill -TERM $$ ) 2>/dev/null &
WDPID=$!

RTWMAC_REPEATER_PROBE="$PROBE_IP" "$BIN" run repeater --ssid "$SSID" --psk-file "$PSKF" \
  --uplink-ssid "$HOME_SSID" --uplink-psk-file "$HOME_PSK_FILE" --no-net > "$LOG" 2>&1 &
DPID=$!
for _ in $(seq 80); do
  grep -q "hotspot \"$SSID\" on ch" "$LOG" && break
  grep -q "error:" "$LOG" && { echo "== daemon failed" >> "$OUT"; exit 1; }
  sleep 0.25
done
grep -m1 "hotspot \"$SSID\" on ch" "$LOG" >> "$OUT" || { echo "== hotspot did not start" >> "$OUT"; exit 1; }

networksetup -setairportnetwork "$WIFI" "$SSID" "$(cat "$PSKF")" >> "$OUT" 2>&1
IP=""
for _ in $(seq 40); do
  IP="$(ipconfig getifaddr "$WIFI" 2>/dev/null)"
  case "$IP" in 192.168.50.*) break ;; esac
  sleep 0.5
done
echo "== $WIFI joined $SSID: ip ${IP:-none}" >> "$OUT"
case "$IP" in 192.168.50.*) ;; *) sleep 5; exit 1 ;; esac

ping -c 5 -i 0.2 192.168.50.1 2>&1 | tail -2 >> "$OUT"
"$BIN" perf --secs "$SECS" ${PERF_MODE:---both} >> "$OUT" 2>&1
sleep 5.5 # one more daemon stats line (uplink probe replies while the hotspot served)

#!/bin/bash
# End-to-end test of rtwmac on this Mac. Run as yourself (not sudo):
#   ~/code/rtwmac/scripts/e2e.sh [SSID]
# It asks for your Mac password (sudo) and the Wi-Fi passphrase, turns built-in Wi-Fi off
# for the test and back on at the end. Full log: /tmp/rtwmac-e2e.log
set -u
SSID="${1:-MyNetwork}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LOG=/tmp/rtwmac-e2e.log
DLOG=/tmp/rtwmac-daemon.log
BIN="$HOME/.cache/cargo-target/release/rtwmac"
PSK_FILE=""
WIFI_DEV="$(networksetup -listallhardwareports | awk '/Wi-Fi/{getline; print $2}')"
WIFI_WAS_ON=0
PASS=0; FAIL=0

: > "$LOG"
exec > >(tee -a "$LOG") 2>&1

ok()   { echo "  PASS: $*"; PASS=$((PASS+1)); }
bad()  { echo "  FAIL: $*"; FAIL=$((FAIL+1)); }
step() { echo; echo "== $*"; }

cleanup() {
  step "cleanup"
  sudo pkill -INT -f "$BIN run connect" 2>/dev/null && sleep 2
  sudo pkill -KILL -f "$BIN run connect" 2>/dev/null
  [ -n "$PSK_FILE" ] && rm -f "$PSK_FILE"
  if [ "$WIFI_WAS_ON" = 1 ]; then
    networksetup -setairportpower "$WIFI_DEV" on && echo "  built-in Wi-Fi back on"
  fi
  echo; echo "== RESULT: $PASS passed, $FAIL failed  (log: $LOG, daemon log: $DLOG)"
}
trap cleanup EXIT

if [ "$(id -u)" -eq 0 ]; then echo "run as yourself, not with sudo"; exit 2; fi

# The rtwmac service owns the dongle unless its mode is off.
if [ -x "$BIN" ] && DMODE="$("$BIN" status 2>/dev/null | awk '/^mode/{print $2}')" && [ -n "$DMODE" ] && [ "$DMODE" != off ]; then
  echo "the rtwmac daemon is running in $DMODE mode and owns the dongle: run \`rtwmac disconnect\` first"; exit 2
fi

step "build (release)"
(cd "$ROOT" && nice -n 10 cargo build --release -j4 -p rtwmacd -p feth-net --examples --bins 2>&1 | tail -2) \
  && [ -x "$BIN" ] && ok "built $BIN" || { bad "build"; exit 1; }

step "sudo"
sudo -v || { bad "sudo"; exit 1; }
# keep sudo alive for the whole run
( while kill -0 $$ 2>/dev/null; do sudo -n true; sleep 30; done ) &

step "1/4 virtual network interface (feth) self-test"
"$ROOT/scripts/test-feth.sh" && ok "feth self-test" || bad "feth self-test (see above)"

step "2/4 scan"
"$BIN" run scan > /tmp/rtwmac-scan.txt 2>&1
cat /tmp/rtwmac-scan.txt
grep -q " $SSID\$" /tmp/rtwmac-scan.txt && ok "found $SSID" || bad "$SSID not in scan"

step "3/4 connect to $SSID"
PSK_FILE="$(mktemp /tmp/rtwmac-psk.XXXXXX)"; chmod 600 "$PSK_FILE"
read -r -s -p "  Wi-Fi passphrase for $SSID: " PSK; echo
printf '%s' "$PSK" > "$PSK_FILE"; unset PSK

if [ -n "$WIFI_DEV" ] && networksetup -getairportpower "$WIFI_DEV" | grep -q On; then
  WIFI_WAS_ON=1
  networksetup -setairportpower "$WIFI_DEV" off && echo "  built-in Wi-Fi ($WIFI_DEV) turned off for the test"
fi

: > "$DLOG"
sudo "$BIN" run connect "$SSID" --psk-file "$PSK_FILE" > "$DLOG" 2>&1 &

IFACE=""
for _ in $(seq 60); do
  IFACE="$(sed -n 's/.*interface \(feth[0-9]*\) created.*/\1/p' "$DLOG" | head -1)"
  grep -q "associated:" "$DLOG" && break
  grep -q "error:" "$DLOG" && break
  sleep 1
done
sed 's/^/  | /' "$DLOG"
grep -q "associated:" "$DLOG" && ok "associated + WPA2 handshake" || { bad "association (see daemon log)"; exit 1; }

IP=""
for _ in $(seq 30); do
  IP="$(ipconfig getifaddr "$IFACE" 2>/dev/null)"; [ -n "$IP" ] && break; sleep 1
done
[ -n "$IP" ] && ok "DHCP: $IFACE got $IP" || { bad "DHCP on $IFACE"; ifconfig "$IFACE"; exit 1; }

step "4/4 traffic"
GW="$(ipconfig getoption "$IFACE" router 2>/dev/null)"
echo "  router: ${GW:-?}   default route via: $(route -n get default 2>/dev/null | awk '/interface:/{print $2}')"
[ -n "$GW" ] && { ping -c 5 -b "$IFACE" "$GW" && ok "ping router" || bad "ping router"; }
ping -c 5 -b "$IFACE" 1.1.1.1 && ok "ping 1.1.1.1" || bad "ping 1.1.1.1"
dscacheutil -q host -a name example.com | grep -q ip_address && ok "DNS" || bad "DNS"
curl -sS --interface "$IFACE" -m 20 -o /dev/null -w '  https://example.com -> %{http_code} in %{time_total}s\n' https://example.com \
  && ok "HTTPS" || bad "HTTPS"
echo "  download speed test (25 MB):"
curl -sS --interface "$IFACE" -m 60 -o /dev/null \
  -w '  %{size_download} bytes at %{speed_download} B/s\n' 'https://speed.cloudflare.com/__down?bytes=25000000' \
  && ok "download" || bad "download"
echo "  upload speed test (10 MB):"
head -c 10000000 /dev/zero | curl -sS --interface "$IFACE" -m 60 -o /dev/null -X POST --data-binary @- \
  -w '  %{size_upload} bytes at %{speed_upload} B/s\n' 'https://speed.cloudflare.com/__up' \
  && ok "upload" || bad "upload"

echo; echo "  daemon log tail:"; tail -5 "$DLOG" | sed 's/^/  | /'

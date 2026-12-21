#!/bin/bash
# shellcheck disable=SC2015  # `ok` always succeeds, so A && ok || bad is fine here
# End-to-end check of feth-net's NetService (the dongle as a real macOS network service).
# Run as your normal user:
#
#     scripts/test-netservice.sh
#
# As you (no root): builds the `netservice` example, lists the service order, prints the
# preferences writes it would make, and checks that writing fails cleanly without root.
# Then it re-runs itself under sudo (root needed for: creating feth interfaces, /dev/bpf,
# writing /Library/Preferences/SystemConfiguration/preferences.plist, and setting the
# PrimaryRank key in configd's dynamic store) to:
#   1. register service "rtwmac test" on feth70 (a test unit; the daemon's real service
#      is feth60 and is left alone), static 10.99.0.1/24, router + DNS 10.99.0.2 (the
#      example answers ARP/ping for .2 on the wire), placed LAST in the service order,
#   2. show it in `networksetup -listnetworkserviceorder`, `scutil --nwi`, `scutil --dns`
#      and check IPConfiguration applied the address from the service (not ifconfig),
#   3. move it FIRST and check it becomes the primary service / default route,
#      !! your internet is cut for ~10-20 s here: the fake router does not forward !!
#   4. link down -> fails over to the next service; link up -> primary again,
#   5. PrimaryRank Never (dynamic store) -> not primary despite being first; and back,
#   6. move it back after Wi-Fi (en0) / last, stop the example (interfaces destroyed,
#      service persists as "not connected"), then remove the service.
# Everything is undone on exit, also on failure or Ctrl-C.
set -u

REPO="$(cd "$(dirname "$0")/.." && pwd)"
UNIT=70
DEV="feth$UNIT"
NAME="rtwmac test"

if [ "$(id -u)" -ne 0 ]; then
    cd "$REPO" || exit 1
    echo "== building netservice example (as $(id -un))"
    BIN="$(nice -n 10 cargo build -j4 -p feth-net --example netservice --message-format=json-render-diagnostics \
        | sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' | tail -1)"
    if [ -z "$BIN" ] || [ ! -x "$BIN" ]; then
        echo "build failed or executable not found" >&2
        exit 1
    fi
    echo "   $BIN"
    echo "== current service order (read-only, no root)"
    "$BIN" list
    echo "== preferences writes 'up' would make (dry run, no root)"
    "$BIN" plan --unit $UNIT --name "$NAME"
    echo "== non-root registration must fail cleanly"
    OUT="$("$BIN" up --unit $UNIT --name "$NAME" --seconds 1 2>&1)"; RC=$?
    echo "   exit=$RC: $OUT"
    if [ $RC -eq 0 ] || ! grep -q "permission denied" <<<"$OUT"; then
        echo "FAIL: expected a permission-denied error" >&2
        exit 1
    fi
    echo "== re-running as root (sudo)"
    exec sudo "$0" --as-root "$BIN"
fi

[ "${1:-}" = "--as-root" ] && [ -n "${2:-}" ] || { echo "run without sudo: scripts/test-netservice.sh" >&2; exit 2; }
BIN="$2"
TMP="$(mktemp -d /tmp/test-netservice.XXXXXX)"
PASS=0; FAIL=0
ok()   { echo "PASS: $*"; PASS=$((PASS+1)); }
bad()  { echo "FAIL: $*"; FAIL=$((FAIL+1)); }
PID=""

cleanup() {
    [ -n "$PID" ] && kill -TERM "$PID" 2>/dev/null && wait "$PID" 2>/dev/null
    "$BIN" remove --unit $UNIT >/dev/null 2>&1
    for i in "$DEV" "feth$((UNIT+1))"; do ifconfig "$i" >/dev/null 2>&1 && ifconfig "$i" destroy && echo "cleanup: destroyed leftover $i"; done
    rm -rf "$TMP"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

default_if() { route -n get default 2>/dev/null | awk '/interface:/ {print $2}'; }
# wait_for <seconds> <command...>: polls every 0.5 s until the command succeeds.
wait_for() {
    local n=$(($1 * 2)); shift
    for _ in $(seq "$n"); do "$@" && return 0; sleep 0.5; done
    return 1
}
is_primary()     { [ "$(default_if)" = "$DEV" ]; }
not_primary()    { [ "$(default_if)" != "$DEV" ]; }
listed()         { networksetup -listnetworkserviceorder | grep -q "Device: $DEV)"; }
# 1-based positions in the saved order
order_of() { networksetup -listnetworkserviceorder | awk -v d="Device: $1)" '/^\([0-9*]+\)/ {n++} index($0, d) {print n; exit}'; }

echo "== 0. pre-clean"
"$BIN" remove --unit $UNIT
echo "   default route before: $(default_if)"
BEFORE_IF="$(default_if)"

echo "== 1. register + bring up"
"$BIN" up --unit $UNIT --name "$NAME" --static 10.99.0.1/24 --router 10.99.0.2 --dns 10.99.0.2 \
    --position last --name-file "$TMP/name" >"$TMP/out" 2>"$TMP/log" &
PID=$!
wait_for 10 test -s "$TMP/name" || { echo "example failed to start:"; cat "$TMP/out" "$TMP/log"; PID=""; exit 1; }
cat "$TMP/out"

echo "== 2. registered and configured by macOS"
wait_for 10 listed && ok "listed in networksetup -listnetworkserviceorder" || bad "not in service order"
networksetup -listnetworkserviceorder | grep -B1 "Device: $DEV)"
networksetup -getinfo "$NAME"
wait_for 10 sh -c "ifconfig $DEV | grep -q 'inet 10.99.0.1 '" \
    && ok "IPConfiguration applied 10.99.0.1 from the service" || bad "address not applied"
ifconfig "$DEV"
ping -c2 -t5 10.99.0.2 >/dev/null && ok "router 10.99.0.2 reachable on $DEV" || bad "router not reachable"
echo "--- scutil --nwi"; scutil --nwi
scutil --nwi | grep -q "$DEV" && ok "$DEV in scutil --nwi" || bad "$DEV missing from scutil --nwi"
echo "--- scutil --dns (resolvers mentioning $DEV)"
scutil --dns | awk -v d="($DEV)" '/^resolver #/ {blk=""} {blk=blk $0 "\n"} index($0, d) {printf "%s", blk; blk=""}'
scutil --dns | grep -q "($DEV)" && ok "scoped DNS resolver for $DEV" || bad "no DNS resolver for $DEV"
"$BIN" status --unit $UNIT
[ "$(default_if)" = "$BEFORE_IF" ] && ok "ranked last: default route still on ${BEFORE_IF:-none}" || bad "default route moved while last"

echo "== 3. move FIRST (internet interrupted until step 6)"
"$BIN" move first --unit $UNIT
networksetup -listnetworkserviceorder | head -3
[ "$(order_of "$DEV")" = "1" ] && ok "first in service order" || bad "not first in order"
wait_for 10 is_primary && ok "primary: default route via $DEV" || bad "did not become primary (default: $(default_if))"
"$BIN" status --unit $UNIT
scutil --nwi | sed -n '1,12p'

echo "== 4. failover on link down"
kill -USR1 "$PID"
wait_for 5 not_primary && ok "link down -> failed over to $(default_if)" || bad "no failover on link down"
"$BIN" status --unit $UNIT
kill -USR1 "$PID"
wait_for 10 is_primary && ok "link up -> primary again" || bad "not primary after link up"

echo "== 5. dynamic PrimaryRank"
kill -USR2 "$PID"
wait_for 5 not_primary && ok "rank Never -> not primary although first ($(default_if))" || bad "rank Never ignored"
scutil --nwi | sed -n '1,12p'
kill -USR2 "$PID"
wait_for 5 is_primary && ok "rank Default -> primary again" || bad "not primary after rank reset"

echo "== 6. back below Wi-Fi, stop, remove"
if networksetup -listnetworkserviceorder | grep -q "Device: en0)"; then
    "$BIN" move after:en0 --unit $UNIT
    [ "$(order_of "$DEV")" -gt "$(order_of en0)" ] && ok "after en0 in service order" || bad "not after en0"
fi
"$BIN" move last --unit $UNIT
wait_for 10 not_primary && ok "internet back on $(default_if)" || bad "still primary after move last"
kill -TERM "$PID"; wait "$PID" 2>/dev/null; echo "   example exit status $?"; PID=""
tail -5 "$TMP/log"
! ifconfig "$DEV" >/dev/null 2>&1 && ok "$DEV destroyed on exit" || bad "$DEV left behind"
listed && ok "service persists without the interface (shown as not connected)" || bad "service vanished with the interface"
networksetup -getinfo "$NAME" | head -3
"$BIN" remove --unit $UNIT
! listed && ok "service removed" || bad "service still listed"
! plutil -convert xml1 -o - /Library/Preferences/SystemConfiguration/preferences.plist | grep -q "<string>$DEV</string>" \
    && ok "no trace of $DEV in preferences.plist" || bad "$DEV still in preferences.plist"
[ "$(default_if)" = "$BEFORE_IF" ] && ok "default route back on ${BEFORE_IF:-none}" || bad "default route is $(default_if), was $BEFORE_IF"

echo
echo "== $PASS passed, $FAIL failed"
[ $FAIL -eq 0 ]

#!/bin/bash
# shellcheck disable=SC2015  # `ok` always succeeds, so A && ok || bad is fine here
# End-to-end check of crates/feth-net on this Mac. Run as your normal user:
#
#     scripts/test-feth.sh
#
# It builds the `loopback` example (as you, so the shared target dir stays user-owned),
# checks that a non-root run fails cleanly, then re-runs itself under sudo to:
#   1. create a feth pair with test MAC 02:72:74:77:00:01 and put 10.99.0.1/24 on it,
#   2. ping 10.99.0.2, which the example answers (ARP + ICMP) from the peer side over BPF,
#   3. flap the link with set_link (SIGUSR1) and check media status + reachability,
#   4. SIGTERM the example and check both interfaces are gone (signal teardown),
#   5. run it with --seconds 2 and check both interfaces are gone (Drop teardown).
set -u

REPO="$(cd "$(dirname "$0")/.." && pwd)"
TEST_MAC="02:72:74:77:00:01"
PEER_MAC="02:72:74:77:00:02"

if [ "$(id -u)" -ne 0 ]; then
    cd "$REPO" || exit 1
    echo "== building loopback example (as $(id -un))"
    BIN="$(nice -n 10 cargo build -j2 -p feth-net --example loopback --message-format=json-render-diagnostics \
        | sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' | tail -1)"
    if [ -z "$BIN" ] || [ ! -x "$BIN" ]; then
        echo "build failed or executable not found" >&2
        exit 1
    fi
    echo "   $BIN"
    echo "== non-root run must fail cleanly"
    OUT="$("$BIN" --seconds 1 2>&1)"; RC=$?
    echo "   exit=$RC: $OUT"
    if [ $RC -eq 0 ] || ! grep -q "permission denied" <<<"$OUT"; then
        echo "FAIL: expected a permission-denied error" >&2
        exit 1
    fi
    echo "== re-running as root (sudo)"
    exec sudo "$0" --as-root "$BIN"
fi

[ "${1:-}" = "--as-root" ] && [ -n "${2:-}" ] || { echo "run without sudo: scripts/test-feth.sh" >&2; exit 2; }
BIN="$2"
TMP="$(mktemp -d /tmp/test-feth.XXXXXX)"
PASS=0; FAIL=0
ok()   { echo "PASS: $*"; PASS=$((PASS+1)); }
bad()  { echo "FAIL: $*"; FAIL=$((FAIL+1)); }
PID=""; IF=""; PEER=""

cleanup() {
    [ -n "$PID" ] && kill -TERM "$PID" 2>/dev/null && wait "$PID" 2>/dev/null
    for i in $IF $PEER; do ifconfig "$i" >/dev/null 2>&1 && ifconfig "$i" destroy && echo "cleanup: destroyed leftover $i"; done
}
trap cleanup EXIT

start() {  # start [extra args]; sets PID IF PEER
    rm -f "$TMP/name"
    "$BIN" --mac "$TEST_MAC" --peer-mac "$PEER_MAC" --name-file "$TMP/name" "$@" >"$TMP/out" 2>"$TMP/log" &
    PID=$!
    for _ in $(seq 50); do [ -s "$TMP/name" ] && break; kill -0 "$PID" 2>/dev/null || break; sleep 0.1; done
    if [ ! -s "$TMP/name" ]; then
        echo "example failed to start:"; cat "$TMP/out" "$TMP/log"; PID=""; return 1
    fi
    IF="$(cat "$TMP/name")"
    PEER="$(sed -n 's/.* peer=\([^ ]*\).*/\1/p' "$TMP/out")"
    cat "$TMP/out"
}

gone() { ! ifconfig "$1" >/dev/null 2>&1; }

echo "== 1. create"
start || exit 1
ifconfig "$IF"; ifconfig "$PEER"
ifconfig "$IF" | grep -q "ether $TEST_MAC" && ok "$IF has MAC $TEST_MAC" || bad "$IF MAC not set"
ifconfig "$IF" | grep -q "mtu 1500" && ok "$IF mtu 1500" || bad "$IF mtu"
ifconfig "$IF" | grep -q "status: active" && ok "$IF link active" || bad "$IF link not active"
ifconfig "$IF" inet 10.99.0.1 netmask 255.255.255.0 && ok "10.99.0.1/24 on $IF" || bad "assign address"

echo "== 2. ping 10.99.0.2 through the peer"
ping -c3 -t5 10.99.0.2 && ok "ping (ARP + ICMP both directions)" || bad "ping 10.99.0.2"
arp -n 10.99.0.2 | grep -Eq "at 0?2:72:74:77:0?0:0?2 " && ok "ARP entry -> $PEER_MAC" || bad "ARP entry missing"
ping -c1 -t3 -D -s 1472 10.99.0.2 >/dev/null && ok "1500-byte frame, DF set" || bad "full-MTU ping"

echo "== 3. link flap via set_link"
kill -USR1 "$PID"; sleep 1
ifconfig "$IF" | grep -q "status: inactive" && ok "link down -> status inactive" || bad "link down not reflected"
ping -c1 -t2 10.99.0.2 >/dev/null 2>&1 && bad "ping worked with link down" || ok "no traffic while link down"
kill -USR1 "$PID"; sleep 1
ifconfig "$IF" | grep -q "status: active" && ok "link up -> status active" || bad "link up not reflected"
ping -c2 -t5 10.99.0.2 >/dev/null && ok "ping after link up" || bad "ping after link up"

echo "== 4. SIGTERM teardown"
kill -TERM "$PID"; wait "$PID" 2>/dev/null; echo "   example exit status $?"; PID=""
gone "$IF" && gone "$PEER" && ok "SIGTERM destroyed $IF and $PEER" || bad "interfaces left after SIGTERM"
echo "--- example log (last 15 lines)"; tail -15 "$TMP/log"; echo "---"

echo "== 5. Drop teardown"
start --seconds 2 || exit 1
wait "$PID"; RC=$?; PID=""
[ $RC -eq 0 ] && ok "example exited 0" || bad "example exit $RC"
gone "$IF" && gone "$PEER" && ok "Drop destroyed $IF and $PEER" || bad "interfaces left after Drop"

rm -rf "$TMP"
echo
echo "== $PASS passed, $FAIL failed"
[ $FAIL -eq 0 ]

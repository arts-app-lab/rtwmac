#!/bin/bash
# Install (or upgrade) the rtwmac daemon as a LaunchDaemon running as root. Run as yourself:
#   ~/code/rtwmac/scripts/install.sh
# Builds the release binary, then (sudo) copies it to /usr/local/bin/rtwmac, installs
# /Library/LaunchDaemons/com.arts-app-lab.rtwmac.plist, creates
# "/Library/Application Support/rtwmac/config.toml" (kept if it exists) and
# /Library/Logs/rtwmac/, and (re)starts the daemon. Safe to run again.
set -euo pipefail
LABEL=com.arts-app-lab.rtwmac
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${CARGO_TARGET_DIR:-$HOME/.cache/cargo-target}/release/rtwmac"
PLIST_SRC="$ROOT/scripts/launchd/$LABEL.plist"
PLIST="/Library/LaunchDaemons/$LABEL.plist"
CONF_DIR="/Library/Application Support/rtwmac"
LOG_DIR=/Library/Logs/rtwmac
SOCK=/var/run/rtwmac.sock

if [ "$(id -u)" -eq 0 ]; then echo "run as yourself, not with sudo"; exit 2; fi

echo "== build (release)"
(cd "$ROOT" && nice -n 10 cargo build --release -j4 -p rtwmacd 2>&1 | tail -2)
[ -x "$BIN" ] || { echo "build failed: $BIN missing"; exit 1; }

echo "== sudo"
sudo -v

if sudo launchctl print "system/$LABEL" >/dev/null 2>&1; then
  echo "== stopping the running daemon (clean disconnect)"
  sudo launchctl bootout "system/$LABEL" 2>/dev/null || true
  for _ in $(seq 40); do sudo launchctl print "system/$LABEL" >/dev/null 2>&1 || break; sleep 0.5; done
fi

echo "== installing"
sudo install -d -o root -g wheel -m 755 /usr/local/bin "$CONF_DIR"
sudo install -d -o root -g admin -m 755 "$LOG_DIR"
sudo install -o root -g wheel -m 755 "$BIN" /usr/local/bin/rtwmac
echo "  /usr/local/bin/rtwmac"
if sudo test -f "$CONF_DIR/config.toml"; then
  echo "  $CONF_DIR/config.toml (kept)"
else
  sudo tee "$CONF_DIR/config.toml" >/dev/null <<'CONF'
# rtwmac daemon configuration (rewritten by `rtwmac connect --save`, `forget`, `ap start|stop`, `disconnect`).
# Passphrases are in the System keychain (service "rtwmac"), not here.
# mode = station | ap | off

mode = "station"

# [[station.networks]]
# ssid = "Home"
# priority = 10

[ap]
ssid = "rtwmac"
channel = 36
uplink = "en0"
CONF
  sudo chown root:wheel "$CONF_DIR/config.toml"
  sudo chmod 644 "$CONF_DIR/config.toml"
  echo "  $CONF_DIR/config.toml (new)"
fi
sudo install -o root -g wheel -m 644 "$PLIST_SRC" "$PLIST"
echo "  $PLIST"

echo "== starting"
sudo launchctl enable "system/$LABEL"
ok=0
for _ in 1 2 3 4 5; do
  if sudo launchctl bootstrap system "$PLIST" 2>/dev/null; then ok=1; break; fi
  # still unloading from the bootout above
  sudo launchctl print "system/$LABEL" >/dev/null 2>&1 && { ok=1; break; }
  sleep 1
done
[ "$ok" = 1 ] || { echo "launchctl bootstrap failed"; exit 1; }
for _ in $(seq 20); do [ -S "$SOCK" ] && break; sleep 0.5; done
[ -S "$SOCK" ] || { echo "daemon did not come up; see $LOG_DIR/rtwmac.log and $LOG_DIR/launchd.log"; exit 1; }

echo
/usr/local/bin/rtwmac status || true
cat <<'NEXT'

Installed. Next:
  rtwmac connect "SSID" --save     join a network and remember it (passphrase goes to the System keychain)
  rtwmac status / rtwmac scan      state, nearby networks
  rtwmac ap start --qr             run an access point instead (rtwmac ap stop to go back)
  rtwmac log -f                    follow the daemon log
  scripts/uninstall.sh [--purge]   remove it
NEXT

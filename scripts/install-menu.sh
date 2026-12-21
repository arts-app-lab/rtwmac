#!/bin/bash
# Install (or upgrade) the rtwmac menu bar app for the current user. Run as yourself:
#   ~/code/rtwmac/scripts/install-menu.sh
# Builds the release binary, assembles ~/Applications/rtwmac.app (LSUIElement: menu bar
# only), installs the LaunchAgent ~/Library/LaunchAgents/com.arts-app-lab.rtwmac-menu.plist
# (starts it now and at every login) and (re)starts it. No sudo needed. Safe to run again.
# The daemon itself is installed separately (scripts/install.sh).
set -euo pipefail
LABEL=com.arts-app-lab.rtwmac-menu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${CARGO_TARGET_DIR:-$HOME/.cache/cargo-target}/release/rtwmac-menu"
APP="$HOME/Applications/rtwmac.app"
AGENT="$HOME/Library/LaunchAgents/$LABEL.plist"
DOMAIN="gui/$(id -u)"

if [ "$(id -u)" -eq 0 ]; then echo "run as yourself, not with sudo"; exit 2; fi

echo "== build (release)"
(cd "$ROOT" && nice -n 10 cargo build --release -j4 -p rtwmac-menu 2>&1 | tail -2)
[ -x "$BIN" ] || { echo "build failed: $BIN missing"; exit 1; }
VERSION="$(cd "$ROOT" && sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"

echo "== stopping the running menu app"
launchctl bootout "$DOMAIN/$LABEL" 2>/dev/null || true
for _ in $(seq 20); do launchctl print "$DOMAIN/$LABEL" >/dev/null 2>&1 || break; sleep 0.25; done

echo "== bundle $APP"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/rtwmac.app/Contents/MacOS"
install -m 755 "$BIN" "$STAGE/rtwmac.app/Contents/MacOS/rtwmac-menu"
sed "s/__VERSION__/$VERSION/g" "$ROOT/crates/rtwmac-menu/bundle/Info.plist" >"$STAGE/rtwmac.app/Contents/Info.plist"
printf 'APPL????' >"$STAGE/rtwmac.app/Contents/PkgInfo"
plutil -lint -s "$STAGE/rtwmac.app/Contents/Info.plist"
# ad-hoc signature over the whole bundle (the linker only signed the bare binary)
codesign --force --sign - "$STAGE/rtwmac.app" >/dev/null 2>&1 || echo "  (codesign failed; continuing unsigned)"
mkdir -p "$HOME/Applications"
rm -rf "$APP"
mv "$STAGE/rtwmac.app" "$APP"
echo "  $APP ($VERSION)"

echo "== LaunchAgent $AGENT"
mkdir -p "$HOME/Library/LaunchAgents" "$HOME/Library/Logs"
sed "s|__HOME__|$HOME|g" "$ROOT/scripts/launchd/$LABEL.plist" >"$AGENT.tmp"
plutil -lint -s "$AGENT.tmp"
mv "$AGENT.tmp" "$AGENT"
chmod 644 "$AGENT"

echo "== starting"
launchctl enable "$DOMAIN/$LABEL"
ok=0
for _ in 1 2 3 4 5; do
  if launchctl bootstrap "$DOMAIN" "$AGENT" 2>/dev/null; then ok=1; break; fi
  launchctl print "$DOMAIN/$LABEL" >/dev/null 2>&1 && { ok=1; break; }
  sleep 1
done
[ "$ok" = 1 ] || { echo "launchctl bootstrap failed (see ~/Library/Logs/rtwmac-menu.log)"; exit 1; }

cat <<'NEXT'

Installed: the rtwmac Wi-Fi icon is in the menu bar and starts at every login.
  Quit from its menu stops it until the next login (or run this script again).
  Log: ~/Library/Logs/rtwmac-menu.log
  Remove: scripts/uninstall-menu.sh
NEXT

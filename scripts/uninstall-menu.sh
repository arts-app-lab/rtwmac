#!/bin/bash
# Remove the rtwmac menu bar app for the current user. Run as yourself:
#   ~/code/rtwmac/scripts/uninstall-menu.sh
# Stops it, removes the LaunchAgent, ~/Applications/rtwmac.app and its log. The daemon is
# not touched (scripts/uninstall.sh removes that).
set -uo pipefail
LABEL=com.arts-app-lab.rtwmac-menu
AGENT="$HOME/Library/LaunchAgents/$LABEL.plist"
DOMAIN="gui/$(id -u)"

if [ "$(id -u)" -eq 0 ]; then echo "run as yourself, not with sudo"; exit 2; fi

if launchctl print "$DOMAIN/$LABEL" >/dev/null 2>&1; then
  echo "== stopping the menu app"
  launchctl bootout "$DOMAIN/$LABEL" 2>/dev/null || true
fi
rm -f "$AGENT" && echo "  removed $AGENT"
rm -rf "$HOME/Applications/rtwmac.app" && echo "  removed $HOME/Applications/rtwmac.app"
rm -f "$HOME/Library/Logs/rtwmac-menu.log"
echo "done"

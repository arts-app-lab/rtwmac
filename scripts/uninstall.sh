#!/bin/bash
# Remove the rtwmac daemon. Run as yourself:
#   ~/code/rtwmac/scripts/uninstall.sh [--purge]
# Stops it (clean disconnect / AP teardown), removes the LaunchDaemon plist, the binary and
# the socket. Keeps the configuration, logs, the System keychain passphrases and the
# "rtwmac Wi-Fi" network service (shows "Not Connected") unless --purge is given.
set -uo pipefail
LABEL=com.arts-app-lab.rtwmac
PLIST="/Library/LaunchDaemons/$LABEL.plist"
CONF_DIR="/Library/Application Support/rtwmac"
LOG_DIR=/Library/Logs/rtwmac
KC=/Library/Keychains/System.keychain
PURGE=0
case "${1:-}" in
  --purge) PURGE=1 ;;
  "") ;;
  *) echo "usage: $0 [--purge]"; exit 2 ;;
esac

if [ "$(id -u)" -eq 0 ]; then echo "run as yourself, not with sudo"; exit 2; fi
sudo -v || exit 1

if sudo launchctl print "system/$LABEL" >/dev/null 2>&1; then
  echo "== stopping the daemon"
  sudo launchctl bootout "system/$LABEL" 2>/dev/null || true
  for _ in $(seq 40); do sudo launchctl print "system/$LABEL" >/dev/null 2>&1 || break; sleep 0.5; done
fi
sudo rm -f "$PLIST" /var/run/rtwmac.sock && echo "  removed $PLIST"

if [ "$PURGE" = 1 ]; then
  echo "== purge"
  if [ -x /usr/local/bin/rtwmac ]; then
    sudo /usr/local/bin/rtwmac remove-service || echo "  (could not remove the network service)"
  fi
  n=0
  while sudo security delete-generic-password -s rtwmac "$KC" >/dev/null 2>&1; do n=$((n+1)); done
  echo "  removed $n keychain item(s) (service rtwmac)"
  sudo rm -rf "$CONF_DIR" "$LOG_DIR" && echo "  removed $CONF_DIR and $LOG_DIR"
fi
sudo rm -f /usr/local/bin/rtwmac && echo "  removed /usr/local/bin/rtwmac"

if [ "$PURGE" = 0 ]; then
  echo "kept: $CONF_DIR, $LOG_DIR, keychain items (service rtwmac), the network service (--purge removes them)"
fi
echo "== uninstalled"

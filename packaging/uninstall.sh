#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Error: uninstall.sh must be run as root." >&2
  exit 1
fi

PURGE=0
if [[ "${1:-}" == "--purge" ]]; then
  PURGE=1
fi

systemctl disable --now stopparsers.service >/dev/null 2>&1 || true
systemctl disable --now stopparsers-restore.service >/dev/null 2>&1 || true

if command -v nft >/dev/null 2>&1; then
  if nft list table inet stopparsers >/dev/null 2>&1; then
    nft delete table inet stopparsers
  fi
fi

rm -f /etc/systemd/system/stopparsers.service /etc/systemd/system/stopparsers-restore.service
systemctl daemon-reload || true

rm -f /usr/local/bin/stopparsers
rm -rf /opt/stopparsers

if [[ "${PURGE}" -eq 1 ]]; then
  rm -rf /var/lib/stopparsers /etc/stopparsers
  if id -u stopparsers >/dev/null 2>&1; then
    userdel stopparsers || true
  fi
  echo "stopparsers removed completely (--purge)."
else
  echo "stopparsers uninstalled. Config (/etc/stopparsers) and state (/var/lib/stopparsers) were kept."
  echo "Run with --purge to remove configuration, state, and the stopparsers user."
fi

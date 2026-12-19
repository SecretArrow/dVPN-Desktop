#!/bin/sh
# postremove: keep user configuration and state by default (safe default).
# Full cleanup (config, state, wallet keys) is opt-in and DESTRUCTIVE:
#   sudo rm -rf /etc/dvpn /var/lib/dvpn /var/log/dvpn
set -e
systemctl daemon-reload >/dev/null 2>&1 || true
if [ "$1" = "purge" ] || [ "$1" = "0" ]; then
    echo "note: /etc/dvpn and /var/lib/dvpn were kept (may contain wallet keys)."
    echo "      remove them manually if you really want a full wipe."
fi
exit 0

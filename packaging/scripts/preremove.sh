#!/bin/sh
# preremove: stop services cleanly before files are removed.
set -e
systemctl stop dvpn-core.service dvpn-monitor.service dvpn-api.service >/dev/null 2>&1 || true
exit 0

#!/bin/sh
# Portable installer for the Decentralized VPN Linux core.
# Usage: sudo ./install.sh [--prefix /usr]
set -e
[ "$(id -u)" = "0" ] || { echo "run as root (sudo)"; exit 1; }

PREFIX="${3:-/usr}"
[ "$1" = "--prefix" ] && PREFIX="$2"
cd "$(dirname "$0")"

install -D -m 0755 dvpn-core "$PREFIX/bin/dvpn-core"
install -D -m 0755 dvpnctl   "$PREFIX/bin/dvpnctl"

UNIT_DIR=/lib/systemd/system
[ -d /usr/lib/systemd/system ] && [ ! -d /lib/systemd/system ] && UNIT_DIR=/usr/lib/systemd/system
for u in systemd/*.service; do
    install -D -m 0644 "$u" "$UNIT_DIR/$(basename "$u")"
done

install -d -m 0750 /etc/dvpn
[ -f /etc/dvpn/config.toml ] || install -m 0600 config.toml /etc/dvpn/config.toml

if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload
    systemctl enable dvpn-core.service
    systemctl start dvpn-core.service || echo "warning: could not start dvpn-core now; check: journalctl -u dvpn-core"
fi
echo "installed: $PREFIX/bin/dvpn-core, $PREFIX/bin/dvpnctl (+ systemd units)"

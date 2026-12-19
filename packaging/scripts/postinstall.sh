#!/bin/sh
# postinstall: register services, create runtime state.
set -e

# dedicated unprivileged user for the API listener (created if missing)
if ! getent group dvpn >/dev/null 2>&1; then
    groupadd --system dvpn 2>/dev/null || true
fi
if ! getent passwd dvpn >/dev/null 2>&1; then
    useradd --system --gid dvpn --no-create-home --shell /usr/sbin/nologin dvpn 2>/dev/null || true
fi

install -d -m 0750 -o root -g dvpn /var/lib/dvpn /var/log/dvpn 2>/dev/null || true

systemctl daemon-reload >/dev/null 2>&1 || true
systemctl enable dvpn-core.service >/dev/null 2>&1 || true
# start only when a sane runtime exists (container installs may skip start)
if [ -d /run/systemd/system ]; then
    systemctl start dvpn-core.service >/dev/null 2>&1 || true
fi

echo "dvpn installed. Enable/inspect with: systemctl status dvpn-core; dvpnctl version"

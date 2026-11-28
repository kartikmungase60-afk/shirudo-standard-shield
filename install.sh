#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

SUDO=""
if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
  SUDO="sudo"
fi

if [ "${SKIP_DEPS:-0}" != "1" ]; then
  bash "$SCRIPT_DIR/install-deps.sh"
fi

$SUDO mkdir -p /opt/avelix-shield /etc/avelix-shield /var/lib/avelix
if [ "$SCRIPT_DIR" != "/opt/avelix-shield" ]; then
  $SUDO cp -r "$SCRIPT_DIR/." /opt/avelix-shield/
fi

if [ -f /opt/avelix-shield/avelix-shield-agent.py ]; then
  $SUDO cp /opt/avelix-shield/avelix-shield-agent.py /usr/local/bin/avelix-shield-agent
  $SUDO chmod 755 /usr/local/bin/avelix-shield-agent
fi

IFACE="$(ip route show default | awk '/default/ {print $5; exit}')"
IFACE="${IFACE:-eth0}"

if [ -f /opt/avelix-shield/xdp_ddos.bpf.c ] && command -v clang >/dev/null 2>&1; then
  (cd /opt/avelix-shield && $SUDO make)
fi

if ! ip link show dev "$IFACE" 2>/dev/null | grep -q "xdp"; then
  if [ -f /opt/avelix-shield/xdp_ddos.bpf.o ]; then
    if command -v bpftool >/dev/null 2>&1 || [ -x /usr/local/sbin/bpftool ] || [ -x /usr/sbin/bpftool ]; then
      # Clear any stale pinned directory before fresh loadall; seed allowed_ports + allow_v4 BEFORE attaching XDP
      $SUDO rm -rf /sys/fs/bpf/shirudo
      (cd /opt/avelix-shield && $SUDO make attach || true)
    fi
  fi
elif [ -d /sys/fs/bpf/shirudo ] && [ -f /opt/avelix-shield/seed-bpf-maps.py ]; then
  $SUDO python3 /opt/avelix-shield/seed-bpf-maps.py || true
fi

echo "[Shirudo Install] Setup completed for /opt/avelix-shield (iface=${IFACE})."

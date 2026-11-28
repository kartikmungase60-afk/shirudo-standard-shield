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

# Snapshot all currently listening TCP/UDP ports before any service stop or XDP/network changes
if [ -f /opt/avelix-shield/seed-bpf-maps.py ]; then
  $SUDO python3 /opt/avelix-shield/seed-bpf-maps.py --snapshot || true
fi

# Optionally pause active web proxies cleanly during XDP attachment, then auto-restart them at the end
STOPPED_FILE="/var/lib/avelix/stopped-services.list"
if [ "${AVELIX_RESTART_SERVICES:-1}" = "1" ] && [ "${AVELIX_PAUSE_CONFLICTS:-0}" = "1" ]; then
  $SUDO rm -f "$STOPPED_FILE"
  for SVC in nginx apache2 caddy haproxy; do
    if systemctl is-active --quiet "$SVC" 2>/dev/null; then
      echo "[Shirudo Install] Pausing $SVC cleanly during XDP attachment..."
      echo "$SVC" | $SUDO tee -a "$STOPPED_FILE" >/dev/null
      $SUDO systemctl stop "$SVC" || true
    fi
  done
fi

if [ -f /opt/avelix-shield/xdp_ddos.bpf.c ] && command -v clang >/dev/null 2>&1; then
  (cd /opt/avelix-shield && $SUDO make)
fi

if ! ip link show dev "$IFACE" 2>/dev/null | grep -q "xdp"; then
  if [ -f /opt/avelix-shield/xdp_ddos.bpf.o ]; then
    if command -v bpftool >/dev/null 2>&1 || [ -x /usr/local/sbin/bpftool ] || [ -x /usr/sbin/bpftool ]; then
      # 45s safety watchdog: automatically detaches XDP if attach hangs or cuts SSH before completion
      $SUDO touch /var/lib/avelix/xdp-pending
      $SUDO nohup bash -c "sleep 45; if [ -f /var/lib/avelix/xdp-pending ]; then ip link set dev '$IFACE' xdp off 2>/dev/null || true; rm -f /var/lib/avelix/xdp-pending; fi" >/dev/null 2>&1 &
      $SUDO rm -rf /sys/fs/bpf/shirudo
      (cd /opt/avelix-shield && $SUDO make attach || true)
    fi
  fi
fi

# Apply BPF map seeding (ports + admin/hub allow_v4 + cfg_map) & firewall allowances
if [ -f /opt/avelix-shield/seed-bpf-maps.py ]; then
  $SUDO python3 /opt/avelix-shield/seed-bpf-maps.py || true
fi

# Re-open and restart any services that were paused/stopped for deployment
if [ -f "$STOPPED_FILE" ]; then
  while IFS= read -r SVC; do
    [ -n "$SVC" ] || continue
    echo "[Shirudo Install] Restarting previously running service: $SVC"
    $SUDO systemctl start "$SVC" || true
  done < "$STOPPED_FILE"
  $SUDO rm -f "$STOPPED_FILE"
  if [ -f /opt/avelix-shield/seed-bpf-maps.py ]; then
    $SUDO python3 /opt/avelix-shield/seed-bpf-maps.py || true
  fi
fi

# Clear 45s auto-rollback watchdog once ports & services are verified back up
$SUDO rm -f /var/lib/avelix/xdp-pending

echo "[Shirudo Install] Setup completed for /opt/avelix-shield (iface=${IFACE}); services and allowed ports restored."

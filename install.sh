#!/usr/bin/env bash
set -euo pipefail

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

SUDO=""
if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
  SUDO="sudo"
fi

STOPPED_FILE="/var/lib/avelix/stopped-services.list"
INSTALL_OWNED_STOPPED=0
XDP_WATCHDOG_ARMED=0
INSTALL_COMPLETE=0

cleanup_install() {
  local exit_code=$?
  if [ "$exit_code" -ne 0 ] || [ "$INSTALL_COMPLETE" -ne 1 ]; then
    if [ "$XDP_WATCHDOG_ARMED" -eq 1 ]; then
      if [ -n "${IFACE:-}" ]; then
        $SUDO ip link set dev "$IFACE" xdp off 2>/dev/null || true
      fi
      $SUDO rm -f /var/lib/avelix/xdp-pending 2>/dev/null || true
    fi
    if [ "$INSTALL_OWNED_STOPPED" -eq 1 ] && [ -f "$STOPPED_FILE" ]; then
      while IFS= read -r SVC; do
        [ -n "$SVC" ] || continue
        echo "[install][Cleanup] Restarting paused service after failure: $SVC" >&2
        $SUDO systemctl start "$SVC" || true
      done < "$STOPPED_FILE"
      $SUDO rm -f "$STOPPED_FILE" || true
    fi
  fi
}
trap cleanup_install EXIT

if [ "${SKIP_DEPS:-0}" != "1" ]; then
  if [ ! -f "$SCRIPT_DIR/install-deps.sh" ]; then
    echo "[install][ERROR] Missing $SCRIPT_DIR/install-deps.sh; cannot verify or install dependencies." >&2
    exit 1
  fi
  $SUDO bash "$SCRIPT_DIR/install-deps.sh"
fi

# Strict pre-build verification (even when SKIP_DEPS=1)
MISSING_BUILD_TOOLS=()
for BIN in make clang ip tc python3; do
  if ! command -v "$BIN" >/dev/null 2>&1; then
    MISSING_BUILD_TOOLS+=("$BIN")
  fi
done
BPFTOOL_BIN=""
for _cand in /usr/local/sbin/bpftool "$(command -v bpftool 2>/dev/null || true)" /usr/sbin/bpftool /sbin/bpftool /usr/lib/linux-tools/*/bpftool /usr/lib/linux-tools-*/bpftool; do
  if [ -n "$_cand" ] && [ -x "$_cand" ] && { "$_cand" version >/dev/null 2>&1 || "$_cand" --version >/dev/null 2>&1; }; then
    BPFTOOL_BIN="$_cand"
    break
  fi
done
if [ -z "$BPFTOOL_BIN" ]; then
  MISSING_BUILD_TOOLS+=("bpftool")
fi
if ! mountpoint -q /sys/fs/bpf 2>/dev/null; then
  $SUDO mkdir -p /sys/fs/bpf
  $SUDO mount -t bpf bpf /sys/fs/bpf 2>/dev/null || true
fi
if [ ! -f /usr/include/bpf/bpf_helpers.h ] || { [ ! -f /usr/include/linux/bpf.h ] && [ ! -f "/usr/include/$(uname -m)-linux-gnu/linux/bpf.h" ]; }; then
  MISSING_BUILD_TOOLS+=("ebpf-headers")
fi
if [ "${#MISSING_BUILD_TOOLS[@]}" -gt 0 ]; then
  echo "[install][ERROR] Cannot build Shirudo eBPF/XDP shield; missing required tools/headers: ${MISSING_BUILD_TOOLS[*]}" >&2
  echo "[install][ERROR] Run install-deps.sh first and resolve any package errors." >&2
  exit 1
fi

$SUDO mkdir -p /opt/avelix-shield /etc/avelix-shield /var/lib/avelix
if [ "$SCRIPT_DIR" != "/opt/avelix-shield" ]; then
  $SUDO cp -r "$SCRIPT_DIR/." /opt/avelix-shield/
  cd /opt/avelix-shield
fi

IFACE="$(ip route show default | awk '/default/ {print $5; exit}')"
IFACE="${IFACE:-eth0}"

if [ -f /opt/avelix-shield/seed-bpf-maps.py ]; then
  $SUDO python3 /opt/avelix-shield/seed-bpf-maps.py --snapshot || true
fi

if [ "${AVELIX_RESTART_SERVICES:-1}" = "1" ] && [ "${AVELIX_PAUSE_CONFLICTS:-0}" = "1" ]; then
  $SUDO rm -f "$STOPPED_FILE"
  INSTALL_OWNED_STOPPED=1
  for SVC in nginx apache2 caddy haproxy traefik; do
    if systemctl is-active --quiet "$SVC" 2>/dev/null; then
      echo "[install] Pausing $SVC during XDP setup..."
      if $SUDO systemctl stop "$SVC" 2>/dev/null && ! systemctl is-active --quiet "$SVC" 2>/dev/null; then
        echo "$SVC" | $SUDO tee -a "$STOPPED_FILE" >/dev/null
      fi
    fi
  done
fi

echo "[install] Building Shirudo eBPF/XDP kernel shield in $(pwd)..."
$SUDO make clean >/dev/null 2>&1 || true
if ! $SUDO make; then
  echo "[install][ERROR] eBPF/XDP compilation failed (make exited with error)." >&2
  exit 1
fi

if [ ! -f /opt/avelix-shield/xdp_ddos.bpf.o ]; then
  echo "[install][ERROR] Expected compiled object /opt/avelix-shield/xdp_ddos.bpf.o was not produced." >&2
  exit 1
fi

if [ -f /etc/avelix-shield/.env ]; then
  set -a
  # shellcheck disable=SC1091
  . /etc/avelix-shield/.env
  set +a
fi

echo "[install] Attaching XDP and TC hooks on ${IFACE}..."
$SUDO touch /var/lib/avelix/xdp-pending
XDP_WATCHDOG_ARMED=1
$SUDO nohup bash -c "sleep 45; if [ -f /var/lib/avelix/xdp-pending ]; then ip link set dev '$IFACE' xdp off 2>/dev/null || true; rm -f /var/lib/avelix/xdp-pending; fi" </dev/null >/dev/null 2>&1 &

if ! $SUDO make IFACE="$IFACE" BPFTOOL="$BPFTOOL_BIN" attach; then
  echo "[install][ERROR] Failed to load/attach XDP and TC hooks on ${IFACE}." >&2
  exit 1
fi

if [ -f /opt/avelix-shield/seed-bpf-maps.py ]; then
  echo "[install] Seeding BPF maps..."
  $SUDO env AVELIX_SHIELD_TYPE="${AVELIX_SHIELD_TYPE:-API}" AVELIX_TARGET_PORT="${AVELIX_TARGET_PORT:-443}" python3 /opt/avelix-shield/seed-bpf-maps.py
fi

if [ -f /etc/avelix-shield/.env ] && [ -f /opt/avelix-shield/avelix-shield-agent.py ]; then
  $SUDO cp /opt/avelix-shield/avelix-shield-agent.py /usr/local/bin/avelix-shield-agent
  $SUDO chmod 755 /usr/local/bin/avelix-shield-agent
  if systemctl is-active --quiet avelix-shield-agent; then
    $SUDO systemctl restart avelix-shield-agent
  fi
fi

if [ "$INSTALL_OWNED_STOPPED" -eq 1 ] && [ -f "$STOPPED_FILE" ]; then
  while IFS= read -r SVC; do
    [ -n "$SVC" ] || continue
    echo "[install] Restarting paused service: $SVC"
    $SUDO systemctl start "$SVC" || true
  done < "$STOPPED_FILE"
  $SUDO rm -f "$STOPPED_FILE"
fi

$SUDO rm -f /var/lib/avelix/xdp-pending
XDP_WATCHDOG_ARMED=0
INSTALL_COMPLETE=1

echo "[install] Shirudo shield bootstrap finished."

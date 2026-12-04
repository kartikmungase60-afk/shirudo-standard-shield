#!/usr/bin/env bash
set -euo pipefail

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

SUDO=""
if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
  SUDO="sudo"
fi

if [ "$(id -u)" -ne 0 ]; then
  exec sudo bash "$SCRIPT_DIR/install.sh" "$@"
fi
mkdir -p /var/lib/avelix
exec 9>/var/lib/avelix/installation.lock
flock -x 9

STOPPED_FILE="/var/lib/avelix/stopped-services.list"
INSTALL_OWNED_STOPPED=0
INSTALL_COMPLETE=0

cleanup_install() {
  local exit_code=$?
  if [ "$exit_code" -ne 0 ] || [ "$INSTALL_COMPLETE" -ne 1 ]; then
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

install -d -m 0755 -o root -g root /opt/avelix-shield
mkdir -p /etc/avelix-shield /var/lib/avelix
IFACE="$(ip route show default | awk '/default/ {print $5; exit}')"
IFACE="${IFACE:-eth0}"

python3 "$SCRIPT_DIR/seed-bpf-maps.py" --snapshot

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

if [ -f /etc/avelix-shield/.env ]; then
  set -a
  # shellcheck disable=SC1091
  . /etc/avelix-shield/.env
  set +a
fi

echo "[install] Attaching XDP and TC hooks on ${IFACE}..."
AVELIX_RELEASE_LOCKED=1 BPFTOOL="$BPFTOOL_BIN" python3 "$SCRIPT_DIR/activate-shield.py" install "$IFACE"

if [ "$SCRIPT_DIR" != "/opt/avelix-shield" ]; then
  for file in Makefile activate-shield.py avelix-shield-agent.py install-deps.sh install.sh seed-bpf-maps.py xdp_ddos.bpf.c xdp_ddos.bpf.o xdp_ddos.h dependencies.json requirements.txt README.md; do
    case "$file" in *.sh|*.py) mode=755 ;; *) mode=644 ;; esac
    next=$(mktemp /opt/avelix-shield/.publish-XXXXXX)
    install -m "$mode" "$SCRIPT_DIR/$file" "$next"
    mv -fT "$next" "/opt/avelix-shield/$file"
  done
fi
python3 /opt/avelix-shield/seed-bpf-maps.py --host-only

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

INSTALL_COMPLETE=1

echo "[install] Shirudo shield bootstrap finished."

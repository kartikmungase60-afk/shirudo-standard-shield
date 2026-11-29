#!/usr/bin/env bash
set -euo pipefail

SUDO=""
if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
  SUDO="sudo"
fi

INSTALL_GO="${INSTALL_GO:-0}"

log() {
  echo "[Shirudo Deps] $*"
}

need_install=0
for BIN in curl jq git python3 clang make ip tc sqlite3; do
  if ! command -v "$BIN" >/dev/null 2>&1; then
    need_install=1
    log "Missing binary detected: $BIN"
  fi
done

if ! command -v bpftool >/dev/null 2>&1 && [ ! -x /usr/local/sbin/bpftool ]; then
  need_install=1
  log "Missing binary detected: bpftool"
fi

if [ "$need_install" -eq 1 ]; then
  if command -v apt-get >/dev/null 2>&1; then
    log "Installing dependencies via apt-get (Debian/Ubuntu)..."
    export DEBIAN_FRONTEND=noninteractive
    $SUDO apt-get update -qq
    $SUDO apt-get install -y -qq \
      curl jq git python3 python3-pip \
      clang llvm libbpf-dev linux-libc-dev build-essential make pkg-config \
      iproute2 ethtool sqlite3 iptables ca-certificates
    KREL="$(uname -r)"
    $SUDO apt-get install -y -qq "linux-tools-${KREL}" "linux-headers-${KREL}" 2>/dev/null || \
      $SUDO apt-get install -y -qq bpftool 2>/dev/null || \
      $SUDO apt-get install -y -qq linux-tools-common linux-tools-generic linux-headers-generic 2>/dev/null || true
    if [ "$INSTALL_GO" = "1" ]; then
      $SUDO apt-get install -y -qq golang-go || true
    fi
  elif command -v dnf >/dev/null 2>&1; then
    log "Installing dependencies via dnf (RHEL/Rocky/Fedora)..."
    $SUDO dnf install -y -q \
      curl jq git python3 python3-pip \
      clang llvm libbpf-devel bpftool make gcc \
      iproute iproute-tc ethtool sqlite iptables ca-certificates
    if [ "$INSTALL_GO" = "1" ]; then
      $SUDO dnf install -y -q golang || true
    fi
  elif command -v yum >/dev/null 2>&1; then
    log "Installing dependencies via yum..."
    $SUDO yum install -y -q \
      curl jq git python3 python3-pip \
      clang llvm libbpf-devel bpftool make gcc \
      iproute iproute-tc ethtool sqlite iptables ca-certificates
  elif command -v apk >/dev/null 2>&1; then
    log "Installing dependencies via apk (Alpine)..."
    $SUDO apk add --no-cache \
      bash curl jq git python3 py3-pip \
      clang llvm libbpf-dev bpftool build-base \
      iproute2 ethtool sqlite iptables ca-certificates
    if [ "$INSTALL_GO" = "1" ]; then
      $SUDO apk add --no-cache go || true
    fi
  else
    log "[WARN] Unsupported package manager; verify required tools manually."
  fi
else
  log "All required system & eBPF dependencies are already installed."
fi

# Ensure bpffs is mounted for pinned XDP/TC maps
if ! mountpoint -q /sys/fs/bpf 2>/dev/null; then
  $SUDO mkdir -p /sys/fs/bpf
  $SUDO mount -t bpf bpffs /sys/fs/bpf 2>/dev/null || true
fi
$SUDO mkdir -p /etc/avelix-shield /var/lib/avelix /opt/avelix-shield

python3 - <<'PY'
import json, shutil
bins = ["curl", "jq", "git", "python3", "clang", "make", "bpftool", "ip", "tc", "sqlite3"]
present = {b: (shutil.which(b) or "") for b in bins}
if not present["bpftool"] and shutil.which("bpftool", path="/usr/local/sbin:/usr/sbin:/sbin"):
    present["bpftool"] = shutil.which("bpftool", path="/usr/local/sbin:/usr/sbin:/sbin")
missing = [k for k, v in present.items() if not v]
print("AVELIX_DEPS_STATUS:" + json.dumps({"ok": len(missing) == 0, "present": present, "missing": missing}))
PY

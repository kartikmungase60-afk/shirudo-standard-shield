#!/usr/bin/env bash
set -euo pipefail

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"

SUDO=""
if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
  SUDO="sudo"
fi

INSTALL_GO="${INSTALL_GO:-0}"

log() {
  echo "[install-deps] $*"
}

err() {
  echo "[install-deps][ERROR] $*" >&2
}

bpftool_candidate_works() {
  local cand="$1"
  [ -n "$cand" ] && [ -x "$cand" ] && { "$cand" version >/dev/null 2>&1 || "$cand" --version >/dev/null 2>&1; }
}

find_bpftool() {
  local cand=""
  for cand in /usr/local/sbin/bpftool "$(command -v bpftool 2>/dev/null || true)" /usr/sbin/bpftool /sbin/bpftool /usr/lib/linux-tools/*/bpftool /usr/lib/linux-tools-*/bpftool; do
    if bpftool_candidate_works "$cand"; then
      echo "$cand"
      return 0
    fi
  done
  return 1
}

verify_bpftool_works() {
  [ -n "$(find_bpftool || true)" ]
}

verify_llvm_works() {
  command -v llc >/dev/null 2>&1 || command -v llvm-objdump >/dev/null 2>&1 || command -v llvm-strip >/dev/null 2>&1
}

verify_bpf_headers() {
  local arch_inc="/usr/include/$(uname -m)-linux-gnu"
  [ -f /usr/include/bpf/bpf_helpers.h ] || return 1
  [ -f /usr/include/bpf/bpf_endian.h ] || return 1
  [ -f /usr/include/linux/bpf.h ] || [ -f "${arch_inc}/linux/bpf.h" ] || return 1
  [ -f /usr/include/linux/if_ether.h ] || [ -f "${arch_inc}/linux/if_ether.h" ] || return 1
  [ -f /usr/include/linux/pkt_cls.h ] || [ -f "${arch_inc}/linux/pkt_cls.h" ] || return 1
  [ -f /usr/include/asm/types.h ] || [ -f "${arch_inc}/asm/types.h" ] || return 1
  return 0
}

verify_bpf_compile() {
  local multiarch_flag=""
  if [ -d "/usr/include/$(uname -m)-linux-gnu" ]; then
    multiarch_flag="-I/usr/include/$(uname -m)-linux-gnu"
  fi
  # shellcheck disable=SC2086
  clang -O2 -target bpf ${multiarch_flag} -x c - -c -o /dev/null >/dev/null 2>&1 <<'BPFPROBE'
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
int _probe(struct xdp_md *ctx) { return ctx ? XDP_PASS : XDP_PASS; }
BPFPROBE
}

collect_missing_deps() {
  MISSING_DEPS=()
  local bin
  for bin in curl jq git python3 clang make gcc ip tc sqlite3; do
    if ! command -v "$bin" >/dev/null 2>&1; then
      MISSING_DEPS+=("$bin")
    fi
  done
  if ! verify_llvm_works; then
    MISSING_DEPS+=("llvm(llc/llvm-strip)")
  fi
  if ! verify_bpftool_works; then
    MISSING_DEPS+=("bpftool")
  fi
  if ! verify_bpf_headers; then
    MISSING_DEPS+=("ebpf-headers(libbpf-dev/linux-libc-dev)")
  elif command -v clang >/dev/null 2>&1 && ! verify_bpf_compile; then
    MISSING_DEPS+=("clang-bpf-compile-probe")
  fi
}

list_active_apt_procs() {
  local pid comm cmd
  for pid in /proc/[0-9]*; do
    [ -r "$pid/comm" ] || continue
    comm="$(cat "$pid/comm" 2>/dev/null || true)"
    case "$comm" in
      apt|apt-get|aptitude|dpkg)
        echo "${pid#/proc/}:$comm"
        ;;
      unattended-upgr)
        cmd="$(tr '\0' ' ' < "$pid/cmdline" 2>/dev/null || true)"
        case "$cmd" in
          *unattended-upgrade-shutdown*) ;;
          *) echo "${pid#/proc/}:unattended-upgrade" ;;
        esac
        ;;
    esac
  done
}

wait_for_apt_locks() {
  local waited=0
  local max_wait=120
  while true; do
    local procs lock_busy=""
    procs="$(list_active_apt_procs || true)"
    if [ -z "$procs" ] && command -v flock >/dev/null 2>&1; then
      local lockfile
      for lockfile in /var/lib/dpkg/lock-frontend /var/lib/dpkg/lock /var/lib/apt/lists/lock /var/cache/apt/archives/lock; do
        if [ -e "$lockfile" ] && ! $SUDO flock -n "$lockfile" true 2>/dev/null; then
          lock_busy="$lockfile"
          break
        fi
      done
    fi
    if [ -z "$procs" ] && [ -z "$lock_busy" ]; then
      break
    fi
    if [ "$waited" -ge "$max_wait" ]; then
      if [ -n "$procs" ]; then
        err "Package manager is locked by active process(es): $(echo "$procs" | tr '\n' ' ')."
      else
        err "Lock file $lock_busy is held by another process (inspect with: sudo fuser -v $lock_busy)."
      fi
      err "Wait for background package operations to finish and re-run."
      return 1
    fi
    if [ $((waited % 10)) -eq 0 ]; then
      log "Waiting for active apt/dpkg lock to clear (${waited}s/${max_wait}s)..."
    fi
    sleep 2
    waited=$((waited + 2))
  done
  return 0
}

apt_needs_repair() {
  if [ -n "$($SUDO dpkg --audit </dev/null 2>/dev/null || true)" ]; then
    return 0
  fi
  local f
  for f in /var/lib/dpkg/updates/[0-9]*; do
    [ -e "$f" ] && return 0
  done
  return 1
}

heal_apt_state() {
  export DEBIAN_FRONTEND=noninteractive
  export NEEDRESTART_MODE=a
  export NEEDRESTART_SUSPEND=1

  wait_for_apt_locks || return 1

  log "Checking and healing dpkg/apt state (non-interactive)..."
  local -a dpkg_opts=(-o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold")

  if ! $SUDO env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a NEEDRESTART_SUSPEND=1 \
    dpkg --configure -a --force-confdef --force-confold </dev/null; then
    log "dpkg --configure -a reported issues; running apt-get install -f to resolve..."
  fi

  if ! $SUDO env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a NEEDRESTART_SUSPEND=1 \
    apt-get install -f -y -qq "${dpkg_opts[@]}" </dev/null; then
    err "apt-get install -f failed while repairing package manager state."
    return 1
  fi

  if ! $SUDO env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a NEEDRESTART_SUSPEND=1 \
    dpkg --configure -a --force-confdef --force-confold </dev/null; then
    err "dpkg --configure -a still failing after apt-get install -f."
    return 1
  fi

  local audit_out
  audit_out="$($SUDO dpkg --audit </dev/null 2>/dev/null || true)"
  if [ -n "$audit_out" ]; then
    err "dpkg --audit still reports broken or unconfigured packages:"
    echo "$audit_out" >&2
    return 1
  fi
  return 0
}

apt_pkg_exists() {
  local cand=""
  cand="$(apt-cache policy "$1" </dev/null 2>/dev/null | awk '/Candidate:/ {print $2; exit}')"
  [ -n "$cand" ] && [ "$cand" != "(none)" ]
}

log "Verifying eBPF/XDP build and runtime dependencies..."

if command -v apt-get >/dev/null 2>&1 && apt_needs_repair; then
  heal_apt_state
fi

MISSING_DEPS=()
collect_missing_deps

if [ "${#MISSING_DEPS[@]}" -gt 0 ]; then
  log "Missing or incomplete dependencies detected: ${MISSING_DEPS[*]}"
  $SUDO mkdir -p /var/lib/avelix
  PKG_MANIFEST="/var/lib/avelix/installed-packages.list"
  if command -v apt-get >/dev/null 2>&1; then
    heal_apt_state
    for PKG in clang llvm libbpf-dev linux-libc-dev bpftool; do
      if ! dpkg -s "$PKG" >/dev/null 2>&1; then
        echo "$PKG" | $SUDO tee -a "$PKG_MANIFEST" >/dev/null
      fi
    done

    log "Updating apt package index and installing dependencies (Debian/Ubuntu)..."
    local_dpkg_opts=(-o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold")
    if ! $SUDO env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a NEEDRESTART_SUSPEND=1 \
      apt-get update -qq </dev/null; then
      log "Initial apt-get update failed; cleaning partial lists and retrying..."
      $SUDO apt-get clean </dev/null || true
      $SUDO rm -rf /var/lib/apt/lists/partial/* || true
      if ! $SUDO env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a NEEDRESTART_SUSPEND=1 \
        apt-get update -qq </dev/null; then
        err "apt-get update failed. Check network connectivity, DNS, and /etc/apt/sources.list*."
        exit 1
      fi
    fi

    if ! $SUDO env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a NEEDRESTART_SUSPEND=1 \
      apt-get install -y -qq "${local_dpkg_opts[@]}" \
        curl jq git python3 python3-pip clang llvm libbpf-dev linux-libc-dev \
        build-essential make gcc pkg-config iproute2 ethtool sqlite3 iptables ca-certificates </dev/null; then
      err "apt-get install failed for core eBPF/XDP build and runtime packages."
      exit 1
    fi

    KREL="$(uname -r)"
    if apt_pkg_exists "linux-headers-${KREL}"; then
      $SUDO env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a NEEDRESTART_SUSPEND=1 \
        apt-get install -y -qq "${local_dpkg_opts[@]}" "linux-headers-${KREL}" </dev/null || true
    elif apt_pkg_exists "linux-headers-generic"; then
      $SUDO env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a NEEDRESTART_SUSPEND=1 \
        apt-get install -y -qq "${local_dpkg_opts[@]}" linux-headers-generic </dev/null || true
    elif command -v dpkg >/dev/null 2>&1 && apt_pkg_exists "linux-headers-$(dpkg --print-architecture)"; then
      $SUDO env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a NEEDRESTART_SUSPEND=1 \
        apt-get install -y -qq "${local_dpkg_opts[@]}" "linux-headers-$(dpkg --print-architecture)" </dev/null || true
    fi

    if ! verify_bpftool_works; then
      if apt_pkg_exists bpftool; then
        $SUDO env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a NEEDRESTART_SUSPEND=1 \
          apt-get install -y -qq "${local_dpkg_opts[@]}" bpftool </dev/null || true
      fi
    fi
    if ! verify_bpftool_works; then
      if apt_pkg_exists "linux-tools-${KREL}"; then
        $SUDO env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a NEEDRESTART_SUSPEND=1 \
          apt-get install -y -qq "${local_dpkg_opts[@]}" linux-tools-common "linux-tools-${KREL}" </dev/null || true
      elif apt_pkg_exists linux-tools-generic; then
        $SUDO env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a NEEDRESTART_SUSPEND=1 \
          apt-get install -y -qq "${local_dpkg_opts[@]}" linux-tools-common linux-tools-generic </dev/null || true
      fi
    fi

    # On Ubuntu with custom/cloud/container kernels, /usr/sbin/bpftool refuses uname -r while
    # /usr/lib/linux-tools/*/bpftool works directly; expose it at /usr/local/sbin/bpftool.
    WORKING_BPFTOOL="$(find_bpftool || true)"
    if [ -n "$WORKING_BPFTOOL" ] && ! bpftool_candidate_works /usr/sbin/bpftool && [ ! -e /usr/local/sbin/bpftool ]; then
      $SUDO mkdir -p /usr/local/sbin
      $SUDO ln -sf "$WORKING_BPFTOOL" /usr/local/sbin/bpftool || true
    fi

    if [ "$INSTALL_GO" = "1" ]; then
      $SUDO env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a NEEDRESTART_SUSPEND=1 \
        apt-get install -y -qq "${local_dpkg_opts[@]}" golang-go </dev/null || true
    fi
  elif command -v dnf >/dev/null 2>&1; then
    log "Installing dependencies via dnf (RHEL/Rocky/Fedora)..."
    $SUDO dnf config-manager --set-enabled crb </dev/null >/dev/null 2>&1 || \
      $SUDO dnf config-manager --set-enabled powertools </dev/null >/dev/null 2>&1 || true
    if ! $SUDO dnf makecache -q </dev/null; then
      err "dnf makecache failed. Check repositories and network connectivity."
      exit 1
    fi
    if ! $SUDO dnf install -y -q </dev/null \
      curl jq git python3 python3-pip clang llvm libbpf-devel \
      bpftool make gcc kernel-headers iproute iproute-tc ethtool sqlite iptables ca-certificates; then
      err "dnf install failed for required eBPF/XDP packages."
      exit 1
    fi
    if [ "$INSTALL_GO" = "1" ]; then
      $SUDO dnf install -y -q </dev/null golang || true
    fi
  elif command -v yum >/dev/null 2>&1; then
    log "Installing dependencies via yum..."
    if ! $SUDO yum install -y -q </dev/null \
      curl jq git python3 python3-pip clang llvm libbpf-devel \
      bpftool make gcc kernel-headers iproute iproute-tc ethtool sqlite iptables ca-certificates; then
      err "yum install failed for required eBPF/XDP packages."
      exit 1
    fi
    if [ "$INSTALL_GO" = "1" ]; then
      $SUDO yum install -y -q </dev/null golang || true
    fi
  elif command -v apk >/dev/null 2>&1; then
    log "Installing dependencies via apk (Alpine)..."
    $SUDO apk fix --no-cache </dev/null >/dev/null 2>&1 || true
    if ! $SUDO apk add --no-cache </dev/null \
      bash curl jq git python3 py3-pip clang llvm libbpf-dev \
      bpftool build-base make linux-headers iproute2 ethtool sqlite iptables ca-certificates; then
      err "apk add failed for required eBPF/XDP packages."
      exit 1
    fi
    if [ "$INSTALL_GO" = "1" ]; then
      $SUDO apk add --no-cache </dev/null go || true
    fi
  else
    err "Unsupported package manager and missing required dependencies: ${MISSING_DEPS[*]}"
    exit 1
  fi
fi

# Strict post-install verification before allowing build to proceed
MISSING_DEPS=()
collect_missing_deps
if [ "${#MISSING_DEPS[@]}" -gt 0 ]; then
  err "Required build/runtime dependencies are still missing or non-functional after installation: ${MISSING_DEPS[*]}"
  if printf '%s\n' "${MISSING_DEPS[@]}" | grep -qx "bpftool"; then
    err "bpftool is missing or lacks kernel support for $(uname -r) (install 'bpftool' or 'linux-tools-$(uname -r)')."
  fi
  if printf '%s\n' "${MISSING_DEPS[@]}" | grep -qE "ebpf-headers|clang-bpf-compile-probe"; then
    err "eBPF headers/compiler probe failed (ensure libbpf-dev and linux-libc-dev / kernel headers are installed)."
  fi
  exit 1
fi

if ! mountpoint -q /sys/fs/bpf 2>/dev/null; then
  $SUDO mkdir -p /sys/fs/bpf
  $SUDO mount -t bpf bpf /sys/fs/bpf 2>/dev/null || true
fi
$SUDO mkdir -p /etc/avelix-shield /var/lib/avelix /opt/avelix-shield

python3 - <<'PY'
import json, shutil
path = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
bins = ["curl", "jq", "git", "python3", "clang", "make", "gcc", "bpftool", "ip", "tc", "sqlite3"]
present = {b: (shutil.which(b, path=path) or "") for b in bins}
missing = [k for k, v in present.items() if not v]
print("AVELIX_DEPS_STATUS:" + json.dumps({"ok": len(missing) == 0, "present": present, "missing": missing}))
PY

log "Dependency check complete."

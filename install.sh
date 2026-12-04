#!/usr/bin/env bash
set -euo pipefail

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

for FILE in Makefile activate-shield.py avelix-shield-agent.py install-deps.sh install.sh seed-bpf-maps.py xdp_ddos.bpf.c xdp_ddos.h; do
  if [ ! -s "$SCRIPT_DIR/$FILE" ]; then echo "[install][ERROR] Required release file is missing: $FILE" >&2; exit 1; fi
done
if [ ! -s "$SCRIPT_DIR/SHA256SUMS" ]; then
  if [ -d "$SCRIPT_DIR/.git" ]; then
    (cd "$SCRIPT_DIR" && sha256sum Makefile activate-shield.py avelix-shield-agent.py install-deps.sh install.sh seed-bpf-maps.py xdp_ddos.bpf.c xdp_ddos.h > SHA256SUMS)
  else
    echo "[install][ERROR] Release checksum manifest SHA256SUMS is missing." >&2
    exit 1
  fi
fi
(cd "$SCRIPT_DIR" && sha256sum -c SHA256SUMS)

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
ACTIVATION_COMMITTED=0
PUBLISH_DIR=""
BACKUP_DIR=""

cleanup_install() {
  local exit_code=$?
  if [ -n "$PUBLISH_DIR" ] && [ -d "$PUBLISH_DIR" ]; then rm -rf "$PUBLISH_DIR"; fi
  if [ "$exit_code" -ne 0 ] && [ "$ACTIVATION_COMMITTED" -ne 1 ] && [ -n "$BACKUP_DIR" ] && [ -d "$BACKUP_DIR" ]; then
    rm -rf /opt/avelix-shield.failed-release
    if [ -d /opt/avelix-shield ]; then mv /opt/avelix-shield /opt/avelix-shield.failed-release; fi
    mv "$BACKUP_DIR" /opt/avelix-shield
    rm -rf /opt/avelix-shield.failed-release
  fi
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

mkdir -p /etc/avelix-shield /var/lib/avelix
for FILE in Makefile activate-shield.py avelix-shield-agent.py install-deps.sh install.sh seed-bpf-maps.py xdp_ddos.bpf.c xdp_ddos.h dependencies.json requirements.txt; do
  if [ ! -s "$SCRIPT_DIR/$FILE" ]; then
    echo "[install][ERROR] Required release file is missing or empty: $FILE" >&2
    exit 1
  fi
done
IFACE="$(ip route show default | awk '/default/ {print $5; exit}')"
IFACE="${IFACE:-eth0}"

AVELIX_BOOTSTRAP_AUTO_UNLOCK_PORTS="${AVELIX_BOOTSTRAP_AUTO_UNLOCK_PORTS:-false}" python3 "$SCRIPT_DIR/seed-bpf-maps.py" --snapshot --bootstrap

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

if [ "$SCRIPT_DIR" != "/opt/avelix-shield" ]; then
  PUBLISH_DIR="$(mktemp -d /opt/.avelix-shield-release-XXXXXX)"
  BACKUP_DIR="/opt/.avelix-shield-previous-$$"
  cp -a "$SCRIPT_DIR/". "$PUBLISH_DIR/"
  printf '{"release":"%s","installedAt":"%s"}\n' "$(sha256sum "$SCRIPT_DIR/xdp_ddos.bpf.c" | cut -d' ' -f1)" "$(date -u +%FT%TZ)" > "$PUBLISH_DIR/release.json"
  if [ -d /opt/avelix-shield ]; then mv /opt/avelix-shield "$BACKUP_DIR"; fi
  if ! mv "$PUBLISH_DIR" /opt/avelix-shield; then
    [ ! -d "$BACKUP_DIR" ] || mv "$BACKUP_DIR" /opt/avelix-shield
    echo "[install][ERROR] Could not publish verified shield release." >&2
    exit 1
  fi
  PUBLISH_DIR=""
fi
echo "[install] Attaching XDP and TC hooks on ${IFACE}..."
AVELIX_RELEASE_LOCKED=1 AVELIX_BOOTSTRAP_POLICY=1 AVELIX_BOOTSTRAP_AUTO_UNLOCK_PORTS="${AVELIX_BOOTSTRAP_AUTO_UNLOCK_PORTS:-false}" BPFTOOL="$BPFTOOL_BIN" python3 /opt/avelix-shield/activate-shield.py install "$IFACE"
ACTIVATION_COMMITTED=1
AVELIX_BOOTSTRAP_AUTO_UNLOCK_PORTS="${AVELIX_BOOTSTRAP_AUTO_UNLOCK_PORTS:-false}" python3 /opt/avelix-shield/seed-bpf-maps.py --host-only --bootstrap

if [ -f /etc/avelix-shield/.env ] && [ -f /opt/avelix-shield/avelix-shield-agent.py ]; then
  cat > /etc/systemd/system/avelix-shield-agent.service <<'UNIT'
[Unit]
Description=AvelixShield Local DDoS Telemetry Agent
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
EnvironmentFile=/etc/avelix-shield/.env
ExecStart=/usr/local/bin/avelix-shield-agent
Restart=always
RestartSec=3
LimitMEMLOCK=infinity
[Install]
WantedBy=multi-user.target
UNIT
  install -m 0755 /opt/avelix-shield/avelix-shield-agent.py /usr/local/bin/avelix-shield-agent
  $SUDO systemctl daemon-reload
  $SUDO systemctl enable --now avelix-shield-agent
  $SUDO systemctl restart avelix-shield-agent
  $SUDO systemctl is-active --quiet avelix-shield-agent || { echo "[install][ERROR] Agent is not active after release update." >&2; exit 1; }
fi

if [ "$INSTALL_OWNED_STOPPED" -eq 1 ] && [ -f "$STOPPED_FILE" ]; then
  while IFS= read -r SVC; do
    [ -n "$SVC" ] || continue
    echo "[install] Restarting paused service: $SVC"
    $SUDO systemctl start "$SVC"
    $SUDO systemctl is-active --quiet "$SVC" || { echo "[install][ERROR] Previously active service failed to restart: $SVC" >&2; exit 1; }
  done < "$STOPPED_FILE"
  $SUDO rm -f "$STOPPED_FILE"
fi

if [ -s /var/lib/avelix/ports-snapshot.json ]; then
  python3 - /var/lib/avelix/ports-snapshot.json <<'PY'
import json, re, subprocess, sys
expected = {(int(p["port"]), int(p["proto"])) for p in json.load(open(sys.argv[1], encoding="utf-8")).get("ports", [])}
actual = set()
for proto, flag in ((6, "-ltn"), (17, "-lun")):
    out = subprocess.check_output(["ss", "-H", flag], text=True)
    for line in out.splitlines():
        cols = line.split()
        if len(cols) < 4 or cols[3].startswith(("127.", "[::1]")): continue
        match = re.search(r":(\d+)$", cols[3])
        if match: actual.add((int(match.group(1)), proto))
missing = sorted(expected - actual)
if missing:
    print("[install][ERROR] Listening ports failed to return: " + ", ".join(f"{p}/{'tcp' if proto == 6 else 'udp'}" for p, proto in missing), file=sys.stderr)
    sys.exit(1)
print(f"[install] Verified {len(expected)} snapshotted listening ports.")
PY
fi

INSTALL_COMPLETE=1
if [ -n "$BACKUP_DIR" ] && [ -d "$BACKUP_DIR" ]; then rm -rf "$BACKUP_DIR"; fi

echo "[install] Shirudo shield bootstrap finished."

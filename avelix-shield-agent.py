#!/usr/bin/env python3
"""AvelixShield local DDoS telemetry collector & offline-buffered SQLite WAL sync agent."""

from __future__ import annotations

import glob
import hashlib
import hmac
import http.client
import http.server
import json
import os
import platform
import re
import shutil
import socket
import socketserver
import sqlite3
import struct
import subprocess
import threading
import time
import urllib.parse

DEFAULT_ENV_FILE = "/etc/avelix-shield/.env"
DEFAULT_POLICY_FILE = "/etc/avelix-shield/policy.json"
DEFAULT_DB_PATH = "/var/lib/avelix/buffer.db"
DEFAULT_LISTEN_HOST = "127.0.0.1"
DEFAULT_LISTEN_PORT = 19090
SHIELD_BUNDLE_SEMVER = "2.7.2"
SHIELD_BUNDLE_FILES = (
    "Makefile",
    "activate-shield.py",
    "avelix-shield-agent.py",
    "install-deps.sh",
    "install.sh",
    "seed-bpf-maps.py",
    "xdp_ddos.bpf.c",
    "xdp_ddos.h",
)


def compute_bundle_version():
    h = hashlib.sha256()
    for fname in sorted(SHIELD_BUNDLE_FILES):
        candidates = [os.path.join("/opt/avelix-shield", fname)]
        if fname == "avelix-shield-agent.py":
            candidates.append(os.path.abspath(__file__))
            candidates.append("/usr/local/bin/avelix-shield-agent")
        for p in candidates:
            if os.path.isfile(p):
                try:
                    with open(p, "rb") as fh:
                        h.update((fname + "\0").encode("utf-8"))
                        h.update(fh.read())
                    break
                except OSError:
                    pass
    return f"{SHIELD_BUNDLE_SEMVER}-{h.hexdigest()[:8]}"


AGENT_VERSION = compute_bundle_version()


def read_machine_id():
    for candidate in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            with open(candidate, "r", encoding="utf-8") as fh:
                val = fh.read().strip()
                if val:
                    return val
        except OSError:
            pass
    return socket.gethostname()


def detect_server_os():
    sys_name = (platform.system() or "").strip().lower()
    if "windows" in sys_name:
        return "windows"
    try:
        if os.path.isfile("/etc/os-release"):
            with open("/etc/os-release", "r", encoding="utf-8", errors="ignore") as fh:
                os_id = ""
                pretty = ""
                for line in fh:
                    s = line.strip()
                    if s.startswith("ID="):
                        os_id = s.split("=", 1)[1].strip().strip('"').strip("'").lower()
                    elif s.startswith("PRETTY_NAME="):
                        pretty = s.split("=", 1)[1].strip().strip('"').strip("'").lower()
                raw = os_id or pretty
                for key in ("debian", "ubuntu", "centos", "rocky", "almalinux", "fedora", "alpine", "arch", "rhel", "redhat"):
                    if key in raw:
                        return "redhat" if key == "rhel" else key
    except OSError:
        pass
    return sys_name or "linux"


SERVER_OS = detect_server_os()
MACHINE_ID = read_machine_id()

STATE_LOCK = threading.Lock()
LAST_FRAME = {}
LAST_SYNC_AT = 0
POLICY_LOCK = threading.Lock()
MAP_SYNC_LOCK = threading.Lock()
LAST_POLICY_HASH = ""
LAST_DISCOVERED_PORTS = []
LAST_MC_STATUS = None
LAST_ERR = ""
PENDING_DEGRADED_ALERT = None
SELF_DESTRUCT_LOCK = threading.Lock()
SELF_DESTRUCT_STARTED = False


def load_config():
    env_map = {}
    env_path = os.environ.get("AVELIX_ENV_FILE", DEFAULT_ENV_FILE)
    if os.path.exists(env_path):
        with open(env_path, "r", encoding="utf-8") as fh:
            for line in fh:
                s = line.strip()
                if not s or s.startswith("#") or "=" not in s:
                    continue
                k, v = s.split("=", 1)
                env_map[k.strip()] = v.strip().strip('"').strip("'")

    def get(key, default=""):
        val = env_map.get(key, "").strip()
        return val if val else os.environ.get(key, default).strip()

    return {
        "hub_url": get("AVELIX_HUB_URL").rstrip("/"),
        "api_key": get("AVELIX_API_KEY"),
        "shield_type": get("AVELIX_SHIELD_TYPE", "API"),
        "target_port": get("AVELIX_TARGET_PORT", "443"),
        "db_path": get("AVELIX_BUFFER_DB", DEFAULT_DB_PATH) or DEFAULT_DB_PATH,
    }


def detect_iface():
    if os.environ.get("AVELIX_IFACE"):
        return os.environ["AVELIX_IFACE"]
    try:
        out = subprocess.check_output(["ip", "route", "show", "default"], text=True, timeout=3)
        for line in out.splitlines():
            parts = line.split()
            if "dev" in parts:
                idx = parts.index("dev")
                if idx + 1 < len(parts):
                    return parts[idx + 1]
    except Exception:
        pass
    return "eth0"


def installed_hook_id(iface, hook):
    try:
        with open("/var/lib/avelix/active-hooks.json", encoding="utf-8") as fh:
            record = json.load(fh)
        return record[hook] if record["iface"] == iface and record["release"] == AGENT_VERSION else 0
    except (OSError, ValueError, KeyError):
        return 0


def check_xdp_attached(iface):
    try:
        link = json.loads(subprocess.check_output(["ip", "-j", "-d", "link", "show", "dev", iface], timeout=3))[0]
        expected = installed_hook_id(iface, "xdp")
        if not expected and not os.path.exists("/opt/avelix-shield/activate-shield.py"):
            return bool(link.get("xdp", {}).get("prog", {}).get("id"))
        return bool(expected and link.get("xdp", {}).get("prog", {}).get("id") == expected)
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        return False


def check_tc_attached(iface):
    try:
        rows = json.loads(subprocess.check_output(["tc", "-j", "filter", "show", "dev", iface, "egress"], timeout=3))
        expected = installed_hook_id(iface, "tc")
        if not expected and not os.path.exists("/opt/avelix-shield/activate-shield.py"):
            return any(row.get("kind") == "bpf" for row in rows)
        return bool(expected and any(row.get("options", {}).get("prog", {}).get("id", row.get("options", {}).get("id")) == expected for row in rows))
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def check_kernel_tuned():
    try:
        with open("/proc/sys/net/ipv4/tcp_syncookies", "r", encoding="utf-8") as fh:
            return fh.read().strip() == "1"
    except Exception:
        return False


def read_cpu_sample():
    try:
        with open("/proc/stat", "r", encoding="utf-8") as fh:
            line = fh.readline().strip()
        parts = [int(x) for x in line.split()[1:]]
        idle = parts[3] + (parts[4] if len(parts) > 4 else 0)
        return (sum(parts), idle) if parts else None
    except Exception:
        return None


def read_mem_bytes():
    total_kb = avail_kb = 0
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    total_kb = int(line.split()[1])
                elif line.startswith("MemAvailable:"):
                    avail_kb = int(line.split()[1])
        total = total_kb * 1024
        used = max(total - avail_kb * 1024, 0)
        return used, total
    except Exception:
        return 0, 0


def read_disk_bytes():
    try:
        st = os.statvfs("/")
        total = st.f_blocks * st.f_frsize
        used = max((st.f_blocks - st.f_bavail) * st.f_frsize, 0)
        return used, total
    except Exception:
        return 0, 0


def read_net_bytes(iface):
    base = f"/sys/class/net/{iface}/statistics"
    try:
        with open(base + "/rx_bytes", "r", encoding="utf-8") as fh:
            rx_b = int(fh.read().strip())
        with open(base + "/tx_bytes", "r", encoding="utf-8") as fh:
            tx_b = int(fh.read().strip())
        return rx_b, tx_b
    except Exception:
        return None


def parse_hex_bytes(arr):
    if isinstance(arr, list):
        return bytes(int(x, 16) for x in arr)
    return b""


_BPFTOOL_CACHE = None


def find_bpftool():
    global _BPFTOOL_CACHE
    if _BPFTOOL_CACHE and os.path.exists(_BPFTOOL_CACHE):
        return _BPFTOOL_CACHE
    candidates = [
        "/usr/local/sbin/bpftool",
        shutil.which("bpftool"),
        "/usr/sbin/bpftool",
        "/sbin/bpftool",
        *sorted(glob.glob("/usr/lib/linux-tools/*/bpftool")),
        *sorted(glob.glob("/usr/lib/linux-tools-*/bpftool")),
    ]
    for candidate in candidates:
        if not candidate or not os.path.exists(candidate):
            continue
        for flag in ("version", "--version"):
            try:
                res = subprocess.run([candidate, flag], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
                if res.returncode == 0:
                    _BPFTOOL_CACHE = candidate
                    return candidate
            except Exception:
                pass
    return None


def dump_bpf_json(path):
    bpftool = find_bpftool()
    if not bpftool:
        raise RuntimeError("bpftool is unavailable")
    try:
        out = subprocess.check_output([bpftool, "-j", "map", "dump", "pinned", path], text=True, timeout=3)
        rows = json.loads(out)
        if not isinstance(rows, list):
            raise ValueError("bpftool map dump did not return a list")
        return rows
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"failed reading BPF map {path}: {exc}") from exc


def read_shirudo_xdp_stats():
    pin_xdp = "/sys/fs/bpf/shirudo_xdp"
    pin_leg = "/sys/fs/bpf/shirudo"
    if os.path.exists(pin_xdp + "/stats"):
        mode = "shirudo_xdp"
        stats_path = pin_xdp + "/stats"
    elif os.path.exists(pin_leg + "/stats"):
        mode = "shirudo"
        stats_path = pin_leg + "/stats"
    else:
        return "error", {}, []

    try:
        rows = dump_bpf_json(stats_path)
    except RuntimeError as exc:
        with STATE_LOCK:
            globals()["LAST_ERR"] = str(exc)
        return "error", {}, []

    totals = {}
    for row in rows:
        raw_key = row.get("key")
        if isinstance(raw_key, int):
            idx = raw_key
        elif isinstance(raw_key, dict) and isinstance(raw_key.get("key"), int):
            idx = raw_key["key"]
        else:
            kbytes = parse_hex_bytes(raw_key)
            if len(kbytes) >= 4:
                idx = int.from_bytes(kbytes[:4], "little")
            else:
                continue
        pkt_sum = 0
        for cpu_entry in row.get("values", []):
            raw_val = cpu_entry.get("value")
            if isinstance(raw_val, int):
                pkt_sum += raw_val
            elif isinstance(raw_val, dict):
                pkt_sum += int(raw_val.get("packets", raw_val.get("count", 0)) or 0)
            else:
                vbytes = parse_hex_bytes(raw_val)
                if len(vbytes) >= 8:
                    pkt_sum += int.from_bytes(vbytes[:8], "little")
        totals[idx] = pkt_sum

    bans = []
    bl_path = (pin_xdp + "/blocked_v4") if mode == "shirudo_xdp" else (pin_leg + "/blacklist_v4")
    reason_map_xdp = {
        1: "BAN_DYNAMIC_PPS",
        2: "BAN_DYNAMIC_SYN",
        3: "BAN_DYNAMIC_UDP",
        4: "BAN_STATIC",
        5: "BAN_KERNEL_PPS",
        6: "BAN_KERNEL_SYN",
        7: "BAN_KERNEL_UDP",
    }
    reason_map_leg = {
        1: "BAN_SYN_FLOOD",
        2: "BAN_UDP_FLOOD",
        3: "BAN_ICMP_FLOOD",
        4: "BAN_TOTAL_PPS",
        5: "BAN_MALFORMED",
    }
    try:
        ban_rows = dump_bpf_json(bl_path)
    except RuntimeError as exc:
        with STATE_LOCK:
            globals()["LAST_ERR"] = str(exc)
        return "error", {}, []
    for row in ban_rows[:50]:
        rmap = reason_map_xdp if mode == "shirudo_xdp" else reason_map_leg
        fmt = row.get("formatted")
        raw_key = fmt.get("key") if isinstance(fmt, dict) else row.get("key")
        raw_val = fmt.get("value") if isinstance(fmt, dict) else row.get("value")

        ip_str = None
        if isinstance(raw_key, str) and raw_key.count(".") == 3:
            ip_str = raw_key
        elif isinstance(raw_key, int):
            ip_str = socket.inet_ntoa(raw_key.to_bytes(4, "little"))
        else:
            kbytes = parse_hex_bytes(row.get("key", []))
            if len(kbytes) == 4:
                ip_str = ".".join(str(b) for b in kbytes)

        if not ip_str:
            continue

        if isinstance(raw_val, dict):
            drops = int(raw_val.get("drops", 0) or 0)
            reason_id = int(raw_val.get("reason", 0) or 0)
            bans.append({"ip": ip_str, "reason": rmap.get(reason_id, "BAN_XDP"), "drops": drops})
        else:
            vbytes = parse_hex_bytes(row.get("value", []))
            if len(vbytes) >= 20:
                drops = int.from_bytes(vbytes[8:16], "little")
                reason_id = int.from_bytes(vbytes[16:20], "little")
                bans.append({"ip": ip_str, "reason": rmap.get(reason_id, "BAN_XDP"), "drops": drops})

    return mode, totals, bans


def init_db(db_path):
    db_dir = os.path.dirname(db_path)
    if db_dir:
        os.makedirs(db_dir, mode=0o700, exist_ok=True)
    conn = sqlite3.connect(db_path, check_same_thread=False, timeout=10.0)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS hub_sync_frames (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, payload TEXT NOT NULL)"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS hub_sync_audits (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, payload TEXT NOT NULL)"
    )
    conn.commit()
    return conn


DB_LOCK = threading.Lock()


def enqueue_frame(conn, frame):
    raw = json.dumps(frame, separators=(",", ":"))
    with DB_LOCK:
        conn.execute("INSERT INTO hub_sync_frames (ts, payload) VALUES (?, ?)", (frame["timestamp"], raw))
        conn.execute("DELETE FROM hub_sync_frames WHERE id NOT IN (SELECT id FROM hub_sync_frames ORDER BY id DESC LIMIT 2000)")
        conn.commit()


def enqueue_audit(conn, audit):
    raw = json.dumps(audit, separators=(",", ":"))
    with DB_LOCK:
        conn.execute("INSERT INTO hub_sync_audits (ts, payload) VALUES (?, ?)", (audit["timestamp"], raw))
        conn.execute("DELETE FROM hub_sync_audits WHERE id NOT IN (SELECT id FROM hub_sync_audits ORDER BY id DESC LIMIT 2000)")
        conn.commit()


_HTTP_CONN_LOCK = threading.Lock()
_HTTP_CONN = None
_HTTP_HOST = None


def post_hub_json(hub_url, path_suffix, api_key, body):
    global _HTTP_CONN, _HTTP_HOST
    parsed = urllib.parse.urlparse(hub_url)
    host = parsed.netloc
    path = (parsed.path.rstrip("/") or "") + path_suffix
    headers = {
        "Content-Type": "application/json",
        "Authorization": "Bearer " + api_key,
        "User-Agent": "AvelixShield-Agent/2.6",
        "Connection": "keep-alive",
    }
    with _HTTP_CONN_LOCK:
        for attempt in range(2):
            if _HTTP_CONN is None or _HTTP_HOST != (parsed.scheme, host):
                if _HTTP_CONN is not None:
                    try:
                        _HTTP_CONN.close()
                    except Exception:
                        pass
                if parsed.scheme == "https":
                    _HTTP_CONN = http.client.HTTPSConnection(host, timeout=8)
                else:
                    _HTTP_CONN = http.client.HTTPConnection(host, timeout=8)
                _HTTP_HOST = (parsed.scheme, host)
            try:
                _HTTP_CONN.request("POST", path, body=body, headers=headers)
                resp = _HTTP_CONN.getresponse()
                raw_resp = resp.read()
                parsed_json = None
                if raw_resp:
                    try:
                        parsed_json = json.loads(raw_resp.decode("utf-8", errors="ignore"))
                    except Exception:
                        parsed_json = None
                if resp.status < 200 or resp.status >= 300:
                    data_section = parsed_json.get("data", parsed_json) if isinstance(parsed_json, dict) else None
                    if isinstance(data_section, dict) and data_section.get("command") == "SELF_DESTRUCT":
                        return data_section
                    raise RuntimeError(f"hub HTTP {resp.status}")
                if isinstance(parsed_json, dict):
                    return parsed_json.get("data", parsed_json)
                return {}
            except Exception:
                try:
                    _HTTP_CONN.close()
                except Exception:
                    pass
                _HTTP_CONN = None
                if attempt == 1:
                    raise


def verify_self_destruct_signature(api_key, payload):
    if not isinstance(payload, dict) or payload.get("command") != "SELF_DESTRUCT":
        return False
    shield_id = str(payload.get("shieldId") or "").strip()
    nonce = str(payload.get("nonce") or "").strip()
    signature = str(payload.get("signature") or "").strip().lower()
    try:
        issued_at = int(payload.get("issuedAt") or 0)
    except (TypeError, ValueError):
        return False
    if not shield_id or not nonce or not signature or issued_at <= 0:
        return False
    if abs(int(time.time()) - issued_at) > 300:
        return False
    key_hash = hashlib.sha256(api_key.encode("utf-8")).hexdigest()
    message = f"{shield_id}:SELF_DESTRUCT:{issued_at}:{nonce}".encode("utf-8")
    expected = hmac.new(key_hash.encode("utf-8"), message, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


def shred_file_unrecoverable(filepath):
    if not os.path.lexists(filepath):
        return
    if os.path.islink(filepath):
        try:
            os.unlink(filepath)
        except OSError:
            pass
        return
    if not os.path.isfile(filepath):
        return
    shred_bin = shutil.which("shred")
    if shred_bin:
        try:
            res = subprocess.run([shred_bin, "-uzn", "3", filepath], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
            if res.returncode == 0 and not os.path.exists(filepath):
                return
        except Exception:
            pass
    try:
        size = max(os.path.getsize(filepath), 1)
        with open(filepath, "r+b", buffering=0) as fh:
            for pass_idx in range(3):
                fh.seek(0)
                remaining = size
                while remaining > 0:
                    chunk_len = min(remaining, 65536)
                    chunk = os.urandom(chunk_len) if pass_idx < 2 else (b"\x00" * chunk_len)
                    fh.write(chunk)
                    remaining -= chunk_len
                fh.flush()
                os.fsync(fh.fileno())
            fh.truncate(0)
            fh.flush()
            os.fsync(fh.fileno())
    except OSError:
        pass
    try:
        os.unlink(filepath)
    except OSError:
        pass


def shred_tree_unrecoverable(root_dir):
    if not os.path.isdir(root_dir):
        return
    for dirpath, _dirnames, filenames in os.walk(root_dir, topdown=False):
        for fname in filenames:
            shred_file_unrecoverable(os.path.join(dirpath, fname))
    shutil.rmtree(root_dir, ignore_errors=True)


def execute_permanent_self_destruct(conn, cfg, reason):
    global SELF_DESTRUCT_STARTED
    with SELF_DESTRUCT_LOCK:
        if SELF_DESTRUCT_STARTED:
            return
        SELF_DESTRUCT_STARTED = True

    # 1. Best-effort acknowledgment to hub before wiping local credentials
    try:
        ack_body = json.dumps({"agentVersion": AGENT_VERSION, "machineId": MACHINE_ID, "ackSelfDestruct": True}).encode("utf-8")
        post_hub_json(cfg["hub_url"], "/api/v1/ddos/heartbeat", cfg["api_key"], ack_body)
    except Exception:
        pass

    try:
        if conn is not None:
            conn.close()
    except Exception:
        pass

    # 2. Disable systemd service & remove unit file so systemd never respawns
    subprocess.run(["systemctl", "disable", "avelix-shield-agent.service"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
    shred_file_unrecoverable("/etc/systemd/system/avelix-shield-agent.service")
    subprocess.run(["systemctl", "daemon-reload"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
    subprocess.run(["systemctl", "reset-failed", "avelix-shield-agent.service"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)

    # 3. Detach all shield XDP and TC hooks and remove pinned BPF maps cleanly
    try:
        links = subprocess.check_output(["ip", "-o", "link", "show"], text=True, timeout=5)
        for line in links.splitlines():
            parts = line.split(":")
            if len(parts) < 2:
                continue
            ifname = parts[1].strip().split("@")[0].strip()
            if not ifname or ifname == "lo":
                continue
            subprocess.run(["ip", "link", "set", "dev", ifname, "xdp", "off"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
            subprocess.run(["ip", "link", "set", "dev", ifname, "xdpdrv", "off"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
            subprocess.run(["ip", "link", "set", "dev", ifname, "xdpgeneric", "off"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
            tc_out = ""
            try:
                tc_out = subprocess.check_output(["tc", "filter", "show", "dev", ifname, "egress"], text=True, stderr=subprocess.DEVNULL, timeout=3)
            except Exception:
                pass
            if "tc_egress_track" in tc_out or "tc_udp_egress" in tc_out:
                subprocess.run(["tc", "filter", "del", "dev", ifname, "egress"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
                subprocess.run(["tc", "qdisc", "del", "dev", ifname, "clsact"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
    except Exception:
        pass

    for bpf_dir in ("/sys/fs/bpf/shirudo", "/sys/fs/bpf/shirudo_xdp", "/sys/fs/bpf/shirudo_verify_tmp"):
        shutil.rmtree(bpf_dir, ignore_errors=True)

    # 4. Flush any shield iptables rules/sysctl tuning so networking returns to baseline
    shred_file_unrecoverable("/etc/sysctl.d/99-avelix-ddos.conf")
    subprocess.run(["sysctl", "--system"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
    ipt = shutil.which("iptables")
    if ipt:
        subprocess.run([ipt, "-D", "INPUT", "-j", "AVELIX_SHIELD"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
        subprocess.run([ipt, "-F", "AVELIX_SHIELD"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
        subprocess.run([ipt, "-X", "AVELIX_SHIELD"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)

    # 5. Uninstall ONLY shield-specific packages recorded during install-deps.sh
    pkg_manifest = "/var/lib/avelix/installed-packages.list"
    if os.path.isfile(pkg_manifest) and shutil.which("apt-get"):
        try:
            with open(pkg_manifest, "r", encoding="utf-8") as fh:
                pkgs = sorted({line.strip() for line in fh if line.strip() and line.strip().replace("-", "").replace("_", "").isalnum()})
            if pkgs:
                env = os.environ.copy()
                env["DEBIAN_FRONTEND"] = "noninteractive"
                subprocess.run(["apt-get", "purge", "-y", "-qq", *pkgs], env=env, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
                subprocess.run(["apt-get", "autoremove", "-y", "-qq"], env=env, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
        except Exception:
            pass
    if os.path.islink("/usr/local/sbin/bpftool"):
        try:
            os.unlink("/usr/local/sbin/bpftool")
        except OSError:
            pass

    # 6. Permanent unrecoverable overwrite & removal of all agent binaries, scripts, configs, and logs
    for log_path in glob.glob("/var/log/avelix*"):
        shred_file_unrecoverable(log_path)
    shred_tree_unrecoverable("/opt/avelix-shield")
    shred_tree_unrecoverable("/etc/avelix-shield")
    shred_tree_unrecoverable("/var/lib/avelix")
    shred_file_unrecoverable("/usr/local/bin/avelix-shield-agent")
    self_path = os.path.abspath(__file__)
    if self_path != "/usr/local/bin/avelix-shield-agent":
        shred_file_unrecoverable(self_path)

    os._exit(0)


def _pack_varint(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val != 0:
            b |= 0x80
        out.append(b)
        if val == 0:
            break
    return bytes(out)


def _read_varint(sock: socket.socket) -> int:
    num = 0
    for i in range(5):
        chunk = sock.recv(1)
        if not chunk:
            raise EOFError("EOF reading varint")
        b = chunk[0]
        num |= (b & 0x7F) << (7 * i)
        if (b & 0x80) == 0:
            return num
    raise ValueError("Varint too large")


def _extract_mc_motd(desc) -> str:
    if isinstance(desc, str):
        return re.sub(r"§.", "", desc).strip()
    if isinstance(desc, dict):
        parts = []
        if isinstance(desc.get("text"), str):
            parts.append(desc["text"])
        for extra in desc.get("extra") or []:
            t = _extract_mc_motd(extra)
            if t:
                parts.append(t)
        return re.sub(r"§.", "", "".join(parts)).strip()
    return ""


def _detect_primary_ipv4() -> str | None:
    try:
        out = subprocess.check_output(["ip", "-4", "route", "get", "1.1.1.1"], text=True, timeout=2)
        m = re.search(r"src\s+(\d+\.\d+\.\d+\.\d+)", out)
        if m:
            return m.group(1)
    except Exception:
        pass
    return None


def _probe_mc_java(port: int) -> dict | None:
    hosts = ["127.0.0.1"]
    prim = _detect_primary_ipv4()
    if prim and prim not in hosts:
        hosts.append(prim)
    for target_host in hosts:
        try:
            with socket.create_connection((target_host, port), timeout=1.2) as sock:
                sock.settimeout(1.2)
                host_b = target_host.encode("utf-8")
                hs_data = (
                    b"\x00"
                    + _pack_varint(765)
                    + _pack_varint(len(host_b))
                    + host_b
                    + struct.pack(">H", port)
                    + b"\x01"
                )
                sock.sendall(_pack_varint(len(hs_data)) + hs_data)
                sock.sendall(b"\x01\x00")
                _read_varint(sock)  # total packet length
                pkt_id = _read_varint(sock)
                if pkt_id != 0:
                    continue
                json_len = _read_varint(sock)
                if json_len <= 0 or json_len > 65536:
                    continue
                buf = bytearray()
                while len(buf) < json_len:
                    chunk = sock.recv(min(4096, json_len - len(buf)))
                    if not chunk:
                        break
                    buf.extend(chunk)
                data = json.loads(buf.decode("utf-8", errors="ignore"))
                players = data.get("players") or {}
                version = (data.get("version") or {}).get("name") or ""
                return {
                    "version": str(version)[:80],
                    "motd": _extract_mc_motd(data.get("description"))[:140],
                    "playersOnline": int(players.get("online", 0)) if isinstance(players.get("online"), int) else 0,
                    "playersMax": int(players.get("max", 0)) if isinstance(players.get("max"), int) else 0,
                }
        except Exception:
            pass
    return None


def _probe_mc_bedrock(port: int) -> dict | None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(1.2)
            magic = bytes.fromhex("00ffff00fefefefefdfdfdfd12345678")
            pkt = b"\x01" + struct.pack(">Q", int(time.time() * 1000)) + magic + struct.pack(">Q", 2)
            sock.sendto(pkt, ("127.0.0.1", port))
            resp, _ = sock.recvfrom(2048)
            if len(resp) > 35 and resp[0] == 0x1C:
                slen = struct.unpack(">H", resp[33:35])[0]
                text = resp[35:35 + slen].decode("utf-8", errors="ignore")
                fields = text.split(";")
                if len(fields) >= 6 and fields[0] in ("MCPE", "MCEE"):
                    return {
                        "motd": re.sub(r"§.", "", fields[1]).strip()[:140],
                        "version": str(fields[3]).strip()[:80],
                        "playersOnline": int(fields[4]) if fields[4].isdigit() else 0,
                        "playersMax": int(fields[5]) if fields[5].isdigit() else 0,
                    }
    except Exception:
        pass
    return None


def _load_unlocked_ports_set() -> set[tuple[int, str]]:
    unlocked: set[tuple[int, str]] = set()
    try:
        with open("/var/lib/avelix/ports-snapshot.json", "r", encoding="utf-8") as fh:
            snap = json.load(fh)
        for item in snap.get("ports") or []:
            p = int(item.get("port", 0))
            pr = int(item.get("proto", 6))
            unlocked.add((p, "tcp" if pr == 6 else "udp"))
    except Exception:
        pass
    return unlocked


def detect_listening_services() -> list[dict]:
    unlocked_set = _load_unlocked_ports_set()
    seen: dict[tuple[int, str], str] = {}
    for flag, proto in (("-ltnp", "tcp"), ("-lunp", "udp")):
        try:
            out = subprocess.check_output(["ss", "-H", flag], text=True, timeout=3)
            for line in out.splitlines():
                parts = line.split()
                if len(parts) < 4:
                    continue
                local = parts[3]
                if local.startswith("127.") or local.startswith("[::1]"):
                    continue
                m = re.search(r":(\d+)$", local)
                if not m:
                    continue
                port = int(m.group(1))
                is_named_srv = any(tok in line for tok in ("docker-proxy", "java", "wings", "nginx", "caddy", "sshd"))
                if not ((1 <= port < 32768) or (32768 <= port <= 65535 and is_named_srv)):
                    continue
                proc_match = re.search(r'users:\(\("([^"]+)"', line)
                proc_name = proc_match.group(1) if proc_match else ""
                key = (port, proto)
                if key not in seen or (proc_name and not seen[key]):
                    seen[key] = proc_name[:48]
        except Exception:
            pass
    services = []
    for (port, proto), proc_name in sorted(seen.items()):
        services.append(
            {
                "port": port,
                "protocol": proto,
                "process": proc_name,
                "unlocked": (port, proto) in unlocked_set,
            }
        )
    return services[:64]


def detect_minecraft_server(discovered: list[dict] | None = None) -> dict:
    discovered = discovered if discovered is not None else detect_listening_services()
    now_ts = int(time.time())
    mc_proc_hint = ""
    try:
        ps_out = subprocess.check_output(["ps", "-eo", "comm=,args="], text=True, timeout=2)
        for line in ps_out.splitlines():
            low = line.lower()
            if any(tok in low for tok in ("paper", "purpur", "spigot", "waterfall", "velocity", "bungeecord", "minecraft_server", "fabric-server", "forge-", "geyser")):
                mc_proc_hint = line.strip().split()[0][:48]
                break
    except Exception:
        pass

    java_candidates = [
        d for d in discovered
        if d["protocol"] == "tcp" and (
            25500 <= d["port"] <= 25600
            or "java" in (d.get("process") or "").lower()
            or "docker-proxy" in (d.get("process") or "").lower()
        )
    ]
    java_candidates.sort(key=lambda d: (0 if d["port"] == 25565 else 1, d["port"]))

    for cand in java_candidates:
        info = _probe_mc_java(cand["port"])
        if info:
            return {
                "running": True,
                "port": cand["port"],
                "protocol": "tcp",
                "edition": "java",
                "processName": cand.get("process") or mc_proc_hint or "java",
                "version": info["version"],
                "motd": info["motd"],
                "playersOnline": info["playersOnline"],
                "playersMax": info["playersMax"],
                "checkedAt": now_ts,
            }

    bedrock_candidates = [
        d for d in discovered
        if d["protocol"] == "udp" and d["port"] in (19132, 19133)
    ]
    for cand in bedrock_candidates:
        info = _probe_mc_bedrock(cand["port"])
        if info or mc_proc_hint or cand.get("process"):
            return {
                "running": True,
                "port": cand["port"],
                "protocol": "udp",
                "edition": "bedrock",
                "processName": cand.get("process") or mc_proc_hint or "bedrock",
                "version": info["version"] if info else "",
                "motd": info["motd"] if info else "",
                "playersOnline": info["playersOnline"] if info else 0,
                "playersMax": info["playersMax"] if info else 0,
                "checkedAt": now_ts,
            }

    if mc_proc_hint:
        return {
            "running": True,
            "port": java_candidates[0]["port"] if java_candidates else None,
            "protocol": "tcp" if java_candidates else None,
            "edition": "java",
            "processName": mc_proc_hint,
            "version": "",
            "motd": "Minecraft process running (starting or non-standard status port)",
            "playersOnline": 0,
            "playersMax": 0,
            "checkedAt": now_ts,
        }

    return {
        "running": False,
        "port": None,
        "protocol": None,
        "edition": None,
        "processName": "",
        "version": "",
        "motd": "",
        "playersOnline": 0,
        "playersMax": 0,
        "checkedAt": now_ts,
    }


def persist_shield_policy(policy_obj: dict) -> bool:
    global LAST_POLICY_HASH
    filter_config = policy_obj.get("filterConfig") if isinstance(policy_obj, dict) else None
    trusted_ips = filter_config.get("trustedIps", []) if isinstance(filter_config, dict) else None
    if (not isinstance(policy_obj, dict) or not isinstance(policy_obj.get("portRules"), list)
            or not isinstance(filter_config, dict)
            or not isinstance(filter_config.get("autoUnlockPorts"), bool)
            or not isinstance(trusted_ips, list) or any(not isinstance(ip, str) for ip in trusted_ips)
            or ("trustCloudflareHttp" in filter_config and not isinstance(filter_config["trustCloudflareHttp"], bool))):
        raise ValueError("hub shieldPolicy is malformed; expected portRules[] and valid filterConfig")
    for rule in policy_obj["portRules"]:
        if (not isinstance(rule, dict) or not isinstance(rule.get("port"), int)
                or not 1 <= rule["port"] <= 65535 or rule.get("protocol") not in ("tcp", "udp", "both")
                or not isinstance(rule.get("enabled", True), bool)):
            raise ValueError("hub shieldPolicy contains an invalid port rule")
    canonical = json.dumps(policy_obj, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    with POLICY_LOCK:
        if digest == LAST_POLICY_HASH and os.path.isfile(DEFAULT_POLICY_FILE):
            return False
        os.makedirs(os.path.dirname(DEFAULT_POLICY_FILE), exist_ok=True)
        tmp_path = DEFAULT_POLICY_FILE + ".tmp"
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump(policy_obj, fh, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        # Promote only a fully validated, durable policy to the fallback slot.
        if os.path.isfile(DEFAULT_POLICY_FILE):
            current = json.load(open(DEFAULT_POLICY_FILE, "r", encoding="utf-8"))
            if isinstance(current, dict) and isinstance(current.get("portRules"), list) and isinstance(current.get("filterConfig"), dict) and isinstance(current["filterConfig"].get("autoUnlockPorts"), bool):
                good_tmp = DEFAULT_POLICY_FILE + ".last_good.tmp"
                with open(good_tmp, "w", encoding="utf-8") as good:
                    json.dump(current, good, indent=2)
                    good.flush()
                    os.fsync(good.fileno())
                os.replace(good_tmp, DEFAULT_POLICY_FILE + ".last_good")
        os.replace(tmp_path, DEFAULT_POLICY_FILE)
        dir_fd = os.open(os.path.dirname(DEFAULT_POLICY_FILE), os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    return True


def handle_hub_command(conn, cfg, resp):
    if not isinstance(resp, dict):
        return
    if resp.get("command") == "SELF_DESTRUCT":
        if verify_self_destruct_signature(cfg["api_key"], resp):
            reason = str(resp.get("reason") or "Revoked by hub")
            execute_permanent_self_destruct(conn, cfg, reason)
    shield_policy = resp.get("shieldPolicy")
    try:
        policy_changed = isinstance(shield_policy, dict) and persist_shield_policy(shield_policy)
    except (TypeError, ValueError) as exc:
        with STATE_LOCK:
            globals()["LAST_ERR"] = f"Hub policy rejected: {exc}"
            globals()["PENDING_DEGRADED_ALERT"] = {"failureReason": "Shield policy was rejected", "errorLog": str(exc)[-12000:], "timestamp": int(time.time())}
        return
    if policy_changed and sync_bpf_maps():
        services = detect_listening_services()
        mc = detect_minecraft_server(services)
        with STATE_LOCK:
            globals()["LAST_DISCOVERED_PORTS"] = services
            globals()["LAST_MC_STATUS"] = mc


def flush_batch(conn, cfg):
    global PENDING_DEGRADED_ALERT
    now = int(time.time())
    with DB_LOCK:
        f_rows = conn.execute("SELECT id, ts, payload FROM hub_sync_frames ORDER BY id ASC LIMIT 50").fetchall()
        a_rows = conn.execute("SELECT id, ts, payload FROM hub_sync_audits ORDER BY id ASC LIMIT 100").fetchall()
    with STATE_LOCK:
        pending_alert = PENDING_DEGRADED_ALERT
    if not f_rows and not a_rows and not pending_alert:
        return

    frames = []
    for _, ts, raw in f_rows:
        f = json.loads(raw)
        if now - ts > 8:
            f["bufferedOffline"] = True
        frames.append(f)

    audits = []
    for _, ts, raw in a_rows:
        a = json.loads(raw)
        if now - ts > 8:
            a["bufferedOffline"] = True
        audits.append(a)

    with STATE_LOCK:
        discovered = list(LAST_DISCOVERED_PORTS)
        mc_status = dict(LAST_MC_STATUS) if isinstance(LAST_MC_STATUS, dict) else None

    payload_obj = {
        "agentVersion": AGENT_VERSION,
        "serverOs": SERVER_OS,
        "machineId": MACHINE_ID,
        "discoveredPorts": discovered,
        "minecraftStatus": mc_status,
        "frames": frames,
        "auditLogs": audits,
    }
    if pending_alert:
        payload_obj["degradedAlert"] = pending_alert
    body = json.dumps(payload_obj).encode("utf-8")
    resp = post_hub_json(cfg["hub_url"], "/api/v1/ddos/ingest", cfg["api_key"], body)
    handle_hub_command(conn, cfg, resp)

    if pending_alert:
        with STATE_LOCK:
            if PENDING_DEGRADED_ALERT is pending_alert:
                PENDING_DEGRADED_ALERT = None

    with DB_LOCK:
        if f_rows:
            conn.execute("DELETE FROM hub_sync_frames WHERE id <= ?", (f_rows[-1][0],))
        if a_rows:
            conn.execute("DELETE FROM hub_sync_audits WHERE id <= ?", (a_rows[-1][0],))
        conn.commit()


def heartbeat_loop(conn, iface):
    while True:
        cfg = load_config()
        if cfg["hub_url"] and cfg["api_key"]:
            try:
                services = detect_listening_services()
                mc_status = detect_minecraft_server(services)
                with STATE_LOCK:
                    globals()["LAST_DISCOVERED_PORTS"] = services
                    globals()["LAST_MC_STATUS"] = mc_status
                hb_body = json.dumps(
                    {
                        "agentVersion": AGENT_VERSION,
                        "serverOs": SERVER_OS,
                        "machineId": MACHINE_ID,
                        "xdpAttached": check_xdp_attached(iface),
                        "tcAttached": check_tc_attached(iface),
                        "discoveredPorts": services,
                        "minecraftStatus": mc_status,
                    }
                ).encode("utf-8")
                resp = post_hub_json(cfg["hub_url"], "/api/v1/ddos/heartbeat", cfg["api_key"], hb_body)
                handle_hub_command(conn, cfg, resp)
            except Exception:
                pass
        time.sleep(10)


def sync_loop(conn):
    global LAST_SYNC_AT, LAST_ERR
    backoff = 3
    disconnected = False
    while True:
        cfg = load_config()
        if not cfg["hub_url"] or not cfg["api_key"]:
            time.sleep(5)
            continue
        try:
            flush_batch(conn, cfg)
            with STATE_LOCK:
                LAST_ERR = ""
                LAST_SYNC_AT = int(time.time())
            if disconnected:
                enqueue_audit(
                    conn,
                    {
                        "timestamp": int(time.time()),
                        "eventType": "sync",
                        "vector": "Offline Buffer Sync",
                        "rxPps": 0,
                        "dropPps": 0,
                        "autobanCount": 0,
                        "bufferedOffline": True,
                        "message": "Connectivity restored; replayed offline-buffered SQLite WAL metrics & audit trail.",
                    },
                )
                disconnected = False
            backoff = 3
            time.sleep(3)
        except Exception as exc:
            with STATE_LOCK:
                LAST_ERR = str(exc)
            disconnected = True
            time.sleep(backoff)
            backoff = min(backoff * 2, 30)


def sync_bpf_maps():
    seeder = "/opt/avelix-shield/seed-bpf-maps.py"
    if os.path.isdir("/sys/fs/bpf/shirudo") and os.path.isfile(seeder):
        with MAP_SYNC_LOCK:
            try:
                result = subprocess.run(["python3", seeder], check=False, timeout=5, capture_output=True, text=True)
                if result.returncode != 0:
                    raise RuntimeError(result.stderr.strip() or f"policy seeder exited {result.returncode}")
                with open(DEFAULT_POLICY_FILE, "r", encoding="utf-8") as policy_file:
                    synced = json.load(policy_file)
                if isinstance(synced, dict):
                    canonical = json.dumps(synced, sort_keys=True, separators=(",", ":"))
                    good_tmp = DEFAULT_POLICY_FILE + ".last_good.tmp"
                    with open(good_tmp, "w", encoding="utf-8") as good:
                        json.dump(synced, good, indent=2)
                        good.flush()
                        os.fsync(good.fileno())
                    os.replace(good_tmp, DEFAULT_POLICY_FILE + ".last_good")
                    globals()["LAST_POLICY_HASH"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
                with STATE_LOCK:
                    globals()["LAST_ERR"] = ""
                    pending = globals().get("PENDING_DEGRADED_ALERT")
                    if isinstance(pending, dict) and str(pending.get("failureReason", "")).startswith("BPF policy sync"):
                        globals()["PENDING_DEGRADED_ALERT"] = None
                return True
            except Exception as exc:
                with STATE_LOCK:
                    globals()["LAST_ERR"] = f"BPF policy sync failed: {exc}"
                    globals()["PENDING_DEGRADED_ALERT"] = {"failureReason": "BPF policy sync failed", "errorLog": str(exc)[-12000:], "timestamp": int(time.time())}
                return False
    with STATE_LOCK:
        globals()["LAST_ERR"] = "BPF policy sync unavailable: pinned maps or seeder are missing"
        globals()["PENDING_DEGRADED_ALERT"] = {"failureReason": "BPF policy sync unavailable", "errorLog": globals()["LAST_ERR"], "timestamp": int(time.time())}
    return False


def run_xdp_auto_recovery(conn, iface):
    global PENDING_DEGRADED_ALERT
    try:
        result = subprocess.run(
            ["python3", "/opt/avelix-shield/activate-shield.py", "repair", iface],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=180,
        )
        if result.returncode == 0 and check_xdp_attached(iface) and check_tc_attached(iface):
            return True
        err_log = result.stdout[-12000:]
    except (OSError, subprocess.SubprocessError) as error:
        err_log = str(error)
    with STATE_LOCK:
        PENDING_DEGRADED_ALERT = {
            "failureReason": f"Shirudo hook verification failed on {iface}",
            "errorLog": err_log,
            "timestamp": int(time.time()),
        }
    enqueue_audit(
        conn,
        {
            "timestamp": int(time.time()),
            "eventType": "sync",
            "vector": "XDP Auto-Recovery",
            "rxPps": 0,
            "dropPps": 0,
            "autobanCount": 0,
            "bufferedOffline": False,
            "message": f"Verified activation failed on {iface}; DEGRADED_ALERT escalated to Super Admin.",
        },
    )
    return False


AUTO_RECOVERY_LOCK = threading.Lock()
AUTO_RECOVERY_IN_FLIGHT = False


def _trigger_auto_recovery_bg(conn, iface):
    global AUTO_RECOVERY_IN_FLIGHT
    with AUTO_RECOVERY_LOCK:
        if AUTO_RECOVERY_IN_FLIGHT:
            return
        AUTO_RECOVERY_IN_FLIGHT = True

    def _worker():
        global AUTO_RECOVERY_IN_FLIGHT
        try:
            run_xdp_auto_recovery(conn, iface)
        finally:
            with AUTO_RECOVERY_LOCK:
                AUTO_RECOVERY_IN_FLIGHT = False

    threading.Thread(target=_worker, daemon=True).start()


def collector_loop(conn, iface):
    global LAST_FRAME, LAST_DISCOVERED_PORTS, LAST_MC_STATUS, LAST_ERR
    sync_bpf_maps()
    initial_services = detect_listening_services()
    with STATE_LOCK:
        LAST_DISCOVERED_PORTS = initial_services
        LAST_MC_STATUS = detect_minecraft_server(initial_services)
    prev_listen_sig = tuple((s["port"], s["protocol"]) for s in initial_services)
    auto_recovery_ran_for_degraded = False
    last_seed_mono = time.monotonic()
    last_mc_probe_mono = last_seed_mono
    prev_rx = prev_pass = prev_drop = None
    prev_cpu_sample = read_cpu_sample()
    prev_net_sample = read_net_bytes(iface)
    prev_stats_mono = None
    prev_mono = time.monotonic()
    while True:
        time.sleep(2)
        now = int(time.time())
        now_mono = time.monotonic()
        current_services = detect_listening_services()
        listen_sig = tuple((s["port"], s["protocol"]) for s in current_services)
        if listen_sig != prev_listen_sig or (now_mono - last_seed_mono >= 30.0):
            sync_bpf_maps()
            current_services = detect_listening_services()
            prev_listen_sig = tuple((s["port"], s["protocol"]) for s in current_services)
            last_seed_mono = now_mono
            if now_mono - last_mc_probe_mono >= 2.0:
                mc_now = detect_minecraft_server(current_services)
                last_mc_probe_mono = now_mono
                with STATE_LOCK:
                    LAST_DISCOVERED_PORTS = current_services
                    LAST_MC_STATUS = mc_now
            else:
                with STATE_LOCK:
                    LAST_DISCOVERED_PORTS = current_services
        elif now_mono - last_mc_probe_mono >= 10.0:
            mc_now = detect_minecraft_server(current_services)
            last_mc_probe_mono = now_mono
            with STATE_LOCK:
                LAST_DISCOVERED_PORTS = current_services
                LAST_MC_STATUS = mc_now
        if check_xdp_attached(iface) and check_tc_attached(iface):
            auto_recovery_ran_for_degraded = False
        elif not auto_recovery_ran_for_degraded:
            auto_recovery_ran_for_degraded = True
            _trigger_auto_recovery_bg(conn, iface)
        dt = max(now_mono - prev_mono, 0.5)
        prev_mono = now_mono

        cpu_sample = read_cpu_sample()
        net_sample = read_net_bytes(iface)
        mode, t, bans = read_shirudo_xdp_stats()
        if cpu_sample is None or net_sample is None or mode in ("none", "error"):
            with STATE_LOCK:
                if cpu_sample is None or net_sample is None:
                    LAST_ERR = "Resource counter read failed; telemetry sample skipped"
                elif not LAST_ERR:
                    LAST_ERR = "XDP stats map unavailable; telemetry sample skipped"
            continue
        with STATE_LOCK:
            if LAST_ERR.startswith(("Resource counter read failed", "XDP stats map unavailable", "failed reading BPF map")):
                LAST_ERR = ""

        cpu_tot, cpu_idle = cpu_sample
        if prev_cpu_sample is not None:
            d_tot = cpu_tot - prev_cpu_sample[0]
            d_idle = cpu_idle - prev_cpu_sample[1]
            cpu_pct = round(max(0.0, min(100.0, (1.0 - (d_idle / d_tot)) * 100.0)), 1) if d_tot > 0 else 0.0
        else:
            cpu_pct = 0.0
        prev_cpu_sample = cpu_sample

        mem_used, mem_total = read_mem_bytes()
        disk_used, disk_total = read_disk_bytes()
        net_rx, net_tx = net_sample
        if prev_net_sample is None:
            net_in_bps = net_out_bps = 0.0
        else:
            net_in_bps = round(max(net_rx - prev_net_sample[0], 0) / dt, 1)
            net_out_bps = round(max(net_tx - prev_net_sample[1], 0) / dt, 1)
        prev_net_sample = net_sample
        if mode == "shirudo_xdp":
            total_rx = t.get(0, 0)
            syn_drop = t.get(3, 0) + t.get(8, 0) + t.get(10, 0)
            udp_drop = t.get(4, 0) + t.get(15, 0) + t.get(16, 0)
            icmp_drop = 0
            malformed_drop = t.get(14, 0) + t.get(5, 0)
            blacklist_drop = t.get(6, 0) + t.get(7, 0)
            closed_drop = t.get(9, 0)
            total_drop = syn_drop + udp_drop + malformed_drop + blacklist_drop + closed_drop
            total_pass = max(total_rx - total_drop, 0)
            autoban = len(bans)
        elif mode == "shirudo":
            total_rx = t.get(0, 0)
            total_pass = t.get(1, 0) + t.get(2, 0) + t.get(3, 0)
            malformed_drop = t.get(4, 0)
            blacklist_drop = t.get(5, 0)
            closed_drop = t.get(6, 0)
            syn_drop = t.get(7, 0)
            udp_drop = t.get(8, 0)
            icmp_drop = t.get(9, 0)
            total_drop = malformed_drop + blacklist_drop + closed_drop + syn_drop + udp_drop + icmp_drop + t.get(10, 0)
            autoban = t.get(11, 0)
        else:
            total_rx = total_pass = total_drop = syn_drop = udp_drop = icmp_drop = 0
            malformed_drop = blacklist_drop = closed_drop = autoban = 0

        if prev_rx is not None and prev_stats_mono is not None:
            stats_dt = max(now_mono - prev_stats_mono, 0.5)
            rx_pps = max(int((total_rx - prev_rx) / stats_dt), 0)
            pass_pps = max(int((total_pass - prev_pass) / stats_dt), 0)
            drop_pps = max(int((total_drop - prev_drop) / stats_dt), 0)
        else:
            rx_pps = pass_pps = drop_pps = 0
        prev_rx, prev_pass, prev_drop = total_rx, total_pass, total_drop
        prev_stats_mono = now_mono

        frame = {
            "timestamp": now,
            "cpuCores": os.cpu_count() or 1,
            "xdpAttached": check_xdp_attached(iface),
            "tcAttached": check_tc_attached(iface),
            "kernelTuningApplied": check_kernel_tuned(),
            "resources": {
                "cpuPercent": cpu_pct,
                "memoryUsedBytes": mem_used,
                "memoryTotalBytes": mem_total,
                "diskUsedBytes": disk_used,
                "diskTotalBytes": disk_total,
                "netInBps": net_in_bps,
                "netOutBps": net_out_bps,
            },
            "stats": {
                "totalRx": total_rx,
                "totalPass": total_pass,
                "totalDrop": total_drop,
                "rxPps": rx_pps,
                "passPps": pass_pps,
                "dropPps": drop_pps,
                "synDrop": syn_drop,
                "udpDrop": udp_drop,
                "icmpDrop": icmp_drop,
                "malformedDrop": malformed_drop,
                "blacklistDrop": blacklist_drop,
                "closedPortDrop": closed_drop,
                "autobanEvents": autoban,
            },
            "activeBans": bans,
            "bufferedOffline": False,
        }
        with STATE_LOCK:
            LAST_FRAME = frame
        enqueue_frame(conn, frame)

        if drop_pps >= 5:
            enqueue_audit(
                conn,
                {
                    "timestamp": now,
                    "eventType": "attack",
                    "vector": "XDP Kernel Filter",
                    "rxPps": rx_pps,
                    "dropPps": drop_pps,
                    "autobanCount": len(bans),
                    "bufferedOffline": False,
                    "message": f"Mitigated {drop_pps} drop/s across {rx_pps} rx/s ({len(bans)} active bans)",
                },
            )


def make_handler(conn, iface):
    class HealthHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def do_GET(self):
            if self.path != "/health":
                self.send_response(404)
                self.end_headers()
                return
            with STATE_LOCK:
                frame = dict(LAST_FRAME)
                sync_at = LAST_SYNC_AT
                err = LAST_ERR
            with DB_LOCK:
                p_frames = conn.execute("SELECT COUNT(*) FROM hub_sync_frames").fetchone()[0]
                p_audits = conn.execute("SELECT COUNT(*) FROM hub_sync_audits").fetchone()[0]
            payload = json.dumps(
                {
                    "status": "ok",
                    "agentVersion": AGENT_VERSION,
                    "iface": iface,
                    "xdpAttached": frame.get("xdpAttached", False),
                    "tcAttached": frame.get("tcAttached", False),
                    "kernelTuningApplied": frame.get("kernelTuningApplied", False),
                    "lastSyncAt": sync_at,
                    "lastError": err,
                    "pendingFrames": p_frames,
                    "pendingAudits": p_audits,
                    "latestResources": frame.get("resources", {}),
                    "latestStats": frame.get("stats", {}),
                }
            ).encode("utf-8")
            hooks_ok = frame.get("xdpAttached", False) and frame.get("tcAttached", False)
            payload_obj = json.loads(payload)
            payload_obj["status"] = "ok" if hooks_ok and not err else "degraded"
            payload = json.dumps(payload_obj).encode("utf-8")
            self.send_response(200 if hooks_ok and not err else 503)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(payload)

    return HealthHandler


def main():
    cfg = load_config()
    if not cfg["hub_url"] or not cfg["api_key"]:
        raise SystemExit(f"AVELIX_HUB_URL and AVELIX_API_KEY required in {DEFAULT_ENV_FILE}")
    conn = init_db(cfg["db_path"])
    iface = detect_iface()
    enqueue_audit(
        conn,
        {
            "timestamp": int(time.time()),
            "eventType": "optimization",
            "vector": f"{cfg['shield_type']} Profile",
            "rxPps": 0,
            "dropPps": 0,
            "autobanCount": 0,
            "bufferedOffline": False,
            "message": f"AvelixShield local agent installed on {iface} ({cfg['shield_type']} port {cfg['target_port']}) with SQLite WAL buffer.",
        },
    )
    threading.Thread(target=collector_loop, args=(conn, iface), daemon=True).start()
    threading.Thread(target=sync_loop, args=(conn,), daemon=True).start()
    threading.Thread(target=heartbeat_loop, args=(conn, iface), daemon=True).start()

    class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True

    srv = ThreadedHTTPServer((DEFAULT_LISTEN_HOST, DEFAULT_LISTEN_PORT), make_handler(conn, iface))
    srv.serve_forever()


if __name__ == "__main__":
    main()

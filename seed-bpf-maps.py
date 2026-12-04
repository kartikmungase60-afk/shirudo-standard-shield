#!/usr/bin/env python3
"""Snapshot & seed Shirudo BPF maps (allowed_ports, allow_v4, cfg_map) before/after XDP attach."""

from __future__ import annotations

import argparse
import glob
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import urllib.parse

PIN_DIR = os.environ.get("PIN_DIR", "/sys/fs/bpf/shirudo")
ENV_FILE = os.environ.get("AVELIX_ENV_FILE", "/etc/avelix-shield/.env")
SNAPSHOT_FILE = os.environ.get("AVELIX_PORT_SNAPSHOT", "/var/lib/avelix/ports-snapshot.json")


def find_bpftool():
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
                    return candidate
            except Exception:
                pass
    return None


def load_env():
    env = {}
    if os.path.exists(ENV_FILE):
        with open(ENV_FILE, "r", encoding="utf-8") as fh:
            for line in fh:
                s = line.strip()
                if not s or s.startswith("#") or "=" not in s:
                    continue
                k, v = s.split("=", 1)
                env[k.strip()] = v.strip().strip('"').strip("'")
    for k in [
        "AVELIX_HUB_URL",
        "AVELIX_SHIELD_TYPE",
        "AVELIX_TARGET_PORT",
        "AVELIX_BAN_TTL_SEC",
        "AVELIX_BAN_SYN_PPS",
        "AVELIX_BAN_UDP_PPS",
        "AVELIX_BAN_ICMP_PPS",
        "AVELIX_BAN_TOTAL_PPS",
        "AVELIX_SOFT_UDP_PPS",
        "AVELIX_SOFT_UDP_KBPS",
        "AVELIX_GLOBAL_SYN_PPS",
        "AVELIX_GLOBAL_SYN_BURST",
        "AVELIX_GLOBAL_ACK_PPS",
        "AVELIX_GLOBAL_ACK_BURST",
        "AVELIX_GLOBAL_UDP_PPS",
        "AVELIX_GLOBAL_UDP_BURST",
        "AVELIX_GLOBAL_UDP_KBPS",
        "AVELIX_GLOBAL_ICMP_PPS",
        "AVELIX_GLOBAL_ICMP_BURST",
        "AVELIX_TCP_SMALL_BAN_PPS",
    ]:
        if os.environ.get(k):
            env[k] = os.environ[k].strip()
    return env


def env_int(env: dict, key: str, default: int, min_val: int = 1) -> int:
    raw = env.get(key)
    if raw is None or raw == "":
        return default
    try:
        val = int(raw)
        return val if val >= min_val else default
    except ValueError:
        return default


def hex_bytes(raw: bytes) -> list[str]:
    return [f"{b:02x}" for b in raw]


def run_bpftool(bpftool, args):
    subprocess.run([bpftool, *args], check=True, stdout=subprocess.DEVNULL)


def detect_ssh_ports() -> set[int]:
    ports = {22}
    for path in ["/etc/ssh/sshd_config", *sorted(glob.glob("/etc/ssh/sshd_config.d/*.conf"))]:
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    m = re.match(r"^\s*Port\s+(\d+)", line, re.IGNORECASE)
                    if m:
                        p = int(m.group(1))
                        if 1 <= p <= 65535:
                            ports.add(p)
        except OSError:
            pass
    try:
        out = subprocess.check_output(["ss", "-H", "-ltnp"], text=True, timeout=3)
        for line in out.splitlines():
            if "sshd" in line:
                parts = line.split()
                if len(parts) >= 4:
                    m = re.search(r":(\d+)$", parts[3])
                    if m:
                        ports.add(int(m.group(1)))
    except Exception:
        pass
    return ports


def detect_listening_ports() -> list[tuple[int, int]]:
    results = []
    for flag, proto in [("-ltn", 6), ("-lun", 17)]:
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
                if m:
                    p = int(m.group(1))
                    if 1 <= p < 32768:
                        results.append((p, proto))
        except Exception:
            pass
    return results


def detect_admin_ips(hub_url: str, ssh_ports: set[int] | None = None) -> set[str]:
    ips = set()
    for var in ["SSH_CLIENT", "SSH_CONNECTION"]:
        val = os.environ.get(var, "").strip()
        if val:
            ips.add(val.split()[0])
    for ssh_port in sorted(ssh_ports or {22}):
        try:
            out = subprocess.check_output(
                ["ss", "-H", "-tn", "state", "established", "(", "sport", "=", f":{ssh_port}", ")"],
                text=True,
                timeout=3,
            )
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 4:
                    ip = re.sub(r":\d+$", "", parts[3]).strip("[]")
                    if ip.startswith("::ffff:"):
                        ip = ip[7:]
                    ips.add(ip)
        except Exception:
            pass
    if hub_url:
        try:
            host = urllib.parse.urlparse(hub_url).hostname
            if host:
                for res in socket.getaddrinfo(host, None, socket.AF_INET):
                    ips.add(res[4][0])
        except Exception:
            pass
    valid = set()
    for ip in ips:
        try:
            socket.inet_aton(ip)
            valid.add(ip)
        except OSError:
            pass
    return valid


def collect_target_ports(env: dict[str, str]) -> set[tuple[int, int]]:
    shield_type = env.get("AVELIX_SHIELD_TYPE", "API")
    try:
        target_port = int(env.get("AVELIX_TARGET_PORT", "443"))
    except ValueError:
        target_port = 443

    ports: set[tuple[int, int]] = set()
    for p in detect_ssh_ports():
        ports.add((p, 6))
    # Always allow Wings SFTP (2022/tcp) and Wings HTTP/Panel (8080/tcp) alongside target/web ports
    ports.add((2022, 6))
    ports.add((8080, 6))
    if 1 <= target_port <= 65535:
        ports.add((target_port, 6))
        if shield_type == "Tunneling":
            ports.add((target_port, 17))
    if shield_type == "API":
        ports.add((80, 6))
        ports.add((443, 6))
    for p, proto in detect_listening_ports():
        ports.add((p, proto))

    if os.path.exists(SNAPSHOT_FILE):
        try:
            with open(SNAPSHOT_FILE, "r", encoding="utf-8") as fh:
                snap = json.load(fh)
            for item in snap.get("ports", []):
                p_num = int(item["port"])
                pr_num = int(item["proto"])
                # Never re-open stale closed UDP snapshot ports unless Tunneling or actively listening
                if pr_num == 17 and shield_type != "Tunneling":
                    continue
                ports.add((p_num, pr_num))
        except Exception:
            pass
    return ports


def save_snapshot(ports: set[tuple[int, int]]):
    snap_dir = os.path.dirname(SNAPSHOT_FILE)
    if snap_dir:
        os.makedirs(snap_dir, exist_ok=True)
    payload = {
        "ports": [{"port": p, "proto": pr} for p, pr in sorted(ports)],
    }
    with open(SNAPSHOT_FILE, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)


def ensure_firewall_allows(ports: set[tuple[int, int]]):
    # Ensure ufw/iptables never blocks snapshotted open ports if active with default DROP
    ufw = shutil.which("ufw")
    if ufw:
        try:
            st = subprocess.check_output([ufw, "status"], text=True, timeout=3)
            if "Status: active" in st:
                for p, proto in sorted(ports):
                    pr_name = "tcp" if proto == 6 else "udp"
                    subprocess.run([ufw, "allow", f"{p}/{pr_name}"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception:
            pass
    ipt = shutil.which("iptables")
    if ipt:
        try:
            out = subprocess.check_output([ipt, "-S", "INPUT"], text=True, timeout=3)
            if "-P INPUT DROP" in out:
                for p, proto in sorted(ports):
                    pr_name = "tcp" if proto == 6 else "udp"
                    chk = subprocess.run([ipt, "-C", "INPUT", "-p", pr_name, "--dport", str(p), "-j", "ACCEPT"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    if chk.returncode != 0:
                        subprocess.run([ipt, "-I", "INPUT", "1", "-p", pr_name, "--dport", str(p), "-j", "ACCEPT"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception:
            pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--snapshot", action="store_true", help="Only snapshot current listening ports before service changes")
    parser.add_argument("--stage", action="store_true", help="Populate candidate maps without modifying the host firewall or snapshot")
    parser.add_argument("--host-only", action="store_true", help="Apply host firewall and snapshot after activation")
    args = parser.parse_args()

    env = load_env()
    ports_to_allow = collect_target_ports(env)

    if args.snapshot:
        save_snapshot(ports_to_allow)
        print(json.dumps({"snapshotPorts": sorted([f"{p}/{'tcp' if pr == 6 else 'udp'}" for p, pr in ports_to_allow])}))
        return

    if not args.stage:
        save_snapshot(ports_to_allow)
        ensure_firewall_allows(ports_to_allow)
    if args.host_only:
        return

    bpftool = os.environ.get("BPFTOOL") or find_bpftool()
    if not bpftool or not os.path.isdir(PIN_DIR):
        if args.stage:
            raise RuntimeError("candidate map directory or bpftool unavailable")
        return

    shield_type = env.get("AVELIX_SHIELD_TYPE", "API")
    allowed_map = os.path.join(PIN_DIR, "allowed_ports")
    if os.path.exists(allowed_map):
        try:
            dump_out = subprocess.check_output([bpftool, "-j", "map", "dump", "pinned", allowed_map], text=True, timeout=3)
            for row in json.loads(dump_out):
                raw_key = row.get("key")
                if isinstance(raw_key, list) and len(raw_key) >= 3:
                    kbytes = bytes(int(x, 16) for x in raw_key[:4])
                    existing_port, existing_proto = struct.unpack("<HB", kbytes[:3])
                    if existing_proto == 17 and (existing_port, 17) not in ports_to_allow:
                        run_bpftool(bpftool, ["map", "delete", "pinned", allowed_map, "key", "hex", *hex_bytes(kbytes)])
        except Exception:
            pass
        for port, proto in sorted(ports_to_allow):
            key = struct.pack("<HBB", port, proto, 0)
            run_bpftool(
                bpftool,
                ["map", "update", "pinned", allowed_map, "key", "hex", *hex_bytes(key), "value", "hex", "01"],
            )

    allow_map = os.path.join(PIN_DIR, "allow_v4")
    if os.path.exists(allow_map):
        for ip in sorted(detect_admin_ips(env.get("AVELIX_HUB_URL", ""), detect_ssh_ports())):
            key = struct.pack("<I", 32) + socket.inet_aton(ip)
            run_bpftool(
                bpftool,
                ["map", "update", "pinned", allow_map, "key", "hex", *hex_bytes(key), "value", "hex", "01"],
            )

    cfg_map = os.path.join(PIN_DIR, "cfg_map")
    if os.path.exists(cfg_map):
        enforce_mc = 1 if shield_type == "Plugin" else 0
        is_tunnel = shield_type == "Tunneling"
        ban_ttl_sec = env_int(env, "AVELIX_BAN_TTL_SEC", 300, 10)
        # Match struct shield_cfg (80 bytes) in xdp_ddos.h
        cfg_bytes = struct.pack(
            "<QQIIIIIIIIIIIIIIBBHHH",
            ban_ttl_sec * 1_000_000_000,                                   # ban_ttl_ns
            180_000_000_000,                                               # flow_ttl_ns
            env_int(env, "AVELIX_BAN_SYN_PPS", 25),                        # ban_syn_pps
            env_int(env, "AVELIX_BAN_UDP_PPS", 150 if is_tunnel else 40),  # ban_udp_pps
            env_int(env, "AVELIX_BAN_ICMP_PPS", 10),                       # ban_icmp_pps
            env_int(env, "AVELIX_BAN_TOTAL_PPS", 5000 if is_tunnel else 3000),  # ban_total_pps
            5,                                                             # ban_malformed_pps
            env_int(env, "AVELIX_SOFT_UDP_PPS", 5),                        # soft_udp_pps
            env_int(env, "AVELIX_SOFT_UDP_KBPS", 2048 if is_tunnel else 512),   # soft_udp_kbps
            env_int(env, "AVELIX_GLOBAL_SYN_PPS", 800),                    # global_syn_pps
            env_int(env, "AVELIX_GLOBAL_SYN_BURST", 150),                  # global_syn_burst
            env_int(env, "AVELIX_GLOBAL_UDP_PPS", 2500 if is_tunnel else 300),   # global_udp_pps
            env_int(env, "AVELIX_GLOBAL_UDP_BURST", 500 if is_tunnel else 60),   # global_udp_burst
            env_int(env, "AVELIX_GLOBAL_UDP_KBPS", 8192 if is_tunnel else 1024), # global_udp_kbps
            env_int(env, "AVELIX_GLOBAL_ICMP_PPS", 40),                    # global_icmp_pps
            env_int(env, "AVELIX_GLOBAL_ICMP_BURST", 15),                  # global_icmp_burst
            enforce_mc,                                                    # enforce_tcpshield_mc
            0,                                                             # enable_closed_port_drop (UDP closed-port drops enforced directly)
            env_int(env, "AVELIX_GLOBAL_ACK_PPS", 250),                    # global_ack_pps
            env_int(env, "AVELIX_GLOBAL_ACK_BURST", 50),                   # global_ack_burst
            env_int(env, "AVELIX_TCP_SMALL_BAN_PPS", 4000 if is_tunnel else 1200),  # tcp_small_ban_pps
        )
        run_bpftool(
            bpftool,
            [
                "map", "update", "pinned", cfg_map,
                "key", "hex", "00", "00", "00", "00",
                "value", "hex", *hex_bytes(cfg_bytes),
            ],
        )

    print(json.dumps({"seededPorts": sorted([f"{p}/{'tcp' if pr == 6 else 'udp'}" for p, pr in ports_to_allow])}))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Snapshot & seed Shirudo BPF maps (allowed_ports, allow_v4, cfg_map) before/after XDP attach."""

from __future__ import annotations

import argparse
import glob
import ipaddress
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
POLICY_FILE = os.environ.get("AVELIX_POLICY_FILE", "/etc/avelix-shield/policy.json")
LAST_GOOD_POLICY_FILE = POLICY_FILE + ".last_good"
ALLOW_TRUSTED_RATE = 3
ALLOW_PROXY_HTTP = 4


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
    for flag, proto in [("-ltnp", 6), ("-lunp", 17)]:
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
                    is_named_srv = any(tok in line for tok in ("docker-proxy", "java", "wings", "nginx", "caddy", "sshd"))
                    if (1 <= p < 32768) or (32768 <= p <= 65535 and is_named_srv):
                        results.append((p, proto))
        except Exception:
            pass
    return results


def detect_admin_ips(hub_url: str = "", ssh_ports: set[int] | None = None) -> set[str]:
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
    valid = set()
    for ip in ips:
        try:
            socket.inet_aton(ip)
            valid.add(ip)
        except OSError:
            pass
    return valid


def validate_policy(data: object) -> dict:
    if (not isinstance(data, dict) or not isinstance(data.get("portRules"), list)
            or not isinstance(data.get("filterConfig"), dict)
            or not isinstance(data["filterConfig"].get("autoUnlockPorts"), bool)):
        raise ValueError("policy must contain portRules[], filterConfig{}, and boolean autoUnlockPorts")
    trusted = data["filterConfig"].get("trustedIps", [])
    if not isinstance(trusted, list) or any(not isinstance(item, str) for item in trusted):
        raise ValueError("policy filterConfig.trustedIps must be a list of CIDR strings")
    if "trustCloudflareHttp" in data["filterConfig"] and not isinstance(data["filterConfig"]["trustCloudflareHttp"], bool):
        raise ValueError("policy filterConfig.trustCloudflareHttp must be boolean")
    return data


def read_policy_file(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        return validate_policy(json.load(fh))


def load_policy(bootstrap: bool = False) -> dict:
    primary_error = None
    try:
        return read_policy_file(POLICY_FILE)
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
        primary_error = exc
    try:
        return read_policy_file(LAST_GOOD_POLICY_FILE)
    except FileNotFoundError:
        if not bootstrap:
            raise ValueError("policy.json and verified policy.json.last_good are missing; refusing to change BPF maps")
    except (ValueError, json.JSONDecodeError) as exc:
        raise ValueError(f"policy.json.last_good is invalid; refusing to change BPF maps: {exc}") from exc
    if not isinstance(primary_error, FileNotFoundError):
        raise ValueError(f"policy.json is invalid; bootstrap cannot override it: {primary_error}")
    if not bootstrap:
        raise ValueError(f"policy.json is missing or invalid and no verified last-good policy is available: {primary_error}")
    raw = os.environ.get("AVELIX_BOOTSTRAP_AUTO_UNLOCK_PORTS", "false").lower()
    if raw not in ("true", "false"):
        raise ValueError("AVELIX_BOOTSTRAP_AUTO_UNLOCK_PORTS must be true or false")
    return {"portRules": [], "filterConfig": {"autoUnlockPorts": raw == "true", "trustedIps": []}}


def parse_port_rules(policy: dict) -> tuple[set[tuple[int, int]], set[tuple[int, int]]]:
    enabled: set[tuple[int, int]] = set()
    disabled: set[tuple[int, int]] = set()
    for rule in policy.get("portRules") or []:
        if not isinstance(rule, dict):
            continue
        try:
            port_num = int(rule.get("port", 0))
        except (TypeError, ValueError):
            continue
        if not (1 <= port_num <= 65535):
            continue
        proto_str = str(rule.get("protocol", "tcp")).strip().lower()
        protos = [6, 17] if proto_str == "both" else ([17] if proto_str == "udp" else [6])
        is_enabled = bool(rule.get("enabled", True))
        for pr in protos:
            if is_enabled:
                enabled.add((port_num, pr))
            else:
                disabled.add((port_num, pr))
    # Enabled beats disabled if duplicate rule rows exist; SSH guard happens downstream
    disabled -= enabled
    return enabled, disabled


def collect_target_ports(env: dict[str, str], policy: dict | None = None) -> tuple[set[tuple[int, int]], set[tuple[int, int]]]:
    if policy is None:
        policy = {"portRules": [], "filterConfig": {"autoUnlockPorts": False}}
    filter_cfg = policy.get("filterConfig") if isinstance(policy.get("filterConfig"), dict) else {}
    auto_unlock = bool(filter_cfg.get("autoUnlockPorts", False))

    shield_type = env.get("AVELIX_SHIELD_TYPE", "API")
    try:
        target_port = int(env.get("AVELIX_TARGET_PORT", "443"))
    except ValueError:
        target_port = 443

    ssh_locked: set[tuple[int, int]] = {(p, 6) for p in detect_ssh_ports()}
    ports: set[tuple[int, int]] = set(ssh_locked)
    # Keep Wings SFTP (2022/tcp) and Wings HTTP/Panel (8080/tcp) alongside target/web ports unless explicitly disabled
    ports.add((2022, 6))
    ports.add((8080, 6))
    if 1 <= target_port <= 65535:
        ports.add((target_port, 6))
        if shield_type == "Tunneling":
            ports.add((target_port, 17))
    if shield_type == "API":
        ports.add((80, 6))
        ports.add((443, 6))

    if auto_unlock:
        for p, proto in detect_listening_ports():
            ports.add((p, proto))

    enabled_rules, disabled_rules = parse_port_rules(policy)
    ports |= enabled_rules
    effective_disabled = disabled_rules - ssh_locked
    ports -= effective_disabled
    ports |= ssh_locked
    return ports, effective_disabled


def save_snapshot(ports: set[tuple[int, int]]):
    snap_dir = os.path.dirname(SNAPSHOT_FILE)
    if snap_dir:
        os.makedirs(snap_dir, exist_ok=True)
    payload = {
        "ports": [{"port": p, "proto": pr} for p, pr in sorted(ports)],
    }
    with open(SNAPSHOT_FILE, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)


def ensure_firewall_allows(ports: set[tuple[int, int]], disabled_ports: set[tuple[int, int]] | None = None):
    disabled_ports = disabled_ports or set()
    # Ensure ufw/iptables never blocks snapshotted open ports if active with default DROP,
    # and clean up stale firewall accepts for ports explicitly disabled in policy.
    ufw = shutil.which("ufw")
    if ufw:
        try:
            st = subprocess.check_output([ufw, "status"], text=True, timeout=3)
            if "Status: active" in st:
                for p, proto in sorted(ports):
                    pr_name = "tcp" if proto == 6 else "udp"
                    subprocess.run([ufw, "allow", f"{p}/{pr_name}"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                for p, proto in sorted(disabled_ports):
                    if (p, proto) not in ports:
                        pr_name = "tcp" if proto == 6 else "udp"
                        subprocess.run([ufw, "delete", "allow", f"{p}/{pr_name}"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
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
                for p, proto in sorted(disabled_ports):
                    if (p, proto) not in ports:
                        pr_name = "tcp" if proto == 6 else "udp"
                        subprocess.run([ipt, "-D", "INPUT", "-p", pr_name, "--dport", str(p), "-j", "ACCEPT"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception:
            pass


def resolve_filter_settings(
    env: dict[str, str],
    policy: dict,
    shield_type: str,
    ports_to_allow: set[tuple[int, int]] | None = None,
) -> dict[str, int]:
    fc = policy.get("filterConfig") if isinstance(policy.get("filterConfig"), dict) else {}
    profile_mode = str(fc.get("profileMode") or "auto").strip().lower()
    has_mc_ports = any((19132 <= p <= 19200) or (25500 <= p <= 25600) for p, _ in (ports_to_allow or set()))
    if profile_mode == "auto":
        if shield_type == "Plugin" or has_mc_ports:
            resolved_mode = "minecraft"
        elif shield_type == "Tunneling":
            resolved_mode = "tunnel"
        else:
            resolved_mode = "web"
    else:
        resolved_mode = profile_mode

    is_tunnel = resolved_mode == "tunnel"
    is_mc = resolved_mode == "minecraft"

    defaults = {
        "ban_ttl_sec": 120 if (is_mc or is_tunnel) else 180,
        "ban_syn_pps": 60 if is_tunnel else (50 if is_mc else env_int(env, "AVELIX_BAN_SYN_PPS", 35)),
        "ban_udp_pps": 250 if is_tunnel else (300 if is_mc else env_int(env, "AVELIX_BAN_UDP_PPS", 50)),
        "ban_icmp_pps": env_int(env, "AVELIX_BAN_ICMP_PPS", 10),
        "ban_total_pps": 10000 if (is_mc or is_tunnel) else env_int(env, "AVELIX_BAN_TOTAL_PPS", 4500),
        "soft_udp_pps": 60 if is_tunnel else (50 if is_mc else env_int(env, "AVELIX_SOFT_UDP_PPS", 10)),
        "soft_udp_kbps": 4096 if (is_mc or is_tunnel) else env_int(env, "AVELIX_SOFT_UDP_KBPS", 768),
        "global_syn_pps": 1500 if (is_mc or is_tunnel) else env_int(env, "AVELIX_GLOBAL_SYN_PPS", 900),
        "global_syn_burst": 300 if (is_mc or is_tunnel) else env_int(env, "AVELIX_GLOBAL_SYN_BURST", 180),
        "global_udp_pps": 4000 if is_tunnel else (3000 if is_mc else env_int(env, "AVELIX_GLOBAL_UDP_PPS", 450)),
        "global_udp_burst": 800 if is_tunnel else (600 if is_mc else env_int(env, "AVELIX_GLOBAL_UDP_BURST", 90)),
        "global_udp_kbps": 16384 if is_tunnel else (8192 if is_mc else env_int(env, "AVELIX_GLOBAL_UDP_KBPS", 2048)),
        "global_icmp_pps": env_int(env, "AVELIX_GLOBAL_ICMP_PPS", 40),
        "global_icmp_burst": env_int(env, "AVELIX_GLOBAL_ICMP_BURST", 15),
        "global_ack_pps": 800 if (is_mc or is_tunnel) else env_int(env, "AVELIX_GLOBAL_ACK_PPS", 300),
        "global_ack_burst": 200 if (is_mc or is_tunnel) else env_int(env, "AVELIX_GLOBAL_ACK_BURST", 60),
        "tcp_small_ban_pps": 6000 if (is_mc or is_tunnel) else env_int(env, "AVELIX_TCP_SMALL_BAN_PPS", 1500),
    }

    override_map = {
        "banTtlSec": ("ban_ttl_sec", 10, 86400),
        "banSynPps": ("ban_syn_pps", 5, 100000),
        "banUdpPps": ("ban_udp_pps", 5, 100000),
        "banTotalPps": ("ban_total_pps", 100, 1000000),
        "softUdpPps": ("soft_udp_pps", 1, 100000),
        "globalSynPps": ("global_syn_pps", 20, 1000000),
        "globalUdpPps": ("global_udp_pps", 20, 1000000),
    }
    for json_key, (cfg_key, min_v, max_v) in override_map.items():
        if json_key in fc and fc[json_key] is not None:
            try:
                val = int(fc[json_key])
                if min_v <= val <= max_v:
                    defaults[cfg_key] = val
            except (TypeError, ValueError):
                pass

    if "requireTcpShieldForMc" in fc and fc["requireTcpShieldForMc"] is not None:
        defaults["enforce_mc"] = 1 if bool(fc["requireTcpShieldForMc"]) else 0
    else:
        defaults["enforce_mc"] = 1 if (shield_type == "Plugin" or env.get("AVELIX_ENFORCE_TCPSHIELD_MC") == "1") else 0

    if "closedPortBlocking" in fc and fc["closedPortBlocking"] is not None:
        defaults["enable_closed_port_drop"] = 1 if bool(fc["closedPortBlocking"]) else 0
    else:
        defaults["enable_closed_port_drop"] = 0

    if is_mc and profile_mode == "auto":
        # Auto mode on game nodes guarantees safe floors for Minecraft / Geyser / VoiceChat players
        defaults["ban_udp_pps"] = max(defaults["ban_udp_pps"], 300)
        defaults["ban_total_pps"] = max(defaults["ban_total_pps"], 10000)
        defaults["ban_syn_pps"] = max(defaults["ban_syn_pps"], 50)
        defaults["tcp_small_ban_pps"] = max(defaults["tcp_small_ban_pps"], 6000)
        defaults["global_udp_pps"] = max(defaults["global_udp_pps"], 3000)

    return defaults


def collect_trusted_cidrs(env: dict[str, str], policy: dict) -> list[tuple[int, str]]:
    entries: list[tuple[int, str]] = []
    seen: set[tuple[int, str]] = set()
    for ip in sorted(detect_admin_ips(env.get("AVELIX_HUB_URL", ""), detect_ssh_ports())):
        item = (32, ip)
        if item not in seen:
            seen.add(item)
            entries.append(item)
    fc = policy.get("filterConfig") if isinstance(policy.get("filterConfig"), dict) else {}
    for raw in fc.get("trustedIps") or []:
        if not isinstance(raw, str):
            continue
        candidate = raw.strip()
        if not candidate:
            continue
        try:
            net = ipaddress.IPv4Network(candidate, strict=False)
            item = (net.prefixlen, str(net.network_address))
            if item not in seen:
                seen.add(item)
                entries.append(item)
        except ValueError:
            pass
    return entries


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--snapshot", action="store_true", help="Only snapshot current listening ports before service changes")
    parser.add_argument("--stage", action="store_true", help="Populate candidate maps without modifying the host firewall or snapshot")
    parser.add_argument("--host-only", action="store_true", help="Apply host firewall and snapshot after activation")
    parser.add_argument("--bootstrap", action="store_true", help="Allow a no-policy initial install using explicit bootstrap defaults")
    args = parser.parse_args()

    env = load_env()
    policy = load_policy(bootstrap=args.bootstrap)
    ports_to_allow, disabled_ports = collect_target_ports(env, policy)

    if args.snapshot:
        save_snapshot(ports_to_allow)
        print(json.dumps({"snapshotPorts": sorted([f"{p}/{'tcp' if pr == 6 else 'udp'}" for p, pr in ports_to_allow])}))
        return

    if not args.stage:
        save_snapshot(ports_to_allow)
        ensure_firewall_allows(ports_to_allow, disabled_ports)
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
                    if (existing_port, existing_proto) not in ports_to_allow:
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
        desired: dict[tuple[int, str], int] = {}
        fc = policy["filterConfig"]
        for prefixlen, net_ip in collect_trusted_cidrs(env, policy):
            desired[(prefixlen, net_ip)] = ALLOW_TRUSTED_RATE
        if fc.get("trustCloudflareHttp", False):
            try:
                response = subprocess.check_output(["curl", "-fsSL", "--max-time", "8", "https://www.cloudflare.com/ips-v4"], text=True)
                for cidr in response.splitlines():
                    network = ipaddress.IPv4Network(cidr.strip(), strict=False)
                    desired[(network.prefixlen, str(network.network_address))] = ALLOW_PROXY_HTTP
            except (OSError, subprocess.SubprocessError, ValueError) as exc:
                raise RuntimeError(f"Cloudflare trust is enabled but its IPv4 ranges could not be validated: {exc}") from exc
        dump_out = subprocess.check_output([bpftool, "-j", "map", "dump", "pinned", allow_map], text=True, timeout=3)
        for row in json.loads(dump_out):
            raw_key = row.get("key")
            if not isinstance(raw_key, list) or len(raw_key) < 8:
                raise ValueError("bpftool returned malformed allow_v4 key; refusing partial reconciliation")
            key_bytes = bytes(int(x, 16) for x in raw_key[:8])
            prefixlen = struct.unpack("<I", key_bytes[:4])[0]
            net_ip = socket.inet_ntoa(key_bytes[4:8])
            if (prefixlen, net_ip) not in desired:
                run_bpftool(bpftool, ["map", "delete", "pinned", allow_map, "key", "hex", *hex_bytes(key_bytes)])
        for (prefixlen, net_ip), role in desired.items():
            key = struct.pack("<I", prefixlen) + socket.inet_aton(net_ip)
            run_bpftool(
                bpftool,
                ["map", "update", "pinned", allow_map, "key", "hex", *hex_bytes(key), "value", "hex", f"{role:02x}"],
            )

    cfg_map = os.path.join(PIN_DIR, "cfg_map")
    if os.path.exists(cfg_map):
        s = resolve_filter_settings(env, policy, shield_type, ports_to_allow)
        # Match struct shield_cfg (80 bytes) in xdp_ddos.h
        cfg_bytes = struct.pack(
            "<QQIIIIIIIIIIIIIIBBHHH",
            s["ban_ttl_sec"] * 1_000_000_000,   # ban_ttl_ns
            180_000_000_000,                    # flow_ttl_ns
            s["ban_syn_pps"],                   # ban_syn_pps
            s["ban_udp_pps"],                   # ban_udp_pps
            s["ban_icmp_pps"],                  # ban_icmp_pps
            s["ban_total_pps"],                 # ban_total_pps
            5,                                  # ban_malformed_pps
            s["soft_udp_pps"],                  # soft_udp_pps
            s["soft_udp_kbps"],                 # soft_udp_kbps
            s["global_syn_pps"],                # global_syn_pps
            s["global_syn_burst"],              # global_syn_burst
            s["global_udp_pps"],                # global_udp_pps
            s["global_udp_burst"],              # global_udp_burst
            s["global_udp_kbps"],               # global_udp_kbps
            s["global_icmp_pps"],               # global_icmp_pps
            s["global_icmp_burst"],             # global_icmp_burst
            s["enforce_mc"],                    # enforce_tcpshield_mc
            s["enable_closed_port_drop"],       # enable_closed_port_drop
            s["global_ack_pps"],                # global_ack_pps
            s["global_ack_burst"],              # global_ack_burst
            s["tcp_small_ban_pps"],             # tcp_small_ban_pps
        )
        run_bpftool(
            bpftool,
            [
                "map", "update", "pinned", cfg_map,
                "key", "hex", "00", "00", "00", "00",
                "value", "hex", *hex_bytes(cfg_bytes),
            ],
        )

    print(json.dumps({
        "seededPorts": sorted([f"{p}/{'tcp' if pr == 6 else 'udp'}" for p, pr in ports_to_allow]),
        "disabledPorts": sorted([f"{p}/{'tcp' if pr == 6 else 'udp'}" for p, pr in disabled_ports]),
    }))


if __name__ == "__main__":
    main()

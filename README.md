# Shirudo Standard Shield

Pre-configured eBPF/XDP ingress filter, TC egress UDP tracker, volumetric/PPS rate limiter, dynamic autoban engine, and Avelix Local AI runtime dependencies.

## Safety & Auto-Restore Guarantees

- **Pre-Attach Port Snapshot (`seed-bpf-maps.py --snapshot`):** Records all active listening TCP/UDP ports (`< 32768`), SSH ports (`22` + `sshd_config`), `AVELIX_TARGET_PORT`, and HTTP/HTTPS (`80/tcp`, `443/tcp+udp`) before stopping services or reconfiguring the network/XDP stack.
- **Pre-Attach Map Seeding & Kernel Fail-Safe (`enable_closed_port_drop`):** Closed-port filtering in `xdp_ddos.bpf.c` defaults to disabled (`0`) until `seed-bpf-maps.py` populates `/sys/fs/bpf/shirudo/allowed_ports` and `allow_v4` (SSH peer + Hub IPs) *before* attaching XDP.
- **45-Second XDP Safety Watchdog:** `install.sh` arms a 45s auto-rollback watchdog (`xdp off`) while attaching XDP so a host can never remain locked out if interrupted.
- **Automatic Service & Port Reopen:** Any running web/proxy services paused during Step 2 (`nginx`, `apache2`, `caddy`, `haproxy`) are recorded and automatically restarted in Step 6, firewall (`ufw`/`iptables`) rules are re-verified, and `avelix-shield-agent.py` keeps `allowed_ports` synchronized every 30 seconds.

## Included Components

- `xdp_ddos.bpf.c` / `xdp_ddos.h` / `Makefile` — XDP ingress DDoS mitigation (SYN flood, UDP amplification, ICMP burst, malformed packets, closed-port enforcement, dynamic IP autoban/blacklist) and TC egress UDP socket tracker.
- `seed-bpf-maps.py` — Port/firewall snapshotter and pre-attach BPF map seeder (`allowed_ports`, `allow_v4`, `cfg_map`).
- `tracker/` — Userspace Go eBPF stats/autoban controller & systemd unit.
- `avelix-shield-agent.py` — Local telemetry, resource monitor, SQLite WAL offline buffer, periodic BPF port sync, and AvelixCloud sync daemon.
- `dependencies.json` — Machine-readable dependency specification read by Avelix AI (`POST /api/v1/ddos/analyze-repo`).
- `install-deps.sh` — Idempotent cross-distro dependency installer (`apt-get`, `dnf`, `yum`, `apk`).
- `install.sh` — Full build, XDP/TC attach with rollback watchdog, service auto-restart, and `/opt/avelix-shield` setup script.

## Quick Local AI Install

```bash
chmod +x install-deps.sh install.sh seed-bpf-maps.py
sudo ./install-deps.sh
sudo ./install.sh
```

# Shirudo Standard Shield

Pre-configured eBPF/XDP ingress filter, TC egress UDP tracker, volumetric/PPS rate limiter, dynamic autoban engine, and Avelix Local AI runtime dependencies.

## Included Components

- `xdp_ddos.bpf.c` / `xdp_ddos.h` / `Makefile` — XDP ingress DDoS mitigation (SYN flood, UDP amplification, ICMP burst, malformed packets, closed-port enforcement, dynamic IP autoban/blacklist) and TC egress UDP socket tracker.
- `tracker/` — Userspace Go eBPF stats/autoban controller & systemd unit.
- `avelix-shield-agent.py` — Local telemetry, resource monitor, SQLite WAL offline buffer, and AvelixCloud sync daemon.
- `dependencies.json` — Machine-readable dependency specification read by Avelix AI (`POST /api/v1/ddos/analyze-repo`).
- `install-deps.sh` — Idempotent cross-distro dependency installer (`apt-get`, `dnf`, `yum`, `apk`) used by Avelix Local AI and `agent.sh`.
- `install.sh` — Full build, XDP/TC attach, and `/opt/avelix-shield` setup script.

## Quick Local AI Install

```bash
chmod +x install-deps.sh install.sh
sudo ./install-deps.sh
sudo ./install.sh
```

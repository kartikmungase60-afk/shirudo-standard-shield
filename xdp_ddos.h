/* SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause */
#ifndef XDP_DDOS_H
#define XDP_DDOS_H

#include <linux/types.h>
#include <linux/bpf.h>

enum stat_idx {
    STAT_TOTAL_RX = 0,
    STAT_PASS = 1,
    STAT_ALLOWLIST_PASS = 2,
    STAT_UDP_FLOW_PASS = 3,
    STAT_MALFORMED_DROP = 4,
    STAT_BLACKLIST_DROP = 5,
    STAT_CLOSED_PORT_DROP = 6,
    STAT_SYN_LIMIT_DROP = 7,
    STAT_UDP_LIMIT_DROP = 8,
    STAT_ICMP_LIMIT_DROP = 9,
    STAT_GLOBAL_CAP_DROP = 10,
    STAT_AUTOBAN_EVENTS = 11,
    STAT_MAX = 16,
};

enum tb_class {
    TB_CLASS_SYN = 0,
    TB_CLASS_UDP = 1,
    TB_CLASS_ICMP = 2,
    TB_CLASS_ACK = 3,
    TB_CLASS_MAX = 4,
};

enum ban_reason {
    BAN_SYN_FLOOD = 1,
    BAN_UDP_FLOOD = 2,
    BAN_ICMP_FLOOD = 3,
    BAN_TOTAL_PPS = 4,
    BAN_MALFORMED = 5,
};

/* allow_v4 roles: full bypass is reserved; scoped roles never bypass parsing, ports, or global caps. */
enum allow_role {
    ALLOW_ADMIN_FULL = 1,
    ALLOW_TCPSHIELD_PROXY = 2,
    ALLOW_TRUSTED_RATE = 3,
    ALLOW_PROXY_HTTP = 4,
};

struct lpm_v4_key {
    __u32 prefixlen;
    __be32 addr;
};

struct port_key {
    __u16 port;     /* Host byte order */
    __u8  protocol; /* IPPROTO_TCP (6) or IPPROTO_UDP (17) */
    __u8  pad;
};

struct udp_flow_key {
    __be32 remote_ip;
    __be32 local_ip;
    __be16 remote_port;
    __be16 local_port;
};

struct udp_flow_val {
    __u64 expires_ns;
    __u64 packets;
    __u64 bytes;
};

struct blacklist_val {
    __u64 expires_ns; /* 0 = permanent */
    __u64 drops;
    __u32 reason;
    __u32 pad;
};

struct ip_rate_val {
    __u64 window_start_ns;
    __u64 last_seen_ns;
    __u64 udp_bytes;
    __u32 total_pkts;
    __u32 syn_pkts;
    __u32 udp_pkts;
    __u32 icmp_pkts;
    __u32 malformed_pkts;
    __u32 pad;
};

struct tb_bucket {
    struct bpf_spin_lock lock;
    __u32 pad;
    __u64 last_refill_ns;
    __u64 pkt_tokens;  /* scaled by 1000 */
    __u64 byte_tokens; /* bytes */
};

struct xdp_stat {
    __u64 packets;
    __u64 bytes;
};

struct shield_cfg {
    __u64 ban_ttl_ns;
    __u64 flow_ttl_ns;
    __u32 ban_syn_pps;
    __u32 ban_udp_pps;
    __u32 ban_icmp_pps;
    __u32 ban_total_pps;
    __u32 ban_malformed_pps;
    __u32 soft_udp_pps;
    __u32 soft_udp_kbps;
    __u32 global_syn_pps;
    __u32 global_syn_burst;
    __u32 global_udp_pps;
    __u32 global_udp_burst;
    __u32 global_udp_kbps;
    __u32 global_icmp_pps;
    __u32 global_icmp_burst;
    __u8  enforce_tcpshield_mc;    /* 1 = restrict 25565:25568 to ALLOW_TCPSHIELD_PROXY */
    __u8  enable_closed_port_drop; /* 1 = enforce allowed_ports allowlist */
    __u16 global_ack_pps;          /* global cap for unsolicited TCP ACK/PSH-ACK floods */
    __u16 global_ack_burst;
    __u16 tcp_small_ban_pps;       /* per-IP cap for small-pkt floods on established TCP flows */
};

#endif /* XDP_DDOS_H */

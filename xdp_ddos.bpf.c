// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/in.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "xdp_ddos.h"

#define ONE_SEC_NS         1000000000ULL
#define ONE_MS_NS          1000000ULL
#define EPHEMERAL_PORT_MIN 32768

struct vlan_hdr_min {
    __be16 h_vlan_TCI;
    __be16 h_vlan_encapsulated_proto;
};

struct l4_ports_min {
    __be16 source;
    __be16 dest;
};

struct icmphdr_min {
    __u8 type;
    __u8 code;
    __sum16 checksum;
    __be32 un;
};

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 2048);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_v4_key);
    __type(value, __u8);
} allow_v4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, struct port_key);
    __type(value, __u8);
} allowed_ports SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 131072);
    __type(key, __be32);
    __type(value, struct blacklist_val);
} blacklist_v4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct udp_flow_key);
    __type(value, struct udp_flow_val);
} udp_flows_v4 SEC(".maps");

struct tcp_flow_val {
    __u64 expires_ns;
    __u64 locally_initiated;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 131072);
    __type(key, struct udp_flow_key);
    __type(value, struct tcp_flow_val);
} tcp_flows_v4 SEC(".maps");

struct flow6_key {
    struct in6_addr remote_ip;
    struct in6_addr local_ip;
    __be16 remote_port;
    __be16 local_port;
    __u32 protocol;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct flow6_key);
    __type(value, __u64);
} client_flows_v6 SEC(".maps");

static __always_inline int is_ipv6_reply(struct ipv6hdr *ip, __be16 remote, __be16 local, __u64 now)
{
    struct flow6_key key = {
        .remote_ip = ip->saddr, .local_ip = ip->daddr, .remote_port = remote,
        .local_port = local, .protocol = ip->nexthdr,
    };
    __u64 *expires = bpf_map_lookup_elem(&client_flows_v6, &key);
    return expires && now < *expires;
}

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 262144);
    __type(key, __be32);
    __type(value, struct ip_rate_val);
} rate_v4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, TB_CLASS_MAX);
    __type(key, __u32);
    __type(value, struct tb_bucket);
} tb_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct shield_cfg);
} cfg_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, STAT_MAX);
    __type(key, __u32);
    __type(value, struct xdp_stat);
} stats SEC(".maps");

static __always_inline void count_stat(__u32 idx, __u64 bytes)
{
    struct xdp_stat *st = bpf_map_lookup_elem(&stats, &idx);
    if (st) {
        st->packets += 1;
        st->bytes += bytes;
    }
}

static __always_inline int is_bogon_or_martian(__be32 ip_be)
{
    __u32 ip = bpf_ntohl(ip_be);
    __u8 first = ip >> 24;

    if (first == 0 || first == 127 || first >= 224)
        return 1;
    if ((ip & 0xFFFF0000U) == 0xA9FE0000U && ip != 0xA9FEA9FEU)
        return 1;
    return 0;
}

_Static_assert(sizeof(struct shield_cfg) == 80, "shield_cfg must be 80 bytes");

static __always_inline int is_udp_amp_port(__u16 port)
{
    switch (port) {
    case 17:    /* QOTD */
    case 19:    /* Chargen */
    case 53:    /* DNS */
    case 111:   /* Portmapper/RPC */
    case 123:   /* NTP */
    case 137:   /* NetBIOS */
    case 161:   /* SNMP */
    case 389:   /* CLDAP */
    case 1900:  /* SSDP */
    case 3478:  /* STUN */
    case 3702:  /* WSD */
    case 5353:  /* mDNS */
    case 5683:  /* CoAP */
    case 11211: /* Memcached */
        return 1;
    default:
        return 0;
    }
}

static __always_inline int consume_bucket(__u32 cls, __u32 pps, __u32 burst,
                                          __u32 kbps, __u64 pkt_len, __u64 now)
{
    if (pps == 0 && kbps == 0)
        return 1;

    struct tb_bucket *tb = bpf_map_lookup_elem(&tb_map, &cls);
    if (!tb)
        return 1;

    __u32 eff_burst = burst ? burst : (pps ? pps : 256);
    __u64 max_pkt_tokens = (__u64)eff_burst * 1000ULL;
    __u64 max_byte_tokens = (__u64)kbps * 1024ULL;
    if (max_byte_tokens < 65536ULL)
        max_byte_tokens = 65536ULL;

    int allowed = 0;

    bpf_spin_lock(&tb->lock);

    if (tb->last_refill_ns == 0) {
        tb->last_refill_ns = now;
        tb->pkt_tokens = max_pkt_tokens;
        tb->byte_tokens = max_byte_tokens;
    } else if (now > tb->last_refill_ns) {
        __u64 elapsed = now - tb->last_refill_ns;
        if (elapsed >= ONE_MS_NS) {
            if (elapsed > 2ULL * ONE_SEC_NS)
                elapsed = 2ULL * ONE_SEC_NS;
            tb->last_refill_ns = now;

            if (pps > 0) {
                tb->pkt_tokens += (elapsed * (__u64)pps) / ONE_MS_NS;
                if (tb->pkt_tokens > max_pkt_tokens)
                    tb->pkt_tokens = max_pkt_tokens;
            }
            if (kbps > 0) {
                tb->byte_tokens += ((elapsed / 1000ULL) * (__u64)kbps * 1024ULL) / ONE_MS_NS;
                if (tb->byte_tokens > max_byte_tokens)
                    tb->byte_tokens = max_byte_tokens;
            }
        }
    }

    if ((pps == 0 || tb->pkt_tokens >= 1000ULL) &&
        (kbps == 0 || tb->byte_tokens >= pkt_len)) {
        if (pps > 0)
            tb->pkt_tokens -= 1000ULL;
        if (kbps > 0)
            tb->byte_tokens -= pkt_len;
        allowed = 1;
    }

    bpf_spin_unlock(&tb->lock);
    return allowed;
}

static __always_inline void dynamic_ban(__be32 src_ip, __u32 reason, __u64 ttl_ns,
                                        __u64 now, __u64 pkt_len)
{
    struct blacklist_val bval = {
        .expires_ns = now + (ttl_ns ? ttl_ns : 120ULL * ONE_SEC_NS),
        .drops = 1,
        .reason = reason,
    };
    bpf_map_update_elem(&blacklist_v4, &src_ip, &bval, BPF_ANY);
    count_stat(STAT_AUTOBAN_EVENTS, pkt_len);
}

SEC("tc")
int tc_egress_track(struct __sk_buff *skb)
{
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return TC_ACT_OK;

    __be16 h_proto = eth->h_proto;
    void *cur = eth + 1;

#pragma unroll
    for (int i = 0; i < 2; i++) {
        if (h_proto == bpf_htons(ETH_P_8021Q) ||
            h_proto == bpf_htons(ETH_P_8021AD)) {
            struct vlan_hdr_min *vh = cur;
            if ((void *)(vh + 1) > data_end)
                return TC_ACT_OK;
            h_proto = vh->h_vlan_encapsulated_proto;
            cur = vh + 1;
        }
    }

    __u32 zero = 0;
    struct shield_cfg *cfg = bpf_map_lookup_elem(&cfg_map, &zero);
    __u64 ttl = (cfg && cfg->flow_ttl_ns) ? cfg->flow_ttl_ns : (180ULL * ONE_SEC_NS);
    __u64 now = bpf_ktime_get_ns();

    if (h_proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip = cur;
        if ((void *)(ip + 1) > data_end)
            return TC_ACT_OK;
        struct l4_ports_min *ports = (void *)(ip + 1);
        if ((void *)(ports + 1) > data_end)
            return TC_ACT_OK;
        struct flow6_key key = {
            .remote_ip = ip->daddr, .local_ip = ip->saddr, .remote_port = ports->dest,
            .local_port = ports->source, .protocol = ip->nexthdr,
        };
        if (ip->nexthdr == IPPROTO_TCP) {
            struct tcphdr *tcp = (void *)ports;
            if ((void *)(tcp + 1) > data_end)
                return TC_ACT_OK;
            if (!(tcp->syn && !tcp->ack)) {
                __u64 *expires = bpf_map_lookup_elem(&client_flows_v6, &key);
                if (expires && now < *expires)
                    *expires = now + ttl;
                return TC_ACT_OK;
            }
        } else if (ip->nexthdr != IPPROTO_UDP) {
            return TC_ACT_OK;
        }
        __u64 expires = now + ttl;
        bpf_map_update_elem(&client_flows_v6, &key, &expires, BPF_ANY);
        return TC_ACT_OK;
    }

    if (h_proto != bpf_htons(ETH_P_IP))
        return TC_ACT_OK;

    struct iphdr *iph = cur;
    if ((void *)(iph + 1) > data_end || iph->ihl < 5)
        return TC_ACT_OK;
    if ((iph->frag_off & bpf_htons(0x1FFF)) != 0)
        return TC_ACT_OK;

    void *l4 = (void *)iph + ((__u32)iph->ihl * 4);
    if (iph->protocol == IPPROTO_UDP) {
        struct l4_ports_min *ports = l4;
        if ((void *)(ports + 1) > data_end)
            return TC_ACT_OK;
        if (ports->source == 0 || ports->dest == 0)
            return TC_ACT_OK;

        struct udp_flow_key fkey = {
            .remote_ip = iph->daddr,
            .local_ip = iph->saddr,
            .remote_port = ports->dest,
            .local_port = ports->source,
        };

        struct udp_flow_val *fval = bpf_map_lookup_elem(&udp_flows_v4, &fkey);
        if (fval) {
            fval->expires_ns = now + ttl;
        } else {
            struct udp_flow_val fresh = { .expires_ns = now + ttl };
            bpf_map_update_elem(&udp_flows_v4, &fkey, &fresh, BPF_ANY);
        }
    } else if (iph->protocol == IPPROTO_TCP) {
        struct tcphdr *tcph = l4;
        if ((void *)(tcph + 1) > data_end)
            return TC_ACT_OK;
        if (tcph->source == 0 || tcph->dest == 0)
            return TC_ACT_OK;

        __u16 sport = bpf_ntohs(tcph->source);
        struct udp_flow_key fkey = {
            .remote_ip = iph->daddr,
            .local_ip = iph->saddr,
            .remote_port = tcph->dest,
            .local_port = tcph->source,
        };

        struct tcp_flow_val *fval = bpf_map_lookup_elem(&tcp_flows_v4, &fkey);
        __u8 local_syn = tcph->syn && !tcph->ack;
        if (fval) {
            if (tcph->syn || now >= fval->expires_ns)
                fval->locally_initiated = local_syn;
            fval->expires_ns = now + ttl;
        } else if (!tcph->rst && (tcph->syn || tcph->ack || sport >= EPHEMERAL_PORT_MIN)) {
            struct tcp_flow_val fresh = { .expires_ns = now + ttl, .locally_initiated = local_syn };
            bpf_map_update_elem(&tcp_flows_v4, &fkey, &fresh, BPF_ANY);
        }
    }

    return TC_ACT_OK;
}

SEC("xdp")
int xdp_ddos_shield(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    __u64 pkt_len = (__u64)((long)data_end - (long)data);
    __u64 now = bpf_ktime_get_ns();

    count_stat(STAT_TOTAL_RX, pkt_len);

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_DROP;

    __be16 h_proto = eth->h_proto;
    void *cur = eth + 1;

#pragma unroll
    for (int i = 0; i < 2; i++) {
        if (h_proto == bpf_htons(ETH_P_8021Q) ||
            h_proto == bpf_htons(ETH_P_8021AD)) {
            struct vlan_hdr_min *vh = cur;
            if ((void *)(vh + 1) > data_end)
                return XDP_DROP;
            h_proto = vh->h_vlan_encapsulated_proto;
            cur = vh + 1;
        }
    }

    __u32 zero = 0;
    struct shield_cfg *cfg = bpf_map_lookup_elem(&cfg_map, &zero);

    __u64 ban_ttl_ns    = (cfg && cfg->ban_ttl_ns)        ? cfg->ban_ttl_ns        : (300ULL * ONE_SEC_NS);
    __u32 ban_syn_pps   = (cfg && cfg->ban_syn_pps)       ? cfg->ban_syn_pps       : 25U;
    __u32 ban_udp_pps   = (cfg && cfg->ban_udp_pps)       ? cfg->ban_udp_pps       : 40U;
    __u32 ban_icmp_pps  = (cfg && cfg->ban_icmp_pps)      ? cfg->ban_icmp_pps      : 10U;
    __u32 ban_total_pps = (cfg && cfg->ban_total_pps)     ? cfg->ban_total_pps     : 3000U;
    __u32 ban_malf_pps  = (cfg && cfg->ban_malformed_pps) ? cfg->ban_malformed_pps : 5U;
    __u32 soft_udp_pps  = (cfg && cfg->soft_udp_pps)      ? cfg->soft_udp_pps      : 5U;
    __u64 ban_udp_bytes = (cfg && cfg->soft_udp_kbps)     ? ((__u64)cfg->soft_udp_kbps * 1024ULL) : (512ULL * 1024ULL);
    __u32 g_syn_pps     = (cfg && cfg->global_syn_pps)    ? cfg->global_syn_pps    : 800U;
    __u32 g_syn_burst   = (cfg && cfg->global_syn_burst)  ? cfg->global_syn_burst  : 150U;
    __u32 g_udp_pps     = (cfg && cfg->global_udp_pps)    ? cfg->global_udp_pps    : 300U;
    __u32 g_udp_burst   = (cfg && cfg->global_udp_burst)  ? cfg->global_udp_burst  : 60U;
    __u32 g_udp_kbps    = (cfg && cfg->global_udp_kbps)   ? cfg->global_udp_kbps   : 1024U;
    __u32 g_icmp_pps    = (cfg && cfg->global_icmp_pps)   ? cfg->global_icmp_pps   : 40U;
    __u32 g_icmp_burst  = (cfg && cfg->global_icmp_burst) ? cfg->global_icmp_burst : 15U;
    __u8  enforce_tcps  = cfg ? cfg->enforce_tcpshield_mc : 0;
    __u8  enforce_ports = cfg ? cfg->enable_closed_port_drop : 0;
    __u32 g_ack_pps     = (cfg && cfg->global_ack_pps)    ? cfg->global_ack_pps    : 250U;
    __u32 g_ack_burst   = (cfg && cfg->global_ack_burst)  ? cfg->global_ack_burst  : 50U;
    __u32 tcp_small_ban = (cfg && cfg->tcp_small_ban_pps) ? cfg->tcp_small_ban_pps : 1200U;

    if (h_proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip6h = cur;
        if ((void *)(ip6h + 1) > data_end || ip6h->version != 6 || ip6h->hop_limit == 0) {
            count_stat(STAT_MALFORMED_DROP, pkt_len);
            return XDP_DROP;
        }
        void *l4_6 = (void *)(ip6h + 1);
        __u8 nh = ip6h->nexthdr;

        if (nh == IPPROTO_UDP) {
            struct udphdr *udph = l4_6;
            if ((void *)(udph + 1) > data_end || udph->source == 0 || udph->dest == 0) {
                count_stat(STAT_MALFORMED_DROP, pkt_len);
                return XDP_DROP;
            }
            __u32 ulen6 = bpf_ntohs(udph->len);
            __u32 l4_avail6 = (__u32)((long)data_end - (long)l4_6);
            if (ulen6 < sizeof(struct udphdr) || ulen6 > l4_avail6) {
                count_stat(STAT_MALFORMED_DROP, pkt_len);
                return XDP_DROP;
            }
            if (is_ipv6_reply(ip6h, udph->source, udph->dest, now)) {
                count_stat(STAT_UDP_FLOW_PASS, pkt_len);
                return XDP_PASS;
            }
            __u16 sport6 = bpf_ntohs(udph->source);
            __u16 dport6 = bpf_ntohs(udph->dest);
            struct port_key udp_pkey6 = { .port = dport6, .protocol = IPPROTO_UDP };
            if (!bpf_map_lookup_elem(&allowed_ports, &udp_pkey6)) {
                count_stat(STAT_CLOSED_PORT_DROP, pkt_len);
                return XDP_DROP;
            }
            if (ulen6 <= 9 || is_udp_amp_port(sport6)) {
                count_stat(STAT_UDP_LIMIT_DROP, pkt_len);
                return XDP_DROP;
            }
            if (!consume_bucket(TB_CLASS_UDP, g_udp_pps, g_udp_burst, g_udp_kbps, pkt_len, now)) {
                count_stat(STAT_UDP_LIMIT_DROP, pkt_len);
                return XDP_DROP;
            }
        } else if (nh == IPPROTO_TCP) {
            struct tcphdr *tcph = l4_6;
            if ((void *)(tcph + 1) > data_end || tcph->doff < 5 || tcph->source == 0 || tcph->dest == 0) {
                count_stat(STAT_MALFORMED_DROP, pkt_len);
                return XDP_DROP;
            }
            __u16 dport6 = bpf_ntohs(tcph->dest);
            if (!tcph->syn || tcph->ack) {
                if (is_ipv6_reply(ip6h, tcph->source, tcph->dest, now)) {
                    count_stat(STAT_PASS, pkt_len);
                    return XDP_PASS;
                }
            }
            if (tcph->syn && !tcph->ack) {
                if (!consume_bucket(TB_CLASS_SYN, g_syn_pps, g_syn_burst, 0, pkt_len, now)) {
                    count_stat(STAT_SYN_LIMIT_DROP, pkt_len);
                    return XDP_DROP;
                }
            } else if (tcph->syn && tcph->ack && dport6 < EPHEMERAL_PORT_MIN) {
                count_stat(STAT_SYN_LIMIT_DROP, pkt_len);
                return XDP_DROP;
            } else if ((tcph->syn && tcph->ack) || tcph->rst || tcph->fin) {
                if (!consume_bucket(TB_CLASS_ACK, g_ack_pps, g_ack_burst, 0, pkt_len, now)) {
                    count_stat(STAT_SYN_LIMIT_DROP, pkt_len);
                    return XDP_DROP;
                }
            }
        } else if (nh == 58) {
            struct icmphdr_min *icmp6 = l4_6;
            if ((void *)(icmp6 + 1) > data_end || pkt_len > 256) {
                count_stat(STAT_MALFORMED_DROP, pkt_len);
                return XDP_DROP;
            }
            if (!(icmp6->type >= 133 && icmp6->type <= 136)) {
                if (pkt_len > 128 || !consume_bucket(TB_CLASS_ICMP, g_icmp_pps, g_icmp_burst, 0, pkt_len, now)) {
                    count_stat(STAT_ICMP_LIMIT_DROP, pkt_len);
                    return XDP_DROP;
                }
            }
        } else {
            if (!consume_bucket(TB_CLASS_ICMP, g_icmp_pps, g_icmp_burst, 0, pkt_len, now)) {
                count_stat(STAT_GLOBAL_CAP_DROP, pkt_len);
                return XDP_DROP;
            }
        }
        count_stat(STAT_PASS, pkt_len);
        return XDP_PASS;
    }

    if (h_proto != bpf_htons(ETH_P_IP)) {
        count_stat(STAT_PASS, pkt_len);
        return XDP_PASS;
    }

    struct iphdr *iph = cur;
    if ((void *)(iph + 1) > data_end || iph->ihl < 5 || iph->version != 4) {
        count_stat(STAT_MALFORMED_DROP, pkt_len);
        return XDP_DROP;
    }

    __u32 ihl_bytes = (__u32)iph->ihl * 4;
    __u16 tot_len = bpf_ntohs(iph->tot_len);
    void *l4 = (void *)iph + ihl_bytes;
    if (l4 > data_end || tot_len < ihl_bytes || iph->ttl == 0) {
        count_stat(STAT_MALFORMED_DROP, pkt_len);
        return XDP_DROP;
    }

    __be32 src_ip = iph->saddr;
    if (is_bogon_or_martian(src_ip)) {
        count_stat(STAT_MALFORMED_DROP, pkt_len);
        return XDP_DROP;
    }

    struct lpm_v4_key lpm_key = { .prefixlen = 32, .addr = src_ip };
    __u8 *allow_role = bpf_map_lookup_elem(&allow_v4, &lpm_key);
    if (allow_role && *allow_role == ALLOW_ADMIN_FULL) {
        count_stat(STAT_ALLOWLIST_PASS, pkt_len);
        return XDP_PASS;
    }

    __u8 proto = iph->protocol;
    __u8 is_any_frag = (iph->frag_off & bpf_htons(0x3FFF)) != 0;
    __u8 is_first_frag = (iph->frag_off & bpf_htons(0x1FFF)) == 0;
    __u8 is_udp_frag_cont = (proto == IPPROTO_UDP && !is_first_frag) ? 1 : 0;
    __u8 local_tcp_reply = 0;
    __u16 sport = 0, dport = 0;
    __be16 sport_be = 0, dport_be = 0;
    __u8 is_syn = 0, is_malformed = 0, is_outbound_tcp = 0, is_unsolicited_tcp = 0, is_tcp_hard_drop = 0, is_udp_bad_pkt = 0;

    if (proto == IPPROTO_UDP && is_first_frag) {
        struct udphdr *udph = l4;
        if ((void *)(udph + 1) > data_end) {
            is_malformed = 1;
        } else {
            __u32 ulen = bpf_ntohs(udph->len);
            __u32 l4_avail = (__u32)((long)data_end - (long)l4);
            /* For first IPv4 fragments, udph->len is the full unfragmented datagram length (> l4_avail) */
            if (ulen < sizeof(struct udphdr) || (!is_any_frag && ulen > l4_avail) ||
                udph->source == 0 || udph->dest == 0) {
                is_malformed = 1;
            } else {
                sport_be = udph->source;
                dport_be = udph->dest;
                sport = bpf_ntohs(sport_be);
                dport = bpf_ntohs(dport_be);
                if (ulen <= sizeof(struct udphdr) || is_udp_amp_port(sport))
                    is_udp_bad_pkt = 1;
            }
        }
    } else if (proto == IPPROTO_TCP && is_first_frag) {
        struct tcphdr *tcph = l4;
        if ((void *)(tcph + 1) > data_end) {
            is_malformed = 1;
        } else if (tcph->doff < 5 || tcph->source == 0 || tcph->dest == 0) {
            is_malformed = 1;
        } else {
            __u8 syn = tcph->syn, ack = tcph->ack;
            __u8 fin = tcph->fin, rst = tcph->rst;
            __u8 psh = tcph->psh, urg = tcph->urg;

            if ((!syn && !ack && !fin && !rst && !psh && !urg) ||
                (syn && fin) || (syn && rst) || (fin && rst) ||
                (syn && urg) || (fin && !ack && !rst) ||
                (urg && !ack) || (psh && !ack && !syn)) {
                is_malformed = 1;
            } else {
                sport_be = tcph->source;
                dport_be = tcph->dest;
                sport = bpf_ntohs(sport_be);
                dport = bpf_ntohs(dport_be);
                is_syn = (syn && !ack) ? 1 : 0;

                if (!is_syn) {
                    struct udp_flow_key tfkey = {
                        .remote_ip   = src_ip,
                        .local_ip    = iph->daddr,
                        .remote_port = sport_be,
                        .local_port  = dport_be,
                    };
                    struct tcp_flow_val *tfval = bpf_map_lookup_elem(&tcp_flows_v4, &tfkey);
                    if (tfval && now < tfval->expires_ns) {
                        local_tcp_reply = tfval->locally_initiated;
                        is_outbound_tcp = 1;
                    } else {
                        is_unsolicited_tcp = 1;
                        if ((syn && ack) || rst || fin) {
                            is_tcp_hard_drop = 1;
                        }
                    }
                }
            }
        }
    } else if (proto == IPPROTO_ICMP && is_first_frag) {
        struct icmphdr_min *icmph = l4;
        if ((void *)(icmph + 1) > data_end || pkt_len > 128)
            is_malformed = 1;
    }

    struct blacklist_val *bval = bpf_map_lookup_elem(&blacklist_v4, &src_ip);
    if (bval) {
        if (bval->expires_ns == 0 || now < bval->expires_ns) {
            int bypass_udp_ban = (bval->reason == BAN_UDP_FLOOD &&
                                  proto == IPPROTO_TCP &&
                                  !is_malformed &&
                                  (dport == 22 || sport == 22 ||
                                   dport == 2022 || sport == 2022 ||
                                   is_outbound_tcp));
            if (!bypass_udp_ban) {
                __sync_fetch_and_add(&bval->drops, 1);
                count_stat(STAT_BLACKLIST_DROP, pkt_len);
                return XDP_DROP;
            }
        } else {
            bpf_map_delete_elem(&blacklist_v4, &src_ip);
        }
    }

    /* Replies to a local connect must not consume the peer's inbound request quota. */
    if (local_tcp_reply) {
        count_stat(STAT_PASS, pkt_len);
        return XDP_PASS;
    }

    if (proto == IPPROTO_UDP && is_first_frag && !is_malformed) {
        struct udp_flow_key fkey = {
            .remote_ip   = src_ip,
            .local_ip    = iph->daddr,
            .remote_port = sport_be,
            .local_port  = dport_be,
        };
        struct udp_flow_val *fval = bpf_map_lookup_elem(&udp_flows_v4, &fkey);
        if (fval && now < fval->expires_ns) {
            __sync_fetch_and_add(&fval->packets, 1);
            __sync_fetch_and_add(&fval->bytes, pkt_len);
            count_stat(STAT_UDP_FLOW_PASS, pkt_len);
            return XDP_PASS;
        }
    }

    struct ip_rate_val *r = bpf_map_lookup_elem(&rate_v4, &src_ip);
    __u32 cur_total = 1;
    /* Only count real TCP SYN packets toward SYN_FLOOD autoban so reconnect FIN/ACK jitter never bans players */
    __u32 cur_syn   = is_syn ? 1 : 0;
    __u32 cur_udp   = (proto == IPPROTO_UDP) ? 1 : 0;
    __u32 cur_icmp  = (proto == IPPROTO_ICMP) ? 1 : 0;
    __u32 cur_malf  = is_malformed;
    __u64 cur_udp_bytes = (proto == IPPROTO_UDP) ? pkt_len : 0;

    if (!r) {
        struct ip_rate_val fresh = {
            .window_start_ns = now,
            .last_seen_ns    = now,
            .udp_bytes       = cur_udp_bytes,
            .total_pkts      = 1,
            .syn_pkts        = cur_syn,
            .udp_pkts        = cur_udp,
            .icmp_pkts       = cur_icmp,
            .malformed_pkts  = cur_malf,
        };
        bpf_map_update_elem(&rate_v4, &src_ip, &fresh, BPF_ANY);
    } else if (now - r->window_start_ns >= ONE_SEC_NS) {
        r->window_start_ns = now;
        r->last_seen_ns    = now;
        r->udp_bytes       = cur_udp_bytes;
        r->total_pkts      = 1;
        r->syn_pkts        = cur_syn;
        r->udp_pkts        = cur_udp;
        r->icmp_pkts       = cur_icmp;
        r->malformed_pkts  = cur_malf;
    } else {
        r->last_seen_ns = now;
        __sync_fetch_and_add(&r->total_pkts, 1);
        cur_total = r->total_pkts;
        if (cur_syn) {
            __sync_fetch_and_add(&r->syn_pkts, 1);
            cur_syn = r->syn_pkts;
        }
        if (cur_udp) {
            __sync_fetch_and_add(&r->udp_pkts, 1);
            cur_udp = r->udp_pkts;
            __sync_fetch_and_add(&r->udp_bytes, pkt_len);
            cur_udp_bytes = r->udp_bytes;
        }
        if (cur_icmp) {
            __sync_fetch_and_add(&r->icmp_pkts, 1);
            cur_icmp = r->icmp_pkts;
        }
        if (cur_malf) {
            __sync_fetch_and_add(&r->malformed_pkts, 1);
            cur_malf = r->malformed_pkts;
        }
    }

    if (cur_malf >= ban_malf_pps) {
        dynamic_ban(src_ip, BAN_MALFORMED, ban_ttl_ns, now, pkt_len);
        count_stat(STAT_MALFORMED_DROP, pkt_len);
        return XDP_DROP;
    }
    if (is_malformed) {
        count_stat(STAT_MALFORMED_DROP, pkt_len);
        return XDP_DROP;
    }

    __u8 proxy_web_port = 0;
    if (allow_role && *allow_role == ALLOW_PROXY_HTTP && proto == IPPROTO_TCP &&
        (dport == 80 || dport == 443)) {
        struct port_key proxy_pkey = { .port = dport, .protocol = IPPROTO_TCP };
        proxy_web_port = bpf_map_lookup_elem(&allowed_ports, &proxy_pkey) != 0;
    }
    __u8 per_ip_rate_exempt = allow_role &&
        (*allow_role == ALLOW_TRUSTED_RATE || proxy_web_port);

    if (proto == IPPROTO_UDP && (!allow_role || *allow_role != ALLOW_TCPSHIELD_PROXY)) {
        /* Drop reflection/amplification source ports (DNS/NTP/CLDAP/CoAP/STUN/WSD)
         * and zero-payload UDP packets immediately from pkt #1. */
        if (!is_udp_frag_cont) {
            if (is_udp_bad_pkt) {
                count_stat(STAT_UDP_LIMIT_DROP, pkt_len);
                return XDP_DROP;
            }

            struct port_key udp_pkey = { .port = dport, .protocol = IPPROTO_UDP };
            __u8 *udp_port_allowed = bpf_map_lookup_elem(&allowed_ports, &udp_pkey);

            /* Drop unsolicited UDP targeting closed/non-UDP ports starting from packet #1,
             * and blacklist only clear port-scan floods reaching soft_udp_pps. */
            if (!udp_port_allowed) {
                if (!per_ip_rate_exempt && (cur_udp >= soft_udp_pps || cur_udp_bytes >= ban_udp_bytes)) {
                    dynamic_ban(src_ip, BAN_UDP_FLOOD, ban_ttl_ns, now, pkt_len);
                    count_stat(STAT_UDP_LIMIT_DROP, pkt_len);
                    return XDP_DROP;
                }
                count_stat(STAT_CLOSED_PORT_DROP, pkt_len);
                return XDP_DROP;
            }
        }

        if (!per_ip_rate_exempt && (cur_udp >= ban_udp_pps || cur_udp_bytes >= ban_udp_bytes)) {
            dynamic_ban(src_ip, BAN_UDP_FLOOD, ban_ttl_ns, now, pkt_len);
            count_stat(STAT_UDP_LIMIT_DROP, pkt_len);
            return XDP_DROP;
        }
    }

    if ((!allow_role || *allow_role != ALLOW_TCPSHIELD_PROXY) && !per_ip_rate_exempt) {
        if (cur_syn > ban_syn_pps) {
            dynamic_ban(src_ip, BAN_SYN_FLOOD, ban_ttl_ns, now, pkt_len);
            count_stat(STAT_SYN_LIMIT_DROP, pkt_len);
            return XDP_DROP;
        }
        if (cur_icmp > ban_icmp_pps) {
            dynamic_ban(src_ip, BAN_ICMP_FLOOD, ban_ttl_ns, now, pkt_len);
            count_stat(STAT_ICMP_LIMIT_DROP, pkt_len);
            return XDP_DROP;
        }
        if (proto == IPPROTO_TCP && is_outbound_tcp && dport < EPHEMERAL_PORT_MIN &&
            pkt_len < 1000 && cur_total > tcp_small_ban) {
            dynamic_ban(src_ip, BAN_TOTAL_PPS, ban_ttl_ns, now, pkt_len);
            count_stat(STAT_GLOBAL_CAP_DROP, pkt_len);
            return XDP_DROP;
        }
        int is_bulk_tcp_transfer = (proto == IPPROTO_TCP && is_outbound_tcp &&
                                    (pkt_len >= 1000 || dport >= EPHEMERAL_PORT_MIN));
        if (!is_bulk_tcp_transfer && cur_total > ban_total_pps) {
            dynamic_ban(src_ip, BAN_TOTAL_PPS, ban_ttl_ns, now, pkt_len);
            count_stat(STAT_GLOBAL_CAP_DROP, pkt_len);
            return XDP_DROP;
        }
    }

    if (proto == IPPROTO_UDP) {
        if (!consume_bucket(TB_CLASS_UDP, g_udp_pps, g_udp_burst, g_udp_kbps, pkt_len, now)) {
            count_stat(STAT_UDP_LIMIT_DROP, pkt_len);
            return XDP_DROP;
        }
    } else if (proto == IPPROTO_TCP) {
        if (enforce_tcps && dport >= 25565 && dport <= 25568) {
            if (!allow_role || *allow_role != ALLOW_TCPSHIELD_PROXY) {
                count_stat(STAT_CLOSED_PORT_DROP, pkt_len);
                return XDP_DROP;
            }
        }

        if (enforce_ports && dport < EPHEMERAL_PORT_MIN && !is_outbound_tcp) {
            struct port_key pkey = { .port = dport, .protocol = IPPROTO_TCP };
            if (!bpf_map_lookup_elem(&allowed_ports, &pkey)) {
                count_stat(STAT_CLOSED_PORT_DROP, pkt_len);
                return XDP_DROP;
            }
        }

        if (is_tcp_hard_drop && (!allow_role || *allow_role != ALLOW_TCPSHIELD_PROXY)) {
            count_stat(STAT_SYN_LIMIT_DROP, pkt_len);
            return XDP_DROP;
        }

        if (is_syn && (!allow_role || *allow_role != ALLOW_TCPSHIELD_PROXY) && !per_ip_rate_exempt) {
            if (!consume_bucket(TB_CLASS_SYN, g_syn_pps, g_syn_burst, 0, pkt_len, now)) {
                count_stat(STAT_SYN_LIMIT_DROP, pkt_len);
                return XDP_DROP;
            }
        } else if (is_unsolicited_tcp && (!allow_role || *allow_role != ALLOW_TCPSHIELD_PROXY) && !per_ip_rate_exempt) {
            if (!consume_bucket(TB_CLASS_ACK, g_ack_pps, g_ack_burst, 0, pkt_len, now)) {
                count_stat(STAT_SYN_LIMIT_DROP, pkt_len);
                return XDP_DROP;
            }
        }
    } else if (proto == IPPROTO_ICMP) {
        if (!consume_bucket(TB_CLASS_ICMP, g_icmp_pps, g_icmp_burst, 0, pkt_len, now)) {
            count_stat(STAT_ICMP_LIMIT_DROP, pkt_len);
            return XDP_DROP;
        }
    } else if (!allow_role || *allow_role != ALLOW_TCPSHIELD_PROXY) {
        if (!consume_bucket(TB_CLASS_ICMP, g_icmp_pps, g_icmp_burst, 0, pkt_len, now)) {
            count_stat(STAT_GLOBAL_CAP_DROP, pkt_len);
            return XDP_DROP;
        }
    }

    count_stat(STAT_PASS, pkt_len);
    return XDP_PASS;
}

char _license[] SEC("license") = "Dual BSD/GPL";

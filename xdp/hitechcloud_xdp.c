// SPDX-License-Identifier: GPL-2.0 OR MIT
// hitechcloud-edge XDP layer — COUNT ONLY. Every path returns XDP_PASS: this program never drops a packet.
// It counts packets/bytes per protocol and per source (IPv4 /32, IPv6 /64) so floods are visible in metrics
// before any blocking is ever enabled.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/tcp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

enum {
    C_ALL, C_IPV4, C_IPV6, C_TCP, C_UDP, C_ICMP, C_OTHER, C_TCP_SYN, C_FRAG, C_MAX
};

struct counter {
    __u64 packets;
    __u64 bytes;
};

struct source {
    __u64 packets;
    __u64 bytes;
    __u64 syn;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, C_MAX);
    __type(key, __u32);
    __type(value, struct counter);
} HITECHCLOUD_STATS SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, __u32);
    __type(value, struct source);
} HITECHCLOUD_SRC4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64);
    __type(value, struct source);
} HITECHCLOUD_SRC6 SEC(".maps");

static __always_inline void count(__u32 idx, __u64 len)
{
    struct counter *c = bpf_map_lookup_elem(&HITECHCLOUD_STATS, &idx);
    if (c) {
        c->packets++;
        c->bytes += len;
    }
}

static __always_inline void source(void *map, void *key, __u64 len, int syn)
{
    struct source *s = bpf_map_lookup_elem(map, key);
    if (s) {
        __sync_fetch_and_add(&s->packets, 1);
        __sync_fetch_and_add(&s->bytes, len);
        if (syn)
            __sync_fetch_and_add(&s->syn, 1);
    } else {
        struct source n = { .packets = 1, .bytes = len, .syn = syn ? 1 : 0 };
        bpf_map_update_elem(map, key, &n, BPF_NOEXIST);
    }
}

static __always_inline int tcp_syn(void *l4, void *end)
{
    struct tcphdr *t = l4;
    if ((void *)(t + 1) > end)
        return 0;
    return t->syn && !t->ack;
}

SEC("xdp")
int hitechcloud_xdp(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *end = (void *)(long)ctx->data_end;
    __u64 len = end - data;
    struct ethhdr *eth = data;

    count(C_ALL, len);
    if ((void *)(eth + 1) > end)
        return XDP_PASS;

    __u16 proto = eth->h_proto;
    __u8 l4proto = 0;
    int syn = 0;

    if (proto == bpf_htons(ETH_P_IP)) {
        struct iphdr *ip = (void *)(eth + 1);
        if ((void *)(ip + 1) > end)
            return XDP_PASS;
        count(C_IPV4, len);
        l4proto = ip->protocol;
        if (ip->frag_off & bpf_htons(0x3fff))
            count(C_FRAG, len);
        else if (l4proto == IPPROTO_TCP)
            syn = tcp_syn((void *)ip + ip->ihl * 4, end);
        __u32 key = ip->saddr;
        source(&HITECHCLOUD_SRC4, &key, len, syn);
    } else if (proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip6 = (void *)(eth + 1);
        if ((void *)(ip6 + 1) > end)
            return XDP_PASS;
        count(C_IPV6, len);
        l4proto = ip6->nexthdr;
        if (l4proto == IPPROTO_TCP)
            syn = tcp_syn(ip6 + 1, end);
        __u64 key;
        __builtin_memcpy(&key, &ip6->saddr, 8); // /64 prefix
        source(&HITECHCLOUD_SRC6, &key, len, syn);
    } else {
        count(C_OTHER, len);
        return XDP_PASS;
    }

    if (l4proto == IPPROTO_TCP)
        count(C_TCP, len);
    else if (l4proto == IPPROTO_UDP)
        count(C_UDP, len);
    else if (l4proto == IPPROTO_ICMP || l4proto == IPPROTO_ICMPV6)
        count(C_ICMP, len);
    else
        count(C_OTHER, len);
    if (syn)
        count(C_TCP_SYN, len);
    return XDP_PASS;
}

// "Dual MIT/GPL" is GPL-compatible for the kernel (GPL-only helpers stay available) and lets the object be
// redistributed under MIT as well.
char _license[] SEC("license") = "Dual MIT/GPL";

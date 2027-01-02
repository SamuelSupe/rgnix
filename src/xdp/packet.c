typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef signed char s8;
typedef signed short s16;
typedef signed int s32;
typedef signed long long s64;
#define SEC(name) __attribute__((section(name), used))
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
#ifndef __noinline
#define __noinline __attribute__((noinline))
#endif
struct xdp_md { u32 data, data_end, data_meta, ingress_ifindex, rx_queue_index, egress_ifindex; };
struct __sk_buff {
    u32 len, pkt_type, mark, queue_mapping, protocol, vlan_present, vlan_tci, vlan_proto, priority;
    u32 ingress_ifindex, ifindex, tc_index, cb[5], hash, tc_classid, data, data_end, napi_id;
    u32 family, remote_ip4, local_ip4, remote_ip6[4], local_ip6[4], remote_port, local_port;
    u32 data_meta;
    u64 flow_keys, tstamp;
    u32 wire_len, gso_segs;
    u64 sk;
    u32 gso_size, tstamp_type_pad;
    u64 hwtstamp;
};
struct bpf_sock {
    u32 bound_dev_if, family, type, protocol, mark, priority;
    u32 src_ip4, src_ip6[4], src_port;
    u16 dst_port, _pad;
    u32 dst_ip4, dst_ip6[4], state;
    s32 rx_queue_mapping;
};
struct bpf_sock_tuple {
    union {
        struct { u32 saddr, daddr; u16 sport, dport; } ipv4;
        struct { u32 saddr[4], daddr[4]; u16 sport, dport; } ipv6;
    };
};
#define MAP(name, kind, key_t, value_t, capacity, flags) \
struct { int (*type)[kind]; key_t *key; value_t *value; int (*max_entries)[capacity]; int (*map_flags)[flags]; } name SEC(".maps")
MAP(rgnix_stats, 6, u32, u64, 32, 0);
MAP(rgnix_legacy, 2, u32, u64, 64, 0);
static void *(*map_lookup)(void *, const void *) = (void *)1;
static u64 (*ktime_ns)(void) = (void *)5;
#ifdef SYNCOOKIE_ENABLED
static long (*xdp_adjust_tail)(struct xdp_md *, s32) = (void *)65;
static struct bpf_sock *(*skc_lookup_tcp)(void *, struct bpf_sock_tuple *, u32, u64, u64) = (void *)99;
static long (*sk_release)(void *) = (void *)86;
static s64 (*tcp_raw_gen_syncookie_ipv4)(void *, void *, u32) = (void *)204;
static s64 (*tcp_raw_gen_syncookie_ipv6)(void *, void *, u32) = (void *)205;
static long (*tcp_raw_check_syncookie_ipv4)(void *, void *) = (void *)206;
static long (*tcp_raw_check_syncookie_ipv6)(void *, void *) = (void *)207;
#endif
char SEC("license") rgnix_license[] = "GPL";
struct packet {
    u8 src[16], dst[16];
    u64 pace_bps;
    u32 length, l3_off, l4_off, l4_len, l4_avail, skb_mark, set_mark_val;
    u16 src_port, dst_port;
    u8 version, protocol, tcp_flags, fragmented, ports, reason;
    u8 has_icmp, icmp_type, icmp_code, encapsulated;
    u8 tc_actions, dscp, pad[2];
};
static __always_inline void count(u32 key) {
    u64 *value = map_lookup(&rgnix_stats, &key);
    if (value) (*value)++;
}
static __always_inline int allow_rate(u32 key, u32 limit) {
    u64 *value = map_lookup(&rgnix_legacy, &key);
    if (!value) return 0;
    u64 epoch = (ktime_ns() / 1000000000ULL) << 32;
    // A single CAS updates both epoch and count across CPUs. Contention fails closed.
#pragma unroll
    for (int i = 0; i < 8; i++) {
        u64 previous = *(volatile u64 *)value;
        u32 used = (previous & 0xffffffff00000000ULL) == epoch ? (u32)previous : 0;
        if (used >= limit) { count(3); return 0; }
        if (__sync_val_compare_and_swap(value, previous, epoch | (used + 1)) == previous) return 1;
    }
    count(3);
    return 0;
}
static __always_inline u16 be16(const u8 *p) { return ((u16)p[0] << 8) | p[1]; }
static __always_inline u32 be32(const u8 *p) {
    return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | (u32)p[3];
}
static __always_inline int is_ipv6_ext_hdr(u8 proto) {
    return proto == 0 || proto == 43 || proto == 44 || proto == 51 || proto == 60;
}
struct ipv6_ext_ctx {
    struct xdp_md *xdp;
    struct packet *p;
    u32 off;
    u32 adv;
    u32 avail;
    u8 seen_frag;
    s8 rc;
};
static __always_inline long parse_ipv6_ext_step(struct ipv6_ext_ctx *st) {
    struct packet *p = st->p;
    u8 proto = p->protocol;
    if (!is_ipv6_ext_hdr(proto)) {
        return 1;
    }
    struct xdp_md *ctx = st->xdp;
    u8 *data = (void *)(unsigned long)ctx->data;
    u8 *end = (void *)(unsigned long)ctx->data_end;
    u64 pos = (u64)st->off + (u64)st->adv;
    if (pos > 0x3fffULL) { st->rc = -1; return 1; }
    asm volatile("" : "+r"(pos));
    pos &= 0x3fffULL;
    u8 *cursor = data + pos;
    u32 avail = st->avail;
    u32 size;
    if (proto == 44) {
        if (st->seen_frag) { st->rc = -1; return 1; }
        if (avail < 8 || cursor + 8 > end) { st->rc = 0; return 1; }
        u16 frag_off_flags = be16(cursor + 2);
        p->protocol = cursor[0];
        // Real fragments (offset != 0 or M == 1) stop walking immediately;
        // RFC 6946 atomic fragments (offset == 0 and M == 0) continue at most
        // once so they cannot bypass decapsulation or L4 policy parsing.
        if ((frag_off_flags & 0xfff9U) != 0) {
            p->fragmented = 1;
            st->adv += 8;
            st->avail = avail - 8;
            st->rc = 2;
            return 1;
        }
        st->seen_frag = 1;
        size = 8;
    } else {
        if (avail < 2 || cursor + 2 > end) { st->rc = 0; return 1; }
        u32 hdrlen = cursor[1];
        size = proto == 51 ? (hdrlen + 2) * 4 : (hdrlen + 1) * 8;
        p->protocol = cursor[0];
    }
    if (size > avail || cursor + size > end) { st->rc = 0; return 1; }
    st->adv += size;
    st->avail = avail - size;
    return 0;
}
static __noinline int parse_ip(struct xdp_md *ctx, struct packet *p, u64 off, u32 type) {
    u8 *data = (void *)(unsigned long)ctx->data;
    u8 *end = (void *)(unsigned long)ctx->data_end;
    asm volatile("" : "+r"(off));
    off &= 0x3ffULL;
    u8 *cursor = data + off;
    p->fragmented = 0;
    p->version = 0;
    p->protocol = 0;
    p->l4_avail = 0;
    __builtin_memset(p->src, 0, 16);
    __builtin_memset(p->dst, 0, 16);
    if (type == 0x0800) {
        if (cursor + 20 > end || (cursor[0] >> 4) != 4) return 0;
        u32 size = (cursor[0] & 15) * 4;
        u16 total = be16(cursor + 2);
        if (size < 20 || total < size || cursor + total > end || cursor + size > end) return 0;
        p->version = 4;
        p->protocol = cursor[9];
        p->fragmented = (be16(cursor + 6) & 0x3fff) != 0;
        p->l4_avail = (u32)total - size;
        __builtin_memcpy(p->src, cursor + 12, 4);
        __builtin_memcpy(p->dst, cursor + 16, 4);
        p->l4_off = (u32)(off + size);
        return 1;
    }
    if (type == 0x86dd) {
        if (cursor + 40 > end || (cursor[0] >> 4) != 6) return 0;
        u32 avail = (u32)be16(cursor + 4);
        if (cursor + 40 + avail > end) return 0;
        p->version = 6;
        p->protocol = cursor[6];
        __builtin_memcpy(p->src, cursor + 8, 16);
        __builtin_memcpy(p->dst, cursor + 24, 16);
        struct ipv6_ext_ctx st = {
            .xdp = ctx,
            .p = p,
            .off = (u32)off,
            .adv = 40,
            .avail = avail,
            .seen_frag = 0,
            .rc = 1,
        };
#pragma unroll
        for (int i = 0; i < 8; i++) {
            if (parse_ipv6_ext_step(&st)) break;
        }
        if (st.rc <= 0) return st.rc;
        if (st.rc == 1 && is_ipv6_ext_hdr(p->protocol)) return -1;
        p->l4_off = (u32)(off + st.adv);
        p->l4_avail = st.avail;
        return 1;
    }
    p->l4_off = (u32)off;
    return 2;
}
#define IS_VLAN(t) ((t) == 0x8100 || (t) == 0x88a8)
#define STRIP_2_VLANS(base, end, off, type, len_ok) \
    if (IS_VLAN(type)) { \
        if (!(len_ok((off) + 4)) || (base) + (off) + 4 > (end)) return 0; \
        (type) = be16((base) + (off) + 2); \
        (off) += 4; \
        if (IS_VLAN(type)) { \
            if (!(len_ok((off) + 4)) || (base) + (off) + 4 > (end)) return 0; \
            (type) = be16((base) + (off) + 2); \
            (off) += 4; \
        } \
    } \
    if (IS_VLAN(type)) return -1
#define ALWAYS_OK(n) 1
#define UDP_OK(n) (udp_len >= (n))
static __noinline int parse_frame(struct xdp_md *ctx, struct packet *p, u32 encap_mode, u16 tunnel_port) {
    u8 *data = (void *)(unsigned long)ctx->data;
    u8 *end = (void *)(unsigned long)ctx->data_end;
    p->length = (u32)(end - data);
    if (data + 14 > end) return 0;
    u16 type = be16(data + 12);
    u64 off = 14;
    STRIP_2_VLANS(data, end, off, type, ALWAYS_OK);
    p->l3_off = (u32)off;
    int rc = parse_ip(ctx, p, off, type);
    if (rc <= 0) return rc;
    if (rc == 2 || p->fragmented) return 1;
    data = (void *)(unsigned long)ctx->data;
    end = (void *)(unsigned long)ctx->data_end;
    if (encap_mode) {
        u64 l4_off = p->l4_off;
        if (l4_off > 512) return -1;
        asm volatile("" : "+r"(l4_off));
        l4_off &= 0x3ffULL;
        u8 *cursor = data + l4_off;
        u32 inner_type = 0;
        u64 next_off = 0;
        u64 outer_end = l4_off + (u64)p->l4_avail;
        if (encap_mode == 1 && (p->protocol == 4 || p->protocol == 41)) {
            inner_type = p->protocol == 4 ? 0x0800 : 0x86dd;
            next_off = l4_off;
        } else if (encap_mode == 2 && p->protocol == 47) {
            if (p->l4_avail < 4 || cursor + 4 > end) return 0;
            u16 flags = be16(cursor);
            if ((flags & 0x4000) || (flags & 0x0007)) return -1;
            u32 gre_len = 4 + ((((u32)flags >> 15) & 1U) + (((u32)flags >> 13) & 1U) + (((u32)flags >> 12) & 1U)) * 4;
            if (gre_len > p->l4_avail || cursor + gre_len > end) return 0;
            u16 itype = be16(cursor + 2);
            if (itype == 0x0800 || itype == 0x86dd) {
                inner_type = itype;
                next_off = l4_off + gre_len;
            } else {
                return -1;
            }
        } else if (encap_mode == 3 && p->protocol == 17) {
            if (p->l4_avail < 8 || cursor + 8 > end) return 0;
            u32 udp_len = be16(cursor + 4);
            if (udp_len < 8 || udp_len > p->l4_avail) return 0;
            u16 dst_port = be16(cursor + 2);
            if (dst_port == tunnel_port) {
                p->src_port = be16(cursor);
                p->dst_port = dst_port;
                p->ports = 1;
                if (udp_len < 30 || cursor + 30 > end) return 0;
                outer_end = l4_off + (u64)udp_len;
                // RFC 7348 requires VXLAN I flag (bit 3 of byte 0) to be set.
                if ((cursor[8] & 0x08) == 0) return 0;
                u16 itype = be16(cursor + 28);
                u64 inner_off = 30;
                STRIP_2_VLANS(cursor, end, inner_off, itype, UDP_OK);
                if (itype == 0x0800 || itype == 0x86dd) {
                    inner_type = itype;
                    next_off = l4_off + inner_off;
                } else {
                    // Non-IP inner VXLAN frames (e.g. ARP 0x0806) pass cleanly rather
                    // than being dropped as unsupported L2 traffic on overlay networks.
                    p->encapsulated = 1;
                    p->version = 0;
                    p->protocol = 0;
                    p->fragmented = 0;
                    p->ports = 0;
                    p->src_port = 0;
                    p->dst_port = 0;
                    p->l4_avail = 0;
                    __builtin_memset(p->src, 0, 16);
                    __builtin_memset(p->dst, 0, 16);
                    p->l3_off = (u32)(l4_off + inner_off);
                    p->l4_off = p->l3_off;
                    return 2;
                }
            }
        } else if (encap_mode == 4 && p->protocol == 17) {
            // RFC 8926 Geneve: UDP (8B) + Geneve fixed header (8B) + variable options (0..252B).
            if (p->l4_avail < 8 || cursor + 8 > end) return 0;
            u32 udp_len = be16(cursor + 4);
            if (udp_len < 8 || udp_len > p->l4_avail) return 0;
            u16 dst_port = be16(cursor + 2);
            if (dst_port == tunnel_port) {
                p->src_port = be16(cursor);
                p->dst_port = dst_port;
                p->ports = 1;
                if (udp_len < 16 || cursor + 16 > end) return 0;
                outer_end = l4_off + (u64)udp_len;
                // RFC 8926 version field (top 2 bits of byte 0) must be 0.
                if ((cursor[8] & 0xc0) != 0) return -1;
                u64 opt_bytes = (u64)(cursor[8] & 0x3fU) * 4ULL;
                u16 gproto = be16(cursor + 10);
                u64 g_off = 16ULL + opt_bytes;
                if (udp_len < g_off || cursor + g_off > end) return 0;
                if (gproto == 0x6558) {
                    // Transparent Ethernet Bridging (TEB): inner 14-byte Ethernet header + optional VLANs.
                    if (udp_len < g_off + 14 || cursor + g_off + 14 > end) return 0;
                    u16 itype = be16(cursor + g_off + 12);
                    u64 inner_off = g_off + 14;
                    STRIP_2_VLANS(cursor, end, inner_off, itype, UDP_OK);
                    if (itype == 0x0800 || itype == 0x86dd) {
                        inner_type = itype;
                        next_off = l4_off + inner_off;
                    } else {
                        p->encapsulated = 1;
                        p->version = 0;
                        p->protocol = 0;
                        p->fragmented = 0;
                        p->ports = 0;
                        p->src_port = 0;
                        p->dst_port = 0;
                        p->l4_avail = 0;
                        __builtin_memset(p->src, 0, 16);
                        __builtin_memset(p->dst, 0, 16);
                        p->l3_off = (u32)(l4_off + inner_off);
                        p->l4_off = p->l3_off;
                        return 2;
                    }
                } else if (gproto == 0x0800 || gproto == 0x86dd) {
                    inner_type = gproto;
                    next_off = l4_off + g_off;
                } else {
                    return -1;
                }
            }
        }
        if (inner_type) {
            p->encapsulated = 1;
            p->ports = 0;
            p->src_port = 0;
            p->dst_port = 0;
            asm volatile("" : "+r"(next_off));
            next_off &= 0x3ffULL;
            p->l3_off = (u32)next_off;
            rc = parse_ip(ctx, p, next_off, inner_type);
            if (rc <= 0) return rc;
            if ((u64)p->l4_off + (u64)p->l4_avail > outer_end) return 0;
            if (p->fragmented) return 1;
            data = (void *)(unsigned long)ctx->data;
            end = (void *)(unsigned long)ctx->data_end;
        }
    }
    u64 l4_off = p->l4_off;
    if (l4_off > 768) return -1;
    asm volatile("" : "+r"(l4_off));
    l4_off &= 0x3ffULL;
    u8 *cursor = data + l4_off;
    asm volatile("" : "+r"(end));
    if (p->protocol == 6) {
        if (p->l4_avail < 20 || cursor + 20 > end) return 0;
        u32 size = (cursor[12] >> 4) * 4;
        if (size < 20 || size > p->l4_avail) return 0;
        asm volatile("" : "+r"(size));
        size &= 63U;
        if (cursor + size > end) return 0;
        p->tcp_flags = cursor[13];
        p->l4_len = size;
    } else if (p->protocol == 17) {
        if (p->l4_avail < 8 || cursor + 8 > end) return 0;
        u32 size = be16(cursor + 4);
        if (size < 8 || size > p->l4_avail || cursor + size > end) return 0;
        p->l4_len = size;
    } else if ((p->protocol == 1 && p->version == 4) || (p->protocol == 58 && p->version == 6)) {
        if (p->l4_avail < 4 || cursor + 4 > end) return 0;
        p->has_icmp = 1;
        p->icmp_type = cursor[0];
        p->icmp_code = cursor[1];
        return 1;
    } else {
        return 1;
    }
    p->src_port = be16(cursor);
    p->dst_port = be16(cursor + 2);
    p->ports = 1;
    return 1;
}
static __always_inline int parse(struct xdp_md *ctx, struct packet *p) {
    return parse_frame(ctx, p, 0, 4789);
}

#ifdef SYNCOOKIE_ENABLED
static __always_inline u16 csum_fold32(u32 sum) {
    sum = (sum & 0xffffU) + (sum >> 16);
    sum = (sum & 0xffffU) + (sum >> 16);
    return (u16)~sum;
}
static __always_inline void put_be16(u8 *p, u16 v) { p[0] = (u8)(v >> 8); p[1] = (u8)(v & 0xff); }
static __always_inline void put_be32(u8 *p, u32 v) {
    p[0] = (u8)(v >> 24); p[1] = (u8)(v >> 16); p[2] = (u8)(v >> 8); p[3] = (u8)(v & 0xff);
}
static __always_inline void swap_bytes(u8 *a, u8 *b, int n) {
#pragma unroll
    for (int i = 0; i < n; i++) { u8 t = a[i]; a[i] = b[i]; b[i] = t; }
}
static __noinline int syncookie_reject(struct packet *p, const struct settings *cfg) {
    u32 sc_key = 0;
    struct syncookie_state *sc = map_lookup(&rgnix_syncookie_state, &sc_key);
    if (sc) __sync_fetch_and_add(&sc->invalid_count, 1);
    count(12);
    p->reason = 5;
    if (cfg->observe) {
        count(4);
        count(0);
        record_rule(6, 2, p);
        return 2;
    }
    sample_drop(p, cfg, 6);
    count(1);
    record_rule(6, 1, p);
    return 1;
}
static __noinline int try_syncookie(struct xdp_md *ctx, struct packet *p, const struct settings *cfg) {
    if (!cfg->syncookie_enabled || p->protocol != 6 || !p->ports || p->fragmented || p->encapsulated) return 0;
    // Reject SYN+FIN / SYN+RST from generating SYN-ACK reflections.
    u8 is_syn = (p->tcp_flags & 0x17) == 0x02;
    u8 is_ack = (p->tcp_flags & 0x12) == 0x10;
    if (!is_syn && !is_ack) return 0;
    struct bpf_sock_tuple tuple = {};
    u32 tlen = 0;
    if (p->version == 4) {
        __builtin_memcpy(&tuple.ipv4.saddr, p->src, 4);
        __builtin_memcpy(&tuple.ipv4.daddr, p->dst, 4);
        tuple.ipv4.sport = __builtin_bswap16(p->src_port);
        tuple.ipv4.dport = __builtin_bswap16(p->dst_port);
        tlen = 12;
    } else if (p->version == 6) {
        __builtin_memcpy(tuple.ipv6.saddr, p->src, 16);
        __builtin_memcpy(tuple.ipv6.daddr, p->dst, 16);
        tuple.ipv6.sport = __builtin_bswap16(p->src_port);
        tuple.ipv6.dport = __builtin_bswap16(p->dst_port);
        tlen = 36;
    } else {
        return 0;
    }
    struct bpf_sock *sk = skc_lookup_tcp(ctx, &tuple, tlen, (u64)(-1LL), 0);
    if (!sk) return 0;
    u32 state = sk->state;
    sk_release(sk);
    // 10 == BPF_TCP_LISTEN; established/SYN_RECV/timewait sockets bypass challenge.
    if (state != 10) return 0;
    u64 l3_off = p->l3_off;
    u64 l4_off = p->l4_off;
    // Fail closed when IPv4 options or IPv6 extension headers prevent kernel
    // syncookie generation/verification on a LISTEN socket. Return -1 so the
    // caller invokes syncookie_reject after releasing try_syncookie's stack frame.
    if (l3_off > 63 || l4_off > 127) return -1;
    asm volatile("" : "+r"(l3_off), "+r"(l4_off));
    l3_off &= 63ULL;
    l4_off &= 127ULL;
    u8 *data = (void *)(unsigned long)ctx->data;
    u8 *end = (void *)(unsigned long)ctx->data_end;
    u8 *l3 = data + l3_off;
    u8 *l4 = data + l4_off;
    if (p->version == 4) {
        if (l3 + 20 > end || l4 + 20 > end) return -1;
        if ((l3[0] & 0x0f) != 5) return -1;
    } else {
        if (l3 + 40 > end || l4 + 20 > end) return -1;
        if (l4_off != l3_off + 40) return -1;
    }
    if (is_ack) {
        long rc = -1;
        if (p->version == 4) {
            rc = tcp_raw_check_syncookie_ipv4(l3, l4);
        } else {
            rc = tcp_raw_check_syncookie_ipv6(l3, l4);
        }
        if (rc == 0) {
            u32 sc_key = 0;
            struct syncookie_state *sc = map_lookup(&rgnix_syncookie_state, &sc_key);
            if (sc) __sync_fetch_and_add(&sc->valid_count, 1);
            count(11);
            count(0);
            record_rule(6, 0, p);
            return 2;
        }
        return -1;
    }
    if (is_syn) {
        u32 sc_key = 0;
        struct syncookie_state *sc = map_lookup(&rgnix_syncookie_state, &sc_key);
        if (sc) {
            u64 now = ktime_ns();
            u64 until = *(volatile u64 *)&sc->active_until_ns;
            if (until == 0 || now >= until) {
                if (__sync_bool_compare_and_swap(&sc->active_until_ns, until, now + 20000000000ULL)) {
                    __sync_fetch_and_add(&sc->syn_count, 1);
                    return 0;
                }
            }
        }
    }
#define GEN_SYNCOOKIE_CASE(fn, n) case n: if (l4 + (n) > end) return 0; cookie = fn(l3, l4, (n)); break
#define GEN_SYNCOOKIE_SWITCH(fn) do { \
    u32 th_len = (u32)(l4[12] >> 4) * 4U; \
    switch (th_len) { \
    GEN_SYNCOOKIE_CASE(fn, 20); GEN_SYNCOOKIE_CASE(fn, 24); GEN_SYNCOOKIE_CASE(fn, 28); \
    GEN_SYNCOOKIE_CASE(fn, 32); GEN_SYNCOOKIE_CASE(fn, 36); GEN_SYNCOOKIE_CASE(fn, 40); \
    GEN_SYNCOOKIE_CASE(fn, 44); GEN_SYNCOOKIE_CASE(fn, 48); GEN_SYNCOOKIE_CASE(fn, 52); \
    GEN_SYNCOOKIE_CASE(fn, 56); GEN_SYNCOOKIE_CASE(fn, 60); \
    default: return 0; \
    } \
} while (0)
    s64 cookie = -1;
    if (p->version == 4) {
        if (l3 + 20 > end || (l3[0] & 0x0f) != 5 || l4 + 20 > end) return 0;
        GEN_SYNCOOKIE_SWITCH(tcp_raw_gen_syncookie_ipv4);
    } else {
        if (l3 + 40 > end || l4_off != l3_off + 40 || l4 + 20 > end) return 0;
        GEN_SYNCOOKIE_SWITCH(tcp_raw_gen_syncookie_ipv6);
    }
#undef GEN_SYNCOOKIE_SWITCH
#undef GEN_SYNCOOKIE_CASE
    if (cookie < 0) return 0;
    if (cfg->observe) {
        count(4);
        return 0;
    }
    s32 cur_len = (s32)(end - data);
    s32 target_len = (s32)(l4_off + 24);
    s32 delta = target_len - cur_len;
    if (delta != 0 && xdp_adjust_tail(ctx, delta) != 0) return 0;
    data = (void *)(unsigned long)ctx->data;
    end = (void *)(unsigned long)ctx->data_end;
    if (data + 12 > end) return 1;
    u64 l3_post = p->l3_off;
    u64 l4_post = p->l4_off;
    if (l3_post > 63 || l4_post > 127) return 1;
    asm volatile("" : "+r"(l3_post), "+r"(l4_post));
    l3_post &= 63ULL;
    l4_post &= 127ULL;
    l3 = data + l3_post;
    l4 = data + l4_post;
    if (l4 + 24 > end) return 1;
    swap_bytes(data, data + 6, 6);
    u32 in_seq = be32(l4 + 4);
    u16 in_sport = be16(l4);
    u16 in_dport = be16(l4 + 2);
    u32 tcp_sum = 6U + 24U;
    if (p->version == 4) {
        if (l3 + 20 > end) return 1;
        swap_bytes(l3 + 12, l3 + 16, 4);
        for (int i = 0; i < 4; i++) tcp_sum += be16(l3 + 12 + i * 2);
        l3[1] = 0; put_be16(l3 + 2, 44); put_be16(l3 + 4, 0);
        put_be16(l3 + 6, 0x4000); l3[8] = 64; put_be16(l3 + 10, 0);
        u32 ip_sum = 0;
        for (int i = 0; i < 10; i++) ip_sum += be16(l3 + i * 2);
        put_be16(l3 + 10, csum_fold32(ip_sum));
    } else {
        if (l3 + 40 > end) return 1;
        swap_bytes(l3 + 8, l3 + 24, 16);
        put_be16(l3 + 4, 24); l3[6] = 6; l3[7] = 64;
        for (int i = 0; i < 16; i++) tcp_sum += be16(l3 + 8 + i * 2);
    }
    put_be16(l4, in_dport);
    put_be16(l4 + 2, in_sport);
    put_be32(l4 + 4, (u32)cookie);
    put_be32(l4 + 8, in_seq + 1);
    l4[12] = 6 << 4; l4[13] = 0x12; put_be16(l4 + 14, 0xfe88);
    put_be32(l4 + 16, 0);
    u16 mss = (u16)(((u64)cookie >> 32) & 0xffff);
    if (!mss) mss = cfg->syncookie_mss ? (u16)cfg->syncookie_mss : 1460;
    l4[20] = 2; l4[21] = 4; put_be16(l4 + 22, mss);
    for (int i = 0; i < 12; i++) tcp_sum += be16(l4 + i * 2);
    put_be16(l4 + 16, csum_fold32(tcp_sum));
    {
        u32 sc_key = 0;
        struct syncookie_state *sc = map_lookup(&rgnix_syncookie_state, &sc_key);
        if (sc) __sync_fetch_and_add(&sc->challenge_count, 1);
    }
    count(10);
    return 3;
}
#endif

SEC("xdp") int rgnix_xdp(struct xdp_md *ctx) {
#ifdef DISPATCHER
    const struct settings *cfg = &dispatcher_settings;
#else
    u32 zero = 0;
    struct owner *owner = map_lookup(&rgnix_owner, &zero);
    struct settings *cfg = map_lookup(&rgnix_config, &zero);
    if (!owner || owner->magic != 0x52474e4958584433ULL || owner->abi_version != 3 || !cfg) return 2;
#endif
    struct packet packet = {};
    u16 tunnel_port = cfg->encap_mode == 4
        ? (cfg->geneve_port ? cfg->geneve_port : 6081)
        : (cfg->vxlan_port ? cfg->vxlan_port : 4789);
    int parsed = parse_frame(ctx, &packet, cfg->encap_mode, tunnel_port);
#ifdef DISPATCHER
    int destination = dispatcher_destination(&packet);
#else
    int destination = 1;
#endif
    int ipv6_ext_evasion = (parsed < 0 && packet.version == 6
        && (is_ipv6_ext_hdr(packet.protocol) || packet.l4_off > 512));
    int outer_encap_frag_drop = (parsed > 0 && cfg->fragments == 1 && is_encap_outer_frag(&packet, cfg));
    int outer_encap_evasion_drop = (ipv6_ext_evasion && cfg->unsupported == 1 && is_encap_outer_tunnel_proto(&packet, cfg));
    int outer_encap_drop = outer_encap_frag_drop || outer_encap_evasion_drop;
    if (!outer_encap_drop && (!destination || !in_destination_scope(&packet, cfg))) { count(5); count(0); record_rule(1, 0, &packet); return 2; }
    if (parsed == 2) { count(5); count(0); record_rule(1, 0, &packet); return 2; }
    if (!outer_encap_drop && packet.version && cfg->dynamic_bans_enabled && in_dynamic_ban(&packet)) {
        count(13);
        packet.reason = 8;
        if (cfg->observe) {
            count(4);
            count(0);
            record_rule(7, 2, &packet);
            return 2;
        }
        sample_drop(&packet, cfg, 7);
        count(1);
        record_rule(7, 1, &packet);
        return 1;
    }
    int verdict;
    if (parsed <= 0) {
        if ((cfg->port_count && !ipv6_ext_evasion)
            || (cfg->destinations && !packet.version)
            || (!outer_encap_evasion_drop && cfg->protocol_count
                && (!packet.version
                    || (packet.protocol
                        && !is_ipv6_ext_hdr(packet.protocol)
                        && !is_encap_outer_proto(&packet, cfg)
                        && !in_protocol_scope(&packet, cfg))))) {
            count(5); count(0); record_rule(1, 0, &packet); return 2;
        }
        if (!parsed) { count(2); packet.reason = 1; verdict = 2 * 4 + cfg->malformed; }
        else { packet.reason = 2; verdict = 3 * 4 + cfg->unsupported; }
    } else if (packet.fragmented && cfg->fragments != 0) {
        if (cfg->protocol_count && !is_ipv6_ext_hdr(packet.protocol) && !is_encap_outer_proto(&packet, cfg) && !is_encap_outer_frag(&packet, cfg) && !in_protocol_scope(&packet, cfg)) {
            count(5); count(0); record_rule(1, 0, &packet); return 2;
        }
        packet.reason = 3;
        verdict = 4 * 4 + cfg->fragments;
    } else if (!in_scope(&packet, cfg)) {
        count(5); count(0); record_rule(1, 0, &packet); return 2;
    } else if (KEYED_RATES && cfg->ceiling_rate && !token_rate(&packet, cfg, cfg->ceiling_id, (1ULL << 24) | (1ULL << 32), ((u64)cfg->ceiling_rate << 32) | (u64)cfg->ceiling_burst)) {
        verdict = 5 * 4 + 1;
    } else {
        verdict = policy(&packet, cfg);
    }
    u32 rule = verdict >> 2;
    if ((verdict & 3) == 1) {
        record_rule(rule, cfg->observe ? 2 : 1, &packet);
        sample_drop(&packet, cfg, rule);
        if (cfg->observe) { count(4); count(0); return 2; }
        count(1); return 1;
    }
#ifdef SYNCOOKIE_ENABLED
    if (parsed > 0) {
        if (packet.fragmented) {
            // Fragmented TCP packets cannot be validated by SYN-cookie helpers;
            // fail closed when syncookie offload is enabled unless fragments are explicitly passed.
            if (cfg->syncookie_enabled && packet.protocol == 6 && cfg->fragments != 2) {
                return syncookie_reject(&packet, cfg);
            }
        } else {
            int sc = try_syncookie(ctx, &packet, cfg);
            if (sc < 0) return syncookie_reject(&packet, cfg);
            if (sc > 0) return sc;
        }
    } else if (ipv6_ext_evasion && cfg->syncookie_enabled && !packet.encapsulated
               && (!packet.protocol || packet.protocol == 6 || is_ipv6_ext_hdr(packet.protocol))) {
        // IPv6 extension-header evasion cannot be validated by SYN-cookie helpers;
        // fail closed when syncookie offload is enabled even if unsupported is pass.
        return syncookie_reject(&packet, cfg);
    }
#endif
    record_rule(rule, 0, &packet); count(0); return 2;
}

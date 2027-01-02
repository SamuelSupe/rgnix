struct rate_key { u64 id; u8 address[16]; u32 version; u16 port, pad; };
struct set_key { u32 prefix, set, version; u8 address[16]; };
struct set_value { u64 expires; u32 prefix, pad; };
struct ban_key { u32 prefix, version; u8 address[16]; };
struct ban_value { u64 expires; u32 prefix, pad; };
struct syncookie_state { u64 active_until_ns, syn_count, challenge_count, valid_count, invalid_count; };
struct rule_count { u64 packets, bytes; };
struct settings {
    u32 observe, malformed, unsupported, fragments;
    u32 destinations, port_count, protocol_count, sample_every;
    u32 event_rate, ceiling_rate, ceiling_burst, rate_mode;
    u64 ceiling_id;
    u32 syncookie_enabled, syncookie_mss, dynamic_bans_enabled, encap_mode;
    u16 vxlan_port, geneve_port;
    u32 rate_divisor;
    u16 ports[32];
    u8 protocols[16];
};
struct owner { u64 magic, netns; u32 ifindex, mode, abi_version, hook_kind; };
struct event { u64 timestamp; u32 length, rule, reason, observed; u8 src[16], dst[16]; u16 src_port, dst_port; u8 version, protocol; u16 pad; };
#ifndef RGNIX_XDP_RATE_CAPACITY
#define RGNIX_XDP_RATE_CAPACITY 65536
#endif
#ifndef RGNIX_XDP_SET_CAPACITY
#define RGNIX_XDP_SET_CAPACITY 16416
#endif
#ifndef RGNIX_XDP_DYNAMIC_BAN_CAPACITY
#define RGNIX_XDP_DYNAMIC_BAN_CAPACITY 65536
#endif
#ifndef RGNIX_XDP_EVENT_RING_BYTES
#define RGNIX_XDP_EVENT_RING_BYTES 262144
#endif
MAP(rgnix_owner, 2, u32, struct owner, 1, 0);
MAP(rgnix_config, 2, u32, struct settings, 1, 0);
MAP(rgnix_rates, 1, u64, u64, 256, 0);
#if defined(KEYED_RATES) && KEYED_RATES
MAP(rgnix_keys, 9, struct rate_key, u64, RGNIX_XDP_RATE_CAPACITY, 0);
#endif
#if defined(PER_CPU_RATES) && PER_CPU_RATES
MAP(rgnix_rates_pcpu, 5, u64, u64, 256, 0);
#if defined(KEYED_RATES) && KEYED_RATES
MAP(rgnix_keys_pcpu, 10, struct rate_key, u64, RGNIX_XDP_RATE_CAPACITY, 0);
#endif
#endif
MAP(rgnix_sets, 11, struct set_key, struct set_value, RGNIX_XDP_SET_CAPACITY, 1);
MAP(rgnix_dynamic_bans, 11, struct ban_key, struct ban_value, RGNIX_XDP_DYNAMIC_BAN_CAPACITY, 1);
#ifdef SYNCOOKIE_ENABLED
MAP(rgnix_syncookie_state, 2, u32, struct syncookie_state, 1, 0);
#endif
MAP(rgnix_rules, 6, u32, struct rule_count, 408, 0);
struct { int (*type)[27]; int (*max_entries)[RGNIX_XDP_EVENT_RING_BYTES]; } rgnix_events SEC(".maps");
static long (*map_update)(void *, const void *, const void *, u64) = (void *)2;
static long (*ring_output)(void *, void *, u64, u64) = (void *)130;
static u32 (*random_u32)(void) = (void *)7;

static __always_inline int bucket_cas(u64 *state, u64 now, u32 rate, u32 burst, u32 cost, struct packet *p, int account) {
    if (!state) { if (account) count(7); p->reason = 7; return 0; }
    // GCRA encodes the remaining token debt in one atomic timestamp. Rounding up
    // intentionally errs towards throttling; reloads share this state by rule ID.
    u64 interval = (1000000000ULL + rate - 1) / rate;
    u64 allowance = (u64)burst * interval;
    if (cost > burst) { if (account) count(3); p->reason = 4; return 0; }
    u64 step = (u64)cost * interval;
#pragma unroll
    for (int i = 0; i < 8; i++) {
        u64 old = *(volatile u64 *)state;
        u64 debt = old > now ? old - now : 0;
        if (debt > allowance || step > allowance - debt) { if (account) count(3); p->reason = 4; return 0; }
        u64 next = now + debt + step;
        if (__sync_val_compare_and_swap(state, old, next) == old) return 1;
    }
    if (account) count(6); p->reason = 6; return 0;
}
static __always_inline int bucket_local(u64 *state, u64 now, u32 rate, u32 burst, u32 cost, struct packet *p, int account) {
    if (!state) { if (account) count(7); p->reason = 7; return 0; }
    u64 interval = (1000000000ULL + rate - 1) / rate;
    u64 allowance = (u64)burst * interval;
    if (cost > burst) { if (account) count(3); p->reason = 4; return 0; }
    u64 step = (u64)cost * interval;
    u64 old = *state;
    u64 debt = old > now ? old - now : 0;
    if (debt > allowance || step > allowance - debt) { if (account) count(3); p->reason = 4; return 0; }
    *state = now + debt + step;
    return 1;
}
static __noinline int token_rate(struct packet *p, const struct settings *cfg, u64 id, u64 flags_cost, u64 rate_burst) {
    u32 kind = (u32)(flags_cost & 0xffU);
    __attribute__((unused)) u32 prefix4 = (u32)((flags_cost >> 8) & 0xffU);
    __attribute__((unused)) u32 prefix6 = (u32)((flags_cost >> 16) & 0xffU);
    int account = (int)((flags_cost >> 24) & 0x1U);
    u32 cost = (u32)(flags_cost >> 32);
    u32 rate = (u32)(rate_burst >> 32);
    u32 burst = (u32)(rate_burst & 0xffffffffU);
    if (!rate || !burst) { if (account) count(7); p->reason = 7; return 0; }
    u64 now = ktime_ns(), initial = now;
#if defined(PER_CPU_RATES) && PER_CPU_RATES
    u32 div = (cfg && cfg->rate_divisor > 1) ? cfg->rate_divisor : 1;
    // Global and dst-port budgets are split across RX queues on per-CPU maps when
    // rate >= div (and burst >= div for packet-rate limiters). Low limits below the
    // CPU divisor automatically fall back to exact shared accounting so per-CPU
    // clamping to 1 pps/CPU cannot inflate limits by N CPUs.
    u32 per_cpu = cfg && cfg->rate_mode == 1 && account && (kind == 0 || kind == 2)
        && rate >= div && (cost > 1 || burst >= div);
    if (per_cpu) {
        rate = rate / div;
        u32 divided_burst = burst / div;
        if (cost > 1) {
            u32 floor_burst = burst < 9000U ? burst : 9000U;
            burst = divided_burst > floor_burst ? divided_burst : floor_burst;
        } else {
            burst = divided_burst ? divided_burst : 1;
        }
        if (!kind) {
            u64 *state = map_lookup(&rgnix_rates_pcpu, &id);
            if (!state) { map_update(&rgnix_rates_pcpu, &id, &initial, 1); state = map_lookup(&rgnix_rates_pcpu, &id); }
            return bucket_local(state, now, rate, burst, cost, p, account);
        }
#if defined(KEYED_RATES) && KEYED_RATES
        struct rate_key key = { .id = id, .version = p->version, .port = p->dst_port };
        u64 *state = map_lookup(&rgnix_keys_pcpu, &key);
        if (!state) {
            if (!map_update(&rgnix_keys_pcpu, &key, &initial, 1)) count(8);
            state = map_lookup(&rgnix_keys_pcpu, &key);
        }
        return bucket_local(state, now, rate, burst, cost, p, account);
#else
        if (account) count(7);
        p->reason = 7;
        return 0;
#endif
    }
#endif
    if (!kind) {
        u64 *state = map_lookup(&rgnix_rates, &id);
        if (!state) { map_update(&rgnix_rates, &id, &initial, 1); state = map_lookup(&rgnix_rates, &id); }
        return bucket_cas(state, now, rate, burst, cost, p, account);
    }
#if defined(KEYED_RATES) && KEYED_RATES
    struct rate_key key = { .id = id, .version = p->version };
    if (kind == 1 || kind == 3) {
        __builtin_memcpy(key.address, p->src, 16);
        if (p->version == 4 && prefix4 < 32) {
            u32 mask = prefix4 == 0 ? 0U : (~0U << (32U - prefix4));
            u32 ip4 = be32(key.address) & mask;
            key.address[0] = (u8)(ip4 >> 24);
            key.address[1] = (u8)(ip4 >> 16);
            key.address[2] = (u8)(ip4 >> 8);
            key.address[3] = (u8)(ip4 & 0xffU);
        }
        if (p->version == 6 && prefix6 < 128) {
#pragma unroll
            for (u32 b = 0; b < 16; b++) {
                u32 bit_start = b * 8;
                if (prefix6 <= bit_start) {
                    key.address[b] = 0;
                } else if (prefix6 < bit_start + 8) {
                    u32 rem = prefix6 - bit_start;
                    key.address[b] &= (u8)(0xffU << (8U - rem));
                }
            }
        }
    }
    if (kind == 2 || kind == 3) key.port = p->dst_port;
    u64 *state = map_lookup(&rgnix_keys, &key);
    if (!state) {
        if (!map_update(&rgnix_keys, &key, &initial, 1)) count(8);
        state = map_lookup(&rgnix_keys, &key);
    }
    return bucket_cas(state, now, rate, burst, cost, p, account);
#else
    if (account) count(7);
    p->reason = 7;
    return 0;
#endif
}
static __always_inline int in_set(struct packet *p, u32 set, u32 destination) {
    if (p->version != 4 && p->version != 6) return 0;
    struct set_key key = { .prefix = p->version == 4 ? 96 : 192, .set = set, .version = p->version };
    if (destination) __builtin_memcpy(key.address, p->dst, 16);
    else __builtin_memcpy(key.address, p->src, 16);
    // BPF_MAP_TYPE_LPM_TRIE ignores key.prefix on lookup and returns the longest
    // matching entry directly; userspace propagates covering-prefix expiries so a
    // more-specific entry never expires before an active covering prefix.
    struct set_value *value = map_lookup(&rgnix_sets, &key);
    if (!value) return 0;
    if (!value->expires) return 1;
    return value->expires > ktime_ns();
}
static __noinline int in_dynamic_ban(struct packet *p) {
    if (p->version != 4 && p->version != 6) return 0;
    struct ban_key key = { .prefix = p->version == 4 ? 64 : 160, .version = p->version };
    __builtin_memcpy(key.address, p->src, 16);
    struct ban_value *value = map_lookup(&rgnix_dynamic_bans, &key);
    if (!value) return 0;
    if (!value->expires) return 1;
    return value->expires > ktime_ns();
}
static __always_inline int in_destination_scope(struct packet *p, const struct settings *cfg) {
    if (cfg->destinations && p->version && !in_set(p, 0xffffffff, 1)) return 0;
    return 1;
}
static __always_inline int is_encap_outer_proto(const struct packet *p, const struct settings *cfg) {
    if (p->encapsulated || !cfg->encap_mode) return 0;
    if (cfg->encap_mode == 1) return p->protocol == 4 || p->protocol == 41;
    if (cfg->encap_mode == 2) return p->protocol == 47;
    if (cfg->encap_mode == 3) {
        u16 vport = cfg->vxlan_port ? cfg->vxlan_port : 4789;
        return p->protocol == 17 && p->ports && p->dst_port == vport;
    }
    if (cfg->encap_mode == 4) {
        u16 gport = cfg->geneve_port ? cfg->geneve_port : 6081;
        return p->protocol == 17 && p->ports && p->dst_port == gport;
    }
    return 0;
}
static __always_inline int is_encap_outer_tunnel_proto(const struct packet *p, const struct settings *cfg) {
    if (p->encapsulated || !cfg->encap_mode) return 0;
    if (p->version == 6 && is_ipv6_ext_hdr(p->protocol)) return 1;
    if (cfg->encap_mode == 1) return p->protocol == 4 || p->protocol == 41;
    if (cfg->encap_mode == 2) return p->protocol == 47;
    if (cfg->encap_mode == 3 || cfg->encap_mode == 4) return p->protocol == 17;
    return 0;
}
static __always_inline int is_encap_outer_frag(const struct packet *p, const struct settings *cfg) {
    return p->fragmented && is_encap_outer_tunnel_proto(p, cfg);
}
static __noinline int in_protocol_scope(struct packet *p, const struct settings *cfg) {
    if (!cfg->protocol_count) return 1;
    int found = 0;
#pragma clang loop unroll(disable)
    for (u32 i = 0; i < 16 && i < cfg->protocol_count; i++) {
        if (p->protocol == cfg->protocols[i]) { found = 1; break; }
    }
    return found;
}
static __noinline int in_scope(struct packet *p, const struct settings *cfg) {
    if (cfg->destinations && !in_set(p, 0xffffffff, 1)) return 0;
    if (cfg->port_count && !p->fragmented) {
        if (!p->ports) return 0;
        int found = 0;
#pragma clang loop unroll(disable)
        for (u32 i = 0; i < 32 && i < cfg->port_count; i++) {
            if (p->dst_port == cfg->ports[i]) { found = 1; break; }
        }
        if (!found) return 0;
    }
    if (!is_encap_outer_proto(p, cfg) && !in_protocol_scope(p, cfg)) return 0;
    return 1;
}
static __always_inline void record_rule(u32 rule, u32 action, struct packet *p) {
    u32 key = rule * 3 + action;
    struct rule_count *value = map_lookup(&rgnix_rules, &key);
    if (value) { value->packets++; value->bytes += p->length; }
}
static __noinline void sample_drop(struct packet *p, const struct settings *cfg, u32 rule) {
    if (!cfg->sample_every || !cfg->event_rate || random_u32() % cfg->sample_every) return;
    u8 reason = p->reason;
    if (!token_rate(p, cfg, 0, (1ULL << 32), ((u64)cfg->event_rate << 32) | (u64)cfg->event_rate)) { p->reason = reason; count(9); return; }
    struct event event = { .timestamp = ktime_ns(), .length = p->length, .rule = rule, .reason = reason,
        .observed = cfg->observe, .src_port = p->src_port, .dst_port = p->dst_port, .version = p->version, .protocol = p->protocol };
    __builtin_memcpy(event.src, p->src, 16); __builtin_memcpy(event.dst, p->dst, 16);
    if (ring_output(&rgnix_events, &event, sizeof(event), 0)) count(9);
}

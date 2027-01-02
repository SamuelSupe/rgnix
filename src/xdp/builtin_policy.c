#define RGNIX_BUILTIN_MAX_RULES 32U

#define RGNIX_RM_VERSION      (1U << 0)
#define RGNIX_RM_PROTOCOL     (1U << 1)
#define RGNIX_RM_SRC_PORT     (1U << 2)
#define RGNIX_RM_DST_PORT     (1U << 3)
#define RGNIX_RM_TCP_FLAGS    (1U << 4)
#define RGNIX_RM_TCP_INVALID  (1U << 5)
#define RGNIX_RM_ICMP_TYPE    (1U << 6)
#define RGNIX_RM_ICMP_CODE    (1U << 7)
#define RGNIX_RM_FRAGMENTED   (1U << 8)
#define RGNIX_RM_SRC_SET      (1U << 9)
#define RGNIX_RM_DST_SET      (1U << 10)
#define RGNIX_RM_RATE_LIMIT   (1U << 11)
#define RGNIX_RM_HAS_PORTS    (1U << 12)

struct rgnix_builtin_rule {
    u32 flags;
    u32 action;
    u32 src_set_slot;
    u32 dst_set_slot;
    u16 src_port_min;
    u16 src_port_max;
    u16 dst_port_min;
    u16 dst_port_max;
    u8  ip_version;
    u8  protocol;
    u8  tcp_flags_mask;
    u8  tcp_flags_val;
    u8  icmp_type;
    u8  icmp_code;
    u8  fragmented_val;
    u8  rate_kind;
    u8  rate_prefix4;
    u8  rate_prefix6;
    u8  rate_bytes;
    u8  has_ports_val;
    u32 rate_limit;
    u32 rate_burst;
    u32 pad1;
    u64 rate_id;
};

struct rgnix_builtin_program {
    u32 rule_count;
    u32 default_action;
    struct rgnix_builtin_rule rules[RGNIX_BUILTIN_MAX_RULES];
};

const volatile struct rgnix_builtin_program rgnix_builtin_program SEC(".rodata") = {
    .rule_count = 0,
    .default_action = 2,
};

static __noinline int eval_builtin_rule(struct packet *p, const struct settings *cfg, u32 idx) {
    if (idx >= RGNIX_BUILTIN_MAX_RULES) return 0;
    u32 bounded = idx & 31U;
    const volatile struct rgnix_builtin_rule *r = &rgnix_builtin_program.rules[bounded];
    u32 flags = r->flags;
    if (flags & RGNIX_RM_VERSION) {
        if (p->version != r->ip_version) return 0;
    }
    if (flags & RGNIX_RM_PROTOCOL) {
        if (p->protocol != r->protocol) return 0;
    }
    if (flags & RGNIX_RM_HAS_PORTS) {
        if ((p->ports != 0) != (r->has_ports_val != 0)) return 0;
    }
    if (flags & RGNIX_RM_SRC_PORT) {
        if (!p->ports || p->src_port < r->src_port_min || p->src_port > r->src_port_max) return 0;
    }
    if (flags & RGNIX_RM_DST_PORT) {
        if (!p->ports || p->dst_port < r->dst_port_min || p->dst_port > r->dst_port_max) return 0;
    }
    if (flags & RGNIX_RM_TCP_FLAGS) {
        if (p->protocol != 6 || !p->ports) return 0;
        if ((p->tcp_flags & r->tcp_flags_mask) != r->tcp_flags_val) return 0;
    }
    if (flags & RGNIX_RM_TCP_INVALID) {
        if (p->protocol != 6 || !p->ports) return 0;
        u8 f = p->tcp_flags;
        if (!(f == 0 || (f & 0x29) == 0x29 || (f & 0x03) == 0x03 || (f & 0x06) == 0x06)) return 0;
    }
    if (flags & RGNIX_RM_ICMP_TYPE) {
        if (!p->has_icmp || p->icmp_type != r->icmp_type) return 0;
    }
    if (flags & RGNIX_RM_ICMP_CODE) {
        if (!p->has_icmp || p->icmp_code != r->icmp_code) return 0;
    }
    if (flags & RGNIX_RM_FRAGMENTED) {
        if ((p->fragmented != 0) != (r->fragmented_val != 0)) return 0;
    }
    if (flags & RGNIX_RM_SRC_SET) {
        if (!in_set(p, r->src_set_slot, 0)) return 0;
    }
    if (flags & RGNIX_RM_DST_SET) {
        if (!in_set(p, r->dst_set_slot, 1)) return 0;
    }
    if (flags & RGNIX_RM_RATE_LIMIT) {
        u32 cost = r->rate_bytes ? p->length : 1U;
        if (!cost) cost = 1U;
        u64 flags_cost = (u64)r->rate_kind
            | ((u64)r->rate_prefix4 << 8)
            | ((u64)r->rate_prefix6 << 16)
            | (1ULL << 24)
            | ((u64)cost << 32);
        u64 rate_burst = ((u64)r->rate_limit << 32) | (u64)r->rate_burst;
        if (token_rate(p, cfg, r->rate_id, flags_cost, rate_burst)) return 0;
    }
    u32 action = r->action == 1U ? 1U : 2U;
    return (int)(((bounded + 8U) << 2) | action);
}

static __always_inline int policy(struct packet *p, const struct settings *cfg) {
    u32 count = rgnix_builtin_program.rule_count;
    if (count > RGNIX_BUILTIN_MAX_RULES) count = RGNIX_BUILTIN_MAX_RULES;
#pragma clang loop unroll(disable)
    for (u32 i = 0; i < RGNIX_BUILTIN_MAX_RULES; i++) {
        if (i >= count) break;
        int verdict = eval_builtin_rule(p, cfg, i);
        if (verdict != 0) return verdict;
    }
    u32 def = rgnix_builtin_program.default_action;
    return def == 1U ? 1 : 2;
}

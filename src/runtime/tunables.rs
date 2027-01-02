//! Central registry of all `RGNIX_*` runtime environment variables.
//!
//! Serves as the single source of truth for:
//! 1. Startup typo / unknown-variable auditing (`audit_process_env`).
//! 2. `GatewayProxyConfig.env` strict allowlisting of safe data-plane tuning knobs
//!    (`TunableScope::TenantDataPlane`) while defaulting all security, control-plane,
//!    admin, history, gossip, XDP, WAF, and Wasm ceiling knobs to `PlatformOnly`.

/// Governance classification for a registered `RGNIX_*` environment variable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunableScope {
    /// Safe data-plane performance, buffering, transport, or observability tuning knob
    /// permitted inside a `GatewayClass`-scoped `GatewayProxyConfig.env`.
    TenantDataPlane,
    /// Security boundary, control-plane, admin, history, gossip, XDP, WAF/Wasm limit,
    /// CLI, or test variable restricted to cluster operators / process launch args.
    PlatformOnly,
}

/// Metadata entry for a single registered `RGNIX_*` environment variable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TunableSpec {
    pub name: &'static str,
    pub scope: TunableScope,
}

const fn tenant(name: &'static str) -> TunableSpec {
    TunableSpec {
        name,
        scope: TunableScope::TenantDataPlane,
    }
}

const fn platform(name: &'static str) -> TunableSpec {
    TunableSpec {
        name,
        scope: TunableScope::PlatformOnly,
    }
}

/// Complete registry of all `RGNIX_*` environment variables recognized by `rgnix`.
pub const REGISTERED_TUNABLES: &[TunableSpec] = &[
    // --- ACME (platform-only) ---
    platform("RGNIX_ACME_ACTION"),
    platform("RGNIX_ACME_ALLOW_CIDRS"),
    platform("RGNIX_ACME_ALLOW_HOSTS"),
    platform("RGNIX_ACME_DNS_COMMAND_TIMEOUT_SECS"),
    platform("RGNIX_ACME_DNS_PROPAGATION_DELAY_SECS"),
    platform("RGNIX_ACME_DNS_WEBHOOK_RETRIES"),
    platform("RGNIX_ACME_DNS_WEBHOOK_TIMEOUT_SECS"),
    platform("RGNIX_ACME_DOMAIN"),
    platform("RGNIX_ACME_HTTP_CONNECT_TIMEOUT_SECS"),
    platform("RGNIX_ACME_HTTP_TIMEOUT_SECS"),
    platform("RGNIX_ACME_MAX_BAD_NONCE_RETRIES"),
    platform("RGNIX_ACME_MAX_RETRY_AFTER_SECS"),
    platform("RGNIX_ACME_NO_PROXY"),
    platform("RGNIX_ACME_POLL_TIMEOUT_SECS"),
    platform("RGNIX_ACME_RECORD_NAME"),
    platform("RGNIX_ACME_RENEW_BEFORE_SECS"),
    platform("RGNIX_ACME_STORAGE_DIR"),
    platform("RGNIX_ACME_VALUE"),
    // --- Admin & Admission (platform-only) ---
    platform("RGNIX_ADMIN_AUTH_MAX_STALE_SECONDS"),
    platform("RGNIX_ADMIN_BODY_READ_TIMEOUT_SECS"),
    platform("RGNIX_ADMIN_CA_FILE"),
    platform("RGNIX_ADMIN_CLIENT_CONNECT_TIMEOUT_SECS"),
    platform("RGNIX_ADMIN_CLIENT_TIMEOUT_SECS"),
    platform("RGNIX_ADMIN_LISTEN"),
    platform("RGNIX_ADMIN_MAX_REQUEST_BYTES"),
    platform("RGNIX_ADMIN_MAX_RESPONSE_BYTES"),
    platform("RGNIX_ADMIN_MAX_TOPOLOGY_LIMIT"),
    platform("RGNIX_ADMIN_READ_TOKEN_FILE"),
    platform("RGNIX_ADMIN_RESPECT_PROXY"),
    platform("RGNIX_ADMIN_TOKEN_FILE"),
    platform("RGNIX_ADMIN_URL"),
    platform("RGNIX_ADMISSION_LISTEN"),
    platform("RGNIX_ADMISSION_MAX_BODY_BYTES"),
    platform("RGNIX_DISABLE_ADMIN_UI"),
    // --- Artifact / OCI / Plugin Trust / Wasm (platform-only) ---
    platform("RGNIX_ARTIFACT_FETCH_TIMEOUT_SECS"),
    platform("RGNIX_ARTIFACT_MAX_BYTES"),
    platform("RGNIX_OCI_TRUSTED_REALMS"),
    platform("RGNIX_PLUGIN_MEMORY_CACHE_BYTES"),
    platform("RGNIX_PLUGIN_MEMORY_CACHE_ENTRIES"),
    platform("RGNIX_PLUGIN_TRUST_POLICY_FILE"),
    platform("RGNIX_SCRIPT_COMPILE_NS_PENDING_CAP"),
    platform("RGNIX_SCRIPT_COMPILE_PENDING_CAP"),
    platform("RGNIX_SCRIPT_COMPILE_WAIT_MS"),
    platform("RGNIX_WASM_EPOCH_DEADLINE_MS"),
    platform("RGNIX_WASM_MAX_CONFIG_BYTES"),
    platform("RGNIX_WASM_MAX_FUEL"),
    platform("RGNIX_WASM_MEMORY_LIMIT_BYTES"),
    platform("RGNIX_WASM_REUSE_POOL_PER_SHARD"),
    platform("RGNIX_WASM_STACK_BYTES"),
    // --- Auth / JWT / mTLS (platform-only) ---
    platform("RGNIX_AUTH_CHALLENGE_SCHEME"),
    platform("RGNIX_AUTH_CONNECT_TIMEOUT_SECS"),
    platform("RGNIX_AUTH_POOL_IDLE_PER_HOST"),
    platform("RGNIX_AUTH_REQUEST_FAIL_TIMEOUT_SECS"),
    platform("RGNIX_AUTH_REQUEST_MAX_FAILS"),
    platform("RGNIX_AUTH_REQUEST_MAX_FORWARD_HEADER_BYTES"),
    platform("RGNIX_AUTH_REQUEST_MAX_IDENTITY_HEADERS"),
    platform("RGNIX_AUTH_REQUEST_MAX_IDENTITY_HEADER_BYTES"),
    platform("RGNIX_AUTH_REQUEST_TIMEOUT_SECS"),
    platform("RGNIX_AUTH_RESPECT_PROXY"),
    platform("RGNIX_JWKS_FETCH_TIMEOUT_SECS"),
    platform("RGNIX_JWKS_MAX_KEYS"),
    platform("RGNIX_JWKS_MAX_STALE_SECS"),
    platform("RGNIX_JWKS_REFRESH_SECS"),
    platform("RGNIX_JWT_CACHE_CAPACITY"),
    platform("RGNIX_JWT_LEEWAY_SECS"),
    platform("RGNIX_JWT_MAX_CLAIMS"),
    platform("RGNIX_JWT_MAX_CLAIM_VALUE_BYTES"),
    platform("RGNIX_MTLS_MAX_CA_CERTS"),
    platform("RGNIX_MTLS_VERIFY_CACHE_MAX_SECS"),
    // --- Config / Control-Plane / K8s / Operator / Fleet / Rollout (platform-only) ---
    platform("RGNIX_ALLOWED_SECRET_NAMES"),
    platform("RGNIX_BUNDLE_MAX_BYTES"),
    platform("RGNIX_CERT_WATCH_INTERVAL_SECS"),
    platform("RGNIX_CHECKPOINT_SYNC_SECS"),
    platform("RGNIX_CONFIG_MAX_INCLUDES"),
    platform("RGNIX_CONFIG_MAX_REWRITES"),
    platform("RGNIX_CONTROL_IDLE_TIMEOUT_SECS"),
    platform("RGNIX_CONTROL_MAX_PER_IP"),
    platform("RGNIX_CONTROL_REQUEST_TIMEOUT_SECS"),
    platform("RGNIX_CONTROL_WATCH_INTERVAL_MS"),
    platform("RGNIX_CONTROLLER_NAME"),
    platform("RGNIX_DATA_PLANE_BINARY_NAME"),
    platform("RGNIX_DATA_PLANE_EBPF_BAN_SOCKET"),
    platform("RGNIX_DATA_PLANE_IMAGE"),
    platform("RGNIX_DATA_PLANE_IMAGE_PULL_POLICY"),
    platform("RGNIX_DATA_PLANE_LISTEN_HOST"),
    platform("RGNIX_DATA_PLANE_SERVICE_ACCOUNT"),
    platform("RGNIX_ENGINE"),
    platform("RGNIX_FIELD_MANAGER"),
    platform("RGNIX_FLEET_FRESH_SECS"),
    platform("RGNIX_FLEET_MAX_SKEW_SECS"),
    platform("RGNIX_FLEET_POLL_SECS"),
    platform("RGNIX_FLEET_TIMEOUT_SECS"),
    platform("RGNIX_FLEET_WAIT_MAX_BYTES"),
    platform("RGNIX_FLEET_WAIT_POLL_MS"),
    platform("RGNIX_FLEET_WAIT_TIMEOUT_SECS"),
    platform("RGNIX_HTTPS_LISTEN"),
    platform("RGNIX_HTTP_LISTEN"),
    platform("RGNIX_HYPER_HTTP3"),
    platform("RGNIX_IDENTITY_MAX_CIDRS"),
    platform("RGNIX_INGRESS_CONTROLLER_NAME"),
    platform("RGNIX_INGRESS_POLL_MS"),
    platform("RGNIX_INGRESS_RETRY_SECS"),
    platform("RGNIX_K8S_API_TIMEOUT_SECS"),
    platform("RGNIX_K8S_CALL_TIMEOUT_SECS"),
    platform("RGNIX_K8S_CLUSTER_DOMAIN"),
    platform("RGNIX_LEASE_DURATION_SECS"),
    platform("RGNIX_LEASE_RENEW_SECS"),
    platform("RGNIX_MAX_ADMISSION_CONCURRENCY"),
    platform("RGNIX_MAX_CONCURRENT_SIMULATIONS"),
    platform("RGNIX_METRIC_GATE_ALLOW_CIDRS"),
    platform("RGNIX_METRIC_GATE_CONCURRENCY"),
    platform("RGNIX_METRIC_GATE_FRESH_SECS"),
    platform("RGNIX_METRIC_GATE_POLL_SECS"),
    platform("RGNIX_METRIC_GATE_RESPECT_PROXY"),
    platform("RGNIX_MIGRATE_MAX_INPUT_BYTES"),
    platform("RGNIX_OPERATOR_ADMIN_LISTEN"),
    platform("RGNIX_OPERATOR_BACKOFF_BASE_MS"),
    platform("RGNIX_OPERATOR_BACKOFF_MAX_MS"),
    platform("RGNIX_OPERATOR_CRD_REPROBE_SECS"),
    platform("RGNIX_OPERATOR_FIELD_MANAGER"),
    platform("RGNIX_OPERATOR_HEARTBEAT_STALL_SECS"),
    platform("RGNIX_OPERATOR_LEASE_DURATION_SECS"),
    platform("RGNIX_OPERATOR_LEASE_RENEW_SECS"),
    platform("RGNIX_OPERATOR_LEASE_TIMEOUT_SECS"),
    platform("RGNIX_OPERATOR_MAX_CONCURRENT_RECONCILES"),
    platform("RGNIX_OPERATOR_MAX_QUEUE_KEYS"),
    platform("RGNIX_OPERATOR_RESYNC_SECS"),
    platform("RGNIX_ROLLOUT_MAX_SAMPLES"),
    platform("RGNIX_SECRET_LABEL_SELECTOR"),
    platform("RGNIX_SECRET_POLL_INTERVAL_SECS"),
    platform("RGNIX_STATUS_CONCURRENCY"),
    platform("RGNIX_TENANCY_MAX_BODY_BYTES"),
    platform("RGNIX_TENANCY_MAX_NAMESPACES"),
    platform("RGNIX_TENANCY_MAX_POLICY_BYTES"),
    platform("RGNIX_TENANCY_MAX_TIMEOUT_SECS"),
    // --- Defense / WAF / Gossip / XDP / io_uring / TLS Policy (platform-only) ---
    platform("RGNIX_DEFENSE_CANARY_COOKIE"),
    platform("RGNIX_DEFENSE_CANARY_PREFIX"),
    platform("RGNIX_DEFENSE_FIELD_MANAGER"),
    platform("RGNIX_DEFENSE_GOSSIP_BIND"),
    platform("RGNIX_DEFENSE_GOSSIP_PEERS"),
    platform("RGNIX_DEFENSE_GOSSIP_PORT"),
    platform("RGNIX_DEFENSE_GOSSIP_SECRET_FILE"),
    platform("RGNIX_DEFENSE_GOSSIP_WIRE_VERSION"),
    platform("RGNIX_DEFENSE_HISTORY_RETENTION"),
    platform("RGNIX_DEFENSE_RF_CAPACITY"),
    platform("RGNIX_DEFENSE_TAINT_IPV6_PREFIX"),
    platform("RGNIX_DEFENSE_TARPIT_DRIP_BYTES"),
    platform("RGNIX_DEFENSE_WATERMARK_PREFIX"),
    platform("RGNIX_DEFENSE_XDP_BAN_COOLDOWN_SECS"),
    platform("RGNIX_EBPF_BAN_SOCKET"),
    platform("RGNIX_FORENSIC_RING_CAPACITY"),
    platform("RGNIX_GOSSIP_CHANNEL_CAP"),
    platform("RGNIX_GOSSIP_DIRTY_CAP_PER_SHARD"),
    platform("RGNIX_GOSSIP_HEARTBEAT_MS"),
    platform("RGNIX_GOSSIP_MAX_CLOCK_SKEW_SECS"),
    platform("RGNIX_GOSSIP_MAX_REPLAY_ORIGINS"),
    platform("RGNIX_GOSSIP_PEER_TTL_MS"),
    platform("RGNIX_IO_URING"),
    platform("RGNIX_IO_URING_BUF_RING_ENTRIES"),
    platform("RGNIX_IO_URING_DRAIN_WAIT_MS"),
    platform("RGNIX_IO_URING_ENTRIES"),
    platform("RGNIX_IO_URING_NET"),
    platform("RGNIX_IO_URING_SEND_ZC"),
    platform("RGNIX_IO_URING_SEND_ZC_MIN_BYTES"),
    platform("RGNIX_KYA_SECRET"),
    platform("RGNIX_MAX_TARPIT_CONCURRENT"),
    platform("RGNIX_RATELIMIT_GOSSIP_FLUSH_MS"),
    platform("RGNIX_REQUIRE_PQC"),
    platform("RGNIX_RLS_ALLOW_CIDRS"),
    platform("RGNIX_RLS_EXTRA_PASSTHROUGH_HEADERS"),
    platform("RGNIX_TAINT_TABLE_CAPACITY"),
    platform("RGNIX_TLS_BACKEND"),
    platform("RGNIX_WAF_MAX_CUSTOM_RULES"),
    platform("RGNIX_WAF_MAX_DECOMPRESS_RATIO"),
    platform("RGNIX_WAF_MAX_EXCLUSIONS"),
    platform("RGNIX_WAF_MAX_EXTRACTED_FIELDS"),
    platform("RGNIX_XDP_ADMIN"),
    platform("RGNIX_XDP_ADMIN_CA_FILE"),
    platform("RGNIX_XDP_ADMIN_TOKEN_FILE"),
    platform("RGNIX_XDP_ADMIN_URL"),
    platform("RGNIX_XDP_BAN_COOLDOWN_SECS"),
    platform("RGNIX_XDP_BAN_QUEUE_CAP"),
    platform("RGNIX_XDP_BAN_SOCKET"),
    platform("RGNIX_XDP_BAN_SOCKET_GID"),
    platform("RGNIX_XDP_BAN_ALLOW_CIDRS"),
    platform("RGNIX_XDP_BAN_SOCKET_TIMEOUT_MS"),
    platform("RGNIX_XDP_BPF_CPU"),
    platform("RGNIX_XDP_CLANG"),
    platform("RGNIX_XDP_CLANG_ARGS"),
    platform("RGNIX_XDP_COMPILE_TIMEOUT_SECS"),
    platform("RGNIX_XDP_HISTORY_RETENTION"),
    platform("RGNIX_XDP_IP_BIN"),
    platform("RGNIX_XDP_LOCK_DIR"),
    platform("RGNIX_XDP_PIN_DIR"),
    platform("RGNIX_XDP_RATE_SCAN_SECS"),
    platform("RGNIX_XDP_REPLAY_MAX_BYTES"),
    platform("RGNIX_XDP_REPLAY_MAX_FRAMES"),
    platform("RGNIX_XDP_STATUS_TIMEOUT_SECS"),
    platform("RGNIX_XDP_TICK_MS"),
    platform("RGNIX_XDP_TLS_FLOOD_CAPACITY"),
    platform("RGNIX_XDP_TLS_FLOOD_IPV6_PREFIX"),
    platform("RGNIX_XDP_TLS_FLOOD_THRESHOLD"),
    platform("RGNIX_XDP_TLS_FLOOD_WINDOW_SECS"),
    platform("RGNIX_XDP_WORKER_THREADS"),
    // --- History & MCP & Test harness (platform-only) ---
    platform("RGNIX_HISTORY_KEY_FILE"),
    platform("RGNIX_HISTORY_LOCK_TIMEOUT_MS"),
    platform("RGNIX_HISTORY_MAX_BYTES"),
    platform("RGNIX_HISTORY_MAX_REVISIONS"),
    platform("RGNIX_HISTORY_MAX_SECRET_REVISIONS"),
    platform("RGNIX_HISTORY_SECRET_MODE"),
    platform("RGNIX_MCP_ADMIN_CA_FILE"),
    platform("RGNIX_MCP_ADMIN_TOKEN_FILE"),
    platform("RGNIX_MCP_ADMIN_URL"),
    platform("RGNIX_MCP_MAX_FUZZ_CASES"),
    platform("RGNIX_MCP_MAX_MESSAGE_BYTES"),
    platform("RGNIX_MCP_READ_ROOT"),
    platform("RGNIX_PROP_CASES"),
    platform("RGNIX_PROP_SEED"),
    platform("RGNIX_ROUTING_BENCH_OUTPUT"),
    // --- Tenant-safe data-plane tuning knobs ---
    tenant("RGNIX_CACHE_KEYS_SIZE"),
    tenant("RGNIX_CACHE_META_MAX_BYTES"),
    tenant("RGNIX_CACHE_RAM_ENTRY_MAX_BYTES"),
    tenant("RGNIX_CACHE_RAM_ZONE_MAX_BYTES"),
    tenant("RGNIX_COARSE_CLOCK_SYNC_MS"),
    tenant("RGNIX_COARSE_CLOCK_TICK_MS"),
    tenant("RGNIX_DNS_MIN_TTL_SECS"),
    tenant("RGNIX_DNS_RETRY_SECS"),
    tenant("RGNIX_DNS_STALE_GRACE_SECS"),
    tenant("RGNIX_DNS_TIMEOUT_MS"),
    tenant("RGNIX_EXPERIMENT_METRICS"),
    tenant("RGNIX_EXPERIMENT_METRICS_INCLUDE_EXPERIMENT_ID"),
    tenant("RGNIX_EXPERIMENT_METRICS_INCLUDE_TRAFFIC_TYPE"),
    tenant("RGNIX_EXPERIMENT_METRICS_INCLUDE_VARIANT"),
    tenant("RGNIX_EXPERIMENT_METRICS_INCLUDE_WARMUP"),
    tenant("RGNIX_EXPERIMENT_METRICS_MAX_ACTIVE_EXPERIMENTS"),
    tenant("RGNIX_EXPERIMENT_METRICS_MAX_SERIES_GROUPS"),
    tenant("RGNIX_EXPERIMENT_METRICS_SHARDS"),
    tenant("RGNIX_FORENSIC_MIRROR_MAX_BODY_BYTES"),
    tenant("RGNIX_FORENSIC_MIRROR_TIMEOUT_MS"),
    tenant("RGNIX_H2_ADAPTIVE_WINDOW"),
    tenant("RGNIX_H2_INITIAL_CONN_WINDOW"),
    tenant("RGNIX_H2_INITIAL_STREAM_WINDOW"),
    tenant("RGNIX_H2_KEEPALIVE_INTERVAL_SECS"),
    tenant("RGNIX_H2_KEEPALIVE_TIMEOUT_SECS"),
    tenant("RGNIX_H2_MAX_CONCURRENT_STREAMS"),
    tenant("RGNIX_H2_MAX_FRAME_SIZE"),
    tenant("RGNIX_H3_ALT_SVC_MAX_AGE_SECS"),
    tenant("RGNIX_H3_ALT_SVC_PORT"),
    tenant("RGNIX_H3_CONN_HEADER_CONCURRENCY"),
    tenant("RGNIX_H3_CONN_WINDOW_BYTES"),
    tenant("RGNIX_H3_MAX_BIDI_STREAMS"),
    tenant("RGNIX_H3_MAX_UNI_STREAMS"),
    tenant("RGNIX_H3_STREAM_WINDOW_BYTES"),
    tenant("RGNIX_H3_UDP_BUF_BYTES"),
    tenant("RGNIX_JEMALLOC_ARENAS"),
    tenant("RGNIX_JEMALLOC_DECAY_MS"),
    tenant("RGNIX_L4_CONNECT_TIMEOUT_SECS"),
    tenant("RGNIX_L4_IDLE_TIMEOUT_SECS"),
    tenant("RGNIX_L4_MAX_CLIENT_HELLO_BYTES"),
    tenant("RGNIX_L4_MAX_CONNECT_TRIES"),
    tenant("RGNIX_L4_RELAY_BUF_BYTES"),
    tenant("RGNIX_L4_SNI_TIMEOUT_SECS"),
    tenant("RGNIX_LISTEN_BACKLOG"),
    tenant("RGNIX_LOG_MAX_OPEN_FILES"),
    tenant("RGNIX_LOG_QUEUE_CAPACITY"),
    tenant("RGNIX_LOG_SHUTDOWN_TIMEOUT_SECS"),
    tenant("RGNIX_MAX_BODY_INSPECT_BYTES"),
    tenant("RGNIX_MAX_CONCURRENT_BROTLI"),
    tenant("RGNIX_MAX_CONCURRENT_DNS_LOOKUPS"),
    tenant("RGNIX_MAX_CONCURRENT_HEALTH_PROBES"),
    tenant("RGNIX_MAX_CONCURRENT_HEALTH_PROBES_PER_BACKEND"),
    tenant("RGNIX_MAX_GLOBAL_RESPONSE_SPOOL"),
    tenant("RGNIX_MAX_HEADER_BUFFER_BYTES"),
    tenant("RGNIX_MAX_MIRRORS"),
    tenant("RGNIX_MAX_URI_BYTES"),
    tenant("RGNIX_MIRROR_ALLOW_UNARY_GRPC"),
    tenant("RGNIX_MIRROR_CONNECT_TIMEOUT_SECS"),
    tenant("RGNIX_MIRROR_DEFAULT_BODY_BYTES"),
    tenant("RGNIX_MIRROR_DEFAULT_TIMEOUT_MS"),
    tenant("RGNIX_MIRROR_MAX_BODY_BYTES"),
    tenant("RGNIX_MIRROR_POOL_MAX_IDLE_PER_HOST"),
    tenant("RGNIX_OTLP_MAX_BATCH_BYTES"),
    tenant("RGNIX_OTLP_MAX_RECORD_BYTES"),
    tenant("RGNIX_OTLP_MAX_RESPONSE_BYTES"),
    tenant("RGNIX_OTLP_MAX_RETRIES"),
    tenant("RGNIX_OTLP_NO_PROXY"),
    tenant("RGNIX_OTLP_RETRY_BASE_MS"),
    tenant("RGNIX_OTLP_SHUTDOWN_TIMEOUT_SECS"),
    tenant("RGNIX_PLAIN_CACHE_TOUCH_INTERVAL_MS"),
    tenant("RGNIX_PLAIN_STATIC_CACHE_MAX_BYTES"),
    tenant("RGNIX_PLAIN_WORKER_CACHE_LIMIT"),
    tenant("RGNIX_PLUGIN_LOG_BURST"),
    tenant("RGNIX_PLUGIN_LOG_MAX_NAMESPACES"),
    tenant("RGNIX_PLUGIN_LOG_RATE_PER_SEC"),
    tenant("RGNIX_PROXY_PROTOCOL_TIMEOUT_MS"),
    tenant("RGNIX_RATE_LIMIT_TABLE_CAPACITY"),
    tenant("RGNIX_RLS_DNS_CACHE_TTL_SECS"),
    tenant("RGNIX_RLS_H2_KEEPALIVE_INTERVAL_SECS"),
    tenant("RGNIX_RLS_H2_KEEPALIVE_TIMEOUT_SECS"),
    tenant("RGNIX_RLS_MAX_INFLIGHT"),
    tenant("RGNIX_RLS_MAX_RESPONSE_BYTES"),
    tenant("RGNIX_RLS_POOL_IDLE_TIMEOUT_SECS"),
    tenant("RGNIX_RLS_POOL_MAX_IDLE_PER_HOST"),
    tenant("RGNIX_TELEMETRY_MAX_LABELS"),
    tenant("RGNIX_TELEMETRY_RUNTIME_MAX_OBJECTS"),
    platform("RGNIX_CONTROL_TLS_CIPHERS"),
    platform("RGNIX_CONTROL_TLS_MIN_VERSION"),
    tenant("RGNIX_TLS_HANDSHAKE_TIMEOUT"),
    tenant("RGNIX_TLS_KTLS"),
    tenant("RGNIX_TLS_MIRROR_CLIENT_CACHE_CAP"),
    tenant("RGNIX_TLS_RELEASE_BUFFERS"),
    tenant("RGNIX_TLS_RELEASE_BUFFERS_THRESHOLD"),
    tenant("RGNIX_TLS_SESSION_CACHE_SIZE"),
    tenant("RGNIX_TLS_SESSION_TICKETS"),
    tenant("RGNIX_TRACE_SAMPLE_RATIO"),
    tenant("RGNIX_UPSTREAM_H2_CLIENT_WORKERS"),
    tenant("RGNIX_UPSTREAM_H2_KEEPALIVE_INTERVAL_SECS"),
    tenant("RGNIX_UPSTREAM_H2_KEEPALIVE_TIMEOUT_SECS"),
    tenant("RGNIX_UPSTREAM_H2_KEEPALIVE_WHILE_IDLE"),
    tenant("RGNIX_UPSTREAM_IDLE_SHRINK_BYTES"),
    tenant("RGNIX_UPSTREAM_MAX_HEADER_BUFFER_BYTES"),
    tenant("RGNIX_UPSTREAM_SWEEP_SHRINK_BYTES"),
    tenant("RGNIX_WAF_DURATION_SAMPLE_RATE"),
    tenant("RGNIX_WORKER_BLOCKING_THREADS"),
    tenant("RGNIX_WORKER_EVENT_INTERVAL"),
];

pub fn lookup(name: &str) -> Option<TunableSpec> {
    let upper = name.to_ascii_uppercase();
    REGISTERED_TUNABLES
        .iter()
        .copied()
        .find(|spec| spec.name == upper)
}

/// Returns `true` iff `name` is an explicitly registered `TunableScope::TenantDataPlane` knob.
/// Unknown and `PlatformOnly` `RGNIX_*` variables are rejected by default.
pub fn is_tenant_allowed_rgnix_env(name: &str) -> bool {
    lookup(name).is_some_and(|spec| spec.scope == TunableScope::TenantDataPlane)
}

/// Returns any unrecognized `RGNIX_*` variables present in the provided `(key, value)` pairs.
pub fn unknown_rgnix_vars<'a>(vars: impl IntoIterator<Item = &'a str>) -> Vec<&'a str> {
    vars.into_iter()
        .filter(|k| k.to_ascii_uppercase().starts_with("RGNIX_") && lookup(k).is_none())
        .collect()
}

/// Audits the current process environment at startup and logs warnings for unknown `RGNIX_*`
/// variables (e.g., typos that would otherwise silently fall back to defaults).
pub fn audit_process_env() {
    let keys: Vec<String> = std::env::vars_os()
        .filter_map(|(k, _)| k.into_string().ok())
        .collect();
    for unknown in unknown_rgnix_vars(keys.iter().map(String::as_str)) {
        log::warn!(
            "unrecognized environment variable {unknown:?} (not in rgnix tunables registry; check spelling)"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    fn collect_rgnix_env_literals(dir: &Path, out: &mut BTreeSet<String>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect_rgnix_env_literals(&path, out);
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            let bytes = text.as_bytes();
            let mut i = 0usize;
            while i < bytes.len() {
                if bytes[i] == b'"' {
                    let start = i + 1;
                    i += 1;
                    while i < bytes.len() && bytes[i] != b'"' {
                        if bytes[i] == b'\\' {
                            i += 2;
                        } else {
                            i += 1;
                        }
                    }
                    if i < bytes.len() {
                        let lit = &text[start..i];
                        if lit.starts_with("RGNIX_")
                            && !lit.ends_with('_')
                            && lit
                                .bytes()
                                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                        {
                            out.insert(lit.to_owned());
                        }
                    }
                }
                i += 1;
            }
        }
    }

    #[test]
    fn registry_has_no_duplicates_and_covers_all_source_rgnix_env_vars() {
        let mut seen = BTreeSet::new();
        for spec in REGISTERED_TUNABLES {
            assert!(
                seen.insert(spec.name),
                "duplicate tunable entry in REGISTERED_TUNABLES: {}",
                spec.name
            );
        }

        let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut used = BTreeSet::new();
        collect_rgnix_env_literals(&src_dir, &mut used);
        let missing: Vec<&String> = used
            .iter()
            .filter(|name| !seen.contains(name.as_str()))
            .collect();
        assert!(
            missing.is_empty(),
            "unregistered RGNIX_* env var(s) found in src/: {missing:?}; classify them in src/runtime/tunables.rs"
        );
    }

    #[test]
    fn security_sensitive_rgnix_vars_are_platform_only() {
        for forbidden in [
            "RGNIX_EBPF_BAN_SOCKET",
            "RGNIX_OCI_TRUSTED_REALMS",
            "RGNIX_WAF_MAX_CUSTOM_RULES",
            "RGNIX_WAF_MAX_EXTRACTED_FIELDS",
            "RGNIX_WASM_MAX_FUEL",
            "RGNIX_WASM_MEMORY_LIMIT_BYTES",
            "RGNIX_REQUIRE_PQC",
            "RGNIX_TLS_BACKEND",
            "RGNIX_CONTROL_WATCH_INTERVAL_MS",
            "RGNIX_GOSSIP_MAX_CLOCK_SKEW_SECS",
            "RGNIX_DEFENSE_GOSSIP_SECRET_FILE",
            "RGNIX_RLS_ALLOW_CIDRS",
            "RGNIX_ADMIN_TOKEN_FILE",
            "RGNIX_HISTORY_KEY_FILE",
            "RGNIX_PLUGIN_TRUST_POLICY_FILE",
            concat!("RGNIX_", "UNKNOWN_TYPO_VAR"),
        ] {
            assert!(
                !is_tenant_allowed_rgnix_env(forbidden),
                "{forbidden} must not be tenant-allowed"
            );
        }
        for allowed in [
            "RGNIX_MAX_URI_BYTES",
            "RGNIX_MAX_HEADER_BUFFER_BYTES",
            "RGNIX_H2_MAX_CONCURRENT_STREAMS",
            "RGNIX_MIRROR_MAX_BODY_BYTES",
            "RGNIX_JEMALLOC_ARENAS",
        ] {
            assert!(
                is_tenant_allowed_rgnix_env(allowed),
                "{allowed} should be tenant-allowed"
            );
        }
    }

    #[test]
    fn unknown_rgnix_vars_detects_typos() {
        let typo = concat!("RGNIX_", "MAX_URI_BYTEZ");
        let typos = unknown_rgnix_vars(["PATH", "RGNIX_MAX_URI_BYTES", typo]);
        assert_eq!(typos, vec![typo]);
    }
}

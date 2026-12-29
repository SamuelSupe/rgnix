# Local, Gossip (`RGL1`) and Envoy RateLimitService { #本地限流与标准-envoy-ratelimitservice-grpc-v3 }

rgnix supports three complementary rate-limiting modes.

1. **Process-local token buckets (`scope=local`, default).** Each process independently enforces its configured route limits and aggregate namespace rate budgets.
2. **Zero-dependency multi-replica Gossip soft-consistent rate limiting (`scope=gossip`, `RGL1`, v2.2+).** Replicas synchronize per-route token consumption deltas over the authenticated HMAC-SHA256 UDP gossip mesh (`--taint-gossip-listen`, `--taint-gossip-peer`, `--taint-gossip-secret-file`) without Redis or any external service. Configure `rgnix_limit_rate RPS [burst=N] [key=...] scope=gossip` (standalone) or `RoutePolicy.spec.rateLimit.local.scope: gossip` (Gateway). When active, `/v1/config.rate_limit_scope` reports `gossip`, forged UDP packets are rejected, routes stay isolated, and restarted peers re-converge on rejoin.
3. **External distributed route limits (Envoy RateLimitService gRPC v3).** rgnix calls Envoy v3 `ShouldRateLimit` over cleartext HTTP/2 (`h2c`, `http://`) or HTTP/2 over TLS (`https://`, with custom CA support). It balances HTTP/2 calls round-robin across comma-separated endpoints and multiple DNS records, including Kubernetes headless Services. Clusters using a custom DNS suffix instead of `cluster.local` can set `RGNIX_K8S_CLUSTER_DOMAIN` (or `KUBERNETES_CLUSTER_DOMAIN`) so Kubernetes Service DNS and cross-namespace `ReferenceGrant` validation recognize the cluster domain. Clusters running Pods/Services in CGNAT `100.64.0.0/10` (such as AWS EKS custom networking, kops, Gardener, or ACK) can opt in via `RGNIX_RLS_ALLOW_CIDRS` while cloud IMDS endpoints (`169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`) remain unconditionally blocked. Response header passthrough allows both legacy `X-RateLimit-*` and standard IETF `RateLimit-*` headers. Replicas share strict counters by connecting to the same rate-limit service. If a call fails, allow the request (`open`), return 503 (`closed`) or fall back to a preconfigured local bucket (`local`). See [configuration examples](route-policy.md#standard-envoy-ratelimitservice-grpc-v3).

Use `rgnix_limit_rate` / `rgnix_limit_conn` for local or gossip route limits. For strict external distributed limits use `rgnix_external_rate_limit` (standalone), `RoutePolicy.spec.rateLimit.external` (Gateway API CRD) or `rgnix.io/external-rate-limit` (annotation). Administrators configure aggregate namespace limits with `requests_per_second` / `burst` in the tenant policy. See [Features](product-features.md) and [Platform policies](platform-policies.md).

With `scope=local` alone, N replicas can serve up to N times the per-replica rate. `scope=gossip` converges cluster-wide rates softly with zero external infrastructure (small transient overshoot is possible within one gossip interval). For a strict strongly-consistent shared quota, use Envoy RateLimitService or enforce the policy centrally at the deployment entrance.

## Gossip (`RGL1`) fault contract & degraded observability

`scope=gossip` is designed for **best-effort, soft-consistent abuse mitigation** on healthy low-latency cluster networks — not as a hard billing ledger or strict global quota under network partitions:

- **Liveness & keepalives:** Replicas flush rate-limit deltas every 100 ms (`RGNIX_RATELIMIT_GOSSIP_FLUSH_MS`) and send authenticated 62-byte `RGL1` keepalive packets (`n = 0`) every 5 seconds (`RGNIX_GOSSIP_HEARTBEAT_MS`). Peers with no authenticated traffic within 15 seconds (`RGNIX_GOSSIP_PEER_TTL_MS`) are marked unhealthy.
- **Packet loss, partition & restart semantics:**
  - Under transient UDP packet loss, dropped deltas cause temporary undercounting (soft overshoot bounded by the lost window) without blocking requests or wedging buckets.
  - Under a network partition (all peers unreachable beyond the liveness TTL), each partition silently continues enforcing its **local** token bucket while flipping `rgnix_ratelimit_gossip_degraded` to `1` and `/v1/config.effective_rate_limit_mode` to `"local_degraded"`.
  - When a pod restarts with a fresh random `origin_id` and sequence `1`, peers accept its packets immediately and re-converge without manual intervention.
- **Dedicated telemetry & status surfaces:**
  - Prometheus metrics: `rgnix_ratelimit_gossip_packets_total{direction,result}`, `rgnix_gossip_peers_configured`, `rgnix_gossip_peers_healthy`, `rgnix_gossip_last_rx_timestamp_seconds`, and `rgnix_ratelimit_gossip_degraded` (separate from WAF taint `rgnix_defense_gossip_packets_total`).
  - `/v1/config` exposes `effective_rate_limit_mode` (`"local"`, `"local_degraded"`, or `"gossip"`) and a `gossip` health summary (`configured_peers`, `healthy_peers`, `last_rx_unix`, `degraded`).
  - Gateway routes specifying `scope: gossip` while the gossip mesh is disabled on the controller emit an explicit `rgnix.io/RateLimitDegraded` (`reason: GossipDisabled`) condition in route status.
  - Helm's built-in `PrometheusRule` ships the `RgnixRateLimitGossipDegraded` alert when `rgnix_ratelimit_gossip_degraded == 1`.
- **When to use External RLS instead:** Choose Envoy RateLimitService (`scope` + `external`) whenever strict per-tenant SLA enforcement, financial/API metering, or partition fail-closed behavior (`failure: closed`) is required.

When upgrading from a version with a Redis coordinator, follow these steps.

1. Remove `--global-rate-limit-file`. The new binary rejects this flag.
2. Remove the Helm `globalRateLimit` settings and dedicated Secret. The chart rejects old values specifying a coordinator Secret to prevent a silent change in scope.
3. Choose `scope=gossip` (zero-dependency soft-consistent multi-replica) or Envoy RateLimitService (strict external), or reallocate per-replica local quotas.
4. Replace `rgnix_global_rate_limit_*` metrics with the request rejection, namespace rejection and limiter capacity metrics. `/v1/config.rate_limit_scope` reports `gossip` when gossip rate limiting is active, or `process` otherwise.

Offline request simulation uses separate local buckets and optional simulated RLS responses, leaving live quotas unchanged.

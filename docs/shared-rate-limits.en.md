# Local, Gossip (`RGL1`) and Envoy RateLimitService { #本地限流与标准-envoy-ratelimitservice-grpc-v3 }

rgnix supports three complementary rate-limiting modes.

1. **Process-local token buckets (`scope=local`, default).** Each process independently enforces its configured route limits and aggregate namespace rate budgets.
2. **Zero-dependency multi-replica Gossip soft-consistent rate limiting (`scope=gossip`, `RGL1`, v2.2+).** Replicas synchronize per-route token consumption deltas over the authenticated HMAC-SHA256 UDP gossip mesh (`--taint-gossip-listen`, `--taint-gossip-peer`, `--taint-gossip-secret-file`) without Redis or any external service. Configure `rgnix_limit_rate RPS [burst=N] [key=...] scope=gossip` (standalone) or `RoutePolicy.spec.rateLimit.local.scope: gossip` (Gateway). When active, `/v1/config.rate_limit_scope` reports `gossip`, forged UDP packets are rejected, routes stay isolated, and restarted peers re-converge on rejoin.
3. **External distributed route limits (Envoy RateLimitService gRPC v3).** rgnix calls Envoy v3 `ShouldRateLimit` over cleartext HTTP/2 (`h2c`, `http://`) or HTTP/2 over TLS (`https://`, with custom CA support). It balances HTTP/2 calls round-robin across comma-separated endpoints and multiple DNS records, including Kubernetes headless Services. Replicas share strict counters by connecting to the same rate-limit service. If a call fails, allow the request (`open`), return 503 (`closed`) or fall back to a preconfigured local bucket (`local`). See [configuration examples](route-policy.md#standard-envoy-ratelimitservice-grpc-v3).

Use `rgnix_limit_rate` / `rgnix_limit_conn` for local or gossip route limits. For strict external distributed limits use `rgnix_external_rate_limit` (standalone), `RoutePolicy.spec.rateLimit.external` (Gateway API CRD) or `rgnix.io/external-rate-limit` (annotation). Administrators configure aggregate namespace limits with `requests_per_second` / `burst` in the tenant policy. See [Features](product-features.md) and [Platform policies](platform-policies.md).

With `scope=local` alone, N replicas can serve up to N times the per-replica rate. `scope=gossip` converges cluster-wide rates softly with zero external infrastructure (small transient overshoot is possible within one gossip interval). For a strict strongly-consistent shared quota, use Envoy RateLimitService or enforce the policy centrally at the deployment entrance.

When upgrading from a version with a Redis coordinator, follow these steps.

1. Remove `--global-rate-limit-file`. The new binary rejects this flag.
2. Remove the Helm `globalRateLimit` settings and dedicated Secret. The chart rejects old values specifying a coordinator Secret to prevent a silent change in scope.
3. Choose `scope=gossip` (zero-dependency soft-consistent multi-replica) or Envoy RateLimitService (strict external), or reallocate per-replica local quotas.
4. Replace `rgnix_global_rate_limit_*` metrics with the request rejection, namespace rejection and limiter capacity metrics. `/v1/config.rate_limit_scope` reports `gossip` when gossip rate limiting is active, or `process` otherwise.

Offline request simulation uses separate local buckets and optional simulated RLS responses, leaving live quotas unchanged.

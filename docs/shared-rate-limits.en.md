# Local rate limits and Envoy RateLimitService { #本地限流与标准-envoy-ratelimitservice-grpc-v3 }

rgnix supports two complementary rate-limiting modes.

1. **Process-local token buckets.** Each process independently enforces its configured route limits and aggregate namespace rate budgets.
2. **Distributed route limits.** rgnix calls Envoy v3 `ShouldRateLimit` over cleartext HTTP/2 (`h2c`, `http://`) or HTTP/2 over TLS (`https://`, with custom CA support). It balances HTTP/2 calls round-robin across comma-separated endpoints and multiple DNS records, including Kubernetes headless Services. Replicas can share counters by connecting to the same rate-limit service. If a call fails, allow the request (`open`), return 503 (`closed`) or fall back to a preconfigured local bucket (`local`). See [configuration examples](route-policy.md#standard-envoy-ratelimitservice-grpc-v3).

Use `rgnix_limit_rate` / `rgnix_limit_conn` for local route limits. For distributed limits use `rgnix_external_rate_limit` (standalone), `RoutePolicy.spec.rateLimit.external` (Gateway API CRD) or `rgnix.io/external-rate-limit` (annotation). Administrators configure aggregate namespace limits with `requests_per_second` / `burst` in the tenant policy. See [Features](product-features.md) and [Platform policies](platform-policies.md).

With local buckets alone, N replicas can serve up to N times the per-replica rate. Each has its own burst allowance. Scaling changes the aggregate quota and process restarts reset local buckets. For a strict shared quota, use Envoy RateLimitService or enforce the policy centrally at the deployment entrance.

When upgrading from a version with a Redis coordinator, follow these steps.

1. Remove `--global-rate-limit-file`. The new binary rejects this flag.
2. Remove the Helm `globalRateLimit` settings and dedicated Secret. The chart rejects old values specifying a coordinator Secret to prevent a silent change in scope.
3. Reallocate route and namespace quotas according to replica count. The previous scope, dependency failure mode, Redis timeout and shared key capacity no longer affect request processing.
4. Replace `rgnix_global_rate_limit_*` metrics with the request rejection, namespace rejection and limiter capacity metrics. `/v1/config.rate_limit_scope` reports `process`.

Offline request simulation uses separate local buckets and optional simulated RLS responses, leaving live quotas unchanged.

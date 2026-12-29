# Traffic policies, authentication, scheduling and diagnostics

These features share immutable route snapshots, compiled RGL and streaming proxy support. Standalone mode publishes configurations on SIGHUP. Ingress saves the last valid application policy and script together. Authentication, rate limits, active health checks, response compression and trace export are off by default. Hyper in file mode allows upstream failover within defined safety limits by default. Resource-generated routes default to streaming without retries. See [Request policies](proxy-request.md).

## Trusted proxies and access control

```nginx
set_real_ip_from 10.0.0.0/8;
set_real_ip_from 2001:db8:100::/48;
real_ip_header X-Forwarded-For;
real_ip_recursive on;
allow 203.0.113.0/24;
deny all;
```

These directives work in http, server and location blocks and are inherited by inner scopes. A local `set_real_ip_from` replaces the full trusted address set. Local allow/deny directives replace the full access rule set. Rules match in declaration order, with the first match winning. Unmatched requests are allowed. End an allowlist with `deny all`. Each set can contain up to 256 entries.

By default no proxies are trusted, `real_ip_header` is `X-Real-IP` and recursive is off. rgnix accepts forwarded addresses only from socket peers in trusted CIDRs. Sources include X-Real-IP, X-Forwarded-For, the `for=` field of Forwarded, `proxy_protocol` and custom headers containing an IP address. With recursive on, rgnix scans right to left, skips trusted hops and selects the nearest untrusted address. It discards malformed chains and those exceeding 8 KiB or 64 hops, falling back to the socket peer.

`$remote_addr` and `req.remote_addr()` use the resolved address. `$realip_remote_addr` retains the socket address. `$scheme` accepts only a single `X-Forwarded-Proto: http|https` value from a trusted socket peer. The Forwarded proto parameter does not set the scheme. Access logs, IP limits and CIDR rules share the same client identity.

```nginx
server {
    listen 0.0.0.0:8443 ssl proxy_protocol;
    set_real_ip_from 10.20.0.0/16;
    real_ip_header proxy_protocol;
    ssl_certificate server.crt;
    ssl_certificate_key server.key;
}
```

PROXY v1/v2 headers arrive before HTTP/TLS and require explicit enablement and trusted senders. TCP IPv4/IPv6 are supported. UNKNOWN/LOCAL preserve the socket address. UDP and Unix addresses are rejected. The total header timeout is 2s. The v1 limit is 108 bytes and the v2 payload limit is 512 bytes. TLVs are consumed without granting identity or SSL privileges. Every connection to an enabled listener must carry a PROXY header. Servers sharing an address must agree on the PROXY setting and trust list. Changes require a restart.

In Ingress mode the controller defines trusted proxies. Tenant annotations cannot expand that trust.

```sh
rgnix ingress --ingress-class rgnix --publish-service rgnix-system/rgnix \
  --trusted-proxy 10.20.0.0/16 --real-ip-header x-forwarded-for --real-ip-recursive
```

For PROXY protocol use `--proxy-protocol --real-ip-header proxy_protocol`. In Helm use `forwarding.*`. To preserve directly connected client addresses, consider `service.externalTrafficPolicy: Local`. Results depend on the cluster load balancer.

## Traffic budgets

```nginx
rgnix_limit_rate 100 burst=200 key=ip;
rgnix_limit_conn 20 key=header:x-tenant;
```

Rate and concurrency limits apply per process, with independent token buckets on each replica. See [Rate-limit scope](shared-rate-limits.md) for configuration and migration. Both directives work in HTTP, server and location contexts with inner overrides. Use `off` to disable. Rate specifies requests per second and burst defaults to rate. Conn limits concurrent requests or streams, independent of the TCP socket count. Available keys are `route`, `ip` (default), `header:NAME`, `cookie:NAME` and `jwt:CLAIM`. Missing keys share one empty bucket. Rate, burst and concurrency each accept 1..1,000,000.

Quotas are isolated by route, policy and key. **Each process counts independently.** Multiple replicas do not share one distributed quota. When using a header or cookie for tenant identity, the application or external authentication service must validate it. JWT keys use verified claims. Authentication precedes identity-dependent budget checks and plugins. Plugin changes never retroactively change budget keys.

Rate exhaustion returns 429. Concurrency or state capacity exhaustion returns 503 with `Retry-After: 1`. Requests never queue. The state table holds up to 16,384 entries and evicts only entries idle for at least 60s with no active requests. Stream completion and client cancellation release concurrency permits. Global `--max-inflight` and `--max-plugin-instances` still apply.

## Upstream protocols, scheduling and health

```nginx
upstream application {
    server 10.0.0.11:8080 weight=3;
    server 10.0.0.12:8080;
    least_conn;
    rgnix_max_inflight 200;
}
location / {
    proxy_pass https://application;
    proxy_http_version 2;
    proxy_ssl_name backend.example.com;
    proxy_ssl_trusted_certificate backend-ca.pem;
}
```

`proxy_http_version 1.1|2|auto` works in HTTP, server and location contexts. The default is 1.1. Version 2 requires HTTP/2, using prior-knowledge h2c over cleartext and ALPN over TLS. Auto negotiates H2/H1 over TLS and uses H1 over cleartext. gRPC uses version 2 and passes message streams, status trailers and bidirectional streams. There is no automatic HTTP/JSON to gRPC conversion.

`proxy_ssl_name` sets a fixed verification name and SNI without variables, defaulting to the URL host or named upstream. `proxy_ssl_trusted_certificate` sets an inherited PEM CA file that is parsed at load time and can be overridden. Certificate and hostname verification are always on. `proxy_ssl_verify` and `proxy_ssl_server_name` accept only on. Pools are isolated by CA and protocol. A CA change prevents reuse of connections established under the previous trust settings.

| Upstream directive | Behavior |
|---|---|
| Default / `rgnix_balance round_robin` | Weighted round-robin preserving fixed address declaration order |
| `least_conn` / `rgnix_balance least_conn` | Compares active request counts by weight and rotates ties |
| `ip_hash` | Stable hash of the resolved client IP |
| `rgnix_balance hash KEY` | Weighted rendezvous hashing with the traffic budget key selectors |
| `rgnix_balance sticky COOKIE` | Issues a random 32-character hexadecimal cookie for stable backend selection without a server-side session table |
| `rgnix_max_inflight N` | Total active request budget per upstream. Default 0 disables the separate limit. Maximum 1,000,000. HTTP, HTTPS and different probe settings share the budget. Existing requests still count after reloads that add a transport, switch endpoints or enable limits. Excess new requests return 503 |
| `rgnix_health_check PATH [interval=10s] [timeout=1s] [status=200]` | GET probe. Interval 1s..1h, timeout 1ms..30s, expected status 200..399 |

Sticky cookies use Path=/, Max-Age=86400, HttpOnly and SameSite=Lax. HTTPS adds Secure. Use different cookie names for different services. If a backend leaves the pool, hashing selects another healthy node. Traffic may return to the original node when it recovers. Stickiness provides neither session replication nor permanent binding.

Active checks are off by default. When enabled, new nodes require a successful probe before selection. Every subsequent result removes or restores the node. Probes use HTTP GET and never follow redirects. Cleartext HTTP probes skip system roots. HTTPS probes use the route's SNI, CA and client certificate. Different TLS settings have independent health state. Probes do not call the gRPC Health Checking RPC. Passive fault isolation also applies. File-mode Hyper failover follows [retry safety limits](proxy-request.md).

Hostnames resolve through the system resolver at initial load. The control plane refreshes A/AAAA records by DNS TTL at intervals bounded to 1s..1h. Fixed IPs skip DNS. Each query waits up to 2s and retries after about 5s on failure. Each hostname independently retains its last successful answer for up to 60s, including answers from startup. A failure cannot retain addresses withdrawn from other hostnames.

Duplicate addresses in a single `server` record count once. Records resolving to the same IP and port combine weights and share endpoint health. New DNS endpoints are probed promptly and must pass before receiving traffic if active checks are enabled. Address replacement leaves requests that already selected the old address intact. Kubernetes Service backends use EndpointSlice exclusively and bypass this DNS refresh process.

## JWT, external authentication and client certificates { #jwt外部认证及客户端证书 }

```nginx
rgnix_jwt jwks=keys.json issuer=https://issuer.example.com audience=my-api algorithm=RS256;
# jwks can also point to an HTTPS URL trusted by the system CA store
rgnix_auth_request http://auth.internal/check timeout=2s headers=x-user,x-tenant;
```

These policies inherit with overrides across HTTP, server and location contexts. Use `off` to disable. JWT authentication accepts a Bearer token with a fixed RS256 or ES256 algorithm and checks signature, issuer, audience, exp and nbf with 5s of clock skew. Missing or repeated Authorization, unknown kid, wrong algorithm and expired tokens fail. Tokens are limited to 16 KiB. JWKS accepts up to 1 MiB and 64 keys. RSA keys are roughly 2,048..8,192 bits. Files reload on SIGHUP. Remote JWKS refreshes about every 30s with a 3s total timeout, no redirects and no environment proxies. After refresh failures old keys remain valid for up to 5 minutes, then authentication fails. Request-supplied kid values cannot trigger network key fetches.

`req.claim("tenant")` returns a verified scalar claim. Missing values, objects and arrays yield nil. Numbers and booleans become strings. Up to 64 claims of 1 KiB each count toward the plugin host budget. Authentication rejection returns 401. RGL can use claims for application routing or return 403.

External authentication uses a bodyless GET carrying Authorization, Cookie and proxy-generated X-Original-Method, X-Original-URI, X-Original-Host and X-Real-IP. A 2xx allows access, 401/403 denies it, and other responses, timeouts or disconnects return 503. Response bodies do not affect the decision. Only up to 16 configured `x-` identity response headers are forwarded. Address forwarding headers are prohibited. Client-supplied values with those names are removed first. Each value is limited to 4 KiB. Redirects and automatic retries are disabled. Ingress external authentication requires a same-namespace Service.

```nginx
ssl_client_certificate client-ca.pem;
ssl_verify_client on; # optional or off
```

Client certificate settings are valid only in HTTP and server contexts. The default is off. On requires a certificate. Optional allows anonymous clients but validates any certificate presented. Each SNI host may specify its own CA. New handshakes use the current CA. Every new request also validates the chain against the current route CA, so CA revocation affects later requests on reused TLS connections. In-flight requests retain their snapshots. Cleartext HTTP requests cannot satisfy on.

## Static content and compression

```nginx
location /app/ {
    alias /srv/frontend/;
    try_files $uri $uri/ /index.html;
    gzip on;
    gzip_comp_level 3;
    brotli on;
    brotli_comp_level 4;
}
```

Location-only alias replaces a matched prefix with a fixed path and supports directories and exact files. Directory capabilities prevent symlink escapes. A root directive cancels inherited alias. `try_files` supports 2..8 candidates using `$uri`, `$uri/` or fixed absolute paths. The last item is a fixed path or `=400..599`. The fallback uses the current root/alias without rematching a location. This NGINX subset for static content and SPAs excludes named routes, query strings, arbitrary variables and internal redirect loops.

Configure gzip and Brotli in http, server or location. Both default to off. Since v1.0.4, `gzip_comp_level` and `brotli_comp_level` set only the level (1–9), regardless of directive order. When enabled without an explicit or inherited level, gzip uses 1 and Brotli uses 4. For older configurations specifying only a level, add `gzip on;` or `brotli on;` as appropriate.

`gzip_min_length` defaults to 1024. `gzip_types` applies to both algorithms and always includes text/html. Other defaults are text/plain, text/css, application/javascript, application/json and image/svg+xml.

Only uncompressed 200 responses of allowed MIME types qualify, and known lengths must meet the minimum. HEAD, Range/206, request or response no-transform, gRPC and SSE prevent compression, even if gRPC/SSE types are explicitly listed. Negotiation respects quality values, q=0 and wildcard exclusions. Unknown lengths can use streaming compression. rgnix adjusts Content-Length, ETag and Vary while preserving backpressure. Compression itself does not aggregate the entire response. See [Caching and buffering](proxy-cache.md) for configurable Hyper response buffering and pre-compression disk caching.

## Diagnostics and rollback { #诊断与回退 }

```sh
rgnix dump -c nginx.conf
rgnix explain -c nginx.conf --listener 127.0.0.1:8080 --host app.example.com --path /api/x
rgnix simulate -c nginx.conf --request request.json
rgnix serve -c nginx.conf --admin-token-file admin.token
```

simulate accepts listener, method, host, path, headers, client, body, client certificates, external authentication fixtures, repeat and hold_permits. It evaluates identity, authentication, limits and RGL using isolated budgets without contacting application upstreams. The CLI can explicitly contact the authentication service with --live-auth. The admin API uses fixtures only. See [Platform policies](platform-policies.md).

`--admin-token-file` or `RGNIX_ADMIN_TOKEN_FILE` enables the following Bearer-protected endpoints. The token must contain 32..4,096 printable non-whitespace characters. Changes to the token file reload automatically. `--admin-users-file` supports named roles and namespace scopes. See [Governance](governance.md).

| Method and path | Purpose |
|---|---|
| GET `/v1/config` | Active configuration digest, routes, backends and certificate availability |
| GET `/v1/routes`, `/v1/backends` | Route settings, live endpoint health and active counts |
| GET `/v1/explain?listener=...&host=...&path=...` | Normalized path and selected route, without running plugins |
| GET `/v1/history` | Current and previous eight process-local versions and the latest 16 file reload errors |
| POST `/v1/simulate` | Simulate authentication, rate limits and plugins without consuming live budgets |
| POST `/v1/rollback/VERSION` | Republish a retained standalone version with a new monotonically increasing version number |

Diagnostics redact configured request and response header values and authentication URL queries and omit private keys and tokens. Responses are limited to 8 MiB. Health, readiness and metrics retain their existing separate port behavior. Restrict admin HTTP access to controlled networks or port forwarding.

Rollback history is in memory by default. `--history-dir` archives configuration versions with certificates, plugins and standalone defense policy files. On restart, rgnix restores the last committed version. The next SIGHUP still loads current files. Kubernetes source resources control Ingress versions. The API returns 409 and requires source changes, preventing historical snapshots from restoring removed Services, endpoints or Secrets.

## Ingress application annotations { #ingress-应用注解 }

All annotations use the `rgnix.io/` prefix and apply to every path on the Ingress. Use separate Ingress resources for independent applications.

| Name | Value and default |
|---|---|
| `client-max-body-size` | Size, default 1m. Zero removes the limit. Maximum 1 TiB in bytes or k/m/g |
| `proxy-connect-timeout`, `proxy-read-timeout`, `proxy-send-timeout` | Default 60s, positive and at most 24h |
| `keepalive-timeout` | Default 75s, zero allowed, maximum 24h |
| `access-log` | on/off, default on. Controls both local access logs and OTLP logs |
| `limit-rate`, `limit-conn` | Same arguments as the directives above, disabled by default |
| `allow-cidrs` | Comma-separated CIDRs. Other addresses denied |
| `backend-protocol` | HTTP (default), HTTPS, GRPC, GRPCS |
| `upstream-http-version` | 1.1/2/auto. GRPC(S) requires 2 |
| `upstream-server-name`, `upstream-ca-secret` | Verification name and ca.crt in a same-namespace Secret |
| `balance` | round_robin, least_conn, `hash KEY`, `sticky COOKIE` |
| `backend-max-inflight`, `health-path` | Backend budget and GET probe path. No separate budget or active probes by default |
| `compression` | off, gzip, br, `gzip br` |
| `jwt-secret`, `jwt-issuer`, `jwt-audience`, `jwt-algorithm` | jwks.json in a same-namespace Secret. Default algorithm RS256 |
| `auth-service`, `auth-timeout`, `auth-response-headers` | `name:port/path` (named or numeric port), default 3s, comma-separated identity headers |
| `client-ca-secret`, `verify-client` | ca.crt in a same-namespace Secret. Defaults to on, also accepts optional |
| `script`, `request-body`, `request-body-timeout` | Existing RGL and request body inspection settings |

Policies create checkpoints of valid versions even without custom plugins. Invalid policies preserve the last valid settings for that Ingress. New replicas can recover from checkpoints. Secret, Service and endpoint revocations still take effect immediately. Unavailable authentication or CA dependencies disable affected routes. Checkpoints store only source configuration and exclude Secret contents. Unknown `rgnix.io/` annotations are rejected to catch typos.

## Observability { #可观测性 }

`rgnix_route_requests_total{route,status_class}`, `rgnix_route_request_seconds{route}` and `rgnix_backend_requests_total{backend,result}` use configured route and backend identifiers. Historical labels are limited to 2,048 in total, with extra values grouped under `_overflow`. Actual paths, arbitrary Hosts, users and tenants are excluded. Access logs cover pre-routing rejections and unmatched requests under the HTTP-level logging policy. RGL, budget, configuration reload and file/OTLP queue metrics remain available.

Enable proxy tracing with the following options.

```sh
rgnix serve -c nginx.conf \
  --otlp-logs-endpoint https://collector.example.com/v1/logs \
  --otlp-traces-endpoint https://collector.example.com/v1/traces \
  --trace-sample-ratio 0.1
```

Tracing supports `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT/HEADERS/CERTIFICATE/TIMEOUT/PROTOCOL`. Signal-specific variables override general OTLP variables. Set a full traces endpoint or `OTEL_TRACES_EXPORTER=otlp` to enable, or `OTEL_TRACES_EXPORTER=none` to disable. Configure bounded batch export with `OTEL_BSP_MAX_QUEUE_SIZE/MAX_EXPORT_BATCH_SIZE/SCHEDULE_DELAY`. Defaults match the access log queue. Traces use separate queues and failure counters without blocking requests. Only http/protobuf is supported. TLS, retry and partial rejection handling match access log export. Shutdown waits up to 5s.

The sampling flag on an incoming W3C traceparent takes precedence. Without a parent, use the ratio (0..1, default 0.1). Each request has a server span and separate client spans for the primary backend, external authentication and traffic mirrors. The backend receives the corresponding client span's traceparent and valid tracestate, preserving parent-child relationships across proxies. Local logs record trace_id/span_id, parent_span_id, upstream_span_id and trace_sampled. OTLP logs link to the server span with native fields. Valid incoming contexts can still be correlated when tracing is disabled. Traces exclude bodies, queries, Cookie, Authorization and arbitrary application headers. See [Tracing](tracing.md) for header validation, sampling and log semantics.

`rgnix_otlp_traces_exported_total/dropped_total/export_errors_total/retries_total/partial_success_total/pending` correspond to the logs metrics. Disabling access logs leaves independently enabled traces on. Helm exposes `otlpTraces.*`, `admin.tokenSecret` and trusted proxy settings.

The project includes [Gateway API](gateway-api.md) (both pre-provisioned single-Gateway mode and the Multi-Gateway Auto-Provisioning Operator `rgnix operator`), [migration tools](migration.md) (`nginx`, `ingress`, `modsec`, `compare`), and [release automation](releases.md). Gateway support covers `GatewayClass`, `Gateway`, `HTTPRoute`, `GRPCRoute`, L4 `TLSRoute`/`TCPRoute`, `ReferenceGrant`, `BackendTLSPolicy`, frontend mTLS, native `CORS`, and up to 4 `RequestMirror` filters per rule. Standalone mode additionally provides declarative `rgnix_cors`, built-in RFC 8555 ACME v2 (`rgnix_acme on`, HTTP-01 / TLS-ALPN-01 / DNS-01, configurable leaf key types via `rgnix_acme_key_type ecdsa-p256|ecdsa-p384|rsa-2048|rsa-4096`), zero-dependency `RGL1` multi-replica gossip rate limiting (`scope=gossip`), and an embedded CSP-hardened Web Console at `/ui` (`/v1/topology`) on the Admin listener. Valid plugins and policies persist in UID-bound ConfigMap checkpoints. See compatibility notes for asynchronous write boundaries and unsupported fields.

rgnix supports [response caching and buffering](proxy-cache.md), [optional HTTP/3](hyper-experimental.md#可选-http3), and [regex locations and limited rewrite rules](compatibility.md). Nested and named locations, `map`, `if`, and OpenResty Lua modules remain outside the supported scope.

For namespace quotas, Service canaries, mirroring, automatic rollback, administrative roles and log field policies, see [Platform policies and change management](platform-policies.md).

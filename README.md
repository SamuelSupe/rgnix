<p align="center">
  <img src="docs/assets/readme-hero.svg" alt="rgnix 2.3 — Agent-Native Traffic &amp; Security Gateway for Kubernetes" width="100%">
</p>

<h2 align="center">Agent-Native Traffic &amp; Security Gateway <sub>for Kubernetes</sub></h2>

<p align="center"><strong>Multi-Gateway Operator, L4/L7 Gateway API, Built-in ACME v2, <code>RGL1</code> Gossip Rate Limiting, ~60 ns Fast-Path OWASP WAF, Active Honeypot &amp; Embedded Web Console — in a single Rust binary.</strong></p>

<p align="center">
  <a href="https://github.com/SamuelSupe/rgnix/actions/workflows/ci.yml"><img src="https://github.com/SamuelSupe/rgnix/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="docs/releases/v2.3.1.md"><img src="https://img.shields.io/badge/version-v2.3.1-0f766e" alt="v2.3.1"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-0f766e" alt="Apache 2.0"></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/Rust-2024_edition-334155" alt="Rust 2024 edition"></a>
</p>

<p align="center">
  <b>English</b> · <a href="README.zh-CN.md">简体中文</a> · <a href="https://samuelsupe.github.io/rgnix/">Documentation site</a><br>
  <a href="#built-in-fast-path-waf--active-honeypot">WAF &amp; Honeypot</a> · <a href="#agent-native-traffic-gateway-for-kubernetes">Agent-Native Gateway</a> · <a href="#why-rgnix">Why rgnix</a> · <a href="#quick-start">Quick start</a> · <a href="#capabilities-and-boundaries">Capabilities</a> · <a href="#documentation">Docs</a>
</p>

**rgnix 2.3** is an **Agent-Native Traffic & Security Gateway for Kubernetes** — a single-binary Rust **Multi-Gateway Operator, Kubernetes Gateway API (L4/L7) / Ingress controller, and standalone HTTP reverse proxy** (Hyper data plane, OpenSSL TCP TLS with hybrid PQC, built-in RFC 8555 ACME v2, optional rustls QUIC/HTTP/3, Linux `io_uring`, optional eBPF/XDP, zero-dependency `RGL1` gossip rate limiting, embedded `/ui` Web Console, and **zero-external-dependency Fast-Path OWASP WAF + Active Honeypot**) engineered for both autonomous code validation and active edge defense.

---

## Built-in Fast-Path WAF & Active Honeypot

> *Zero external sidecars or Redis required. Clean production traffic clears the SIMD prefilter in **~60 ns/op (zero heap allocations)** while scanners and exploit attempts escalate into decoys, tarpits, isolated honeypots, and optional kernel XDP bans.*

1. **~60 ns NEON/SIMD OWASP Top 10 WAF** — Zero-allocation clean-traffic prefilter with bounded linear-time anti-evasion normalization (2-pass percent/HTML decoding, arbitrary `/*...*/` SQL inline-comment unwrapping, overlapping 8 KiB window scanning up to 64 KiB) and 8 rulesets (`sqli`, `xss`, `path-traversal`, `rce`, `ssrf`, `java-rce`, `xxe-ssti`, `scanner`), covering JSON keys/depth (`PL2`), `multipart/form-data` text fields & dangerous upload filenames (`WAF-UPLOAD-001`), form keys, and gRPC binary body skipping.
2. **Active honeypot, decoy packs, canary cookies & async tarpit** — Ships 5 built-in decoy packs (`cloud-creds`, `k8s-secrets`, `git-devops`, `cms-admin`, `api-swagger`), `ConfigMap` decoys, stateless HMAC-SHA256 **canary cookie tripwires** tracking attackers across IP hops, independent-budget async **tarpits**, and transparent **honeypot backend diversion** with strict HTTP cache isolation, `CONNECT`/`WebSocket` tunnel blocking (`403`), and canary rollout SLO exemption.
3. **Dual-scope TTL taint table & multi-replica UDP gossip** — Bounded 64-shard TTL taint table (`gateway`-shared by default, optional `route`-isolated), NAT-safe composite keys (`ip`, `ip_ua`, `ip_header`, `cookie`) + `noXdpBanCidrs`, 404/401/403 response-phase taint feedback, authenticated HMAC-SHA256 UDP gossip with flood rate-limiting, and live emergency untaint (`DELETE /v1/defense/taint` + XDP `DELETE /v1/bans`).
4. **Independent `SecurityPolicy` CRD (`rgnix.io/v1beta1`), CLI, MCP & SecOps Plugin** — Separate from developer `HTTPRoute`/`RoutePolicy` with `locked: true` Gateway baselines, `ReferenceGrant` checks, canary virtual patching (`mode: observe`, `samplePercent`, `expiresAt`), `rgnix defense` CLI, 9 `rgnix_defense_*` MCP tools, portable [`rgnix-waf-defense`](.agents/plugins/rgnix-waf-defense/README.md) AI Agent plugin, Helm `PrometheusRule`, and Grafana dashboard.

See the full [Built-in Fast-Path WAF & Active Honeypot guide](docs/waf-honeypot.md) and runnable manifest in [`examples/security-policy-waf-honeypot.yaml`](examples/security-policy-waf-honeypot.yaml).

---

## Agent-Native Traffic Gateway for Kubernetes

> *Observability evaluates. Coding Agents write and iterate code. **rgnix** lets new code prove itself under real production traffic — safely, deterministically, and without touching production user paths.*

<p align="center">
  <img src="docs/assets/agent-rgnix-flow.en.png" alt="rgnix Agent-Native Traffic Gateway AutoLoop Architecture" width="100%">
</p>

1. **Full-traffic auto-staining (even without RGL)** — Automatically reads Kubernetes `Service` labels (`rgnix.io/variant`, `app.kubernetes.io/version`, `rgnix.io/git-sha`), strips client-spoofed `x-rgnix-*` headers & `rgnix.*` W3C `baggage`, and injects authoritative `X-Rgnix-*` headers, `baggage`, and OTLP trace/log attributes (`rgnix.exp.id`, `rgnix.variant`, `rgnix.pair_id`, `rgnix.warmup`) while keeping Prometheus metrics strictly low-cardinality.
2. **Guardrailed non-blocking multi-candidate shadowing (`MirrorGuard` + platform `mirrorBaseline`)** — Mirror production traffic asynchronously to up to 4 candidates (`V2`, `V3`, …) under platform-owned confidentiality & destination governance (`allowedTargetNamespaces`/`allowedTargetServices`, `mandatoryStripHeaders`, `redactQueryKeys`, fail-closed `redactJsonPointers`, `omitBody`, `X-Rgnix-Mirror-Classification`), fail-closed `allowHeaders` allowlists, `replaceHeaderFromSecret` read-only credential substitution, `allowedMethods` / `allowedPathPrefixes`, anti-self-mirror loop guards (`X-Rgnix-Mirror: true`), `X-Rgnix-Mirror-ReadOnly: true`, `warmup_until` cold-start staining, mandatory `expires_at` TTLs, and `budgetScope: cluster` QPS/concurrency caps. Slow or failing shadow backends **never** block primary responses (downstream shadow workloads remain responsible for independent read-only DB/IAM isolation).
3. **Scriptless declarative `params.json` + sandboxed RGL/Wasm** — Cover ~80% of experiments with zero-Wasm declarative `params.json` `rules` (`methods`, `path_prefix`, `headers`, `json_eq`, `request`/`cohort` sampling, `mirrors`, `require_healthy`), and drop into `strictNullCheck` RGL or the `#![no_std]` Rust Wasm SDK only for complex branching.
4. **Hard capability guardrails & safe delivery** — Enforce `allowProxy: false` so Coding Agents can only shadow and never hijack real user traffic; split `*-params` and `*-rgl` ConfigMaps with instant `"enabled": false` and Gateway-level `rgnix.io/experiments-disabled: "true"` kill switches; keep progressive canary rollouts (`1% -> 5% -> 20% -> 50% -> 100%`) and metric-based auto-rollback owned by `RoutePolicy` and the independent Release Controller.
5. **Single-channel K8s CLI / MCP + Portable AI Agent Plugin** — Built-in zero-dependency `rgnix mcp` stdio server and CLI (`rgnix rgl inspect|verify|wait`) expose 3 side-effect-free atomic tools (`rgnix_inspect_route`, `rgnix_verify_rgl`, `rgnix_wait_ready`) purely over the Kubernetes API, paired with the portable [`.agents/plugins/rgnix-traffic-experiment/`](.agents/plugins/rgnix-traffic-experiment/README.md) plugin (Antigravity, Claude Code, Cursor, Codex CLI).

See the full [Agent-Native Traffic Gateway guide](docs/agent-gateway.md) and runnable Kubernetes manifest in [`examples/agent-experiment-gateway.yaml`](examples/agent-experiment-gateway.yaml).

---

## Why rgnix

| Pillar | What rgnix 2.3 delivers | Practical impact |
| :--- | :--- | :--- |
| **Fast-Path WAF, Active Honeypot & Access Baselines** | ~60 ns zero-alloc SIMD OWASP WAF, 5 decoy packs, HMAC canary cookies, async tarpit, cache/tunnel-isolated honeypots, dual-scope UDP taint gossip, `SecurityPolicy` CRD with non-weakenable `accessBaseline` (JWT/externalAuth/upstream TLS/mTLS/PQC + TTL exceptions) & `mirrorBaseline`, `rgnix migrate modsec`, and `rgnix-waf-defense` MCP plugin | Block OWASP Top 10, enforce platform-wide auth/TLS floors, migrate ModSecurity/Coraza rules, & trap active attackers natively inside the proxy with zero external sidecars |
| **Agent-Native AutoLoop** | Auto-staining (`X-Rgnix-*` + W3C `baggage` + OTLP), `MirrorGuard` + platform `mirrorBaseline`, scriptless `params.json`, `allowProxy: false`, `rgnix mcp`, and portable SOP plugin | AI Agents verify candidate builds against live production traffic under bounded blast radius, confidentiality redaction, and zero custom diff workers |
| **Multi-Gateway Operator & L4/L7** | HA `rgnix operator` (Lease leader election, bounded backoff queue, `GatewayProxyConfig` CRD for HPA/PDB/scheduling/shutdown, per-namespace RBAC isolation), `HTTPRoute`, `GRPCRoute`, `TLSRoute` SNI passthrough, `TCPRoute`, Frontend mTLS, native `CORS`, up to 4 `RequestMirror`s, `BackendTLSPolicy`, `ReferenceGrant`, and [`RoutePolicy`](docs/route-policy.md) / [`SecurityPolicy`](docs/waf-honeypot.md) | Auto-provision per-Gateway infrastructure with HPA compatibility, OwnerRef GC, and unified L4/L7 routing — GitOps-friendly and fail-closed |
| **Zero-Dependency Edge Platform** | Built-in standalone RFC 8555 ACME v2 (HTTP-01/TLS-ALPN-01/DNS-01), zero-dependency `RGL1` multi-replica gossip rate limiting, **Envoy RateLimitService (gRPC v3)**, embedded CSP-hardened `/ui` Web Console, and 4 Grafana dashboards | Run standalone HTTPS + distributed rate limiting + live visual topology/diagnostics out of the box with no Redis or external UI stack |
| **High-speed Linux data plane** | Hyper HTTP/1.1/2/3, OpenSSL 3.5 hybrid PQC TLS, Linux `io_uring` async file & opt-in network I/O, disk caching, RGL / `#![no_std]` [Rust Wasm SDK](sdk/rust/README.md) plugins, and optional eBPF/XDP | Single Rust binary covering production edge ingress, active defense, distributed quotas, and autonomous experimentation |

---

## Quick start

Download the Linux amd64/arm64 binary archive, the AI Agent plugin bundles (`rgnix-traffic-experiment-plugin.tar.gz` and `rgnix-waf-defense-plugin.tar.gz`), and `SHA256SUMS` from [v2.3.1](https://github.com/SamuelSupe/rgnix/releases/tag/v2.3.1). The release also provides the signed multi-platform image `ghcr.io/samuelsupe/rgnix:2.3.1` and the OCI chart `oci://ghcr.io/samuelsupe/rgnix/charts/rgnix` at version `2.3.1`. [Install and verify](docs/install-binary.en.md) · [v2.3.1 Release notes](docs/releases/v2.3.1.md) · [WAF & Active Honeypot guide](docs/waf-honeypot.md) · [Agent-Native Gateway guide](docs/agent-gateway.md)

### Option 1: Kubernetes Gateway API (Single-Gateway or Multi-Gateway Operator)

Install the Gateway API v1.6.1 standard CRDs plus `RoutePolicy`, `SecurityPolicy`, and `GatewayProxyConfig` CRDs, then install the rgnix 2.3 chart (use `--set mode=operator` for automatic per-Gateway provisioning, or `--set mode=gateway` for a single pre-provisioned Gateway):

```sh
kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.6.1/standard-install.yaml
kubectl apply --server-side -f charts/rgnix/crds/rgnix.io_routepolicies.yaml
kubectl apply --server-side -f charts/rgnix/crds/rgnix.io_securitypolicies.yaml
kubectl apply --server-side -f charts/rgnix/crds/rgnix.io_gatewayproxyconfigs.yaml

helm upgrade --install edge oci://ghcr.io/samuelsupe/rgnix/charts/rgnix \
  --version 2.3.1 -n edge --create-namespace \
  --set mode=gateway \
  --set gateway.className=edge \
  --set shutdown.enabled=true \
  --set storage.cache.enabled=true \
  --set storage.uploadTemp.enabled=true \
  --set metrics.defensePrometheusRule.enabled=true
```

Apply the Agent-Native traffic experiment stack (Services with version/variant labels, `HTTPRoute` with `weight: 0` shadow candidates, `RoutePolicy` with `allowProxy: false` & `MirrorGuard`, least-privilege RBAC `Role`, and split ConfigMaps):

```sh
kubectl apply -f examples/agent-experiment-gateway.yaml

# Agent / CI verification gate (zero cluster side effects, single-channel K8s API):
rgnix rgl inspect --k8s-namespace guancedb --route query-node > contract.json
rgnix rgl verify --contract contract.json --params params.json --fuzz 100
rgnix rgl wait --k8s-namespace guancedb --route-policy query-node-policy \
  --expected-sha256 "$SHA256" --replicas 2
```

For AI Coding Agents (Antigravity, Claude Code, Cursor, Codex CLI), connect `rgnix mcp` or install the bundled [`rgnix-traffic-experiment`](.agents/plugins/rgnix-traffic-experiment/README.md) plugin directly.

### Option 2: Standalone NGINX-style proxy (with regex & rewrite)

```sh
# Build from source on Linux (release toolchain: Rust 1.100.1, cmake, pkg-config, libssl-dev)
cargo build --release --locked --features http3,jemalloc,io-uring

./target/release/rgnix check -c examples/rewrite-regex.conf
./target/release/rgnix check -c examples/nginx.conf
./target/release/rgnix serve -c examples/nginx.conf
# In another terminal:
curl --fail http://localhost:8080/health
```

See [deployment & Helm operations](docs/deployment.en.md) and [release verification](docs/releases.md) for container images and checksums.

---

## Programmable routing: Declarative `params.json`, RGL & Rust Wasm SDK

Use scriptless declarative `params.json` rules for standard shadow experiments, or compile RGL (`rgnix_v1`) / `#![no_std]` Rust Wasm SDK (`rgnix_v1` & `rgnix_v2`) plugins into isolated per-request sandboxes (100k fuel/hook, 8 MiB linear memory, 1 MiB host data, ~50ms epoch timeout, zero WASI/network/filesystem imports):

### RGL (null-safe Agent scheduling escape hatch, compiled to native code via Cranelift)

```lua
-- route.rgl
function on_request()
    if not req.body_complete() then
        return route.pass()
    end
    if req.json_string_or("/query_type", "") ~= "dql_readonly" then
        return route.pass()
    end
    local ws = req.header_or("x-workspace-uuid", "anon")
    if cohort.bucket(ws, config.get_or("salt", "exp001"), 10000) < config.int("mirror_bps", 0) then
        if backend.healthy("query-v2:8080") then
            route.add_mirror("query-v2:8080")
        end
        exp.set_reason("dql_readonly_shadow")
    end
    return route.pass()
end
```

### Official Rust Wasm SDK (no new language required)

Build standard Rust routing plugins into ~2 KiB `.wasm` binaries using [`sdk/rust/rgnix-sdk`](sdk/rust/README.md):

```sh
cd sdk/rust/examples/canary-router
cargo build --target wasm32-unknown-unknown --release
rgnix test target/wasm32-unknown-unknown/release/rgnix_canary_router.wasm -s tests.json
```

### Built-in Agent & plugin developer tools

```sh
rgnix mcp                                    # Zero-dependency stdio JSON-RPC 2.0 MCP server (3 tools)
rgnix rgl inspect --k8s-namespace ns --route r  # Inspect route contract & Service version labels
rgnix rgl verify [route.rgl] --contract c.json --params p.json --fuzz 100
rgnix rgl wait --k8s-namespace ns --route-policy rp --expected-sha256 DIGEST --replicas 2
rgnix test routes.rgl -s tests.json          # Offline unit test runner (.rgl & .wasm)
rgnix fmt routes.rgl --check                 # Canonical RGL formatter for CI
rgnix lsp                                    # Built-in JSON-RPC LSP (diagnostics, completion, hover, format)
```

Install [`editors/vscode-rgl/`](editors/vscode-rgl/) in VS Code for TextMate highlighting, snippets, and live `rgnix lsp` feedback.

---

## Capabilities and boundaries

| Area | Capabilities |
| :--- | :--- |
| **Fast-Path WAF & Honeypot** | ~60 ns zero-alloc SIMD OWASP WAF (8 rulesets, JSON keys/depth, multipart text/upload, form keys, gRPC skip), 5 built-in decoy packs, HMAC canary cookie tripwires, async tarpit budget, cache/tunnel-isolated honeypot diversion, dual-scope TTL taint table + NAT composite keys + 404/401/403 feedback + HMAC UDP gossip, independent `SecurityPolicy` CRD (`locked: true`), `rgnix defense` CLI/MCP + `rgnix-waf-defense` plugin |
| **Agent-Native Experiments** | Full-traffic Service-label auto-staining (`X-Rgnix-*` + W3C `baggage` + OTLP), scriptless declarative `params.json` rules, multi-candidate async shadowing (`MirrorGuard` allowlist/Secret swap/method-path/cluster budgets/anti-loop), `allowProxy: false`, `warmup_until`, mandatory `expires_at` TTL, dual kill switches, `rgnix mcp` + portable Agent Plugin |
| **HTTP & transport** | HTTP/1.1, HTTPS (TLS 1.2+ with live SNI reload & hybrid PQC), client/upstream HTTP/2, h2c, gRPC duplex streams & trailers, WebSocket, SSE, bounded CONNECT, optional HTTP/3 (QUIC), Linux `io_uring` async file I/O & opt-in network I/O |
| **Routing & rewrites** | Exact (`=`), preferential prefix (`^~`), longest prefix, bounded Rust regex (`~`/`~*` and Gateway `RegularExpression`), `rewrite` (`last`/`break`/`redirect`/`permanent`) |
| **Programmable plugins** | RGL (with `strictNullCheck`, `*_or`, `config.*`, `backend.healthy`, `cohort.bucket`, `route.add_mirror`, `exp.set_reason`) & Rust Wasm SDK; request/response hooks, JSON Pointer/query/cookie/JWT claim/regex helpers, bounded full or prefix request-body inspection |
| **Caching & retries** | Hyper disk response caching (Vary, cache locks, stale fallback, Linux sendfile) and request body buffering + method-aware safe retries across standalone and K8s modes |
| **Traffic & security** | Trusted real IP, PROXY v1/v2, CIDR ACLs, declarative CORS, JWT/JWKS, external auth, client/upstream mTLS, built-in standalone ACME (HTTP-01/TLS-ALPN-01/DNS-01), local token buckets, zero-dependency **Gossip soft-consistent distributed rate limiting (`RGL1`)** & **Envoy RateLimitService (gRPC v3)** |
| **Kubernetes** | Gateway API (`Gateway`, `HTTPRoute`, `GRPCRoute`, `TLSRoute` SNI passthrough, `TCPRoute`, `ReferenceGrant`, `BackendTLSPolicy`, frontend mTLS, `CORS`, multiple `RequestMirror`, timeouts and native retries), multi-Gateway auto-provisioning Operator (`rgnix operator`), `RoutePolicy`/`SecurityPolicy` CRDs, standard Ingress, checkpoint recovery |
| **Governance & rollouts** | Explicit domain grants, namespace quotas & scoped RBAC, named reader/writer audit, staged canaries, approvals, external metric gates & automatic rollback |
| **Operations & migration** | Embedded lightweight Web Console (`/ui` + `/v1/topology`), full Grafana dashboard suite, OTLP logs/traces with W3C propagation, local log rotation, low-cardinality Prometheus metrics, `check`/`diff`/`explain`/`simulate`/`wait`, `migrate nginx/ingress/modsec/compare` |
| **Optional Linux add-on** | Administrator-owned [RGL XDP packet policies](docs/xdp.md) compiled to eBPF in an isolated node DaemonSet |

### Deployment boundaries

- **No built-in Response Diff Worker or metric store:** rgnix intentionally drops shadow response bodies and delegates evaluation to your observability platform (e.g., Guance Observability) via `rgnix.pair_id` + `rgnix.variant` correlation.
- **Gateway API conformance:** supports both pre-provisioned single-Gateway mode and multi-Gateway auto-provisioning via `rgnix operator` (Helm `mode=operator`); not yet upstream-certified. Track every Core/Extended item and live v1.6.1 conformance results in [Gateway API support](docs/gateway-conformance.en.md).
- **Performance & capacity:** An October 2026 development snapshot completed 613,597 requests during a one-hour mixed Kubernetes test with zero reported failures. Throughput and tail latency vary by workload. Stable production capacity and 24-hour operation require separate measurements. See [Performance history](docs/performance.md) and [Production readiness](docs/production-readiness.en.md).
- **Outside NGINX subset:** no arbitrary LuaJIT modules, no NGINX `stream`/`mail` config blocks (L4 `TLSRoute`/`TCPRoute` is provided via Kubernetes Gateway API), no nested or `@named` locations, and no `map`/`if`. Standalone mode includes built-in RFC 8555 ACME v2 (HTTP-01 / TLS-ALPN-01 / DNS-01); in Kubernetes, pair with cert-manager. See [NGINX compatibility](docs/compatibility.en.md).

---

## CLI overview

```text
# Data plane, multi-Gateway Operator & standalone proxy
rgnix operator --data-plane-image ghcr.io/samuelsupe/rgnix:2.3.1 --service-type LoadBalancer
rgnix gateway  --gateway ns/name --publish-service ns/svc [--gateway-extra-ports tls:8443=18443,tcp:5432=15432]
rgnix ingress  --ingress-class rgnix --publish-service ns/svc [--cache-dir DIR]
rgnix serve    -c nginx.conf [--admin 127.0.0.1:9090] [--threads 2]  # Admin embedded Web Console at /ui

# Built-in WAF & Active Honeypot SecOps CLI / MCP
rgnix mcp [--admin-url https://127.0.0.1:9090 --admin-token-file token --read-root /etc/rgnix] [--enable-defense-write ...]
rgnix defense verify   -f security-policy.yaml --corpus benign.json --attacks attacks.json
rgnix defense inspect|apply|patch|rollback|wait ...
rgnix defense taint    list|clear --admin-url http://127.0.0.1:9090 --token-file token
rgnix defense events   --admin-url http://127.0.0.1:9090 --token-file token --limit 50

# Agent-Native traffic experimentation (MCP & single-channel K8s CLI)
rgnix mcp
rgnix rgl inspect --k8s-namespace ns --route name | --manifest gateway.yaml
rgnix rgl verify  [route.rgl] --contract contract.json --params params.json --fuzz 100
rgnix rgl wait    --k8s-namespace ns --route-policy name --expected-sha256 DIGEST --replicas 2

# Change safety & migration
rgnix check    -c nginx.conf
rgnix diff     -c candidate.conf --against nginx.conf
rgnix explain  -c nginx.conf --host app.example.test --path /api/v1/orders
rgnix simulate -c nginx.conf --request request.json
rgnix wait     --admin-url http://127.0.0.1:9090 --token-file token --expected-sha256 DIGEST
rgnix migrate  nginx -c /etc/nginx/nginx.conf --accept-process-differences -o rgnix.conf
rgnix migrate  ingress -f ingress.yaml --emit-policy-crd -o gateway.yaml
rgnix migrate  modsec -f crs-custom.conf --target-kind HTTPRoute --target-name api -o security-policy.yaml
rgnix migrate  compare --before old.conf --after new.conf --requests requests.json

# Plugin developer toolchain
rgnix compile  routes.rgl -o routes.wasm
rgnix test     routes.rgl -s tests.json
rgnix fmt      routes.rgl [--check]
rgnix lsp

# Optional Linux XDP node agent
rgnix xdp      compile|check|run|status|rollback|detach ...
```

---

## Documentation

| Category | Guides |
| :--- | :--- |
| **WAF & Active Honeypot** | [Built-in WAF & Active Honeypot Guide](docs/waf-honeypot.md) · [SecurityPolicy Manifest](examples/security-policy-waf-honeypot.yaml) · [SecOps AI Agent Plugin](.agents/plugins/rgnix-waf-defense/README.md) · [Grafana Dashboard](charts/rgnix/dashboards/defense-waf-honeypot.json) |
| **Agent-Native Gateway** | [Agent-Native Traffic Gateway Guide](docs/agent-gateway.md) · [Agent Experiment Manifest](examples/agent-experiment-gateway.yaml) · [Traffic Experiment AI Agent Plugin](.agents/plugins/rgnix-traffic-experiment/README.md) |
| **Kubernetes & Gateway** | [Gateway API](docs/gateway-api.md) · [RoutePolicy CRD & Envoy RLS](docs/route-policy.md) · [Gateway Conformance Matrix](docs/gateway-conformance.en.md) · [Governance & Rollouts](docs/governance.en.md) |
| **Plugins & SDK** | [RGL Language & ABI](docs/rgl.en.md) · [Request Body Routing](docs/request-body.en.md) · [Rust Wasm SDK](sdk/rust/README.md) · [VS Code Extension](editors/vscode-rgl/README.md) |
| **Proxy, Caching & Migration** | [NGINX Compatibility](docs/compatibility.en.md) · [Proxy Cache & Buffering](docs/proxy-cache.en.md) · [Request Buffering & Retries](docs/proxy-request.en.md) · [Rate-Limit Scope & RLS](docs/shared-rate-limits.en.md) · [Migration Tools](docs/migration.md) |
| **Operations & Observability** | [Deployment & Helm](docs/deployment.en.md) · [Traffic Policies](docs/product-features.en.md) · [OTLP Logs](docs/otlp.en.md) · [Tracing](docs/tracing.en.md) · [Log Rotation](docs/log-rotation.en.md) · [Metrics](docs/metrics.en.md) · [Publication Gates](docs/publication.en.md) |
| **TLS and Wasm delivery** | [Hybrid post-quantum TLS](docs/tls-pqc.en.md) · [Wasm plugin delivery](docs/route-policy.md#wasm-plugin-delivery) |
| **Performance & Releases** | [v2.3.1 Release Notes](docs/releases/v2.3.1.md) · [v2.3.0 Release Notes](docs/releases/v2.3.0.md) · [v2.2.1 Release Notes](docs/releases/v2.2.1.md) · [v2.2.0 Release Notes](docs/releases/v2.2.0.md) · [v2.1.2 Release Notes](docs/releases/v2.1.2.md) · [v2.1.1 Release Notes](docs/releases/v2.1.1.md) · [v2.1.0 Release Notes](docs/releases/v2.1.0.md) · [v2.0.0 Release Notes](docs/releases/v2.0.0.md) · [v1.1.0 Release Notes](docs/releases/v1.1.0.md) · [v1.0.4 Release Notes](docs/releases/v1.0.4.md) · [v1.0.0 Release Notes](docs/releases/v1.0.0.md) · [v1.0.0 vs NGINX Benchmark](docs/validation-rgnix-1.0-nginx-2026-12-08.md) · [Upgrade to 2.0](docs/upgrade-2.0.md) · [Changelog](CHANGELOG.md) · [Performance](docs/performance.md) · [Production Readiness](docs/production-readiness.en.md) |
| **Optional Linux Add-ons** | [RGL XDP Packet Policies](docs/xdp.md) · [Security Policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) |

## License

[Apache License 2.0](LICENSE). Vendored `hyper`, `hyper-util`, and `h3` patches and upstream provenance are documented in [vendor/README.md](vendor/README.md).

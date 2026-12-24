<p align="center">
  <img src="docs/assets/readme-hero.svg" alt="rgnix 2.0 — Agent-Native Traffic Gateway for Kubernetes" width="100%">
</p>

<h2 align="center">Agent-Native Traffic Gateway <sub>for Kubernetes</sub></h2>

<p align="center"><strong>The Agent-Native Kubernetes Gateway — Guardrailed Shadowing, Auto-Staining &amp; Safe Delivery for Autonomous Code Evolution.</strong></p>

<p align="center">
  <a href="https://github.com/SamuelSupe/rgnix/actions/workflows/ci.yml"><img src="https://github.com/SamuelSupe/rgnix/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="docs/releases/v2.0.0.md"><img src="https://img.shields.io/badge/version-v2.0.0-0f766e" alt="v2.0.0"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-0f766e" alt="Apache 2.0"></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/Rust-2024_edition-334155" alt="Rust 2024 edition"></a>
</p>

<p align="center">
  <b>English</b> · <a href="README.zh-CN.md">简体中文</a> · <a href="https://samuelsupe.github.io/rgnix/">Documentation site</a><br>
  <a href="#agent-native-traffic-gateway-for-kubernetes">Agent-Native Gateway</a> · <a href="#why-rgnix">Why rgnix</a> · <a href="#quick-start">Quick start</a> · <a href="#programmable-routing-rgl--rust-wasm-sdk">Programmable routing</a> · <a href="#capabilities-and-boundaries">Capabilities</a> · <a href="#documentation">Docs</a>
</p>

**rgnix 2.0** is an **Agent-Native Traffic Gateway for Kubernetes** — a single-binary Rust **Kubernetes Gateway API / Ingress controller and HTTP reverse proxy** (Hyper data plane, OpenSSL TCP TLS with hybrid PQC, optional rustls QUIC/HTTP/3, Linux `io_uring`, and optional eBPF/XDP) engineered so AI Coding Agents can safely validate new code against real production traffic without risking end users.

---

## Agent-Native Traffic Gateway for Kubernetes

> *Observability evaluates. Coding Agents write and iterate code. **rgnix** lets new code prove itself under real production traffic — safely, deterministically, and without touching production user paths.*

<p align="center">
  <img src="docs/assets/agent-rgnix-flow.png" alt="rgnix Agent-Native Traffic Gateway AutoLoop Architecture" width="100%">
</p>

1. **Full-traffic auto-staining (even without RGL)** — Automatically reads Kubernetes `Service` labels (`rgnix.io/variant`, `app.kubernetes.io/version`, `rgnix.io/git-sha`), strips client-spoofed `x-rgnix-*` headers & `rgnix.*` W3C `baggage`, and injects authoritative `X-Rgnix-*` headers, `baggage`, and OTLP trace/log attributes (`rgnix.exp.id`, `rgnix.variant`, `rgnix.pair_id`, `rgnix.warmup`) while keeping Prometheus metrics strictly low-cardinality.
2. **Zero-risk multi-candidate shadowing (`MirrorGuard`)** — Mirror production traffic asynchronously to up to 4 candidates (`V2`, `V3`, …) with fail-closed `allowHeaders` allowlists, `replaceHeaderFromSecret` read-only credential substitution, `allowedMethods` / `allowedPathPrefixes`, anti-self-mirror loop guards (`X-Rgnix-Mirror: true`), `X-Rgnix-Mirror-ReadOnly: true`, `warmup_until` cold-start staining, mandatory `expires_at` TTLs, and `budgetScope: cluster` QPS/concurrency caps. Slow or failing shadow backends **never** block primary responses.
3. **Scriptless declarative `params.json` + sandboxed RGL/Wasm** — Cover ~80% of experiments with zero-Wasm declarative `params.json` `rules` (`methods`, `path_prefix`, `headers`, `json_eq`, `request`/`cohort` sampling, `mirrors`, `require_healthy`), and drop into `strictNullCheck` RGL or the `#![no_std]` Rust Wasm SDK only for complex branching.
4. **Hard capability guardrails & safe delivery** — Enforce `allowProxy: false` so Coding Agents can only shadow and never hijack real user traffic; split `*-params` and `*-rgl` ConfigMaps with instant `"enabled": false` and Gateway-level `rgnix.io/experiments-disabled: "true"` kill switches; keep progressive canary rollouts (`1% -> 5% -> 20% -> 50% -> 100%`) and metric-based auto-rollback owned by `RoutePolicy` and the independent Release Controller.
5. **Single-channel K8s CLI / MCP + Portable AI Agent Plugin** — Built-in zero-dependency `rgnix mcp` stdio server and CLI (`rgnix rgl inspect|verify|wait`) expose 3 side-effect-free atomic tools (`rgnix_inspect_route`, `rgnix_verify_rgl`, `rgnix_wait_ready`) purely over the Kubernetes API, paired with the portable [`.agents/plugins/rgnix-traffic-experiment/`](.agents/plugins/rgnix-traffic-experiment/README.md) plugin (Antigravity, Claude Code, Cursor, Codex CLI).

See the full [Agent-Native Traffic Gateway guide](docs/agent-gateway.md) and runnable Kubernetes manifest in [`examples/agent-experiment-gateway.yaml`](examples/agent-experiment-gateway.yaml).

---

## Why rgnix

| Pillar | What rgnix 2.0 delivers | Practical impact |
| :--- | :--- | :--- |
| **Agent-Native AutoLoop** | Auto-staining (`X-Rgnix-*` + W3C `baggage` + OTLP), `MirrorGuard`, scriptless `params.json`, `allowProxy: false`, `rgnix mcp`, and portable SOP plugin | AI Agents verify candidate builds against live production traffic with zero blast radius and zero custom diff workers |
| **Sandboxed edge plugins** | RGL (`rgnix_v1`, static `strictNullCheck`, structured `line:col` diagnostics) & `#![no_std]` [Rust Wasm SDK](sdk/rust/README.md) (`rgnix_v1`/`rgnix_v2`); bounded full or prefix request-body inspection with complete body forwarding | Per-request isolated Wasmtime instances (100k fuel, 8 MiB memory, ~50ms epoch timeout, zero WASI) + `rgnix test` / `fmt` / `lsp` / [VS Code extension](editors/vscode-rgl/) |
| **Typed Gateway governance** | Standard Gateway API (`HTTPRoute`, `GRPCRoute`, `BackendTLSPolicy`, `ReferenceGrant`) + [`rgnix.io/v1beta1` `RoutePolicy` CRD](docs/route-policy.md) | Schema-validated YAML for experiments, rollouts, auto-rollback, JWT/ext-auth, rate limits, retries, and caching — GitOps-friendly and fail-closed |
| **High-speed Linux data plane** | Hyper HTTP/1.1/2/3, OpenSSL 3.5 hybrid PQC TLS, Linux `io_uring` async file & opt-in network I/O, disk caching, **Envoy RateLimitService (gRPC v3)**, and optional eBPF/XDP | Single Rust binary covering production edge ingress, distributed quotas, and autonomous experimentation |

---

## Quick start

Download the Linux amd64/arm64 binary archive, the AI Agent plugin bundle (`rgnix-traffic-experiment-plugin.tar.gz`), and `SHA256SUMS` from [v2.0.0](https://github.com/SamuelSupe/rgnix/releases/tag/v2.0.0). The release also provides the signed multi-platform image `ghcr.io/samuelsupe/rgnix:2.0.0` and the OCI chart `oci://ghcr.io/samuelsupe/rgnix/charts/rgnix` at version `2.0.0`. [Install and verify](docs/install-binary.en.md) · [v2.0.0 Release notes](docs/releases/v2.0.0.md) · [Agent-Native Gateway guide](docs/agent-gateway.md)

### Option 1: Kubernetes Agent-Native Gateway API (primary workflow)

Install the Gateway API v1.6.1 standard CRDs, then install the rgnix 2.0 chart. When upgrading from v1.x, apply the updated `RoutePolicy` CRD first:

```sh
kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.6.1/standard-install.yaml
kubectl apply --server-side -f charts/rgnix/crds/rgnix.io_routepolicies.yaml

helm upgrade --install edge oci://ghcr.io/samuelsupe/rgnix/charts/rgnix \
  --version 2.0.0 -n edge --create-namespace \
  --set mode=gateway \
  --set gateway.className=edge \
  --set shutdown.enabled=true \
  --set storage.cache.enabled=true \
  --set storage.uploadTemp.enabled=true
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
| **Agent-Native Experiments** | Full-traffic Service-label auto-staining (`X-Rgnix-*` + W3C `baggage` + OTLP), scriptless declarative `params.json` rules, multi-candidate async shadowing (`MirrorGuard` allowlist/Secret swap/method-path/cluster budgets/anti-loop), `allowProxy: false`, `warmup_until`, mandatory `expires_at` TTL, dual kill switches, `rgnix mcp` + portable Agent Plugin |
| **HTTP & transport** | HTTP/1.1, HTTPS (TLS 1.2+ with live SNI reload & hybrid PQC), client/upstream HTTP/2, h2c, gRPC duplex streams & trailers, WebSocket, SSE, bounded CONNECT, optional HTTP/3 (QUIC), Linux `io_uring` async file I/O & opt-in network I/O |
| **Routing & rewrites** | Exact (`=`), preferential prefix (`^~`), longest prefix, bounded Rust regex (`~`/`~*` and Gateway `RegularExpression`), `rewrite` (`last`/`break`/`redirect`/`permanent`) |
| **Programmable plugins** | RGL (with `strictNullCheck`, `*_or`, `config.*`, `backend.healthy`, `cohort.bucket`, `route.add_mirror`, `exp.set_reason`) & Rust Wasm SDK; request/response hooks, JSON Pointer/query/cookie/JWT claim/regex helpers, bounded full or prefix request-body inspection |
| **Caching & retries** | Hyper disk response caching (Vary, cache locks, stale fallback, Linux sendfile) and request body buffering + method-aware safe retries across standalone and K8s modes |
| **Traffic & security** | Trusted real IP, PROXY v1/v2, CIDR ACLs, JWT/JWKS, external auth, client/upstream mTLS, local token buckets & **Envoy RateLimitService (gRPC v3)** |
| **Kubernetes** | Gateway API (`Gateway`, `HTTPRoute`, `GRPCRoute`, `ReferenceGrant`, `BackendTLSPolicy`, `HTTPRoute` timeouts and native retries where the CRD exposes `rules[].retry`), `RoutePolicy` CRD (with convergence & rollback status), standard Ingress, checkpoint recovery |
| **Governance & rollouts** | Explicit domain grants, namespace quotas & scoped RBAC, named reader/writer audit, staged canaries, approvals, external metric gates & automatic rollback |
| **Operations & migration** | OTLP logs/traces with W3C propagation, local log rotation, low-cardinality Prometheus metrics, `check`/`diff`/`explain`/`simulate`/`wait`, `migrate nginx/ingress/compare` |
| **Optional Linux add-on** | Administrator-owned [RGL XDP packet policies](docs/xdp.md) compiled to eBPF in an isolated node DaemonSet |

### Deployment boundaries

- **No built-in Response Diff Worker or metric store:** rgnix intentionally drops shadow response bodies and delegates evaluation to your observability platform (e.g., Guance Observability) via `rgnix.pair_id` + `rgnix.variant` correlation.
- **Gateway API conformance:** uses a pre-provisioned one-Deployment-per-Gateway model and is not yet upstream-certified. Track every Core/Extended item in [Gateway API support](docs/gateway-conformance.en.md).
- **Performance & capacity:** An October 2026 development snapshot completed 613,597 requests during a one-hour mixed Kubernetes test with zero reported failures. Throughput and tail latency vary by workload. Stable production capacity and 24-hour operation require separate measurements. See [Performance history](docs/performance.md) and [Production readiness](docs/production-readiness.en.md).
- **Outside NGINX subset:** no arbitrary LuaJIT modules, no L4 `stream`/`mail`, no nested or `@named` locations, no `map`/`if`, and no built-in ACME certificate issuance (pair with cert-manager in Kubernetes). See [NGINX compatibility](docs/compatibility.en.md).

---

## CLI overview

```text
# Data plane & Kubernetes controllers
rgnix gateway --gateway ns/name --publish-service ns/svc [--cache-dir DIR]
rgnix ingress --ingress-class rgnix --publish-service ns/svc [--cache-dir DIR]
rgnix serve   -c nginx.conf [--admin 127.0.0.1:9090] [--threads 2]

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
| **Agent-Native Gateway** | [Agent-Native Traffic Gateway Guide](docs/agent-gateway.md) · [Agent Experiment Manifest](examples/agent-experiment-gateway.yaml) · [Portable AI Agent Plugin](.agents/plugins/rgnix-traffic-experiment/README.md) |
| **Kubernetes & Gateway** | [Gateway API](docs/gateway-api.md) · [RoutePolicy CRD & Envoy RLS](docs/route-policy.md) · [Gateway Conformance Matrix](docs/gateway-conformance.en.md) · [Governance & Rollouts](docs/governance.en.md) |
| **Plugins & SDK** | [RGL Language & ABI](docs/rgl.en.md) · [Request Body Routing](docs/request-body.en.md) · [Rust Wasm SDK](sdk/rust/README.md) · [VS Code Extension](editors/vscode-rgl/README.md) |
| **Proxy, Caching & Migration** | [NGINX Compatibility](docs/compatibility.en.md) · [Proxy Cache & Buffering](docs/proxy-cache.en.md) · [Request Buffering & Retries](docs/proxy-request.en.md) · [Rate-Limit Scope & RLS](docs/shared-rate-limits.en.md) · [Migration Tools](docs/migration.md) |
| **Operations & Observability** | [Deployment & Helm](docs/deployment.en.md) · [Traffic Policies](docs/product-features.en.md) · [OTLP Logs](docs/otlp.en.md) · [Tracing](docs/tracing.en.md) · [Log Rotation](docs/log-rotation.en.md) · [Metrics](docs/metrics.en.md) · [Publication Gates](docs/publication.en.md) |
| **TLS and Wasm delivery** | [Hybrid post-quantum TLS](docs/tls-pqc.en.md) · [Wasm plugin delivery](docs/route-policy.md#wasm-plugin-delivery) |
| **Performance, Releases & Archive** | [v2.0.0 Release Notes](docs/releases/v2.0.0.md) · [v1.1.0 Release Notes](docs/releases/v1.1.0.md) · [v1.0.4 Release Notes](docs/releases/v1.0.4.md) · [v1.0.0 Release Notes](docs/releases/v1.0.0.md) · [v1.0.0 vs NGINX Benchmark](docs/validation-rgnix-1.0-nginx-2026-12-08.md) · [Upgrade to 1.0](docs/upgrade-1.0.en.md) · [Changelog](CHANGELOG.md) · [Performance](docs/performance.md) · [Production Readiness](docs/production-readiness.en.md) · [Validation Archive](docs/archive/README.md) |
| **Optional Linux Add-ons** | [RGL XDP Packet Policies](docs/xdp.md) · [Security Policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) |

## License

[Apache License 2.0](LICENSE). Vendored `hyper`, `hyper-util`, and `h3` patches and upstream provenance are documented in [vendor/README.md](vendor/README.md).

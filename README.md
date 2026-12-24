<p align="center">
  <img src="docs/assets/readme-hero.svg" alt="rgnix — Safe, programmable Rust Kubernetes Gateway and HTTP reverse proxy" width="100%">
</p>

<p align="center"><strong>Safe Programmable Kubernetes Gateway · Wasm Sandbox Routing · Built-in Progressive Rollouts</strong></p>

<p align="center">
  <a href="https://github.com/SamuelSupe/rgnix/actions/workflows/ci.yml"><img src="https://github.com/SamuelSupe/rgnix/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="docs/releases/v1.1.0.md"><img src="https://img.shields.io/badge/version-v1.1.0-0f766e" alt="v1.1.0"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-0f766e" alt="Apache 2.0"></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/Rust-2024_edition-334155" alt="Rust 2024 edition"></a>
</p>

<p align="center">
  <b>English</b> · <a href="README.zh-CN.md">简体中文</a> · <a href="https://samuelsupe.github.io/rgnix/">Documentation site</a><br>
  <a href="#why-rgnix">Why rgnix</a> · <a href="#quick-start">Quick start</a> · <a href="#programmable-routing-rgl--rust-wasm-sdk">Programmable routing</a> · <a href="#capabilities-and-boundaries">Capabilities</a> · <a href="#documentation">Docs</a>
</p>

**rgnix** is a single-binary Rust **Kubernetes Gateway API / Ingress controller and standalone HTTP reverse proxy** built on a Hyper data plane with OpenSSL for TCP TLS and rustls for optional QUIC.

It is designed for platform teams that need:
1. **Safe multi-tenant programmability** — Write routing plugins in **RGL** or the official **`#![no_std]` Rust Wasm SDK**. Each request that invokes a plugin has an isolated Wasm instance with bounded fuel, memory and host data. Controllers keep the last accepted plugin during a failed update and reevaluate current resource authorization.
2. **Typed Gateway governance & built-in rollouts** — Attach weighted canaries, approvals and metric-based rollback using [`RoutePolicy`](docs/route-policy.md). Administrators can authorize domains, preview changes and check replica convergence with `rgnix wait`.
3. **Practical migration & Day-2 safety** — Bounded linear-time regex routing & `rewrite`, standard **Envoy RateLimitService (gRPC v3)** distributed quotas, unified Hyper disk caching & safe retries across standalone and Kubernetes modes, and offline `check`/`diff`/`explain`/`simulate`/`test`/`migrate` tooling.

---

## Why rgnix

| Pillar | What rgnix delivers | Practical impact |
| :--- | :--- | :--- |
| **Sandboxed edge plugins** | RGL and existing Wasm plugins use `rgnix_v1`. The [Rust Wasm SDK](sdk/rust/README.md) also supports `rgnix_v2`; opt-in bounded full or prefix request-body inspection with complete body forwarding | Application teams can test their custom routes with `rgnix test`, `rgnix fmt`, `rgnix lsp`, and a [VS Code extension](editors/vscode-rgl/) |
| **Typed Gateway policies** | Standard Gateway API (`HTTPRoute`, `GRPCRoute`, `BackendTLSPolicy`, `ReferenceGrant`) + [`RoutePolicy` CRD](docs/route-policy.md) | Schema-validated YAML for rollouts, JWT/ext-auth, rate limits, retries, and caching — GitOps-friendly and fail-closed |
| **Safety-by-default ops** | Unknown file directives fail validation. Management preflight and offline simulation help diagnose configuration changes before rollout. Controllers reevaluate Secret and endpoint withdrawal during plugin recovery | Catch misconfigurations before cutover instead of silently dropping auth or limits |
| **Standard distributed rate limits** | Process-local token buckets + built-in **Envoy RateLimitService (`envoy.service.ratelimit.v3`)** gRPC client with `open`/`closed`/`local` fallback | Share route quotas across replicas through a configured external rate-limit service |

---

## Quick start

Download the Linux amd64 or arm64 binary archive and `SHA256SUMS` from [v1.1.0](https://github.com/SamuelSupe/rgnix/releases/tag/v1.1.0). The release also provides the multi-platform image `ghcr.io/samuelsupe/rgnix:1.1.0` and the chart `oci://ghcr.io/samuelsupe/rgnix/charts/rgnix` at version `1.1.0`. [Install and verify](docs/install-binary.en.md) · [Release notes](docs/releases/v1.1.0.md) · [Upgrade to 1.0](docs/upgrade-1.0.en.md)

### Option 1: Kubernetes Gateway API (primary workflow)

Install the Gateway API v1.6.1 standard CRDs, then install the rgnix chart. Helm installs the bundled `RoutePolicy` CRD on first installation. When upgrading, apply any changes to that CRD separately. The schema is unchanged from v1.0.2–v1.0.4.

```sh
kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.6.1/standard-install.yaml

helm upgrade --install edge oci://ghcr.io/samuelsupe/rgnix/charts/rgnix \
  --version 1.1.0 -n edge --create-namespace \
  --set mode=gateway \
  --set gateway.className=edge \
  --set shutdown.enabled=true \
  --set storage.cache.enabled=true \
  --set storage.uploadTemp.enabled=true
```

Create an `HTTPRoute` named `checkout` and a backend Service in the `edge` namespace. The chart’s default listener accepts routes from its own namespace. The example below also assumes an Envoy-compatible rate-limit service at the indicated endpoint. See the [Gateway guide](docs/gateway-api.md) for a basic route without additional policies.

```yaml
apiVersion: rgnix.io/v1beta1
kind: RoutePolicy
metadata:
  name: checkout-policy
  namespace: edge
spec:
  targetRefs:
    - group: gateway.networking.k8s.io
      kind: HTTPRoute
      name: checkout
  rateLimit:
    local:
      requestsPerSecond: 200
      burst: 400
      key: ip
    external:
      endpoint: http://ratelimit.platform.svc:8081
      domain: payments-checkout
      timeout: 50ms
      failureMode: local
      key: header:x-tenant
  request:
    buffering: true
    nextUpstream: [error, timeout, http_502, http_503, http_504]
    tries: 2
    backoff: 50ms
  cache:
    enabled: true
    valid: { "200": 30s, "404": 5s }
    lock: true
```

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

## Programmable routing: RGL & Rust Wasm SDK

RGL compiles to `rgnix_v1`. The **`#![no_std]` Rust Wasm SDK** supports both `rgnix_v1` and `rgnix_v2`. The following RGL example uses the v1 sandbox limits (100k fuel/hook, 8 MiB linear memory, 1 MiB host data, zero WASI/network/filesystem imports):

### RGL (compiled to native code via Cranelift on config load)

```lua
-- routes.rgl
function on_request()
    local p = req.path()
    if str.regex_match(p, "^/api/v[0-9]+/") then
        req.set_path(str.regex_replace(p, "^/api/v[0-9]+(/.*)$", "$1"))
    end
    if req.header("x-canary") == "1" or req.json_string("/tenant") == "vip" then
        return route.proxy("canary")
    end
    return route.pass()
end

function on_response()
    resp.set_header("x-gateway", "rgnix")
end
```

### Official Rust Wasm SDK (no new language required)

Build standard Rust routing plugins into ~2 KiB `.wasm` binaries using [`sdk/rust/rgnix-sdk`](sdk/rust/README.md):

```sh
cd sdk/rust/examples/canary-router
cargo build --target wasm32-unknown-unknown --release
rgnix test target/wasm32-unknown-unknown/release/rgnix_canary_router.wasm -s tests.json
```

### Built-in plugin developer tools

```sh
rgnix test routes.rgl -s tests.json          # Offline unit test runner (.rgl & .wasm)
rgnix fmt routes.rgl --check                 # Canonical RGL formatter for CI
rgnix lsp                                    # Built-in JSON-RPC LSP (diagnostics, completion, hover, format)
```

Install [`editors/vscode-rgl/`](editors/vscode-rgl/) in VS Code for TextMate highlighting, snippets, and live `rgnix lsp` feedback.

---

## Capabilities and boundaries

| Area | Capabilities |
| :--- | :--- |
| **HTTP & transport** | HTTP/1.1, HTTPS (TLS 1.2+ with live SNI reload), client/upstream HTTP/2, h2c, gRPC duplex streams & trailers, WebSocket, SSE, bounded CONNECT, optional HTTP/3 (QUIC), Linux `io_uring` async file I/O & opt-in network I/O |
| **Routing & rewrites** | Exact (`=`), preferential prefix (`^~`), longest prefix, bounded Rust regex (`~`/`~*` and Gateway `RegularExpression`), `rewrite` (`last`/`break`/`redirect`/`permanent`) |
| **Programmable plugins** | RGL & Rust Wasm SDK; request/response hooks, JSON Pointer/query/cookie/JWT claim/regex helpers, bounded full or prefix request-body inspection |
| **Caching & retries** | Hyper disk response caching (Vary, cache locks, stale fallback, Linux sendfile) and request body buffering + method-aware safe retries across standalone and K8s modes |
| **Traffic & security** | Trusted real IP, PROXY v1/v2, CIDR ACLs, JWT/JWKS, external auth, client/upstream mTLS, local token buckets & **Envoy RateLimitService (gRPC v3)** |
| **Kubernetes** | Gateway API (`Gateway`, `HTTPRoute`, `GRPCRoute`, `ReferenceGrant`, `BackendTLSPolicy`, `HTTPRoute` timeouts and native retries where the CRD exposes `rules[].retry`), `RoutePolicy` CRD, standard Ingress, checkpoint recovery |
| **Governance & rollouts** | Explicit domain grants, namespace quotas & scoped RBAC, named reader/writer audit, staged canaries, approvals, external metric gates & automatic rollback |
| **Operations & migration** | OTLP logs/traces with W3C propagation, local log rotation, low-cardinality Prometheus metrics, `check`/`diff`/`explain`/`simulate`/`wait`, `migrate nginx/ingress/compare` |
| **Optional Linux add-on** | Administrator-owned [RGL XDP packet policies](docs/xdp.md) compiled to eBPF in an isolated node DaemonSet |

### Deployment boundaries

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
| **Kubernetes & Gateway** | [Gateway API](docs/gateway-api.md) · [RoutePolicy CRD & Envoy RLS](docs/route-policy.md) · [Gateway Conformance Matrix](docs/gateway-conformance.en.md) · [Governance & Rollouts](docs/governance.en.md) |
| **Plugins & SDK** | [RGL Language & ABI](docs/rgl.en.md) · [Request Body Routing](docs/request-body.en.md) · [Rust Wasm SDK](sdk/rust/README.md) · [VS Code Extension](editors/vscode-rgl/README.md) |
| **Proxy, Caching & Migration** | [NGINX Compatibility](docs/compatibility.en.md) · [Proxy Cache & Buffering](docs/proxy-cache.en.md) · [Request Buffering & Retries](docs/proxy-request.en.md) · [Rate-Limit Scope & RLS](docs/shared-rate-limits.en.md) · [Migration Tools](docs/migration.md) |
| **Operations & Observability** | [Deployment & Helm](docs/deployment.en.md) · [Traffic Policies](docs/product-features.en.md) · [OTLP Logs](docs/otlp.en.md) · [Tracing](docs/tracing.en.md) · [Log Rotation](docs/log-rotation.en.md) · [Metrics](docs/metrics.en.md) · [Publication Gates](docs/publication.en.md) |
| **TLS and Wasm delivery** | [Hybrid post-quantum TLS](docs/tls-pqc.en.md) · [Wasm plugin delivery](docs/route-policy.md#wasm-plugin-delivery) |
| **Performance, Releases & Archive** | [v1.1.0 Release Notes](docs/releases/v1.1.0.md) · [v1.0.4 Release Notes](docs/releases/v1.0.4.md) · [v1.0.0 Release Notes](docs/releases/v1.0.0.md) · [v1.0.0 vs NGINX Benchmark](docs/validation-rgnix-1.0-nginx-2026-12-08.md) · [Upgrade to 1.0](docs/upgrade-1.0.en.md) · [Changelog](CHANGELOG.md) · [Performance](docs/performance.md) · [Production Readiness](docs/production-readiness.en.md) · [Validation Archive](docs/archive/README.md) |
| **Optional Linux Add-ons** | [RGL XDP Packet Policies](docs/xdp.md) · [Security Policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) |

## License

[Apache License 2.0](LICENSE). Vendored `hyper`, `hyper-util`, and `h3` patches and upstream provenance are documented in [vendor/README.md](vendor/README.md).

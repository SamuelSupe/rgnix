<p align="center">
  <a href="README.zh-CN.md">简体中文</a> ·
  <a href="https://samuelsupe.github.io/rgnix/">Website</a> ·
  <a href="https://samuelsupe.github.io/rgnix/assets/film/rgnix-red-en.mp4"><strong>▶&nbsp;Watch&nbsp;film&nbsp;(1:30)</strong></a> ·
  <a href="#quick-start">Quick&nbsp;start</a> ·
  <a href="#role-sliced-binaries">Binaries</a> ·
  <a href="#cli-overview">CLI</a> ·
  <a href="#documentation">Docs</a>
</p>

<p align="center">
  <a href="https://samuelsupe.github.io/rgnix/"><img src="docs/assets/readme-hero.en.webp" alt="rgnix — Agent-native traffic gateway" width="100%"></a>
</p>

<p align="center">
  <a href="docs/releases/v2.5.0.md"><img height="18" src="https://img.shields.io/badge/release-v2.5.0-86081b?style=flat-square&amp;labelColor=570312" alt="v2.5.0"></a>
  <a href="Cargo.toml"><img height="18" src="https://img.shields.io/badge/Rust-2024-86081b?style=flat-square&amp;labelColor=570312" alt="Rust 2024 edition"></a>
  <a href="docs/tls-pqc.en.md"><img height="18" src="https://img.shields.io/badge/TLS-Pure_rustls_%2B_PQC-86081b?style=flat-square&amp;labelColor=570312" alt="Pure rustls + PQC"></a>
  <a href="docs/install-binary.en.md"><img height="18" src="https://img.shields.io/badge/OpenSSL-Zero_Linkage-86081b?style=flat-square&amp;labelColor=570312" alt="Zero OpenSSL Linkage"></a>
  <a href="docs/gateway-conformance.en.md"><img height="18" src="https://img.shields.io/badge/Gateway_API_v1.6.1-100%25_Live-86081b?style=flat-square&amp;labelColor=570312" alt="Gateway API v1.6.1 100% Live"></a>
  <a href="LICENSE"><img height="18" src="https://img.shields.io/badge/license-Apache_2.0-86081b?style=flat-square&amp;labelColor=570312" alt="Apache 2.0"></a>
  <a href="https://github.com/SamuelSupe/rgnix/actions/workflows/ci.yml"><img height="18" src="https://img.shields.io/github/actions/workflow/status/SamuelSupe/rgnix/ci.yml?branch=main&amp;label=CI&amp;style=flat-square&amp;labelColor=570312&amp;color=86081b" alt="CI"></a>
</p>

<p align="center">
  <strong>rgnix</strong> is a single-stack Rust traffic &amp; security gateway for Kubernetes and bare-metal Linux.<br>
  Route HTTP/1.1, HTTP/2, HTTP/3, gRPC, TLS &amp; TCP · mirror traffic safely for AI agents · stop attacks with a fast-path WAF, active honeypot &amp; zero-<code>clang</code> CO-RE XDP — with <strong>zero OpenSSL runtime dependency</strong>.
</p>

| Zero-OpenSSL Single Stack | Role-Sliced Binaries | Built-in WAF & Active Honeypot | Zero-`clang` Embedded XDP |
| :---: | :---: | :---: | :---: |
| **Pure `rustls + aws-lc-rs`** | **`19.0 MiB` `rgnix-proxy`** | **`~60 ns` SIMD prefilter** | **`15 ns/pkt` pass** |
| H1/H2/H3, mTLS, ACME & native `SecP384r1MLKEM1024` · `0` `libssl.so` | Full `rgnix` `36.0 MiB` · `operator` `25.5 MiB` · separate `.debug.tar.gz` | `-1.6%` full WAF+Deception overhead · `2.34×` faster than Envoy 1.33.14 | 8-variant CO-RE `--builtin` · zero-`ip` native RTNETLINK `doctor` |

<p align="center">
  <img src="docs/assets/agent-rgnix-flow.en.png" alt="rgnix AutoLoop architecture. V1 responds to users while rgnix mirrors requests to V2 and V3. Only the release controller can shift live traffic." width="100%">
</p>

## Why rgnix

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/assets/mark.svg" width="15" alt=""> &nbsp;<strong><a href="docs/install-binary.en.md">Zero-OpenSSL Linux Binaries</a></strong><br>
      Stripped Linux amd64/arm64 binaries linking only glibc + <code>libgcc_s</code>, companion <code>.debug.tar.gz</code> symbol archives, and 4 role-focused Cargo targets.
    </td>
    <td width="50%" valign="top">
      <img src="docs/assets/mark.svg" width="15" alt=""> &nbsp;<strong><a href="docs/gateway-api.md">Kubernetes Gateway API v1.6.1</a></strong><br>
      HTTP, gRPC, TLS passthrough, TCP routing, frontend/backend mTLS, and multi-Gateway auto-provisioning Operator (100% live conformance pass).
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/assets/mark.svg" width="15" alt=""> &nbsp;<strong><a href="#built-in-fast-path-waf--active-honeypot">Fast-Path WAF &amp; Active Honeypot</a></strong><br>
      8 linear-time OWASP rulesets, 5 built-in decoy packs, HMAC canary tripwires, async tarpits, and multi-replica TTL taint gossip via <code>SecurityPolicy</code>.
    </td>
    <td width="50%" valign="top">
      <img src="docs/assets/mark.svg" width="15" alt=""> &nbsp;<strong><a href="#agent-native-traffic-gateway-for-kubernetes">Agent-Native Traffic Experiments</a></strong><br>
      Auto-stained multi-candidate shadowing (<code>MirrorGuard</code> + <code>allowProxy: false</code>), scriptless <code>params.json</code>, RGL/Wasm sandbox, and built-in <code>rgnix mcp</code>.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/assets/mark.svg" width="15" alt=""> &nbsp;<strong><a href="docs/tls-pqc.en.md">Unified Hybrid Post-Quantum TLS</a></strong><br>
      Single <code>rustls + aws-lc-rs</code> engine supporting <code>X25519MLKEM768</code>, <code>SecP256r1MLKEM768</code>, and native <code>SecP384r1MLKEM1024</code> across H1, H2, and H3.
    </td>
    <td width="50%" valign="top">
      <img src="docs/assets/mark.svg" width="15" alt=""> &nbsp;<strong><a href="docs/xdp.md">Zero-<code>clang</code> Embedded CO-RE XDP</a></strong><br>
      Build-time precompiled 8-variant eBPF matrix (<code>--builtin</code>), RFC 8926 Geneve/VXLAN decapsulation, WAF ban-socket sync, and zero-<code>ip</code> RTNETLINK <code>doctor</code>.
    </td>
  </tr>
</table>

> New to rgnix? Check [Capabilities & boundaries](#capabilities-and-boundaries) and the [v2.5.0 Release Notes](docs/releases/v2.5.0.md).

## Quick start

Download the [v2.5.0 release](https://github.com/SamuelSupe/rgnix/releases/tag/v2.5.0) for Linux amd64 or arm64 (no `libssl3` required). Follow the [installation guide](docs/install-binary.en.md) to verify against `SHA256SUMS` and start the example server.

For Kubernetes, use the signed zero-OpenSSL image `ghcr.io/samuelsupe/rgnix:2.5.0` and OCI Helm chart `oci://ghcr.io/samuelsupe/rgnix/charts/rgnix` version `2.5.0`. Commands below run from the repository root.

### Option 1: Kubernetes Gateway API (Single-Gateway or Multi-Gateway Operator)

Install Gateway API v1.6.1 CRDs and the three rgnix CRDs. Switch `--set mode=gateway` to `--set mode=operator` for multi-Gateway auto-provisioning.

```sh
kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.6.1/standard-install.yaml
kubectl apply --server-side -f charts/rgnix/crds/rgnix.io_routepolicies.yaml
kubectl apply --server-side -f charts/rgnix/crds/rgnix.io_securitypolicies.yaml
kubectl apply --server-side -f charts/rgnix/crds/rgnix.io_gatewayproxyconfigs.yaml

helm upgrade --install edge oci://ghcr.io/samuelsupe/rgnix/charts/rgnix \
  --version 2.5.0 -n edge --create-namespace \
  --set mode=gateway \
  --set gateway.className=edge \
  --set shutdown.enabled=true \
  --set storage.cache.enabled=true \
  --set storage.uploadTemp.enabled=true \
  --set metrics.defensePrometheusRule.enabled=true
```

<details>
<summary><strong>Optional · Try an Agent experiment on Kubernetes</strong></summary>

The example uses the `observability` namespace. Create it first if needed. The manifest includes versioned Services, an `HTTPRoute` with zero-weight candidates, a `RoutePolicy` with `allowProxy: false` and `MirrorGuard`, a least-privilege RBAC `Role`, and separate ConfigMaps.

```sh
kubectl apply -f examples/agent-experiment-gateway.yaml

# Use jq to extract the script and parameters from the route contract.
rgnix rgl inspect --k8s-namespace observability --route query-node > contract.json
jq -ej '.current_script' contract.json > route.rgl
jq -e '.current_params' contract.json > params.json
rgnix rgl verify route.rgl --contract contract.json --params params.json --fuzz 100 > verify.json

# Wait for two gateway replicas to report the verified digest.
rgnix rgl wait --k8s-namespace observability --route-policy query-node-policy \
  --expected-sha256 "$(jq -er 'select(.ok) | .sha256' verify.json)" --replicas 2
```

For AI Coding Agents (Antigravity, Claude Code, Cursor, Codex CLI), connect `rgnix mcp` or install the bundled [`rgnix-traffic-experiment`](.agents/plugins/rgnix-traffic-experiment/README.md) plugin directly.

The release includes two optional plugins, `rgnix-traffic-experiment-plugin.tar.gz` and `rgnix-waf-defense-plugin.tar.gz`.

</details>

### Option 2: Standalone NGINX-style proxy (with regex & rewrite)

```sh
# Build from source on Linux (Rust 1.100.1, cmake, pkg-config; pure rustls + aws-lc-rs, zero OpenSSL)
# Add clang on Linux to embed the 8-variant CO-RE XDP matrix (enforced with RGNIX_XDP_REQUIRE_BUILTIN=1).
cargo build --release --locked --features http3,jemalloc,io-uring --bin rgnix

./target/release/rgnix check -c examples/rewrite-regex.conf
./target/release/rgnix check -c examples/nginx.conf
./target/release/rgnix serve -c examples/nginx.conf
# In another terminal:
curl --fail http://localhost:8080/health
```

The health check should return `ok`. See [deployment & Helm operations](docs/deployment.en.md) and [release verification](docs/releases.md) for container images, `.debug.tar.gz` symbol archives, and checksums.

### Role-sliced binaries

Keep `default = ["full"]` for the all-in-one binary, or compile focused role targets with granular Cargo features (`kubernetes`, `wasm-jit`, `xdp`, `otlp`, `cli-tools`, `admin-ui`):

| Binary | Role | Cargo Build Command | Linux ARM64 Stripped Size |
| :--- | :--- | :--- | :---: |
| **`rgnix`** | All-in-one gateway, operator, XDP & CLI | `cargo build --release --locked --features http3,jemalloc,io-uring --bin rgnix` | **36.0 MiB** *(incl. 8 CO-RE `.o`)* |
| **`rgnix-proxy`** | Lean HTTP/1/2/3 + TLS + WAF data plane | `cargo build --release --locked --no-default-features --features http3,jemalloc,io-uring --bin rgnix-proxy` | **19.0 MiB** *(-61.5% vs v2.4)* |
| **`rgnix-operator`** | Thin Kubernetes multi-Gateway Operator | `cargo build --release --locked --no-default-features --features kubernetes,jemalloc --bin rgnix-operator` | **25.5 MiB** |
| **`rgnixctl`** | Standalone CLI & MCP control tool | `cargo build --release --locked --no-default-features --features cli-tools,wasm-jit,kubernetes --bin rgnixctl` | **31.7 MiB** |

## Built-in Fast-Path WAF & Active Honeypot

Use [`SecurityPolicy`](docs/waf-honeypot.md) to set a shared baseline for a Gateway and its routes. Configure the built-in WAF to inspect requests, then choose whether to log, block, or divert suspicious traffic to an isolated honeypot.

[WAF guide](https://samuelsupe.github.io/rgnix/waf-honeypot/) · [Example policy](examples/security-policy-waf-honeypot.yaml) · [Defense plugin](.agents/plugins/rgnix-waf-defense/README.md)

<details>
<summary><strong>Request inspection, decoys, and policy controls</strong></summary>

The [WAF measurements](docs/waf-honeypot.md) report about **60 ns per operation** for the SIMD prefilter on clean API GET requests (`-1.6%` end-to-end overhead with all 8 WAF rulesets + full AI active deception enabled on `stream-1k`).

1. **Request inspection** — Zero-allocation clean-traffic prefilter with bounded linear-time anti-evasion normalization (2-pass percent/HTML decoding, arbitrary `/*...*/` SQL inline-comment unwrapping, overlapping 8 KiB windows) and 8 rulesets (`sqli`, `xss`, `path-traversal`, `rce`, `ssrf`, `java-rce`, `xxe-ssti`, `scanner`), covering JSON keys/depth (`PL2`), `multipart/form-data` text fields & dangerous upload filenames (`WAF-UPLOAD-001`), form keys, and gRPC binary body skipping.
2. **Active honeypot, decoy packs, canary cookies & async tarpit** — Ships 5 built-in decoy packs (`cloud-creds`, `k8s-secrets`, `git-devops`, `cms-admin`, `api-swagger`) plus protocol-native `ai-mcp` & `graphql-introspect` traps, `ConfigMap` decoys, stateless HMAC-SHA256 **canary cookie tripwires** and watermarked credentials, independent-budget async **tarpits**, and transparent **honeypot backend diversion** with strict HTTP cache isolation, `CONNECT`/`WebSocket` tunnel blocking (`403`), and canary rollout SLO exemption.
3. **Dual-scope TTL taint table & multi-replica UDP gossip** — Bounded 64-shard TTL taint table (`gateway`-shared by default, optional `route`-isolated), NAT-safe composite keys (`ip`, `ip_ua`, `ip_header`, `cookie`) + `noXdpBanCidrs`, 404/401/403 response-phase taint feedback, authenticated HMAC-SHA256 UDP gossip with flood rate-limiting, and live emergency untaint (`DELETE /v1/defense/taint` + XDP `DELETE /v1/bans`).
4. **Independent `SecurityPolicy` CRD (`rgnix.io/v1beta1`), CLI, MCP & SecOps Plugin** — Separate from developer `HTTPRoute`/`RoutePolicy` with `locked: true` Gateway baselines, `ReferenceGrant` checks, Host-bound KYA tokens, canary virtual patching (`mode: observe`, `samplePercent`, `expiresAt`), `rgnix defense` CLI, 12 `rgnix_defense_*` MCP tools, portable [`rgnix-waf-defense`](.agents/plugins/rgnix-waf-defense/README.md) AI Agent plugin, Helm `PrometheusRule`, and Grafana dashboard.

</details>

## Agent-Native Traffic Gateway for Kubernetes

A coding agent proposes a routing rule. rgnix mirrors matching requests to the candidate and returns the primary service’s response to the user. Use `rgnix.pair_id` and `rgnix.variant` to compare both versions in your observability platform. The release controller manages canary traffic and rollback.

[Experiment guide](docs/agent-gateway.md) · [Example manifest](examples/agent-experiment-gateway.yaml) · [Traffic experiment plugin](.agents/plugins/rgnix-traffic-experiment/README.md)

To compare primary, canary and shadow requests by experiment and version, enable `metrics.experiments.enabled=true` in Helm and import the [AutoLoop Grafana dashboard](charts/rgnix/dashboards/autoloop-experiments.json). [Prometheus setup and queries](docs/metrics.en.md) cover HTTP outcomes, time to upstream headers, request bytes, in-flight requests, mirror drops and cardinality limits.

<details>
<summary><strong>Traffic mirroring and release controls</strong></summary>

1. **Full-traffic auto-staining (even without RGL)** — Automatically reads Kubernetes `Service` labels (`rgnix.io/variant`, `app.kubernetes.io/version`, `rgnix.io/git-sha`), strips client-spoofed `x-rgnix-*` headers & `rgnix.*` W3C `baggage`, and injects authoritative `X-Rgnix-*` headers, `baggage`, and OTLP trace/log attributes (`rgnix.exp.id`, `rgnix.variant`, `rgnix.pair_id`, `rgnix.warmup`) while keeping Prometheus metrics strictly low-cardinality.
2. **Guardrailed non-blocking multi-candidate shadowing (`MirrorGuard` + platform `mirrorBaseline`)** — Mirror production traffic asynchronously to up to 4 candidates (`V2`, `V3`, …) under platform-owned confidentiality & destination governance (`allowedTargetNamespaces`/`allowedTargetServices`, `mandatoryStripHeaders`, `redactQueryKeys`, fail-closed `redactJsonPointers`, `omitBody`, `X-Rgnix-Mirror-Classification`), fail-closed `allowHeaders` allowlists, `replaceHeaderFromSecret` read-only credential substitution, `allowedMethods` / `allowedPathPrefixes`, anti-self-mirror loop guards (`X-Rgnix-Mirror: true`), `X-Rgnix-Mirror-ReadOnly: true`, `warmup_until` cold-start staining, mandatory `expires_at` TTLs, and `budgetScope: cluster` QPS/concurrency caps. Slow or failing shadow backends **never** block primary responses (downstream shadow workloads remain responsible for independent read-only DB/IAM isolation).
3. **Scriptless declarative `params.json` + sandboxed RGL/Wasm** — Cover ~80% of experiments with zero-Wasm declarative `params.json` `rules` (`methods`, `path_prefix`, `headers`, `json_eq`, `request`/`cohort` sampling, `mirrors`, `require_healthy`), and drop into `strictNullCheck` RGL or the `#![no_std]` Rust Wasm SDK only for complex branching.
4. **Hard capability guardrails & safe delivery** — Enforce `allowProxy: false` so Coding Agents can only shadow and never hijack real user traffic; split `*-params` and `*-rgl` ConfigMaps with instant `"enabled": false` and Gateway-level `rgnix.io/experiments-disabled: "true"` kill switches; keep progressive canary rollouts (`1% -> 5% -> 20% -> 50% -> 100%`) and metric-based auto-rollback owned by `RoutePolicy` and the independent Release Controller.
5. **Single-channel K8s CLI / MCP + Portable AI Agent Plugin** — Built-in zero-dependency `rgnix mcp` stdio server and CLI (`rgnix rgl inspect|verify|wait`) expose side-effect-free atomic tools (`rgnix_inspect_route`, `rgnix_verify_rgl`, `rgnix_wait_ready`) purely over the Kubernetes API, paired with the portable [`.agents/plugins/rgnix-traffic-experiment/`](.agents/plugins/rgnix-traffic-experiment/README.md) plugin (Antigravity, Claude Code, Cursor, Codex CLI).

</details>

## Programmable routing: Declarative `params.json`, RGL & Rust Wasm SDK

Define ordinary traffic experiments in `params.json`. For custom logic, use [RGL](docs/rgl.en.md) (`rgnix_v1`) or the [Rust Wasm SDK](sdk/rust/README.md) (`rgnix_v1` and `rgnix_v2`).

<details>
<summary><strong>Routing examples and developer tools</strong></summary>

Each request runs in a separate sandbox with 100,000 fuel units per hook, 8 MiB of linear memory, 1 MiB of host data, and an epoch timeout of about 50 ms. WASI, network, and filesystem imports are disabled.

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
rgnix mcp                                    # Zero-dependency stdio JSON-RPC 2.0 MCP server
rgnix rgl inspect --k8s-namespace ns --route r  # Inspect route contract & Service version labels
rgnix rgl verify [route.rgl] --contract c.json --params p.json --fuzz 100
rgnix rgl wait --k8s-namespace ns --route-policy rp --expected-sha256 DIGEST --replicas 2
rgnix test routes.rgl -s tests.json          # Offline unit test runner (.rgl & .wasm)
rgnix fmt routes.rgl --check                 # Canonical RGL formatter for CI
rgnix lsp                                    # Built-in JSON-RPC LSP (diagnostics, completion, hover, format)
```

Install [`editors/vscode-rgl/`](editors/vscode-rgl/) in VS Code for TextMate highlighting, snippets, and live `rgnix lsp` feedback.

</details>

## Capabilities and boundaries

<details>
<summary><strong>Full feature matrix by subsystem</strong></summary>

| Area | Capabilities |
| :--- | :--- |
| **TLS, Crypto & Binaries** | Single pure `rustls + aws-lc-rs` stack (zero OpenSSL / `libssl.so` linkage), native `X25519MLKEM768` / `SecP256r1MLKEM768` / `SecP384r1MLKEM1024` across H1/H2/H3, SNI-isolated resumption, stripped release binaries + `.debug.tar.gz`, 4 role-focused binaries (`rgnix`, `rgnix-proxy`, `rgnix-operator`, `rgnixctl`) |
| **Fast-Path WAF & Honeypot** | SIMD prefilter and built-in WAF (8 rulesets, JSON keys/depth, multipart text/upload, form keys, gRPC skip), 5 built-in decoy packs + `ai-mcp`/`graphql-introspect`, HMAC canary cookie tripwires & watermarked credentials, async tarpit budget, cache/tunnel-isolated honeypot diversion, dual-scope TTL taint table + NAT composite keys + 404/401/403 feedback + HMAC UDP gossip, independent `SecurityPolicy` CRD (`locked: true`), `rgnix defense` CLI/MCP + `rgnix-waf-defense` plugin |
| **Agent-Native Experiments** | Full-traffic Service-label auto-staining (`X-Rgnix-*` + W3C `baggage` + OTLP), scriptless declarative `params.json` rules, multi-candidate async shadowing (`MirrorGuard` allowlist/Secret swap/method-path/cluster budgets/anti-loop), `allowProxy: false`, `warmup_until`, mandatory `expires_at` TTL, dual kill switches, `rgnix mcp` + portable Agent Plugin |
| **HTTP & transport** | HTTP/1.1, HTTPS (TLS 1.2+ with live SNI reload & hybrid PQC), client/upstream HTTP/2, h2c, gRPC duplex streams & trailers, WebSocket, SSE, bounded CONNECT, optional HTTP/3 (QUIC), Linux `io_uring` async file I/O & opt-in network I/O |
| **Routing & rewrites** | Exact (`=`), preferential prefix (`^~`), longest prefix, bounded Rust regex (`~`/`~*` and Gateway `RegularExpression`), `rewrite` (`last`/`break`/`redirect`/`permanent`) |
| **Programmable plugins** | RGL (with `strictNullCheck`, `*_or`, `config.*`, `backend.healthy`, `cohort.bucket`, `route.add_mirror`, `exp.set_reason`) & Rust Wasm SDK; request/response hooks, JSON Pointer/query/cookie/JWT claim/regex helpers, bounded full or prefix request-body inspection |
| **Caching & retries** | Hyper disk response caching (Vary, cache locks, stale fallback, Linux sendfile) and request body buffering + method-aware safe retries across standalone and K8s modes |
| **Traffic & security** | Trusted real IP, PROXY v1/v2, CIDR ACLs, declarative CORS, JWT/JWKS, external auth, client/upstream mTLS, built-in standalone ACME (HTTP-01/TLS-ALPN-01/DNS-01), local token buckets, zero-dependency **Gossip soft-consistent distributed rate limiting (`RGL1`)** & **Envoy RateLimitService (gRPC v3)** |
| **Kubernetes** | Gateway API (`Gateway`, `HTTPRoute`, `GRPCRoute`, `TLSRoute` SNI passthrough, `TCPRoute`, `ReferenceGrant`, `BackendTLSPolicy`, frontend mTLS, `CORS`, multiple `RequestMirror`, timeouts and native retries), multi-Gateway auto-provisioning Operator (`rgnix operator`), `RoutePolicy`/`SecurityPolicy`/`GatewayProxyConfig` CRDs, standard Ingress, checkpoint recovery |
| **Governance & rollouts** | Explicit domain grants, namespace quotas & scoped RBAC, named reader/writer audit, staged canaries, approvals, external metric gates & automatic rollback |
| **Operations & migration** | Embedded lightweight Web Console (`/ui` + `/v1/topology`), full Grafana dashboard suite, OTLP logs/traces with W3C propagation, local log rotation, low-cardinality Prometheus metrics, `check`/`diff`/`explain`/`simulate`/`wait`, `migrate nginx/ingress/modsec/compare` |
| **Optional Linux XDP** | Build-time embedded 8-variant CO-RE XDP (`--builtin`, zero runtime `clang`), zero-`ip` native Linux RTNETLINK `xdp doctor`, RFC 8926 Geneve/VXLAN/GRE/IPIP decapsulation, and optional custom `.rgl` eBPF compilation in an isolated node DaemonSet |

</details>

### Deployment boundaries

- **Response comparison and metric storage** are handled outside rgnix. The gateway discards mirrored response bodies. In your observability platform, match requests by `rgnix.pair_id` and compare versions by `rgnix.variant`.
- **Gateway API conformance:** supports both pre-provisioned single-Gateway mode and multi-Gateway auto-provisioning via `rgnix operator` (Helm `mode=operator`); passes 100% of declared live Gateway API v1.6.1 suites in CI (not yet submitted for upstream certification). Track every Core/Extended item in [Gateway API support](docs/gateway-conformance.en.md).
- **Performance & capacity:** See the [v2.4.0 vs. NGINX 1.28.0 & Envoy 1.33.14 benchmark report](docs/validation-rgnix-2.4.0-nginx-2027-01-02.md), [Performance history](docs/performance.md), and [Production readiness](docs/production-readiness.en.md). Throughput and tail latency vary by hardware and workload; validate 24-hour stability in your target environment.
- **Outside NGINX subset:** no arbitrary LuaJIT modules, no NGINX `stream`/`mail` config blocks (L4 `TLSRoute`/`TCPRoute` is provided via Kubernetes Gateway API), no nested or `@named` locations, and no `map`/`if`. Standalone mode includes built-in RFC 8555 ACME v2 (HTTP-01 / TLS-ALPN-01 / DNS-01); in Kubernetes, pair with cert-manager. See [NGINX compatibility](docs/compatibility.en.md).

## CLI overview

<details>
<summary><strong>Gateway, Operator, and standalone proxy</strong></summary>

```text
rgnix operator --data-plane-image ghcr.io/samuelsupe/rgnix:2.5.0 --service-type LoadBalancer
rgnix gateway  --gateway ns/name --publish-service ns/svc [--gateway-extra-ports tls:8443=18443,tcp:5432=15432]
rgnix ingress  --ingress-class rgnix --publish-service ns/svc [--cache-dir DIR]
rgnix serve    -c nginx.conf [--admin 127.0.0.1:9090] [--threads 2]  # Admin embedded Web Console at /ui
```

</details>

<details>
<summary><strong>WAF and active honeypot</strong></summary>

```text
rgnix mcp [--admin-url https://127.0.0.1:9090 --admin-token-file token --read-root /etc/rgnix] [--enable-defense-write ...]
rgnix defense verify   --file security-policy.yaml --corpus benign.json --attacks attacks.json --verify-cutoff
rgnix defense scaffold|audit-coverage|export-intel|kya-sign ...
rgnix defense inspect|apply|patch|rollback|wait ...
rgnix defense taint    list|clear --admin-url http://127.0.0.1:9090 --token-file token
rgnix defense events   --admin-url http://127.0.0.1:9090 --token-file token --limit 50
```

</details>

<details>
<summary><strong>Agent experiments</strong></summary>

```text
rgnix mcp
rgnix rgl inspect --k8s-namespace ns --route name | --manifest gateway.yaml
rgnix rgl verify  [route.rgl] --contract contract.json --params params.json --fuzz 100
rgnix rgl wait    --k8s-namespace ns --route-policy name --expected-sha256 DIGEST --replicas 2
```

</details>

<details>
<summary><strong>Configuration checks and migration</strong></summary>

```text
rgnix check    -c nginx.conf
rgnix diff     -c candidate.conf --against nginx.conf
rgnix explain  -c nginx.conf --host app.example.test --path /api/v1/orders
rgnix simulate -c nginx.conf --request request.json
rgnix wait     --admin-url http://127.0.0.1:9090 --token-file token --expected-sha256 DIGEST
rgnix migrate  nginx -c /etc/nginx/nginx.conf --accept-process-differences -o rgnix.conf
rgnix migrate  ingress -f ingress.yaml --emit-policy-crd -o gateway.yaml
rgnix migrate  modsec -f crs-custom.conf --target-kind HTTPRoute --target-name api -o security-policy.yaml
rgnix migrate  compare --before old.conf --after new.conf --requests requests.json
```

</details>

<details>
<summary><strong>Plugin development</strong></summary>

```text
rgnix compile  routes.rgl -o routes.wasm
rgnix test     routes.rgl -s tests.json
rgnix fmt      routes.rgl [--check]
rgnix lsp
```

</details>

<details>
<summary><strong>Linux XDP node agent (zero-clang builtin or custom RGL)</strong></summary>

```text
rgnix xdp doctor --interface eth0                                  # Native RTNETLINK + sysfs (no `ip`)
rgnix xdp check  --builtin --config examples/xdp-policy.json --kernel
rgnix xdp run    --builtin --interface eth0 --mode native --config examples/xdp-policy.json
rgnix xdp compile|check|run|status|rollback|detach ...
```

</details>

## Documentation

| Category | Guides |
| :--- | :--- |
| **Kubernetes & Gateway** | [Gateway API](docs/gateway-api.md) · [RoutePolicy CRD & Envoy RLS](docs/route-policy.md) · [Gateway Conformance Matrix](docs/gateway-conformance.en.md) · [Governance & Rollouts](docs/governance.en.md) |
| **WAF & Active Honeypot** | [Built-in WAF & Active Honeypot Guide](docs/waf-honeypot.md) · [SecurityPolicy Manifest](examples/security-policy-waf-honeypot.yaml) · [SecOps AI Agent Plugin](.agents/plugins/rgnix-waf-defense/README.md) · [Grafana Dashboard](charts/rgnix/dashboards/defense-waf-honeypot.json) |
| **Agent-Native Gateway** | [Agent-Native Traffic Gateway Guide](docs/agent-gateway.md) · [Agent Experiment Manifest](examples/agent-experiment-gateway.yaml) · [Traffic Experiment AI Agent Plugin](.agents/plugins/rgnix-traffic-experiment/README.md) |
| **Plugins & SDK** | [RGL Language & ABI](docs/rgl.en.md) · [Request Body Routing](docs/request-body.en.md) · [Rust Wasm SDK](sdk/rust/README.md) · [VS Code Extension](editors/vscode-rgl/README.md) |
| **Proxy, Caching & Migration** | [NGINX Compatibility](docs/compatibility.en.md) · [Proxy Cache & Buffering](docs/proxy-cache.en.md) · [Request Buffering & Retries](docs/proxy-request.en.md) · [Rate-Limit Scope & RLS](docs/shared-rate-limits.en.md) · [Migration Tools](docs/migration.md) |
| **Operations & Observability** | [Deployment & Helm](docs/deployment.en.md) · [Traffic Policies](docs/product-features.en.md) · [OTLP Logs](docs/otlp.en.md) · [Tracing](docs/tracing.en.md) · [Log Rotation](docs/log-rotation.en.md) · [Metrics](docs/metrics.en.md) · [Publication Gates](docs/publication.en.md) |
| **TLS and Wasm delivery** | [Hybrid Post-Quantum TLS (Pure `rustls`)](docs/tls-pqc.en.md) · [Wasm Plugin Delivery](docs/route-policy.md#wasm-plugin-delivery) |
| **Performance** | [v2.4.0 vs NGINX & Envoy](docs/validation-rgnix-2.4.0-nginx-2027-01-02.md) · [v2.3.1 vs NGINX](docs/validation-rgnix-2.3.1-nginx-2026-12-28.md) · [v1.0.0 vs NGINX Benchmark](docs/validation-rgnix-1.0-nginx-2026-12-08.md) · [Performance](docs/performance.md) · [Production Readiness](docs/production-readiness.en.md) |
| **Optional Linux Add-ons** | [RGL XDP Packet Policies](docs/xdp.md) · [Security Policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) |
| **Releases** | [v2.5.0 Release Notes](docs/releases/v2.5.0.md) · [Rust Library Extensions](docs/library-extensions.md) · [Upgrade to 2.0](docs/upgrade-2.0.md) · [Changelog](CHANGELOG.md) |

<details>
<summary><strong>Previous release notes</strong></summary>

[v2.4.0](docs/releases/v2.4.0.md) · [v2.3.8](docs/releases/v2.3.8.md) · [v2.3.7](docs/releases/v2.3.7.md) · [v2.3.6](docs/releases/v2.3.6.md) · [v2.3.5](docs/releases/v2.3.5.md) · [v2.3.4](docs/releases/v2.3.4.md) · [v2.3.3](docs/releases/v2.3.3.md) · [v2.3.2](docs/releases/v2.3.2.md) · [v2.3.1](docs/releases/v2.3.1.md) · [v2.3.0](docs/releases/v2.3.0.md) · [v2.2.1](docs/releases/v2.2.1.md) · [v2.2.0](docs/releases/v2.2.0.md) · [v2.1.2](docs/releases/v2.1.2.md) · [v2.1.1](docs/releases/v2.1.1.md) · [v2.1.0](docs/releases/v2.1.0.md) · [v2.0.0](docs/releases/v2.0.0.md) · [v1.1.0](docs/releases/v1.1.0.md) · [v1.0.4](docs/releases/v1.0.4.md) · [v1.0.0](docs/releases/v1.0.0.md)

</details>

## License

[Apache License 2.0](LICENSE). Vendored `hyper`, `hyper-util`, and `h3` patches and upstream provenance are documented in [vendor/README.md](vendor/README.md).

# Changelog

## 2.2.1 — 2026-12-28 · Patch Release

Full-stack security and stability patch release across 8 commits (`75c0eca..41be879`), closing **35 verified security and stability findings** (**5 Critical**, **22 High** including **`CVE-2026-25537`** via `jsonwebtoken 10.4.0`, and **8 Medium-High**) plus 2 additional stack/async hardenings across the vendored HTTP/1.1 stack, eBPF/XDP, built-in WAF/honeypot, HTTP/1/2/3 & L4 proxy data plane, MCP/Wasmtime sandbox, Kubernetes Gateway/Ingress controllers, Helm operator RBAC, and telemetry. Read the [v2.2.1 release notes](docs/releases/v2.2.1.md) before upgrading — especially the 3 security-default tightenings for `rgnix mcp`, `SecurityPolicy` forensics/locked XDP bans, and Helm `mode=operator` ServiceAccounts.

- **Critical data-plane, XDP, WAF, mTLS & MCP security fixes (5 Critical):**
  - Prevent HTTP/1.1 response smuggling / stream splicing on pipelined large `sendfile` responses in vendored `hyper` (`conn.rs`, `io.rs`, `dispatch.rs`, +5 deterministic `sendfile_tests`).
  - Close eBPF/XDP IPv6 extension-header evasion (double RFC 6946 atomic fragments, >8 headers, `l4_off > 512/768`, and outer IPv6 ext-hdr encap bypass under `scope.ports`/`scope.protocols`/`scope.destinations`), enforce `rgnix_dynamic_bans` by `packet.version`, enable `syncookie_reject`, and block outer-fragment IPIP/GRE/VXLAN `scope.destinations` bypasses.
  - Eliminate built-in WAF silent `>8 KiB` field truncation bypass via overlapping 8 KiB / 512 B sliding-window inspection (768 KiB total budget), streaming multipart body window flushes, and full folded `Content-Disposition` filename checks.
  - Close HTTP/1.1 plain fast-path bypass of host-level mTLS (`TlsHost.client_auth`) on multi-Ingress long-lived TLS connections by falling back to `serve_full` for per-request `client_auth.authorize`.
  - Eliminate MCP read-only credential exfiltration, SSRF, and arbitrary local file reads via server-pinned `McpPolicy` (`--admin-url` / `RGNIX_MCP_ADMIN_URL`, `--admin-token-file` / `RGNIX_MCP_ADMIN_TOKEN_FILE`, `--admin-ca-file` / `RGNIX_MCP_ADMIN_CA_FILE`, `--read-root` / `RGNIX_MCP_READ_ROOT`, symlink-safe containment, `.no_proxy()`).
- **JWT `CVE-2026-25537`, WAF/honeypot, Wasm v2 & MCP write guardrails (High & Medium-High):** Upgrade `jsonwebtoken` to `10.4.0` (`aws_lc_rs`, removing `ring` and bringing Trivy `Cargo.lock` vulnerabilities from **1 → 0**) and harden numeric `exp`/`nbf` claim parsing; close multipart non-file binary-skip and 64-header `Content-Disposition` eviction bypasses; decompress non-`identity` request bodies (`gzip`/`deflate`/`br`/`zstd`) with bounded output and 32× bomb-ratio checks (`WAF-PROTO-001`); disallow `taint.scope: route` under locked Gateway `xdpBan.enabled: true`, enforce `inheritGatewayTaint: true`, and canonicalize IPv4-mapped IPv6 CIDRs; default `ForensicPolicy.maxBodyPreviewBytes` to `0` (opt-in, updated in `rgnix.io_securitypolicies.yaml` CRD too) and redact JSON/form/multipart/raw previews, rule-hit samples, and double-encoded query keys; enforce `protectedHeaders` on Wasm v2 `Decision::Reply` and cap straight-line `bulk-memory` ops (128/fn, 16 between epoch boundaries); require `--allow-downgrade` for `rgnix_defense_rollback(emergency_observe: true)`, check K8s namespace allowlists before `k8s_get`, bound MCP timeouts (`1..=3600` with `checked_add`) & inline corpora (`<= 10,000`), and keep stdout JSON-RPC clean via `WaitOptions::wait_value()`.
- **Proxy data plane, HTTP/2, HTTP/3, L4 & runtime reliability (High & Medium-High):** Mark host-level mTLS responses `private` against shared cache leakage; unify `canonicalize_raw_path`/`canonicalize_raw_uri` across routing/ACL/upstream forwarding; replace trust in external `X-Rgnix-Mirror` with a per-process 128-bit constant-time `x-rgnix-mirror-hop` token + trusted-proxy check and stop external `application/grpc` from suppressing forensic mirrors; gate L4 listeners on `sh.hyper_admission` (instead of L7 `RequestBudget`), enforce `publication_failed()` fail-closed, heap-allocate 32 KiB L4 relay buffers, and track L4 graceful drain via `JoinSet` + shutdown-aware dial/handshake; bound HTTP/3 `Builder::build()` & `server.shutdown(0)` against QUIC flow-control starvation; fix `h2c::encode` Stream 1 431 permit leak and `request_active` state tracking; coalesce `Upload::inspect` frames via `InspectAcc` (eliminating >115× memory amplification); bound non-persistent control-plane connections; strip `Upgrade`/`Connection` on HTTP/2 WebSockets; validate ACME fallback certificates against time & hostname; protect worker panic shutdown via RAII `StoppedGuard`; heap-allocate 64 KiB `static_files.rs` buffer and harden `io_uring` `SlotHandle::poll_recv` against zero-length buffer ID loss.
- **Kubernetes controllers, Helm operator RBAC, RLS & telemetry stability (High & Medium-High):** Split Helm `mode=operator` into separate least-privilege Operator (`<release>`, no `Secrets`/`ConfigMaps`/routes) and Data-plane (`<release>-dataplane` / `rgnix-dataplane`, no `Deployments`/`Services` writes) `ServiceAccount`s and exclude `admission.enabled` webhooks under `mode=operator`; enforce strict K8s Service DNS + same-namespace/`ReferenceGrant` rules for `ExternalRateLimit` and block `0.0.0.0/8` & `100.64.0.0/10` in RLS DNS resolution; normalize `group: ""` and fail-closed invalid `targetRefs` for `SecurityPolicy`/`RoutePolicy` (including `prot` shadow protection); fix Ingress `allow_mirroring: false` bypass on plural `mirrors`; wire tenancy controls, combined L7+L4 quotas, domain grants, and first-owner SNI arbitration into Gateway L4 `TLSRoute`/`TCPRoute`; prune retired labels across all 10 `ShardedMap` tables and 5 Prometheus `IntCounterVec`s in `Telemetry::prune_labels_for_snapshot`; add watcher backoff + `SIGTERM` handling to `rgnix operator`.
- **OrbStack Linux verification:** `cargo fmt --check`, `cargo clippy --all-targets --all-features --no-deps -- -D warnings`, strict async/stack clippy lints, and `trivy fs Cargo.lock` (**0 vulnerabilities**): all **PASS**; `cargo test`: **672 lib + 2 bin passed** (default) / **707 lib + 2 bin passed** (`--features http3,io-uring`); `vendor/hyper` `proto::h1::`: **89 passed**; `xdp::` (`clang 20.1.8` + ASan/UBSan): **19 passed**.

## 2.2.0 — 2026-12-27 · Minor Release

Major capability release adding the **Multi-Gateway Auto-Provisioning Operator (`rgnix operator`)**, L4 **`TLSRoute`/`TCPRoute`**, Gateway **Frontend mTLS**, native **CORS** & multi-`RequestMirror`, **built-in standalone RFC 8555 ACME v2** (HTTP-01 / TLS-ALPN-01 / DNS-01), zero-dependency **`RGL1` multi-replica gossip rate limiting**, an **embedded CSP-hardened Web Console (`/ui`)** + 4 Grafana dashboards, and **`rgnix migrate modsec`** + expanded `ingress-nginx` migration. Read the [v2.2.0 release notes](docs/releases/v2.2.0.md) before upgrading.

- **Multi-Gateway Operator, L4 `TLSRoute`/`TCPRoute`, Frontend mTLS & Multi-Mirror:** Add `rgnix operator` subcommand and Helm `mode=operator` with `:9090/healthz` & `/readyz` probes, cluster-wide or least-privilege `--watch-namespace` Gateway watching, owner-referenced per-Gateway `Deployment`/`Service` reconciliation across HTTP/HTTPS/TLS/TCP listeners, protected `spec.infrastructure` label/annotation propagation, and unified `Gateway.status.addresses`; add L4 `TLSRoute` SNI passthrough (`~9.3 ns` multi-record PQC-safe ClientHello parser, exact/wildcard hostnames, `ReferenceGrant`) and raw `TCPRoute` proxying (`v1`/`v1alpha2` CRD discovery, weighted backends); add Gateway Frontend mTLS (`spec.tls.frontend` / `ConfigMap.data` & `binaryData` / `ReferenceGrant`) and up to 4 `RequestMirror` filters per `HTTPRoute` rule.
- **Declarative CORS & zero-friction `ingress-nginx` / ModSecurity migration:** Add first-class declarative CORS across standalone (`rgnix_cors`), `RoutePolicy.spec.cors`, Gateway `HTTPRoute` `CORS` filters, and `ingress-nginx` migration with CWE-942 fail-closed `* + allowCredentials: true` rejection (`INV-01`), `Vary: Origin` deduplication, preflight `Access-Control-Expose-Headers`, and `429` CORS header preservation (`~5.01 ns` fast path); expand `rgnix migrate ingress` across high-frequency `ingress-nginx` annotations (rewrites, redirects, external auth, rate/conn limits, CORS, canary merging, sticky/hash balancing, upstream TLS/protocol, custom headers, ModSecurity -> `SecurityPolicy` CRD); add `rgnix migrate modsec` translating ModSecurity/Coraza CRS rules into schema-verified `rgnix.io/v1beta1` `SecurityPolicy` YAML.
- **Built-in standalone ACME v2 & zero-dependency `RGL1` gossip rate limiting:** Add zero-dependency RFC 8555 ACME v2 client (`rgnix_acme*`) supporting HTTP-01, TLS-ALPN-01 (`acme-tls/1` isolated from HTTP proxy), and DNS-01 wildcards (command/webhook), with RFC 8555 `User-Agent`, `badNonce` retry, atomic `0600` persistence, offline cold-restart disk hydration, startup yield, and `5s → 300s` failure backoff; add zero-dependency soft-consistent multi-replica rate limiting (`rgnix_limit_rate ... scope=gossip`, `RGL1` HMAC-SHA256 UDP frames over `--taint-gossip-*`, `/v1/config.rate_limit_scope = "gossip"`).
- **Embedded Web Console (`/ui`) & complete Grafana dashboard suite:** Serve a zero-CDN, SHA-256 CSP hardened interactive Web Console on the Admin listener (`/ui` + `/v1/topology`) with interactive SVG topology, TLS cert status, 6 operational views, Bearer auth, and strict HTML escaping; ship 4 Grafana dashboards in `charts/rgnix/dashboards/` (`gateway-overview.json`, `autoloop-experiments.json`, `defense-waf-honeypot.json`, `xdp-defense.json`).
- **Two hardening rounds, Z3 formal verification & real-environment E2E acceptance:** Cut primary v2.2 modules by `-46.8%` LOC (`6,618 → 3,519`), proved **52/52 Z3 invariants (`INV-01..INV-27`) + 18/18 live source-audit checks**, fixed 63+ edge cases plus 8 live E2E bugs, and verified live 3-node `RGL1` gossip + CORS, live Pebble ACME v2 (all 3 challenges + cold restart), live Chromium `/ui`, and live OrbStack K8s Operator/L4/mTLS + **7/7** upstream Gateway API v1.6.1 Conformance tests (**639/639** workspace tests green).

## 2.1.2 — 2026-12-26 · Patch Release

Production hardening, Z3 formal verification, modularization, and active-`io_uring` / data-plane performance patch release across 18 commits (`40b512c..a729a8e`), eliminating 69 hardcoded-logic production issues, proving and fixing 31 formal counterexamples across 612/612 multi-seed 2048-case release property runs, splitting 8 core monoliths into clean submodules, and delivering up to **3.13×** throughput (**-68.4%** CPU) over `v2.1.1`. Read the [v2.1.2 release notes](docs/releases/v2.1.2.md) before upgrading.

- **69 hardcoded-logic production fixes across runtime, proxy, control plane & defense:** Activate `io_uring` on production `BG hyper-*` worker threads; restore Linux 5.12–5.19 XDP eBPF compatibility and expose `SYSTEM_RULES` unconditionally for non-Linux compiler builds; add H2 `keep_alive_while_idle` PING tuning, DNS stale-grace isolation, and RFC 9218 HTTP/3 `PRIORITY_UPDATE` frame support in vendored `h3`; expand Gateway API v1.0–v1.3 compatibility (`GRPCRoute v1alpha2`, Helm CEL `SecurityPolicy` admission, compressed `binaryData` checkpoints, IPv6-only / dual-stack Helm & extra Gateway ports, OpenShift UID/GID `podSecurityContext`, `RoutePolicy` `sslPqc`/`allowSecurityWrite` & `SecurityPolicy` `dangerousUploadExts` CRD fields, in-memory `Bundle::compile`); close 17 WAF/RGL/auth cliffs (SQLi rolling window, JSON/form/multipart body inspection, OCI/header handling, JWKS stale-TTL) and harden OTLP, `FileLogs`, and XDP operations.
- **Round-2 stability hardening & 8-monolith modularization:** Add seamless `RGT1` (88 B) + `RGT2` (96 B) gossip rolling-upgrade interop with `v2.1.0`/`v2.1.1` peers; harden `SocketSslStream` WANT_READ/WANT_WRITE state machine, HTTP/3 graceful drain & mTLS ticket suppression, Envoy RLS gRPC strict framing & failover, JWKS per-key tolerance, `GRPCRoute v1alpha2` staged rollouts, `InflightGuard`, and `openat2` capability gating. Split 8 monoliths (`proxy/hyper/request/`, `cache/storage/`, `defense/`, `script/`, `gateway/build/`, `gateway/route_policy/`, `fleet/`, `io_uring/driver/`, `runtime/`) with 100% backwards-compatible module paths.
- **Z3 4.13.3 formal verification & 31 counterexamples proved and fixed:** Closed `CE-PROXY-1..10` (cache eviction/shrinking, admission `clamp` panic, fixed-point 64-shard rate-limiter sweeps, wildcard/root routing, truncated H3 control frames, H2/h2c stream activity, DNS stale grace), `CE-DEF-1..8` (`@`-delimited & digit/dot/hex-glued SQLi fast-path bypasses across all 5 `CleanMode`s, HTML entity smuggling in headers, shallow JSON validation, custom regex prefilter, locked Gateway merge monotonicity, 0-FP NEON LUT nibble split), `CE-CTRL-1..6` (fail-open `SecurityPolicy` parse & `u64` rollout overflow), and `CE-RT-1..7` (XDP GCRA `u64` wraparound bypass, 128-bit histogram carry tear & sub-0.5 ns rounding, OTLP sub-second retry budget starvation, reload label-pruning race, `io_uring` `AsyncCancel`/`BufRing` ordering, log-rotation backoff & symlink collision guards) — verified across **612/612** multi-seed (`1`, `42`, `3735928559`) `RGNIX_PROP_CASES=2048` release property sweeps.
- **Verified Release LTO performance gains over `v2.1.1`:** Plain fast-path + `io_uring::fs` static alias serving (**3.13× RPS / -68.4% CPU** on 2 KiB alias; **2.09× RPS / -52.5% CPU** on 16 KiB × 512 files), active-`io_uring` 128 KiB disk cache (**+43.4% RPS / -27.5% CPU**, 771k SQEs/CQEs, 0 errors), `--io-uring-net auto` (**+38.6% RPS / -28.1% CPU** vs. pre-opt), JSON access logging (**-20.7% CPU**, proxy + JSON **-24.3% CPU**), Gateway reconciliation `P19` (**-49.8% cold / -37.9% warm** vs. pre-opt, **-32.9% / -27.7%** vs. `v2.1.1`), and TLS telemetry `P14` (**2.89×** faster).

## 2.1.1 — 2026-12-26 · Patch Release

Full-stack reliability, security, and performance patch release covering Gateway convergence & snapshot recovery, data-plane cancellation/isolation hardening, Linux `io_uring`/XDP/logging fixes, WAF/RGL/auth hardening, and major real-world throughput gains (**1.52×–3.88×** across access logging, WAF, caching, static serving, and proxying). Read the [v2.1.1 release notes](docs/releases/v2.1.1.md) before upgrading.

- **Gateway convergence, snapshot recovery & control-plane hardening:** Validate policy references and report confirmed replica state across updates and restarts (`SecurityPolicy.status.observedDeclaredDigest` added to `charts/rgnix/crds/rgnix.io_securitypolicies.yaml`); archive defense policies, share immutable templates, and restore listener defaults; enforce fail-closed stripping of `rollout`, `script`, `plugin_config`, `declarative`, and redirect/mirror/rewrite actions on invalid `SecurityPolicy`; stop stale rollback status inheritance on new rollout revisions and validate Gateway `metric_gates`; fix auto-activated fleet replica reporting, `SecurityPolicy` decoy `bodyConfigMapRef` preflight validation, startup checkpoint pruning race, Ingress publication retries, `History::record` 64 MiB journal cap, and `apply_rewrites` empty-capture query preservation & synthetic-scheme encoding.
- **Proxy data plane, cache/spool cancellation safety & isolation:** Scope HTTP/1 plain fast-path cache keys by `route.namespace` and `tls` to prevent cross-namespace leakage; make cache fills (`FillReservation`/`FillFile`) and global response spooling (`SpoolFile`) cancellation-safe across queued `io_uring` disk writes; prevent duplicate `on_response` V2 plugin execution on `FailClosed` errors; scan frames buffered by `probe_empty()` during request-body inspection; preserve Gateway honeypot/experiment staining headers (`X-Rgnix-*`, `baggage`) on single-backend routes; harden H3 live-reload refusal, upstream weight overflow, `LeastConnections` `u128` ratio comparison, poison-tolerant upload locks, and keyed 128-bit SipHash rate-limiter buckets.
- **Runtime I/O (`io_uring`, XDP, logging, OTLP) & security/WAF/RGL fixes:** Fix `io_uring` multishot SQ starvation, `probe_recv_multishot` CQE drain before `BufRing::unregister`, fail-closed `MultiState::push_cqe`, leading empty `IoSlice` skip, and EOF `rx_multi` drop; bound sharded `FileLogs` pending records strictly (`<= 4096`) under blocked writers and honor `SIGUSR1` reopen between shards; tighten XDP `packet.c` inner encap IP length checks against `outer_end`, live-reload `tcp_syncookies=2` guard, and 500 ms socket write timeout; fix WAF non-UTF-8 body & duplicate-header inspection, NEON `aux_mask: u64` parity (`"` / Header `;`), HTML5 arbitrary leading-zero numeric entities, quote-aware multipart filename parsing, verbose `(?x)` custom-rule prefilter fallback, UDP gossip replay protection, `FastRequestPlan::eval_request_detailed` transactional `ReplyWith` guard, and long-lived (`>34.86y`) mTLS 40-bit lock-free cache clamp.
- **Major end-to-end & hot-path performance optimizations:** Route non-script/non-OTLP `access_log` (combined & JSON) directly through `plain.rs` with a single consolidated zero-DOM streaming alphabetical `Policy::render_json` (**2.27×** combined / **2.61×** JSON / **3.88×** proxy + JSON access log; **7.71×** vs `Value` DOM); add 8-shard cache-line-padded `FileLogs`, 128B-aligned sharded counters/histograms & wait-free `ArcSwap` metrics, 64-shard `RequestBudget` / peer admission / ETag cache / sticky hash cache, `RwLock` cache hit fast paths + `4096`-entry FIFO worker cache (**1.38×** at 512 keys; **3.76×** `P01` churn), `RootDirCache` (**1.95×** static `serve_full` alias), WAF multi-header/decoy optimizations (**1.52×–1.91×**), JWT TLS L1 + `RwLock` L2 cache wired end-to-end via zero-clone `RequestClaims` / `Jwt::verify_arc` (**17.36×** `P30` / **7.70×** `P16`), Wasm v2 & RGL parser/lexer/reuse optimizations (**2.67×–3.30×**), and Gateway typed reconciliation & indexed routing (**2.25×–3.13×**).
- **Build & dependency hygiene:** Remove unused `tokio-openssl` dependency from `Cargo.toml` / `Cargo.lock` and gate aarch64-only NEON `ScanTables` fields in `src/defense/waf.rs` for warning-free `x86_64` and `aarch64` CI builds.

## 2.1.0 — 2026-12-25 · Minor Release

Adds a **zero-external-dependency built-in Fast-Path OWASP WAF and Active Honeypot defense subsystem** directly inside the Hyper data plane, governed by an independent Kubernetes **`SecurityPolicy` CRD (`rgnix.io/v1beta1`)**, unified CLI/MCP write guardrails, and the portable `rgnix-waf-defense` AI Agent plugin. Read the [v2.1.0 release notes](docs/releases/v2.1.0.md) and [WAF & Active Honeypot guide](docs/waf-honeypot.md) before upgrading.

- **~60 ns Zero-Allocation SIMD Fast-Path OWASP WAF:** Adds aarch64 NEON & portable clean-traffic prefiltering (~59–61 ns/op clean API `GET`, ~131 ns/op 512 B JSON `POST`), bounded linear-time anti-evasion normalizer (2-pass percent/HTML decoding, arbitrary `/*...*/` SQL inline-comment unwrapping, overlapping 8 KiB window scanning up to 64 KiB), 8 OWASP Top 10 rulesets (`sqli`, `xss`, `path-traversal`, `rce`, `ssrf`, `java-rce`, `xxe-ssti`, `scanner`), JSON object-key & PL2 depth overflow checks, full `multipart/form-data` text-field / folded-header / dangerous upload filename detection (`WAF-UPLOAD-001`), form-urlencoded key inspection, gRPC binary body skipping, per-rule canary `mode: observe` / `samplePercent` / `expiresAt`, per-ruleset `rulesetModes`, and automatic `suggested_exclusions`.
- **Active Honeypot, Built-in Decoy Packs, Canary Cookie Tripwires & Async Tarpit:** Ships 5 built-in decoy packs (`cloud-creds`, `k8s-secrets`, `git-devops`, `cms-admin`, `api-swagger`), `ConfigMap`-backed decoys, stateless domain-separated HMAC-SHA256 canary cookie tripwires (`cnry_<ts>_<nonce>_<mac>`), independent-budget async `TarpitBudget`, and transparent honeypot diversion with strict HTTP cache isolation (zero poisoning/leakage/invalidation), fail-closed `CONNECT`/`WebSocket` tunnel rejection (`403`), rollout SLO exemption (`ctx.defense_exempt`), and RGL `sec.*` builtins.
- **Dual-Scope TTL Taint Table, NAT-Safe Keys, Response Feedback & Multi-Replica UDP Gossip:** Bounded 64-shard TTL taint table (`gateway` shared default + optional `route` isolation), composite NAT-friendly keys (`ip`, `ip_ua`, `ip_header`, `cookie`) + `noXdpBanCidrs`, response-phase 404/401/403 burst feedback, authenticated HMAC-SHA256 UDP gossip with per-source/global flood rate-limiting, and live emergency untaint (`DELETE /v1/defense/taint`) cascading to gossip clear, XDP `DELETE /v1/bans`, and response-feedback reset.
- **Independent `SecurityPolicy` CRD, CLI, MCP, Plugin & Observability:** Adds `rgnix.io/v1beta1` `SecurityPolicy` CRD (`charts/rgnix/crds/rgnix.io_securitypolicies.yaml`) with `locked: true` Gateway baselines, `ReferenceGrant` checks, `GatewayPolicyInvalid` fail-closed status propagation, and standalone `rgnix_defense_policy` multi-file hot reload; adds `rgnix defense inspect|verify|apply|patch|rollback|wait|taint|events`, 9 `rgnix_defense_*` MCP tools (4 write tools gated behind `--enable-defense-write`, downgrade guard, content-addressed rollback integrity, and pinned `history_dir`), portable `rgnix-waf-defense` AI Agent plugin (`rgnix-waf-defense-plugin.tar.gz`), bounded in-memory `ForensicRing` (`/v1/defense/events`) with header/query redaction, 10 `rgnix_defense_*` Prometheus metrics, Helm `metrics.defensePrometheusRule`, and Grafana dashboard (`charts/rgnix/dashboards/defense-waf-honeypot.json`).
- **Three rounds of security & stability hardening:** Closed 30+ evasion, cache-poisoning, forensic-mirror gating, locked-merge, MCP privilege-escalation, POSIX `kill(2)`, and UDP flood DoS issues, verified by 40 defense unit/E2E/shrinking property tests (`RGNIX_PROP_CASES=1024`) and 371 passing workspace tests.

## 2.0.0 — 2026-12-24 · Major Release

Evolves rgnix into an **Agent-Native Traffic Gateway for Kubernetes** (*The Agent-Native Kubernetes Gateway — Guardrailed Shadowing, Auto-Staining & Safe Delivery for Autonomous Code Evolution*). Read the [v2.0.0 release and upgrade notes](docs/releases/v2.0.0.md) and [Agent-Native Gateway guide](docs/agent-gateway.md) before upgrading.

- **Full-traffic automatic version staining:** Automatically reads Kubernetes `Service` labels (`rgnix.io/variant`, `app.kubernetes.io/version`/`version`, `rgnix.io/git-sha`) on every Gateway request (including routes without RGL or with experiments disabled); strips client-spoofed `x-rgnix-*` headers, `rgnix.*` W3C `baggage`, and `x-rgnix-*` trailers; injects authoritative `X-Rgnix-*` headers, W3C `baggage`, and full-fidelity OTLP trace/log attributes while keeping Prometheus metrics strictly low-cardinality.
- **Scriptless declarative `params.json` & Agent-safe RGL sandbox:** Supports zero-Wasm declarative `params.json` `rules` (`methods`, `path_prefix`, `headers`, `json_eq`, `request`/`cohort` sampling, multi-candidate `mirrors`, `require_healthy`, `expires_at`, `warmup_until`) taking precedence over pre-provisioned `route.rgl`; adds null-safe RGL builtins (`req.header_or`, `req.arg_or`, `req.json_string_or`, `config.get`/`get_or`/`int`, `backend.healthy`, `cohort.bucket`, `route.add_mirror`, `exp.set_reason`), static `strictNullCheck` diagnostics (`RGL_NULLABLE_USE`, `RGL_CAPABILITY_FORBIDDEN`, `RGL_PROTECTED_HEADER`, `RGL_UNKNOWN_BACKEND`), `onError: failOpen|fallback|failClosed`, and zero-cost bypass when `enabled: false` or expired.
- **Hard security guardrails & zero-risk shadowing (`MirrorGuard`):** Adds `capabilities.allowProxy: false` (isolating Coding Agents from real-traffic canary shifts), fail-closed `allowHeaders` allowlists, `replaceHeaderFromSecret`, `allowedMethods`, `allowedPathPrefixes`, `allowSelfMirror: false` (`X-Rgnix-Mirror: true` anti-loop + primary-target protection), `X-Rgnix-Mirror-ReadOnly: true`, `budgetScope: cluster` replica-scaled QPS/concurrency budgets, split ConfigMaps (`*-params` / `*-rgl`), platform kill switches (`RoutePolicy.spec.traffic.experimentsDisabled: true` and Gateway annotation `rgnix.io/experiments-disabled: "true"`), and `RoutePolicy.status` convergence/auto-rollback surfacing (`readyReplicas`, `observedScriptDigest`, `observedParamsDigest`, `rollbackActive`, `rollbackReason`).
- **Single-channel K8s CLI / MCP & Portable AI Agent Plugin:** Adds zero-dependency `rgnix mcp` stdio JSON-RPC 2.0 server and CLI (`rgnix rgl inspect|verify|wait`) exposing `rgnix_inspect_route`, `rgnix_verify_rgl`, and `rgnix_wait_ready` directly over Kubernetes API; ships the portable `rgnix-traffic-experiment` AI Agent plugin (`.agents/plugins/rgnix-traffic-experiment/` and release archive `rgnix-traffic-experiment-plugin.tar.gz`) for Antigravity, Claude Code, Cursor, and Codex CLI.
- **End-to-end stability & security hardening:** Fixes hybrid declarative-vs-RGL precedence (`E1`), `observedParamsDigest` declarative digest surfacing (`E2`), and two red-team security/invariant rounds (`R1–R7`, `T1–T6`), backed by property tests (`src/prop_tests/agent_gateway_invariants.rs`) and a 50-assertion live E2E stability & fault-injection suite (`scripts/agent_gateway_e2e.py`).

## 1.1.0 — 2026-12-24 · Minor Release

Adds optional Linux `io_uring` asynchronous file and network I/O support (compiled into official Linux releases with automatic probe and fallback) alongside three full rounds of security, protocol, multi-tenancy, XDP/eBPF, Wasm sandbox, and stability hardening. Read the [v1.1.0 release and upgrade notes](docs/releases/v1.1.0.md) before upgrading.

- **Linux `io_uring` data plane:** Add the `io-uring` Cargo feature and CLI controls (`--io-uring auto|on|off`, `--io-uring-entries`, `--io-uring-net off|auto|on`, `--io-uring-buf-ring-entries`, `--io-uring-send-zc`) for per-worker async static/cache/log file I/O and opt-in multishot `accept`/`recv`/provided-buffer-ring/`SendZc`/Hyper `PlainUring` `sendfile` networking, with 11 `rgnix_io_uring_*` Prometheus metrics and automatic fallback when restricted by seccomp or kernel version.
- **HTTP/1.1, HTTP/2, h2c, HTTP/3 & WebSocket hardening:** Enforce RFC 9112 §6.3 framing (reject `Transfer-Encoding` + `Content-Length`, unsupported upstream `Transfer-Encoding`, comma-separated/conflicting `Content-Length`, and `CONNECT` with `CL`/`TE`); make `Connection: close` supersede `keep-alive`; isolate malformed HTTP/2 `CONNECT` resets to the single stream; enforce H2/H2C write-progress deadlines and keepalive pings; harden vendored `h3` frame/GREASE/control/QPACK limits, truncated `DATA` handling, and `RequestResolver` stream cleanup; enforce strict RFC 6455 `Sec-WebSocket-Key`/`Accept` checks, host-level mTLS before route resolution, `Vary: Accept-Encoding` emission without client `Accept-Encoding`, and `HEAD` `min_length` compliance.
- **TLS, SNI, SSRF, JWKS & operations:** Fail closed in `tls_sni_matches_host` when no matching `TlsHost` exists; enforce connection-level mTLS authorization and SNI normalization on HTTP/3; strictly validate upstream `server_name` across standalone, Ingress, Gateway, mirror, and health probes; block mirroring loops via `x-rgnix-mirror`; reuse cached native root CAs; support multi-algorithm JWKS and verify `key_ops`; offload file log gzip compression/pruning to a bounded background thread; add per-IP control-plane connection caps (16); fail closed on `/v1/validate` without `config_dir`; harden static file conditional validators against non-UTF-8/duplicate headers.
- **Kubernetes controllers, multi-tenancy & Envoy RLS:** Fix Gateway controller panic on malformed filters with `rejected_spec`; re-validate tenant domain grants on checkpointed `previous.spec` and commit `domain_owners`/quotas only on programmed routes; isolate Ingress `defaultBackend` and shared cache keys by `Route.namespace` even without `--tenant-policy-file`; reject empty/dot-only `Ingress.spec.tls[].hosts`; harden K8s Envoy RLS against single-label, `*.pod.*`, external multi-tenant domains, and NAT64/IPv4-compatible IPv6 addresses; enforce per-tenant RLS concurrency, fail-closed `FailureMode::Local` when no local rate exists, and duplicate/non-UTF-8 `Key::Header` rejection.
- **XDP/eBPF, Wasm/RGL & OCI supply chain:** Replace `O(N²)` dynamic ban expiry propagation with an `O(N·K)` prefix-length index; route per-source `rate_mode: per_cpu` limits to shared atomic maps and reject `per_cpu` in `--dispatcher`; keep fragments in scope under `fragments: policy`, fail closed on fragmented TCP under SYN-cookie offload, and require `net.ipv4.tcp_syncookies = 2`; add Wasmtime epoch interruption (~50ms) and static bulk-memory caps (`<= 32`), zero-alloc `rgnix_v2` pre-cap checks, `obs-text` header visibility across v1/v2/`FastRequestPlan`, fail-closed URI rewrites, `^`/`|`/`\` path escaping, unverified signature cache-poisoning protection, strict OCI `realm_trusted_for_auth` allowlist, and `0o700`/`0o400` disk cache permissions.

## 1.0.4 — 2026-12-13 · Patch Release

Read the [v1.0.4 upgrade notes](docs/releases/v1.0.4.md) before upgrading. Setting a compression level alone no longer enables gzip or Brotli.

- Fix lock contention that could stall the local rate limiter at capacity. Preserve header-based keys and request header edits when using the external rate limit service.
- Separate default cache keys by forwarded Host when it differs from the proxy target. Invalidate cached reads after a successful write through another route to the same upstream resource. Evaluate `Vary` after removing hop-by-hop headers and applying request edits.
- Reload TLS key exchange policies on unchanged listeners. Keep h2c stream 1 accounting on the active connection and preserve repeated headers for external authorization.
- Keep accepted Gateway listeners when a duplicate is invalid. Report supported route kinds, attachment counts and CA reference errors more precisely. Use subsecond resource ordering and allow five seconds of forward clock skew for peer heartbeats.
- Keep compression switches independent of level selection and allow all 22 supported JSON access log fields together. Reduce repeated work in backend selection, script execution and regex routing.

## 1.0.3 — 2026-12-12 · Patch Release

This patch fixes request handling, cache consistency and controller reconciliation. See the [v1.0.3 release notes](docs/releases/v1.0.3.md) for upgrade guidance and verification.

- Preserve upstream concurrency limits across reloads, merge overlapping DNS weights, age failed DNS answers independently and probe new addresses promptly. Avoid synchronous system trust store reads for plain HTTP probes.
- Return a complete 504 when a Gateway deadline and upstream headers become ready together before final response delivery.
- Transfer unread streaming uploads before retry backoff. Limit same-address status retries to native HTTPRoute retry rules. Deliver queued HTTP/3 informational responses before final headers and preserve successful tunnel half-closes across workers. Recognize mixed-case gRPC media types consistently across routing, streaming and accounting.
- Keep cache fills ordered through eviction, retire incompatible Vary entries across restarts and share inactivity timestamps across workers. Respect rewritten request headers and the age of responses with Expires.
- Preserve Gateway status ownership and transition times. Avoid redundant Ingress status writes for Service-only load balancer fields. Keep rollout samples associated with their stage and apply precise window and latency thresholds.
- Handle repeated static file conditions and serve files whose timestamps fall outside the HTTP date range.

## 1.0.2 — 2026-12-11 · Patch Release

- Add a per-route request body upload deadline (408) and a process-wide byte quota for upload temporary files (503). Both default to disabled. See the [v1.0.2 release notes](docs/releases/v1.0.2.md) and [request buffering guide](docs/proxy-request.md).

## 1.0.1 — 2026-12-09 · Patch Release

Stability, correctness, and RFC-compliance patch release fixing 60 reproduced P1 issues across Gateway/Ingress controllers, progressive rollouts, proxy caching, HTTP/1.1 & HTTP/2/h2c forwarding, static file range validation, and upstream/config lifecycle management. See the [v1.0.1 release notes](docs/releases/v1.0.1.md) for upgrade notes and verification instructions.

- **Kubernetes Gateway & Ingress controllers:** Fix `RoutePolicy.spec.traffic.rollback.errorPercent` integer (`u32`) schema/serialization; retry `RoutePolicy` CRD version discovery on transient startup API errors (`503`); include `ConfigMap.binaryData` in Ingress digests for in-place Wasm reloads; prefer `TCP` over `UDP` when a Service declares both protocols on the same port number regardless of order (Ingress, Gateway routes, and `BackendTLSPolicy`); enable stage advancement and manual admin rollback for `RoutePolicy.spec.traffic`; preserve configured percent-escapes and raw `%2F` encoded slashes across Gateway `URLRewrite` and `RequestRedirect`.
- **Progressive rollouts & fleet governance:** Count candidate `503` (no ready endpoints) and `504` (`backendRequest` timeout) failures toward rollback thresholds; track rollout window epochs across pause/resume; verify policy revision before committing external metric rollbacks; require `converged` + `ready` peers with matching active/controls/desired digests in rollout sample aggregation; prioritize active unfinished rollouts within the 1,024-entry fleet report cap; add compact `/v1/fleet?summary=1` responses for `rgnix wait`; adopt smooth weighted round-robin for non-cohort rollouts and per-stage `cohort_hash` (`mod10000` / `full64`, CRD `cohortHash`) to preserve v1.0.0 rolling-upgrade cohort assignments while reaching every positive weight (including `10000:1`).
- **Proxy caching & write invalidation:** Include Service port and Gateway `URLRewrite` outbound paths in default cache keys; apply Gateway/`proxy_set_header`/script edits and HTTP/2/HTTP/3 `:authority` synthetic `Host` to `Vary` matching; preserve origin initial `Age` on HTTP/1.1 fast-path hits and account for `Date`-derived apparent age; enforce monotonic fill order; honor `must-revalidate`, `proxy-revalidate`, `no-cache`, and `s-maxage` in `proxy_cache_use_stale`; invalidate all variants across zones, custom cache keys, split-Service read/write routes, and relative or explicit-port same-origin `Location`/`Content-Location` headers; unlink invalidated entries immediately on Unix, reap retired `Vary`-replaced files on `ReaderLease::drop`/`Zone::drop`, and discard legacy disk entries lacking canonical resource digests on upgrade.
- **HTTP/1.1 fast path, HTTP/2, h2c & rewrites:** Preserve explicit `:authority` ports in HTTP/2/HTTP/3 Gateway upstream `Host` forwarding when no hostname rewrite is set; fall back from HTTP/1.1 fast path for retryable/sticky/hash/non-HTTP/1.1 script targets and preserve script-edited upstream headers; prevent `route.pass()` scripts from wiping prior `rewrite ... break` path/query edits or misclassifying `%20` static paths; percent-encode `rewrite` path captures interpolated into query parameters; resolve `h2c` upgrade initial requests through formal routing/rewrites with Gateway deadlines before reading the body.
- **Static files & conditional range integrity:** Use cached strong SHA-256 content ETags (≤ 16 MiB) keyed by `(dev, ino, len, mtime, ctime)`; evaluate RFC 9110 §13.2.2 `If-Match` / `If-Unmodified-Since` (`412`) before `Range`; enforce RFC 9110 §8.8.2.2 / §13.1.5 strong validation on `If-Range` (strong ETag only, falling back to `200 OK` on HTTP-dates to prevent same-second range splicing); validate static root `(dev, ino)` across atomic symlink release switches.
- **Upstreams, config lifecycle & toolchain:** Reclaim superseded RCU snapshots across idle listeners; deduplicate repeated script bundles and unify config size limits across `check`/`/v1/validate`/`serve`; cover rewrite targets and Gateway header matchers in preflight `diff`; fix `SIGHUP` symlink config reloads and upgrade history migration; isolate single-origin DNS NXDOMAIN failures from healthy static-IP endpoints; decouple per-pool DNS/health loops with a global health-probe concurrency budget; share `rgnix_max_inflight` across direct and script-selected backends; enforce strict retry backoff windows; persist per-subset smooth weighted round-robin state across retries; align the Rust toolchain and MSRV baseline on `1.100.1`.

## 1.0.0 — 2026-12-08 · GA

First General Availability release. See the [v1.0.0 release notes](docs/releases/v1.0.0.md) and [Upgrade to 1.0 Guide](https://github.com/SamuelSupe/rgnix/blob/v1.0.0/docs/upgrade-1.0.md) for breaking changes, CRD migration steps, and verification instructions.

- Graduate `RoutePolicy` CRD to `rgnix.io/v1beta1` (storage version with API-server CEL validation) while keeping `rgnix.io/v1alpha1` dual-served with deprecation warnings, automatic controller version fallback, and `/admission/gateway` validation for both versions.
- Add Admin API native TLS (`--admin-tls-cert`/`--admin-tls-key`, Helm `admin.tlsSecret`) with atomic certificate hot-reload and independent expiry metrics; harden multi-SNI TLS 1.2/1.3 session resumption isolation (`client_hello_callback` + `SSL_set_session_id_context`) and mTLS ticket suppression.
- Replace unstable `quinn/__rustls-post-quantum-test` with a stable `quinn-proto`/rustls HTTP/3 PQC wrapper (`h3_tls.rs`); add per-route upstream `sslPqc`/`sslGroups` support to `BackendTLSPolicy` and `RoutePolicy`.
- Upgrade Envoy RateLimitService (gRPC v3) with HTTPS/TLS (`ALPN h2`, PQC, custom CA), multi-endpoint & headless-Service DNS round-robin dispatch, and bounded response collection (`Limited`).
- Harden Wasm OCI artifact delivery with 3-hop HTTPS blob redirect support, cross-origin `Authorization` stripping, private/CGNAT/NAT64/DNS SSRF blocking, `.dockerconfigjson` pull Secrets, custom CA bundles, and memory-first + disk LRU caching with Ed25519 signature memoization.
- Upgrade Rust build/CI/Docker baseline to `1.100.1` (`rust:1.100-trixie`) while keeping MSRV `1.90.0` verified; patch all Cargo.lock security advisories (`wasmtime` 36 LTS `36.0.24`, `hickory-resolver` `0.26.4`, `rustls` `0.23.48`, `rustls-webpki` `0.103.17`, `serde_json` `1.0.157`, `tokio` `1.54.1`, `url` `2.5.9`), add `cargo-deny` (`deny.toml`) and Trivy filesystem/chart/image CI & release gates, and publish GA [SECURITY.md](SECURITY.md).
- Integrate the pinned upstream Gateway API `v1.6.1` Conformance Suite harness (`tests/gateway-conformance/`, `scripts/gateway_conformance.py`).
- Fix severe edge-case bugs (`CE-16`–`CE-22`: fast-path script `route.proxy` override panic & accounting, `FastRequestPlan` lexical shadowing & URI double-encoding, cache `inactive` resurrection & `proxy_set_header` `Vary` bypass, Gateway namespace selector fail-open bypass, untimestamped draft preemption, HTTP/3 conflicting `Content-Length`, and split HTTP/2 `Cookie` external auth truncation), add shrinking property tests & formal inductive invariants (`INV-1`–`INV-6`), and deliver `12.8×`–`2,685×` optimizations (`P19`–`P21`).
- Remove the inert `ebpf_sockmap` configuration directive and upgrade Helm chart production defaults (`podSecurityContext`, `topologySpreadConstraints`, `ServiceMonitor` TLS, `artifacts.*`, `admin.tlsSecret`).

## 0.7.0 — 2026-12-08 · Preview

See the [v0.7.0 release notes](https://github.com/SamuelSupe/rgnix/blob/v0.7.0/docs/releases/v0.7.0.md) for compatibility and upgrade instructions.

- Add Wasm plugin ABI v2 and Rust SDK bindings, bounded configuration and telemetry, ConfigMap Wasm support, and Gateway artifact delivery with SHA256 and optional signature verification.
- Add configurable hybrid ML-KEM key exchange, runtime capability checks and negotiated-group telemetry. Build and ship on Debian 13 with dynamically linked OpenSSL 3.5 LTS.
- Upgrade the optional Linux XDP node agent to ABI 3 and add packet matching and rate-policy capabilities plus a local dynamic-ban integration. Recompile XDP objects before upgrading.
- Optimize HTTP/1 forwarding, TLS, caching, backend selection and RGL execution. Preserve TLS request bodies split across records and retain controller publication, recovery and read-only Pod fixes from v0.6.0.

## 0.6.0 — 2026-12-06 · Preview

Focused Kubernetes Gateway & Hyper-only release addressing core migration, policy-attachment, distributed rate-limiting, and plugin developer-experience gaps. See [v0.6.0 release notes](https://github.com/SamuelSupe/rgnix/blob/v0.6.0/docs/releases/v0.6.0.md).

- Add bounded linear-time RE2 regular expression routing (`location ^~`, `location ~`, `location ~*`, and Gateway API `RegularExpression` path/header/query/gRPC matchers) plus `server`/`location` `rewrite` (`last`/`break`/`redirect`/`permanent`, max 4 internal hops). Update `rgnix migrate nginx` and `rgnix migrate ingress` (safe common `ingress-nginx` annotations + `--emit-policy-crd`).
- Add typed Gateway API Policy Attachment CRD `RoutePolicy` (`rgnix.io/v1alpha1`, `charts/rgnix/crds/rgnix.io_routepolicies.yaml`) with older-wins conflict resolution, fail-closed validation, `status.ancestors`, and `POST /v1/validate-gateway` preflight support.
- Add native `HTTPRoute` `rule.retry` (`codes`, `attempts`, `backoff`) and bring Hyper proxy disk caching and request buffering/retries to Ingress and Gateway modes (`--cache-dir`, `--upload-temp-dir`, Helm `storage.*`, `RoutePolicy`, and `rgnix.io/proxy-*` annotations).
- Add a standard **Envoy RateLimitService (`envoy.service.ratelimit.v3.RateLimitService/ShouldRateLimit`)** gRPC HTTP/2 client (`rgnix_external_rate_limit`, `RoutePolicy.spec.rateLimit.external`, `rgnix.io/external-rate-limit`) with `open`/`closed`/`local` failure fallback, OTLP tracing, and offline simulation fixtures.
- Extend `rgnix_v1` with `str.regex_match`, `str.regex_replace`, `str.ends_with`, `str.trim`, `str.int_to_str`, and `str.read`; add `rgnix test`, `rgnix fmt`, `rgnix lsp`, a VS Code extension (`editors/vscode-rgl/`), and an official `#![no_std]` Rust Wasm SDK (`sdk/rust/rgnix-sdk/`).
- Upgrade Helm chart to `0.6.0` with first-class `hyper.*` and `storage.*` values (retaining `experimentalHyper` as a deprecated alias), rewrite bilingual READMEs around the core Gateway positioning, and archive historical validation reports (retained in git history at `v1.0.0`).

### Included from Hyper-only mainline work

- Use Hyper and OpenSSL for the native TCP data plane. Linux release packages and the container image enable HTTP/3 and jemalloc.
- Apply default route and namespace rate limits per process. Remove Redis coordination and reject its legacy configuration.
- Isolate Ingress rollout writes from endpoint and route reconciliation. Background rollout updates compare the watch stage with the published stage and use the same stage for sample lookup.
- Retry a rejected Ingress or Gateway publication without restarting. The replica withdraws readiness and rejects new requests until it can apply a valid snapshot. Invalid Ingress rollout policies are reported on the affected route.
- Retain published Gateway addresses on temporary Service read failures. Bound concurrent status updates, stop queued updates after Lease loss, and skip unchanged checkpoint notifications while keeping periodic retries.
- Index Kubernetes Services and EndpointSlices by namespace and name. Index TLS certificate claims by listener and match the same certificate on TCP and HTTP/3, including when an SNI name is configured more than once.
- Add a documentation index and the v0.6.0 validation scope.

- Remove the Pingora engine and dependencies. Hyper is always built, including with `--no-default-features`; management/admission HTTP, background tasks and streaming compression now use native Hyper/Tokio and direct codec dependencies. Remove the legacy `--experimental-hyper` selector. Existing released artifacts are unchanged.
- Reuse admission TLS contexts while retaining per-connection certificates and disabling resumption; share the existing TLS error-queue isolation. Skip empty compression frames and finish known terminal frames without an extra flush/poll, preserving trailers and full gzip/Brotli streams.

- Add Hyper NGINX-file request memory/disk buffering and bounded, method-aware upstream retries. Preserve client byte accounting, trailers, cancellation, endpoint budgets and Gateway deadlines; resource-generated routes retain their streaming defaults. See [request policies](docs/proxy-request.md).

- Release expired cache readers before refresh-lock waits, retire conflicting representations when Vary fields change, and coalesce cache-fill writes in a bounded 64 KiB buffer.

- Reuse parsed proxy-cache response headers, send eligible Linux HTTP/1 cache hits through the existing sendfile path, and batch disk response buffering into up to 64 KiB writes while retaining file-reader and timeout guards.
- Release the cache directory lock when its owning zone is dropped, including when a concurrent subprocess briefly inherits the lock descriptor.

- Add Hyper proxy response disk caching with Vary isolation, atomic complete-response publication, shared fill budgets, cache locks, expiry and explicit stale fallback. Add bounded response memory/disk buffering with NGINX-style directives and X-Accel-Buffering overrides; see the [supported subset](docs/proxy-cache.md). Kubernetes routes keep streaming by default. Explicit controller buffering uses memory unless a cache volume is configured for response spools.

- Preserve generated 504 responses with a bounded error-delivery budget after Gateway operation deadlines expire; keep writable HTTP/2 sibling streams independent.
- Apply original Gateway deadlines to HTTP/3 informational headers, and propagate CONNECT/WebSocket cancellation to blocked QUIC bridge writes so expired buffered data cannot resume.
  (Covered by the 2026-10-25 deadline-boundary socket regressions.)

- Retain Gateway absolute deadlines through the final TCP/TLS flush; abort stalled connections, discard queued socket output and release pending request/backend permits on expiry.
- Enforce the earlier Gateway request/backend deadline across ordinary HTTP/3 response delivery, including blocked QUIC writes; reset failed streams and preserve sibling streams.
  (Covered by the 2026-10-25 response-delivery validation suite.)

- Enforce Gateway absolute deadlines while HTTP/2 responses wait for downstream flow-control capacity, resetting only the expired stream and recording its timeout.
- Bound authenticated simulation uploads by a 5-second total body deadline so slow uploads release the shared simulation slots; retain the 1 MiB limit and two-request concurrency cap.

- Reject conflicting absolute-form or HTTP/2/3 authority and Host values before routing, preventing Gateway forwarding from selecting a different upstream virtual host.
- Preserve Gateway absolute request/backend deadlines after Hyper WebSocket upgrades; active traffic cannot renew them, and expiry releases tunnel resources.
- Replace per-request rollout window scans and p95 sorting with incremental counts while preserving nearest-rank thresholds, expiry, capacity eviction and stage resets.

- Assign distinct native metric producer slots across listeners, reclaim runtime-thread slots, use snapshot route positions without a request-time hash lookup and share final-header timestamps. Cache repeated HTTP/1 header names within a bounded connection cache.

- Construct ordinary Hyper upstream connection URIs only on pool misses and bypass percent decoding for literal paths. Matched user instructions fall a further 2.34% / 2.32% for 1 KiB / 16 KiB against the preceding optimized candidate. Throughput and P99 were not requalified.
- Drive eligible ordinary HTTP/1 upstream exchanges inline with Hyper's existing codec and bounded worker pools; reduce common Host/header setup and empty-body allocations. Matched single-worker instructions fall 9.13% for 1 KiB and 10.68% for 16 KiB against main `3a44af7`.
- Replace the nonwaiting process request semaphore with an exact atomic budget, and shard hot cumulative request metrics while preserving public labels, histogram observations and synchronous scrape aggregation.
- Batch Hyper pool-key hashing and defer unused HTTP/3 metadata on ordinary HTTP requests. Matched user-space instructions fall 3.855%; throughput and P99 improvements remain unqualified.
- Reuse HTTP/1 request-header timers on keepalive connections while resetting a fresh absolute deadline for every new request head.
- Prioritize I/O and timer event checks on single-thread native reactors (recording the observed P99 reduction and throughput tradeoff).
- Add a single-worker Cachegrind instruction harness with matched startup controls, per-function deltas and repeated A/A calibration.
- Reuse the selected immutable prepared-route index through plain HTTP/1 forwarding and completion, removing three repeated map lookups without extra request-time Arc clones.
- Add opt-in `--hyper-wakeup-probe` reactor/reference-thread wakeup histograms; the default heartbeat period remains 250 ms.
- Remove the Redis coordinator, shared rate-limit CLI/Helm configuration, coordinator metrics and dependency. Route and namespace rates now use per-process token buckets; replicas have independent quotas. See [migration requirements](docs/shared-rate-limits.md).
- Cache fixed single-endpoint selection state while preserving health checks, passive cooldowns and backend concurrency admission.
- Record matched-build performance comparisons (CPU and throughput calibration failed; no stable end-to-end gain is claimed).

## 0.5.0 — 2026-09-28 · Preview

HTTP data-plane changes and reproducible performance diagnostics. See [v0.5.0 release notes](https://github.com/SamuelSupe/rgnix/blob/v0.5.0/docs/releases/v0.5.0.md) for Wasm compatibility, upgrade requirements and the unresolved performance qualification.

- Index Gateway listener/host/path matching and reuse the completed request match; cache backend selection data, weighted hash inputs and health-check clients while preserving eligibility and admission budgets.
- Reduce repeated request-header construction, metric lookup and RGL host state; compile new string literals into immutable constants and release request-only instances after their hook.
- Keep admitted connection tasks on their worker, bound blocking pools and add configurable idle upstream capacity with the existing 128-per-worker default.
- Add guarded Linux sendfile for eligible static responses, preserving buffered paths for TLS, HTTP/2 and transformations.
- Update vendored HTTP/1 session dispatch, bounded idle transport pooling, borrowed task queues with cooperative scheduling, and lazy timeout checks. Preserve body inspection replay while avoiding unused single-attempt retry buffers.
- Add the benchmark harness, all nine optimization records, NGINX/OpenResty comparisons and the Pingora audit. Small gains remain unqualified where A/A variation or tail latency failed; proposed parser/body/vectored-write changes are not implemented in this version.

## 0.4.0 — 2026-09-26 · Preview

Optional RGL XDP packet policies, Gateway publication controls and resilient lifecycle handling. See the [v0.4.0 release notes](https://github.com/SamuelSupe/rgnix/blob/v0.4.0/docs/releases/v0.4.0.md) for installation, upgrade requirements and validation boundaries.

- Restrict admission calls by IngressClass/Gateway ownership, hot-reload validated admission certificates, and support overlapping CA rotation and cert-manager CA injection.
- Aggregate stage-qualified candidate samples across controller replicas before advancing a rollout; missing/stale observations pause progress.
- Move Kubernetes plugin compilation into a bounded queue with per-namespace limits and administrator compile-rate budgets, leaving endpoint and certificate withdrawals independent of JIT work; wake reconciliation after compilation and wait for accepted plugin recovery before initial readiness.
- Add configurable shutdown budgets, a preStop drain marker, readiness withdrawal and HTTP/1.1 Connection close before termination; keep active asynchronous requests alive within the shutdown deadline. Extend Gateway checks with persistent connections, follower-only rollout samples, admission outages, certificate rotation and gRPC stream completion during Pod termination.

- Add HTTPRoute RequestMirror with percent/fraction sampling, ReferenceGrant/BackendTLS validation and bounded complete-body forwarding; add absolute request/backendRequest deadlines that also stop trickling streams without request replay.
- Add Gateway/HTTPRoute/GRPCRoute isolated candidate preflight and TLS admission, including strict candidate-plugin validation, namespace authorization and protected rollout state.
- Add staged admission registration so Gateway installation can start its TLS validator before registering the fail-closed webhook.
- Add opt-in Ingress/Gateway replica publication reports, fixed-label metrics/alerts, authenticated `/v1/fleet` and `rgnix wait` expected-digest/minimum-replica gates.
- Add opt-in revision-aware hard spreading across multiple nodes; scope business/admission Services and PDBs to HTTP controller Pods so same-release XDP agents cannot pollute discovery or availability counts.
- Extend release acceptance with three-node kind configuration, configurable route scale, mixed HTTP/TLS/RGL/body/OTLP load, publication during in-flight requests and Pod replacement. See the [production gate](docs/production-readiness.md); full Gateway conformance is not claimed.

- Pool Wasmtime resources within the runtime plugin budget while keeping fresh request instances; short-circuit XDP scope scans and avoid clock reads for non-expiring address sets. Add native wrk, paired binary and verified kernel benchmarks.
- Fix standalone boolean XDP predicates rejected by Clang; make the product health-metrics regression wait for the named pool's probe convergence.
- Add XDP ABI 2: scoped observation/enforcement, named per-source/subnet/port token buckets and byte budgets, independent global ceilings, bounded LRU state, expiring LPM address sets and stable rule counters.
- Add sampled OTLP packet events using the existing bounded exporter; automatic content-based configuration/object watch, desired/applied status, readiness convergence, integrity checks and durable 20-revision rollback.
- Add opt-in persistent link/program/map ownership and restart takeover, explicit safe detach, shared host locks, PCAP explanation, source diagnostics, `xdp doctor/status`, immutable libxdp dispatcher artifacts and an optional Helm DaemonSet.
- Add isolated functional, dispatcher interoperability and real HTTP/UDP-load benchmark gates. Hardware NIC and multi-node performance qualification remain separate from virtual-interface evidence.

- Add administrator-owned `on_xdp()` RGL packet policies compiled through Clang to real eBPF: IPv4/IPv6 CIDRs, TCP/UDP ports, SYN checks, bounded parsing and atomic packet-rate budgets.
- Add `rgnix xdp compile/check/run/test`, exclusive native/generic BPF-link attachment, atomic SIGHUP replacement with last-good retention, automatic detach, health endpoints and Prometheus counters.
- Provide an isolated Linux kernel/veth regression gate, a separate node DaemonSet example, and explicit packet-language, privilege, CNI coexistence and lifecycle boundaries.

## 0.3.0 — 2026-09-25 · Preview

Gateway API, shared request-rate quotas, durable recovery and business-metric rollback. This preview adds native Linux amd64/arm64 release archives, a versioned GHCR image and an OCI Helm chart. See the [v0.3.0 release notes](https://github.com/SamuelSupe/rgnix/blob/v0.3.0/docs/releases/v0.3.0.md) for installation, upgrade boundaries and validation.

### Gateway and governance

- Persist Gateway last-good plugins in controller-namespace checkpoints, binding Gateway/Route/ConfigMap UIDs and preserving live revocation checks; remove checkpoints for deleted or recreated sources.
- Apply JWT, external auth, rate limits, mirrors and staged rollout controls to Gateway routes; support BackendTLSPolicy trust/hostname validation with connection-pool isolation. Failed authentication policy dependencies cannot fall through to a public route.
- Add optional Redis-coordinated route and namespace request rates, bounded admission queries, explicit closed/open/local failure modes, hot Secret configuration and metrics.
- Add sustained external business-metric rollback with configurable treatment of unavailable providers, durable rollback annotations and replica/restart recovery.

- Add a pre-provisioned Gateway API mode with HTTPRoute/GRPCRoute matching, Service weights, request/response header modifiers, redirects/rewrites, ReferenceGrant enforcement, namespace attachment rules and live TLS/EndpointSlice updates. Conformance certification and infrastructure provisioning are not claimed.
- Add conservative NGINX assessment/candidate generation, Ingress-to-Gateway conversion and offline request-sample comparison commands.
### Observability

- Add upstream phase latency and connection reuse, request-body traffic and inspection, backend and tenant budget usage, controller watch/Lease state, rollout gates and Linux CPU/RSS/FD metrics with bounded labels.
- Add a dedicated Helm metrics Service, optional ServiceMonitor and Prometheus alert examples.
- Validate and propagate W3C traceparent/tracestate, create distinct backend/auth/mirror child spans, and correlate local and OTLP access logs with the server span.

### Distribution

- Add native amd64/arm64 release gates, Kubernetes Gateway regression checks, GHCR multi-platform images, SBOM/provenance, keyless image signatures, OCI charts and attested release archives.
- Keep version metadata, chart image defaults, release notes and checksums aligned; retain earlier release assets unchanged.

## 0.2.0 — 2026-09-25 · Preview

Request-body routing, observability, traffic policies, multi-tenant governance and staged releases. The release includes a Linux arm64 binary archive, a Helm chart and SHA-256 checksums. No public registry image is included.

### Tenant and release governance

- Enforce rollout fallback even when RGL explicitly chooses another backend.
- Add administrator domain grants and cross-namespace hostname ownership, with namespace-scoped watches and Helm RBAC.
- Add named management identities and namespace permissions; atomically reload credentials, tenant policy and metric providers.
- Add staged rollout weights, stable cohorts, pause/resume/approval, persisted progress and external JSON metric gates.
- Add candidate configuration diffs, Ingress preflight and an optional TLS admission webhook sharing runtime validation.
- Show final outbound plans in isolated simulations; validate business certificate names and validity, export expiry metrics and support Ingress HTTPS redirects.

### Platform policies and change management

- Fix HTTPS health-probe TLS profiles, gRPC error metrics/spans, external-auth failover, and admission ordering.
- Add upstream mTLS and local JSON access logs with configurable query redaction and field selection.
- Add administrator namespace quotas, isolated admission/plugin/auth/mirror budgets and limiter tables.
- Add Ingress Service weights, bounded asynchronous mirrors and durable metric-triggered rollback shared through Kubernetes watches.
- Add read/write management roles, JSON audit, authentication/rate-limit simulation and persistent standalone configuration history with archived dependencies.
- Preserve source diagnostics when validating archived configuration. Keep business request retries disabled.


### Routing, transport and observability

- Per-Ingress body/timeouts/keepalive/logging, authentication, compression and traffic policies, including durable recovery without a custom plugin and live dependency revocation.
- Trusted real-IP chains, PROXY v1/v2, CIDR ACLs, route/key rate and concurrency limits, and backend request budgets.
- HTTP/2 and h2c upstreams, gRPC duplex streaming/trailers, verified Ingress HTTPS/private CA and CA-isolated connection pools.
- Active HTTP health checks, least connections, stable weighted hashing, managed affinity cookies and DNS TTL refresh.
- JWT/JWKS verification and remote key rotation, external authorization with vetted identity headers, and SNI client certificate policies revalidated after CA rotation.
- Typed JSON, query, cookie, stable hash and verified claim RGL helpers; static alias/SPA fallback and negotiated streaming gzip/Brotli.
- Authenticated runtime diagnostics, effective configuration, route explanation, offline simulation, file snapshot history/rollback, bounded route/backend metrics and OTLP server/client traces with log correlation.
- Local access/error log rotation by size or UTC interval, retained gzip archives, live policy reload, USR1 reopen for external logrotate, bounded background writing and filesystem/drop metrics.
- OTLP/HTTP protobuf access-log export for standalone and Ingress, with authentication headers, resource attributes, verified HTTPS/custom CA, bounded batching/retries, drop metrics and shutdown flushing.
- Opt-in request body routing: bounded full-body inspection, prefix inspection, raw byte search and JSON Pointer string lookup. The full original body is still forwarded once.
- Configurable total inspection timeout, resource budgets, HTTP/2 and `100-continue` support; streaming remains the default.
- Ingress body-policy annotations are checkpointed and published with their plugin; invalid changes retain the accepted combination while endpoint and resource withdrawals continue.
- Additive bounded replay-buffer API in the vendored Pingora core 0.9.0; see [patch provenance](vendor/README.md).

## 0.1.0 — 2026-09-25 · Preview

First public preview of rgnix, a programmable Rust HTTP server and Kubernetes Ingress controller.

### Included

- Pingora/OpenSSL HTTP and HTTPS proxying, client HTTP/2, WebSocket, SSE, streaming bodies and static files.
- An explicit NGINX HTTP configuration subset with diagnostics for unsupported directives.
- RGL compilation to portable Wasm and Wasmtime/Cranelift machine code at load time, request/response hooks and bounded per-request instances.
- Atomic file reloads, SNI certificate updates, health/readiness endpoints, metrics and graceful termination.
- Standard Ingress reconciliation, EndpointSlice discovery, ConfigMap plugins, TLS Secrets, durable accepted configuration and Lease-based status reporting.
- A two-replica Helm chart and Linux amd64/arm64 image build configuration.

### Latest corrections

- Script-selected HTTPS upstream aliases retain TLS and certificate validation; mixed-protocol aliases are rejected when plugins are present.
- A request hook cannot issue multiple routing decisions and accidentally select a different same-kind action.
- Ingress status operations have independent timeouts and bounded concurrency; long batches renew their Lease.
- Automatic trailing-slash redirects use the matching location's settings.
- Date-based If-Range requires exact Last-Modified equality.
- `$host` falls back to the selected server's primary name when the request has no authority.

### Validation and artifacts

The Linux arm64 binary is the verified qa14 artifact: 5 Rust tests, 59 HTTP checks, 46 NGINX 1.28.0 comparisons, 39 mock API recovery scenarios, and 41 real Kubernetes lifecycle checks passed. A two-replica rolling upgrade completed 300 successful requests.

Release downloads include a Linux arm64 archive, its runtime requirements, examples, and SHA-256 checksums. No amd64 runtime acceptance, multi-node/cloud load-balancer validation, or long-duration production load test is claimed. No public container image is published with this preview.

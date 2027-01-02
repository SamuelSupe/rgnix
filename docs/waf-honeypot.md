# Built-in Fast-Path WAF & Active Honeypot

**rgnix v2.1.0** embeds a **zero-external-dependency Fast-Path OWASP WAF and Active Honeypot defense engine** directly inside the Hyper data plane. Clean production traffic clears the NEON/SIMD prefilter in **~60 ns/op with zero heap allocations**, while probes, scanners, and exploit attempts are progressively escalated through **Forensic Mirroring (L1) -> Active Honeypot / Synthetic Decoy / Async Tarpit (L2) -> Block + Optional L7-to-XDP Kernel Ban (L3)**.

---

## Architecture & defense lifecycle

1. **Zero-allocation SIMD clean-traffic prefilter:** On aarch64 (NEON) and x86-64, clean requests without suspicious bytes, digrams, or scanner User-Agents bypass full normalization, regexes, and lexers entirely (~59–61 ns/op for clean API `GET`, ~131 ns/op for 512 B JSON `POST`). Any field exceeding `8 KiB` automatically falls back to overlapping 8 KiB / 512 B sliding-window inspection (bounded by a 768 KiB total budget), and non-`identity` `Content-Encoding` (`gzip`/`deflate`/`br`/`zstd`) runs bounded decompression with 32× bomb-ratio protection (`WAF-PROTO-001`) so padding or compressed bodies cannot bypass detection.
2. **Bounded linear-time anti-evasion normalizer & OWASP Top 10 engine:** Runs 2-pass bounded percent decoding, HTML entity decoding (named + typography + numeric + zero-padded), null-byte stripping, SQL inline-comment folding (including arbitrary non-empty `/*...*/` splits), stack-only SQLi lexical fingerprinting (stacked `;` detection tightened to real SQL statement starters), zero-allocation XSS scanning (including backtick/vertical-tab separators and `data:text/javascript`), and 8 linear-time OWASP rulesets (`sqli`, `xss`, `path-traversal`, `rce`, `ssrf` including IPv6 AWS IMDS `fd00:ec2::254`, `java-rce`, `xxe-ssti`, `scanner`), plus custom rule targets (`path`, `query`, `header`, `header:<name>`, `cookie:<name>`, `form:<name>`, `body`), JSON key/depth (`PL2`), `multipart/form-data` text fields & dangerous upload filenames (`WAF-UPLOAD-001`), form-urlencoded keys, and gRPC binary body skipping.
3. **Active deception, AI-agent containment & cache/tunnel isolation:** 7 built-in stealth decoy packs (`cloud-creds`, `k8s-secrets`, `git-devops`, `cms-admin`, `api-swagger`, `ai-mcp`, `graphql-introspect`), zero-state deterministic **Persona rendering** (`deception.persona` with cloud-neutral/`aws`/`gcp`/`azure` flavors, public-suffix domain extraction, `customVars`, custom MCP/GraphQL schemas, and per-policy `watermarkPrefix`), stateless HMAC-SHA256 **body-embedded watermarked credentials** (`{{canary_token}}`, minting distinct tokens per occurrence) catching cookieless cross-IP credential replay across headers (including `Authorization: Basic` base64), percent-decoded queries, and bodies, neutral **canary cookie tripwires** (`sid_ctx=cnry_<ts>_<nonce>_<mac>`), bounded entry-hop latency parity (`deception.timing`), stateless HMAC-signed **paginated labyrinth** (`deception.labyrinth` with progressive `tarpitStartPage` and customizable `itemTemplate`/`itemsField`), `422` near-miss validation gates (`near_miss_gate`), bounded in-gateway **Shadow Writes** (`deception.shadowWrites` absorbing nested JSON mutations from trapped actors with per-actor `GET` read-back and custom `responseTemplate`), browser-inert `Link` **response breadcrumbs** (`deception.responseBreadcrumbs`, path-gated so non-matching paths stay on the zero-copy fast path), independent-budget async **tarpits** (`TarpitBudget`), and transparent **honeypot backend diversion**. Trapped or absorbed deception traffic **never** reads, populates, or invalidates the shared production HTTP cache, **never** opens raw `CONNECT`/`WebSocket` tunnels, and **never** contaminates canary rollout error budgets (`ctx.defense_exempt`).
4. **Dual-scope TTL taint table, behavioral escalation, KYA bypass & UDP gossip:** Bounded 64-shard TTL taint table with lock-free atomic filters (`gateway`-shared by default, optional `route`-isolated with Gateway inheritance), NAT-friendly composite keys (`ip`, `ip_ua`, `ip_header`, `cookie`) with dedicated missing-header sentinel isolation (`DISC_MISSING_HEADER`) and single-actor discriminator untainting + `noXdpBanCidrs`, multi-class cross-ruleset trap escalation (`taint.multiClassTrapThreshold`), response-phase taint feedback (404 scans, 401/403 auth brute-force, and 400/422 validation exploration via `validationErrorThreshold`), Host/audience-bound cryptographic **KYA (`X-KYA-*`)** authorization bypass (supporting Kubernetes `secretRef` + `ReferenceGrant`, `allowedHosts`, multi-scope tokens, and fail-closed body SHA-256 verification) + `scannerAllowlist`, and authenticated HMAC-SHA256 UDP gossip (`RGT2`/`RGT3`, `--defense-gossip-bind`, `--defense-gossip-secret-file`) with lossless IPv6 prefix wire framing and per-source/global flood rate-limiting.
5. **Independent `SecurityPolicy` CRD & SecOps guardrails:** Owned by platform security teams separately from developer `HTTPRoute`/`RoutePolicy` resources (`rgnix.io/v1beta1`, kind `SecurityPolicy`). Gateway baselines with `locked: true` enforce strict non-weakening merges across mode, rulesets, thresholds, exclusions, taint TTL/key mode, forensics, and honeypot targets. Under `locked: true`, enabling `taint.xdpBan.enabled: true` forbids child routes from switching to `taint.scope: route`, and permitted route taint isolation on a Gateway-scoped baseline enforces `inheritGatewayTaint: true`.

---

## Independent `SecurityPolicy` CRD (`rgnix.io/v1beta1`)

Install the `SecurityPolicy` CRD alongside Gateway API v1.6.1 and `RoutePolicy`:

```sh
kubectl apply --server-side -f charts/rgnix/crds/rgnix.io_securitypolicies.yaml
```

At startup the Gateway retries transient discovery errors and timeouts before becoming ready. HTTP 403 or 404 disables the optional SecurityPolicy watch for that run. Preflight and reconciliation use the same Service and port resolution for honeypot and mirror references. An unresolved reference rejects the policy, and affected routes refuse traffic until the reference is fixed.

Rules with the same effective policy share compiled matchers and response templates within a snapshot. Each rule keeps its own backend bindings and forensic event limit.

A locked Gateway baseline with built-in decoy packs, NAT-safe composite taint keys, response-phase feedback, canary virtual patching, and an isolated cross-namespace honeypot Service (authorized via `ReferenceGrant`):

```yaml
apiVersion: rgnix.io/v1beta1
kind: SecurityPolicy
metadata:
  name: gateway-defense-baseline
  namespace: edge
spec:
  targetRefs:
    - group: gateway.networking.k8s.io
      kind: Gateway
      name: edge-gw
  mode: enforce
  locked: true
  allowRouteExclusions: true
  allowRouteTaintIsolation: false # Locked xdpBan.enabled: true disallows child taint.scope: route
  taint:
    enabled: true
    scope: gateway
    keyMode: ip_ua
    ttl: 30m
    trapScore: 10
    banScore: 25
    noXdpBanCidrs: ["100.64.0.0/10"]
    responseFeedback:
      enabled: true
      windowSecs: 60
      notFoundThreshold: 20
      authFailThreshold: 10
      taintPoints: 10
    xdpBan:
      enabled: true
      ttl: 1h
  waf:
    paranoiaLevel: 1
    rulesets: [sqli, xss, path-traversal, rce, ssrf, java-rce, xxe-ssti, scanner]
    rulesetModes:
      scanner: observe
    thresholds:
      forensicMirror: 5
      honeypot: 10
      block: 20
    bodyInspect:
      mode: prefix
      maxBytes: 65536
      skipContentTypes: [image/, video/, audio/, application/octet-stream, application/grpc]
    customRules:
      - id: cve-2026-virtual-patch
        targets: [path, query, body]
        pattern: "evil_zero_day_gadget"
        score: 25
        severity: critical
        action: block
        mode: observe
        samplePercent: 25
        expiresAt: "2027-01-15T00:00:00Z"
  deception:
    honeypotBackendRef:
      name: web-honeypot
      namespace: sec-honeypot
      port: 8080
    onHoneypotUnavailable: block
    decoyPacks: [cloud-creds, k8s-secrets, git-devops, cms-admin, api-swagger]
    tarpit:
      enabled: true
      delayMs: 1500
      jitterMs: 1000
      dripIntervalMs: 250
      maxDurationMs: 12000
      maxPerIp: 4
  forensic:
    otlpEnabled: true
    maxEventsPerSecond: 100
    maxBodyPreviewBytes: 2048 # Opt-in (default: 0); redacted unless captureCredentials: true
    captureHeaders: true
```

See the complete runnable manifest including Gateway baseline, Route override, `ReferenceGrant`, and least-privilege SecOps RBAC in [`examples/security-policy-waf-honeypot.yaml`](../examples/security-policy-waf-honeypot.yaml).

### Non-weakenable platform authentication, upstream TLS & mirror baselines (`v2.3.0+`)

A Gateway-targeted `SecurityPolicy` can also enforce two platform-owned, non-weakenable baselines across every attached `HTTPRoute` / `GRPCRoute` (route-level `SecurityPolicy` resources attempting to declare either field are rejected as `Invalid`):

- **`spec.accessBaseline`**:
  - `requireAuth` (`none` | `jwt` | `externalAuth` | `any`): fails closed (`PolicyLocked`) on any tenant route missing the required authentication layer.
  - `defaultJwt` / `defaultExternalAuth`: inherited automatically by routes that omit explicit auth annotations/policies (cross-namespace Secret/Service references require `ReferenceGrant`).
  - `trustedJwtIssuers`: rejects routes attempting to swap in an untrusted JWT issuer (`PolicyLocked`).
  - `requireUpstreamTls`, `requireUpstreamMtls`, `requireUpstreamPqc`: enforces encrypted upstream TLS (via `BackendTLSPolicy`, `RoutePolicy`, or annotations), client mTLS identity, and hybrid PQC (`sslPqc=required`) across all resolved backends (`PolicyLocked` on violation).
  - `approvedExceptions`: auditable, per-route (`namespace`, `routeKind`, `routeName`), reason-backed exceptions with optional RFC3339 `expiresAt` TTLs. Expired exceptions automatically fail closed (`PolicyLocked`). Status reports `accessBaselineEnforced`, `activeExceptions`, and `expiredExceptions`.
  - **Deletion guard**: Annotate the `Gateway` with `rgnix.io/require-security-policy: "true"` so accidental deletion or invalidation of the Gateway-level `SecurityPolicy` fails closed (`PolicyLocked`) rather than silently dropping baseline protection.
- **`spec.mirrorBaseline`**:
  - Enforces destination allowlists (`allowedTargetNamespaces`, `allowedTargetServices`), mandatory credential stripping (`mandatoryStripHeaders`, overriding tenant `allowHeaders`), query/JSON-pointer redaction (`redactQueryKeys`, fail-closed `redactJsonPointers`), `omitBody`, `requireHeaderAllowlist`, `requireReplacementIdentity`, and `X-Rgnix-Mirror-Classification` across **all** shadow paths including standard Gateway API `RequestMirror` (`enforceOnGatewayApiMirrors: true` by default). Status reports `mirrorBaselineEnforced`.

### Multi-replica UDP taint gossip

Enable authenticated UDP gossip so a taint, decoy tripwire, or emergency untaint on one Gateway Pod converges across all sibling replicas in milliseconds:

```sh
rgnix gateway --gateway edge/edge-gw \
  --publish-service edge/edge-gw \
  --defense-gossip-bind 0.0.0.0:9443 \
  --defense-gossip-secret-file /etc/rgnix/gossip.key \
  --ebpf-ban-socket /run/rgnix-xdp-bans/ban.sock
```

- Uses domain-separated HMAC-SHA256 subkeys derived from the 32–4096 B shared secret (separate subkeys for UDP gossip vs. stateless canary cookies) with a ±60 s replay window.
- Automatically discovers sibling Pods via Kubernetes `EndpointSlice` / `Endpoints` (and filters its own `POD_IP`), plus supports static `--defense-gossip-peers` in standalone deployments.
- Protects CPU against malformed UDP floods via per-source (200 invalid/s) and global (2,000 invalid/s, known peers exempt) rate limiters.

---

## Standalone NGINX-style configuration

Attach standalone JSON or YAML defense policies at `http`, `server`, or `location` scope; all parent and child policy files are automatically watched for hot reload:

```nginx
http {
    upstream app { server 127.0.0.1:8081; }
    upstream hp  { server 127.0.0.1:8082; }

    server {
        listen 8080;
        rgnix_defense_policy defense-gateway.json;

        location / {
            rgnix_defense_policy defense-route.json;
            proxy_pass http://app;
        }

        location /healthz {
            rgnix_defense_mode observe;
            return 200 "ok\n";
        }
    }
}
```

Relative paths resolve from the main configuration file's directory. The configuration digest includes the policy bytes. With `--history-dir`, restart and rollback use the archived policy even if the original file has changed or is missing. Later edits to the original file trigger a reload. Send SIGHUP to load current files immediately. Older revisions that lack archived policy bytes still depend on the original files.

---

## RGL `sec.*` builtins (WAF-aware scripting)

RGL scripts (`route.rgl`) can inspect the L1 defense verdict without re-running detection:

- `sec.score()` — effective request + taint score (`i64`)
- `sec.trapped()` — whether the source is currently trapped (`bool`)
- `sec.has_tag("sqli")` — check whether a specific rule/evasion tag fired (`sqli`, `xss`, `rce`, `decoy`, `canary`, `canary_replay`, `labyrinth`, `shadow_write`, `mcp_trap`, `graphql_trap`, `near_miss`, `kya_verified`, `multi_class`, `upload`, `trapped`, etc.)
- `sec.action()` — effective action string (`allow`, `observe`, `forensic_mirror`, `decoy`, `tarpit`, `honeypot`, `block`)
- `route.reply_with(status, content_type, body)` — emit custom synthetic deception responses directly from RGL

---

## CLI, MCP Server & SecOps AI Agent Plugin

rgnix provides a unified CLI (`rgnix defense`) and zero-dependency stdio MCP server (`rgnix mcp`) for SecOps automation and AI Agents:

### CLI commands

```sh
# Offline / multi-document verification gate (schema, ReDoS bounds, locked merge, ReferenceGrant, corpora, optional cutoff check)
rgnix defense verify -f examples/security-policy-waf-honeypot.yaml \
  --corpus benign.json --attacks attacks.json --verify-cutoff

# Terrain-first collision-free AI deception policy scaffold from HTTPRoute/GRPCRoute or OpenAPI
rgnix defense scaffold --manifest gateway.yaml --target-kind Gateway --target-name edge-gw --namespace edge -o policy.yaml

# Audit AI-agent loop coverage, decoy stealth tells, and real-route path collisions
rgnix defense audit-coverage -f policy.yaml --manifest gateway.yaml --min-percent 80

# Export high-confidence trapped/banned attacker intel (json|txt|stix|cloudflare|aws-waf|crowdsec|xdp-cidr)
rgnix defense export-intel --admin-url http://127.0.0.1:9090 --token-file token --format stix --min-level trapped

# Sign Host/audience-bound X-KYA-* headers for authorized internal AI agents and CI jobs
rgnix defense kya-sign --key-id ci-bot --secret-file kya.key --principal deploy-agent --scope read:api --method GET --host api.example.com --path /api/v1/items

# Inspect local file or live K8s SecurityPolicy
rgnix defense inspect --k8s-namespace edge --policy gateway-defense-baseline

# Apply or incrementally patch (dry-run + CAS + downgrade guard + audit reason)
rgnix defense apply --k8s-namespace edge --policy api-defense \
  -f candidate.yaml --expected-sha256 "$PREV_SHA" --reason "deploy-cve-canary" --dry-run
rgnix defense patch --k8s-namespace edge --policy api-defense \
  --ops patch.json --expected-sha256 "$PREV_SHA" --reason "add-minimal-exclusion"

# Wait for multi-replica convergence via SecurityPolicy.status
rgnix defense wait --k8s-namespace edge --policy api-defense \
  --expected-sha256 "$NEW_SHA" --replicas 2

# Live forensic event ring, top tainted sources, and emergency untaint + XDP unban
rgnix defense events --admin-url http://127.0.0.1:9090 --token-file token --limit 50
rgnix defense taint list --admin-url http://127.0.0.1:9090 --token-file token --limit 50
rgnix defense taint clear --admin-url http://127.0.0.1:9090 --token-file token --ip 198.51.100.42
```

`status.observedDeclaredDigest` identifies the defense settings submitted by the CLI. `status.observedDefenseDigest` identifies the effective settings after the controller resolves namespaces and ConfigMap bodies and merges the Gateway baseline. Both commands check the current generation. `defense apply --wait` verifies the declared digest. `defense wait` accepts either digest. With older CRDs, the CLI can recover the declared digest from the live spec once the controller acknowledges that generation.

Without `--report-replicas`, the Gateway can confirm only its own publication. For `--replicas 2` or higher, enable `--report-replicas` on the Gateway replicas. The controller counts recent ready reports with matching configuration digests, once per Pod UID.

### MCP tools & `rgnix-waf-defense` Agent Plugin

`rgnix mcp` exposes 8 read-only tools by default and 4 write tools only when explicitly opt-in (`--enable-defense-write`). As of `v2.2.1`, Admin API tools fail closed unless pinned on the server via `--admin-url` (`RGNIX_MCP_ADMIN_URL`), `--admin-token-file` (`RGNIX_MCP_ADMIN_TOKEN_FILE`), and optional `--admin-ca-file` (`RGNIX_MCP_ADMIN_CA_FILE`), and local file reads require symlink-safe containment under `--read-root` (`RGNIX_MCP_READ_ROOT`) or an exact match in `--allowed-defense-files` (inline YAML/JSON payloads always work). `rgnix_defense_rollback` with `emergency_observe: true` requires `--allow-downgrade`, and K8s write tools check namespace allowlists before reading live cluster objects:

| Tool | Access | Purpose |
| :--- | :--- | :--- |
| `rgnix_defense_inspect` | Read-only | Inspect K8s `SecurityPolicy` or standalone policy & effective digest |
| `rgnix_defense_verify` | Read-only | Run schema, linear-time regex, lock-merge, corpus zero-FP, optional `verify_cutoff` + auto `suggested_exclusions` |
| `rgnix_defense_wait` | Read-only | Wait for multi-replica convergence via `SecurityPolicy.status` |
| `rgnix_defense_taint_list` | Read-only | Inspect live top tainted/trapped/banned entries and gossip peer count |
| `rgnix_defense_events` | Read-only | Query recent redacted forensic events from the in-memory `ForensicRing` |
| `rgnix_defense_scaffold` | Read-only | Generate collision-free AI deception policy from `HTTPRoute`/OpenAPI terrain |
| `rgnix_defense_audit_coverage` | Read-only | Audit 6-class AI-agent loop coverage, stealth tell-words, and route collisions |
| `rgnix_defense_export_intel` | Read-only | Export high-confidence attacker indicators (STIX/Cloudflare/AWS WAF/CrowdSec/XDP CIDR) |
| `rgnix_defense_apply` | Write (`--enable-defense-write`) | Server-Side Apply / atomic file write with CAS, dry-run, and downgrade guard |
| `rgnix_defense_patch` | Write (`--enable-defense-write`) | Incremental typed patch ops (`upsert_rule`, `add_exclusion`, `set_ruleset_mode`, etc.) |
| `rgnix_defense_rollback` | Write (`--enable-defense-write`) | Roll back to previous verified revision (content-addressed + pinned `history_dir`) or `observe` |
| `rgnix_defense_taint_clear` | Write (`--enable-defense-write`) | Emergency untaint/unban IP across replicas + XDP (`DELETE /v1/bans`) + feedback reset |

Install the portable [`rgnix-waf-defense`](../.agents/plugins/rgnix-waf-defense/README.md) AI Agent plugin (bundled in release archive `rgnix-waf-defense-plugin.tar.gz`) for Antigravity, Claude Code, Cursor, and Codex CLI.

---

## Observability, alerts & Grafana dashboard

- **Prometheus metrics:** 10 low-cardinality `rgnix_defense_*` metrics documented in [Operational metrics](metrics.md) (evaluations, rule hits, eval latency histogram, taint entries, taint evictions, tarpit active/overflow, honeypot fallback, XDP bans, forensic dropped, gossip packets, response feedback).
- **Helm `PrometheusRule`:** Enable built-in WAF/honeypot, freshness, and gossip alerts (`RgnixDefenseBlockSpike`, `RgnixDefenseHoneypotFallbackActive`, `RgnixDefenseXdpBanStorm`, `RgnixDefenseGossipInvalidPackets`, `RgnixRateLimitGossipDegraded`, `RgnixFleetNotConverged`, `RgnixSecurityPolicyWatchStale`) with `--set metrics.defensePrometheusRule.enabled=true`.
- **Opt-in configuration freshness fail-closed (`spec.freshness`):** Set `freshness: { maxStaleSeconds: 60, onStale: failClosed }` on `SecurityPolicy` (locked monotonically on Gateway baselines) to reject matching traffic with HTTP `503` (`rgnix_stale_policy_rejections_total`) if the `SecurityPolicy` watch stays continuously unhealthy past `maxStaleSeconds`. See [Configuration publication](publication.md).
- **Grafana dashboard:** Import [`charts/rgnix/dashboards/defense-waf-honeypot.json`](../charts/rgnix/dashboards/defense-waf-honeypot.json) directly into Grafana.
- **Forensic OTLP logs & in-memory ring:** `forensic.maxBodyPreviewBytes` defaults to **`0` (opt-in)** so request bodies are not persisted unless explicitly enabled (`1..=8192`). Automatically redacts sensitive headers (`authorization`, `cookie`, `token`, `secret`, `api-key`, `password`, etc.), two-pass percent-decoded query parameter keys (`access_token`, `api_key`, `password`, `secret`, `jwt`), JSON/form/multipart/raw body previews, and sensitive rule-hit samples unless a decoy explicitly opts into `captureCredentials: true`.
- **XDP dynamic kernel ban & unban:** Pair with [XDP packet policies](xdp.md) via `--ebpf-ban-socket` (`RGNIX_EBPF_BAN_SOCKET`) to hand off `Gateway`-scoped L3 bans to eBPF XDP and immediately release them on `rgnix defense taint clear`.
- **Tunable limits & IPv6 prefix granularity:** Adjust the in-memory `ForensicRing` capacity (`--forensic-ring-capacity` / `RGNIX_FORENSIC_RING_CAPACITY`), IPv6 taint aggregation prefix (`RGNIX_DEFENSE_TAINT_IPV6_PREFIX`, `48..=128`, default `64`; set `128` for per-host IPv6 tainting), WAF extracted-field / custom-rule / exclusion / decompression-ratio ceilings (`RGNIX_WAF_MAX_*`), and canary cookie prefix/name (`RGNIX_DEFENSE_CANARY_PREFIX` / `RGNIX_DEFENSE_CANARY_COOKIE`) as needed.

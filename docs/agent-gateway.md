# Agent-Native Traffic Gateway for Kubernetes

> **The Agent-Native Kubernetes Gateway — Guardrailed Shadowing, Auto-Staining & Safe Delivery for Autonomous Code Evolution.**

**rgnix 2.0** evolves from a high-performance Rust Kubernetes Gateway into an **Agent-Native Traffic Gateway** built for closed-loop autonomous code evolution (**AutoLoop**).

Instead of duplicating observability storage or response-diff workers inside the proxy, **rgnix** keeps the data plane minimal and deterministic with clear separation of responsibilities:

| System | Responsibility |
| :--- | :--- |
| **rgnix (Traffic Gateway)** | Automatic full-traffic version staining (`X-Rgnix-*` + W3C `baggage`), guardrailed non-blocking multi-candidate shadow mirroring (`MirrorGuard` + platform `mirrorBaseline`), scriptless declarative `params.json` + sandboxed RGL/Wasm routing, hard capability/TTL guardrails, and 3-tool CLI / MCP verification gates |
| **Observability platform** | Collects metrics, logs, traces, and profiles. Filter by `rgnix.exp.id` and exclude `rgnix.warmup=true`. Match requests in logs or traces by `rgnix.pair_id` and compare `V1` with `V2/V3` by `rgnix.variant`. |
| **AI Coding Agent** | Inspects route contracts, authors code optimizations, verifies declarative `params.json` (or RGL) through `rgnix mcp`, patches only the RBAC-authorized split ConfigMap, and queries observability data to decide next steps |
| **Release Controller** | Owns progressive real-traffic canary shifts (`1% -> 5% -> 20% -> 50% -> 100%`), promotion, and automatic rollback — strictly isolated from the Coding Agent (`allowProxy: false`) |

[![rgnix AutoLoop architecture. V1 responds to users while rgnix mirrors requests to V2 and V3. Only the release controller can shift live traffic.](assets/agent-rgnix-flow.en.png)](assets/agent-rgnix-flow.en.png)

---

## 1. Full-Traffic Automatic Version Staining (Zero-RGL Baseline)

Every request traversing `rgnix gateway` — **including routes without RGL or requests where experiments are disabled (`enabled: false`) or failed open** — is automatically stained from Kubernetes `Service` labels:

- **Service labels read automatically:**
  - `rgnix.io/variant` (fallback: Service name, e.g. `baseline`, `candidate-v2`, `candidate-v3`)
  - `app.kubernetes.io/version` / `version` (e.g. `v1.59.2-opt1`)
  - `rgnix.io/git-sha` (e.g. `a82b37f`)
- **Anti-spoofing boundary:** Before any script or routing decision executes, `rgnix` strips client-supplied `x-rgnix-*` headers and `rgnix.*` entries inside W3C `baggage` (while preserving non-`rgnix.*` baggage keys and blocking HTTP trailers carrying `x-rgnix-*`).
- **Authoritative downstream injection:**
  - HTTP headers: `X-Rgnix-Traffic-Type` (`primary` / `canary` / `shadow`), `X-Rgnix-Variant`, `X-Rgnix-Service-Version`, plus `X-Rgnix-Exp-Id`, `X-Rgnix-Pair-Id`, and `X-Rgnix-Warmup` when an experiment is active.
  - W3C `baggage`: `rgnix.traffic_type`, `rgnix.variant`, `rgnix.service_version`, `rgnix.exp_id`, `rgnix.pair_id`, `rgnix.warmup`.
  - Shadow-only safety headers: `X-Rgnix-Mirror: true` (anti-loop) and `X-Rgnix-Mirror-ReadOnly: true` (downstream read-only enforcement hint).
- **Observability cardinality discipline:**
  - **OTLP Traces & Access Logs** receive full-fidelity experiment attributes (`rgnix.exp.id`, `rgnix.variant`, `rgnix.service.version`, `rgnix.git.commit`, `rgnix.traffic_type`, `rgnix.pair_id`, `rgnix.warmup`, `rgnix.script.digest`, `rgnix.script.decision`, `rgnix.script.reason`).
  - **Prometheus** keeps the existing request counter by default. Enable `metrics.experiments.enabled=true` in Helm for [per-experiment metrics](metrics.md#experiment-metrics). Compare `primary`, `canary` and `shadow` by `experiment_id` and `variant`, filtering on `warmup="false"`. A shadow HTTP 500 counts as `5xx` even though the delivery counter records `sent`. Keep pair IDs and commit hashes in logs and traces.

---

## 2. Scriptless Declarative `params.json` (Default Path) & RGL Escape Hatch

### Scriptless Declarative `params.json` (~80% of Experiments, Zero Wasm)

When `params.json` (mounted via `RoutePolicy.spec.script.configRef`) declares a `rules` array, `rgnix` evaluates the rules natively in Rust with **zero Wasm compilation, zero fuel risk, and zero syntax errors** — even when a pre-provisioned `route.rgl` ConfigMap is attached to the same `RoutePolicy`. Removing `rules` seamlessly falls back to `route.rgl`.

```json
{
  "enabled": true,
  "expires_at": "2026-12-25T01:00:00Z",
  "warmup_until": "2026-12-24T23:35:00Z",
  "experiment_id": "observability-query-opt-001",
  "rules": [
    {
      "name": "readonly-query-dual-shadow",
      "match": {
        "methods": ["POST"],
        "path_prefix": "/api/v1/query",
        "json_eq": { "/query_type": "dql_readonly" }
      },
      "sampling": "request",
      "mirror_bps": 500,
      "mirrors": ["query-v2:8080", "query-v3:8080"],
      "require_healthy": true,
      "reason": "dql_readonly_shadow"
    }
  ]
}
```

- **Time bounds & warmup isolation:** When `RoutePolicy.spec.traffic.maxExperimentTtl` is set and `enabled: true`, `expires_at` (RFC3339 UTC) is mandatory and bounded by `maxExperimentTtl`. Setting `warmup_until` (`<= expires_at`) stains cold-start requests with `X-Rgnix-Warmup: true` / `rgnix.warmup=true` so evaluation queries exclude warmup noise.
- **Unbiased vs sticky sampling:** Use `"sampling": "request"` for uniform shadow mirroring; use `"sampling": "cohort"` with `cohort_header` when tenant/session stickiness is needed.

### Sandboxed RGL Escape Hatch

For complex custom branching beyond declarative rules, author `route.rgl` in its dedicated split ConfigMap (`spec.script.configMapRef`). With `strictNullCheck: true`, `rgnix` statically rejects unguarded nullable values (`RGL_NULLABLE_USE`), undeclared backends (`RGL_UNKNOWN_BACKEND`), capability breaches (`RGL_CAPABILITY_FORBIDDEN`), and protected/staining header edits (`RGL_PROTECTED_HEADER`). See the [RGL language & Agent API reference](rgl.md).

---

## 3. Hard Security Guardrails & Guardrailed Shadowing (`MirrorGuard` & Platform `mirrorBaseline`)

- **Coding Agent cannot hijack real traffic:** Set `spec.script.capabilities.allowProxy: false` (plus `allowReply: false`, `allowPathRewrite: false`, `allowMirror: true`, `maxMirrorsPerRequest: 2`). Both offline verification and runtime enforcement block `route.proxy(...)` and declarative `"proxy"` targets.
- **Platform-owned mirror confidentiality policy (`SecurityPolicy.spec.mirrorBaseline` & `tenancy.mirror_policy`):** Platform operators can enforce non-weakenable mirror governance uniformly across **all** shadow paths (standard Gateway API `RequestMirror`, `RoutePolicy.spec.traffic.mirror(s)` / `rgnix.io/traffic-policy`, and RGL/declarative `mirrors`) — including destination allowlists (`allowedTargetNamespaces`, `allowedTargetServices`), mandatory credential header stripping (`mandatoryStripHeaders`, overriding tenant `allowHeaders`), query-key redaction (`redactQueryKeys`), fail-closed JSON-pointer redaction (`redactJsonPointers`), full body omission (`omitBody`), `requireHeaderAllowlist`, `requireReplacementIdentity`, and `X-Rgnix-Mirror-Classification`. Disallowed targets or policy violations fail closed with `PolicyLocked`.
- **Fail-closed header allowlist & Secret identity substitution:** Configure `spec.traffic.mirrorGuard.allowHeaders` to forward **only** explicitly allowed headers to shadow backends (stripping `Cookie`, session tokens, and arbitrary headers by default) and `replaceHeaderFromSecret` to inject a read-only service-account credential.
- **Strict method/path & anti-loop protection:** `allowedMethods`, `allowedPathPrefixes`, `maxBodyBytes`, `timeout`, and `allowSelfMirror: false` (dropping requests carrying `X-Rgnix-Mirror: true` or targeting the primary backend) stop write amplification and mirror loops at the proxy boundary.
- **Cluster-scaled budgets & non-blocking isolation:** `budgetScope: cluster` automatically divides `maxQps` and `maxConcurrency` across ready Gateway replicas. Mirror tasks run asynchronously with bounded semaphores and drop mirror response bodies — slow or failing shadow candidates **never** block primary responses or leak permits.
- **Split ConfigMaps & dual kill switches:** Separate `*-params` from `*-rgl` so SREs can set `"enabled": false` without conflicting with script edits. Platform operators can also halt all experiments immediately via `RoutePolicy.spec.traffic.experimentsDisabled: true` or Gateway annotation `rgnix.io/experiments-disabled: "true"`, which overrides `params.json`.

### Shadow Traffic Confidentiality & Side-Effect Boundary

Shadow mirroring is **not** zero-risk on its own — HTTP method/path restrictions and proxy headers (`X-Rgnix-Mirror-ReadOnly: true`, `X-Rgnix-Mirror-Classification`) are defense-in-depth signals and **cannot prove that a downstream shadow service is side-effect-free** (for example, a `GET` or `POST /query` handler that writes audit rows, sends notifications, calls payment APIs, or mutates shared caches). Production shadow deployments MUST pair `rgnix` guardrails with:

1. **Independent downstream read-only credentials:** Grant shadow workloads strictly read-only DB/IAM permissions (or inject a dedicated read-only service credential via `replaceHeaderFromSecret`) and disable outbound webhooks/queues/billing side effects in shadow pods.
2. **Segregated shadow storage & queues:** Point shadow workloads at isolated databases, read replicas, or sandbox topics rather than production mutating stores.
3. **Explicit data-classification & retention governance:** Use platform `mirrorBaseline` / `tenancy.mirror_policy` (`mandatoryStripHeaders`, `redactQueryKeys`, `redactJsonPointers`, `omitBody`, `allowedTargetNamespaces`/`allowedTargetServices`) so raw production credentials and PII do not cross trust boundaries into lower-trust experiment environments, and enforce retention/audit policies on shadow logs and traces.

See the full runnable Kubernetes manifest (including least-privilege Coding Agent RBAC `Role`) in [`examples/agent-experiment-gateway.yaml`](../examples/agent-experiment-gateway.yaml).

---

## 4. 3-Tool CLI & MCP Interface + Portable AI Agent Plugin

`rgnix` exposes **three side-effect-free atomic tools** over both CLI and a zero-dependency stdio JSON-RPC 2.0 MCP server (`rgnix mcp`), operating over **single-channel Kubernetes API** (no `rgnix-admin` port exposure required):

| MCP Tool | Equivalent CLI Command | Purpose |
| :--- | :--- | :--- |
| `rgnix_inspect_route` | `rgnix rgl inspect --k8s-namespace <ns> --route <name>` | Returns the machine-readable route contract (`allowed_backends` including `weight: 0` candidates, Service labels, capabilities, `body_mode`, `max_experiment_ttl_secs`, live `RoutePolicy.status` digests & rollback state) |
| `rgnix_verify_rgl` | `rgnix rgl verify [route.rgl] --contract <json> --params <json> --fuzz 100` | Runs strict null-safety, capability & TTL/warmup validation, unit tests, 100-case fuzzing + fuel budget audit, corpus decision diff, and returns the deterministic `sha256` digest |
| `rgnix_wait_ready` | `rgnix rgl wait --k8s-namespace <ns> --route-policy <name> --expected-sha256 <sha>` | Waits for multi-replica convergence via `RoutePolicy.status` (`observedScriptDigest` / `observedParamsDigest` + `readyReplicas`), failing fast on `Accepted=False` or `rollbackActive: true` |

### Server-Side MCP Pinning (`v2.2.1+`)

To prevent SSRF, arbitrary local file reads, or bearer-token exfiltration through tool arguments in read-only mode, `rgnix mcp` enforces server-side pinning via CLI flags or environment variables:

```sh
rgnix mcp \
  --admin-url https://127.0.0.1:9090 \          # or RGNIX_MCP_ADMIN_URL
  --admin-token-file /etc/rgnix/admin.token \   # or RGNIX_MCP_ADMIN_TOKEN_FILE
  --admin-ca-file /etc/rgnix/admin-ca.pem \     # or RGNIX_MCP_ADMIN_CA_FILE
  --read-root /etc/rgnix/policies               # or RGNIX_MCP_READ_ROOT
```

- **Admin API pinning (fail-closed):** Tools targeting the Admin API reject unpinned or mismatched `admin_url`, `token_file`, and `ca_file` tool arguments and bypass system HTTP proxies (`.no_proxy()`).
- **Symlink-safe read confinement:** Local file-path tool arguments (e.g., manifest, contract, script, params, or corpus files) require containment under `--read-root` (`RGNIX_MCP_READ_ROOT`); inline YAML/JSON/RGL payloads continue to work without setting `--read-root`.

### Portable AI Agent Plugin (`rgnix-traffic-experiment`)

MCP provides the deterministic tools; the bundled English SOP Skill (`rgnix-traffic-experiment`) enforces the 6-step AutoLoop discipline, observability query conventions (paired `rgnix.pair_id` comparison, `rgnix.warmup != "true"`, shared-storage hot-cache bias caution), and diagnostic self-healing table.

- **Repository bundle:** [`.agents/plugins/rgnix-traffic-experiment/`](../.agents/plugins/rgnix-traffic-experiment/README.md) (Antigravity, Claude Code, Cursor, Codex CLI).
- **Release archive:** Download `rgnix-traffic-experiment-plugin.tar.gz` from the [v2.0.0 GitHub Release](https://github.com/SamuelSupe/rgnix/releases/tag/v2.0.0) or build locally with `./scripts/package-plugin.sh`.

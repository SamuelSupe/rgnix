---
name: rgnix-traffic-experiment
description: >-
  End-to-end production traffic experimentation SOP for Kubernetes Gateways managed by rgnix.
  Use whenever inspecting a route contract, configuring shadow mirroring via scriptless declarative
  params.json or RGL scripts, running rgnix MCP/CLI verification gates, waiting for multi-replica
  convergence via RoutePolicy.status, comparing V1 with V2/V3 in your observability platform,
  or executing an emergency stop.
---

# rgnix Production Traffic Experiment SOP

You are operating a production Kubernetes Gateway managed by `rgnix`.
Your role is **traffic experiment strategy and verification**. `rgnix` routes traffic, tags requests by version, and mirrors them within policy limits. It discards mirrored response bodies. Use **your observability platform** to evaluate the results. The **independent Release Controller** owns real-traffic canary promotion and rollback.

---

## 1. Mandatory 6-Step Traffic Experiment SOP

Never skip a step or invert the order.

### Step 1: Inspect the Route Contract First (Never Guess)
Call `rgnix_inspect_route` (prefer single-channel Kubernetes API via `k8s_namespace` + `route`; use `manifest_path` offline):

```json
{
  "k8s_namespace": "<namespace>",
  "route": "<http-route-name>"
}
```

Extract and respect these contract fields before writing any config:
- `allowed_backends`: exact backend aliases (including `weight: 0` candidates) and their Service labels (`variant`, `version`, `commit`).
- `capabilities`: check `allowProxy`, `allowMirror`, `allowReply`, `allowPathRewrite`, `maxMirrorsPerRequest`, `protectedHeaders`.
- `body_mode`: `"off" | "prefix" | "full"` (if `"off"`, you **cannot** use `json_eq` or body inspection).
- `max_experiment_ttl_secs`: maximum allowed lifetime for `expires_at`.
- `rollback_active` / `rollback_reason`: if `true`, **abort** new experiments until the underlying service issue is resolved.

### Step 2: Prefer Scriptless Declarative `params.json` (Use RGL Only as Escape Hatch)
- **Default path (~80% of experiments — zero Wasm, zero syntax/fuel risk)**: Leave `route.rgl` untouched (or absent) and author declarative `rules` directly in `params.json`.
- **Mandatory time bounds**: Whenever `enabled: true` and `max_experiment_ttl_secs` is set, **always** set:
  - `expires_at`: RFC3339 UTC timestamp strictly within `now + max_experiment_ttl_secs`.
  - `warmup_until`: RFC3339 UTC timestamp (`now + 2m..5m`, must satisfy `warmup_until <= expires_at`) so cold-start traffic is stained `X-Rgnix-Warmup: true` / `rgnix.warmup=true`.
- **Sampling choice**: Use `"sampling": "request"` for unbiased shadow mirroring (avoids large-tenant skew); use `"sampling": "cohort"` with `cohort_header` only when session stickiness is required.

Declarative `params.json` template:
```json
{
  "enabled": true,
  "expires_at": "2026-12-25T01:00:00Z",
  "warmup_until": "2026-12-24T23:35:00Z",
  "experiment_id": "orders-api-shadow-001",
  "rules": [
    {
      "name": "readonly-orders-shadow",
      "match": {
        "methods": ["POST"],
        "path_prefix": "/api/v1/orders",
        "json_eq": { "/mode": "readonly" }
      },
      "sampling": "request",
      "mirror_bps": 500,
      "mirrors": ["orders-v2:8080"],
      "require_healthy": true,
      "reason": "readonly_orders_shadow"
    }
  ]
}
```

- **Escape hatch (`route.rgl`)**: Write or edit `route.rgl` **only** when you need custom branching, multi-field logic, or expressions that declarative `rules` cannot express. Always:
  - Use null-safe `*_or` builtins (`req.header_or`, `req.json_string_or`, `config.get_or`, `config.int`).
  - Guard body reads with `if not req.body_complete() then return route.pass() end`.
  - Check `backend.healthy("<alias>")` before calling `route.add_mirror("<alias>")`.
  - Tag decisions with `exp.set_reason("<short_reason>")` and return `route.pass()`.

### Step 3: Pass the Verification Gate Before Touching Kubernetes
Call `rgnix_verify_rgl` before every cluster write:
- For **declarative-only** changes: omit `source` and pass `params`, `contract`, `fuzz_cases: 100` (plus `before_params` and `corpus` when available).
- For **RGL** changes: pass `source`, `params`, `contract`, `strict: true`, `fuzz_cases: 100`, `max_fuel_pct: 50` (plus `before_source` / `corpus` when available).

**Hard release gate — DO NOT apply to Kubernetes unless ALL hold:**
- `ok == true` and `diagnostics` is empty
- `fuzz.traps == 0` and `fuzz.capability_violations == 0`
- `fuzz.fuel_budget_pct <= 50` (for RGL) and `diff.errors == 0` (when corpus provided)

Save the returned `sha256` digest for Step 5.

### Step 4: Patch Only the Authorized Split ConfigMap (with Optimistic CAS)
- Mutate **only** the RBAC-authorized split ConfigMap (`*-params` for `params.json`; `*-rgl` only if `route.rgl` changed).
- Read the current `metadata.resourceVersion` first and include it in your patch/update so you never overwrite a concurrent SRE emergency stop (`enabled: false`) or another agent's experiment.

### Step 5: Wait for Multi-Replica Convergence via `RoutePolicy.status`
Call `rgnix_wait_ready` using single-channel Kubernetes API mode (no `rgnix-admin` port needed):

```json
{
  "k8s_namespace": "<namespace>",
  "route_policy": "<route-policy-name>",
  "expected_sha256": "<sha256-from-step-3>",
  "replicas": "<gateway-replica-count>",
  "timeout_seconds": 60
}
```

- Set `replicas` to the actual ready replica count of the Gateway data-plane Deployment (not a hardcoded guess).
- Never begin evaluation before `converged: true`.
- If `rgnix_wait_ready` fails with `RoutePolicy auto-rollback triggered` or `RoutePolicy not accepted`, **stop immediately** and run the Emergency Stop procedure below.

### Step 6: Compare versions after warmup and report the results
1. Wait until `now > warmup_until` and sufficient post-warmup samples accumulate.
2. In your observability platform, compare the primary `variant` with each shadow/canary `variant` discovered in `allowed_backends` from Step 1 (excluding warmup traffic where `rgnix.warmup == "true"` / JSON access log `warmup == true`).
3. Immediately set `"enabled": false` in the params ConfigMap once evaluation completes or any regression is detected.
4. Report the structured verdict (latency P50/P95/P99, error rate, paired parity, recommendation). Hand off canary rollout (`1% -> 5% -> 20% -> 100%`) and promotion to the **independent Release Controller**.

---

## 2. Hard Security Boundaries & Emergency Stop

- **Read-only resources (NEVER create, patch, or delete)**: `HTTPRoute`, `GRPCRoute`, `RoutePolicy`, `Gateway`, `Secret`, `Service`.
- **Forbidden operations**:
  - Never call `route.proxy(...)` or set declarative `"proxy"` when `capabilities.allowProxy == false`.
  - Never set, append, or remove `x-rgnix-*` headers or any header in `capabilities.protectedHeaders` (`authorization`, `cookie`, `host`).
  - Never attempt to disable or bypass `MirrorGuard` (`allowHeaders`, `allowedMethods`, `allowedPathPrefixes`, `budgetScope: cluster`, `X-Rgnix-Mirror-ReadOnly: true`).
  - Never expect `rgnix` to return response diffs or stored stats — `rgnix` intentionally drops mirror response bodies.
- **Instant Emergency Stop**:
  - Patch the authorized params ConfigMap with `"enabled": false`. `rgnix` immediately short-circuits script/declarative evaluation, skips body buffering, and halts mirroring.
  - Note: Platform kill switches (`RoutePolicy.spec.traffic.experimentsDisabled: true` or Gateway annotation `rgnix.io/experiments-disabled: "true"`) always override `params.json` (`enabled: true`). Do not fight a platform kill switch.

---

## 3. Querying your observability platform

All requests passing through `rgnix` (including requests that bypass RGL or fall back via `failOpen`) are automatically stained from Kubernetes Service labels:

| Layer | Available Fields | Cardinality Rule |
| :--- | :--- | :--- |
| **OTLP Trace Spans** | `rgnix.exp.id`, `rgnix.variant`, `rgnix.service.version`, `rgnix.git.commit`, `rgnix.traffic_type` (`primary`/`canary`/`shadow`), `rgnix.pair_id`, `rgnix.warmup`, `rgnix.script.digest`, `rgnix.script.decision`, `rgnix.script.reason` | Full fidelity; use for paired comparison |
| **JSON Access Log** | `exp_id`, `variant`, `service_version`, `git_commit`, `traffic_type`, `pair_id`, `warmup`, `script_decision`, `script_reason` | Full fidelity; exact JSON keys emitted by `access_log ... json` |
| **Prometheus Metrics** | `route`, `variant`, `traffic_type`, `status_class`, `decision`, `reason` | Strictly low-cardinality (never contains `pair_id` or `commit`) |
| **Downstream HTTP / W3C Baggage** | `X-Rgnix-Traffic-Type`, `X-Rgnix-Variant`, `X-Rgnix-Service-Version`, `X-Rgnix-Exp-Id`, `X-Rgnix-Pair-Id`, `X-Rgnix-Warmup`, `X-Rgnix-Mirror-ReadOnly`, `baggage: rgnix.*` | Automatically propagated to downstream app spans |

**Evaluation discipline:**
1. **Filter experiment scope & exclude warmup**:
   OTLP traces: `rgnix.exp.id == "<experiment_id>" AND rgnix.warmup != "true"` (or JSON access logs: `exp_id == "<experiment_id>" AND warmup == false`).
2. **Use paired comparison on `rgnix.pair_id` (`pair_id`)** for shadow traffic: join `traffic_type == "primary"` (`variant == "<primary_variant>"`) with `traffic_type == "shadow"` (`variant == "<candidate_variant>"`) using the exact `variant` labels from `rgnix_inspect_route` on the same `pair_id` to inspect paired status codes, response record counts (from app logs/spans), and latency deltas.
3. **Watch for shared-storage hot-cache bias**: because the primary request hits V1 milliseconds before the mirror hits V2, V2 may appear artificially faster when both read the same warm storage/page cache. Treat large latency drops with suspicion unless corroborated by CPU/query-plan profiling or A/A calibration.

---

## 4. Deterministic Self-Healing Table

| Signal / Diagnostic Code | Root Cause | Required Fix |
| :--- | :--- | :--- |
| `RGL_NULLABLE_USE` | Nullable call (`req.header`, `req.json_string`, `config.get`) used without nil check | Replace with `req.header_or`, `req.json_string_or`, `config.get_or`, or explicit `if v ~= nil` |
| `RGL_CAPABILITY_FORBIDDEN` / `RGL_PROTECTED_HEADER` | Script or declarative rule exceeds `RoutePolicy.spec.script.capabilities` (`allowProxy=false`, `allowReply=false`, `maxMirrorsPerRequest`, protected or `x-rgnix-*` headers) | Remove `route.proxy` / `resp.reply` / protected header edits; return `route.pass()` and keep mirrors `<= maxMirrorsPerRequest` |
| `RGL_UNKNOWN_BACKEND` | Backend alias not declared in `HTTPRoute` `backendRefs` | Re-run `rgnix_inspect_route` and use an exact alias from `allowed_backends` |
| `RGL_TTL_REQUIRED` / `RGL_TTL_EXCEEDED` | Missing `expires_at` or `expires_at` exceeds `maxExperimentTtl` | Set RFC3339 `expires_at` within `max_experiment_ttl_secs` (or set `"enabled": false`) |
| `RGL_INVALID_PARAMS` | `json_eq` used while `body_mode == "off"`, `warmup_until > expires_at`, duplicate mirrors, or invalid `max_fuel_pct` | Remove `json_eq` (or ask platform team for `body.mode: full`), ensure `warmup_until <= expires_at`, deduplicate `mirrors` |
| High `rgnix_mirror_requests_total{result="budget_dropped"}` or `"skipped"` | Exceeded cluster-scaled `maxQps`/`maxConcurrency`, `maxBodyBytes`, or blocked by `allowedMethods`/`allowedPathPrefixes`/self-mirror guard | Reduce `mirror_bps` in `params.json` or verify target method/path matches `MirrorGuard` |
| `RoutePolicy auto-rollback triggered` / `RoutePolicy not accepted` | Candidate tripped error/P95 threshold or policy conflicted/rejected | **Do not retry blindly.** Set `"enabled": false`, check error rates and P95 latency in your observability platform, fix the cause, and restart from Step 1 |

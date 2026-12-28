# RoutePolicy CRD (`rgnix.io/v1beta1`) & External Rate Limiting

`RoutePolicy` is a Gateway API direct Policy Attachment CRD (`charts/rgnix/crds/rgnix.io_routepolicies.yaml`) for declaring supported routing policies in typed YAML on `HTTPRoute` and `GRPCRoute`. `rgnix.io/v1beta1` is the primary storage version while `rgnix.io/v1alpha1` remains served with a deprecation warning for zero-downtime upgrades (see [Upgrade to 2.0](upgrade-2.0.md)). The Kubernetes API validates the OpenAPI schema and CEL rules, and rgnix validates the referenced route and policy settings during reconciliation.

## Installing the CRD

```sh
kubectl apply --server-side -f charts/rgnix/crds/rgnix.io_routepolicies.yaml
```

If the CRD is not installed in a cluster, `rgnix gateway` detects its absence on startup and continues serving standard Gateway API resources and `rgnix.io/*` annotations cleanly without watch degradation. During a rolling upgrade from a `v1alpha1`-only CRD, `rgnix gateway` probes `v1beta1` first and transparently falls back to watching and reporting status on `v1alpha1` until the dual-served CRD is applied.

## Policy attachment contract

- **Target scope:** one same-namespace `HTTPRoute` or `GRPCRoute` per `RoutePolicy` (`spec.targetRefs`).
- **Conflict resolution:** older `RoutePolicy` wins (by `creationTimestamp`, then `namespace/name`). Newer conflicting policies receive `Accepted=False, Reason=Conflicted`.
- **Fail-closed safety:** an invalid `RoutePolicy` targeting an existing route claims that target so the route cannot silently serve without its intended security, rate-limit, or traffic controls.
- **Status reporting:** inspect the `Accepted` condition in `status.ancestors` for the current result and reason, including `Invalid`, `Conflicted` and `TargetNotFound`.
- **Preflight & admission:** use `POST /v1/validate-gateway` or the Gateway validating webhook (`/admission/gateway`) to validate a candidate `RoutePolicy` together with its target route against the current cache before persistence. Inspect `status.ancestors` for ongoing reconciliation state.

See the complete runnable manifest in [`examples/route-policy.yaml`](../examples/route-policy.yaml).

## Kubernetes Proxy Cache & Safe Request Retries

Configure writable storage on the controller for disk caching or upload spooling. Gateway routes can use RoutePolicy `spec.cache` and `spec.request`. Both Ingress and Gateway support `rgnix.io/proxy-*` annotations.

Native HTTPRoute `rules[].retry` also enables request buffering. It requires a CRD that exposes the retry field, which the Gateway API v1.6.1 standard schema omits. See the [Gateway guide](gateway-api.md) for retry behavior.

```sh
helm upgrade --install edge charts/rgnix \
  --set mode=gateway \
  --set storage.cache.enabled=true \
  --set storage.uploadTemp.enabled=true --set storage.uploadTemp.maxBytes=268435456
```

Or via CLI flags on `rgnix gateway` / `rgnix ingress`:

```sh
rgnix gateway --gateway edge/edge --publish-service edge/edge \
  --cache-dir /var/cache/rgnix/proxy --cache-max-size 268435456 \
  --upload-temp-dir /var/cache/rgnix/uploads --max-upload-temp-bytes 256m
```

Set `spec.timeouts.clientBodyTotal: 30s` on a RoutePolicy or `rgnix.io/client-body-total-timeout: "30s"` on the route to bound the entire upload phase. Both the route timeout and the process-wide spool quota default to zero (disabled). See [upload deadlines and storage](proxy-request.md).

Routes that do not enable caching or retries retain the existing zero-buffering streaming defaults.

## Wasm plugin delivery

Use `spec.script.configMapRef` and `spec.script.key` to reference same-namespace plugin content. Put RGL text in ConfigMap `data` or compiled Wasm in `binaryData`. Alternatively set `spec.script.artifact` with an `https://` URL or a digest-pinned OCI reference and the SHA-256 digest of the Wasm bytes.

The Gateway operator must allow artifact origins with `--allowed-artifact-registry` or `--allowed-artifact-host` (or Helm `artifacts.allowedRegistries` / `artifacts.allowedHosts`). Artifact policies may reference a same-namespace pull Secret (`kubernetes.io/dockerconfigjson`, `token`, or `username`/`password`) and an optional signing public key through `pullSecretRef` and `signature.publicKeyRef`. OCI blob redirects to external HTTPS storage follow up to three hops without forwarding registry credentials. Use `--plugin-cache-dir` / `--plugin-cache-max-bytes` (Helm `artifacts.cache.*`) for a bounded LRU content-addressed disk cache and `--artifact-ca-file` (Helm `artifacts.caConfigMap`) for private registry CAs.

### Platform-controlled plugin provenance & trust policy

Wasm runtime sandboxing (fuel limits, memory caps, and host-call capability checks) isolates execution safety, but does not by itself establish **who authored or approved** a plugin when tenants can create their own ConfigMaps or `signature.publicKeyRef` keys. To enforce platform-controlled supply-chain trust independently of tenant route objects, mount a platform policy via `--plugin-trust-policy-file` (`RGNIX_PLUGIN_TRUST_POLICY_FILE`, or Helm `tenancy.pluginTrustConfigMap.name` / `key`):

```json
{
  "require_signed_artifacts": true,
  "allow_configmap_wasm": false,
  "allow_configmap_rgl": true,
  "configmap_rgl_allowed_namespaces": ["experiments"],
  "publishers": {
    "platform-ci": {
      "public_key_pem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----",
      "allowed_namespaces": ["orders", "experiments"],
      "max_capabilities": {
        "allow_proxy": false,
        "allow_mirror": true,
        "allow_reply": false,
        "allow_path_rewrite": false,
        "allow_security_write": false,
        "max_mirrors_per_request": 2
      }
    }
  },
  "revoked_artifact_sha256": [],
  "revoked_publishers": []
}
```

- **Independent hot-reload domain (`plugin_trust`):** Reloads every second independently of `auth`, `tenancy`, and `metrics`; surfaced in `/v1/config.controls.plugin_trust`.
- **Platform publisher verification:** When platform `publishers` are configured, artifacts signed with a trusted platform key need only supply `signature.value` (`signature.publicKeyRef` is optional). Tenant self-signed keys cannot satisfy `require_signed_artifacts: true`. Each publisher may be scoped to `allowed_namespaces` and bounded by `max_capabilities`.
- **ConfigMap gating:** Independently enable/disable ConfigMap Wasm or ConfigMap RGL and restrict them to explicit allowlisted namespaces (`configmap_wasm_allowed_namespaces`, `configmap_rgl_allowed_namespaces`).
- **Immediate revocation overriding checkpoints:** Adding a plugin digest to `revoked_artifact_sha256` or a publisher name to `revoked_publishers` rejects affected routes (`PluginRevoked`), evicts retained in-memory scripts, and prevents checkpoint ConfigMap restoration.

Wasm v2 policies accept inline JSON in `spec.script.config`, scalar lookup overrides via `configRef`, metric names in `metrics`, and a per-hook `fuel` budget. During a rolling upgrade, apply the updated CRD and wait for all replicas to support v2 before changing plugins. See the [Rust Wasm SDK](../sdk/rust/README.md#wasm-abi-v2).

## Standard Envoy RateLimitService (gRPC v3)

Use an external rate-limit service when several rgnix replicas need to share a route quota. The service owns the shared counter and applies its own storage and consistency rules. rgnix uses the Envoy gRPC contract over cleartext HTTP/2 (`h2c`, `http://`) or TLS HTTP/2 (`https://` with ALPN `h2`, hybrid PQC, and optional custom CA via `caSecret` or standalone `ca_file=`). Comma-separated endpoints and multi-A/AAAA DNS records (such as Kubernetes headless Services) are round-robin balanced across per-endpoint HTTP/2 connections.

- **RPC:** `POST /envoy.service.ratelimit.v3.RateLimitService/ShouldRateLimit` over HTTP/2 (`h2c` or TLS `h2`)
- **Compatible backends:** `envoyproxy/ratelimit` or any gRPC service implementing `envoy.service.ratelimit.v3.RateLimitService`
- **Descriptors sent:** one descriptor with two ordered entries, `route=<route_id>` and `<descriptor_key>=<selected_value>`.
- **Failure modes:**
  - `local` (default): uses the route's configured process-local token bucket on RLS failure. Configure the local limit explicitly if fallback must enforce a quota
  - `closed`: returns `503` when RLS is unavailable
  - `open`: admits traffic when RLS is unavailable
- **Over limit:** an RLS over-limit decision returns 429.
- **Header safety:** only `retry-after` and `x-ratelimit-*` headers are passed through from RLS responses.
- **Observability:** emits an independent `rate_limit` OTLP client span with W3C `traceparent` propagation.

### Standalone configuration

```nginx
location /api/ {
    rgnix_external_rate_limit http://127.0.0.1:8081 domain=api timeout=50ms failure=local key=header:x-tenant;
    rgnix_limit_rate 100 burst=200 key=header:x-tenant; # local fallback
    proxy_pass http://app;
}
```

### Offline simulation

Pass `external_rate_limit` in `rgnix simulate` request fixtures:

```json
{
  "host": "app.example.test",
  "path": "/api/orders",
  "headers": { "x-tenant": "acme" },
  "external_rate_limit": { "code": "over_limit" }
}
```

## Agent-Native Traffic Experiments & Guardrailed Shadowing (v2.0)

In Kubernetes Gateway mode, `RoutePolicy` powers the **Agent-Native Traffic Gateway** closed loop without embedding a Response Diff Worker or metric store in the proxy (evaluation is performed by querying your observability platform directly). See the dedicated [Agent-Native Gateway guide](agent-gateway.md).

- **Full-traffic automatic version staining:** `rgnix gateway` automatically extracts version metadata from target Kubernetes `Service` labels (`rgnix.io/variant`, `app.kubernetes.io/version` / `version`, `rgnix.io/git-sha`) on every request — including routes bypassing RGL. It strips client-spoofed `x-rgnix-*` headers, `rgnix.*` W3C `baggage` entries, and `x-rgnix-*` trailers before authoritatively injecting `X-Rgnix-Traffic-Type` (`primary`/`canary`/`shadow`), `X-Rgnix-Variant`, `X-Rgnix-Service-Version`, `X-Rgnix-Exp-Id`, `X-Rgnix-Pair-Id`, `X-Rgnix-Warmup`, and W3C `baggage`.
- **Multi-candidate shadowing & `MirrorGuard`:** Under `spec.traffic`, configure `mirrors` (up to 4 candidates), `maxExperimentTtl`, `expiresAt`, `experimentsDisabled`, `forceTraceSample`, and `mirrorGuard` (`maxQps`, `maxConcurrency`, `budgetScope: cluster`, `maxBodyBytes`, `timeout`, `newTraceId`, `allowSelfMirror: false`, `allowHeaders` fail-closed allowlist, `allowedMethods`, `allowedPathPrefixes`, `stripHeaders`, `replaceHeaderFromSecret`). Shadow requests also carry `X-Rgnix-Mirror: true` and `X-Rgnix-Mirror-ReadOnly: true`. Setting Gateway annotation `rgnix.io/experiments-disabled: "true"` immediately halts all experiments across the Gateway.
- **Scriptless declarative `params.json` & RGL capability guardrails:** Mount split ConfigMaps (`spec.script.configRef` for `params.json` and optional `spec.script.configMapRef` for `route.rgl`). When `params.json` contains declarative `rules`, `rgnix` executes them natively with zero Wasm (taking precedence over `route.rgl`) and respects mandatory `expires_at` and optional `warmup_until`. Enforce `spec.script.capabilities` (`allowProxy: false`, `allowReply: false`, `allowPathRewrite: false`, `allowMirror: true`, `maxMirrorsPerRequest`, `protectedHeaders`), `strictNullCheck: true`, and `onError: failOpen | fallback | failClosed`. Setting `"enabled": false` in `params.json` immediately bypasses body buffering and script/declarative evaluation.
- **Status convergence & single-channel K8s CLI / MCP:** The controller reports `readyReplicas`, `observedScriptDigest`, `observedParamsDigest` (including canonical declarative `decl.digest`), `rollbackActive`, `rollbackReason`, and `rgnix.io/Converged` in `RoutePolicy.status`. AI Agents and CI pipelines use `rgnix rgl inspect` / `verify` / `wait` or `rgnix mcp` (`rgnix_inspect_route`, `rgnix_verify_rgl`, `rgnix_wait_ready`) over the Kubernetes API without needing `rgnix-admin` access.

See the complete runnable Kubernetes manifest (including least-privilege Coding Agent RBAC) in [`examples/agent-experiment-gateway.yaml`](../examples/agent-experiment-gateway.yaml).

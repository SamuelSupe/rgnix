# RoutePolicy CRD (`rgnix.io/v1alpha1`) & External Rate Limiting

`RoutePolicy` is a Gateway API direct Policy Attachment CRD (`charts/rgnix/crds/rgnix.io_routepolicies.yaml`) for declaring supported routing policies in typed YAML on `HTTPRoute` and `GRPCRoute`. The Kubernetes API validates the schema, and rgnix validates the referenced route and policy settings during reconciliation.

## Installing the CRD

```sh
kubectl apply --server-side -f charts/rgnix/crds/rgnix.io_routepolicies.yaml
```

If the CRD is not installed in a cluster, `rgnix gateway` detects its absence on startup and continues serving standard Gateway API resources and `rgnix.io/*` annotations cleanly without watch degradation.

## Policy attachment contract

- **Target scope:** one same-namespace `HTTPRoute` or `GRPCRoute` per `RoutePolicy` (`spec.targetRefs`).
- **Conflict resolution:** older `RoutePolicy` wins (by `creationTimestamp`, then `namespace/name`). Newer conflicting policies receive `Accepted=False, Reason=Conflicted`.
- **Fail-closed safety:** an invalid `RoutePolicy` targeting an existing route claims that target so the route cannot silently serve without its intended security, rate-limit, or traffic controls.
- **Status reporting:** inspect the `Accepted` condition in `status.ancestors` for the current result and reason, including `Invalid`, `Conflicted` and `TargetNotFound`.
- **Preflight:** use `POST /v1/validate-gateway` to check a candidate against the current cache. The v0.7.0 chart’s webhook match condition skips RoutePolicy objects. Check the policy status after applying it.

See the complete runnable manifest in [`examples/route-policy.yaml`](../examples/route-policy.yaml).

## Kubernetes Proxy Cache & Safe Request Retries

To enable disk caching or upload spooling for Ingress/Gateway routes (configured via `RoutePolicy` `spec.cache` / `spec.request`, `HTTPRoute` `rule.retry`, or `rgnix.io/proxy-*` annotations), configure writable storage on the controller:

```sh
helm upgrade --install edge charts/rgnix \
  --set mode=gateway \
  --set storage.cache.enabled=true \
  --set storage.uploadTemp.enabled=true
```

Or via CLI flags on `rgnix gateway` / `rgnix ingress`:

```sh
rgnix gateway --gateway edge/edge --publish-service edge/edge \
  --cache-dir /var/cache/rgnix/proxy --cache-max-size 268435456 \
  --upload-temp-dir /var/cache/rgnix/uploads
```

Routes that do not enable caching or retries retain the existing zero-buffering streaming defaults.

## Wasm plugin delivery

From v0.7.0, use `spec.script.configMapRef` and `spec.script.key` to reference same-namespace plugin content. Put RGL text in ConfigMap `data` or compiled Wasm in `binaryData`. Alternatively set `spec.script.artifact` with an `https://` URL or a digest-pinned OCI reference and the SHA-256 digest of the Wasm bytes.

The Gateway operator must allow artifact origins with `--allowed-artifact-registry` or `--allowed-artifact-host`. Artifact policies may reference a same-namespace pull Secret and an optional signing public key through `pullSecretRef` and `signature.publicKeyRef`. Use `--plugin-cache-dir` for a writable content-addressed disk cache.

Wasm v2 policies accept inline JSON in `spec.script.config`, scalar lookup overrides via `configRef`, metric names in `metrics`, and a per-hook `fuel` budget. During a rolling upgrade, apply the updated CRD and wait for all replicas to support v2 before changing plugins. See the [Rust Wasm SDK](../sdk/rust/README.md#wasm-abi-v2).

## Standard Envoy RateLimitService (gRPC v3)

Use an external rate-limit service when several rgnix replicas need to share a route quota. The service owns the shared counter and applies its own storage and consistency rules. rgnix uses the Envoy gRPC contract over cleartext HTTP/2 (h2c).

- **RPC:** `POST /envoy.service.ratelimit.v3.RateLimitService/ShouldRateLimit` over HTTP/2 (`h2c`)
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

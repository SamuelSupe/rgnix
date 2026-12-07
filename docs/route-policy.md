# RoutePolicy CRD (`rgnix.io/v1alpha1`) & External Rate Limiting

`RoutePolicy` is a Gateway API direct Policy Attachment CRD (`charts/rgnix/crds/rgnix.io_routepolicies.yaml`) that replaces multiline JSON annotations on `HTTPRoute` and `GRPCRoute` with strongly typed, schema-validated Kubernetes YAML.

## Installing the CRD

```sh
kubectl apply --server-side -f charts/rgnix/crds/rgnix.io_routepolicies.yaml
```

If the CRD is not installed in a cluster, `rgnix gateway` detects its absence on startup and continues serving standard Gateway API resources and `rgnix.io/*` annotations cleanly without watch degradation.

## Policy attachment contract

- **Target scope:** one same-namespace `HTTPRoute` or `GRPCRoute` per `RoutePolicy` (`spec.targetRefs`).
- **Conflict resolution:** older `RoutePolicy` wins (by `creationTimestamp`, then `namespace/name`). Newer conflicting policies receive `Accepted=False, Reason=Conflicted`.
- **Fail-closed safety:** an invalid `RoutePolicy` targeting an existing route claims that target so the route cannot silently serve without its intended security, rate-limit, or traffic controls.
- **Status reporting:** writes standard Gateway API `status.ancestors` conditions (`Accepted`, `Invalid`, `Conflicted`, `TargetNotFound`).
- **Preflight & admission:** `POST /v1/validate-gateway` and the optional Gateway admission webhook validate `RoutePolicy` resources before publication.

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

For multi-replica distributed quotas without maintaining a custom in-process Redis coordinator, `rgnix` implements the standard Envoy gRPC rate-limit contract:

- **RPC:** `POST /envoy.service.ratelimit.v3.RateLimitService/ShouldRateLimit` over HTTP/2 (`h2c`)
- **Compatible backends:** `envoyproxy/ratelimit` or any gRPC service implementing `envoy.service.ratelimit.v3.RateLimitService`
- **Descriptors sent:** `[{"route": "<route_id>"}, {"<descriptor_key>": "<selected_value>"}]`
- **Failure modes:**
  - `local` (default): falls back to the route's local process token bucket when the RLS endpoint is unreachable or times out
  - `closed`: returns `503` when RLS is unavailable
  - `open`: admits traffic when RLS is unavailable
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

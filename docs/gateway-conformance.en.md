# Gateway API support matrix { #gateway-api-conformance-matrix-v161-target }

rgnix uses the Gateway API v1.6.1 Standard CRDs. This page covers supported features, behavioral checks and integration with the upstream v1.6.1 conformance suite.

## Supported features { #core-extended-feature-status }

| Feature | Scope and limitations |
| --- | --- |
| `GatewayClass` and `Gateway` | Use `rgnix.io/gateway-controller`. Each Deployment binds to one pre-provisioned Gateway. HTTP and TLS-terminating HTTPS listener ports must match the deployment configuration. At least one listener must be accepted. Listener `supportedKinds` lists only supported and permitted route kinds. Unknown kinds produce `ResolvedRefs=False` / `InvalidRouteKinds`. No `parametersRef` support. |
| `HTTPRoute` | Hostname intersection, method, header, query parameter and path matches. Path precedence is exact, longest segment prefix, then regex. |
| `GRPCRoute` | Exact or regex service, method and header matching, HTTP/2, h2c, bidirectional streaming and trailers. |
| Regex matching | Rust `regex` patterns of 1–512 bytes each, with limits on compiled size and cache size. |
| `ReferenceGrant` | Authorizes cross-namespace Service and TLS Secret references. Changes and revocations trigger reevaluation of existing routes. |
| `BackendTLSPolicy` | Upstream hostname verification, same-namespace CA ConfigMap or Secret, system trust store, upstream PQC policy and separate connection pools per TLS policy. |
| HTTP filters | Request and response header modification, redirects, URL rewrites and one mirror per rule. Mirror bodies are limited to 64 KiB with a 500 ms send deadline. |
| Timeouts and retries | `HTTPRoute` supports overall `request` and `backendRequest` deadlines. Retries are off by default. Native `retry.codes`, `attempts` and `backoff` require a CRD with `rules[].retry`, which the v1.6.1 Standard CRDs omit. Request replayability, backend scope and deadlines constrain retries. |
| `RoutePolicy` | This rgnix extension CRD (`rgnix.io/v1beta1`, also serving the deprecated `v1alpha1`) attaches a policy to one HTTPRoute or GRPCRoute in the same namespace. The oldest policy wins. Check `status.ancestors` for the result. |

When an HTTPS listener specifies a hostname, its certificate must cover that name. If the certificate fails to load, the listener stays `Programmed=False` but still reports the number of permitted route attachments and the resolution status of route references.

`parentRef.port` selects a configured HTTP or HTTPS port. The upstream `HTTPRouteListenerPortMatching` test requires multiple HTTP ports on a single Gateway, outside the current deployment model.

Other unsupported features include automatic Gateway infrastructure provisioning, arbitrary listener ports, `ListenerSet`, `TCPRoute`, `TLSRoute`, `UDPRoute`, frontend TLS client certificate verification, `ExtensionRef`, backend-level filters, standard session persistence fields and multiple `RequestMirror` filters on one rule. See the [Gateway API deployment guide](gateway-api.md) for deployment, timeout and authorization details.

## Behavioral checks and upstream conformance { #running-the-behavioral-gateway-harness }

1. **Multi-node behavior checks.** The [v2.0.0 release workflow](https://github.com/SamuelSupe/rgnix/actions/runs/51630713408) runs `scripts/gateway_e2e.py` on a multi-node kind cluster. See [Production readiness](production-readiness.md) for images, namespaces and checks.
2. **Gateway API v1.6.1 conformance suite.** The repository includes a [Go test suite](../tests/gateway-conformance/conformance_test.go) pinned to `sigs.k8s.io/gateway-api/conformance v1.6.1` and a [wrapper script](../scripts/gateway_conformance.py). They support the `GATEWAY-HTTP` and `GATEWAY-GRPC` profiles and generate a standard YAML `ConformanceReport`.

```sh
# Validate profiles and features offline without a Kubernetes cluster
python3 scripts/gateway_conformance.py --offline-check

# Use a dedicated cluster with an rgnix deployment per upstream test Gateway
python3 scripts/gateway_conformance.py \
  --context kind-rgnix \
  --gateway-class rgnix \
  --channel experimental \
  --report-output .local/gateway-conformance-report.yaml
```

To exercise all declared features, install the Experimental CRDs on a dedicated cluster. The API server prunes `rules[].retry` because the v1.6.1 Standard HTTPRoute schema omits it. Upstream CRD upgrade safeguards prevent switching an existing Standard installation to Experimental by default.

See [Gateway API v1.6.1 conformance](https://github.com/kubernetes-sigs/gateway-api/tree/v1.6.1/conformance) for upstream tests and certification scope.

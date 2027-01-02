# Gateway API support matrix { #gateway-api-conformance-matrix-v161-target }

rgnix uses the Gateway API v1.6.1 Standard CRDs. This page covers supported features, behavioral checks and integration with the upstream v1.6.1 conformance suite.

## Supported features { #core-extended-feature-status }

| Feature | Scope and limitations |
| --- | --- |
| `GatewayClass` and `Gateway` | Use `rgnix.io/gateway-controller`. Supports both pre-provisioned single-Gateway mode and multi-Gateway auto-provisioning Operator mode (`rgnix operator`, reconciling Deployment/Service, propagating `spec.infrastructure` labels/annotations, and syncing `status.addresses`). Supports HTTP, TLS-terminating HTTPS, TLS passthrough (`Passthrough`), and TCP listeners, frontend client certificate validation (`spec.tls.frontend` / `tls.frontendValidation`), and multi-port listeners (`--gateway-extra-ports`). |
| `HTTPRoute` | Hostname intersection, method, header, query parameter and path matches. Path precedence is exact, longest segment prefix, then regex. |
| `GRPCRoute` | Exact or regex service, method and header matching, HTTP/2, h2c, bidirectional streaming and trailers. |
| `TLSRoute` and `TCPRoute` | L4 TLS SNI passthrough (without TLS termination; exact and wildcard hostnames) and raw TCP proxying with weighted backends, cross-namespace `ReferenceGrant`, and graceful drain. |
| Regex matching | Rust `regex` patterns of 1–512 bytes each, with limits on compiled size and cache size. |
| `ReferenceGrant` | Authorizes cross-namespace Service, TLS Secret, and frontend mTLS CA ConfigMap/Secret references. Changes and revocations trigger reevaluation of existing routes. |
| `BackendTLSPolicy` | Upstream hostname and `subjectAltNames` validation (Hostname wildcard and URI SAN such as SPIFFE), same-namespace CA ConfigMap or Secret, system trust store, upstream PQC policy and separate connection pools per TLS policy. |
| HTTP filters | Request and response header modification, declarative `CORS`, redirects (`301`/`302`/`303`/`307`/`308`), URL rewrites, and up to 4 `RequestMirror` filters per rule. Mirror bodies are limited to 64 KiB with a 500 ms send deadline. |
| Timeouts and retries | `HTTPRoute` supports overall `request` and `backendRequest` deadlines. Retries are off by default. Native `retry.codes`, `attempts` and `backoff` require a CRD with `rules[].retry`, which the v1.6.1 Standard CRDs omit. Request replayability, backend scope and deadlines constrain retries. |
| `RoutePolicy` | This rgnix extension CRD (`rgnix.io/v1beta1`, also serving the deprecated `v1alpha1`) attaches a policy to one HTTPRoute or GRPCRoute in the same namespace. The oldest policy wins. Check `status.ancestors` for the result. |

HTTPS listeners support single and multiple `certificateRefs` (preferring a valid certificate covering the listener hostname while accepting valid wildcard certificates). If the certificate fails to load, the listener stays `Programmed=False` but still reports the number of permitted route attachments and the resolution status of route references.

`parentRef.port` selects any configured HTTP/HTTPS/TLS/TCP port; `rgnix operator` (or `--gateway-extra-ports`) binds multiple listener ports (e.g., `80` + `8080` + `443` + `8443`) on a single Gateway.

Other unsupported features remain `ListenerSet`, `UDPRoute`, `ExtensionRef`, backend-level filters, and standard session persistence fields. See the [Gateway API deployment guide](gateway-api.md) for deployment, timeout and authorization details.

## Behavioral checks and upstream conformance { #running-the-behavioral-gateway-harness }

1. **Multi-node behavior checks.** The [v2.5.0 release workflow](https://github.com/SamuelSupe/rgnix/actions/workflows/release.yml?query=branch%3Av2.5.0+event%3Apush) runs `scripts/gateway_e2e.py` on a multi-node kind cluster, and the dedicated [Gateway API Conformance workflow](https://github.com/SamuelSupe/rgnix/actions/workflows/conformance.yml) deploys `rgnix operator` on `kind` to execute the upstream v1.6.1 suite and publish `gateway-conformance-report.yaml`. See [Production readiness](production-readiness.md) for images, namespaces and checks.
2. **Gateway API v1.6.1 conformance suite (100% live CI pass).** The repository includes a [Go test suite](../tests/gateway-conformance/conformance_test.go) pinned to `sigs.k8s.io/gateway-api/conformance v1.6.1` and a [wrapper script](../scripts/gateway_conformance.py). They support the `GATEWAY-HTTP` and `GATEWAY-GRPC` profiles and generate a standard YAML `ConformanceReport`. In live CI verification on `kind` v1.34 + MetalLB + `rgnix operator` (Experimental CRD channel, [run #53272071363](https://github.com/SamuelSupe/rgnix/actions/runs/53272071363), `195.89s`), the full declared suite passed with **0 failures and 0 skipped**:
   - **`GATEWAY-HTTP` Core:** **37 / 37 passed** (`result: success`)
   - **`GATEWAY-HTTP` Extended:** **36 / 36 passed** (`result: success`, covering all **30** declared extended features including `HTTPRouteCORS` GEP-1767, `HTTPRouteRetry`, `BackendTLSPolicy`, `BackendTLSPolicySANValidation`, `GatewayHTTPSListenerDetectMisdirectedRequests` HTTP 421, `HTTPRoute303/307/308RedirectStatusCode`, and `GatewayFrontendClientCertificateValidation`)
   - **`GATEWAY-GRPC` Core:** **15 / 15 passed** (`result: success`)
   - **`GATEWAY-GRPC` Extended:** **1 / 1 passed** (`result: success`)
   - **Provisional / TCPRoute:** **12 / 12 passed** (`GatewayInfrastructure`, `HTTPRoute303/307/308Redirect`, `HTTPRouteRequestPercentageMirror`, and all 7 `TCPRoute*` tests)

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

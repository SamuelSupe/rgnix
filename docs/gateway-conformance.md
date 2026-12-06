# Gateway API Conformance Matrix (v1.6.1 Target)

`rgnix` targets Kubernetes **Gateway API v1.6.1 standard CRDs**. Upstream conformance certification has **not** yet been completed; this matrix transparently tracks what is implemented and verified today versus what remains for full v1.0 conformance.

## Core & Extended Feature Status

| Area | Feature | Status | Notes |
| :--- | :--- | :---: | :--- |
| **Resources** | `GatewayClass` (`controllerName: rgnix.io/gateway-controller`) | Supported | Rejects `parametersRef` |
| **Resources** | `Gateway` (HTTP & terminating HTTPS, SNI, `allowedRoutes`) | Partial | Pre-provisioned 1-Deployment-per-Gateway; no dynamic infra provisioning |
| **Resources** | `HTTPRoute` | Supported | Hostname intersection, exact/segment prefix/regex matching, precedence |
| **Resources** | `GRPCRoute` | Supported | Exact & regex service/method + header matching, HTTP/2 & h2c duplex streaming |
| **Resources** | `ReferenceGrant` | Supported | Cross-namespace `Service` and TLS `Secret` authorization with live revocation |
| **Resources** | `BackendTLSPolicy` | Supported | Hostname validation, local CA ConfigMap/Secret or `System`, pool isolation |
| **Matching** | `Exact` & `PathPrefix` path matching | Supported | Exact > longest PathPrefix > RegularExpression |
| **Matching** | `RegularExpression` path, header, query & gRPC matching | **Supported (v0.6.0)** | Bounded linear-time RE2 (`<= 512` bytes, no backtracking DoS) |
| **Filters** | `RequestHeaderModifier` / `ResponseHeaderModifier` | Supported | Rejects transport-managed headers |
| **Filters** | `RequestRedirect` / `URLRewrite` | Supported | `ReplaceFullPath`, `ReplacePrefixMatch`, hostname rewrite |
| **Filters** | `RequestMirror` (percent & fraction) | Supported | One mirror per rule, bounded 64 KiB body / 500 ms async dispatch |
| **Reliability** | `HTTPRoute` `timeouts` (`request` & `backendRequest`) | Supported | Absolute end-to-end deadlines through H1/H2/H3/WebSocket final flush |
| **Reliability** | `HTTPRoute` `retry` (`codes`, `attempts`, `backoff`) | **Supported (v0.6.0)** | Method-aware safe retries with bounded upload buffering & backoff |
| **Policy** | Direct Policy Attachment (`rgnix.io/v1alpha1` `RoutePolicy`) | **Supported (v0.6.0)** | Older-wins conflict arbitration, fail-closed validation, `status.ancestors` |
| **Not Yet Supported** | Dynamic multi-Gateway provisioning & arbitrary listener ports | Planned (v1.0) | Required for unmodified upstream conformance suite execution |
| **Not Yet Supported** | `TCPRoute` / `TLSRoute` / `UDPRoute` / `ListenerSet` | Out of scope | L7 HTTP/gRPC/WebSocket/CONNECT focus |
| **Not Yet Supported** | `ExtensionRef`, backend-level filters, session persistence, multiple mirrors/rule | Planned | Tracked for v1.0 conformance |

## Running the Behavioral Gateway Harness

```sh
python3 scripts/gateway_e2e.py --context YOUR_TEST_CONTEXT \
  --namespace rgnix-gateway-qa --image YOUR_TEST_IMAGE:TAG \
  --output gateway-results.json
```

See [`docs/production-readiness.md`](production-readiness.md) for the exact multi-node Kind acceptance gates and remaining production qualifications.

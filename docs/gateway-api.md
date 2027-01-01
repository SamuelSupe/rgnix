# Gateway API

This guide covers **rgnix 2.3** with the **Gateway API v1.6.1 standard CRDs** (and Experimental CRDs for `TCPRoute`/`TLSRoute` where needed). The optional native `HTTPRoute` retry field requires a CRD schema that includes `spec.rules[].retry`. The v1.6.1 standard schema omits this field. See the [Gateway API support matrix](gateway-conformance.md) for implementation limits and the status of upstream conformance testing.

## Deployment model

rgnix supports two Kubernetes Gateway deployment models:

1. **Multi-Gateway Auto-Provisioning Operator (`rgnix operator` / Helm `mode=operator`):** Watches `GatewayClass`, `Gateway`, and `GatewayProxyConfig` (`rgnix.io/v1beta1`) objects (cluster-wide or scoped via `--watch-namespace`, automatically re-probing if `GatewayProxyConfig` CRD is installed after startup), coordinates multi-replica writes through a `coordination.k8s.io/v1` Lease (`--lease-namespace`, `--lease-name`, `--identity`) so rolling upgrades never produce competing SSA writes, reconciles per-Gateway `Deployment`, `Service`, optional `PodDisruptionBudget`, and optional `HorizontalPodAutoscaler` resources through a keyed bounded workqueue with exponential backoff across HTTP/HTTPS/TLS/TCP (and optional HTTP/3 QUIC UDP) ports, propagates `spec.infrastructure` labels/annotations while protecting controller-managed labels, and synchronizes `Gateway.status.addresses`. Data-plane sizing (up to 1000 replicas), `image`, `imagePullPolicy`, `imagePullSecrets`, custom `env`/`volumes`/`volumeMounts`, `strategy`/`minReadySeconds`, custom `probes`, IPv6/dual-stack `runtime.listenHost` (`::`), custom container ports, `runtime.http3`, `runtime.reportReplicas`, resources, scheduling (`nodeSelector`, `tolerations`, `affinity`, `topologySpreadConstraints`, `priorityClassName`), HPA (`autoscaling.enabled` / `autoscaling.externalManaged` — automatically omitting `Deployment.spec.replicas` so HPA stays in control), PDB, graceful shutdown (`preStop` shell-free `rgnix drain-wait`, configurable `drainFile`, and `terminationGracePeriodSeconds`), Service overrides, and runtime tuning are configured declaratively via `GatewayClass.spec.parametersRef` and per-Gateway `Gateway.spec.infrastructure.parametersRef` pointing to `GatewayProxyConfig` (or via Helm `operator.dataPlane.*`, decoupled from operator `replicaCount`). Its HTTP admin listener (`--admin-listen`) exposes `/healthz` (loop liveness), `/readyz` (`503` until initial watch sync completes and watches are healthy; standby readiness is distinct from leadership), `/status`, and `/metrics`. Helm `mode=operator` rejects unsupported `admin.tlsSecret` and `admission.enabled` options at template time, provisions separate least-privilege `ServiceAccount`s and RBAC for the Operator (`<release>`, restricted to `GatewayClass`/`Gateway`/`GatewayProxyConfig`/`Deployment`/`Service`/`PodDisruptionBudget`/`HorizontalPodAutoscaler` plus release-namespace `leases`, with no `Secrets`/`ConfigMaps`/routes access) and per-Gateway data-plane Pods (`<release>-dataplane`, CLI default `rgnix-dataplane`), and isolates each namespace's data-plane `ServiceAccount` to its own namespace by default when `watchNamespaces` is set (`--isolate-data-plane-namespace`, configurable via `rbac.operatorCrossNamespaceWatch`).
2. **Pre-provisioned single-Gateway (`rgnix gateway` / Helm `mode=gateway`):** Each rgnix deployment serves one explicitly bound `namespace/name` Gateway provisioned by Helm. Replicas independently watch resources and publish immutable snapshots, with a Lease selecting the status writer.

The writer preserves other controllers' parent and ancestor entries. It keeps `lastTransitionTime` when the same controller reports an unchanged condition status for the same object, listener or reference. Reconciliation skips the status patch when all managed fields already match.

```sh
kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.6.1/standard-install.yaml
helm upgrade --install edge oci://ghcr.io/samuelsupe/rgnix/charts/rgnix \
  --version 2.3.7 -n edge --create-namespace \
  --set mode=operator --set gateway.className=rgnix
kubectl -n edge rollout status deployment/edge
```

Replace `--set mode=operator` with `--set mode=gateway --set gateway.className=edge` to create a single pre-provisioned `edge/edge` Gateway with an HTTP listener on port 80. Apply an HTTPRoute in `edge` referencing that Gateway and an existing Service, or configure `gateway.listeners[].allowedRoutes` to authorize application namespaces. Set `gateway.createClass=false` to reuse a GatewayClass managed outside this Helm release. The [HTTPRoute example](../examples/gateway.yaml) assumes `stable` and `canary` Services on port 80 in `edge`. The chart installs its bundled `RoutePolicy` CRD on first installation. For existing installations, apply the updated CRD explicitly before using new fields.

The equivalent process command is:

```sh
rgnix gateway --gateway edge/edge --publish-service edge/edge \
  --http-listen 0.0.0.0:8080 --https-listen 0.0.0.0:8443 \
  --http-port 80 --https-port 443 --watch-namespace edge --watch-namespace app
```

External listener ports must match `--http-port` / `--https-port`; socket addresses are fixed for the process lifetime. The chart derives the external ports from `service.httpPort` and `service.httpsPort`. When changing them, also update `gateway.listeners`.

## Supported contract

| Resource / behavior | Current implementation |
| --- | --- |
| GatewayClass | `controllerName: rgnix.io/gateway-controller`; matching classes receive Accepted status; supports `rgnix.io/GatewayProxyConfig` `parametersRef` (other kinds rejected with `InvalidParameters`) |
| Gateway | HTTP, terminating HTTPS (with frontend mTLS via `spec.tls.frontend`), TLS `Passthrough`, and TCP listeners; multi-port bindings (`rgnix operator` / `--gateway-extra-ports`); per-Gateway `infrastructure.parametersRef` (`rgnix.io/GatewayProxyConfig`); `rgnix.io/require-security-policy: "true"` baseline deletion guard; hostname-specific listener isolation |
| Listener authorization | Same, All and namespace label Selector; allowed route kinds; parentRef sectionName and port |
| HTTPRoute | Exact, segment PathPrefix, and bounded linear-time `RegularExpression` path/header/query matches; method matching; native `rule.retry` (`codes`, `attempts`, `backoff`) |
| Route precedence | Specific hostname, Exact > longest PathPrefix > RegularExpression, method, header/query specificity, creation time, namespace/name and rule order |
| GRPCRoute | Exact and `RegularExpression` service/method and header matching, case-insensitive recognition of `application/grpc` and `application/grpc+…`, HTTP/2 and h2c, unary and bidirectional streams, trailers |
| TLSRoute & TCPRoute | L4 TLS SNI passthrough (zero TLS termination, exact & wildcard hostnames, PQC-sized ClientHello support) and raw TCP proxying (`v1`/`v1alpha2` CRD discovery) with weighted backends and `ReferenceGrant` |
| Backend references | Numeric Service ports, ready/non-terminating IPv4/IPv6 EndpointSlice addresses; Service UID ownership checks |
| Traffic split | Relative Service weights independent of each Service's endpoint count; zero weight receives no traffic |
| HTTP filters | RequestHeaderModifier, ResponseHeaderModifier, declarative `CORS`, RequestRedirect, URLRewrite, and up to 4 `RequestMirror` filters per rule; validated literal header values, full/prefix path replacement |
| Timeouts | HTTPRoute request and backendRequest transaction deadlines, including continuously streaming responses; zero disables that deadline |
| Change validation | Management preflight for Gateway, HTTPRoute, GRPCRoute and RoutePolicy. Optional TLS validating admission for selected Gateway, HTTPRoute and GRPCRoute changes |
| Publication | Optional per-Pod Lease reports and expected-digest/minimum-replica CLI gate |
| Cross-namespace references | ReferenceGrant for Service and TLS Secret references, reevaluated on deletion or modification |
| TLS | One Secret per HTTPS listener, multiple SNI certificates across listeners; certificate/key validation and live replacement/revocation |
| Backend TLS | BackendTLSPolicy with Service / named-port targets, hostname verification, same-namespace CA ConfigMap/Secret or System trust |
| Route policy | Typed [`rgnix.io/v1beta1` `RoutePolicy` CRD](route-policy.md) (deprecated `v1alpha1` dual-served) or `rgnix.io/*` annotations for JWT, external auth, local/Envoy RLS rate limits, caching, request buffering/retries, rollouts and logging |
| Status | GatewayClass Accepted; Gateway/listener Accepted, Programmed, ResolvedRefs; route parent Accepted and ResolvedRefs; observedGeneration and stable transition timestamps |
| RGL | `rgnix.io/script: configmap/main.rgl`, request-body inspection annotations, max-body annotation; aliases `service:port` and `namespace/service:port` for that rule's authorized backends |
| Governance | Namespace watch restrictions, administrator quota/domain policies, request/plugin permits, body/time limits and existing global budgets |

A Gateway needs at least one accepted listener. Each listener reports the permitted subset of `HTTPRoute` and `GRPCRoute` in `supportedKinds`. Unsupported kinds produce `ResolvedRefs=False` with reason `InvalidRouteKinds`. An HTTPS certificate must cover the listener hostname when one is specified. Check `Programmed` before sending traffic. An unprogrammed listener can still report attached routes and their reference status.

Gateway wildcards can cover multiple DNS labels. An exact hostname listener with no matching route does not fall back to a broader listener. The upstream Host is preserved unless URLRewrite changes it. Request header operations run before plugin header edits; trace propagation remains owned by the existing tracing layer. Framing, hop-by-hop and Host header modifier operations are rejected; use URLRewrite for hostname changes.

Invalid or unauthorized backend references retain their configured weight and return 500 for that share of traffic. A valid Service with no ready endpoints returns 503. Gateway routes stream requests without retries by default. A supported `HTTPRoute` rule can opt in with `retry`. `attempts` counts retries after the initial attempt (1–16, default 1). The default status codes are 502, 503 and 504, and the maximum configured backoff is 30 seconds. Retries prefer untried addresses of the selected backend. An HTTP status retry can reuse an eligible address after all eligible addresses have been tried. A configured HTTP retry code alone does not trigger passive endpoint ejection. Transport failures still count toward passive ejection, and transport retries require an untried address. See [request buffering and retry rules](proxy-request.md). Redirects retain query strings; prefix replacement respects path segment boundaries.

Accepted plugin source, route specification and policy annotations are checkpointed asynchronously into controller-namespace ConfigMaps. Fresh replicas can rebuild the last accepted source when the live plugin fails compilation. Checkpoints bind the Gateway UID, route kind/UID and source ConfigMap UID; a missing or recreated source cannot inherit deleted code. Current quotas, domain/parent authorization, ReferenceGrants, Secrets and endpoints are always rechecked. An unavailable authentication dependency keeps its authorized route match as a 500 response, preventing fallback to a broader public route. Route/source deletion removes stale checkpoints. Monitor `rgnix_checkpoint_healthy` / `rgnix_checkpoint_errors_total` and permit controller-namespace ConfigMap CRUD; persistence is asynchronous and a change not yet checkpointed is not crash-durable. Back up this namespace along with the Gateway resources.

Administrator `max_ingresses` counts HTTPRoute/GRPCRoute objects in this mode; `max_routes` counts their expanded host/listener/match entries. `max_backends` counts distinct Service-port references. Explicit administrator domain grants also apply. Gateway allowedRoutes controls cross-namespace attachment; it is not inferred from an IngressClass.

## Standard mirror and timeouts

```yaml
rules:
  - matches:
      - path: {type: PathPrefix, value: /checkout}
    backendRefs:
      - {name: checkout, port: 80}
    timeouts:
      request: 5s
      backendRequest: 2s
    filters:
      - type: RequestMirror
        requestMirror:
          backendRef: {name: checkout-shadow, port: 80}
          percent: 10
```

Use `fraction: {numerator: 1, denominator: 10}` instead of `percent` for a rational sample; the default denominator is 100. Omitting both mirrors every eligible request; zero mirrors none. Up to 4 `RequestMirror` filters are supported per rule. The reference uses the same Service, ReferenceGrant and BackendTLSPolicy validation as primary traffic, consumes namespace backend quota, and requires `allow_mirroring` when an administrator tenant policy is configured. When a platform `SecurityPolicy.spec.mirrorBaseline` or `tenancy.mirror_policy` is active (default `enforceOnGatewayApiMirrors: true`), standard Gateway API `RequestMirror` targets are also governed by destination allowlists (`allowedTargetNamespaces`/`allowedTargetServices`), mandatory credential header stripping, query/JSON redaction, and `omitBody` — rejecting disallowed targets fail-closed with `PolicyLocked`. An invalid reference sets `ResolvedRefs=False` and disables the mirror while preserving valid primary traffic. It does not authorize RGL to select that Service as a primary backend.

The mirror preserves the forwarded path, Host, edited headers and complete request body. It is asynchronous, has a 64 KiB body cap and a 500 ms deadline, and shares the global/namespace mirror permits. Oversized bodies, WebSocket and gRPC are skipped and counted. It cannot be combined with an annotation-based traffic-policy mirror. Mirror failure never retries or fails the primary request. These bounds mean arbitrary large streaming requests are not guaranteed to be mirrored.

`request` starts after request headers have been read, before authentication, body inspection and request plugins. `backendRequest` starts when dispatching to the selected upstream, including connection establishment, request upload and response streaming. The earlier deadline wins. The deadline is absolute: a trickling response does not reset it. Expiry before response headers produces 504; after headers have been sent it terminates the stream. Expiry never starts another upstream attempt. These deadlines are separate from idle connect/read/write timeouts and do not bound reading the initial client headers.

The proxy checks the absolute deadline again before handing off a successful response. When a delayed task observes both an upstream response and an expired deadline, it returns 504 while final headers are still unsent.

On Hyper, an error response generated after the operation deadline has expired gets a separate, nonrenewing delivery budget equal to `send_timeout`. This allows the 504 to reach a reading client without reusing an already expired clock. It does not restart upstream work. The error response retains its permits until delivery or cancellation, and a blocked final flush remains bounded. An ordinary upstream timeout must not reset an otherwise writable HTTP/2 connection or its sibling requests.

On Hyper, these same absolute deadlines continue through WebSocket upgrades, including tunnel establishment and bidirectional transfer. An upgrade does not restart either clock, and active tunnel traffic does not extend them. Expiry closes both directions and releases request/backend concurrency permits; it cannot replace an already-sent upgrade response with a 504. Explicit `0s` keeps the corresponding absolute deadline disabled.

For ordinary HTTP/2 responses, the absolute deadline also runs while waiting for the downstream flow-control window, even when a body chunk is already buffered. Expiry resets only the affected stream and releases its request/backend concurrency permits. Other streams on the connection continue independently. The separate `send_timeout` remains an idle limit for blocked DATA writes.

The deadline continues until the final transport flush. If completed responses are stuck in the shared TCP/TLS output queue, expiry aborts that connection and releases its pending request/backend permits. This connection-level cancellation is necessary because already serialized output cannot be withdrawn per stream; bytes still queued in the socket are discarded. Successful flushes disarm this timer. Responses without an absolute deadline retain their existing I/O limits.

HTTP/3 responses use the same earlier absolute deadline across informational 102/103 headers, final response headers, DATA, trailers and stream completion, including QUIC send-capacity waits. If an informational header section is blocked when the deadline expires, the partially written section is cancelled with the stream; a completed informational response can still be followed by a final 504. Deadline expiry resets the affected stream with `H3_REQUEST_CANCELLED` and releases its permits while leaving other streams usable. Accepted CONNECT/WebSocket tunnels propagate guarded-tunnel cancellation to the QUIC bridge, interrupting blocked writes and discarding its unsent buffered bytes before a peer can resume them. Explicit `0s` disables the absolute timer without disabling the independent send timeout.

HTTP/3 sends queued 102 and 103 responses in order before the final response, including when the upstream sends them together.

Durations use Gateway API units `h`, `m`, `s`, `ms`. `backendRequest` cannot exceed a finite `request`; explicitly disabling backendRequest while request is finite is rejected. `0s` disables that absolute deadline; independent I/O and administrator limits remain. Omitted deadlines are unset. Administrator `max_timeout_seconds` caps configured finite deadlines as well as existing I/O limits; it does not create an absolute deadline when none is configured. Long-lived SSE/WebSocket routes should choose budgets deliberately. GRPCRoute `timeouts` are rejected because this field is not part of its supported schema.

## Gateway preflight and admission

`POST /v1/validate-gateway` accepts a complete v1 Gateway, HTTPRoute or GRPCRoute, or an `rgnix.io/v1beta1` (or deprecated `rgnix.io/v1alpha1`) RoutePolicy object and returns `valid`, `errors`, `warnings`, `base_version` and `diff`. It runs the controller compiler against an isolated copy of the current cached Services, grants, Secrets, scripts and policies. It never publishes or writes Kubernetes resources. A bad candidate plugin cannot hide behind last-good recovery. A namespace reader/writer may preview routes in its scope; previewing Gateway changes requires a global writer because listeners affect other namespaces.

```sh
curl --fail-with-body -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' --data-binary @route.json \
  http://127.0.0.1:9090/v1/validate-gateway
```

Enable Helm `admission.enabled` with `tlsSecret` and `caBundle` as for Ingress. In Gateway mode the chart registers `/admission/gateway` for Gateway, HTTPRoute, GRPCRoute and `rgnix.io` (`v1beta1`, `v1alpha1`) RoutePolicy CREATE/UPDATE operations in the watch namespaces and the controller namespace. Kubernetes CEL matchConditions filter Gateway and Route ownership before contacting the webhook, so outages do not block unrelated Gateways or routes; for RoutePolicy, `/admission/gateway` skips policies whose target route belongs to another Gateway and otherwise validates both the policy and its target route strictly (emitting a non-blocking deprecation warning for `v1alpha1`). Admission and optional Admin (`admin.tlsSecret`) certificate/key files reload atomically without restarting Pods; rotate CA trust with overlapping old/new bundles as described in [governance](governance.md). Controller-owned rollout annotations on routes remain protected. DELETE remains effective. Preflight is a point-in-time validation, not a reservation or atomic multi-resource transaction. Monitor both admission and controller outcomes when dependencies change after validation.

Bootstrap first enablement in two phases: start the TLS server with `admission.register=false`, wait for the Deployment, then register the webhook. Otherwise Helm can register a fail-closed webhook before its Service is ready and block creation/update of its own Gateway. Put the certificate settings and `admission.enabled: true` in `admission-values.yaml`:

```sh
helm upgrade --install edge charts/rgnix -n edge --create-namespace \
  -f gateway-values.yaml -f admission-values.yaml \
  --set admission.register=false --wait --timeout 180s
helm upgrade edge charts/rgnix -n edge --reuse-values \
  --set admission.register=true --wait --timeout 180s
```

`register` defaults to true for compatibility. Setting it false on an existing registered installation removes the webhook; this switch is for initial bootstrap, not routine certificate rotation. The two-phase flow never uses `failurePolicy: Ignore`. Helm continues to own the webhook so uninstall removes it normally.

See [replica publication](publication.md) for `GET /v1/fleet`, `rgnix wait` and failure states, and [production acceptance](production-readiness.md) for executed scope and repeatable gates.

## BackendTLSPolicy

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: BackendTLSPolicy
metadata:
  name: checkout-tls
  namespace: app
spec:
  targetRefs:
    - group: ""
      kind: Service
      name: checkout
      sectionName: https
  validation:
    hostname: checkout.internal.example.com
    caCertificateRefs:
      - group: ""
        kind: ConfigMap
        name: checkout-ca
```

The CA object contains `ca.crt`. One Service target per policy is supported; omit sectionName for all its ports. Use `wellKnownCACertificates: System` instead of CA refs for public/system trust. Cross-namespace CA refs, subjectAltNames overrides and implementation-specific options are rejected. At most eight CA refs and a 1 MiB combined bundle are accepted. An invalid attached policy fails closed; an older policy wins conflicts for the same target, and a port-specific policy takes precedence over a Service-wide policy. TLS settings override route CA/SNI annotations for that backend; route client identity and protocol selection remain available. CA/SNI changes separate connection pools. Removing a policy restores the route's declared transport, so retain `appProtocol: https` when plaintext must never be allowed.

## Boundaries

Remaining unsupported Gateway API features are addresses override, `parametersRef`, `ListenerSet`, `UDPRoute`, session persistence, backend-level filters, and `ExtensionRef`. See the full [Gateway API conformance matrix](gateway-conformance.md). Gateway backends use cleartext HTTP/1.1 by default; GRPCRoute and Services declaring `appProtocol: kubernetes.io/h2c` use h2c. A Service declaring `appProtocol: https` requires a usable TLS policy or explicit HTTPS backend annotation; it cannot silently fall back to plaintext. Unsupported fields and filters receive status diagnostics.

The same [application annotations](product-features.md#ingress-应用注解) now apply to HTTPRoute and GRPCRoute, except frontend client-certificate annotations (rejected explicitly). JWT and external authentication resolve same-namespace dependencies; secret/endpoint withdrawal remains effective during plugin recovery. `auth-service` uses the existing HTTP auth-Service contract. With `traffic-policy`, every target and mirror must appear as a same-namespace numeric-port Service backendRef in every affected rule. A zero-weight ref may declare a mirror-only Service; traffic-policy weights govern the primary split. Missing or unauthorized rollout references fail the rule closed. Mirroring uses the existing bounded HTTP mirror implementation; gRPC/WebSocket and oversized streaming bodies are skipped, with counters. Standard RequestMirror uses the same bounded transport; it does not require a duplicate primary backendRef.

Rollout progress and rollback revision persist on the owning Route. `POST /v1/rollouts` accepts an optional `kind: HTTPRoute|GRPCRoute|Ingress` to disambiguate namespace/name; existing unambiguous commands remain compatible. Reader/writer roles, namespace scope, auditing, approval, pause/resume, stable cohorts and [external metric rollback](governance.md#外部指标门禁) apply. Local rate limits and namespace quotas apply independently per controller process; see [rate-limit scope](shared-rate-limits.md). Gateway mode has its own preflight endpoint and webhook described above. Authenticated request simulation uses the active Gateway match and forwarding rules, with deterministic weight samples.

Controller watch/cache/Lease metrics retain their existing `rgnix_ingress_*` names for compatibility; the `kind` label identifies Gateway resources. Configuration diagnostics and update duration also cover Gateway mode. `rgnix_ingress_selected_resources` specifically describes Ingress selection.

## Reproduce behavioral validation

```sh
docker build -t rgnix:gateway-qa .
docker build -f scripts/fixtures/gateway-grpc.Dockerfile -t rgnix:gateway-grpc-fixture .
python3 scripts/gateway_e2e.py --context orbstack \
  --namespace rgnix-gateway-qa --image rgnix:gateway-qa \
  --output gateway-results.json
```

The test owns the explicitly named namespace and a `-peer` namespace, and retains them for inspection. Use dedicated names. Release CI runs the same behavioral checks on Kind before distribution. This harness is not the upstream Gateway API conformance suite.

For Agent-Native traffic experimentation checks (auto-staining, declarative `params.json` shadow rules, `MirrorGuard`, `RoutePolicy.status` convergence, and admission guardrails), also run `python3 scripts/agent_gateway_e2e.py`. Release CI runs the Gateway and Agent Gateway suites before publishing. See [Agent-Native Traffic Gateway](agent-gateway.md) and [v2.0.0 release notes](releases/v2.0.0.md).

Specification: [Gateway API v1.6.1](https://github.com/kubernetes-sigs/gateway-api/releases/tag/v1.6.1), [implementer guidance](https://gateway-api.sigs.k8s.io/guides/implementers-guide/).

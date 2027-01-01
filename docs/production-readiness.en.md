# Production readiness and release gates

The [v2.3.7 release notes](releases/v2.3.7.md) (building on [v2.3.6](releases/v2.3.6.md), [v2.3.5](releases/v2.3.5.md), [v2.3.4](releases/v2.3.4.md), [v2.3.3](releases/v2.3.3.md), [v2.3.2](releases/v2.3.2.md), [v2.3.1](releases/v2.3.1.md), and [v2.3.0](releases/v2.3.0.md)) detail deep cross-subsystem generalization across the data plane, control plane, ACME, JWT/external auth, rollout metrics, Operator/Gateway/Ingress, XDP, diagnostics, and Helm (pluggable `ManifestMutator` / `AcmeStorage` / `MetricProvider` / `run_cli_with_runtime_extensions`, RFC 8555 EAB & private ACME allowlists, cross-family multi-alg/multi-aud JWT & extended external auth, `POST`/header rollout metric gates, active TCP/HTTP probe hysteresis & sticky cookie options, named `--allowed-secret-name` polling & least-privilege Operator RBAC, multi-cert `certificateRefs` / `Opaque` TLS secrets / `ConfigMap.binaryData` CA / `subjectAltNames`, `DELETE` & L4/policy `AdmissionHook` coverage, host-endian XDP & HTTPS `xdp status`, plus `RuntimeTunables` registration for 22 new `RGNIX_*` tunables) — building on the unified `rgnix::ext` / `rgnix::cli` library embedding architecture, central `RuntimeTunables` registry, contract/rule-driven `verify_rgl` fuzzing, configurable `--controller-name` / `--field-manager`, standalone `defense::cli` `flock` locking + encrypted/audited history, `v2.3.5` ACME/metric-gate SSRF & IMDS hardening, zero-hardcode runtime overhaul, dynamic jemalloc arenas, multi-SNI `rustls` resumption, shell-free `rgnix drain-wait`, bounded AutoLoop experiment metrics, lock-free `PreEncodedHead` hot response cache, zero-copy WAF fast-path evaluation, strict multi-tenancy (`profile: "strict"`), least-privilege Secret RBAC, `RGL1` gossip fault contract, fail-closed `SecurityPolicy.spec.freshness`, `--plugin-trust-policy-file`, `--history-dir` encryption/reference mode, and the HA Multi-Gateway Operator. Check the [tagged release workflow](https://github.com/SamuelSupe/rgnix/actions/workflows/release.yml?query=branch%3Av2.3.7+event%3Apush) for native Linux amd64 and arm64 builds, regression results and Gateway behavior checks. The workflow uses kind to verify Kubernetes behavior. Validate 24-hour stability, capacity in your environment and physical failure domains separately.

See [Performance status and reproduction](performance.md) and the [v1.0.0 vs. NGINX 1.28.0 benchmark report](validation-rgnix-1.0-nginx-2026-12-08.md) for measured throughput, Cachegrind instruction counts, and Kubernetes soak baselines. Always interpret historical measurements in the context of their builds, hardware and workloads.

## Repeatable behavior checks

Run backend validation on Linux. You can use OrbStack on a development machine.

```sh
bash scripts/check.sh
cargo clippy --locked --all-targets -j 2 -- -D warnings
cargo build --release --locked -j 2
python3 scripts/agent_gateway_e2e.py target/release/rgnix
```

`check.sh` covers HTTP/HTTPS, HTTP/2, WebSocket/SSE, streaming bodies, client cancellation, disconnects without replay, configuration recovery, logging/OTLP, access policies, migration and local rate limits. `scripts/agent_gateway_e2e.py` verifies version tagging, spoofed header removal, declarative rule precedence, mirror policies, stop switches, CLI and MCP behavior.

The suite runs a real gateway and HTTP backends against a simulated Kubernetes API. It scrapes [experiment metrics](metrics.md#experiment-metrics) for primary, canary and shadow traffic. It checks HTTP 500 versus timeout, request bytes, latency histograms, in-flight gauges, mirror drops, warmup and ID rotation with a one-experiment limit. Verify Kubernetes watches, RBAC, admission and multiple replicas in a real cluster separately.

A separate real-socket suite tests total response delivery deadlines. It covers blocked final TCP/TLS flushes, insufficient QUIC send capacity, the earlier of the request and backendRequest deadlines, and explicit disabling. It verifies complete 504 responses and sibling stream isolation across HTTP/1, HTTP/2 and HTTP/3, error delivery budgets, HTTP/3 informational headers and cancellation of CONNECT/WebSocket sends. Expired tunnel data must stay unsent after flow control recovers. The fixture attaches Gateway policies to file-based routes through the public API and runs the production data plane. Kubernetes watches need separate validation.

```sh
cargo build --locked --features http3,jemalloc,io-uring --example gateway_deadlines -j 2
python3 -m venv .local/protocol-venv
.local/protocol-venv/bin/pip install -r scripts/requirements-protocols.txt
.local/protocol-venv/bin/python scripts/deadline_regressions.py target/debug/examples/gateway_deadlines --http3
```

Pin the standard Gateway API v1.6.1 CRDs. Build an image from the current source and the fixture image from `scripts/fixtures/gateway-grpc.Dockerfile`, then run the following command.

```sh
python3 scripts/gateway_e2e.py --context YOUR_TEST_CONTEXT \
  --namespace rgnix-production-qa --image YOUR_TEST_IMAGE:TAG \
  --soak-seconds 600 --scale-routes 200 --output gateway-results.json
```

Use a test cluster only. The script reuses only the two test namespaces with its own labels and leaves them for inspection. It intentionally creates invalid routes and revokes authorization. Never run it in an application namespace. The admission phase creates a cluster-wide webhook configuration for this Helm release. During cleanup, uninstall the release before deleting the test namespaces and dedicated GatewayClass so the webhook cannot point to a deleted Service.

The mixed workload includes HTTP GET, TLS GET, RGL request and response hooks, and full POST forwarding with body prefix inspection. OTLP logs and traces are enabled. The continuity check reuses HTTP/1.1 connections and opens a new connection for the next request after `Connection: close`. Failed requests are never retried. Each of six workers sends up to 40 requests per second, for a total limit of 240. The test explicitly enables `shutdown.enabled`. It updates a plugin and replaces a controller Pod under load, then requires replicas to converge again. Separate checks hold an old request open across a plugin update to verify snapshot continuity and require a gRPC HTTP/2 stream to finish as its Pod terminates. Output includes request counts, sample errors, P99 for the latest 3,000 successes per worker and `full_run_latency` for all successful requests. The full-run histogram uses 100 µs buckets and reports P50/P95/P99 upper bounds, the exact maximum and the number of requests exceeding three seconds. Percentiles in the overflow bucket are null. Failures are counted separately and excluded from successful-request percentiles. Both origin and load generator use Python. This run tests continuity, so measure peak gateway throughput separately. Long-idle connections and indefinite streams still close when the shutdown budget expires. Clients must follow their application's reconnect and idempotency rules.

`--soak-seconds` accepts 0..86400. Zero skips mixed traffic. `--scale-routes` accepts 1..2000 and adds that many HTTPRoutes to the baseline routes. This does not establish maximum capacity. The load phase sets the tenant rate budget to 10,000 per second. Rate limits and isolation have separate checks. A 429 also fails the continuity check.

The namespace rate regression verifies the [current per-process contract](shared-rate-limits.md) on each replica. Two routes in one namespace exhaust that replica's combined burst allowance. A second replica still has its full burst, and other namespaces are unaffected. The old cross-replica token bucket is no longer required.

### Kubernetes capacity and tail latency

Use the same product image for a native wrk capacity matrix on a dedicated three-node test cluster. Build and load the fixture image from `scripts/fixtures/gateway-capacity.Dockerfile`, then run the following command.

```sh
python3 scripts/gateway_capacity.py --context YOUR_TEST_CONTEXT \
  --namespace rgnix-capacity-qa --image YOUR_TEST_IMAGE:TAG \
  --fixture-image YOUR_CAPACITY_FIXTURE:TAG \
  --seconds 30 --warmup 5 --rounds 3 --concurrency 16 64 256 1024 \
  --output capacity-results.json
```

The fixture places two Hyper replicas on separate worker nodes. Each has two workers, limits of 2 CPUs and 512 MiB, and 201 routes. The NGINX origin and wrk client run on the control-plane node, each limited to 4 CPUs and 1 GiB. HTTP/1 keepalive requests traverse ClusterIP, responses are 1 or 16 KiB, and access logs keep the default stdout destination. A single trusted load-generator IP gets a budget of 16,384 connections and 4,096 pending handshakes. The automatic default caps pending handshakes per IP at 16 and may reject bursts of new connections. Keep those rejections separate from data-plane capacity measurements. This fixture setting leaves the product defaults unchanged. Before each window the fixture checks the full response from the Service and each replica. It records wrk latency, all error counts, per-second RSS, file descriptors, budgets, connection and request metrics, CPU and cgroup throttling. Direct-origin measurements before and after the run help identify bottlenecks in the origin or load generator. TLS, RGL and OTLP are disabled. Measure capacity for mixed application traffic separately.

Three rounds with identical images alternate the order of concurrency levels. All windows are retained, including warmups and failures. The provisional limits per measured window are errors/completed requests ≤ 0.1% and P99 ≤ 50 ms. For repeatability, both throughput and P99 must have CV and range/median ≤ 10%. Record every failed gate in the report. Script completion only confirms that measurements finished. wrk produces closed-loop traffic and derives percentiles from its corrected histogram. This cannot establish queueing latency at a fixed arrival rate or production capacity. Avoid other simultaneous stress tests. Background contention can still occur on a shared physical host. The script retains the test namespace and Helm release. Follow the same cleanup order as for the behavior fixture above.

## Multi-node CI

The [release workflow](../.github/workflows/release.yml) pins kind v0.30.0 and Kubernetes v1.34.0 with [one control-plane node and two workers](../examples/kind-production.yaml). `--require-multiple-nodes` enables the chart's hard `requireMultipleNodes` constraint and fails unless controller replicas actually run on at least two nodes. The constraint distinguishes revisions by pod-template-hash so old Pods cannot mask co-location of a new revision during a rolling update. Tagged releases run at least 120 seconds of mixed traffic and add 200 routes for scale testing. Manual runs allow 120..3600 seconds and up to 2,000 routes. The workflow keeps JSON results as artifacts and blocks later release steps on failure.

Multiple kind nodes may share one host. This gate verifies cross-node routing, configuration propagation, Pod replacement and graceful rolling updates. Physical node power loss, network partitions and cloud LoadBalancer behavior require separate tests. Report BLOCKED if the environment cannot pull images or start. Never count unexecuted checks as passing.

## Gateway API behavior and conformance

The repository suite checks mirroring sample rates and authorization, absolute timeouts, status, preflight, admission, TLS, gRPC, recovery and revocation against pinned CRDs. The upstream conformance suite is separate. Upstream v1.6.1 is pinned at `8bb74df00e56ec8f944d48c25e6c1c9c2f6848e3`. See the [official tests](https://github.com/kubernetes-sigs/gateway-api/tree/v1.6.1/conformance).

Full conformance requires the test suite's multi-Gateway topology, additional listener ports and currently unsupported standard features. Each Deployment currently binds to one preconfigured Gateway. Passing a subset after filtering or skipping unsupported cases does not establish full conformance. rgnix is not certified.

## Environment-specific checks before production

On the target hardware, CNI, load balancer and telemetry backend, record the binary or image digest, node resources, route and plugin counts, traffic mix, duration, errors, P99, CPU, RSS, file descriptors, queues and telemetry drops. Cover at least the following scenarios.

- A 24-hour mixed application workload and other tenants' latency while one tenant exceeds its budget.
- Node failure across two or more failure domains, API Server disconnects, rolling Pod updates, and EndpointSlice and certificate rotation.
- Update latency and memory growth at the largest expected route, certificate and script counts.
- Telemetry platform outages and recovery time, plus local rate allocation and overload protection after replica scaling.
- Configuration compatibility before and after upgrades and during rollback, plus XDP/CNI coexistence and performance on physical NICs.

Use the [replica publication gate](publication.md) to confirm that enough replicas adopted the target digest. Keep separate application health checks, since matching configuration alone cannot prove that requests succeed. Only mark these checks complete once they have actually run.

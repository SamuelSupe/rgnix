# Deployment and operations

A separate administrator process or DaemonSet loads optional [RGL XDP ingress filtering](xdp.md). The HTTP Deployment keeps its non-root identity and tenant isolation. XDP supports precompiled artifacts, automatic ConfigMap updates, rule metrics, optional persistent mounts and per-node history rollback. Helm `xdp.enabled` defaults to false. To enable it, specify a supporting image, a policy ConfigMap and the target nodes.

## Standalone service

```sh
rgnix check -c /etc/rgnix/nginx.conf
rgnix serve -c /etc/rgnix/nginx.conf --admin 127.0.0.1:9090 --threads 2
# Signal the running process after updating files
kill -HUP PID
kill -TERM PID
```

SIGHUP rereads includes, certificates and scripts on the control thread and publishes a snapshot once all succeed. A bad configuration increments the failure counter and retains the current version. You can reload TLS key exchange policies if listener addresses, TLS enablement, HTTP/2, HTTP/3 and PROXY protocol listener settings stay unchanged. Listener changes require a restart. See [TLS configuration](tls-pqc.md) for hybrid post-quantum key exchange. The CLI sets the thread count, which also requires a restart to change. SIGTERM starts graceful shutdown. After a default 5-second grace period, the process waits up to 25 seconds for active requests to finish before closing the runtime. Persistent connections and gRPC streams drain within the configured budget during Pod termination; connections exceeding the budget close. Clients remain responsible for reconnection and idempotency after Pod termination. File-mode Hyper can switch to an untried upstream under the [request policy](proxy-request.md).

Relative root, include, certificate, script and log paths resolve from the main configuration directory. Mounting the example directory read-only requires no extra data volumes. Logs default to stdout/stderr. Create writable directories before using file logs. Loading checks that explicit error logs can be opened. Access logs open on demand. Both use bounded background queues. `rgnix_log_rotation` supports size and UTC time rotation, retention and gzip. SIGUSR1 reopens files for external logrotate. A successful standalone SIGHUP also applies rotation policies and reopens files. Failed reloads keep the previous configuration. See [Local logs and rotation](log-rotation.md).

Since v0.5.0, connection tasks stay on their assigned workers, while HTTP/2 streams can run on different workers. Upstream pools are isolated by worker and TLS policy. `--threads` sets workers per data plane listener service. The total process thread count is higher. Each worker's blocking pool uses up to two threads. As worker count grows, workers share the original 16-thread budget with at least one thread per worker. Pools create threads on demand. Management and background services have separate runtimes. Process and tenant request and plugin budgets remain shared. Worker affinity reduces task migration but may distribute a few long-lived connections unevenly. Smaller blocking pools protect socket scheduling. Measure queueing on cold file storage in your deployment. Adding listeners increases thread and connection pool costs. Size CPU, thread counts, memory and request budgets together.

Standalone mode supports `--shutdown-grace-seconds` (0..3600) and `--shutdown-timeout-seconds` (1..86400). With `--drain-file /path/to/marker`, an administrator can create the file to make `/readyz` return 503 while `/healthz` stays live and `rgnix_draining` becomes 1. Subsequent HTTP/1.1 responses carry `Connection: close`. The marker does not immediately interrupt established WebSockets. Removing it cannot cancel draining. Remove old markers before starting. On SIGTERM, HTTP/2 uses Hyper's GOAWAY and stream draining flow. Streams exceeding the total shutdown budget close.

Helm disables `shutdown.enabled` by default. When enabled, `preStop` invokes the shell-free `rgnix drain-wait --file <path> --sleep <seconds>` subcommand to touch the drain marker in a dedicated `emptyDir` (configurable via `shutdown.drainFile` or `GatewayProxyConfig.spec.shutdown.drainFile`, compatible with distroless images without `/bin/sh`) and wait `shutdown.preStopSeconds` (10 seconds by default). Kubernetes then sends SIGTERM. Default budgets are 5 seconds for process grace, 25 seconds for request draining and 60 seconds for Pod termination. Leave time to flush OTLP and local log queues when changing these values. Long-lived connections close when the drain budget expires.

## Container images

The multi-stage `Dockerfile` uses Rust 1.100.1 and Debian 13 (Trixie) with a pure `rustls + aws-lc-rs` TLS/crypto stack (zero `libssl3` runtime dependency) and build-time embedded CO-RE XDP objects (`RGNIX_XDP_REQUIRE_BUILTIN=1`). The runtime user is non-root with UID/GID 10101. Rust dependencies use `--locked`. For minimal role-specific images, build focused targets with granular Cargo features (`rgnix-proxy`, `rgnix-operator`, `rgnixctl`). Build environments with enterprise TLS roots can use a BuildKit secret while keeping certificate verification enabled.

```sh
docker build --secret id=build_ca,src=/path/to/ca-bundle.pem -t rgnix:2.4.0 .
```

A dual-architecture OCI image requires buildx and local or remote builders for the target architectures.

```sh
docker buildx build --platform linux/amd64,linux/arm64 \
  -t YOUR_REGISTRY/rgnix:2.4.0 \
  --output type=oci,dest=rgnix-2.4.0.oci.tar .
```

For local single-architecture loading use `docker build` or buildx `--load`. Regular CI builds images on native amd64 and arm64 runners without pushing them. The Release workflow publishes the signed `ghcr.io/samuelsupe/rgnix:2.4.0` image and OCI chart after both architectures and Kubernetes Gateway checks pass. See [Release engineering](releases.md). Build caches are separate per architecture. The build explicitly recompiles the project crate to prevent source mtimes from causing reuse of stale binaries.

Enable `reportReplicas: true` and use [replica publication status and the CLI wait command](publication.md) to confirm that all replicas adopted the target configuration.

For production clusters, consider `requireMultipleNodes: true` (Kubernetes 1.30+, at least two replicas). The chart uses hard topology constraints grouped by Deployment revision. It limits skew to one across at least two schedulable nodes. Without enough nodes, Pods remain Pending. Rolling upgrades still permit temporary overlap between old and new revisions. The default is off for single-node development, so two replicas alone cannot guarantee availability across node failures. The application Service, PDB, admission and replica discovery select only the HTTP controller, excluding XDP node agents from the same release. See [Kubernetes topology spread constraints](https://kubernetes.io/docs/concepts/scheduling-eviction/topology-spread-constraints/).

Gateway API supports both a dedicated `rgnix gateway` command (Helm `mode=gateway`) and the Multi-Gateway Auto-Provisioning Operator `rgnix operator` (Helm `mode=operator`, which coordinates multi-replica writes via Lease leader election, validates unsupported `admin.tlsSecret`/`admission.enabled` values at Helm template time, splits least-privilege `ServiceAccount` / RBAC between the Operator `<release>` and provisioned data-plane Pods `<release>-dataplane`, and isolates per-namespace data-plane RBAC by default when `watchNamespaces` is set). See [Gateway API](gateway-api.md) for CRDs, Operator provisioning, L4 `TLSRoute`/`TCPRoute`, frontend mTLS, and deployment steps. The Admin listener also serves an embedded zero-CDN Web Console at `/ui` (`/v1/topology`) alongside 4 Grafana dashboards in [`charts/rgnix/dashboards/`](../charts/rgnix/dashboards/).

## Kubernetes Ingress

```sh
helm upgrade --install rgnix oci://ghcr.io/samuelsupe/rgnix/charts/rgnix \
  --version 2.4.0 --namespace rgnix-system --create-namespace \
  --set shutdown.enabled=true
kubectl -n rgnix-system rollout status deployment/rgnix
```

Use matching chart and image versions. Configure connection limits, HTTP/3, and optional Linux `io_uring` settings under `hyper.*` (see [Hyper data plane](hyper-experimental.md) and [Upgrade to 2.0](upgrade-2.0.md)).

The chart defaults to two replicas and a LoadBalancer Service mapping 80 to 8080 and 443 to 8443. The application Service omits admin port 9090. Pods use a read-only root filesystem, drop all capabilities and use seccomp RuntimeDefault. Each requests 100m CPU and 128Mi memory, with limits of 2 CPU and 512Mi. Rolling updates use maxUnavailable=0, maxSurge=1 and minReadySeconds=2. The PDB requires at least one available replica. Ingress uses built-in Kubernetes APIs and Ingress annotations. The bundled `RoutePolicy` CRD is for Gateway route policies.

Soft topology constraints prefer spreading replicas across nodes when possible. A single-node deployment can run but cannot tolerate node failure.

`--ingress-class rgnix` accepts only the matching IngressClass with controller `rgnix.io/ingress-controller`. Resources without ingressClassName are accepted only if this Class is marked as default. By default the controller ignores the legacy `kubernetes.io/ingress.class` annotation. Other ingress-nginx annotations are unsupported.

Prepare application Services and a TLS Secret before applying the [Ingress example](../examples/ingress.yaml). The example requires `app:http` and `canary:http` Services and an `app-tls` Secret in the same namespace. The controller does not create application resources.

```sh
kubectl -n YOUR_APP_NAMESPACE create secret tls app-tls \
  --cert=fullchain.pem --key=key.pem
kubectl -n YOUR_APP_NAMESPACE apply -f examples/ingress.yaml
```

TLS Secrets, certificate issuance and HTTP-to-HTTPS redirects are not automatic. External tools such as cert-manager can update Secrets. New full TLS handshakes read the current SNI certificate and existing TLS connections can complete. Missing or invalid certificates never fall back to another tenant's certificate.

Ingress creation time, namespace and name determine ownership of a TLS hostname. Later claims trigger a `TLSConflict` Event. A missing, corrupt or unspecified Secret retains ownership but causes new full handshakes to fail, without using another Ingress's exact or wildcard certificate. Removing the owner's TLS hostname declaration, deleting the Ingress or changing its Class releases the name for later claims. Other names continue using their own certificates.

### Routes and backends

- Supported matches include explicit domains, empty hosts, single-label wildcard domains, defaultBackend, Exact and Prefix. ImplementationSpecific behaves as Prefix.
- Prefix matches path segments. `/api` matches `/api/v1` and excludes `/apix`. Within one host the longest path wins, and Exact wins ties.
- defaultBackend is an independent fallback. All explicit rules across Ingress resources take precedence, including a hostless `Prefix /`. Removing explicit rules restores the fallback. Creation time, namespace and name determine priority among competing defaultBackend entries, with conflicts reported.
- Only Service backends are supported, with named or numeric Service ports. EndpointSlice ports match by Service port name. Endpoints qualify when ready is not false and terminating is not true. IPv4 and IPv6 are supported. FQDN addresses are ignored.
- An EndpointSlice ownerReference with `apiVersion: v1` and `kind: Service` must match the current Service name and UID, preventing stale slice reuse after Service recreation. Changing only ownerReference also updates the snapshot. Manual slices without a Service ownerReference still associate by namespace and service-name label. This extra ownership check does not replace EndpointSlice write access controls.
- ExternalName, resource backends, UDP and SCTP are unsupported. Missing endpoints return 503. Backends default to HTTP. Set `rgnix.io/backend-protocol` to HTTPS, GRPC or GRPCS as needed. Private CAs come from same-namespace Secrets.
- When host/path/pathType conflict, the earliest entry in ascending creation time, namespace and name order wins and a RouteConflict Event is emitted. Wildcards match one DNS label only.
- Ingress forwards the client host as Host, the trusted-proxy-resolved client IP as X-Forwarded-For and X-Real-IP, and the effective protocol as X-Forwarded-Proto. Incoming address headers are untrusted by default. Configure external load balancer trust and PROXY v1/v2 with controller `forwarding.*` settings. Tenants cannot expand trusted CIDRs.

Each Ingress can set its own request size, connection and read/write timeouts, keepalive, access logging, rate and concurrency limits, authentication, client certificates, compression and backend scheduling. See the [annotation table](product-features.md#ingress-应用注解) and [policy example](../examples/ingress-policies.yaml).

### Plugins and failed updates

```yaml
metadata:
  annotations:
    rgnix.io/script: routes/main.rgl
    # Optional. Body inspection is disabled by default.
    rgnix.io/request-body: "prefix 4k"
    rgnix.io/request-body-timeout: "2s"
```

The ConfigMap must share the Ingress namespace. Put RGL source in `data` and compiled Wasm in `binaryData`. Reference the corresponding key in the annotation. Plugins can select only Services declared by this Ingress.

Body inspection policies are checkpointed and updated atomically with scripts. Invalid policies retain the previous valid combination. Use `full SIZE` for complete JSON inspection. `prefix SIZE` truncates only the plugin view and forwards the entire body. See [Routing by request body](request-body.md).

Six watchers maintain caches for Ingress, IngressClass, Service, EndpointSlice, TLS Secret and ConfigMap. Readiness requires initial synchronization. After briefly coalescing events, the control plane compiles and builds snapshots. File configurations are replaced atomically as a whole. Ingress plugin failures are isolated by resource. The previous valid module and route definition remain active, and the plugin can select only backends in that definition. Endpoints, Services, Class selection, TLS and Ingress deletions are evaluated independently from current resources so script errors cannot freeze revocations. Removing a plugin ConfigMap disables the affected route. Invalid plugins with no history return 503 on that route. Publishing new route definitions resumes once the plugin is valid again.

Watchers reconnect after temporary API server disconnects and retain their last observed state. They may miss deletions during an outage until connectivity returns. Controller initialization failures and abnormal termination cause healthz/readyz to return 503. Short watch retries keep the process alive.

Each Ingress using a plugin or application policy has a `rgnix-state-*` ConfigMap in the publish-service namespace. The checkpoint stores versioned source, policies and route definitions bound to the Ingress UID, plugin ConfigMap UID if present, and IngressClass. It excludes Secret contents and Wasmtime native machine code. With no custom plugin, a built-in pass source records policy without attaching another data plane plugin. Writes use resourceVersion and verify current source resources. Ingress deletion and plugin revocation trigger cleanup. Encoded checkpoint contents must fit within 900 KiB. Persistence is asynchronous, but publication of a plugin, policy and route requires watch confirmation of the checkpoint. Write failures preserve the previous version, increment metrics and retry. The controller stays NotReady while awaiting initial publication. Before updating a deployment, verify `rgnix_checkpoint_healthy=1` and no PendingCheckpoint diagnostics.

Checkpoint writes and cleanup each allow eight concurrent items, with a 5-second deadline per item. An oversized checkpoint, an API rejection or a stalled item fails individually while other items continue. Changes to pending data switch to the latest batch without waiting for old timeouts. Endpoint-only and status-only changes do not restart identical persistence work. Failure to list checkpoints blocks the entire round. The controller records the failure and retries while the published data plane keeps running.

A new replica encountering an invalid script recompiles the previous valid checkpoint. A route with no recoverable version returns 503. If initial synchronization finds only unpublishable plugin routes, `/readyz` remains 503. Other accepted routes can still make the replica ready so one tenant's error cannot withdraw the entire ingress. Running replicas keep valid versions, and new bad routes degrade independently. Deleting the plugin ConfigMap or changing its UID prevents recovery of a revoked plugin. Never edit checkpoints manually. Treat write access to the controller namespace as a cluster administration privilege.

Input digests cover only selected Ingress resources and dependencies of their current and previous valid routes. Unrelated resources and status or resourceVersion changes do not trigger publication. Identical backends resolve once per round. Invalid plugin compilation results are cached. Hostname and path matching use indexes. Relevant changes still rebuild the selected route snapshot. Incremental rebuilds and capacity limits for very large clusters remain unverified. Event, Lease/status and checkpoint writes run separately from snapshot updates with timeouts. Blocked API writes cannot block endpoint revocation.

Event deduplication begins only after the API confirms creation and uses Ingress UID, reason and diagnostic content. Failed writes increment `rgnix_report_errors_total` and retry during periodic reporting about 10 seconds later, without resource edits. Successful records stay in process memory until the diagnostic clears. Restarts or a timeout after server-side success can duplicate Events. Status update failures other than conflicts also count and retry. A 404 or 409 indicates deletion or concurrent changes.

Each reporting round creates Events concurrently with Lease and status updates. The Event branch has a 5-second budget. The status branch first elects a leader and reads the publish-service, each with a 5-second timeout. It then updates up to eight Ingress resources concurrently with a combined 5-second GET and PATCH budget per item. Rejections and timeouts do not cancel other items. Failures count separately and retry in later rounds.

During a status batch the leader renews the Lease every 10 seconds. Loss of leadership, failed renewal or process shutdown cancels outstanding requests. Writes already accepted by the API server cannot be undone. Long batches can delay the next read of address targets but never block data plane snapshot updates. Before writing, the controller checks Ingress UID and Class again and uses the current resourceVersion to avoid overwriting deleted, recreated or reassigned resources.

### Lease and address publication

Both replicas maintain the data plane. A Lease coordinates status updates and canary stage advancement. Named `CLASS-leader` in the publish-service namespace, it lasts 30 seconds and uses POD_NAME as the default identity. The leader writes load balancer addresses, hostnames and port status from `--publish-service namespace/name` to selected Ingress resources. It clears old values when addresses are withdrawn. The controller compares only fields supported by Ingress. It skips updates for identical address lists, including changes limited to the Service-only `ipMode` field. Status writes use resourceVersion to preserve newer resources after deletion or conflicts. A canary rollback takes effect immediately on the triggering replica without waiting for election.

You can also run with a local kubeconfig.

```sh
rgnix ingress --ingress-class rgnix \
  --publish-service rgnix-system/rgnix \
  --identity dev-controller \
  --http-listen 127.0.0.1:8080 --https-listen 127.0.0.1:8443 \
  --admin 127.0.0.1:9090
```

Default RBAC includes resource watches across namespaces, Secret reads, Ingress/status patch, Event creation and Lease operations in the publish namespace. Helm `watchNamespaces` scopes both watches and namespaced Roles and RoleBindings. IngressClass still requires cluster read access. Setting IngressClass alone does not narrow RBAC. Protect the ServiceAccount, administrator policy files and plugin ConfigMaps. See [Governance](governance.md).

Update RBAC with the chart. The publish namespace Role also needs ConfigMap get/list/watch/create/update/delete and Service get/list/watch to recover checkpoints and read publication addresses.

## Resource limits and upstream failure handling

`serve`, `ingress` and `gateway` support the following settings. Changes require a restart.

| CLI / Helm value | Default | Behavior |
|---|---|---|
| `--upstream-keepalive-pool-size` / `upstreamKeepalivePoolSize` | 128 | Idle upstream connections per worker, 1–65,536. Counted separately per application listener service and HTTP/1 or HTTP/2 idle pool |
| `--max-upload-temp-bytes` / `storage.uploadTemp.maxBytes` | 0 (unlimited) | Total temporary file bytes for in-flight uploads per instance. Excess returns 503. See [Upload deadlines and quotas](proxy-request.md) |
| `--max-inflight` / `maxInflight` | 1,024 | Concurrent requests after headers are read, including streams. Excess returns 503. Admin APIs are independent |
| `--max-plugin-instances` / `maxPluginInstances` | 32 | Concurrent live request plugin instances. Excess returns 503 without queuing |
| `--upstream-max-fails` / `upstreamMaxFails` | 3 | Temporarily eject an endpoint after this many consecutive transport errors. Zero disables ejection |
| `--upstream-fail-timeout-secs` / `upstreamFailTimeoutSeconds` | 10 | Ejection duration in seconds before returning to weighted round-robin |

Health is per endpoint. A completed response clears consecutive failures. Client cancellation alone does not count as an upstream failure. HTTP 5xx does not trigger ejection by default. Explicitly retryable 500/502/503/504/429 statuses count as failures, while 403/404 do not. Identical backend configurations preserve health across snapshots. With no eligible endpoint, rgnix returns 503. Failover depends on the [retry policy](proxy-request.md) and safe replay. These defaults provide passive failure isolation. Optional active HTTP checks can run alongside them. Ingress always checks EndpointSlice readiness. The default passive policy differs from NGINX max_fails.

Since v0.5.0, the upstream idle pool budget is adjustable and defaults to 128 per worker. Each listener and protocol has capacity `--threads × --upstream-keepalive-pool-size` shared across backends and transport policies. Connections open on demand. This limit applies only to idle connections. More listeners or larger pools can retain additional file descriptors, TLS state and memory. Raising `--upstream-keepalive-pool-size` to 1024 can improve reuse. Multi-backend round-robin tests showed both higher throughput and higher P99 latency. Evaluate against your latency goals. The default 128 preserves the previous budget. A restart is required to resize pools. Route reloads leave capacity unchanged. Helm `upstreamKeepalivePoolSize` defaults to empty. Set it only with v0.5.0 or later images. Clear it before rolling back to v0.4.0 because the older image rejects the argument.

A small pool with many endpoints can frequently evict connections still in demand. Compare increases in `rgnix_upstream_connect_seconds_count{reused="false"}` and `reused="true"` to track connection creation and reuse. Tune with file descriptor and memory metrics.

Set concurrency together with container memory, request body sizes and plugin complexity. This limit excludes idle TCP connections with incomplete headers and gives no production capacity guarantee.

### Runtime environment tuning (v2.3.3+)

Most data-plane limits scale automatically (for example, jemalloc creates one dedicated arena per data-plane worker up to `--threads` rather than a fixed arena cap, and upstream HTTP/1 & HTTP/2 header buffers automatically honor `proxy_buffers` when larger than the default cap). Override specific runtime knobs via environment variables when needed (read at startup):

| Environment variable | Default | Range / Behavior |
|---|---|---|
| `RGNIX_JEMALLOC_ARENAS` / `RGNIX_JEMALLOC_DECAY_MS` | `auto` (`--threads`) / `1000` ms | Dedicated jemalloc worker arena count (`0` = auto, `1..256`; ignored if `_RJEM_MALLOC_CONF`/`MALLOC_CONF` is set) and dirty/muzzy decay time (`-1..600000` ms) |
| `RGNIX_MAX_HEADER_BUFFER_BYTES` / `RGNIX_UPSTREAM_MAX_HEADER_BUFFER_BYTES` | `65536` (64 KiB) | Downstream and upstream HTTP/1, HTTP/2 & HTTP/3 header buffer ceiling (`8192..4194304`); upstream paths take `max(env, proxy_buffers)` |
| `RGNIX_UPSTREAM_IDLE_SHRINK_BYTES` / `RGNIX_UPSTREAM_SWEEP_SHRINK_BYTES` | `32768` / `16384` | Inline upstream keep-alive buffer shrink thresholds on idle return and periodic sweep (`8192..4194304`) |
| `RGNIX_PLAIN_STATIC_CACHE_MAX_BYTES` / `RGNIX_PLAIN_WORKER_CACHE_LIMIT` / `RGNIX_PLAIN_CACHE_TOUCH_INTERVAL_MS` | `131072` / `4096` / `5000` ms | Plain fast-path static entry size cap (`0..16777216`, `0` disables), per-worker cache entries (`64..1048576`), and cache access-time touch throttle (`100..60000` ms) |
| `RGNIX_WAF_DURATION_SAMPLE_RATE` / `RGNIX_WORKER_EVENT_INTERVAL` | `64` / `64` | Fast-path WAF duration sampling cadence (`1..1024`) and Tokio worker event interval (`1..1024`) |
| `RGNIX_COARSE_CLOCK_TICK_MS` / `RGNIX_COARSE_CLOCK_SYNC_MS` | `2` ms / `32` ms | Coarse monotonic/UTC clock tick (`1..100` ms) and wall-clock resync interval (`tick..1000` ms) |
| `RGNIX_PROXY_PROTOCOL_TIMEOUT_MS` / `RGNIX_AUTH_REQUEST_TIMEOUT_SECS` | `2000` ms / `30` s | PROXY protocol header timeout (`100..30000` ms) and external `auth_request` HTTP timeout (`1..300` s) |
| `RGNIX_H2_KEEPALIVE_INTERVAL_SECS` / `RGNIX_H2_KEEPALIVE_TIMEOUT_SECS` | `30` s / `15` s | Downstream HTTP/2 (including h2c) PING keep-alive interval (`0..600` s, `0` disables) and timeout (`1..300` s); optional upstream H2 keep-alive via `RGNIX_UPSTREAM_H2_KEEPALIVE_INTERVAL_SECS` / `TIMEOUT_SECS` / `WHILE_IDLE` |
| `RGNIX_H2_MAX_CONCURRENT_STREAMS` / `RGNIX_H3_MAX_BIDI_STREAMS` / `RGNIX_H3_UDP_BUF_BYTES` | `200` / `128` / `0` (OS default) | Downstream HTTP/2 max concurrent streams, HTTP/3 bidirectional streams, and QUIC UDP socket buffer sizes; also supports `RGNIX_H2_INITIAL_STREAM_WINDOW`, `RGNIX_H2_MAX_FRAME_SIZE`, and `RGNIX_H3_STREAM_WINDOW_BYTES` |
| `RGNIX_MAX_URI_BYTES` / `RGNIX_MAX_BODY_INSPECT_BYTES` / `RGNIX_LISTEN_BACKLOG` | `8192` / `262144` / `1024` | Max request URI & cache-key length (`1024..4194304`), script body inspection cap (`4096..16777216`), and TCP/L4 listen backlog (`128..65535`) |
| `RGNIX_MIRROR_MAX_BODY_BYTES` / `RGNIX_MIRROR_DEFAULT_BODY_BYTES` / `RGNIX_MIRROR_DEFAULT_TIMEOUT_MS` | `1048576` / `65536` / `500` ms | Traffic mirror body ceiling (raised to 1 MiB default, removing the old silent 256 KiB clamp; tunable `64 KiB..16 MiB`), Gateway API `RequestMirror` default body cap & timeout, and TLS mirror client cache capacity (`RGNIX_TLS_MIRROR_CLIENT_CACHE_CAP`, default 64) |
| `RGNIX_L4_IDLE_TIMEOUT_SECS` / `RGNIX_L4_CONNECT_TIMEOUT_SECS` / `RGNIX_L4_SNI_TIMEOUT_SECS` / `RGNIX_L4_RELAY_BUF_BYTES` | `300` s / `10` s / `5` s / `16384` | L4 `TCPRoute`/`TLSRoute` multi-worker `SO_REUSEPORT` sharding (matching `--threads`) with `--shutdown-timeout-seconds` graceful drain; tunable relay idle, connect, SNI peek timeouts and relay buffer |
| `RGNIX_MAX_CONCURRENT_HEALTH_PROBES` / `RGNIX_MAX_CONCURRENT_DNS_LOOKUPS` | `32` / `16` | Background active health-probe (`1..512`; per-backend via `RGNIX_MAX_CONCURRENT_HEALTH_PROBES_PER_BACKEND`) and DNS refresh (`1..256`) concurrency caps |
| `RGNIX_WASM_MEMORY_LIMIT_BYTES` / `RGNIX_WASM_EPOCH_DEADLINE_MS` / `RGNIX_WASM_MAX_FUEL` | `8 MiB` / `50` ms / `1000000` | Wasm plugin linear memory, epoch deadline, fuel ceiling, and artifact cap (`RGNIX_ARTIFACT_MAX_BYTES`, default 2 MiB) |
| `RGNIX_JWT_CACHE_CAPACITY` / `RGNIX_JWKS_REFRESH_SECS` / `RGNIX_JWKS_MAX_KEYS` | `4096` / `30` s / `64` | JWT supports `RS256/384/512`, `PS256/384/512`, `ES256/384`, `EdDSA` and `ca_file=` custom CA; tunable verification cache and JWKS refresh parameters |
| `RGNIX_DEFENSE_TAINT_IPV6_PREFIX` / `RGNIX_WAF_MAX_EXTRACTED_FIELDS` / `RGNIX_WAF_MAX_CUSTOM_RULES` | `64` / `128` / `64` | IPv6 taint prefix mask (`48..128`, supporting `/128` per-host isolation), WAF extracted field ceiling and custom rule limits; paired with `--forensic-ring-capacity` and `--rate-limit-table-capacity` CLI/Helm knobs |
| `RGNIX_K8S_CLUSTER_DOMAIN` / `RGNIX_RLS_ALLOW_CIDRS` / `RGNIX_K8S_API_TIMEOUT_SECS` | `cluster.local` / empty / `5` s | Custom cluster DNS suffix, opt-in RLS CGNAT CIDR allowlist, and K8s API/Lease/Status/Operator tuning (`RGNIX_LEASE_DURATION_SECS`, `RGNIX_STATUS_CONCURRENCY`, `RGNIX_OPERATOR_*`) |
| `RGNIX_TELEMETRY_RUNTIME_MAX_OBJECTS` / `RGNIX_EXPERIMENT_METRICS_SHARDS` / `RGNIX_HISTORY_MAX_REVISIONS` | follows label limit / auto (`1..64`) / `9` | Runtime collector object cap (with `rgnix_metrics_omitted{kind="certificates"}`), experiment metric shard count, and retained config history revisions |

The Helm chart also supports private registry credentials (`imagePullSecrets`), `serviceAccount.{create,name,annotations}` (IRSA / GKE Workload Identity), OpenShift `restricted-v2` SCC compatibility (`podSecurityContext: null` omits Pod `securityContext` rather than injecting UID `10101`), `probes.*`, `strategy`, `topologySpreadConstraints`, `pdb.maxUnavailable`, `maxMirrors`, `rateLimitTableCapacity`, `defense.*`, and explicit `resources` on the XDP `verify-policy` initContainer (`xdp.initResources`).

See [Post-quantum TLS](tls-pqc.md) for `RGNIX_TLS_*` backend, session resumption, buffer release and kTLS variables, and [Prometheus metrics](metrics.md#experiment-metrics) for `RGNIX_EXPERIMENT_METRICS*` variables.

## Administration and metrics

Standalone and Ingress modes share an optional OTLP/HTTP protobuf exporter for access logs to a third-party service or Collector. See [OTLP access logs](otlp.md) for authentication, Helm Secrets, custom CAs, buffering and metrics.

Standalone mode defaults to an admin listener on `127.0.0.1:9090`. Ingress Pods listen on `0.0.0.0:9090`, outside the application Service. Protect unauthenticated health and metrics endpoints with network policies or port isolation. Configure `--admin-token-file` or Helm `admin.tokenSecret` for Bearer-protected access to `/v1/config`, routes, backends, history and explain. Standalone mode also supports rollback to retained versions. See [Diagnostics and rollback](product-features.md#诊断与回退).

| Endpoint or metric | Meaning |
|---|---|
| `/healthz` | 200 when healthy, 503 on controller failure |
| `/readyz` | 200 with a usable snapshot, 503 during initial synchronization or shutdown |
| `rgnix_requests_total{status}` | Completed requests, with a bounded set of status code labels |
| `rgnix_request_seconds` | Request latency histogram |
| `rgnix_route_requests_total` / `rgnix_route_request_seconds` | Request counts and latency by configured route, with bounded historical labels |
| `rgnix_backend_requests_total` | Results by configured backend |
| `rgnix_plugin_calls_total` / `rgnix_plugin_seconds` | Plugin calls and duration. Request timing includes instantiation. Response timing includes default empty hook calls |
| `rgnix_plugin_errors_total` | Plugin traps, invalid decisions or unauthorized backend selections |
| `rgnix_upstream_errors_total` | Upstream errors |
| `rgnix_config_version` | Current snapshot version local to this process. Replicas have independent version numbers |
| `rgnix_reloads_total` / `rgnix_reload_errors_total` | Publications and reload failures. Each rebuild counts plugin failures |
| `rgnix_access_logs_dropped_total` / `rgnix_error_logs_dropped_total` | Local access or explicit error log queue overflow and file open/write failures |
| `rgnix_log_rotations_total` / `rgnix_log_reopens_total` | File rotations and reopens |
| `rgnix_log_io_errors_total{operation}` | Log file I/O failures. See [Log rotation](log-rotation.md) for queue and shutdown metrics |
| `rgnix_config_info{sha256}` | Current data plane configuration digest, one active series per process for cross-replica comparison |
| `rgnix_config_diagnostics` | Current Ingress configuration diagnostic count |
| `rgnix_checkpoint_healthy` / `rgnix_checkpoint_errors_total` | Latest checkpoint persistence success and cumulative failure count |
| `rgnix_report_errors_total` | Kubernetes Event/status write failures or timeouts |
| `rgnix_rejected_requests_total{budget}` | Exhausted request, plugin, route rate/concurrency or upload temporary file budgets |
| `rgnix_upstream_ejections_total` | Temporary endpoint ejections after consecutive transport failures |

Other metrics include upstream phase timings, body bytes and read-ahead, backend health, process and namespace budgets, watches, Leases, rollout checks and Linux CPU, RSS and file descriptors. Helm provides a dedicated metrics Service and optional ServiceMonitor. See [Operations metrics](metrics.md) for the full catalog, measurement boundaries, cardinality limits, PromQL and alerts. Enable W3C context propagation, server/client spans and access log correlation independently via `otlpTraces.*`. See [Observability](product-features.md#可观测性).

### Diagnose Hyper wakeup latency

To investigate 10–50 ms tail latency, temporarily add `--hyper-wakeup-probe` to the Hyper startup command. It reduces each native service's heartbeat sampling interval from 250 ms to 1 ms and starts an independent reference thread. `rgnix_runtime_wakeup_lag_seconds{service}` measures time past the scheduled wakeup. `service="reference"` identifies the reference thread. Other names match the existing reactor heartbeats. The reference thread stops with the service.

The default is off, with no reference thread and the original 250 ms interval. High-frequency sampling adds timer, scheduling and metrics overhead. Leave it disabled in formal A/B benchmarks. Compare reactor and reference distributions over the same time window. A rise limited to an application reactor can suggest local blocking. A rise in both can also reflect OS or host scheduling. Different timer mechanisms and granularity make direct subtraction unreliable. These metrics alone cannot establish a VM pause or the specific cause of blocking.

## OrbStack validation

Build and validate on Linux in OrbStack so results represent the Linux service.

`scripts/check.sh` also requires system packages `logrotate`, `python3-grpcio` and `python3-brotli` for external rotation, bidirectional gRPC and Brotli decoding checks.

```sh
orb -m ubuntu bash -lc 'cd /PATH/TO/rgnix && CARGO_TARGET_DIR=/tmp/rgnix-target bash scripts/check.sh'
docker build -t rgnix:hyper-dev .
RGNIX_IMAGE_REPOSITORY=rgnix RGNIX_IMAGE_TAG=hyper-dev bash scripts/ingress-e2e.sh rgnix-qa-example orbstack
RGNIX_IMAGE_REPOSITORY=rgnix RGNIX_IMAGE_TAG=hyper-dev python3 scripts/product_kubernetes.py rgnix-qa-example orbstack
```

The scripts require a dedicated namespace. An existing namespace must carry `rgnix-qa=true`. They use a dedicated IngressClass without modifying other controllers or workloads. They create two NGINX backends, plugins and temporary certificates, then exercise deletion, recovery and rolling upgrades. The environment remains available for inspection afterward. QA uses LoadBalancerClass `rgnix.io/acceptance` with NodePort disabled. Validation uses port forwarding and in-cluster Services. The address `192.0.2.10` is test data for status publication only.

After a rolling upgrade, an exited Pod may still hold the Lease for up to 30 seconds. The script waits until a running, non-terminating replica holds it, then checks address publication, withdrawal and election after deleting the leader. An Ingress read error fails the script so it cannot be mistaken for a cleared address.

Running product_kubernetes.py next creates HTTP/TLS application fixtures, authentication resources and a real OpenTelemetry Collector in the same QA namespace. It upgrades the test controller to verify Helm settings, policy recovery, Secret and Service revocation and traces. Keep this script out of application namespaces. The runtime image must already be available to the cluster. Application fixtures use python:3.13-alpine and the Collector uses 0.123.0.

For manual cleanup, uninstall the Helm release first to remove ClusterRole and IngressClass, then delete the test namespace.

```sh
helm uninstall rgnix-qa -n rgnix-qa-example --kube-context orbstack
kubectl --context orbstack delete namespace rgnix-qa-example
```

## Rate quotas and replica count

Local route and namespace rate limits, concurrency limits and CPU/memory protections apply per process. Replicas maintain independent counters. Allocate rate and burst per replica according to replica count. Scaling changes the deployment's aggregate quota. See [Rate-limit scope and upgrades](shared-rate-limits.md) for migration from Redis.

## Static file I/O

On Linux, cleartext HTTP/1 static responses without configured compression use sendfile, retaining write timeouts, Range offsets and response byte accounting. For paths in the kernel cache, openat2 with RESOLVE_CACHED pins and checks the inode without dispatching to a blocking worker. Cache misses, unsupported kernels or filesystems, directory indexes, alias and try_files retain the original capability-based file access path.

There is no additional content cache or path result TTL. Every request checks for replacements and deletions. Publish static assets by atomic replacement. Open files retain their original inode. In-place updates provide no snapshot semantics. TLS, HTTP/2 and compressed responses retain buffered transfers. Cold pages can still wait for kernel file I/O in sendfile. Choose suitable local storage for strict tail latency targets.

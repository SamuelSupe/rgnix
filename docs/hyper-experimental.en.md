# Hyper HTTP data plane { #实验性-hyper-http-数据面 }

rgnix uses the Hyper data plane and the Tokio runtime. The default source build includes Hyper. Official Linux packages and containers also enable HTTP/3, jemalloc and Linux `io_uring` (`--features http3,jemalloc,io-uring`).

See [Migrating to Hyper](hyper-only.md) for changes to engine flags, Cargo features and Helm values.

```sh
cargo build --locked --release
./target/release/rgnix check -c examples/nginx.conf
./target/release/rgnix serve -c examples/nginx.conf
```

On GNU/Linux you can also enable `--features jemalloc`. jemalloc links statically as Rust's global allocator without `LD_PRELOAD`. Native C libraries retain their own allocation interfaces. Other targets use the system allocator. This remains opt-in for ordinary builds. See the [allocator validation record](archive/validations/validation-allocator-2026-09-28.md) for memory costs and comparison results.

Hyper is the only runtime engine. `--engine hyper` and `RGNIX_ENGINE=hyper` remain for compatibility. Remove the obsolete `--experimental-hyper` option from deployment scripts and environments. `check` and `serve` validate the same configuration. `check` neither binds listeners nor verifies upstream reachability.

Hyper handles application, management and admission HTTP. The native Tokio host manages background services, signals and bounded shutdown. Management and admission ports have separate budgets of 128 concurrent connections each. Header reads and TLS handshakes each have a 5-second limit, and full control connections have a 30-second limit. JSON bodies are limited to 1 MiB and 5 seconds total. Control endpoints use HTTP/1 and close after the response. Each admission TLS connection reads the latest accepted certificate. An invalid rotation retains the previous identity.

Admission TLS shares a base context with session resumption disabled. Each SSL connection installs the current certificate. Asynchronous TLS I/O uses the same thread-local error queue isolation as application traffic. See [Hyper migration details](hyper-only.md).

## Integrated features

- Configuration parsing, immutable request snapshots, virtual hosts, exact and prefix routes, and `proxy_pass` URI semantics.
- Direct responses, request and response headers, variables, trusted proxy address resolution, IP access controls and backend selection by weighted round robin, least connections or hash.
- Process, route and backend concurrency budgets, local rate limits and request body limits. Stream or buffer the full request, with upstream retries bounded by [request policy](proxy-request.md).
- Upstream connect and read/write idle timeouts, downstream keepalive, request cancellation and bounded graceful shutdown.
- RGL/Wasm request and response hooks, prefix or full body inspection, authentication, tenant isolation, canaries and bounded mirroring.
- TLS/SNI, HTTP/2 and h2c, gRPC and trailers, WebSocket, static files and compression.
- Existing request, route and upstream error metrics, access logs and rotation, OTLP logs and spans, and W3C context propagation.
- SIGHUP and management publication reuse the control plane. Candidate snapshots undergo transport compatibility checks before publication. Unsupported updates and rollbacks are rejected, retaining the last valid snapshot. In-flight requests keep their original version.

Standalone, Ingress and Gateway share the same completion logic. Concurrency permits and upstream leases last for the response stream's lifetime, past receipt of upstream headers. HTTP/1 records completion with socket flush. HTTP/2 also depends on protocol flow-control queues. Byte metrics count data handed to the transport encoder. The remote application may not have consumed those bytes, and transport failures can leave some undelivered.

## Supported configurations and differences

Standalone file mode, Ingress and Gateway share the same data plane. Features include HTTPS/SNI reloads, downstream HTTP/2, h2c, HTTP/HTTPS upstreams, bidirectional gRPC and trailers, WebSocket, PROXY protocol, RGL request and response hooks and body inspection, JWT/external authentication/mTLS, static files, gzip/Brotli, sticky cookies, local tenant quotas and rate limits, and rollout policies. See the [transition record](archive/validations/hyper-default-rollout.md) for the default engine and startup options.

```sh
rgnix ingress --ingress-class rgnix --publish-service namespace/service
rgnix gateway --gateway namespace/name --publish-service namespace/service
# Use the published Ingress chart
helm upgrade --install rgnix oci://ghcr.io/samuelsupe/rgnix/charts/rgnix --version 1.1.0
```

Enable CONNECT explicitly with `rgnix_connect on;`. The target must match the selected configured backend or endpoint. Routing, authentication, RGL and concurrency budgets cover the tunnel lifetime. Idle tunnel reads and writes use route timeouts. HTTP/2 and optional HTTP/3 support Extended CONNECT WebSocket forwarding to H1/H2 upstreams. WebSocket with automatic upstream negotiation uses a separate H1 pool. An explicit H2 upstream must support Extended CONNECT. Cleartext HTTP/2 supports prior knowledge and h2c Upgrade. Before upgrading, rgnix receives the initial HTTP/1 body in full, up to 1 MiB and subject to route size and idle limits. It then executes the original request once with trailers preserved. HTTPS rejects h2c Upgrade. WebSocket handshakes must have no body. A handshake with a body undergoes size checks before upgrade rejection. Configuration cannot override framing headers or use 1xx as a final response. Upstream 102/103 responses can reach HTTP/1, HTTP/2 and HTTP/3 clients without invoking final response hooks. The queue accepts up to four informational responses with at most 64 KiB of headers each. Excess responses are dropped.

- `--hyper-max-connections` defaults to 16384 TCP/QUIC connections across all listening addresses, including TLS handshakes, keepalive and WebSocket. New connections over the limit close. The management port remains independent. Request and tenant concurrency budgets apply separately. Admission also limits source IPs, listening addresses and connections waiting for the initial request or handshake. See the table below.
- Temporary accept errors, including descriptor, memory and socket buffer exhaustion, trigger retries with backoff from 25 ms to 1 s. Acceptance resumes when resources recover. Unrecoverable listener errors exit the host process. The management port also needs system descriptors, so it may be unreachable during process-wide exhaustion.
- Each native service reactor updates its heartbeat every 250 ms. If a service has not started or has failed to update for `--hyper-worker-stall-timeout-seconds` (default 5 seconds), `/healthz` and `/readyz` return 503. They recover automatically when the thread resumes. This check detects scheduling stalls. Check route and upstream health separately.
- Listeners, route clients, endpoints and configuration versions share the idle upstream budget `upstream_keepalive_pool_size × threads`. When full, the pool evicts the current client's oldest idle connection if possible. Otherwise it skips caching the new connection. A shared HTTP/2 connection occupies one slot regardless of stream count.
- TLS contexts are prepared with the snapshot. Handshakes select and verify certificates from the captured version. Route-only or plugin-only changes retain the same listener's context, tickets and cache. Certificate, key, CA, client authentication, SNI ownership or listener changes start a new security generation and invalidate old tickets. Single-domain listeners without mTLS allow TLS 1.2/1.3 resumption. Multi-SNI and mTLS listeners disable it. Requests on existing connections still use the current snapshot's authentication rules.
- Routes with different timeouts use different client pools. Transport settings, TLS contexts, fixed request and response headers and endpoint authorities are prepared before publication. A pool is created on first use by its worker. Publication reuses pools only if backend configuration and endpoints, listener, connect/read/write/keepalive timeouts, protocol, SNI, CA and client identity all match. Other changes create fresh pools. Old requests keep their snapshots. History retains no idle pools. Rollbacks can reuse security-equivalent pools from the current snapshot. After DNS refresh, new addresses resolve using the actual selected endpoint.
- `client_header_timeout`, `client_body_timeout` and `send_timeout` each default to 60 seconds. HTTP/1 headers use the total deadline of the default virtual host at connection establishment. The same limit covers the HTTP/2 preface, fragmented frame headers and HEADERS/CONTINUATION blocks over TLS, prior knowledge and h2c Upgrade. Occasional bytes and other active streams never extend it. Timing out an incomplete header block closes the H2 connection because CONTINUATION frames cannot interleave with other streams. Body reads and response writes still use stream and route settings. After completion, `keepalive_timeout` applies without disturbing active H2 streams. Upstream connect/read/write timeouts are independent. An idle HTTP/1 upstream has no response read deadline. Flushing a new request registers a new deadline.
- HTTP/2 response headers and DATA flow control use each stream's read and write deadlines. Activity on other streams never extends them. Upload progress on the current stream can extend its own response header deadline.
- The Hyper request future covers both upload and waiting for response headers. Upstream I/O timeouts that cannot be distinguished reliably use the `upstream_timeout` error label. Response body read timeouts still use `read_timeout` with source `upstream`. No estimated phase timings are reported.
- `rgnix_upstream_connect_seconds{backend,reused}` records connection acquisition time and reuse. Additional metrics include `rgnix_hyper_connections`, `rgnix_hyper_connection_rejections_total` and `rgnix_hyper_tls_handshake_errors_total`. Labels exclude request paths and arbitrary hostnames.
- Each worker runs its own single-threaded Tokio reactor for connections and its explicit HTTP/1 upstream pool. Linux uses SO_REUSEPORT to distribute new connections across workers. Other platforms share an accept socket. This setup was validated only on Linux. HTTP/2 and ALPN automatic negotiation share client pools for cross-worker multiplexing with independent stream timeouts. Global connection, request, tenant and backend budgets and the total idle upstream budget remain shared. Historical comparisons include worker and pool ownership changes and cannot be attributed to parser optimization alone.
- Plain HTTP/1 proxying without policies uses a worker-owned pool. The current request and response body drive the Hyper Connection future together, avoiding extra tasks per upstream connection and streamed return. A short mutex protects only the Send/Sync ownership needed to release snapshots across threads. Data workers do not share this pool. Cancellation, incomplete bodies, EOF and connection errors prevent pool return. Reuse checks closure and expiry. Background cleanup evicts idle connections at the existing minimum interval. HTTP/2, Auto, upgrades, tunnels and full-policy paths keep the legacy client. The global idle limit and oldest-first eviction rules are unchanged.
- Request admission uses a nonblocking, process-wide atomic budget without dividing it equally among workers. Hot metrics use bounded producer shards, aggregated synchronously at scrape time. Names, labels, all duration histograms and observation counts stay the same. Precise clocks preserve timeouts and submillisecond durations.
- Plain H1 builds a connection target URI only on a pool miss. Forwarding preserves the origin-form path, query and configured Host. Absolute URIs undergo only the required origin-form conversion. The selected backend still determines the TCP target and TLS verification name. Paths without percent signs are borrowed directly. Encoded paths retain strict escape, UTF-8 and normalization checks. See [instruction reduction validation](archive/validations/validation-hyper-instructions2-2026-10-24.md).
- The single-threaded native service reactor checks external I/O and timer events every 32 task polls. Early tail latency experiments used 16. Later [NGINX comparison tuning](archive/validations/validation-hyper-nginx-tuning-2026-10-24.md) selected 32. This cannot preempt synchronous blocking within a poll or eliminate host pauses. The default heartbeat remains 250 ms. The instruction reduction work left this interval unchanged.
- Static files share the safe open, conditional request and Range selection logic. On Linux, cleartext H1.1 without compression uses sendfile on the safely opened descriptor, up to 64 KiB per call and yielding after 256 KiB. TLS/H2/H3 and compressed paths continue to stream. File truncation closes an incomplete response. Metrics and permits settle on completion or failure.
- Hyper processes pipelined HTTP/1 requests sequentially.

### Connection isolation settings

These options apply only to Hyper application listeners. Set any of the four subordinate limits to `0` for automatic sizing. The process limit must be 1..1000000. Explicit subordinate limits cannot exceed 1000000. The process budget and relevant IP or pending budgets cap effective values. Automatic limits have a minimum of 1.

| CLI option | Automatic value or default | Helm `hyper` field |
|---|---|---|
| `--hyper-max-connections` | 16384 | `maxConnections` |
| `--hyper-max-connections-per-ip` | `min(total connections / 4, 1024)` | `maxConnectionsPerIp` |
| `--hyper-max-connections-per-listener` | `total connections / listening addresses` | `maxConnectionsPerListener` |
| `--hyper-max-handshakes` | `min(total connections / 4, 256)` | `maxHandshakes` |
| `--hyper-max-handshakes-per-ip` | `min(per-IP connection limit / 2, 16, pending connection limit)` | `maxHandshakesPerIp` |
| `--hyper-worker-stall-timeout-seconds` | 5 seconds, range 1..3600 seconds | `workerStallTimeoutSeconds` |

The TCP pending budget covers PROXY parsing, TLS handshake and the first complete request headers. It is released on reaching the request handler. Keepalive and tunnels continue to hold connection slots. QUIC releases its pending slot when the TLS handshake completes. Streams waiting for HTTP/3 headers still use the request budget. TCP and QUIC on the same address share a listener limit. Source accounting uses the socket peer IP with IPv4-mapped IPv6 normalized, ignoring forwarding headers and PROXY declarations. QUIC uses the address at connection establishment.

When trusted frontend proxies, NAT or load generators share an IP, raise both IP limits for expected concurrency. Listener limits reserve capacity per address. Unused capacity cannot move to other addresses automatically. Existing tenant request budgets still apply, with no separate process or memory isolation per tenant. Source accounting retains only IPs with open connections, keeping the table bounded by the total connection budget.

See [Release engineering](releases.md) for release tests and build options.

## Proxy caching and buffering

File mode also supports [request body buffering and safe retries](proxy-request.md). Bounded response buffering is on by default. Optional NGINX-style disk caching shares request policies and isolates Vary variants. See [Caching and buffering](proxy-cache.md) for configuration, resources and cancellation. HTTP/1, HTTP/2 and HTTP/3 share one implementation. Remeasure capacity and P99 with the new buffering defaults before applying historical results.

## Linux `io_uring` async I/O { #linux-io-uring }

Official Linux packages and containers are built with `--features io-uring`. On Linux, each single-threaded data-plane worker owns a private `io_uring` ring (probing `SINGLE_ISSUER`, `COOP_TASKRUN` and `DEFER_TASKRUN` automatically) to avoid cross-thread lock contention and blocking submission paths.

- **Stage 1 (async file I/O, default `--io-uring auto`)**: Covers static file reads, proxy disk cache I/O, `fsync`, temporary upload writes and unlinks. Startup probes kernel and seccomp support automatically; when `io_uring_setup` is restricted (such as default container seccomp profiles), `auto` falls back seamlessly to Tokio file I/O and reports the reason via `rgnix_io_uring_enabled{reason=...}`. Pass `--io-uring on` to fail fast if `io_uring` is unavailable.
- **Stage 2 (experimental network I/O, default `--io-uring-net off`)**: Setting `--io-uring-net auto` or `on` enables multishot `accept`, multishot `recv` backed by a registered provided buffer ring (16 KiB per slot), async `send` and optional zero-copy `IORING_OP_SEND_ZC` (applied to writes `>= 16 KiB`). Cleartext HTTP/1.1 static file responses keep Linux `sendfile` zero-copy support on `io_uring` network sockets.

| CLI option | Environment variable | Default | Meaning |
|---|---|---|---|
| `--io-uring <auto\|on\|off>` | `RGNIX_IO_URING` | `auto` | Linux `io_uring` async file I/O mode (`auto` probes and falls back, `on` fails fast, `off` disables) |
| `--io-uring-entries <N>` | `RGNIX_IO_URING_ENTRIES` | `1024` | Per-worker submission queue entries (power of two, 64..=16384) |
| `--io-uring-net <off\|auto\|on>` | `RGNIX_IO_URING_NET` | `off` | Experimental `io_uring` network I/O mode (`on` requires `--io-uring` enabled) |
| `--io-uring-buf-ring-entries <N>` | `RGNIX_IO_URING_BUF_RING_ENTRIES` | `256` | Per-worker provided buffer ring slots of 16 KiB each (power of two, 64..=4096) |
| `--io-uring-send-zc` | `RGNIX_IO_URING_SEND_ZC` | `false` | Enable `IORING_OP_SEND_ZC` zero-copy TCP sends for writes `>= 16 KiB` when network `io_uring` is active |

See [Operations metrics — Linux `io_uring` metrics](metrics.md#linux-io-uring-metrics) for telemetry series.

## Optional HTTP/3 { #可选-http3 }

```sh
cargo build --locked --release --features http3,jemalloc,io-uring
rgnix serve -c nginx.conf
# Add http3 on; in the TLS server or http context of nginx.conf.
# Ingress/Gateway generate listeners from resources. Enable UDP on TLS listeners as follows.
rgnix ingress --hyper-http3 --ingress-class rgnix --publish-service namespace/service
helm upgrade --install rgnix charts/rgnix --set image.repository=YOUR_REPOSITORY --set image.tag=YOUR_TESTED_TAG --set hyper.http3=true
```

Use an image built with the `http3` feature. UDP shares the TLS TCP port, which must be fixed and nonzero. PROXY protocol is unsupported. Restart to change the UDP listener set. Helm exposes UDP on the public HTTPS port. TLS responses automatically include `Alt-Svc: h3=":PUBLIC_PORT"; ma=60`. The port comes from a valid request authority/Host and defaults to 443 when omitted. An explicitly configured Alt-Svc is preserved for deployments with different port mappings. The frontend load balancer must forward UDP.

HTTP/3 supports TLS 1.3, streaming uploads and responses, headers and trailers, RGL and body inspection, authentication, snapshots and budgets. Limits are 64 KiB of headers, 128 bidirectional streams, and QUIC receive windows of 1 MiB per stream and 8 MiB per connection. New connections consume the global connection budget. Streams waiting for headers also use the request budget. The QUIC idle timeout is 75 seconds. Header parsing and body/send operations use configured deadlines. Shared listeners with mTLS hosts request optional client certificates using the union of CAs for the handshake. Each request then checks the matched host's current CA and required/optional policy.

Absolute Gateway request/backendRequest deadlines cover HTTP/3 informational 102/103 responses, final headers, DATA, trailers and stream completion, including time spent waiting for QUIC send capacity. Timeouts reset the affected stream and release its budget, leaving sibling streams usable. A completed informational header block can still be followed by a final 504. An unfinished block times out by canceling that stream. HTTP/2 per-stream flow-control timeouts reset only the affected stream. If a complete response enters the shared TCP/TLS output queue and the final flush blocks, reaching the absolute deadline aborts the connection and discards unsent socket data to prevent late delivery. Existing I/O limits apply when absolute deadlines are disabled.

HTTP/3 sends queued 102/103 responses in order before the final response, even when they arrive together from the upstream. Blocked informational sends remain subject to `send_timeout` and any absolute deadline.

An error generated after the operation deadline has one separate, nonrenewable `send_timeout` budget for the body and final flush. This lets normally reading clients receive a complete 504 without restarting the upstream request or interrupting sibling HTTP/2 streams on an upstream timeout. A blocked error response still expires, is canceled and releases its budget.

HTTP/3 advertises Extended CONNECT and supports [RFC 9220 WebSocket](https://www.rfc-editor.org/rfc/rfc9220.html) and restricted TCP CONNECT. Tunnels stream through a bounded 64 KiB bridge and preserve half-closes in both directions. When the upstream finishes sending, the proxy delivers remaining bytes and waits for the bridge writer to confirm a clean close before sending QUIC FIN. Cancellation, timeout or failure resets only the affected QUIC stream. CONNECT forbids Content-Length. Unknown extension protocols return 501. RGL, authentication and concurrency permits cover the entire tunnel lifetime. Raw TCP CONNECT omits automatic Alt-Svc to avoid advertising the target upstream port as the frontend QUIC port.

Canceling the tunnel guard notifies the QUIC bridge task even while it waits to accept response headers, send DATA or finish. Expiry interrupts pending sends and discards buffered bytes. Restored client flow-control credit cannot resume expired data.

QUIC TLS 1.3 resumption uses a separate 512-entry in-memory session cache per listener and security generation. Route and plugin changes can retain tickets. Certificate, CA, SNI ownership or client authentication policy changes invalidate old tickets. Resumed handshakes still check certificate expiry and revocation. mTLS resumption preserves the original client identity and verifies it against the current host policy on every request. 0-RTT remains disabled to avoid repeating requests with side effects.

WebTransport is not advertised. HTTP/3 upstreams and active migration policy configuration are unsupported. TCP multi-SNI and mTLS session resumption retain the restrictions above. Cross-host, native amd64, browser HTTP/3 and prolonged stress qualification remain outstanding. Protocol smoke tests cannot establish these results. See [supplemental protocol validation](archive/validations/validation-hyper-protocols-2026-10-01.md).

## Validation and comparisons

The behavior scripts exercise shared contracts for both operating modes, including retention of the last valid snapshot after an invalid plugin publication.

```sh
python3 scripts/hyper_integration.py /path/to/rgnix
python3 scripts/integration.py /path/to/rgnix
```

Compare two Hyper builds with `scripts/benchmark_compare.py --plain-proxy --cases proxy-1k` for A/A or A/B runs. Keep configuration, CPU, concurrency, window length and the shared upstream identical. Interpret differences only after calibration passes.

An early candidate enabled small-message read buffer reuse, prebuilt hop-by-hop header names and a direct request path when retries were disabled. Existing body frames remained safe to hold, with retry policy unchanged. A two-worker 1 KiB comparison against jemalloc alone observed +3.87% throughput and −3.21% CPU per request, with both A/A checks passing. The 16 KiB and NGINX comparisons failed full calibration. Do not generalize from the earlier numbers.

[Further optimization and NGINX comparison](archive/validations/validation-hyper-performance-2026-09-30.md) reused the HTTP/1 informational response queue, retained parsed plain-proxy URIs and combined small file reads. For plain 1 KiB proxying, allocation and reallocation calls fell from about 36.5 to 30.6 per request, and cumulative requested bytes dropped by about 43%. The final 90 windows had no errors. No scenario passed full calibration across the before/after builds or against NGINX. Peak static file memory was also higher. Stable throughput gains and performance parity remain unproven.

The [September 28, 2026 product results](archive/validations/validation-hyper-product-2026-09-28.md) are separate from [historical standalone prototype results](archive/validations/validation-hyper-prototype-2026-09-28.md). See the [engine completion checks](archive/validations/validation-hyper-kernel-2026-09-28.md) for feature integration and acceptance. Earlier performance results measured the HTTP/1 subset available then. They do not establish current NGINX performance parity or production capacity after more features were integrated.

[CPU profiling and request context optimization](archive/validations/validation-hyper-profile-2026-09-28.md) pinned request state to a fixed heap location to reduce by-value copies in asynchronous state and completion queues. Captured libc copy bytes fell about 58.6% at the cost of one more allocation per request. This operation count measures copying only.

[Request state, client and timer optimization](archive/validations/validation-hyper-prepared-2026-09-28.md) further reduced the shared request context and moved fixed configuration work to publication. The experimental client uses an isolated `vendor/hyper-util` path dependency. reqwest/kube keep the registry version. Successful reads only clear timer state. Only actual upload progress extends the upstream read deadline. Empty flushes do not extend it. Mirroring and trace state each add a small allocation only when enabled.

[Connection reuse optimization](archive/validations/validation-hyper-pool-2026-09-28.md) shared immutable client state and tried an idle connection before creating connection race state on a miss. In the keepalive fixture, captured copy bytes fell another 15.5% and allocations dropped by about one per request. When the upstream closed every connection, about one extra allocation was needed. Connection expiry, cancellation and disabled retry rules stayed intact. Throughput qualification is recorded separately.

[NGINX implementation comparison](archive/validations/validation-nginx-aligned-2026-09-28.md) prepared a retention list for original request headers at publication. Fixed configurations keep only headers needed for rate limiting, hashing, logs and metrics. Configurations with variables retain the full original view. Forwarding, duplicate values and variables reading pre-modification values retain their semantics.

Experimental dependencies now isolate both `vendor/hyper` and `vendor/hyper-util`, leaving the reqwest/kube registry copies unchanged. For upstream Content-Length of 1..8192 bytes with the full body already in the read buffer, the original decoder completes framing and delivers `Bytes` directly, bypassing the body channel. This path never waits or reads extra to obtain a match. Incomplete responses, chunked or unknown lengths, trailers and upgrades keep their existing paths. Request dispatch and response callback channels remain.

One isolated measurement saw 1 KiB proxy allocations fall from about 42.3 to 30.5 per request. These are allocation counts, not a throughput percentage. The fixed-worker, independent-pool experiment failed calibration and was withdrawn. The validation record retains the patch and every window. See below for validation of the current worker ownership model.

[Streamlined execution checks](archive/validations/validation-hyper-plain-2026-09-30.md) prepared eligible fixed HTTP/1.1 responses and plain proxy plans without a URI at publication. This reduced full context and per-request string construction. Access logs, tracing, authentication, rate limits, tenants, RGL, Gateway, canaries, compression and dynamic variables keep the full path, with all configured functions intact. The retained implementation reduced 1 KiB proxy allocations to about 17.6 per request, but throughput failed full calibration. A separate experiment borrowing the upstream connection driver on the foreground path fixed a missed wakeup under load, yet showed insufficient benefit and was archived. This phase kept the request channel and worker model.

[Deep profiling and connection deadline fixes](archive/validations/validation-hyper-deep-2026-10-01.md) reduced upload state and used a callback without a recoverable request when replay was prohibited. Automatic Date checks moved to encoding. The fix also stopped idle HTTP/1 probes from running response read deadlines. Active request timeouts and cancellation stayed intact. Captured copy bytes, allocations and measured throughput are reported separately. Copy reductions cannot be treated as throughput gains. Pingora was still the default data plane at the time. Development has since moved to Hyper.

[Worker ownership and NGINX comparison](archive/validations/validation-hyper-workers-2026-10-01.md) retained independent reactors and dedicated explicit HTTP/1 pools. HTTP/2 and Auto continued sharing clients for multiplexing. All 327 runtime checks passed. Separate counts showed substantially fewer futex calls and context switches. Two-worker 1 KiB proxy throughput rose by about 33% / 23% in these observations, but the baseline, candidate and NGINX all failed calibration. The candidate also showed tail latency spikes. Stable gains and production capacity remain unverified. Intermittent resets on mTLS CA rotation also reproduced on the old build and were later traced to stale OpenSSL thread errors in the test client. See the gap validation record below.

[Idle receive probes and request future experiments](archive/validations/validation-hyper-dispatch-2026-10-01.md) kept the one-byte idle probe to reduce early allocations while responses still held buffers. Active reads and invalid data rejection stayed intact. Isolated 1 KiB proxy counts showed about 44% fewer cumulative allocated bytes with little change in copies. An unboxed request API increased copying without consistent throughput gains and was removed. The retained approach passed 271 product runtime checks. The final 36 windows completed 65,322,867 requests without errors, but no group passed full calibration. The observed −1.36% / +3.92% throughput changes do not establish stable gains. A separate owned prototype fixed truncated response handling and remained outside the product.

[Fixed backend plans and cached metric handles](archive/validations/validation-hyper-forward-2026-10-01.md) stored fixed backends directly in plain proxy plans and cached backend metric handles. Across 500 full-response checks, lookups for existing metrics fell from four per request to zero. Allocation and copy counts barely changed, and 273 runtime checks passed. The single-worker product comparison completed 34,367,831 requests over 36 windows with zero errors. All groups failed calibration. Changes in median throughput of −1.97% / −0.13% showed no confirmed gain. A separate two-worker connection-affinity prototype completed 36 windows, also failed all calibration checks and remained outside the product. Different conditions preclude comparing absolute throughput across these matrices. PGO and worker-local metric aggregation were still pending at this stage.

[Request preparation costs and renewed NGINX comparison](archive/validations/validation-hyper-closegap-2026-10-01.md) shared listener objects, borrowed already lowercase hostnames and avoided allocating names for known hop-by-hop fields. Allocations per request fell from about 16.05 to 14.05. Captured copy bytes fell about 7.4%. All 372 runtime checks passed. The 36 measured windows and 18 tail-latency windows recorded no errors, but same-version product calibration failed and concurrent CPU diagnostics confirmed no benefit. Stable performance close to NGINX remains unproven. The PGO [build procedure](pgo.md) ran successfully. Training showed no clear benefit and was omitted from the retained candidate and default build. Logging, budgets and other configured features stayed enabled.

For additional protocol and transport coverage, see the [October 1, 2026 validation record](archive/validations/validation-hyper-gaps-2026-10-01.md). Upstream Gateway conformance, cross-host operation, long soaks and stable performance still require independent evidence. Pingora was the default data plane during that validation. Current development uses Hyper.

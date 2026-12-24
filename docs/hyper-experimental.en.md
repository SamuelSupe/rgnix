# Hyper HTTP data plane { #实验性-hyper-http-数据面 }

rgnix uses the Hyper data plane and the Tokio runtime. The default source build includes Hyper. Official Linux packages and containers also enable HTTP/3, jemalloc and Linux `io_uring` (`--features http3,jemalloc,io-uring`).

```sh
cargo build --locked --release
./target/release/rgnix check -c examples/nginx.conf
./target/release/rgnix serve -c examples/nginx.conf
```

On GNU/Linux you can also enable `--features jemalloc`. jemalloc links statically as Rust's global allocator without `LD_PRELOAD`. Native C libraries retain their own allocation interfaces. Other targets use the system allocator.

Hyper is the only runtime engine. `--engine hyper` and `RGNIX_ENGINE=hyper` remain accepted for compatibility. `check` and `serve` validate the same configuration. `check` neither binds listeners nor verifies upstream reachability.

Hyper handles application, management and admission HTTP. The native Tokio host manages background services, signals and bounded shutdown. Management and admission ports have separate budgets of 128 concurrent connections each. Header reads and TLS handshakes each have a 5-second limit, and full control connections have a 30-second limit. JSON bodies are limited to 1 MiB and 5 seconds total. Control endpoints use HTTP/1 and close after the response. Each admission TLS connection reads the latest accepted certificate. An invalid rotation retains the previous identity.

Admission TLS shares a base context with session resumption disabled. Each SSL connection installs the current certificate. Asynchronous TLS I/O uses the same thread-local error queue isolation as application traffic.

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

Standalone file mode, Ingress and Gateway share the same data plane. Features include HTTPS/SNI reloads, downstream HTTP/2, h2c, HTTP/HTTPS upstreams, bidirectional gRPC and trailers, WebSocket, PROXY protocol, RGL request and response hooks and body inspection, JWT/external authentication/mTLS, static files, gzip/Brotli, sticky cookies, local tenant quotas and rate limits, and rollout policies.

```sh
rgnix ingress --ingress-class rgnix --publish-service namespace/service
rgnix gateway --gateway namespace/name --publish-service namespace/service
# Use the published Ingress chart
helm upgrade --install rgnix oci://ghcr.io/samuelsupe/rgnix/charts/rgnix --version 2.0.0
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
- Plain H1 builds a connection target URI only on a pool miss. Forwarding preserves the origin-form path, query and configured Host. Absolute URIs undergo only the required origin-form conversion. The selected backend still determines the TCP target and TLS verification name. Paths without percent signs are borrowed directly. Encoded paths retain strict escape, UTF-8 and normalization checks.
- The single-threaded native service reactor checks external I/O and timer events every 32 task polls. This cannot preempt synchronous blocking within a poll or eliminate host pauses. The default heartbeat remains 250 ms.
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

WebTransport is not advertised. HTTP/3 upstreams and active migration policy configuration are unsupported. TCP multi-SNI and mTLS session resumption retain the restrictions above. Cross-host, native amd64, browser HTTP/3 and prolonged stress qualification remain outstanding. Protocol smoke tests cannot establish these results.

## Validation and comparisons

The behavior scripts exercise shared contracts across operating modes, including retention of the last valid snapshot after an invalid plugin publication.

```sh
python3 scripts/hyper_integration.py /path/to/rgnix
python3 scripts/integration.py /path/to/rgnix
```

Compare two Hyper builds or compare against NGINX with `scripts/benchmark_compare.py --plain-proxy --cases proxy-1k` for A/A or A/B runs. Keep configuration, CPU affinity, concurrency, window length and the shared upstream identical, and interpret differences only after calibration passes.

For measured benchmark results against NGINX 1.28.0, Cachegrind instruction baselines, and reproducible profiling commands, see [Performance status and reproduction](performance.md) and the [v1.0.0 vs. NGINX 1.28.0 benchmark report](validation-rgnix-1.0-nginx-2026-12-08.md).

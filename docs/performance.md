# Performance status and reproduction

rgnix runs a single-engine Hyper + Tokio HTTP/1.1, HTTP/2, HTTP/3 data plane compiled with jemalloc and Linux `io_uring` support in official Linux packages and container images (`--features http3,jemalloc,io-uring`).

## Current benchmark evidence { #current-evidence }

### v2.4.0 vs. NGINX 1.28.0, Envoy 1.33.14, Full WAF/Deception & Real-Kernel XDP

On January 2, 2027, **v2.4.0** (`http3,jemalloc,io-uring`) was qualified on OrbStack Linux `7.2.12-orbstack` `aarch64` across the 10-profile 80-window matched NGINX suite (`142,706,237` formal requests, 0 errors, rgnix leading **7/10** profiles: `+90.5%` cache HIT `1k`, `+42.2%` stream `16k`/64c, `+41.5%` stream `16k`/256c, `+29.5%` static `16k`, `+1.7%` TLS 1.3 `1k`, `+1.5%` buffered `16k`, `+1.2%` direct `2B` with 3.6× lower P99), a 5-way comparison vs. **NGINX 1.28.0** and **Envoy 1.33.14** showing only **-0.6%** clean-traffic overhead for all 8 OWASP WAF rulesets (`enforce`) and **-1.6%** for full WAF + AI-Agent Active Deception on `stream-1k` (**2.34× faster than bare Envoy 1.33.14** at **55.5%** of Envoy's Peak PSS; sustained zero-LLM MCP synthesis at **149,345 req/s** and Labyrinth at **116,842 req/s**), **63/63** real-kernel XDP `veth`/`libxdp` checks (`15 ns/pkt` pass, `-54%` HTTP P99 under 100k pps UDP flood), **49/49** live NGINX parity checks, and all **51/51** ignored Rust release micro-benchmarks. See the [full v2.4.0 Validation & Benchmark Report](validation-rgnix-2.4.0-nginx-2027-01-02.md).

### v1.0.0 vs. NGINX 1.28.0 (10-profile matrix)

On December 8, 2026, GA release **v1.0.0** (`c4283ee`, Rust 1.100.1, `http3,jemalloc`) was compared with NGINX 1.28.0 on the same Apple M5 Max / OrbStack Linux arm64 host across 10 workload profiles (80 formal windows, 141,593,415 requests, 0 wrk errors), deterministic single-worker Cachegrind instruction counts (`proxy-1k` passing the 1% A/A and CV gate at 29,237.7 vs. 23,856.5 Ir/req), and live parity/runtime suites (49/49 NGINX parity, 68/68 cache/buffering with HTTP/3, 84/84 dual-worker Hyper integration).

rgnix achieved higher median throughput in 6 of 10 profiles (+60.4% static 16 KiB, +49.3% stream 16 KiB/64c, +26.0% warm cache HIT 1 KiB, +21.4% stream 1 KiB/256c, +16.0% stream 16 KiB/256c, +7.0% buffered 16 KiB) and near-parity on direct 2 B reply (-1.9%) and RGL `FastRequestPlan` vs. NGINX `map` header routing (-1.6%), while NGINX 1.28.0 led TLS 1.3 1 KiB (-16.9%), stream 1 KiB/64c (-15.2%), static P99 tail latency, and Peak PSS across all profiles. None of the 10 wrk profiles passed the strict shared-host repeatability gate. See the [full v1.0.0 vs. NGINX 1.28.0 report](validation-rgnix-1.0-nginx-2026-12-08.md).

### v1.1.0, v2.0.0, v2.1.x & v2.2.0 data-plane improvements

- **v2.2.0 subsystem hot paths & simplification (v2.2.0):** Across two full hardening & simplification rounds (`-46.8%` LOC across primary v2.2 modules, `52/52` Z3 proofs), full-LTO Release microbenchmarks accelerated ACME validation/keying up to **284.9×**, L4 TLS ClientHello SNI parsing **116.4×** (**9.3 ns/op**, supporting multi-record PQC-sized ClientHellos), declarative CORS evaluation **66.9×–291×** (**5.01 ns/op**), ModSec rule migration **58.7×** (`2.53 ms`), `/v1/topology` serialization **30.6×** (`0.22 ms`), Ingress migration **6.4×–11.3×**, and Gateway L4/mTLS snapshot builds **8.5×**. See [v2.2.0 release notes](releases/v2.2.0.md).

- **Linux `io_uring` (v1.1.0):** Official Linux releases enable `--features io-uring` with per-worker rings for async file/cache/log I/O (`--io-uring auto`) and opt-in multishot `accept`/`recv`/provided-buffer-ring/`IORING_OP_SEND_ZC` network I/O (`--io-uring-net auto|on`, `--io-uring-send-zc`), retaining Linux `sendfile` for cleartext HTTP/1.1 static responses. See [Hyper data plane — Linux `io_uring`](hyper-experimental.md#linux-io-uring).
- **Zero-Wasm scriptless experiments & fast bypass (v2.0.0):** Agent-Native traffic experiments using declarative `params.json` `rules` execute natively in Rust with **zero Wasmtime instantiation or fuel overhead**; setting `"enabled": false` or letting `expires_at` elapse short-circuits both request-body buffering and script evaluation with zero added request latency. See [Agent-Native Traffic Gateway](agent-gateway.md).
- **Zero-allocation NEON/SIMD Fast-Path WAF (v2.1.0):** The built-in OWASP Top 10 WAF & Active Honeypot engine executes a zero-spill aarch64 NEON (and portable x86-64) clean-traffic prefilter with lock-free atomic taint-shard filters, clearing clean API `GET` requests in **~59–61 ns/op** (~16.7M ops/s, **~72–74 ns/op** with a populated taint table) and 512 B JSON `POST` bodies in **~131 ns/op** (~7.6M ops/s) with zero heap allocations on clean traffic. See [Built-in Fast-Path WAF & Active Honeypot](waf-honeypot.md).
- **End-to-end hot-path & sharding overhaul (v2.1.1):** Eliminated real-world throughput cliffs across access logging (`plain.rs` fast-path emission, 8-shard padded `FileLogs`, zero-DOM streaming JSON serialization: **2.27×** combined / **2.61×** JSON / **3.88×** proxy + JSON access log), WAF multi-header & decoy enforcement (**1.52×–1.91×**), static `serve_full` alias (**1.95×** via 64-shard ETag cache and `RootDirCache`), concurrent cache hits (**1.38×** at 512 keys via `RwLock` read paths & `4096`-entry FIFO worker cache), JWT/mTLS verification (TLS L1 + `RwLock` L2 `verify_arc` zero-clone claims: **17.36×** cached / **7.70×** 8-thread), Wasm v2 & RGL parsing (**2.67×–3.30×**), and Gateway reconciliation & routing (**2.25×–3.13×**). See [v2.1.1 release notes](releases/v2.1.1.md).
- **Active `io_uring` worker activation, static alias fast path & formal-verified hot paths (v2.1.2):** Activated `io_uring` directly on production `BG hyper-*` workers with `COOP_TASKRUN|TASKRUN_FLAG` inline harvesting, TLS `OWNER_RING_ID`, and sharded metrics (**+43.4% RPS / -27.5% CPU** on 128 KiB disk cache; **+38.6% RPS / -28.1% CPU** on `--io-uring-net auto` vs. pre-opt); enabled the plain HTTP/1 fast path and `io_uring::fs` reads for static alias routes (**3.13× RPS / -68.4% CPU** on 2 KiB alias, **2.09× RPS / -52.5% CPU** on 16 KiB × 512-file alias); lowered JSON access-log CPU by **-20.7%** (`-24.3%` on proxy + JSON) and WAF 6-ruleset CPU by **-5.4%** even with all 8 newly proved bypasses closed; accelerated Gateway reconciliation (`P19` **-49.8% cold / -37.9% warm** vs. pre-opt, **-32.9% / -27.7%** vs. `v2.1.1`) and restored TLS telemetry (`P14` **2.89×**). See [v2.1.2 release notes](releases/v2.1.2.md).
- **Kubernetes soak baseline:** In a dedicated three-node kind cluster (two Hyper replicas limited to 2 CPU / 512 MiB each), a one-hour mixed workload (HTTP/TLS/RGL/OTLP) completed 613,597 requests with zero failures and a full-run P99 upper bound of 45.5 ms, and a 24-window HTTP/1 capacity matrix completed 54,706,014 responses with zero wrk errors (1.327–24.983 ms window P99). Always requalify capacity, tail latency, and access-log drop behavior on your target hardware and workload before production rollout.

## Key implemented data-plane optimizations

- Worker-private Tokio reactors with `SO_REUSEPORT` on Linux and explicit per-worker HTTP/1 upstream pools (`Hyper` connection future driven inline for plain H1 proxying).
- Gateway listener/host/path routing index, prepared `FastRequestPlan` for simple RGL header/method/path predicates (zero Wasmtime calls on eligible routes), and zero-Wasm declarative `params.json` evaluation.
- Nonblocking process-wide atomic request budgets and bounded producer-sharded hot counters/histograms aggregated synchronously at scrape time.
- Guarded Linux `sendfile` for cleartext HTTP/1.1 static files and eligible disk-cache hits, pooled Wasmtime compilation/instantiation resources, selective hop-by-hop header handling, and connection-local header-name caching.

See [vendor patch contracts](../vendor/README.md), [deployment budgets](deployment.md), and [RGL & Wasm reference](rgl.md).

## Reproduce and qualify

### Deterministic user-space instruction count (Cachegrind)

For single-worker user-space fixed costs on Linux (with Valgrind, OpenSSL, and `/usr/sbin/nginx` installed):

```sh
python3 scripts/profile_http_instructions.py \
  --binary /absolute/path/rgnix \
  --work-dir /native/linux/new-directory
```

- Add `--candidate /absolute/path/candidate` to compare two builds.
- Add `--case proxy-16k` for 16 KiB responses (default `proxy-1k`), `--extra-headers 64` for header-width sensitivity, and `--rotating-headers` to exercise header-cache fallback.
- Add `--nginx /usr/sbin/nginx` for a matched single-worker NGINX (`master_process off`) control.

Each sample subtracts a matching startup/warmup/shutdown run from a run with 2,000 extra validated responses using Cachegrind's flat instruction counts. Require every A/A pair and the group CV across 3 rounds (6 samples per binary) to stay within 1%. Instruction counts measure user-space CPU work only—never kernel time, shared-cache contention, throughput, or P99. Keep `--hyper-wakeup-probe` disabled during instruction runs.

### End-to-end throughput and tail-latency comparison

Use [scripts/benchmark_compare.py](../scripts/benchmark_compare.py) (`--help` for all options) on an isolated Linux test machine. Build with `--locked`, record compiler and binary hashes, pin client/proxy/origin CPU sets, verify response correctness, and keep feature settings equivalent.

Multi-worker NGINX/OpenResty plain HTTP frontends use `listen ... reuseport` to match rgnix's per-worker listeners. Verify actual per-worker CPU utilization alongside configured worker counts, run interleaved same-binary A/A calibration at every target worker/concurrency setting before interpreting A/B results, preserve rejected/outlier windows, and report CPU per request, P99, errors, and PSS/RSS alongside throughput.

### CPU, syscall, and hardware contention profiling

```sh
# CPU & syscall diagnostics (separate from uninstrumented throughput windows)
python3 scripts/profile_http.py \
  --matrix /native/linux/result.json \
  --binary /absolute/path/rgnix \
  --engines hyper nginx \
  --concurrency 256 --seconds 15 \
  --work-dir /native/linux/new-profile

# Hardware IPC / cache-to-cache diagnostics (Linux hosts with PMU counters)
python3 scripts/profile_http.py --mode ipc --workers 2 --binary /absolute/path/rgnix
python3 scripts/profile_http.py --mode c2c --sudo-perf --binary /absolute/path/rgnix
```

Keep instrumented `perf` / allocation runs separate from formal uninstrumented throughput measurements. When changing transport code, also run `scripts/check.sh`, `scripts/deadline_regressions.py`, `scripts/agent_gateway_e2e.py`, and `scripts/gateway_capacity.py` (see [Production readiness](production-readiness.md)).

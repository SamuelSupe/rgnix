# rgnix v1.0.0 vs. NGINX 1.28.0 Comprehensive Comparison Report

2026-12-08 · Apple M5 Max · OrbStack Linux arm64 · 2 workers per frontend · [简体中文版](validation-rgnix-1.0-nginx-2026-12-08.zh-CN.md)

## Executive Summary

This report compares the General Availability **rgnix v1.0.0** release (tag `v1.0.0` / commit `c4283ee`, built with Rust 1.100.1, `--release --locked --features http3,jemalloc`) against **NGINX 1.28.0** (Ubuntu `1.28.0-6ubuntu1.1`, `-flto=auto`, OpenSSL 3.5.3) on the same Linux arm64 host across four dimensions: end-to-end throughput/latency/resource benchmarking, deterministic single-worker user-space instruction counts (Valgrind Cachegrind), live functional parity and runtime verification, and architecture/capability trade-offs.

- **Throughput & Tail Latency (10 profiles, 80 formal windows, 141,593,415 requests, 0 errors):**
  - **rgnix v1.0.0 achieves higher median throughput in 6 of 10 profiles** (and **6 of 8 core profiles** matched against the December 6 snapshots), reversing the earlier v0.5.0/v0.6.0 standing where NGINX led 6/8 and 7/8.
  - **Clear rgnix leads:** 16 KiB static file **492,288 vs. 307,006 req/s (+60.4%, 4/4 adjacent pairs)**; 16 KiB streaming proxy at 64 conns **170,324 vs. 114,066 req/s (+49.3%, 4/4 pairs on both throughput and P99)**; 1 KiB warm cache HIT **230,471 vs. 182,941 req/s (+26.0%, 3/4 pairs)**; 1 KiB streaming proxy at 256 conns **207,067 vs. 170,593 req/s (+21.4%, 3/4 pairs on both throughput and P99)**; 16 KiB streaming proxy at 256 conns **128,726 vs. 110,987 req/s (+16.0%, 4/4 pairs)**; and 16 KiB buffered proxy **153,189 vs. 143,197 req/s (+7.0%)**.
  - **Near-parity on extended hot-path profiles:** Programmable header routing (zero-Wasmtime RGL `FastRequestPlan` vs. native NGINX `map`) reaches **209,581 vs. 212,883 req/s (-1.6%)**, with tighter rgnix P99 (**0.567 vs. 0.603 ms**, 3/4 adjacent pairs); 2-byte direct `return 200 ok` reaches **487,594 vs. 497,054 req/s (-1.9%)**.
  - **Where NGINX 1.28.0 retains clear advantages:** TLS 1.3 1 KiB streaming proxy (**159,025 vs. 132,211 req/s, rgnix -16.9%**, P99 **1.042 vs. 2.454 ms**); 1 KiB streaming proxy at 64 conns (**203,489 vs. 172,613 req/s, rgnix -15.2%**, P99 **0.853 vs. 1.261 ms**); static-file P99 tail latency (**0.592 vs. 1.178 ms**); and **consistently lower process-tree Peak PSS memory across all 10 profiles (18.1–22.8 MiB vs. 28.9–47.2 MiB)**.
- **Deterministic User-Space Instructions (Valgrind Cachegrind, host-jitter free):**
  - `proxy-1k` (both engines pass the 1% A/A and CV gate): rgnix v1.0.0 executes **29,237.7 Ir/req** (CV 0.12%) vs. NGINX 1.28.0 **23,856.5 Ir/req** (CV 0.02%), a **1.226× (+22.6%)** ratio — down **42.0%** from rgnix's October 24 baseline of 50,382.6 Ir/req.
  - `proxy-16k`: rgnix v1.0.0 executes **31,266.9 Ir/req** (CV 0.96%, round-2 A/A 2.58% fails the 1% gate) vs. NGINX 1.28.0 **28,476.9 Ir/req** (CV 0.04%), narrowing the user-space gap to **1.098× (+9.8%)**. Paired with the kernel-CPU breakdown below, lower kernel syscall cost explains why rgnix outperforms NGINX on 16 KiB proxying and warm cache hits despite slightly more user-space instructions.
- **Functional Parity & Runtime Verification (exact same Release binary):**
  - `scripts/nginx_parity.py` (differential check against local NGINX 1.28.0): **49 / 49 passed**.
  - `scripts/cache_buffering.py`: rgnix v1.0.0 (with `--http3`) **68 / 68 passed**; NGINX 1.28.0 reference **52 / 52 passed**.
  - `scripts/hyper_integration.py --threads 2`: **84 / 84 passed**; `rgnix check --require-pqc`: **passed**.
- **Repeatability Qualification Boundary:** On this shared OrbStack virtualized host, none of the 10 profiles simultaneously passed the strict `≤10%` throughput and `≤20%` P99 repeatability gates, and 3 rgnix windows experienced transient host CPU contention (`< 1.85` cores). Every window is preserved without filtering; production capacity and SLOs still require isolated bare-metal or cluster validation.

---

## 1. Throughput & Tail Latency

Each cell reports the median across four formal measurement windows (2 rounds × 2 slots per engine). Relative delta uses NGINX 1.28.0 as the denominator. P50, P95, and P99 latencies are in milliseconds using wrk's stall-corrected latency distribution. The first 8 profiles match the December 6 validation protocol verbatim; the final 2 profiles extend coverage to `Action::Reply` direct responses and `FastRequestPlan` programmable header routing.

| Workload Profile | Conns | rgnix 1.0 req/s | NGINX 1.28 req/s | rgnix Delta | P50 rgnix / NGINX | P95 rgnix / NGINX | P99 rgnix / NGINX |
|---|---:|---:|---:|---:|---:|---:|---:|
| Stream proxy 1 KiB | 64 | 172,613 | 203,489 | -15.2% | 0.346 / 0.294 | 0.693 / 0.564 | 1.261 / 0.853 |
| Stream proxy 1 KiB | 256 | 207,067 | 170,593 | **+21.4%** | 1.187 / 1.474 | 1.764 / 2.236 | **2.153** / 2.640 |
| Stream proxy 16 KiB | 64 | 170,324 | 114,066 | **+49.3%** | 0.368 / 0.573 | 0.606 / 0.825 | **0.886** / 1.087 |
| Stream proxy 16 KiB | 256 | 128,726 | 110,987 | **+16.0%** | 1.937 / 2.220 | 3.085 / 3.037 | 4.285 / 3.653 |
| Buffered proxy 16 KiB | 64 | 153,189 | 143,197 | **+7.0%** | 0.380 / 0.395 | 0.705 / 0.773 | **1.012** / 1.238 |
| Static file 16 KiB | 64 | 492,288 | 307,006 | **+60.4%** | 0.116 / 0.180 | 0.211 / 0.340 | 1.178 / **0.592** |
| TLS 1.3 proxy 1 KiB | 64 | 132,211 | 159,025 | -16.9% | 0.439 / 0.366 | 1.598 / 0.684 | 2.454 / **1.042** |
| Warm cache HIT 1 KiB | 64 | 230,471 | 182,941 | **+26.0%** | 0.252 / 0.318 | 0.490 / 0.567 | **0.718** / 0.782 |
| Direct return 2 B (`return`) | 64 | 487,594 | 497,054 | -1.9% | 0.105 / 0.096 | 0.285 / 0.277 | 0.886 / 0.863 |
| Header routing (RGL vs. `map`) | 64 | 209,581 | 212,883 | -1.6% | 0.293 / 0.282 | 0.435 / 0.432 | **0.567** / 0.603 |

![Throughput and P99 latency medians and min-max ranges across 10 profiles](validation/rgnix-1.0-nginx-2026-12-08/performance.png)

### Key Observations

1. **Large-payload streaming, hot static files, and warm cache hits:** rgnix v1.0.0 outperforms NGINX 1.28.0 by **+49.3% / +16.0%** on 16 KiB streaming proxy (64c / 256c), **+60.4%** on 16 KiB static files, and **+26.0%** on 1 KiB warm cache hits — winning **4/4 adjacent pairs** on `stream-16k` and `static-16k`. On `static-16k`, however, NGINX maintains tighter P99 tail latency (**0.592 vs. 1.178 ms**) even though rgnix leads on P50 and P95.
2. **Zero-Wasmtime programmable routing parity:** In `route-header`, rgnix executes a live RGL script (routing 50/50 between `primary` and `canary` upstreams based on `x-canary` while mutating `x-selected`) via its native `FastRequestPlan` evaluator. Throughput is **209,581 vs. 212,883 req/s (-1.6%)** relative to NGINX's native C `map` directive, with lower P99 latency (**0.567 vs. 0.603 ms**, winning 3/4 adjacent pairs).
3. **TLS 1.3 and low-concurrency 1 KiB proxying:** In `tls-stream-1k`, both engines negotiated identical parameters (`TLSv1.3`, `TLS_AES_256_GCM_SHA384`, and the hybrid post-quantum group `X25519MLKEM768`). Even setting aside the two rgnix windows affected by transient host CPU dips (1.36 and 1.74 cores), full 2.00-core rgnix windows (130k–133k req/s) remain behind NGINX (152k–168k req/s), with higher user-space (5.70 vs. 4.53 µs/req) and kernel-space (9.42 vs. 8.04 µs/req) CPU cost.

---

## 2. CPU Breakdown (User + Kernel) & Memory Footprint

CPU accounts for user (`u`) and kernel (`s`) CPU time across the entire frontend process tree; per-request CPU cost is window CPU seconds divided by completed wrk requests. Memory reports 4-window medians of 200 ms sampled **Peak PSS** and **Peak RSS**. Because the frontend NGINX shares executable text pages with the co-located 4-worker NGINX origin (proportionally split in PSS), both **Peak PSS** and **Peak RSS** are reported side by side.

| Workload Profile | Conns | CPU Cores rgnix / NGINX | CPU µs/req (user+sys) rgnix / NGINX | Peak PSS MiB rgnix / NGINX | Peak RSS MiB rgnix / NGINX |
|---|---:|---:|---:|---:|---:|
| Stream proxy 1 KiB | 64 | 1.99 / 2.00 | 11.98 (`3.40u+8.58s`) / **9.91** (`2.64u+7.26s`) | 31.08 / **18.87** | 35.54 / **30.87** |
| Stream proxy 1 KiB | 256 | 2.00 / 2.00 | **9.82** (`3.00u+6.82s`) / 11.94 (`3.19u+8.71s`) | 40.08 / **20.66** | 44.49 / **32.70** |
| Stream proxy 16 KiB | 64 | 2.00 / 2.00 | **12.22** (`3.34u+8.88s`) / 18.70 (`3.98u+14.72s`) | 33.40 / **18.85** | 37.85 / **30.86** |
| Stream proxy 16 KiB | 256 | 2.00 / 2.00 | **16.05** (`4.72u+11.33s`) / 18.15 (`3.99u+14.16s`) | 47.21 / **20.33** | 51.66 / **32.40** |
| Buffered proxy 16 KiB | 64 | 1.99 / 1.99 | **13.03** (`3.46u+9.57s`) / 13.92 (`3.80u+10.12s`) | 33.31 / **19.01** | 37.73 / **30.90** |
| Static file 16 KiB | 64 | 1.99 / 1.99 | **4.07** (`1.23u+2.85s`) / 6.48 (`1.83u+4.64s`) | 29.90 / **18.34** | 34.35 / **30.24** |
| TLS 1.3 proxy 1 KiB | 64 | 1.87 / 2.00 | 15.13 (`5.70u+9.42s`) / **12.56** (`4.53u+8.04s`) | 35.93 / **22.83** | 41.27 / 41.27 |
| Warm cache HIT 1 KiB | 64 | 1.99 / 1.99 | **8.76** (`4.95u+3.81s`) / 10.86 (`3.99u+6.85s`) | 30.07 / **19.03** | **34.74** / 37.06 |
| Direct return 2 B (`return`) | 64 | 1.99 / 1.98 | 4.09 (`1.31u+2.79s`) / **3.98** (`1.09u+2.89s`) | 28.94 / **18.13** | 33.63 / **30.24** |
| Header routing (RGL vs. `map`) | 64 | 2.00 / 2.00 | 9.54 (`2.93u+6.67s`) / **9.39** (`2.73u+6.67s`) | 31.46 / **18.78** | 36.06 / **30.88** |

![CPU cost user/kernel breakdown and Peak PSS memory footprint across 10 profiles](validation/rgnix-1.0-nginx-2026-12-08/resources.png)

### Resource Analysis

- **Kernel CPU explains the biggest throughput swings:**
  - `stream-16k` (64c): rgnix spends **8.88 µs/req** in kernel space versus **14.72 µs/req** for unbuffered NGINX (+65.8% higher kernel cost), giving rgnix a 34.7% total CPU advantage.
  - `cache-hit-1k`: While rgnix spends slightly more user CPU (4.95 vs. 3.99 µs/req), its kernel CPU is nearly half of NGINX's (**3.81 vs. 6.85 µs/req**), driving the +26.0% throughput lead.
  - `static-16k`: rgnix uses less CPU in both user (1.23 vs. 1.83 µs) and kernel space (2.85 vs. 4.64 µs). Both frontends served the same file from `/dev/shm` tmpfs, and NGINX used the same default configuration (`open_file_cache` disabled) as prior validation runs.
- **Memory footprint:** rgnix Peak PSS spans **28.94–47.21 MiB** vs. NGINX's **18.13–22.83 MiB** (1.55×–2.32×), widest at 256 concurrent connections due to jemalloc arenas, per-connection Tokio/Hyper buffers, and embedded Wasmtime/OpenSSL state. On a raw Peak RSS basis, NGINX's cache manager/loader subprocesses push `cache-hit-1k` RSS to **37.06 MiB** (vs. rgnix **34.74 MiB**), and `tls-stream-1k` RSS ties at **41.27 MiB**.
- **Headroom & upstream connection reuse:** Direct origin baselines reached **599,490 req/s** (1 KiB) and **479,629 req/s** (16 KiB). Across all 80 formal windows, client CPU peaked at **2.51 / 4 cores** and origin CPU peaked at **1.76 / 4 cores**, confirming frontend-bound measurements. rgnix recorded **36,897,077 reused** vs. **199 new** upstream checkouts (**99.9995%** reuse).

---

## 3. Deterministic Single-Worker User-Space Instructions (Cachegrind)

To isolate code efficiency from virtualized host scheduling noise, we ran `scripts/profile_http_instructions.py` (Valgrind 3.24.0 Cachegrind, 1 worker, 3 rounds × 2 repeats, 2,000 requests + 100 warmup per sample, subtracting matched startup/warmup/shutdown controls) against both binaries with a strict 1% A/A and CV gate.

| Case | rgnix 1.0.0 Median Ir/req | rgnix CV / Max A/A / Gate | NGINX 1.28.0 Median Ir/req | NGINX CV / Max A/A / Gate | Ratio (rgnix / NGINX) |
|---|---:|---:|---:|---:|---:|
| `proxy-1k` | **29,237.7** | 0.12% / 0.24% / **PASS** | **23,856.5** | 0.02% / 0.04% / **PASS** | **1.226×** (+22.6%) |
| `proxy-16k` | **31,266.9** | 0.96% / 2.58% / FAIL | **28,476.9** | 0.04% / 0.07% / **PASS** | **1.098×** (+9.8%) |

- **Top hot functions (`proxy-1k`):**
  - rgnix v1.0.0: `httparse::parse_headers_iter_uninit` (1,807 Ir, 6.2%), `hyper::proto::h1::role::Client::parse` (1,598 Ir, 5.5%), `memcpy` (1,232 Ir, 4.2%), `HeaderMap::try_append2` (1,143 Ir, 3.9%), `PlainFuture::poll` (1,136 Ir, 3.9%), `Server::encode` (1,052 Ir, 3.6%), `tokio::Registration::poll_ready` (987 Ir, 3.4%).
  - NGINX 1.28.0: stripped/unresolved symbols `???` (7,441 Ir, 31.2%), `ngx_http_parse_header_line` (3,608 Ir, 15.1%), `ngx_hash_find` (1,812 Ir, 7.6%), `_int_malloc` (1,114 Ir, 4.7%), `memcpy` (764 Ir, 3.2%).
- **Payload scaling & historical drop:** Moving from 1 KiB to 16 KiB adds **+4,620 Ir/req (+19.4%)** in NGINX versus only **+2,029 Ir/req (+6.9%)** in rgnix, shrinking the user-space instruction gap from +22.6% to +9.8%. Compared with the October 24 baseline (`e4d9cbf`: 50,382.6 Ir/req), rgnix v1.0.0 cuts single-worker 1 KiB user-space instructions by **42.0%**.
- Note: On `proxy-16k`, rgnix round-2 repeat-1 recorded 31,933 Ir/req vs. 31,121–31,411 across the other five samples, causing round-2 A/A to hit 2.58% (above the 1% gate); all samples are retained. Cachegrind counts user-space instructions only and excludes kernel syscalls and multi-core cache contention.

---

## 4. Version Evolution (v0.5.0 → v0.6.0 → v1.0.0)

Compared against the December 6 snapshots measured on the same Apple M5 Max / OrbStack Linux arm64 host and NGINX 1.28.0 baseline, the v0.7.0–v1.0.0 hot-path optimizations (`6ffcf00`, `2dc057b`, `8b4916b`, `235b207`, `52ad6b0`, `P19`–`P21`, and Rust 1.100.1) produce broad gains across all 8 shared profiles:

| Core Profile | `731637e` (v0.5.0, Dec 6) | `9517494` (v0.6.0, Dec 6) | `c4283ee` (v1.0.0, Dec 8) | Relative Shift vs. v0.6.0 |
|---|---:|---:|---:|---:|
| Stream proxy 1 KiB / 64c | -14.6% (122k / 143k) | -36.3% (108k / 170k) | **-15.2%** (173k / 203k) | +21.1 pp |
| Stream proxy 1 KiB / 256c | -28.0% (90k / 125k) | -23.6% (79k / 103k) | **+21.4%** (207k / 171k) | +45.0 pp |
| Stream proxy 16 KiB / 64c | +25.0% (111k / 89k) | -9.6% (57k / 63k) | **+49.3%** (170k / 114k) | +58.9 pp |
| Stream proxy 16 KiB / 256c | +10.5% (98k / 88k) | +15.1% (92k / 80k) | **+16.0%** (129k / 111k) | +0.9 pp |
| Buffered proxy 16 KiB / 64c | -24.5% (81k / 107k) | -35.9% (77k / 121k) | **+7.0%** (153k / 143k) | +42.9 pp |
| Static file 16 KiB / 64c | -58.7% (121k / 293k) | -63.0% (116k / 313k) | **+60.4%** (492k / 307k) | +123.4 pp |
| TLS 1.3 proxy 1 KiB / 64c | -8.8% (92k / 101k) | -20.4% (116k / 146k) | **-16.9%** (132k / 159k) | +3.5 pp |
| Warm cache HIT 1 KiB / 64c | -31.7% (133k / 194k) | -46.7% (151k / 283k) | **+26.0%** (230k / 183k) | +72.7 pp |

![rgnix v0.5.0 / v0.6.0 / v1.0.0 throughput evolution relative to NGINX 1.28.0 and Cachegrind instructions](validation/rgnix-1.0-nginx-2026-12-08/evolution.png)

> **Cross-date caveat:** The December 6 runs used the VM's ext4 filesystem (`$HOME/.cache`), whereas this v1.0.0 run placed its shared work directory on native Linux `tmpfs` (`/dev/shm`, identically shared by both rgnix and NGINX) because the VM root volume had ~246 MiB free, and background host load was lower (origin baseline rose from 378k to 599k req/s). Within-round comparisons between rgnix and NGINX are strictly matched; cross-date ratios and deterministic Cachegrind counts are the proper basis for historical trend comparisons.

---

## 5. Repeatability & Adjacent-Pair Win Rate

Rounds execute in mirrored order (`rgnix → NGINX → NGINX → rgnix` in round 1, reversed profile order and `NGINX → rgnix → rgnix → NGINX` in round 2). Same-round symmetric difference is `200 × |A − B| / (A + B)`, and CV is sample standard deviation divided by mean across four windows. Gates require `≤10%` for throughput and `≤20%` for P99 on both engines. The table reports the worst (maximum) A/A and CV across both engines and adjacent-pair wins out of 4.

| Workload Profile | Conns | Max RPS A/A / CV | Max P99 A/A / CV | Gate Pass (RPS / P99) | rgnix Adjacent-Pair Wins (RPS / P99) |
|---|---:|---:|---:|---:|---:|
| Stream proxy 1 KiB | 64 | 44.5% / 32.0% | 98.3% / 80.4% | No / No | 1/4 / 1/4 |
| Stream proxy 1 KiB | 256 | 31.6% / 19.2% | 52.9% / 32.1% | No / No | 3/4 / 3/4 |
| Stream proxy 16 KiB | 64 | 27.8% / 37.9% | 82.3% / 83.7% | No / No | **4/4 / 4/4** |
| Stream proxy 16 KiB | 256 | 36.8% / 27.5% | 56.4% / 49.1% | No / No | **4/4** / 1/4 |
| Buffered proxy 16 KiB | 64 | 33.6% / 20.1% | 53.8% / 37.9% | No / No | 2/4 / 2/4 |
| Static file 16 KiB | 64 | 33.9% / 24.2% | 68.3% / 41.8% | No / No | **4/4** / 0/4 |
| TLS 1.3 proxy 1 KiB | 64 | 74.1% / 33.3% | 150.7% / 85.7% | No / No | 1/4 / 0/4 |
| Warm cache HIT 1 KiB | 64 | 59.9% / 38.7% | 136.8% / 114.7% | No / No | 3/4 / 1/4 |
| Direct return 2 B (`return`) | 64 | 51.8% / 31.7% | 64.5% / 33.7% | No / No | 2/4 / 2/4 |
| Header routing (RGL vs. `map`) | 64 | 23.7% / 11.9% | 47.3% / 28.4% | No / No | 1/4 / 3/4 |

- **Disclosed low-CPU outlier windows (`< 1.85` cores, all retained):**
  - `1-tls-stream-1k-c64-1-rgnix`: 1.36 cores, 61,402 req/s, P99 7.217 ms (primary driver of TLS A/A 74.1% and upper P99 bound).
  - `2-tls-stream-1k-c64-3-rgnix`: 1.74 cores, 151,576 req/s, P99 3.399 ms.
  - `2-cache-hit-1k-c64-3-rgnix`: 1.76 cores, 110,140 req/s, P99 4.224 ms (primary driver of cache-hit A/A 59.9%).

---

## 6. Functional Verification & Architecture Matrix

### 6.1 Automated Verification on the Exact Measured Binary

| Suite | Scope / Oracle | Result | Coverage |
|---|---|---:|---|
| `scripts/nginx_parity.py` | Local NGINX 1.28.0 differential oracle | **49 / 49 passed** | Exact/prefix/wildcard vhosts, strict HTTP/1.1 Host & port & HTTP/1.0 rules, URI decoding (`%`, `#`, `?`, UTF-8), `Range`/`If-Range`, `add_header` inheritance & `always`, `return` precedence, timeouts & upstream errors, `keepalive_timeout 0`, trailing-slash 301 |
| `scripts/cache_buffering.py` (rgnix) | rgnix v1.0.0 (`--http3`) | **68 / 68 passed** | H1/H2/H3 cache fill & shared hits, `Vary` isolation & schema updates, `Cache-Control`/`Set-Cookie`/`Authorization`/`Range` bypass, concurrent miss lock coalescing, slow-reader file pinning & cancellation release, disk spill & send-timeout cleanup |
| `scripts/cache_buffering.py` (NGINX) | NGINX 1.28.0 reference | **52 / 52 passed** | Verified reference cache & buffering semantics on the control binary |
| `scripts/hyper_integration.py` | Dual-worker Hyper runtime | **84 / 84 passed** | Atomic reload/rollback snapshot isolation, global & backend budgets, per-IP handshake & connection limits, streaming uploads & early rejections, H2 flow-control timeouts, OTLP/W3C trace propagation, graceful drain & FD exhaustion recovery |
| `rgnix check --require-pqc` | Hybrid PQC TLS capability check | **Passed** | Confirmed OpenSSL 3.5 + rustls/quinn-proto PQC support |

### 6.2 Architecture, Security & Ecosystem Comparison

| Dimension | rgnix v1.0.0 | NGINX 1.28.0 (OSS) |
|---|---|---|
| **Language & Memory Safety** | Rust 1.100.1 (Edition 2024), memory-safe core, `cap-std` directory capability sandbox preventing symlink escape | C (highly mature, historically larger pointer/buffer CVE attack surface) |
| **Concurrency Model** | Single-process multi-threaded Tokio/Hyper + jemalloc; worker-isolated reactors and idle upstream pools | Master + multi-worker processes (epoll + `reuseport`), minimal per-worker baseline memory |
| **Protocols** | HTTP/1.1, HTTP/2 (TLS ALPN, h2c prior-knowledge & Upgrade), HTTP/3 (QUIC built-in), bidirectional gRPC, WebSocket (H1/H2), SSE, restricted CONNECT | HTTP/1.1, HTTP/2, HTTP/3 (QUIC), WebSocket, gRPC, L4 `stream` (TCP/UDP), `mail` |
| **TLS & Post-Quantum (PQC)** | OpenSSL 3.5 + stable `quinn-proto`/rustls; TCP TLS & HTTP/3 hybrid ML-KEM (`X25519MLKEM768`), per-route `sslPqc`/`sslGroups`, strict multi-SNI session isolation, mTLS hot-reload, native Admin API TLS hot-reload | OpenSSL 3.5 (TLS 1.3 & PQC group negotiation), granular `ssl_protocols`/`ssl_ciphers`/OCSP stapling/dynamic variables |
| **Kubernetes Integration** | Built-in Kubernetes Gateway API `v1.6.1` & Ingress controller, `RoutePolicy v1beta1` (CEL + validating webhook), direct EndpointSlice routing, canary rollouts, multi-tenant governance | Requires external controller (e.g., NGINX Gateway Fabric or ingress-nginx) |
| **Programmability** | Built-in RGL + Wasmtime v2 ABI (OCI delivery + Ed25519 verification) + zero-Wasmtime native `FastRequestPlan` for pure request policies | Mature C module ecosystem, `njs`, or OpenResty (LuaJIT); native `map`/`rewrite` |
| **Policies & Health Checks** | Built-in token-bucket rate/concurrency limits, JWT (JWKS), `auth_request`, Envoy RLS gRPC v3 (TLS/H2/PQC), active HTTP health checks, sticky cookie / rendezvous hash, optional Linux XDP L3/L4 | OSS provides `limit_req`/`limit_conn`/`auth_request`; active health checks, JWT, and sticky sessions typically require NGINX Plus or third-party modules |
| **Observability & Operations** | Built-in Prometheus `/metrics`, OTLP traces/logs (W3C propagation), native log rotation (`rgnix_log_rotation`), Admin API atomic reload & history rollback | `stub_status`, custom `log_format`/syslog, `nginx -s reload` graceful worker swap (no built-in Prometheus/OTLP) |
| **Binary Size & Memory** | **38 MiB** binary; 2-worker Peak PSS **28.9–47.2 MiB** | **1.6 MiB** binary; 2-worker Peak PSS **18.1–22.8 MiB** |
| **Compatibility Boundaries** | Strict fail-closed validation (unknown directives fail fast); no `stream`/`mail`, dynamic `proxy_pass` variables, non-UTF-8 path bytes, `autoindex`, or custom `log_format` | Decades of legacy directive coverage, `stream`/`mail`, dynamic variables, and extensive third-party modules |

---

## 7. Selection Guidance & Remaining Optimization Targets

1. **When rgnix v1.0.0 is the stronger fit:**
   - Kubernetes Gateway API / Ingress deployments seeking a **single memory-safe binary** uniting data plane, control plane, Prometheus/OTLP, JWT/Envoy RLS, and active health checks.
   - Workloads heavy on **≥16 KiB streaming proxying**, **warm cache hits**, or **programmable routing (RGL/Wasm)** without maintaining OpenResty/LuaJIT stacks.
   - Edge deployments requiring supply-chain verification, capability-based file sandboxing, and native HTTP/3 + hybrid ML-KEM PQC.
2. **When NGINX 1.28.0 remains the stronger fit:**
   - Tightly memory-constrained environments (`< 20 MiB` PSS) or configurations relying on L4 `stream`/`mail`, third-party C modules, or complex dynamic NGINX variables.
   - Pure **TLS 1.3 small-payload proxying** or workloads gated strictly on **static-file P99 tail latency**.
3. **Next high-leverage optimization areas for rgnix:**
   - **TLS 1.3 1 KiB proxy path:** Both user (5.70 vs. 4.53 µs) and kernel (9.42 vs. 8.04 µs) CPU and 64c P99 (2.454 vs. 1.042 ms) trail NGINX.
   - **Static-file P99 tail latency:** Throughput leads by +60.4%, while P99 (1.178 vs. 0.592 ms) shows tail jitter at ~500k req/s.
   - **High-concurrency memory footprint:** 256c Peak PSS (40–47 MiB) can be trimmed further through per-connection buffer sizing and allocator tuning.

---

## 8. Environment, Artifacts & Reproduction

- **Binaries & Digests:**
  - `rgnix 1.0.0`: commit `c4283ee43f124b9c1b75943093bd7514ffdb9af7` (tag `v1.0.0`), Rust `1.100.1 (20ddd0171 2026-11-25)`, LLVM `23.1.5`, `cargo build --release --locked --features http3,jemalloc --bin rgnix`, SHA-256 `d7ecb325be8b7a2a999d044e179603acd7b682c24df97840b56e0d435c604108`.
  - `NGINX 1.28.0`: Ubuntu package `1.28.0-6ubuntu1.1` (`/usr/sbin/nginx`), SHA-256 `f6543200b866fad21ee74f2e3b753e27c0a5c39c671e95ba001529270471f77d`.
  - Tooling: `wrk 4.1.0-4build2`, `valgrind-3.24.0`, `OpenSSL 3.5.3`.
- **Host & CPU Pinning:** Apple M5 Max, OrbStack Ubuntu 25.10 Linux `7.2.12-orbstack` arm64 (18 vCPUs), guest loopback; frontend 2 workers pinned to vCPUs `10–11`, wrk 4 threads pinned to vCPUs `0–3`, shared 4-worker NGINX origin pinned to vCPUs `6–9`, coordinator pinned to vCPU `12`.
- **Formal Run Window:** 2026-12-08 09:43:44–09:58:05 UTC; 2 s warmup (38,274,019 requests, 0 errors) + 8 s measurement (141,593,415 requests, 0 errors) per window, with byte-exact preflight and postflight checks on all 80 windows and verified zero origin hits for static, cache-hit, and direct-return windows.
- **Raw Evidence:**
  - [Benchmark runner run.py](validation/rgnix-1.0-nginx-2026-12-08/run.py)
  - [Complete 80-window dataset windows.json](validation/rgnix-1.0-nginx-2026-12-08/windows.json)
  - [Aggregated statistics summary.json](validation/rgnix-1.0-nginx-2026-12-08/summary.json)
  - [Verification record verification.json](validation/rgnix-1.0-nginx-2026-12-08/verification.json)
  - [Cachegrind raw output (1 KiB)](validation/rgnix-1.0-nginx-2026-12-08/instructions-1k.json) · [(16 KiB)](validation/rgnix-1.0-nginx-2026-12-08/instructions-16k.json)

### Reproduce (on OrbStack Linux arm64 from repository root)

```sh
work=/dev/shm/rgnix-1.0-repro
mkdir -p "$work/src" "$work/bin"
git archive v1.0.0 | tar -x -C "$work/src"
cargo +1.100.1 build --manifest-path "$work/src/Cargo.toml" \
  --release --locked --features http3,jemalloc --bin rgnix
cp "$work/src/target/release/rgnix" "$work/bin/rgnix"

# 1. Functional parity and runtime verification
python3 "$work/src/scripts/nginx_parity.py" "$work/bin/rgnix"
python3 "$work/src/scripts/cache_buffering.py" "$work/bin/rgnix" --http3 --output "$work/cache-rgnix.json"
python3 "$work/src/scripts/cache_buffering.py" /usr/sbin/nginx --nginx --output "$work/cache-nginx.json"
python3 "$work/src/scripts/hyper_integration.py" --threads 2 "$work/bin/rgnix"

# 2. 10-profile, 80-window performance matrix
taskset -c 12 python3 docs/validation/rgnix-1.0-nginx-2026-12-08/run.py \
  --source "$work/src" --rgnix "$work/bin/rgnix" --nginx /usr/sbin/nginx --work "$work/formal"

# 3. Deterministic single-worker Cachegrind instruction counts
python3 "$work/src/scripts/profile_http_instructions.py" \
  --binary "$work/bin/rgnix" --nginx /usr/sbin/nginx --case proxy-1k --work-dir "$work/instr-1k"
python3 "$work/src/scripts/profile_http_instructions.py" \
  --binary "$work/bin/rgnix" --nginx /usr/sbin/nginx --case proxy-16k --work-dir "$work/instr-16k"
```

### Scope & Limitations

This comparison covers loopback HTTP/1.1 keep-alive proxying, TLS 1.3 (hybrid PQC) HTTP/1.1 proxying, 16 KiB buffered proxying, hot static files, single-object warm cache hits, direct replies, RGL header routing, and single-worker user-space instruction counts. Open-loop fixed arrival rates, short-lived connections and TLS handshake throughput, HTTP/2 multiplexing and HTTP/3 QUIC throughput, cold-cache disk spill, physical NICs, amd64, multi-replica clusters, and long-duration soak workloads require separate measurements.

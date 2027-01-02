# rgnix v2.4.0 Validation & Benchmark Report (NGINX, Envoy, WAF/Deception & Real-Kernel XDP)

2027-01-02 · OrbStack Linux `7.2.12-orbstack` `aarch64` (18 vCPU, `/dev/shm` tmpfs) · 2 workers per frontend (`CPUs 10,11`) · 4-worker NGINX origin (`CPUs 6–9`) · 4-thread `wrk` (`CPUs 0–3`)

## Executive summary

Using the same 10-profile 80-window interleaved harness as the [v1.0.0 report](validation-rgnix-1.0-nginx-2026-12-08.md) and [v2.3.1 report](validation-rgnix-2.3.1-nginx-2026-12-28.md), plus a new 5-way comparative suite against **NGINX 1.28.0** and **Envoy 1.33.14**, real-kernel XDP `veth`/`libxdp` & `BPF_PROG_TEST_RUN` validation, and all **51** ignored Rust release micro-benchmarks, we qualified **rgnix v2.4.0** (`cargo build --release --locked --features http3,jemalloc,io-uring`):

- **NGINX 1.28.0 live behavioral parity (`scripts/nginx_parity.py`):** **49 / 49** scenarios passed.
- **10-scenario, 80-window matched benchmark vs. NGINX 1.28.0 (`142,706,237` formal requests + `56,924,213` warmup requests, `0` errors, `0` low-CPU windows, `99.9994%` upstream keepalive reuse):**
  - **rgnix leads in 7 of 10 profiles:** `cache-hit-1k` **+90.5%** (`733,547` vs. `384,981 req/s`, **4/4** win), `stream-16k` 64c **+42.2%** (`236,154` vs. `166,062 req/s`, **4/4** win, lower P99), `stream-16k` 256c **+41.5%** (`223,851` vs. `158,231 req/s`, **4/4** win, lower P99), `static-16k` (`io_uring`) **+29.5%** (`559,790` vs. `432,421 req/s`, **4/4** win), `tls-stream-1k` (TLS 1.3) **+1.7%** (`251,018` vs. `246,758 req/s`, **4/4** win), `buffered-16k` **+1.5%** (`232,531` vs. `229,130 req/s`), and `return-2b` **+1.2%** (`763,862` vs. `755,063 req/s`, P99 **3.6× lower**: `0.598` vs. `2.138 ms`).
  - **NGINX leads in 3 profiles and Peak PSS:** `stream-1k` 256c (**-4.4%**), `stream-1k` 64c (**-9.3%**), `route-header` (**-9.5%** median / **-6.6%** adjacent pair, rgnix P99 won **3/4**), and lower Peak PSS (`17.4–22.4 MiB` vs. `29.0–44.9 MiB`).
- **5-way comparative vs. Envoy 1.33.14 & WAF / Active Deception overhead (`scripts/defense_deception_benchmark.py`, 64c, 0 errors):**
  - Enabling all **8 built-in OWASP WAF rulesets (`enforce`)** adds only **-0.6%** throughput overhead on `return-2b` (`783,421` vs. `787,772 req/s`) and **-0.6%** on `stream-1k` (`271,954` vs. `273,685 req/s`).
  - Adding **full AI-Agent Active Deception** (Persona, all 7 decoy packs including `ai-mcp` and `graphql-introspect`, watermarked credentials, labyrinth, shadow writes, response breadcrumbs, multi-class taint + feedback) adds only **-1.6%** total clean-traffic overhead on `stream-1k` (`269,225 req/s`, `+0.12 µs/req`, `+4.5 MiB` PSS) — still **2.34× faster than bare Envoy 1.33.14** (`115,179 req/s`) at **55.5% of Envoy's Peak PSS** (`31.6` vs. `56.8 MiB`).
  - Sustained zero-LLM active deception synthesis reaches **149,345 req/s** (`0.577 ms` P99) for synthetic JSON-RPC 2.0 MCP responses and **116,842 req/s** (`0.745 ms` P99) for HMAC-signed paginated Labyrinth pages.
- **Real-kernel Linux XDP (`scripts/xdp_integration.py`, `xdp_kernel_benchmark.py`, `xdp_benchmark.py`):**
  - **63 / 63** real-kernel `veth` + `libxdp` integration checks passed, including RFC 8926 Geneve TEB+options decapsulation and custom `src_subnet/20/56` prefix masking.
  - Restoring the `KEYED_RATES` compile-time guard on `global_ceiling` cut non-keyed XDP kernel execution from `25 ns` to **`15 ns/pkt`** (`drop` **`17 ns`**, LPM set lookup **`17–19 ns`**, keyed per-IP GCRA bucket **`42 ns`**).
  - Under a 100k pps UDP flood on native `veth`, XDP `filter` drops ~500k flood packets in kernel, cutting HTTP P99 tail latency by **-54%** (`0.248 ms` vs. `0.541 ms` pass-only) while sustaining **`766,482 req/s`**.
- **All 51 / 51 ignored Rust release micro-benchmarks** and **Gateway API v1.6.1 Conformance offline inventory** passed; multi-kernel CI (`ubuntu-22.04`, `ubuntu-24.04`, `ubuntu-24.04-arm`) and dedicated Gateway API Conformance workflow (`.github/workflows/conformance.yml`) are now wired into GitHub Actions.

---

## 1. 10-scenario matched benchmark: rgnix v2.4.0 vs. NGINX 1.28.0

Each metric is the median of 4 formal 5-second windows (2-second warmup, 2 interleaved rounds: round 1 `rgnix → nginx → nginx → rgnix`, round 2 reversed). Adjacent-pair median (`Adj%`) cancels inter-round host frequency drift. Origin direct baseline: 1 KiB `760,664 req/s`, 16 KiB `667,507 req/s`.

| Profile | Conc. | rgnix v2.4.0 req/s | NGINX 1.28 req/s | Diff | Adj% | P50 (ms) r/n | P99 (ms) r/n | CPU µs/req (`u+s`) r / n | Peak PSS MiB r/n | Pair wins (RPS/P99) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `cache-hit-1k` | 64 | **733,547** | 384,981 | **+90.5%** | **+90.1%** | **0.080** / 0.161 | 1.715 / **0.222** | **2.71** (`0.97+1.73`) / 5.19 (`2.10+3.08`) | 30.0 / **18.2** | **4/4** / 0/4 |
| `stream-16k` | 64 | **236,154** | 166,062 | **+42.2%** | **+42.7%** | **0.264** / 0.385 | **0.466** / 0.599 | **8.46** (`2.47+6.00`) / 12.04 (`2.64+9.39`) | 32.2 / **18.3** | **4/4** / **3/4** |
| `stream-16k` | 256 | **223,851** | 158,231 | **+41.5%** | **+41.5%** | **1.133** / 1.594 | **1.715** / 2.050 | **8.93** (`2.71+6.23`) / 12.63 (`2.79+9.77`) | 44.9 / **19.9** | **4/4** / **3/4** |
| `static-16k` | 64 | **559,790** | 432,421 | **+29.5%** | **+29.9%** | **0.105** / 0.141 | 1.163 / **0.220** | **3.55** (`1.05+2.50`) / 4.62 (`1.34+3.29`) | 30.9 / **17.6** | **4/4** / 1/4 |
| `tls-stream-1k` | 64 | **251,018** | 246,758 | **+1.7%** | **+2.1%** | **0.245** / 0.253 | 0.433 / **0.387** | **7.97** (`2.87+5.08`) / 8.10 (`3.14+4.97`) | 32.8 / **22.4** | **4/4** / 1/4 |
| `buffered-16k` | 64 | **232,531** | 229,130 | **+1.5%** | **+1.8%** | **0.271** / 0.273 | 0.499 / **0.424** | **8.59** (`2.55+6.04`) / 8.72 (`2.54+6.23`) | 32.6 / **18.3** | **3/4** / 2/4 |
| `return-2b` | 64 | **763,862** | 755,063 | **+1.2%** | **+0.1%** | 0.076 / **0.074** | **0.598** / 2.138 | **2.59** (`0.85+1.75`) / 2.65 (`0.71+1.95`) | 29.0 / **17.4** | 2/4 / **3/4** |
| `stream-1k` | 256 | 291,649 | **304,997** | -4.4% | -3.8% | 0.866 / **0.821** | 1.340 / **1.150** | 6.85 (`2.25+4.57`) / **6.52** (`1.91+4.61`) | 38.0 / **20.1** | 0/4 / 1/4 |
| `stream-1k` | 64 | 264,284 | **291,264** | -9.3% | -9.3% | 0.237 / **0.212** | 0.457 / **0.371** | 7.57 (`2.25+5.32`) / **6.85** (`1.88+5.00`) | 30.4 / **18.3** | 0/4 / 0/4 |
| `route-header` | 64 | 247,933 | **273,868** | -9.5% | -6.6% | 0.248 / **0.227** | 0.439 / **0.413** | 8.07 (`2.70+5.36`) / **7.31** (`2.14+5.17`) | 30.5 / **18.0** | 1/4 / **3/4** |

---

## 2. rgnix (Plain / WAF / Active Deception) vs. NGINX 1.28.0 vs. Envoy 1.33.14

Measured with [`scripts/defense_deception_benchmark.py`](../scripts/defense_deception_benchmark.py) (2 workers pinned to `CPUs 10,11`, 64 connections, 2 interleaved 5-second rounds, 2-second warmup, 0 errors; Envoy runs with `--network host --cpuset-cpus 10,11 --concurrency 2`). Every defense mode verifies live `403` SQLi blocking, synthetic `/.env` Persona + watermarked credentials, JSON-RPC 2.0 MCP synthesis, and paginated Labyrinth responses before measurement.

| Scenario (64c) | Frontend | Median req/s | vs. rgnix-plain | P50 (ms) | P99 (ms) | CPU µs/req | Peak PSS (MiB) |
|---|---|---:|---:|---:|---:|---:|---:|
| `return-2b` | `rgnix-plain` | 787,772 | baseline | 0.073 | 1.621 | 2.54 | 26.0 |
| `return-2b` | `rgnix-waf` (8 rulesets `enforce`) | **783,421** | **-0.6%** | 0.075 | **0.161** | 2.55 | 30.2 |
| `return-2b` | `rgnix-waf-deception` (WAF + full AI Deception) | **759,017** | **-3.6%** | **0.066** | 0.165 | 2.63 | 30.5 |
| `return-2b` | `NGINX 1.28.0` (plain) | 819,156 | +4.0% | 0.069 | 1.769 | — | — |
| `return-2b` | `Envoy 1.33.14` (plain, BoringSSL) | 328,655 | -58.3% | 0.188 | 0.279 | 6.07 | 54.6 |
| `stream-1k` | `rgnix-plain` | 273,685 | baseline | 0.226 | 0.427 | 7.30 | 27.0 |
| `stream-1k` | `rgnix-waf` (8 rulesets `enforce`) | **271,954** | **-0.6%** | 0.231 | **0.362** | 7.35 | 30.9 |
| `stream-1k` | `rgnix-waf-deception` (WAF + full AI Deception) | **269,225** | **-1.6%** | 0.230 | 0.392 | 7.42 | 31.6 |
| `stream-1k` | `NGINX 1.28.0` (plain) | 293,959 | +7.4% | 0.209 | 0.380 | — | — |
| `stream-1k` | `Envoy 1.33.14` (plain, BoringSSL) | 115,179 | -57.9% | 0.548 | 0.798 | 17.36 | 56.8 |
| `stream-16k` | `rgnix-plain` | **229,368** | baseline | **0.271** | **0.502** | **8.71** | **28.8** |
| `stream-16k` | `NGINX 1.28.0` (plain) | 164,597 | -28.2% | 0.383 | 0.534 | — | — |
| `stream-16k` | `Envoy 1.33.14` (plain, BoringSSL) | 105,213 | -54.1% | 0.597 | 0.871 | 19.00 | 57.8 |
| `decoy-mcp-trap` | `rgnix-deception-synth` (`POST /mcp` JSON-RPC 2.0) | **149,345** | active synth | 0.418 | 0.577 | 13.37 | 31.3 |
| `decoy-labyrinth` | `rgnix-deception-synth` (HMAC paginated page) | **116,842** | active synth | 0.509 | 0.745 | 17.09 | 31.2 |

---

## 3. Real-kernel XDP validation & benchmarks

- **Real-kernel `veth` + `libxdp` integration (`scripts/xdp_integration.py --libxdp`):** **63 / 63 PASS**, verifying RGL→Clang→eBPF kernel verifier, least-privilege capability execution without `CAP_SYS_ADMIN`, generic & native `veth` filtering, atomic SIGHUP & content-watched reloads, OTLP protobuf network events, durable content-addressed rollback, in-kernel ban expiry, `--persist` across `SIGKILL`, `libxdp` dispatcher coexistence, **RFC 8926 Geneve TEB+options decapsulation**, and **custom `src_subnet/20/56` prefix masking**.
- **Kernel `BPF_PROG_TEST_RUN` per-packet latency (`scripts/xdp_kernel_benchmark.py`, 7 rounds × 100,000 repeats, CPU 0):**

| Kernel Case | Median (ns/pkt) | Raw 7-round runs (ns) |
|---|---:|---|
| `pass` (unconditional pass) | **15 ns** | `[15, 15, 15, 15, 15, 15, 15]` |
| `drop` (UDP dst port 443 drop) | **17 ns** | `[17, 17, 17, 18, 17, 17, 17]` |
| `scope_one` / `scope_first` / `scope_bypass` | **15 ns** | `[15..16]` |
| `scope_last` (32 ports + 16 protocols worst case) | **29 ns** | `[30, 28, 29, 28, 30, 31, 28]` |
| `set_miss` (LPM trie miss) | **17 ns** | `[18, 17, 17, 17, 17, 17, 17]` |
| `set_hit` (LPM trie CIDR drop) | **19 ns** | `[19, 19, 19, 19, 19, 19, 19]` |
| `per_ip_bucket` (keyed GCRA + global ceiling CAS) | **42 ns** | `[42, 42, 42, 42, 42, 42, 42]` |

- **Native `veth` HTTP under 100k pps UDP flood (`scripts/xdp_benchmark.py`, 3 rounds × 4s, 64c, 0 errors):**

| XDP Mode | UDP Flood | Median HTTP req/s | P99 (ms) | Notes |
|---|---|---:|---:|---|
| `none` | off / 100k pps | `828,449` / `834,309` | `0.103` / `0.087` | No XDP hook attached |
| `pass` | off / 100k pps | `775,236` / `751,199` | `0.167` / `0.541` | Flood reaches kernel UDP stack |
| `filter` | off / 100k pps | `781,402` / **`766,482`** | `0.166` / **`0.248`** | Drops ~500k flood pkts in XDP (**-54%** P99 vs. `pass` under flood) |

---

## 4. Rust release micro-benchmarks (`51 / 51` passed) & Gateway API Conformance

All **51** `#[ignore]` release micro-benchmarks passed (`cargo test --release --locked --features http3,jemalloc,io-uring --lib -- --ignored --test-threads=1`). Selected highlights:

- **Routing & L4:** 1,000 routes × 100 hosts `49.2 ns/op` (`20.34 Mops/s`); L4 TLS ClientHello SNI parse `12.4 ns/op`; L4 500-route TLS match `10.4 ns/op`; 256-route Gateway `RegexSet` **29.0×** vs. linear scan.
- **Defense & Security:** Full `evaluate()` clean API GET `249.1 ns/op` (`4.02 Mops/s`); clean GET with populated taint table `255.7 ns/op`; SQLi evasion detect `796.6 ns/op`; XSS JSON detect `702.4 ns/op`; cached JWT RS256 verify **221.6×** (`0.03 µs/op` 8-thread); cached mTLS keepalive authorize **708.5×**; ACME HTTP-01/TLS-ALPN-01 idle lookup `2.16–2.24 ns/op` (`3.31–3.46 Gops/s` 8-thread); CORS compiled origin match `4.94 ns/op`.
- **Control Plane, RGL & Telemetry:** Gateway typed reconcile cache (1,500 K8s objs) **10.33×** (`0.96 ms` warm); K8s 1k indexed Service/Slice/Secret reconcile `0.78 ms`; Ed25519 artifact mem-memo **2,382×**; RGL `FastRequestPlan` vs. Wasmtime **9.8×** (`serve_full`) / **3.7×** (`l2_defense`); direct JSON access log **6.79×** (`0.23 µs/op`); 8-thread sharded telemetry `59.8 ns/req` (`16.73 M req/s`).
- **Gateway API v1.6.1 Conformance & Multi-Kernel CI (100% live pass):** Live `kind` v1.34 + MetalLB + `rgnix operator` experimental-channel conformance suite ([run #53254999904](https://github.com/SamuelSupe/rgnix/actions/runs/53254999904), `149.79s`) passed **100%** with **0 failures / 0 skipped**: `GATEWAY-HTTP` Core **37 / 37** + Extended **31 / 31** (all 25 extended features), `GATEWAY-GRPC` Core **15 / 15** + Extended **1 / 1**, Provisional / TCPRoute **9 / 9**. Multi-kernel XDP CI matrix (`ubuntu-22.04` 6.8 x86_64, `ubuntu-24.04` 6.11+ x86_64, `ubuntu-24.04-arm` 6.11+ arm64) + OrbStack `7.2.12` arm64: **4 / 4 kernels PASS** (see [Gateway API support matrix](gateway-conformance.md)).

## 5. Reproducing locally (Linux)

```sh
cargo build --release --locked --features http3,jemalloc,io-uring --bin rgnix

# 1. NGINX live behavioral parity (49 scenarios)
python3 scripts/nginx_parity.py target/release/rgnix

# 2. 5-way rgnix (Plain / WAF / Active Deception) vs. NGINX & Envoy
sudo python3 scripts/defense_deception_benchmark.py \
  --rgnix target/release/rgnix --nginx /usr/sbin/nginx \
  --envoy-image envoyproxy/envoy:v1.33-latest \
  --seconds 5 --warmup 2 --rounds 2 --concurrency 64 \
  --output .local/defense-envoy-bench.json

# 3. 10-scenario 80-window matched rgnix vs. NGINX
taskset -c 12 python3 docs/validation/rgnix-1.0-nginx-2026-12-08/run.py \
  --source . --rgnix target/release/rgnix --nginx /usr/sbin/nginx \
  --work /dev/shm/rgnix-bench --seconds 5 --warmup 2

# 4. Real-kernel XDP integration (63 checks), BPF_PROG_TEST_RUN & native veth flood
sudo python3 scripts/xdp_integration.py target/release/rgnix --libxdp --output .local/xdp-validation.json
sudo python3 scripts/xdp_kernel_benchmark.py target/release/rgnix --cpu 0 --rounds 7 --output .local/xdp-kernel.json
sudo python3 scripts/xdp_benchmark.py target/release/rgnix --client wrk --seconds 4 --rounds 3 \
  --server-cpus 10,11 --client-cpus 0,1,2,3 --flood-cpus 4 --output .local/xdp-veth.json

# 5. All 51 ignored Rust release micro-benchmarks & offline Gateway API conformance check
cargo test --release --locked --features http3,jemalloc,io-uring --lib -- --ignored --nocapture --test-threads=1
python3 scripts/gateway_conformance.py --offline-check
```

> Note: Results were captured in an OrbStack Linux VM on shared host hardware for matched side-by-side comparison; qualify strict production capacity and 24-hour SLOs on dedicated target hardware.

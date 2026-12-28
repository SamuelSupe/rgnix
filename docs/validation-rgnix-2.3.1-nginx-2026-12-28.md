# rgnix v2.3.1 vs. NGINX 1.28.0 Benchmark Summary

2026-12-28 · OrbStack Linux `7.2.12-orbstack` `aarch64` (17 vCPU, 31 GiB RAM, `/dev/shm` tmpfs) · 2 workers per frontend

## Summary

This report benchmarks the released **rgnix v2.3.1** binary (commit `1ac1b53`, `cargo build --release --locked --features http3,jemalloc,io-uring`, SHA-256 `bd292d1ad0385256`, `rgnix_io_uring_enabled{reason="enabled"} 1`) head-to-head against **NGINX 1.28.0** (Ubuntu `1.28.0-6ubuntu1.1`, `-flto=auto`, OpenSSL 3.5.3, SHA-256 `f6543200b866fad2`) using the same 10-profile, 80-window interleaved harness ([`run.py`](validation/rgnix-1.0-nginx-2026-12-08/run.py)) established in the [v1.0.0 comparison report](validation-rgnix-1.0-nginx-2026-12-08.md).

- **NGINX behavioral parity (`scripts/nginx_parity.py`):** **49 / 49 scenarios passed** live against local NGINX 1.28.0 (exact/prefix/wildcard virtual hosts, strict Host/port/HTTP 1.0 checks, URI percent-encoding & UTF-8 paths, `Range`/`If-Range`, `add_header` inheritance, `return` precedence, upstream error/timeout status mapping, and directory redirects).
- **Throughput & latency (10 profiles, 80 formal 8s windows, 106,827,624 formal requests + 27,580,290 warmup requests, 0 errors):**
  - **rgnix leads clearly on large streaming proxies and static files:** 16 KiB streaming proxy at 256c **+48.2%** (`153,862` vs `103,832 req/s`, **4/4** throughput & **4/4** P99 wins); 16 KiB static files with `io_uring` file I/O **+20.8%** (`233,316` vs `193,142 req/s`, **4/4** throughput & **3/4** P99 wins, passing strict `<10%` A/A & CV); 16 KiB streaming proxy at 64c **+35.1%** adjacent-pair median (**3/4** throughput & **4/4** P99 wins).
  - **Near parity on small proxies, hot cache, direct return & RGL routing:** 1 KiB hot cache HIT **-1.7%** (`176,710` vs `179,838 req/s`, peak window `310k` vs `301k`); 1 KiB streaming proxy **-4.8%** (256c) / **-6.1%** (64c, lower P99 median `1.320` vs `1.476 ms`); programmable header routing (`RGL FastRequestPlan` vs NGINX `map`) **-7.5%** (`116,782` vs `126,199 req/s`, P99 `1.091` vs `1.115 ms`); 2-byte `return` **-8.8%** with **2.1× lower P99** (`1.329` vs `2.777 ms`, **3/4** P99 wins).
  - **NGINX leads on TLS 1.3 small-body proxy and memory footprint:** TLS 1.3 1 KiB proxy (both negotiating `TLS_AES_256_GCM_SHA384` + PQC `X25519MLKEM768`) **-18.4%** (adjacent **-14.8%**, `82,432` vs `100,984 req/s`); 16 KiB buffered proxy **-5.4%** adjacent median (`-27.5%` raw median due to host frequency transition between rounds); and lower process-tree peak PSS across all profiles (**17.6–21.8 MiB** vs **31.3–50.0 MiB**).
- **Built-in OWASP WAF (`enforce`, all 8 core rulesets) overhead:** On 2 workers at 64c, enabling full 8-ruleset `enforce` WAF (`sqli`, `xss`, `path-traversal`, `rce`, `ssrf`, `java-rce`, `xxe-ssti`, `scanner`; verified HTTP `403` on SQLi) sustains **221,104 req/s** on 2-byte return (`+4.2 µs/req`, PSS `+4 MiB`) and **74,759 req/s** on 1 KiB reverse proxy (`24.87 µs/req`).

---

## 1. 10-Profile Throughput, Latency & Resource Comparison

Each value is the median across 4 formal 8-second windows (Round 1: `rgnix → nginx → nginx → rgnix`; Round 2: reversed profiles and `nginx → rgnix → rgnix → nginx`). Because the host hypervisor can shift guest vCPU frequencies between rounds, **Adj%** reports the median of the 4 strictly adjacent `(rgnix, nginx)` pair differences.

| Profile | Conc | rgnix 2.3.1 req/s | NGINX 1.28 req/s | Median Diff | Adj% | P50 (ms) r/n | P99 (ms) r/n | CPU µs/req (`u+s`) r / n | Peak PSS MiB r/n | Adj Wins (RPS / P99) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `stream-16k` | 256 | **153,862** | 103,832 | **+48.2%** | **+43.5%** | **1.804** / 2.597 | **2.768** / 3.990 | **14.34** (`4.17+10.17`) / 20.99 (`4.35+16.63`) | 50.0 / **20.2** | **4/4** / **4/4** |
| `static-16k` | 64 | **233,316** | 193,142 | **+20.8%** | **+21.4%** | **0.245** / 0.302 | **1.024** / 1.594 | **8.59** (`2.49+6.11`) / 10.28 (`2.78+7.50`) | 32.6 / **17.7** | **4/4** / **3/4** |
| `stream-16k` | 64 | **117,412** | 112,998 | **+3.9%** | **+35.1%** | **0.539** / 0.602 | **1.090** / 1.297 | **17.09** (`4.39+12.70`) / 19.31 (`3.98+15.31`) | 35.8 / **18.5** | **3/4** / **4/4** |
| `cache-hit-1k` | 64 | 176,710 | 179,838 | -1.7% | -5.1% | 0.353 / 0.347 | 0.679 / 0.568 | 11.41 (`6.93+4.48`) / **11.07** (`4.10+6.91`) | 32.8 / **18.5** | 2/4 / 1/4 |
| `stream-1k` | 256 | 122,498 | 128,611 | -4.8% | -5.5% | 2.034 / 1.968 | 4.348 / 2.987 | 16.03 (`4.83+11.21`) / **15.52** (`3.95+11.57`) | 42.4 / **20.2** | 1/4 / 2/4 |
| `stream-1k` | 64 | 123,296 | 131,255 | -6.1% | -7.7% | 0.515 / 0.476 | **1.320** / 1.476 | 16.14 (`4.42+11.72`) / **14.87** (`3.56+11.32`) | 33.3 / **18.3** | 0/4 / 2/4 |
| `route-header` | 64 | 116,782 | 126,199 | -7.5% | -9.3% | 0.535 / 0.494 | **1.091** / 1.115 | 17.08 (`5.18+11.95`) / **15.80** (`4.27+11.53`) | 33.5 / **18.2** | 0/4 / 2/4 |
| `return-2b` | 64 | 357,118 | 391,642 | -8.8% | -7.8% | 0.165 / 0.150 | **1.329** / 2.777 | 5.40 (`1.71+3.69`) / **5.05** (`1.46+3.60`) | 31.3 / **17.6** | 0/4 / **3/4** |
| `buffered-16k` | 64 | 114,949 | 158,652 | -27.5% | -5.4% | 0.504 / 0.445 | 1.257 / 0.716 | 17.27 (`4.86+12.40`) / **14.02** (`3.76+10.26`) | 35.9 / **18.6** | 1/4 / 1/4 |
| `tls-stream-1k` | 64 | 82,432 | 100,984 | -18.4% | -14.8% | 0.728 / 0.607 | 2.755 / 1.319 | 23.32 (`9.65+13.67`) / **19.69** (`7.01+12.68`) | 38.4 / **21.8** | 0/4 / 1/4 |

- **Repeatability & disclosure:** 4 profiles (`static-16k`, `stream-1k` 64c/256c, `return-2b`) passed the strict throughput A/A ≤ 10% and CV ≤ 10% gate; 2 of 80 windows had frontend CPU `< 1.85` cores due to brief host contention (`1-return-2b-c64-4-rgnix`: 1.78 cores; `2-tls-stream-1k-c64-3-rgnix`: 1.77 cores). All windows are retained without pruning.
- **Bottleneck & reuse verification:** Origin direct baselines were **387,642 req/s** (1 KiB) and **345,276 req/s** (16 KiB). Peak client CPU was **2.15 / 4.0** cores and peak origin CPU was **1.59 / 4.0** cores, keeping the bottleneck strictly on the 2-core frontend. rgnix upstream pool reuse was **99.9994%** (`27,983,812` reused vs `168` new).

---

## 2. Built-in OWASP WAF (`enforce`) Overhead

Measured on the same 2-worker CPU topology (64c, 2 interleaved rounds, 4s/window) enabling all 8 built-in OWASP rulesets (`sqli`, `xss`, `path-traversal`, `rce`, `ssrf`, `java-rce`, `xxe-ssti`, `scanner`):

| Profile | rgnix plain (no WAF) | rgnix + 8-ruleset WAF (`enforce`) | NGINX plain (no WAF) |
|---|---:|---:|---:|
| `return-2b` (64c) | 500,007 req/s (`4.73 µs`, P99 `1.003 ms`) | **221,104 req/s** (`8.94 µs`, P99 `2.135 ms`, PSS `32.0 MiB`) | 358,441 req/s (`5.54 µs`, P99 `1.922 ms`) |
| `stream-1k` (64c) | 154,008 req/s (`13.96 µs`, P99 `2.321 ms`) | **74,759 req/s** (`24.87 µs`, P99 `3.953 ms`, PSS `36.0 MiB`) | 130,676 req/s (`15.14 µs`, P99 `2.817 ms`) |

---

## 3. Reproducing Locally (Linux)

```sh
cargo build --release --locked --features http3,jemalloc,io-uring --bin rgnix

# 1. Live differential NGINX compatibility check (49 scenarios)
python3 scripts/nginx_parity.py target/release/rgnix

# 2. 10-profile, 80-window matched benchmark (disjoint CPU sets: wrk 0-3, origin 6-9, frontend 10-11)
taskset -c 12 python3 docs/validation/rgnix-1.0-nginx-2026-12-08/run.py \
  --source . --rgnix target/release/rgnix --nginx /usr/sbin/nginx \
  --work /dev/shm/rgnix-bench --seconds 8 --warmup 2
```

For production capacity planning, always validate on isolated bare-metal or dedicated cluster nodes rather than a shared-host virtual machine.

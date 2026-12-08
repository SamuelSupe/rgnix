# rgnix v1.0.0 与 NGINX 1.28.0 完整对比报告

2026-12-08 · Apple M5 Max · OrbStack Linux arm64 · 每个前端 2 个 worker · [English version](validation-rgnix-1.0-nginx-2026-12-08.md)

## 核心结论

本次对正式发布的 **rgnix v1.0.0**（tag `v1.0.0` / commit `c4283ee`，Rust 1.100.1，`--release --locked --features http3,jemalloc`）与同机 **NGINX 1.28.0**（Ubuntu `1.28.0-6ubuntu1.1`，`-flto=auto`，OpenSSL 3.5.3）进行了端到端性能压测、单核用户态指令数（Cachegrind）测定、行为差分验证与架构能力对比。

- **吞吐与延迟（10 组场景、80 个正式窗口、141,593,415 次请求，0 错误）**：
  - **rgnix v1.0.0 在 10 组场景中的 6 组（及与历史报告对齐的 8 组核心场景中的 6 组）取得更高吞吐中位数**，较 2026-12-06 的 v0.5.0/v0.6.0 快照实现大幅反转。
  - **rgnix 显著领先的场景**：16 KiB 静态文件 **492,288 对 307,006 req/s（+60.4%，4/4 相邻窗领先）**；16 KiB 流式代理 64 连接 **170,324 对 114,066 req/s（+49.3%，4/4 吞吐与 P99 双领先）**；1 KiB 热缓存 HIT **230,471 对 182,941 req/s（+26.0%，3/4 领先）**；1 KiB 流式代理 256 连接 **207,067 对 170,593 req/s（+21.4%，3/4 吞吐与 P99 双领先）**；16 KiB 流式代理 256 连接 **128,726 对 110,987 req/s（+16.0%，4/4 领先）**；16 KiB 缓冲代理 **153,189 对 143,197 req/s（+7.0%）**。
  - **基本持平的新增热路径场景**：编程路由（RGL `FastRequestPlan` 零 Wasmtime 原生求值 vs NGINX `map`）**209,581 对 212,883 req/s（-1.6%）**，且 rgnix P99 更低（**0.567 对 0.603 ms**，3/4 相邻窗胜出）；2 字节直返 `return 200 ok` 为 **487,594 对 497,054 req/s（-1.9%）**。
  - **NGINX 1.28.0 仍占优势的场景**：TLS 1.3 流式代理 1 KiB（**159,025 对 132,211 req/s，rgnix -16.9%**，P99 **1.042 对 2.454 ms**）；64 连接 1 KiB 流式代理（**203,489 对 172,613 req/s，rgnix -15.2%**，P99 **0.853 对 1.261 ms**）；16 KiB 静态文件的 P99 尾延迟（**0.592 对 1.178 ms**）；以及**全场景更低的进程树峰值 PSS 内存（18.1–22.8 MiB 对 28.9–47.2 MiB）**。
- **确定性用户态指令数（Cachegrind，消除宿主机抖动）**：
  - `proxy-1k`（两边均通过 1% A/A 与 CV 门禁）：rgnix v1.0.0 为 **29,238 Ir/请求**（CV 0.12%），NGINX 1.28.0 为 **23,856 Ir/请求**（CV 0.02%），rgnix 高 **+22.6%（1.226×）**——相比 2026-10-24 的 50,383 Ir/请求下降了 **42.0%**。
  - `proxy-16k`：rgnix v1.0.0 为 **31,267 Ir/请求**（CV 0.96%，第 2 轮 A/A 2.58% 未过 1% 门禁），NGINX 1.28.0 为 **28,477 Ir/请求**（CV 0.04%），差距缩小至 **+9.8%（1.098×）**。结合实测内核态 CPU 拆分可见，rgnix 在 16 KiB 代理与热缓存中吞吐反超的核心原因是显著更低的内核态系统调用开销。
- **功能与兼容性验证（同一份 Release 二进制）**：
  - `nginx_parity.py`（对照本机 NGINX 1.28.0）：**49/49 通过**。
  - `cache_buffering.py`：rgnix 1.0.0（含 HTTP/3）**68/68 通过**；NGINX 1.28.0 参考基线 **52/52 通过**。
  - `hyper_integration.py --threads 2`：**84/84 通过**；`rgnix check --require-pqc` **通过**。
- **重复性边界提示**：在共享宿主机虚拟化环境（OrbStack）下，10 组场景的吞吐与 P99 均未满足严格的 `≤10%` / `≤20%` 跨窗重复性门禁，且 rgnix 有 3 个窗口受宿主机争抢出现前端 CPU `< 1.85` 核。所有窗口均完整保留，生产容量和 SLO 仍需在隔离物理机/集群上独立验证。

---

## 1. 吞吐与延迟对比

每项数值取该程序四个正式窗口（2 轮 × 2 槽位）的中位数，吞吐差以 NGINX 1.28.0 为分母。P50、P95、P99 单位为 ms，采用 wrk 经停顿补偿的延迟分位数。前 8 组与 2026-12-06 历史报告场景完全一致；后 2 组为 v1.0 新增扩展场景，分别测试 `Action::Reply` 直返热路径与 `FastRequestPlan` 编程路由。

| 场景 | 连接数 | rgnix 1.0 req/s | NGINX 1.28 req/s | rgnix 吞吐差 | P50 rgnix / NGINX | P95 rgnix / NGINX | P99 rgnix / NGINX |
|---|---:|---:|---:|---:|---:|---:|---:|
| 流式代理 1 KiB | 64 | 172,613 | 203,489 | -15.2% | 0.346 / 0.294 | 0.693 / 0.564 | 1.261 / 0.853 |
| 流式代理 1 KiB | 256 | 207,067 | 170,593 | **+21.4%** | 1.187 / 1.474 | 1.764 / 2.236 | **2.153** / 2.640 |
| 流式代理 16 KiB | 64 | 170,324 | 114,066 | **+49.3%** | 0.368 / 0.573 | 0.606 / 0.825 | **0.886** / 1.087 |
| 流式代理 16 KiB | 256 | 128,726 | 110,987 | **+16.0%** | 1.937 / 2.220 | 3.085 / 3.037 | 4.285 / 3.653 |
| 缓冲代理 16 KiB | 64 | 153,189 | 143,197 | **+7.0%** | 0.380 / 0.395 | 0.705 / 0.773 | **1.012** / 1.238 |
| 静态文件 16 KiB | 64 | 492,288 | 307,006 | **+60.4%** | 0.116 / 0.180 | 0.211 / 0.340 | 1.178 / **0.592** |
| TLS 流式代理 1 KiB | 64 | 132,211 | 159,025 | -16.9% | 0.439 / 0.366 | 1.598 / 0.684 | 2.454 / **1.042** |
| 热缓存 HIT 1 KiB | 64 | 230,471 | 182,941 | **+26.0%** | 0.252 / 0.318 | 0.490 / 0.567 | **0.718** / 0.782 |
| 直返 2 B (`return`) | 64 | 487,594 | 497,054 | -1.9% | 0.105 / 0.096 | 0.285 / 0.277 | 0.886 / 0.863 |
| 编程路由 (RGL vs `map`) | 64 | 209,581 | 212,883 | -1.6% | 0.293 / 0.282 | 0.435 / 0.432 | **0.567** / 0.603 |

![10 组场景的吞吐与 P99 延迟中位数及最小/最大值区间](validation/rgnix-1.0-nginx-2026-12-08/performance.png)

### 关键发现解读

1. **大包流式转发与热静态/热缓存大幅反超**：在 `stream-16k`（64c/256c）和 `static-16k`、`cache-hit-1k` 中，rgnix 1.0.0 分别高出 **+49.3% / +16.0% / +60.4% / +26.0%**。其中 `static-16k` 和 `stream-16k` 在四对相邻窗口中 **4/4 全胜**；但需注意 `static-16k` 的 P99 尾延迟仍为 NGINX 更紧（0.592 对 1.178 ms，P50/P95 则由 rgnix 领先）。
2. **编程路由实现零 Wasmtime 级联加速**：`route-header` 场景中 rgnix 执行真实 RGL 脚本（按 `x-canary` 头切换 `primary`/`canary` 上游并写入 `x-selected` 请求头），依托 `FastRequestPlan` 零 Wasmtime 原生求值，实测吞吐 **209,581 req/s**，与 NGINX 原生 C `map` 指令（**212,883 req/s**）仅差 **-1.6%**，P99 反而更低（0.567 对 0.603 ms，3/4 相邻窗领先）。
3. **TLS 1.3 与小包低并发场景仍有优化空间**：在 `tls-stream-1k` 中，两边协商完全一致（`TLSv1.3`、`TLS_AES_256_GCM_SHA384`、混合后量子组 `X25519MLKEM768`）。即便剔除 rgnix 两个受宿主机干扰的低 CPU 窗口（1.36 核与 1.74 核），在满 2.00 核窗口下 rgnix 为 130k–133k req/s，仍低于 NGINX 的 152k–168k req/s（用户态 5.70 对 4.53 µs/req，内核态 9.42 对 8.04 µs/req）。

---

## 2. CPU 效率与内存占用

CPU 统计覆盖前端整个进程树的用户态（`u`）和内核态（`s`）时间；每请求 CPU 成本等于窗口 CPU 时间除以 wrk 完成请求数。内存采用每 200 ms 采样的进程树峰值 PSS 与峰值 RSS（四窗中位数）。前端 NGINX 与同机 4 worker NGINX 源站共享可执行文件页，PSS 按进程数分摊共享页，因此下表同时给出 **Peak PSS** 和 **Peak RSS** 供全面参考。

| 场景 | 连接数 | CPU 核 rgnix / NGINX | 每请求 CPU µs (user+sys) rgnix / NGINX | 峰值 PSS MiB rgnix / NGINX | 峰值 RSS MiB rgnix / NGINX |
|---|---:|---:|---:|---:|---:|
| 流式代理 1 KiB | 64 | 1.99 / 2.00 | 11.98 (`3.40u+8.58s`) / **9.91** (`2.64u+7.26s`) | 31.08 / **18.87** | 35.54 / **30.87** |
| 流式代理 1 KiB | 256 | 2.00 / 2.00 | **9.82** (`3.00u+6.82s`) / 11.94 (`3.19u+8.71s`) | 40.08 / **20.66** | 44.49 / **32.70** |
| 流式代理 16 KiB | 64 | 2.00 / 2.00 | **12.22** (`3.34u+8.88s`) / 18.70 (`3.98u+14.72s`) | 33.40 / **18.85** | 37.85 / **30.86** |
| 流式代理 16 KiB | 256 | 2.00 / 2.00 | **16.05** (`4.72u+11.33s`) / 18.15 (`3.99u+14.16s`) | 47.21 / **20.33** | 51.66 / **32.40** |
| 缓冲代理 16 KiB | 64 | 1.99 / 1.99 | **13.03** (`3.46u+9.57s`) / 13.92 (`3.80u+10.12s`) | 33.31 / **19.01** | 37.73 / **30.90** |
| 静态文件 16 KiB | 64 | 1.99 / 1.99 | **4.07** (`1.23u+2.85s`) / 6.48 (`1.83u+4.64s`) | 29.90 / **18.34** | 34.35 / **30.24** |
| TLS 流式代理 1 KiB | 64 | 1.87 / 2.00 | 15.13 (`5.70u+9.42s`) / **12.56** (`4.53u+8.04s`) | 35.93 / **22.83** | 41.27 / 41.27 |
| 热缓存 HIT 1 KiB | 64 | 1.99 / 1.99 | **8.76** (`4.95u+3.81s`) / 10.86 (`3.99u+6.85s`) | 30.07 / **19.03** | **34.74** / 37.06 |
| 直返 2 B (`return`) | 64 | 1.99 / 1.98 | 4.09 (`1.31u+2.79s`) / **3.98** (`1.09u+2.89s`) | 28.94 / **18.13** | 33.63 / **30.24** |
| 编程路由 (RGL vs `map`) | 64 | 2.00 / 2.00 | 9.54 (`2.93u+6.67s`) / **9.39** (`2.73u+6.67s`) | 31.46 / **18.78** | 36.06 / **30.88** |

![10 组场景的每请求 CPU 成本（用户态+内核态）与峰值 PSS 内存占用](validation/rgnix-1.0-nginx-2026-12-08/resources.png)

### 资源特征拆解

- **内核态开销决定了多组场景胜负**：
  - `stream-16k`（64c）：rgnix 内核态仅 **8.88 µs/req**，而关闭缓冲的 NGINX 高达 **14.72 µs/req**（高出 65.8%），导致总 CPU 效率 rgnix 领先 34.7%。
  - `cache-hit-1k`：尽管 rgnix 用户态（4.95 µs）高于 NGINX（3.99 µs），但 rgnix 内核态仅 **3.81 µs**，几乎只有 NGINX（6.85 µs）的一半，从而在总 CPU 成本与吞吐上实现反超。
  - `static-16k`：rgnix 用户态（1.23 vs 1.83 µs）和内核态（2.85 vs 4.64 µs）双双更低（两者静态文件位于同一 `/dev/shm` tmpfs 目录；NGINX 未额外配置 `open_file_cache`，保持与历史对照脚本一致的默认配置）。
- **内存占用特征**：rgnix 峰值 PSS 介于 **28.94–47.21 MiB**，高于 NGINX 的 **18.13–22.83 MiB**（高出 1.55×–2.32×），高并发 256 连接下差距最明显（主要来自 jemalloc 多 arena、Tokio/Hyper 连接缓冲及 Wasmtime/OpenSSL 运行时常驻内存）。不过按 RSS 口径观察，热缓存场景下 NGINX 因拉起 cache manager/loader 子进程，峰值 RSS（37.06 MiB）反而略高于单进程多线程的 rgnix（34.74 MiB），TLS 场景下两者峰值 RSS 均为 41.27 MiB。
- **瓶颈与复用核验**：源站直连基线为 **599,490 req/s**（1 KiB）与 **479,629 req/s**（16 KiB）。正式 80 窗口期间，客户端最高占用 **2.51 核**（配额 4 核），源站最高占用 **1.76 核**（配额 4 核），瓶颈稳定在前端 2 核。rgnix 累计上游连接获取为 **36,897,077 次复用**与 **199 次新建**（复用率 **99.9995%**）。

---

## 3. 确定性单核用户态指令数对比（Cachegrind）

由于虚拟化宿主机上的端到端压测易受后台调度抖动影响，本次同步使用 `scripts/profile_http_instructions.py`（Valgrind 3.24.0 Cachegrind，单 worker，3 轮 × 2 次重复，每样本 2,000 次请求 + 100 次预热，并扣除同条件启动/预热/关闭基线）测量精确的用户态平面指令数（`Ir/请求`），门禁为 A/A 对称差 ≤ 1% 且样本 CV ≤ 1%。

| 场景 | rgnix 1.0.0 中位 Ir/请求 | rgnix CV / 最大 A/A / 过门禁 | NGINX 1.28.0 中位 Ir/请求 | NGINX CV / 最大 A/A / 过门禁 | rgnix / NGINX 比值 |
|---|---:|---:|---:|---:|---:|
| `proxy-1k` | **29,237.7** | 0.12% / 0.24% / **通过** | **23,856.5** | 0.02% / 0.04% / **通过** | **1.226×** (+22.6%) |
| `proxy-16k` | **31,266.9** | 0.96% / 2.58% / 未通过 | **28,476.9** | 0.04% / 0.07% / **通过** | **1.098×** (+9.8%) |

- **热点分布（`proxy-1k`）**：
  - rgnix 1.0.0 前几位热点为 `httparse::parse_headers_iter_uninit`（1,807 Ir，6.2%）、`hyper::proto::h1::role::Client::parse`（1,598 Ir，5.5%）、`memcpy`（1,232 Ir，4.2%）、`HeaderMap::try_append2`（1,143 Ir，3.9%）、`PlainFuture::poll`（1,136 Ir，3.9%）、`Server::encode`（1,052 Ir，3.6%）、`tokio::Registration::poll_ready`（987 Ir，3.4%）。
  - NGINX 1.28.0 热点为未解析剥离符号 `???`（7,441 Ir，31.2%）、`ngx_http_parse_header_line`（3,608 Ir，15.1%）、`ngx_hash_find`（1,812 Ir，7.6%）、`_int_malloc`（1,114 Ir，4.7%）、`memcpy`（764 Ir，3.2%）。
- **随负载扩大的收敛性**：响应体从 1 KiB 增至 16 KiB 时，NGINX 用户态指令增加 **+4,620 Ir/请求（+19.4%）**，而 rgnix 仅增加 **+2,029 Ir/请求（+6.9%）**，用户态差距从 +22.6% 收窄至 +9.8%。与历史记录相比，rgnix 1 KiB 单请求指令数从 2026-10-24（`e4d9cbf`）的 **50,382.6 Ir/请求** 降至 v1.0.0 的 **29,237.7 Ir/请求（降幅 42.0%）**。
- 需注意：`proxy-16k` 中 rgnix 第 2 轮第 1 次样本偏高（31,933 Ir vs 其余五次 31,121–31,411 Ir），导致该轮 A/A 为 2.58% 未过 1% 门禁，记录保留不剔除；Cachegrind 仅统计用户态指令，不含内核态系统调用与多核缓存争抢。

---

## 4. 跨版本演进（v0.5.0 → v0.6.0 → v1.0.0）

在同一台 Apple M5 Max / OrbStack Linux arm64 环境与同一套 NGINX 1.28.0 对照基线下，rgnix 从 12 月 6 日两个快照到 v1.0.0 GA（集成 `6ffcf00`、`2dc057b`、`8b4916b`、`235b207`、`52ad6b0`、P19–P21 与 Rust 1.100.1）的相对吞吐变化如下：

| 核心场景 | `731637e` (v0.5.0, Dec 6) | `9517494` (v0.6.0, Dec 6) | `c4283ee` (v1.0.0, Dec 8) | 相对 NGINX 改善幅度 (vs v0.6.0) |
|---|---:|---:|---:|---:|
| 流式代理 1 KiB / 64c | -14.6% (122k / 143k) | -36.3% (108k / 170k) | **-15.2%** (173k / 203k) | +21.1 pp |
| 流式代理 1 KiB / 256c | -28.0% (90k / 125k) | -23.6% (79k / 103k) | **+21.4%** (207k / 171k) | +45.0 pp |
| 流式代理 16 KiB / 64c | +25.0% (111k / 89k) | -9.6% (57k / 63k) | **+49.3%** (170k / 114k) | +58.9 pp |
| 流式代理 16 KiB / 256c | +10.5% (98k / 88k) | +15.1% (92k / 80k) | **+16.0%** (129k / 111k) | +0.9 pp |
| 缓冲代理 16 KiB / 64c | -24.5% (81k / 107k) | -35.9% (77k / 121k) | **+7.0%** (153k / 143k) | +42.9 pp |
| 静态文件 16 KiB / 64c | -58.7% (121k / 293k) | -63.0% (116k / 313k) | **+60.4%** (492k / 307k) | +123.4 pp |
| TLS 流式代理 1 KiB / 64c | -8.8% (92k / 101k) | -20.4% (116k / 146k) | **-16.9%** (132k / 159k) | +3.5 pp |
| 热缓存 HIT 1 KiB / 64c | -31.7% (133k / 194k) | -46.7% (151k / 283k) | **+26.0%** (230k / 183k) | +72.7 pp |

![rgnix v0.5.0 / v0.6.0 / v1.0.0 相对 NGINX 1.28.0 吞吐演进与 Cachegrind 指令数对比](validation/rgnix-1.0-nginx-2026-12-08/evolution.png)

> **跨日期比较说明**：12 月 6 日两次测试的工作目录位于虚拟机 ext4（`$HOME/.cache`），本次因虚拟机根分区剩余空间不足（约 246 MiB），工作目录改设在原生 Linux `tmpfs`（`/dev/shm`，rgnix 与 NGINX 共用完全相同的目录），且本次执行时段宿主机背景负载较低（源站基线由 378k 提升至 599k req/s）。同一轮内 rgnix 与 NGINX 条件完全一致，跨日期绝对吞吐仅作趋势参考，相对比值与 Cachegrind 确定性指令数更具参考意义。

---

## 5. 重复性与相邻窗胜率

两轮分别按 `rgnix → NGINX → NGINX → rgnix` 与 `NGINX → rgnix → rgnix → NGINX` 顺序交替运行，第二轮反转 10 组场景顺序。同轮同程序对称差为 `200 × |A − B| / (A + B)`，CV 为四窗样本标准差除以均值。门禁要求吞吐两项 ≤ 10%、P99 两项 ≤ 20% 且两边同时满足。下表取两程序的最大 A/A 差与最大 CV，并统计四对相邻窗口中 rgnix 吞吐更高 / P99 更低的次数。

| 场景 | 连接数 | 吞吐最大 A/A / CV | P99 最大 A/A / CV | 吞吐 / P99 过门禁 | rgnix 相邻窗胜率 (吞吐 / P99) |
|---|---:|---:|---:|---:|---:|
| 流式代理 1 KiB | 64 | 44.5% / 32.0% | 98.3% / 80.4% | 否 / 否 | 1/4 / 1/4 |
| 流式代理 1 KiB | 256 | 31.6% / 19.2% | 52.9% / 32.1% | 否 / 否 | 3/4 / 3/4 |
| 流式代理 16 KiB | 64 | 27.8% / 37.9% | 82.3% / 83.7% | 否 / 否 | **4/4 / 4/4** |
| 流式代理 16 KiB | 256 | 36.8% / 27.5% | 56.4% / 49.1% | 否 / 否 | **4/4** / 1/4 |
| 缓冲代理 16 KiB | 64 | 33.6% / 20.1% | 53.8% / 37.9% | 否 / 否 | 2/4 / 2/4 |
| 静态文件 16 KiB | 64 | 33.9% / 24.2% | 68.3% / 41.8% | 否 / 否 | **4/4** / 0/4 |
| TLS 流式代理 1 KiB | 64 | 74.1% / 33.3% | 150.7% / 85.7% | 否 / 否 | 1/4 / 0/4 |
| 热缓存 HIT 1 KiB | 64 | 59.9% / 38.7% | 136.8% / 114.7% | 否 / 否 | 3/4 / 1/4 |
| 直返 2 B (`return`) | 64 | 51.8% / 31.7% | 64.5% / 33.7% | 否 / 否 | 2/4 / 2/4 |
| 编程路由 (RGL vs `map`) | 64 | 23.7% / 11.9% | 47.3% / 28.4% | 否 / 否 | 1/4 / 3/4 |

- **异常/低 CPU 窗口透明披露**：80 个窗口中共有 3 个窗口前端 CPU 低于 1.85 核（全部发生在 rgnix 侧，受宿主机瞬间争抢导致）：
  - `1-tls-stream-1k-c64-1-rgnix`：1.36 核，61,402 req/s，P99 7.217 ms（直接推高 TLS 场景的 A/A 至 74.1% 与 P99 区间上限）。
  - `2-tls-stream-1k-c64-3-rgnix`：1.74 核，151,576 req/s，P99 3.399 ms。
  - `2-cache-hit-1k-c64-3-rgnix`：1.76 核，110,140 req/s，P99 4.224 ms（直接推高缓存场景的 A/A 至 59.9%）。

---

## 6. 功能兼容、行为验证与架构能力全面对比

### 6.1 自动化实测验证结果（同一份 v1.0.0 二进制）

| 验证套件 | 对照/范围 | 结果 | 说明 |
|---|---|---:|---|
| `scripts/nginx_parity.py` | 本机 NGINX 1.28.0 实时差分 | **49 / 49 通过** | 覆盖精确/前缀/通配符虚拟主机、Host/端口/HTTP 1.0 严格校验、URI 解码与 `%`/`#`/`?`/中文路径、Range/`If-Range`、`add_header` 继承与 `always`、`return` 优先级、超时与上游错误码、`keepalive_timeout 0`、目录补斜杠 301 |
| `scripts/cache_buffering.py` (rgnix) | rgnix v1.0.0（含 `--http3`） | **68 / 68 通过** | 覆盖 H1/H2/H3 缓存填充与共享命中、Vary 隔离与切换、Cache-Control/Set-Cookie/Authorization/Range 旁路、并发回源锁合并、慢消费者固定文件与取消释放、大响应磁盘溢写与超时回收 |
| `scripts/cache_buffering.py` (NGINX) | NGINX 1.28.0 参考基线 | **52 / 52 通过** | 确认对照版本 NGINX 的缓存与响应缓冲语义一致 |
| `scripts/hyper_integration.py` | 双 worker Hyper 运行时 | **84 / 84 通过** | 覆盖热重载/回滚快照隔离、请求与后端并发预算、每 IP 握手与连接限制、流式上传与早拒、H2 流量控制超时、OTLP/W3C 链路传播、优雅停机排空与 FD 耗尽恢复 |
| `rgnix check --require-pqc` | 混合后量子 TLS 能力探测 | **通过** | 确认 OpenSSL 3.5 + rustls/quinn-proto PQC 能力可用 |

### 6.2 架构、生态与能力全景对比

| 维度 | rgnix v1.0.0 | NGINX 1.28.0 (OSS) |
|---|---|---|
| **实现语言与内存安全** | Rust 1.100.1（Edition 2024），内存安全、`cap-std` 目录能力沙箱防符号链接逃逸 | C 语言（高成熟度，但历史上存在指针/缓冲区类 CVE 风险面） |
| **进程与并发模型** | 单进程多线程 Tokio/Hyper + jemalloc，按 worker 隔离事件循环与空闲连接池 | Master + 多 Worker 进程（epoll + `reuseport`），原生极简内存占用 |
| **传输协议** | HTTP/1.1、HTTP/2（TLS ALPN / 明文 h2c prior-knowledge & Upgrade）、HTTP/3（QUIC，默认内置）、gRPC 双向流、WebSocket（H1/H2）、SSE、受限 CONNECT | HTTP/1.1、HTTP/2、HTTP/3（QUIC）、WebSocket、gRPC、Stream (L4 TCP/UDP)、Mail |
| **TLS 与后量子安全 (PQC)** | OpenSSL 3.5 + 稳定 `quinn-proto`/rustls；支持 TCP TLS 与 HTTP/3 混合 ML-KEM PQC（`X25519MLKEM768`）、每路由 `sslPqc`/`sslGroups`、多 SNI 会话恢复严格隔离、mTLS 热更新、Admin API 原生 TLS 热重载 | OpenSSL 3.5（支持 TLS 1.3 与 PQC 组协商）、丰富的 `ssl_protocols`/`ssl_ciphers`/OCSP stapling/动态变量配置 |
| **Kubernetes 原生能力** | 内置 Kubernetes Gateway API `v1.6.1` 与 Ingress 控制器、`RoutePolicy v1beta1`（CEL 校验 + Webhook）、EndpointSlice 直接调度、金丝雀灰度、多租户治理 | OSS 本身无内置控制器，需配合外部 Ingress/Gateway 控制器（如 NGINX Gateway Fabric / ingress-nginx） |
| **可编程扩展** | 内置 RGL 语言 + Wasmtime 沙箱（v2 ABI、OCI 制品拉取与 Ed25519 验签）；纯请求策略自动降级至零 Wasmtime `FastRequestPlan` 原生执行 | 成熟 C 模块生态、`njs`、或转向 OpenResty（LuaJIT）；原生 `map`/`rewrite` 覆盖常见规则 |
| **限流、认证与健康检查** | 内置令牌桶限流与并发限制、JWT (JWKS)、`auth_request`、Envoy RLS gRPC v3（支持 TLS/H2/PQC）、主动 HTTP 健康检查、黏性 Cookie/Rendezvous Hash；可选 Linux XDP L3/L4 | OSS 内置 `limit_req`/`limit_conn`/`auth_request`；主动健康检查、JWT、黏性会话等通常需 NGINX Plus 或第三方模块 |
| **可观测性与运维** | 内置 Prometheus `/metrics`、OTLP Traces/Logs（W3C 传播）、内置日志轮转（`rgnix_log_rotation`）、Admin API 原子热重载与历史版本回滚 | `stub_status` 基础指标、自定义 `log_format`/syslog、`nginx -s reload` 进程平滑替换（无内建 OTLP/Prometheus） |
| **二进制体积与内存** | 二进制 **38 MiB**；2 worker 峰值 PSS **28.9–47.2 MiB** | 二进制 **1.6 MiB**；2 worker 峰值 PSS **18.1–22.8 MiB** |
| **已知配置边界/差异** | 严格 fail-closed 校验（未知指令直接报错）；不支持 `stream`/`mail`、动态 `proxy_pass` 变量、非 UTF-8 路径字节、`autoindex`、`ssl_protocols`/OCSP 细粒度调优、自定义 `log_format` | 完整传统指令集与二十年存量配置兼容性，支持 `stream`/`mail`/动态变量/海量第三方模块 |

---

## 7. 选型建议与待优化项

1. **优先选择 rgnix v1.0.0 的典型场景**：
   - Kubernetes Gateway API / Ingress 生产环境，希望**单一内存安全二进制**同时覆盖数据面 + 控制面 + Prometheus/OTLP + JWT/Envoy RLS + 主动健康检查。
   - 需要**大包流式反向代理（≥16 KiB）**、**热缓存高吞吐**或**可编程路由（RGL/Wasm）**且希望避免 OpenResty/LuaJIT 复杂度的业务。
   - 对供应链安全、目录能力沙箱、HTTP/3 + 混合后量子 PQC 有明确合规要求的边缘入口。
2. **优先选择 NGINX 1.28.0 的典型场景**：
   - 极度受限的内存环境（容器/边缘节点需 < 20 MiB 常驻内存）或依赖 `stream` (L4 TCP/UDP)、`mail`、传统第三方 C 模块与复杂动态变量配置。
   - 以 **TLS 1.3 小包代理** 或 **极致静态文件 P99 尾延迟** 为核心 SLA 的纯静态/边缘转发节点。
3. **rgnix 后续可继续深挖的性能点**：
   - **TLS 1.3 1 KiB 代理路径**：当前用户态（5.70 vs 4.53 µs）和内核态（9.42 vs 8.04 µs）均略高于 NGINX，且 64c 尾延迟偏高（P99 2.454 vs 1.042 ms）。
   - **静态文件 P99 尾延迟**：吞吐已领先 +60.4%，但 P99 为 1.178 ms（NGINX 为 0.592 ms），说明在极端高吞吐（~500k req/s）下 Tokio 任务调度或响应写出批处理存在长尾抖动。
   - **高并发连接内存（256c PSS 40–47 MiB）**：可通过调优每连接读写缓冲初始容量与 jemalloc 回收策略进一步压降。

---

## 8. 测试环境、证据与复现方法

- **被测软件与哈希**：
  - `rgnix 1.0.0`：commit `c4283ee43f124b9c1b75943093bd7514ffdb9af7`（tag `v1.0.0`），Rust `1.100.1 (20ddd0171 2026-11-25)`，LLVM `23.1.5`，`cargo build --release --locked --features http3,jemalloc --bin rgnix`，SHA-256 `d7ecb325be8b7a2a999d044e179603acd7b682c24df97840b56e0d435c604108`。
  - `NGINX 1.28.0`：Ubuntu 包 `1.28.0-6ubuntu1.1`（`/usr/sbin/nginx`），SHA-256 `f6543200b866fad21ee74f2e3b753e27c0a5c39c671e95ba001529270471f77d`。
  - 压测与剖析工具：`wrk 4.1.0-4build2`、`valgrind-3.24.0`、`OpenSSL 3.5.3`。
- **硬件与拓扑**：Apple M5 Max，OrbStack Ubuntu 25.10 Linux `7.2.12-orbstack` arm64（18 vCPU），guest loopback；前端 2 worker 绑定 vCPU `10–11`，wrk 4 线程绑定 vCPU `0–3`，公共 4 worker NGINX 源站绑定 vCPU `6–9`，压测调度脚本绑定 vCPU `12`。
- **正式执行时间**：2026-12-08 09:43:44–09:58:05 UTC（北京时间 17:43:44–17:58:05）；每窗 2s 预热（累计 38,274,019 请求，0 错误）+ 8s 测量（累计 141,593,415 请求，0 错误），每窗前后均执行逐字节响应体与状态码校验，静态/缓存/直返场景核对源站请求数为 0。
- **原始证据归档**：
  - [测试脚本 run.py](validation/rgnix-1.0-nginx-2026-12-08/run.py)
  - [完整 80 窗口原始数据 windows.json](validation/rgnix-1.0-nginx-2026-12-08/windows.json)
  - [汇总统计 summary.json](validation/rgnix-1.0-nginx-2026-12-08/summary.json)
  - [功能与兼容验证记录 verification.json](validation/rgnix-1.0-nginx-2026-12-08/verification.json)
  - [Cachegrind 指令数原始记录 (1 KiB)](validation/rgnix-1.0-nginx-2026-12-08/instructions-1k.json) · [(16 KiB)](validation/rgnix-1.0-nginx-2026-12-08/instructions-16k.json)

### 复现命令（在 OrbStack Linux arm64 仓库根目录执行）

```sh
work=/dev/shm/rgnix-1.0-repro
mkdir -p "$work/src" "$work/bin"
git archive v1.0.0 | tar -x -C "$work/src"
cargo +1.100.1 build --manifest-path "$work/src/Cargo.toml" \
  --release --locked --features http3,jemalloc --bin rgnix
cp "$work/src/target/release/rgnix" "$work/bin/rgnix"

# 1. 功能与兼容差分验证
python3 "$work/src/scripts/nginx_parity.py" "$work/bin/rgnix"
python3 "$work/src/scripts/cache_buffering.py" "$work/bin/rgnix" --http3 --output "$work/cache-rgnix.json"
python3 "$work/src/scripts/cache_buffering.py" /usr/sbin/nginx --nginx --output "$work/cache-nginx.json"
python3 "$work/src/scripts/hyper_integration.py" --threads 2 "$work/bin/rgnix"

# 2. 10 组场景 80 窗口性能对比
taskset -c 12 python3 docs/validation/rgnix-1.0-nginx-2026-12-08/run.py \
  --source "$work/src" --rgnix "$work/bin/rgnix" --nginx /usr/sbin/nginx --work "$work/formal"

# 3. 单核确定性用户态指令数对比
python3 "$work/src/scripts/profile_http_instructions.py" \
  --binary "$work/bin/rgnix" --nginx /usr/sbin/nginx --case proxy-1k --work-dir "$work/instr-1k"
python3 "$work/src/scripts/profile_http_instructions.py" \
  --binary "$work/bin/rgnix" --nginx /usr/sbin/nginx --case proxy-16k --work-dir "$work/instr-16k"
```

### 适用范围

本报告覆盖本机 HTTP/1.1 长连接代理、TLS 1.3 (PQC 混合组) HTTP/1.1 代理、16 KiB 缓冲代理、热静态文件、单对象热缓存、直返响应、RGL 编程路由以及单核用户态指令数。固定到达速率（open-loop）、短连接与 TLS 握手吞吐、HTTP/2 多路复用与 HTTP/3 QUIC 吞吐、冷缓存磁盘溢写、物理网卡、amd64、多副本与长时间混合压测仍需独立测试。

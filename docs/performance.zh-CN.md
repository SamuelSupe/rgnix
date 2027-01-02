# 性能记录与复现

rgnix 采用单引擎 Hyper + Tokio 数据面（支持 HTTP/1.1、HTTP/2、HTTP/3），官方 Linux 发行包和容器镜像默认启用 jemalloc 与 Linux `io_uring`（`--features http3,jemalloc,io-uring`）。

## 当前基准实测 { #current-evidence }

### v2.4.0 综合验证：NGINX 1.28.0、Envoy 1.33.14、全量 WAF/主动欺骗与真实内核 XDP

2027 年 1 月 2 日，在 OrbStack Linux `7.2.12-orbstack` `aarch64` 上对 **v2.4.0**（`http3,jemalloc,io-uring`）完成了完整实战验证：10 场景 80 窗口同机交替基准（`142,706,237` 次正式请求，0 错误）中 rgnix 在 **7/10** 场景领先 NGINX（1 KiB 缓存命中 **+90.5%**、16 KiB 流式代理 **+42.2%** / **+41.5%**、16 KiB 静态文件 **+29.5%**、TLS 1.3 **+1.7%**、16 KiB 缓冲 **+1.5%**、2 B 直返 **+1.2%** 且 P99 降低 3.6×）；五方横向对比 **NGINX 1.28.0** 与 **Envoy 1.33.14** 实测开启 8 组全量 WAF（`enforce`）在 `stream-1k` 仅 **-0.6%** 开销、叠加全量 AI 主动欺骗总开销仅 **-1.6%**（仍为**裸 Envoy 1.33.14 的 2.34×**，峰值 PSS 仅占 Envoy 的 **55.5%**；零 LLM 合成 MCP 达 **149,345 req/s**，迷宫达 **116,842 req/s**）；真实内核 XDP `veth`/`libxdp` **63/63** 全绿（无 keyed 限流单包 **15 ns**，100k pps UDP 洪泛下 HTTP P99 降 **-54%**）；NGINX 实时差分 **49/49** 与全量 **51/51** 项 Rust Release 微基准全过。详见[完整 v2.4.0 综合验证与性能报告](validation-rgnix-2.4.0-nginx-2027-01-02.md)。

### v1.0.0 与 NGINX 1.28.0 对比（10 种负载矩阵）

2026 年 12 月 8 日，在同一台 Apple M5 Max / OrbStack Linux arm64 主机上，对正式版 **v1.0.0**（`c4283ee`、Rust 1.100.1、`http3,jemalloc`）与 NGINX 1.28.0 进行了 10 种负载对比（80 个正式窗口、141,593,415 次请求、wrk 错误为零）、确定性单工作线程 Cachegrind 指令计数（`proxy-1k` 通过 1% A/A 与 CV 门禁，分别为 29,237.7 与 23,856.5 Ir/请求），以及运行时一致性套件验证（NGINX 行为对齐 49/49、含 HTTP/3 缓存/缓冲 68/68、双 worker Hyper 集成 84/84）。

rgnix 在 10 种负载中的 6 种取得了更高的吞吐量中位数：16 KiB 静态文件 +60.4%、16 KiB 流式代理 64 并发 +49.3%、1 KiB 热缓存命中 +26.0%、1 KiB 流式代理 256 并发 +21.4%、16 KiB 流式代理 256 并发 +16.0%、16 KiB 缓冲代理 +7.0%；2 B 直接响应（-1.9%）与 RGL `FastRequestPlan` 对比 NGINX `map` 头路由（-1.6%）接近持平；NGINX 1.28.0 在 TLS 1.3 1 KiB（-16.9%）、1 KiB 流式代理 64 并发（-15.2%）、静态文件 P99 及全场景峰值 PSS 上保持领先。10 种 wrk 负载均未通过严格的共享主机重复性门禁。详见[完整 v1.0.0 与 NGINX 1.28.0 基准报告](validation-rgnix-1.0-nginx-2026-12-08.md)。

### v1.1.0、v2.0.0、v2.1.x 与 v2.2.0 数据面演进

- **v2.2.0 新子系统热路径与代码瘦身（v2.2.0）：** 经过两轮深度加固与代码精简（v2.2 主模块代码减少 **-46.8%**，`52/52` Z3 形式化证明通过），Release 全量 LTO 微基准中 ACME 校验/密钥生成最高提速 **284.9×**，L4 TLS ClientHello SNI 解析提速 **116.4×**（**9.3 ns/op**，兼容多记录 PQC 长度 ClientHello），声明式 CORS 热路径提速 **66.9×–291×**（**5.01 ns/op**），ModSec 规则迁移提速 **58.7×**（`2.53 ms`），`/v1/topology` 拓扑序列化提速 **30.6×**（`0.22 ms`），Ingress 迁移提速 **6.4×–11.3×**，Gateway L4/mTLS 快照构建提速 **8.5×**。详见 [v2.2.0 发布说明](releases/v2.2.0.md)。

- **Linux `io_uring`（v1.1.0）：** 官方 Linux 发行包内置 `--features io-uring`，为每个单线程 worker 提供独立 `io_uring` 环用于异步文件/缓存/日志 I/O（默认 `--io-uring auto`），并支持可选的 multishot `accept`/`recv`/provided buffer ring/`IORING_OP_SEND_ZC` 网络 I/O（`--io-uring-net auto|on`、`--io-uring-send-zc`），同时保留明文 HTTP/1.1 静态文件 `sendfile` 零拷贝路径。详见 [Hyper 数据面 — Linux `io_uring`](hyper-experimental.md#linux-io-uring)。
- **无脚本声明式实验与零开销旁路（v2.0.0）：** 采用声明式 `params.json` `rules` 的 Agent 原生流量实验直接在 Rust 原生热路径求值，**零 Wasmtime 实例化与 fuel 开销**；当 `"enabled": false` 或超过 `expires_at` 时，立即跳过请求体预读与策略执行，不对主流量增加额外延迟。详见 [Agent 原生流量实验网关](agent-gateway.md)。
- **零分配 NEON/SIMD 高速 WAF 热路径（v2.1.0）：** 内建 OWASP Top 10 WAF 与主动蜜罐引擎采用零溢出 aarch64 NEON（及通用 x86-64）清洁流量预过滤器与无锁原子污点分片过滤器，清洁 API `GET` 耗时仅 **~59–61 ns/op**（~1,670 万次/秒，污点表非空场景 **~72–74 ns/op**），512 B JSON `POST` 仅 **~131 ns/op**（~760 万次/秒），清洁路径零堆分配。详见 [内建高速 WAF 与主动蜜罐防御](waf-honeypot.md)。
- **全链路热路径与分片性能重塑（v2.1.1）：** 消除了多项真实生产吞吐断崖：访问日志直通 `plain.rs` 热路径、8 分片缓存行对齐 `FileLogs` 与零 DOM 流式 JSON 序列化（Combined 提升 **2.27×**、JSON 提升 **2.61×**、反向代理 + JSON 日志提升 **3.88×**）；多请求头及诱饵包 WAF 执法提升 **1.52×–1.91×**；`serve_full` 静态别名服务经 64 分片 ETag 缓存与 `RootDirCache` 提升 **1.95×**；`RwLock` 读路径与 `4096` 容量 FIFO worker 缓存使 512 键并发缓存命中提升 **1.38×**；JWT TLS L1 + `RwLock` L2 缓存与 `verify_arc` 零拷贝直连使单核缓存验证提速 **17.36×**（8 线程 **7.70×**）；Wasm v2 与 RGL 解析提速 **2.67×–3.30×**；Gateway 类型化调谐与 4k 路由查找提速 **2.25×–3.13×**。详见 [v2.1.1 发布说明](releases/v2.1.1.md)。
- **生产 Worker `io_uring` 激活、静态别名直通与形式化验证热路径优化（v2.1.2）：** 在生产 `BG hyper-*` worker 真正激活 `io_uring` 并叠加 `COOP_TASKRUN|TASKRUN_FLAG` 内联收割、TLS `OWNER_RING_ID` 与分片指标（128 KiB 磁盘缓存 **+43.4% RPS / -27.5% CPU**，`--io-uring-net auto` 较优化前 **+38.6% RPS / -28.1% CPU**）；为静态 `alias` 路由打通 HTTP/1 明文快速路径与 `io_uring::fs` 异步读（2 KiB 别名 **3.13× RPS / -68.4% CPU**，16 KiB × 512 文件别名 **2.09× RPS / -52.5% CPU**）；JSON 访问日志单请求 CPU 再降 **-20.7%**（代理 + JSON **-24.3%**），WAF 6 规则集在关闭全部 8 处形式化绕过后 CPU 仍下降 **-5.4%**；Gateway 调谐 `P19` 冷/热路径较优化前再降 **-49.8% / -37.9%**（较 `v2.1.1` **-32.9% / -27.7%**），TLS 遥测 `P14` 提速 **2.89×**。详见 [v2.1.2 发布说明](releases/v2.1.2.md)。
- **Kubernetes 长测基线：** 在专用三节点 kind 集群（2 个 Hyper 副本，每副本限 2 CPU / 512 MiB）中，1 小时混合负载（HTTP/TLS/RGL/OTLP）完成 613,597 次请求零失败（全程 P99 上界 45.5 ms），24 个明文 HTTP/1 容量窗口完成 54,706,014 次响应零 wrk 错误（窗口 P99 1.327–24.983 ms）。生产上线前仍须在目标硬件与业务流量下独立验收容量、尾延迟和日志丢弃边界。

## 已落地的核心数据面优化

- Linux 上按 worker 独立运行单线程 Tokio reactor 与 `SO_REUSEPORT` 监听，配合 worker 私有 HTTP/1 上游连接池（无策略普通 HTTP/1 代理直接内联驱动 Hyper 连接 future）。
- Gateway 监听器/主机/路径索引、面向简单 RGL 头/方法/路径判断的 `FastRequestPlan`（符合条件的路由跳过 Wasmtime 调用），以及零 Wasm 声明式 `params.json` 原生求值。
- 非阻塞进程级原子请求预算与有界 producer 分片热指标（抓取时同步聚合，保持原有 Prometheus 名称和直方图桶）。
- 明文 HTTP/1.1 静态文件与磁盘缓存命中的安全 `sendfile`、Wasmtime 编译/实例池化、按需逐跳头处理与连接级头字段名缓存。

详见[依赖补丁契约](../vendor/README.md)、[部署预算](deployment.md)和 [RGL 与 Wasm 参考](rgl.md)。

## 复现与验收

### 确定性用户态指令计数（Cachegrind）

在安装有 Valgrind、OpenSSL 和 `/usr/sbin/nginx` 的 Linux 环境中测量单工作线程用户态固定开销：

```sh
python3 scripts/profile_http_instructions.py \
  --binary /absolute/path/rgnix \
  --work-dir /native/linux/new-directory
```

- 使用 `--candidate /absolute/path/candidate` 对比两个构建版本。
- 使用 `--case proxy-16k` 测试 16 KiB 响应（默认 `proxy-1k`），`--extra-headers 64` 测试头字段宽度敏感度，`--rotating-headers` 测试头缓存回退。
- 使用 `--nginx /usr/sbin/nginx` 加入同条件单工作进程 NGINX（`master_process off`）对照。

每个样本用额外完成 2,000 次校验响应的运行值减去同条件启动/预热/关停运行值，要求 3 轮（每二进制 6 个样本）内所有 A/A 对与组 CV 均 ≤ 1%。指令计数仅反映用户态工作量，不代表内核耗时、跨核缓存竞争、吞吐量或 P99；测量期间保持关闭 `--hyper-wakeup-probe`。

### 端到端吞吐量与尾延迟对比

在隔离的 Linux 测试机上使用 [scripts/benchmark_compare.py](../scripts/benchmark_compare.py)（参数见 `--help`）。请以 `--locked` 构建、记录编译器与二进制哈希、绑定客户端/代理/源站 CPU 核、校验响应内容正确性，并保持特性开关一致。

多进程 NGINX/OpenResty 明文 HTTP 前端使用 `listen ... reuseport` 与 rgnix 的按 worker 监听对齐。解读 A/B 前须在每组目标 worker 数和并发度下交错运行同版本 A/A 校准，保留拒绝与离群窗口，并同时汇报吞吐量、每请求 CPU、P99、错误数与 PSS/RSS。

### CPU、系统调用与硬件竞争剖析

```sh
# CPU 与系统调用诊断（须与无插桩吞吐测试分开执行）
python3 scripts/profile_http.py \
  --matrix /native/linux/result.json \
  --binary /absolute/path/rgnix \
  --engines hyper nginx \
  --concurrency 256 --seconds 15 \
  --work-dir /native/linux/new-profile

# 硬件 IPC / 缓存一致性诊断（需 Linux 宿主机支持 PMU 计数）
python3 scripts/profile_http.py --mode ipc --workers 2 --binary /absolute/path/rgnix
python3 scripts/profile_http.py --mode c2c --sudo-perf --binary /absolute/path/rgnix
```

请将 `perf` / 分配插桩窗口与正式无插桩吞吐量测量严格分开。修改传输层代码后，请同步运行 `scripts/check.sh`、`scripts/deadline_regressions.py`、`scripts/agent_gateway_e2e.py` 与 `scripts/gateway_capacity.py`（见[生产验收](production-readiness.md)）。

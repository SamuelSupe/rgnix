# rgnix v2.4.0 综合验证与性能对比报告（NGINX、Envoy、WAF/主动欺骗与真实内核 XDP）

2027-01-02 · OrbStack Linux `7.2.12-orbstack` `aarch64`（18 vCPU，`/dev/shm` tmpfs）· 每个前端 2 worker（绑核 `10,11`）· 4 worker NGINX 源站（绑核 `6–9`）· 4 线程 `wrk`（绑核 `0–3`）

## 核心结论

在同机、同绑核、同拓扑条件下，使用与 [v1.0.0 报告](validation-rgnix-1.0-nginx-2026-12-08.md) 和 [v2.3.1 报告](validation-rgnix-2.3.1-nginx-2026-12-28.md) 一致的 10 场景 80 窗口交替压测框架，叠加新增的 **rgnix（裸代理 / 8 组全量 WAF / 全量 AI 主动欺骗）vs. NGINX 1.28.0 vs. Envoy 1.33.14** 五方横向基准、真实内核 XDP `veth`/`libxdp` 与 `BPF_PROG_TEST_RUN` 测试，以及全部 **51** 项 `#[ignore]` Rust Release 微基准，对 **rgnix v2.4.0**（`cargo build --release --locked --features http3,jemalloc,io-uring`）完成端到端实战验证：

- **NGINX 1.28.0 实时行为差分（`scripts/nginx_parity.py`）：** **49 / 49** 场景全部通过。
- **10 场景 80 窗口同机交替基准 vs. NGINX 1.28.0（`142,706,237` 次正式请求 + `56,924,213` 次预热请求，`0` 错误，`0` 低核窗，上游连接复用率 `99.9994%`）：**
  - **rgnix 在 10 组场景中领先 7 组：** `cache-hit-1k` **+90.5%**（`733,547` vs. `384,981 req/s`，**4/4** 全胜）、`stream-16k` 64 并发 **+42.2%**（`236,154` vs. `166,062 req/s`，**4/4** 全胜且 P99 更低）、`stream-16k` 256 并发 **+41.5%**（`223,851` vs. `158,231 req/s`，**4/4** 全胜且 P99 更低）、`static-16k`（`io_uring`）**+29.5%**（`559,790` vs. `432,421 req/s`，**4/4** 全胜）、`tls-stream-1k`（TLS 1.3）**+1.7%**（`251,018` vs. `246,758 req/s`，**4/4** 全胜）、`buffered-16k` **+1.5%**（`232,531` vs. `229,130 req/s`），以及 `return-2b` **+1.2%**（`763,862` vs. `755,063 req/s`，P99 降低 **3.6×**：`0.598` vs. `2.138 ms`）。
  - **NGINX 占优的场景与内存：** `stream-1k` 256 并发（**-4.4%**）、`stream-1k` 64 并发（**-9.3%**）、`route-header`（中位 **-9.5%** / 相邻窗 **-6.6%**，rgnix P99 胜出 **3/4**），以及更低的全场景峰值 PSS（`17.4–22.4 MiB` vs. `29.0–44.9 MiB`）。
- **五方横向对比（vs. Envoy 1.33.14）与全量 WAF / 主动欺骗开销（`scripts/defense_deception_benchmark.py`，64 并发，0 错误）：**
  - 开启全部 **8 组内建 OWASP WAF 规则集（`enforce`）** 对干净流量的吞吐影响仅 **-0.6%**（`return-2b`：`783,421` vs. `787,772 req/s`；`stream-1k`：`271,954` vs. `273,685 req/s`）。
  - 进一步叠加 **全量 AI-Agent 主动欺骗**（Persona、全部 7 组诱饵包含 `ai-mcp`/`graphql-introspect`、水印凭证、分页迷宫、Shadow Writes、响应面包屑、多类别污点升级与响应反馈），`stream-1k` 干净流量总开销仍仅 **-1.6%**（`269,225 req/s`，额外 CPU `+0.12 µs/req`，PSS `+4.5 MiB`）—— 依然是**裸 Envoy 1.33.14 吞吐的 2.34×**（`115,179 req/s`），且峰值 PSS 仅占 Envoy 的 **55.5%**（`31.6` vs. `56.8 MiB`）。
  - 零 LLM 持续合成主动欺骗吞吐：`decoy-mcp-trap`（真实 JSON-RPC 2.0 `tools/list`）达 **149,345 req/s**（P99 `0.577 ms`），`decoy-labyrinth`（HMAC 签名分页迷宫）达 **116,842 req/s**（P99 `0.745 ms`）。
- **真实 Linux 内核 XDP 验证与基准（`scripts/xdp_integration.py`、`xdp_kernel_benchmark.py`、`xdp_benchmark.py`）：**
  - **63 / 63** 项真实内核 `veth` + `libxdp` 回归全部通过，覆盖新增的 **RFC 8926 Geneve TEB+选项解封装** 与 **自定义 `src_subnet/20/56` 前缀掩码**。
  - 修复非 keyed 策略误触发 `global_ceiling`（恢复 `KEYED_RATES` 编译期门控）后，单包内核耗时从 `25 ns` 降至 **`15 ns/pkt`**（`drop` **`17 ns`**，LPM CIDR 查询 **`17–19 ns`**，按源 IP GCRA 限流桶 **`42 ns`**）。
  - 原生 `veth` 100k pps UDP 洪泛实测：XDP `filter` 在内核直接丢弃约 50 万洪泛包，HTTP 吞吐保持 **`766,482 req/s`**，并将 P99 尾延迟从 `0.541 ms` 压缩至 **`0.248 ms`（-54%）**。
- **全部 51 / 51 项 `#[ignore]` Rust Release 微基准** 与 **Gateway API v1.6.1 Conformance 离线检查** 全部通过；多内核 XDP 矩阵 CI（`ubuntu-22.04` / `ubuntu-24.04` / `ubuntu-24.04-arm`）与独立 Gateway API Conformance 工作流（`.github/workflows/conformance.yml`）已接入 GitHub Actions。

---

## 1. 10 场景 80 窗口同机交替对比：rgnix v2.4.0 vs. NGINX 1.28.0

每项数值取 4 个 5 秒正式窗口中位数（2 秒预热，2 轮交替：第 1 轮 `rgnix → nginx → nginx → rgnix`，第 2 轮反转）。`相邻窗%` 消除轮间宿主机频偏。4 worker 源站直连基线：1 KiB `760,664 req/s`，16 KiB `667,507 req/s`。

| 场景 | 并发 | rgnix v2.4.0 req/s | NGINX 1.28 req/s | 中位差 | 相邻窗% | P50 (ms) r/n | P99 (ms) r/n | 每请求 CPU µs (`u+s`) r / n | 峰值 PSS MiB r/n | 相邻胜率 (吞吐/P99) |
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

## 2. rgnix（裸代理 / WAF / 主动欺骗）vs. NGINX 1.28.0 vs. Envoy 1.33.14

由 [`scripts/defense_deception_benchmark.py`](../scripts/defense_deception_benchmark.py) 采集（2 worker 绑核 `10,11`，64 并发，2 轮正反交替 × 5 秒，2 秒预热，0 错误；Envoy 使用 `--network host --cpuset-cpus 10,11 --concurrency 2`）。每次压测前均实测验证 SQLi 返回 `403`、`/.env` 返回合成 Persona + 水印凭证、`/mcp` 返回 JSON-RPC 2.0 响应以及分页迷宫输出。

| 场景（64 并发） | 前端配置 | 中位 req/s | 相对 rgnix-plain | P50 (ms) | P99 (ms) | CPU µs/req | 峰值 PSS (MiB) |
|---|---|---:|---:|---:|---:|---:|---:|
| `return-2b` | `rgnix-plain` | 787,772 | 基线 | 0.073 | 1.621 | 2.54 | 26.0 |
| `return-2b` | `rgnix-waf`（8 组规则集 `enforce`） | **783,421** | **-0.6%** | 0.075 | **0.161** | 2.55 | 30.2 |
| `return-2b` | `rgnix-waf-deception`（WAF + 全量主动欺骗） | **759,017** | **-3.6%** | **0.066** | 0.165 | 2.63 | 30.5 |
| `return-2b` | `NGINX 1.28.0`（无 WAF） | 819,156 | +4.0% | 0.069 | 1.769 | — | — |
| `return-2b` | `Envoy 1.33.14`（无 WAF，BoringSSL） | 328,655 | -58.3% | 0.188 | 0.279 | 6.07 | 54.6 |
| `stream-1k` | `rgnix-plain` | 273,685 | 基线 | 0.226 | 0.427 | 7.30 | 27.0 |
| `stream-1k` | `rgnix-waf`（8 组规则集 `enforce`） | **271,954** | **-0.6%** | 0.231 | **0.362** | 7.35 | 30.9 |
| `stream-1k` | `rgnix-waf-deception`（WAF + 全量主动欺骗） | **269,225** | **-1.6%** | 0.230 | 0.392 | 7.42 | 31.6 |
| `stream-1k` | `NGINX 1.28.0`（无 WAF） | 293,959 | +7.4% | 0.209 | 0.380 | — | — |
| `stream-1k` | `Envoy 1.33.14`（无 WAF，BoringSSL） | 115,179 | -57.9% | 0.548 | 0.798 | 17.36 | 56.8 |
| `stream-16k` | `rgnix-plain` | **229,368** | 基线 | **0.271** | **0.502** | **8.71** | **28.8** |
| `stream-16k` | `NGINX 1.28.0`（无 WAF） | 164,597 | -28.2% | 0.383 | 0.534 | — | — |
| `stream-16k` | `Envoy 1.33.14`（无 WAF，BoringSSL） | 105,213 | -54.1% | 0.597 | 0.871 | 19.00 | 57.8 |
| `decoy-mcp-trap` | `rgnix-deception-synth`（`POST /mcp` JSON-RPC 2.0） | **149,345** | 持续合成 | 0.418 | 0.577 | 13.37 | 31.3 |
| `decoy-labyrinth` | `rgnix-deception-synth`（HMAC 分页迷宫） | **116,842** | 持续合成 | 0.509 | 0.745 | 17.09 | 31.2 |

---

## 3. 真实 Linux 内核 XDP 验证与基准

- **真实内核 `veth` + `libxdp` 回归（`scripts/xdp_integration.py --libxdp`）：** **63 / 63 PASS**，覆盖 RGL→Clang→eBPF 内核校验器、无 `CAP_SYS_ADMIN` 最小权限集、generic 与 native `veth` 实包拦截、SIGHUP 与文件监听原子热更新、OTLP protobuf 网络事件上报、内容寻址持久化回滚、内核态定时解封、`--persist` 跨 `SIGKILL` 接管、`libxdp` 分发器共存、**RFC 8926 Geneve TEB+选项解封装**及 **自定义 `src_subnet/20/56` 前缀掩码**。
- **内核 `BPF_PROG_TEST_RUN` 单包耗时（`scripts/xdp_kernel_benchmark.py`，7 轮 × 100,000 次，CPU 0）：**

| 内核用例 | 中位耗时（ns/pkt） | 7 轮原始读数（ns） |
|---|---:|---|
| `pass`（无条件放行） | **15 ns** | `[15, 15, 15, 15, 15, 15, 15]` |
| `drop`（UDP 443 丢弃） | **17 ns** | `[17, 17, 17, 18, 17, 17, 17]` |
| `scope_one` / `scope_first` / `scope_bypass` | **15 ns** | `[15..16]` |
| `scope_last`（32 端口 + 16 协议最坏路径） | **29 ns** | `[30, 28, 29, 28, 30, 31, 28]` |
| `set_miss`（LPM Trie 未命中） | **17 ns** | `[18, 17, 17, 17, 17, 17, 17]` |
| `set_hit`（LPM Trie CIDR 命中丢弃） | **19 ns** | `[19, 19, 19, 19, 19, 19, 19]` |
| `per_ip_bucket`（按源 IP GCRA + 全局上限 CAS） | **42 ns** | `[42, 42, 42, 42, 42, 42, 42]` |

- **原生 `veth` 100k pps UDP 洪泛防护（`scripts/xdp_benchmark.py`，3 轮 × 4s，64 并发，0 错误）：**

| XDP 模式 | UDP 洪泛 | 中位 HTTP req/s | P99 (ms) | 说明 |
|---|---|---:|---:|---|
| `none` | 无 / 100k pps | `828,449` / `834,309` | `0.103` / `0.087` | 未挂接 XDP |
| `pass` | 无 / 100k pps | `775,236` / `751,199` | `0.167` / `0.541` | 洪泛包进入内核 UDP 栈 |
| `filter` | 无 / 100k pps | `781,402` / **`766,482`** | `0.166` / **`0.248`** | XDP 内核直接丢弃 ~50 万洪泛包（相对 `pass` 洪泛 P99 **-54%**） |

---

## 4. 全量 Rust Release 微基准（`51 / 51` 通过）与 Gateway API Conformance

全部 **51** 项 `#[ignore]` Release 微基准均已通过（`cargo test --release --locked --features http3,jemalloc,io-uring --lib -- --ignored --test-threads=1`）。关键热路径实测：

- **路由与 L4：** 1,000 路由 × 100 域名 `49.2 ns/op`（`20.34 Mops/s`）；L4 TLS ClientHello SNI 解析 `12.4 ns/op`；500 条 L4 TLS 路由匹配 `10.4 ns/op`；256 条 Gateway `RegexSet` 加速 **29.0×**。
- **防御与安全：** 完整 `evaluate()` 干净 API GET `249.1 ns/op`（`4.02 Mops/s`）；含污点表干净 GET `255.7 ns/op`；SQLi 绕过检测 `796.6 ns/op`；XSS JSON 检测 `702.4 ns/op`；缓存 JWT RS256 校验加速 **221.6×**（8 线程 `0.03 µs/op`）；长连接 mTLS 授权缓存加速 **708.5×**；ACME 空闲查找 `2.16–2.24 ns/op`（8 线程 `3.31–3.46 Gops/s`）；预编译 CORS 源匹配 `4.94 ns/op`。
- **控制面、RGL 与遥测：** Gateway 类型化调和缓存（1,500 K8s 对象）加速 **10.33×**（热建 `0.96 ms`）；1,000 Service/Slice/Secret 索引调和 `0.78 ms`；Ed25519 制品内存缓存加速 **2,382×**；RGL `FastRequestPlan` 对比 Wasmtime 加速 **9.8×**（`serve_full`）/ **3.7×**（`l2_defense`）；直写 JSON 访问日志加速 **6.79×**（`0.23 µs/op`）；8 线程分片遥测 `59.8 ns/req`（`16.73 M req/s`）。
- **Gateway API v1.6.1 Conformance 与四内核 XDP 验证（100% 实机通过）：** `kind` v1.34 + MetalLB + `rgnix operator`（Experimental CRD 通道）实机 Conformance（[运行记录 #53254999904](https://github.com/SamuelSupe/rgnix/actions/runs/53254999904)，`149.79s`）**0 失败、0 跳过**：`GATEWAY-HTTP` Core **37 / 37** + Extended **31 / 31**（覆盖全部 25 项扩展特性）、`GATEWAY-GRPC` Core **15 / 15** + Extended **1 / 1**、Provisional / TCPRoute **9 / 9**；CI 多内核 XDP 矩阵（`ubuntu-22.04` 6.8 x86_64、`ubuntu-24.04` 6.11+ x86_64、`ubuntu-24.04-arm` 6.11+ arm64）+ OrbStack `7.2.12` arm64 **4 / 4 内核全绿**（详见 [Gateway API 支持矩阵](gateway-conformance.md)）。

## 5. 本地复现命令（Linux）

```sh
cargo build --release --locked --features http3,jemalloc,io-uring --bin rgnix

# 1. NGINX 实时行为差分测试（49 场景）
python3 scripts/nginx_parity.py target/release/rgnix

# 2. 五方横向基准：rgnix（裸代理 / WAF / 主动欺骗）vs. NGINX & Envoy
sudo python3 scripts/defense_deception_benchmark.py \
  --rgnix target/release/rgnix --nginx /usr/sbin/nginx \
  --envoy-image envoyproxy/envoy:v1.33-latest \
  --seconds 5 --warmup 2 --rounds 2 --concurrency 64 \
  --output .local/defense-envoy-bench.json

# 3. 10 场景 80 窗口同机交替基准（rgnix vs. NGINX）
taskset -c 12 python3 docs/validation/rgnix-1.0-nginx-2026-12-08/run.py \
  --source . --rgnix target/release/rgnix --nginx /usr/sbin/nginx \
  --work /dev/shm/rgnix-bench --seconds 5 --warmup 2

# 4. 真实内核 XDP 集成（63 项）、BPF_PROG_TEST_RUN 延迟与原生 veth 洪泛基准
sudo python3 scripts/xdp_integration.py target/release/rgnix --libxdp --output .local/xdp-validation.json
sudo python3 scripts/xdp_kernel_benchmark.py target/release/rgnix --cpu 0 --rounds 7 --output .local/xdp-kernel.json
sudo python3 scripts/xdp_benchmark.py target/release/rgnix --client wrk --seconds 4 --rounds 3 \
  --server-cpus 10,11 --client-cpus 0,1,2,3 --flood-cpus 4 --output .local/xdp-veth.json

# 5. 全量 51 项 Release 微基准与 Gateway API Conformance 离线检查
cargo test --release --locked --features http3,jemalloc,io-uring --lib -- --ignored --nocapture --test-threads=1
python3 scripts/gateway_conformance.py --offline-check
```

> 说明：本报告采集于共享宿主机的 OrbStack Linux 虚拟化环境，用于同轮同条件横向对比；严格生产容量评估与 24 小时 SLO 仍需在隔离目标物理机/集群上独立验收。

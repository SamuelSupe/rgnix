# 性能记录与复现

[Hyper 单引擎后续优化](archive/validations/validation-hyper-optimization-2026-10-26.md)消除了重复构造准入 TLS 上下文及不必要的压缩工作，并增加针对性回归测试。36,000 次 TLS 请求的 CPU 对照未通过预设 A/A 门禁，尚无法据此判断 CPU、吞吐量或 P99 是否改善。

v0.5.0 包含第一至第九轮的优化。历史报告中的源码、二进制标识及「未发布」等措辞均以报告当日为准，早于此版本发布。诊断二进制与 Rust 1.98 最终发行包不同。预览版发布并不代表容量已稳定，也不会改变校准失败的结果。

## 已测开发快照 { #current-evidence }

2026 年 12 月 8 日，在同一台 Apple M5 Max / OrbStack Linux arm64 主机对比正式版 **v1.0.0**（`c4283ee`、Rust 1.100.1、`http3,jemalloc`）和 NGINX 1.28.0。测试覆盖 10 种负载，80 个正式窗口共完成 141,593,415 个请求，wrk 错误为零。单工作线程 Cachegrind 指令计数中，`proxy-1k` 通过 1% A/A 和 CV 门禁，分别为 29,237.7 与 23,856.5 Ir/请求。运行测试通过 NGINX 行为对齐 49/49 项、含 HTTP/3 的缓存和缓冲 68/68 项、双工作线程 Hyper 集成 84/84 项。rgnix 的吞吐量中位数在 6 种负载下更高，分别为 16 KiB 静态文件 +60.4%、16 KiB 流式代理 64 并发 +49.3%、1 KiB 热缓存命中 +26.0%、1 KiB 流式代理 256 并发 +21.4%、16 KiB 流式代理 256 并发 +16.0%、16 KiB 缓冲代理 +7.0%。2 B 直接响应（-1.9%）和 RGL `FastRequestPlan` 与 NGINX `map` 头路由（-1.6%）接近。NGINX 在 TLS 1.3 的 1 KiB 响应（-16.9%）、1 KiB 流式代理 64 并发（-15.2%）、静态文件 P99 及所有场景峰值 PSS 上领先。10 种 wrk 负载均未通过严格的共享主机重复性门禁。详见[完整报告](validation-rgnix-1.0-nginx-2026-12-08.md)。

2026 年 12 月 6 日，在相同 OrbStack Linux arm64 环境中，分别将本地开发版本 [731637e](validation-rgnix-nginx-2026-12-06.md) 和 [9517494](validation-rgnix-nginx-2026-12-06-9517494.md) 与 NGINX 1.28.0 对比。每份报告均列出 8 种负载的吞吐量及 P99。差异因负载而异，两轮均未通过全部重复性门禁。结果仅适用于所测版本及负载条件。

[2026-10-25 Kubernetes 验证](archive/validations/validation-kubernetes-soak-capacity-2026-10-25.md)在 OrbStack 专用三节点 kind 集群中测试本地开发快照，使用两个 Hyper 副本，每个限制为 2 CPU 和 512 MiB。一小时混合负载完成 613,597 个请求，无失败，全程 P99 上界为 45.5 ms。单独的明文 HTTP/1 容量矩阵保留默认标准输出访问日志，显式设置可信负载生成器的连接和握手预算。24 个窗口完成 54,706,014 个响应，wrk 错误为零，窗口 P99 为 1.327–24.983 ms。8 种负载中仅 1 种同时通过吞吐量和 P99 重复性检查。另有 8,204 条本地访问日志丢失，3,451 次窗口结束时的服务端取消。不能据此认定生产容量稳定或日志无损。报告保留初始默认握手上限导致的失败、修正后的所有窗口、硬件和资源限制及完整曲线。

rgnix v0.7.0 使用 Hyper。[2026-10-23 固定开销对比](archive/validations/validation-hyper-fixed-costs-2026-10-23.md)使用相同编译器、特性和重新校准的环境，将 main `a110737` 与优化固定单 IP 后端选择并移除 Redis 后的版本对比。移除 Redis 后配额改为按进程限制，见[迁移要求](shared-rate-limits.md)。报告包含全部测量和验收限制。

随后的[指令数优化](archive/validations/validation-hyper-instructions-2026-10-23.md)将 main `7f20b00` 与请求内复用预处理路由索引的版本对比。Cachegrind 对照通过 1% A/A 门禁。单工作线程普通 1 KiB 代理请求的用户态指令减少 1.90%，附加 64 个字段时减少 0.89%。仅测得指令数变化，尚未证明吞吐量或 P99 改善。可另用事件循环和参考唤醒探针诊断尾延迟。

历史记录中，[main `971afcd` 的 Hyper 与 Pingora 对比](archive/validations/validation-hyper-pingora-main-2026-10-23.md)使用同一发行版 ELF，两个工作线程、1/16 KiB 响应、64/256 连接，48 个交替窗口共完成 56,516,904 个请求，无错误。在共享 OrbStack 主机上，4 组吞吐量和 P99 重复性检查均失败。中位数差异仅供诊断，不能视为稳定性能比。

[1 KiB、64 连接尾延迟专项研究](archive/validations/validation-hyper-tail-2026-10-24.md)区分 wrk 修正直方图与原始响应延迟，评估提高原生事件循环 I/O 检查频率的效果。P99 从 2.404 降至 2.105 ms，重复性通过。吞吐量下降 6.4%，校准失败。单独的 Hyper/Pingora 对比也未通过校准。报告保留吞吐量代价、完整直方图、诊断对照和功能验证，未确认稳定生产收益。

10 月 24 日的 [Hyper 候选 `6343436` 与 NGINX 1.28.0 对比](archive/validations/validation-hyper-nginx-2026-10-24.md)在双工作线程、明文 HTTP/1、1 KiB 条件下分别测量 64 和 256 连接。24 个窗口完成 105,442,084 个请求，wrk 错误为零。按 Hyper / NGINX 顺序，64 连接时吞吐量中位数为 104,665 / 149,903 请求/秒，窗口 P99 中位数为 1.959 / 2.083 ms。256 连接时分别为 134,177 / 186,198 请求/秒及 4.094 / 2.944 ms。两者在两种设置下均未通过吞吐量及 P99 重复性门禁，不能据此确认性能比或认定 Hyper 在 64 连接下尾延迟更好。本地候选与已发布的 main 分开，未混入 NGINX 1.30.5 的历史结果。

[Hyper/NGINX 专项调优](archive/validations/validation-hyper-nginx-tuning-2026-10-24.md)保留本地候选 `9a104b5` 作为实验。复用头部定时器使预热后的每个长连接请求减少一次分配，事件循环间隔为 32 时 epoll 调用量减半。36 个窗口共 151,175,687 个请求，64/256 连接的吞吐量分别变化 -0.7% 和 -5.3%，P99 约为持平和 +5.9%。两组均未通过吞吐量及 P99 重复性检查，尚未确认稳定的端到端收益。初次 NGINX 共享监听器测试仅用到一个工作进程，5 个窗口单独保留，之后改为每个工作进程独立监听 HTTP 并重跑完整矩阵。监听器对齐不能计为 Hyper 优化。报告保留所有窗口、独立操作计数、419 项运行检查及仅本地的发布状态。

[Hyper 执行链 CPU 研究](archive/validations/validation-hyper-chain-2026-10-24.md)固定事件循环间隔为 32，对比本地基线 `9a104b5` 与候选 `e4d9cbf`。批量计算连接池键哈希并延迟构建未使用的 HTTP/3 元数据后，单工作线程用户态指令从每请求 52,402.81 降至 50,382.59，减少 3.855%，通过 1% A/A 和 CV 检查。完整 Hyper/NGINX 对比覆盖 36 个窗口和 142,891,742 个请求。64/256 连接下，优化前后吞吐量变化 +9.2% / +16.4%，P99 变化 -11.7% / -7.0%。端到端重复性均未通过，只能记录为观测值。报告分别记录用户态指令、整体 CPU 和内核剖析、分配及复制次数、无插桩容量，保留全部离群值、419 项产品运行检查及依赖和客户端回归测试。候选及前置调优现已合入 main，报告和原始计划仍保留测量时的发布状态。合入主线不改变端到端校准失败的结果。

[完整请求路径实现](archive/validations/validation-hyper-execution-2026-10-24.md)基于 main `3a44af7`，借用数据解析常见 Host、按需移除逐跳头、延迟空请求体计数、采用精确且无需等待的全局请求预算、累计指标分片及内联普通 H1 上游交互。1 KiB 和 16 KiB 的用户态指令分别减少 9.13% 和 10.68%。独立分配探针显示 1 KiB 场景从每请求 13.05 次降至 8.05 次。保留精确时限和全部直方图观测。报告将 72 个窗口的完整容量矩阵与已通过校准的操作计数分开。该 OrbStack 主机不支持硬件 IPC/c2c，不能从指令下降推断共享缓存或稳定容量。记录时改动仅在本地，待交付主线。

[进一步减少指令](archive/validations/validation-hyper-instructions2-2026-10-24.md)对比本地 `5cf9ef5` 和 `57b069e`。仅在连接未命中时构造传输 URI，对无百分号转义的路径使用借用，1 KiB、16 KiB 和额外 64 个头字段场景分别再减少 2.34%、2.32% 和 1.07% 的指令，通过 1% A/A 和 CV 检查。延迟复制 h2c 监听状态的试验增加了复制和指令，已撤回。最终候选通过 434 项 Hyper 和 105 项 Pingora 运行检查。分配调用基本不变，未新增吞吐量、P99 或硬件竞争验收。记录保留采用及放弃的全部测量，改动当时仅在本地，待交付主线。

[时钟、生产者分片及路由位置的后续研究](archive/validations/validation-hyper-instructions5-2026-10-24.md)分别测量时钟调用、原生生产者位置、快照路由位置及重复头字段名。有界连接缓存在线路名称完全匹配时复用解析结果，名称频繁变化时回退至原解析器。采用的改动保留精确计时、请求与空闲池预算、公开指标观测及快照生命周期。最终指令对照、交错 CPU 验收、内存上限及弃用试验的证据见报告。

## 早期测量

[第九轮对比](archive/validations/validation-performance-round9-2026-09-27.md)在共享 OrbStack Linux ARM64 上使用明文 HTTP/1、两个工作线程、64 个连接。预热后交替运行 3 个 8 秒窗口。关闭访问日志和 OTLP 输出，保留产品策略及指标。

| 负载 | rgnix 每秒请求数中位数 | NGINX 1.30.5 每秒请求数中位数 |
|---|---:|---:|
| 2 字节直接响应 | 265,012 | 721,865 |
| 1 KiB 代理 | 103,596 | 194,876 |
| 16 KiB 静态文件 | 143,690 | 376,704 |
| RGL 头路由 / NGINX map | 91,519 | 250,873 |

上述速率仅为观测值。64 连接下相同二进制的 A/A 差异为 12.23%，超过 10% 门禁。256 连接下有一个窗口虽通过吞吐量门禁，P99 却达 40.911 ms。虚拟 CPU 亲和性不等于预留物理核心。RGL/Wasm 与 NGINX map 的执行及隔离开销不同，静态数据位于 tmpfs。无法据此推断 HTTPS、冷盘或真实网卡容量。

[后续单工作线程诊断](archive/validations/validation-pingora-audit-2026-09-28.md)的三轮测试均保留差距。rgnix 与基于依赖库的最简代理之间差异较小，未达到可靠归因阈值。局部单线程 A/A 通过不能解决早期多线程或尾延迟验收问题。

早期 Hyper 实验包括[独立 Hyper 传输可行性研究](archive/validations/validation-hyper-prototype-2026-09-28.md)，保留流式传输和连接复用，省略产品功能。其探索结果和失败的校准不能作为 rgnix 性能结论。研究时生产引擎为 Pingora。

历史[产品集成实验](archive/validations/validation-hyper-product-2026-09-28.md)比较了当时的 Pingora 与 Hyper 模式。当前源码仅含 Hyper。使用 `benchmark_compare.py --plain-proxy` 比较两份 Hyper 二进制，分析 A/B 差异前分别做同产物校准。

后续 [CPU 与复制剖析](archive/validations/validation-hyper-profile-2026-09-28.md)发现集成后的请求上下文被重复移动。将上下文保存在一次堆分配中，使记录到的 libc 复制量从每请求约 64 KB 降至 26.5 KB，代价是多一次分配。该结果仅涉及操作计数，不能证明吞吐量提升或达到 NGINX 水平。

接下来的[请求预处理优化](archive/validations/validation-hyper-prepared-2026-09-28.md)在相同诊断场景中使每请求复制量降至约 15.0 KB、分配调用降至 43.3 次、读时钟降至 24.4 次。发布前预处理头字段和客户端，缩小请求冷状态。操作计数不能证明吞吐量提升，报告单独保留了新校准结果。

[空闲连接池优化](archive/validations/validation-hyper-pool-2026-09-28.md)共享不可变客户端状态，仅在取不到空闲连接时构造并发建连状态。记录到的 libc 复制量从每请求 15.0 KB 降至 12.7 KB，长连接请求约减少一次分配。若每次请求都新建上游连接，反而约多一次分配。吞吐量仍需单独校准。

[与 NGINX 对齐的实验](archive/validations/validation-nginx-aligned-2026-09-28.md)在固定路由中仅保留必需的原始请求头，小型且已完整缓冲的上游响应不再使用响应体通道。1 KiB 场景的每请求分配从 42.3 降至 30.5 次。额外 64 个头字段时，仅选择性采集就使分配从 170.2 降至 102.3 次。未完整接收的响应仍按流处理。固定工作线程实验因校准失败撤回，补丁及测量保留在报告中。操作计数不能证明吞吐量提升或达到 NGINX 水平。

[9 月 28 日 NGINX 对比](archive/validations/validation-nginx-current-2026-09-28.md)统一上游 Host、超时和空闲池预算。两个工作线程、64 连接条件下，实验版 Hyper 对比 NGINX 1.30.5 的三轮吞吐量中位数为 1 KiB **71,488 对 156,269 请求/秒**，16 KiB **63,929 对 79,018 请求/秒**。两个 NGINX A/A 场景均未通过 10% 门禁，后续 rgnix 16 KiB 对比的 CV 为 11.45%。这些观测值不能证明稳定比例或优化收益。36 个校准与对比窗口共完成 5,290 万次请求，wrk 错误为零。报告包含 CPU、P99、PSS 和全部窗口。

## 已实现与待验证方案

已实现后端选择和 Gateway 索引、请求与头部状态延迟创建、请求指标句柄和有界累计指标分片、RGL 常量与请求级实例、有条件使用 sendfile、有界空闲连接组、减少重复会话传输、借用 HTTP/1 任务队列、延迟定时器检查，以及由普通 H1 交互直接驱动 Hyper 现有连接 future。详见[依赖补丁契约](../vendor/README.md)、[部署预算](deployment.md)和 [Wasm 兼容性](rgl.md)。

尚未实现未初始化的解析器临时数组、Pingora 上游响应体所有权转移、批量向量化响应写入、可复用 HTTP 会话工作区或自定义紧凑 HTTP/1 编解码器。[Pingora 审查](archive/validations/validation-pingora-audit-2026-09-28.md)列出源码与汇编证据及风险，未测得候选方案收益。池锁现象需在多工作线程场景中另行研究，不能据此认定 Hyper 的线程私有连接池存在竞争。

减少分配并不保证降低 CPU 或 RSS。第九轮比第八轮少约 11.4% 的代理分配调用，但记录到的 libc 复制量增加约 6.7%，代理吞吐量仅变化 0.9%。分配探针、性能剖析和无插桩运行的样本不能互作开销预算。

## 复现与验收

在安装了 Valgrind、OpenSSL 和 `/usr/sbin/nginx` 的 Linux 上运行 `scripts/profile_http_instructions.py --binary /absolute/path/rgnix --work-dir /native/linux/new-directory`，测量单工作线程用户态固定开销。用 `--candidate /absolute/path/candidate` 指定对比版本，`--case proxy-16k` 选择较大响应（默认 `proxy-1k`），`--extra-headers 64` 测试头字段数量的影响，`--nginx /usr/sbin/nginx` 增加同条件 NGINX 对照，`--rotating-headers` 在每次请求轮换额外头字段名，覆盖缓存回退。取 Cachegrind 的扁平指令数，用额外完成 2,000 个精确校验载荷的响应的运行值，减去对应启动、预热和关停的运行值。三轮测试每个二进制保留 6 个样本，各 A/A 对和组内 CV 均须在 1% 以内。保留带符号的函数差值及失败对照。此方法不测量内核开销或共享缓存竞争，也不能确定吞吐量、P99 或多工作线程容量。测试时关闭可选唤醒探针。

可用 `--nginx /usr/sbin/nginx` 让同条件单工作进程 NGINX 代理参与指令对比。设置 `master_process off`，便于 Cachegrind 直接记录服务进程而不发生 fork。此对照仅衡量用户态工作量，不比较生产进程拓扑。发行版二进制可能有未解析的扁平符号，请保留相应计数，避免凭猜测归入某个组件。

在隔离的 Linux 测试机上使用 [scripts/benchmark_compare.py](../scripts/benchmark_compare.py)，参数见 `--help`。锁定依赖构建，记录编译器和二进制哈希，固定客户端、代理和源站 CPU 集合，校验响应正确性，保持功能设置等价。JSON 记录实际调用、配置、预热、时长和所有窗口。

多工作进程 NGINX/OpenResty 明文 HTTP 前端现使用 `listen ... reuseport`，与 rgnix 各工作线程独立监听的方式对齐。共享监听器诊断中，即使配置两个 NGINX 工作进程，64 个连接也都落在同一个进程上。除配置数量外，还需检查每个工作进程的实际 CPU 记录，单独保留受影响窗口，修改测试场景后重新完整对比。不能将对齐监听器计作 Hyper 优化，也不能把旧共享监听器比值混入新矩阵。

使用 `scripts/profile_http.py --matrix /native/linux/result.json --binary /absolute/path/rgnix --engines hyper nginx --concurrency 256 --seconds 15 --work-dir /native/linux/new-profile` 单独诊断相同明文代理场景下的 CPU 与系统调用。默认并发度仍为 64。若跟踪点或内核采样需要权限，可用 `--sudo-perf` 仅为 perf 使用免密 sudo，代理和源站进程仍由调用用户运行。单 IP 准入及上游池设置需与基准一致。插桩窗口不能证明吞吐量提升。

硬件竞争诊断可用 `profile_http.py --mode ipc --workers 1` 或 `--workers 2` 在相同场景记录周期、指令和 IPC。`--mode c2c --sudo-perf` 捕获内存事件。`--case proxy-16k` 选择较大响应。缺少或不支持硬件事件时明确报错，不发布零值。软件事件及 cpu-clock 观测不能代替 IPC/HITM。无插桩对比单独记录同一窗口内进程树的用户态、系统态及总 CPU。

解读 A/B 前，对每组目标工作线程数和并发度交错运行相同二进制的 A/A 对照。保留拒绝及离群窗口，同时报告吞吐量、每请求 CPU、P99、错误和内存。将分配及 perf 插桩与正式吞吐量测试分开。修改传输代码时需检查大文件和分块上传、慢读端、取消、提前响应、TLS/H2、SSE/WebSocket、超时、禁止重放、重载和排空。`examples/minimal_proxy.rs` 仅用于诊断，省略了产品策略。

## 历史记录

- [已发布的 v0.4.0 与 NGINX、OpenResty 对比](archive/validations/validation-nginx-openresty-2026-09-27.md)包含完整的三前端对比，后续测试仅使用 OpenResty 作为源站。
- [第一轮](archive/validations/validation-performance-2026-09-27.md)、[第二轮](archive/validations/validation-performance-round2-2026-09-27.md)、[第三轮](archive/validations/validation-performance-round3-2026-09-27.md)记录应用固定开销和验收限制。
- [第四轮](archive/validations/validation-performance-round4-2026-09-27.md)研究 Gateway 路由索引，路由匹配微基准与 HTTP 容量分开衡量。
- [第五轮](archive/validations/validation-performance-round5-2026-09-27.md)、[第六轮](archive/validations/validation-performance-round6-2026-09-27.md)、[第七轮](archive/validations/validation-performance-round7-2026-09-27.md)记录多端点选择和连接池实验。
- [NGINX 复测](archive/validations/validation-nginx-round7-2026-09-27.md)、[第八轮](archive/validations/validation-performance-round8-2026-09-27.md)、[第九轮](archive/validations/validation-performance-round9-2026-09-27.md)记录剩余前端差距、复制和分配取舍及尾延迟限制。
- [2026-09-28 Pingora 审查](archive/validations/validation-pingora-audit-2026-09-28.md)记录当时的最新诊断及未实现的候选方案。

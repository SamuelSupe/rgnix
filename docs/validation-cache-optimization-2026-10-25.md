# 缓存与响应缓冲优化验证（2026-10-25）

在上一轮未提交实现上完成一轮优化，保留已有源码改动和四个 vendor 未跟踪文件。仅修改六个运行模块，未增加 Rust 依赖或缓存配置项；[本轮运行代码差异](validation/cache-optimization-2026-10-25/runtime-optimization.diff)以冻结的优化前源码为基准，不混入上一轮缓存功能的全部改动。

## 实现

1. 缓存填充、重启恢复时解析响应头并保留共享 HeaderMap；每个请求克隆后执行 Age、响应插件及压缩，避免重复解析，也避免请求间污染响应头。
2. Linux 明文 HTTP/1.1 的 GET 缓存命中及 STALE 交付在未配置压缩时复用已有 sendfile 路径。只发送正文长度，读者许可保留至传输完成、超时或取消。HEAD、TLS、HTTP/2、HTTP/3 和压缩路由保持相应语义。
3. 内存缓冲仍遵守 proxy_buffers；磁盘写入/读出改用至多 64 KiB 的块，最后一块按剩余额度截断，保留完成写入后才能发布给读者的约束。另将淘汰扫描中的 key 复制缩减至选中项，并移除重复的预算判断。

## 身份与环境

- OrbStack Ubuntu，原生 aarch64，Rust 1.97.1；两版均使用 `--release --locked --features http3`、同一 Cargo.lock、系统分配器和相同 release profile。
- 优化前 release SHA-256：`f91ff92551ce3c74bf341bec649644212543569a65cfdbbb73e89d45c97d7c67`。
- 优化后 release SHA-256：`ec1b7f2162801863f14ad1ca12e45a3587c5722056ede1c0fde38a4edba8a208`。
- 优化前源码单独归档后冻结二进制，再同步优化源码并强制重新编译。最终[源码文件清单](validation/cache-optimization-2026-10-25/source-manifest.json)的规范化 SHA-256 为 `cfa49dee6e5c6959049bba69fd868195d5e36203124d6b5a9188eb9683d81d72`。
- 编译期间 OrbStack Linux 曾重启，中断的编译没有作为成功结果；恢复后串行重建两版，所有最终验证在恢复后执行。未判断重启原因。

## 功能与边界验证

| 验证 | 结果 |
|---|---:|
| Rust 单元测试 | 46 通过，1 个原有路由微基准忽略 |
| release 缓存专项 | 61 通过，含 2 个配置检查与 59 个运行检查 |
| NGINX 1.28.0 共同功能对照 | 46 通过 |
| release 扩展协议，包括 HTTP/3 | 76 通过 |
| release Hyper HTTP/1 与宿主生命周期 | 84 通过 |
| release 产品策略、认证、压缩与诊断 | 119 通过 |
| 同源码 debug Gateway 期限 fixture | 164 通过 |
| Clippy，http3/all-targets，`-D warnings` | 通过 |
| Pingora-only 编译、rustfmt、git diff --check | 通过 |

原始结果：[缓存专项](validation/cache-optimization-2026-10-25/cache-regressions.json)、[NGINX](validation/cache-optimization-2026-10-25/nginx-reference.json)、[协议/产品](validation/cache-optimization-2026-10-25/behavior.json)、[期限](validation/cache-optimization-2026-10-25/deadlines.json)、[汇总](validation/cache-optimization-2026-10-25/summary.json)。保留 vendor/h3 与 Pingora-only 编译的既有警告，没有修改无关代码。

新增一个 Rust 场景保护不对齐磁盘上限下的内存/磁盘交错顺序；新增九项网络检查保护 TLS 缓存、压缩与共享响应头隔离、8 MiB 缓存命中的正文长度、慢发送期间的文件固定，以及取消/发送超时后的读者许可释放。现有 HTTP/2/3、Range、认证旁路、Vary、完整发布、过期与锁语义继续通过。

## 固定工作量的系统调用

使用同一个序列：100 个 1 KiB 缓存命中、100 个 1 MiB 缓存命中、100 个 1 MiB 不缓存缓冲响应。每个响应均校验状态、正文完整内容及适用的 HIT 首部。下表还包含相同启动过程与六个预检请求。strace 为整个进程及线程计数，**插桩时间不作为吞吐证据**。

| 调用 | 基线 | 同一基线控制 | 优化版 | 对基线减少 |
|---|---:|---:|---:|---:|
| 全部系统调用 | 533,868 | 538,402 | 28,112 | 94.7% |
| read | 58,521 | 58,621 | 1,905 | 96.7% |
| write | 285,768 | 284,398 | 9,264 | 96.8% |
| writev | 58,653 | 58,523 | 3,014 | 94.9% |
| sendfile | 0 | 0 | 1,734 | 新路径已实际执行 |

基线与控制的总调用数相差 0.85%。统计包含事件循环和线程唤醒；strace 的 errors 包括非阻塞 EAGAIN 等系统调用结果，不是 HTTP 错误计数。[基线](validation/cache-optimization-2026-10-25/syscalls-baseline.txt)、[控制](validation/cache-optimization-2026-10-25/syscalls-control.txt)、[优化版](validation/cache-optimization-2026-10-25/syscalls-candidate.txt)及[原始请求记录](validation/cache-optimization-2026-10-25/syscalls-run.json)均保留。

## 未插桩吞吐、CPU、P99 与内存观测

4 轮交错 baseline/control/candidate，奇偶轮反转顺序；每个窗口预热 2 秒、测量 5 秒，32 并发、2 个服务 worker。服务固定 vCPU 0/1，客户端 2/3，NGINX 上游 4/5。共 36 个窗口、12,727,063 个请求，连接/读写/状态/超时错误为 0，所有完成响应均执行长度及 HIT 校验，计数与完成请求数一致。

**三个场景的 A/A 中位吞吐差异均超过预设 5% 门槛，以下仅为观测中位数，不能据此确认稳定吞吐或精确的 CPU/P99 改善幅度。**

| 场景 | 基线 req/s | 控制 req/s | 优化版 req/s | CPU μs/请求：前 → 后 | P99 ms：前 → 后 | A/A 差异 |
|---|---:|---:|---:|---:|---:|---:|
| 1 KiB 缓存命中 | 195,737 | 205,605 | 221,176 | 10.15 → 8.99 | 0.729 → 0.327 | 5.04% |
| 1 MiB 缓存命中 | 7,594 | 8,560 | 9,827 | 239.00 → 26.77 | 9.158 → 3.601 | 12.71% |
| 1 MiB 磁盘缓冲压力 | 522 | 578 | 3,338 | 3,813.32 → 599.76 | 84.139 → 24.411 | 10.65% |

第三个场景显式使用 `proxy_buffers 2 1k` 制造磁盘缓冲压力，不能外推到默认缓冲配置。该场景峰值 PSS 中位数从 60.88 MiB 增至 65.82 MiB，约增加 4.95 MiB / 8.1%；较大的交付块与文件 I/O 缓冲占用额外内存。1 MiB 命中场景峰值 PSS 观测由 28.42 MiB 降至 24.12 MiB。

初次 c32 预热触发默认同源 IP 待建连接限制，失败窗口被拒绝并[单独保留](validation/cache-optimization-2026-10-25/rejected-admission-warmup.json)。正式矩阵对两版显式采用相同的基准准入参数：`--hyper-max-handshakes 4096 --hyper-max-handshakes-per-ip 4096 --hyper-max-connections-per-ip 16384`。产品默认值没有修改。

[全部窗口](validation/cache-optimization-2026-10-25/benchmark.json)、[中位数与逐轮 A/A 差异](validation/cache-optimization-2026-10-25/analysis.json)、[运行时的基准脚本](validation/cache-optimization-2026-10-25/benchmark-at-run.py)。测量完成后，仓库脚本仅将 strace 模式的输出标签改为固定请求计数，避免显示为未插桩 req/s。

## 复现与限制

```sh
python3 scripts/cache_benchmark.py --baseline /path/to/before --candidate /path/to/after \
  --work-dir /tmp/rgnix-cache-benchmark --rounds 4 --seconds 5 --concurrency 32
python3 scripts/cache_benchmark.py --baseline /path/to/before --candidate /path/to/after \
  --work-dir /tmp/rgnix-cache-syscalls --rounds 1 --concurrency 2 --syscalls
```

需要 Linux、NGINX、wrk、strace 和 vCPU 0..5，输出目录必须是新目录。复用了仓库已有 wrk、进程 CPU/PSS 与生命周期测量函数。

本轮确认了行为回归及固定序列下的系统调用减少。未取得稳定容量/P99 资格，也未执行冷页缓存、慢盘、原生 amd64、Kubernetes 多副本缓存或长时间混合负载验证。后台刷新、304 重新验证、purge 和请求体磁盘缓冲仍在当前[支持范围](proxy-cache.md)之外。改动留在工作区，未提交或推送。

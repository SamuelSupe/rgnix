# 缓存性能与缺陷优化验证（2026-10-26）

在上一轮缓存优化的未提交源码上继续完成一轮优化。运行代码仅修改 `src/cache/storage.rs`、`src/proxy/hyper/cache.rs`、`src/proxy/hyper/request.rs`；[本轮差异](validation/cache-optimization-2026-10-26/runtime.diff)以冻结的上一轮源码为基准。保留此前功能改动及全部 345 个 vendor 文件，包括四个原有未跟踪文件，未提交或推送。

## 修复与实现

- **过期刷新被等待者阻塞**：原实现给每个过期请求保留文件读者许可。等待回源锁的请求因此阻止锁持有者替换旧文件，每次刷新都回源，最后一个请求才可能发布。现在等待和回源阶段仅记住过期状态，实际需要 STALE 回退时重新查找并固定仍可用的表示。取消、回源锁超时、磁盘预算和传输期间的读者保护继续生效；已被淘汰的过期文件不再保证能回退。
- **Vary 规则改变后旧表示抢先匹配**：原索引允许通用条目与不同 Vary 字段集并存，导致错误 HIT，或旧条目过期后反复回源。现在完整新响应会停止不兼容规则的匹配并删除旧路径；正在发送的旧文件仍计入磁盘预算，暂缓新版本发布，释放后可继续填充。恢复扫描同样淘汰冲突规则，淘汰优先处理已停用条目。相同 Vary 字段集的不同取值继续独立保存。
- **合并缓存填充写入**：复用 Tokio BufWriter，将较小上游帧合并到至多 64 KiB 的缓冲；完整正文、元数据与尾标全部 flush 后才发布。每个填充额外占用最多 64 KiB 内存。未修改缓存磁盘格式、配置项、响应磁盘缓冲块大小或依赖。

上一轮 release 二进制运行本轮相同检查时，69 项中有 **7 项失败**，覆盖过期并发刷新、改变/移除 Vary、在途发送时改变 Vary。负向控制为收集所有失败而不在第一条断言停止；[结果](validation/cache-optimization-2026-10-26/baseline-regressions.json)按每条检查布尔值统计为 62 通过、7 失败，不能视为通过的验收。最终 release 全部 69 项通过。

## 构建与身份

- OrbStack Ubuntu，aarch64，Rust 1.97.1；两版同一 Cargo.lock、`--release --locked --features http3`、release profile 和系统分配器。本轮构建完成后再运行基准，未将编译与性能窗口重叠。
- 基线为上一轮优化完成的 release：`ec1b7f2162801863f14ad1ca12e45a3587c5722056ede1c0fde38a4edba8a208`。
- 最终 release：`50b2dc502fa31d45d7a84696e7913d4c307605fee6ae6fc98bf9c9ae34792aba`。
- [509 个构建/运行源码文件清单](validation/cache-optimization-2026-10-26/source-manifest.json)规范化 SHA-256：`6e00a70f7169639c0bd8743f2bdd0ba65174191492e1f55368574e07dbaf39c0`，与构建快照及最后工作区逐项核对一致。
- [环境信息](validation/cache-optimization-2026-10-26/environment.json)、[汇总](validation/cache-optimization-2026-10-26/summary.json)。

## 行为与静态检查

| 验证 | 最终结果 |
|---|---:|
| Rust 单元测试 | 48 通过，1 个原有路由微基准忽略 |
| release 缓存专项，含 HTTP/3 | 69 通过 |
| 同源码 debug 缓存专项 | 69 通过 |
| NGINX 1.28.0 共同功能对照 | 52 通过 |
| 同源码 debug 扩展协议，含 HTTP/3 | 76 通过 |
| release Hyper/生命周期 | 84 通过 |
| release 产品策略/认证/压缩 | 119 通过 |
| 同源码 debug Gateway 期限 fixture | 164 通过 |
| Clippy http3/all-targets，`-D warnings` | 通过 |
| Pingora-only 编译、rustfmt、Python 编译、git diff --check | 通过 |

新增两个 Rust 场景，保护小帧跨写缓冲边界后的完整发布/重启恢复，以及 Vary 改变时在途文件继续可读但旧规则不再匹配；网络专项新增八项检查。原有容量预留、截断不发布、取消释放、发送超时、压缩隔离、HTTP/2/3、认证旁路等场景继续通过。

原始记录：[缓存](validation/cache-optimization-2026-10-26/cache-regressions.json)、[NGINX](validation/cache-optimization-2026-10-26/nginx-reference.json)、[协议/产品](validation/cache-optimization-2026-10-26/behavior.json)、[期限](validation/cache-optimization-2026-10-26/deadlines.json)、[单元测试](validation/cache-optimization-2026-10-26/unit.txt)、[Clippy](validation/cache-optimization-2026-10-26/clippy.txt)、[Pingora 编译](validation/cache-optimization-2026-10-26/no-default.txt)。保留 h3 依赖的九个既有警告和 Pingora-only 的一个既有 unused import 警告。

## 过期刷新：可复现的回源与等待改善

每个场景先填充一次，等待源站声明的 1 秒 TTL 过期，再发起 12 个并发请求。源站每次响应固定等待 200ms；刷新后 TTL 为 60 秒。回源次数列扣除了初始填充，整组耗时从发起并发请求到全部返回计算，**不是生产 P99 或容量测试**。

| 场景 | 刷新回源次数：前 → 后 | 整组耗时 s：前 → 后 | 返回的不同表示数：前 → 后 |
|---|---:|---:|---:|
| /lock-refresh | 12 → 1 | 2.683 → 0.207 | 12 → 1 |
| /lock-refresh-stale | 12 → 1 | 2.602 → 0.207 | 12 → 1 |

当前请求共享一次成功刷新，最后一次读取为 HIT。NGINX 1.28.0 在此过期场景的本地观察是 12 次回源；对照仅验证完整刷新，rgnix 另按自身锁契约验证过期请求合并。[NGINX 文档](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cache_lock)将 proxy_cache_lock 描述为新缓存元素的填充锁，不能把此处的额外合并断言直接当作两者共同契约。

## 固定填充工作量：系统调用

分别完成 100 个 1 KiB、100 个 1 MiB 的强制填充响应，校验 200/BYPASS 和完整正文。统计包含整个进程及线程、相同启动过程与四个预检请求；两版均保留默认响应缓冲。strace 时间不用于吞吐结论，errors 中的 EAGAIN 等也不是 HTTP 错误。

| 调用 | 基线 | 同一基线控制 | 最终版 |
|---|---:|---:|---:|
| 全部系统调用 | 28,764 | 29,181 | 27,039 |
| write | 9,696 | 9,714 | 8,705 |
| writev | 2,624 | 2,600 | 2,588 |
| read | 1,386 | 1,408 | 1,410 |

基线与同一基线控制的总调用数相差 1.45%；最终版总调用数观测减少 6.00%，write 调用减少 10.22%。这包括文件、事件通知等 write，不能全部解释成磁盘正文写入。结论限定于这个固定序列。

[填充请求记录](validation/cache-optimization-2026-10-26/fill-syscalls-run.json)、[基线](validation/cache-optimization-2026-10-26/fill-syscalls-baseline.txt)、[控制](validation/cache-optimization-2026-10-26/fill-syscalls-control.txt)、[最终版](validation/cache-optimization-2026-10-26/fill-syscalls-candidate.txt)。另外保留了包含三个 HIT/缓冲控制场景的 [500 请求混合序列](validation/cache-optimization-2026-10-26/mixed-syscalls-run.json)，其总调用数仅观测减少约 2.1%，不与上一轮的 94.7% 混为同一轮收益。

## 常规吞吐、CPU、P99 与内存

4 轮交错 baseline/control/candidate，奇偶轮反转顺序；5 个场景，每窗预热 2 秒、测量 5 秒，32 并发、2 个服务 worker。服务 vCPU 0/1，客户端 2/3，NGINX 上游 4/5。两版相同准入参数为 4096/4096/16384。共 **60 个测量窗口、12,155,420 个请求、0 错误**，所有完成响应执行长度及适用的 HIT/BYPASS 校验，回调计数与完成请求数一致。

**不能确认稳定吞吐、CPU/P99 改善或回归幅度。** 五个场景中四个未通过预设的中位吞吐 A/A ≤5% 门槛；1 MiB HIT 虽然中位数过关，逐轮 A/A 最大差异仍达 36.13%。所有场景的逐轮差异都明显超出 5%，相同基线也随时间漂移，不能只凭中位数做提升归因。

| 场景 | 基线 req/s | 控制 req/s | 最终版 req/s | P99 ms：前 → 后 | 中位 A/A 差异 | 最大逐轮 A/A 差异 |
|---|---:|---:|---:|---:|---:|---:|
| 1 KiB HIT | 177,843 | 152,161 | 171,987 | 0.426 → 0.494 | 14.44% | 34.02% |
| 1 MiB HIT | 7,937 | 8,190 | 8,345 | 4.981 → 4.574 | 3.19% | 36.13% |
| 1 MiB 缓冲压力控制 | 2,639 | 2,407 | 2,867 | 31.502 → 25.308 | 8.80% | 17.34% |
| 1 KiB 强制填充 | 20,922 | 19,445 | 23,040 | 3.789 → 3.857 | 7.06% | 32.77% |
| 1 MiB 强制填充 | 1,741 | 1,909 | 1,894 | 45.200 → 45.904 | 9.68% | 24.21% |

缓冲压力控制使用 `proxy_buffers 2 1k`，该路径本轮没有修改，不能把它的观测差异算成本轮算法收益。1 MiB 填充的每请求 CPU 中位数为 1110.61 → 1033.78 μs，峰值 PSS 中位数为 101.57 → 103.06 MiB（约 +1.49 MiB）；这些同样仅为观测。写缓冲层在 32 个同时填充时理论上最多额外占用 2 MiB，其他队列、当前帧与文件 I/O 内存另计。

[全部窗口](validation/cache-optimization-2026-10-26/benchmark.json)、[中位数/逐轮差异/系统调用分析](validation/cache-optimization-2026-10-26/analysis.json)、[运行时基准脚本](validation/cache-optimization-2026-10-26/cache_benchmark-at-run.py)、[运行时回归脚本](validation/cache-optimization-2026-10-26/cache_buffering-at-run.py)。

## 复现与范围

```sh
python3 scripts/cache_buffering.py /path/to/candidate --http3 --output results.json
python3 scripts/cache_benchmark.py --baseline /path/to/before --candidate /path/to/after \
  --work-dir /tmp/cache-fill-syscalls --cases fill-1k fill-1m --rounds 1 --concurrency 2 --syscalls
python3 scripts/cache_benchmark.py --baseline /path/to/before --candidate /path/to/after \
  --work-dir /tmp/cache-benchmark --rounds 4 --seconds 5 --concurrency 32
```

基准需要 Linux、NGINX、wrk、strace 与 vCPU 0..5，输出目录必须不存在。HTTP/3 依赖沿用 scripts/requirements-protocols.txt。本轮未执行冷页缓存、慢盘、大缓存区淘汰压力、amd64、Kubernetes 多副本或长时间混合负载；没有重新取得容量/P99 资格。支持边界见[代理缓存与缓冲](proxy-cache.md)，上一轮记录见[2026-10-25 优化](validation-cache-optimization-2026-10-25.md)。

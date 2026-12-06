# Hyper 单引擎优化验证（2026-10-26）

在上一轮移除 Pingora 后的未提交源码上优化。保留已有工作，未提交、推送或部署。运行代码仅修改 `src/runtime/http.rs`、`src/proxy/hyper/{mod,tls,responses}.rs`，并扩展既有控制器回归脚本；Cargo.toml、Cargo.lock 和全部 vendor 文件不变。[本轮差异](validation/hyper-optimization-2026-10-26/runtime.diff)以操作前源码为基准，[保留核对](validation/hyper-optimization-2026-10-26/preservation.json)覆盖原有 403 个源码、示例及脚本文件，无文件删除。

## 实现与回归

- **准入 TLS 上下文重复初始化**：原实现为每个连接重新构建 SslAcceptor/SSL_CTX。改为每个监听器持有一个基础上下文，每次连接仍创建独立 SSL 并安装当前已接受证书。禁用会话缓存和 TLS 1.3 tickets，避免共享上下文后旧身份通过恢复会话绕过热更新。扩展既有准入回归，分别以 TLS 1.2、TLS 1.3 的旧会话重连，验证不能恢复已撤销证书，且实际收到新证书。
- **控制端 TLS 保护复用**：复用业务 TLS 的握手及 I/O 封装，在每次异步 poll 前清理 OpenSSL 线程局部错误队列；避免管理/准入路径遗漏已有保护。握手的 5 秒期限和控制连接的 30 秒总期限不变。原有“其它任务留下密码学错误时，等待中的 TLS 连接继续工作”回归继续通过。
- **压缩空帧与收尾开销**：非终止空 DATA 不再触发编码器 flush，防止没有正文数据时制造额外压缩输出；`Body::is_end_stream()` 已确认结束时，在最后一帧中完成压缩尾部，不再额外 flush、输出收尾帧和轮询。未知长度流与 trailers 继续等待实际结束事件，不依据 Content-Length 猜测结束。

新增两个 gzip/Brotli 行为回归：已知终止正文的第一帧就是完整可解码表示；空 DATA 后等待真实数据时不输出压缩字节，随后仍完整保留正文及 trailers。**修改压缩逻辑前，两项均失败；修复后均通过。** [修复前记录](validation/hyper-optimization-2026-10-26/compression-before.txt)。

配置和边界同步至[单引擎说明](hyper-only.md)，不增加依赖或配置指令。

## OrbStack 验证

OrbStack Ubuntu 25.10 / Linux aarch64，Rust 1.97.1；构建采用 `--locked --features http3`。控制器和准入场景使用真实 socket 与本地 Kubernetes API fixture，不等同于完整 Kubernetes 多副本验收。

| 检查 | 结果 |
|---|---:|
| Rust 单元测试 | 55 通过，1 个原有微基准忽略 |
| debug Hyper / 扩展协议 | 84 / 76 通过 |
| debug 产品策略、认证、压缩 | 119 通过 |
| debug 控制器恢复与准入 | 62 通过 |
| debug 缓存 / 请求缓冲与重试 | 68 / 77 通过 |
| debug Gateway 期限 fixture | 164 通过 |
| 最终 release 准入/恢复、产品策略、协议、缓存 | 62 / 119 / 76 / 68 通过 |
| Clippy http3/all-targets，`-D warnings` | 通过 |
| 无默认特性编译、rustfmt、Python 编译、git diff --check | 通过（静态检查） |

原始结果：[单元](validation/hyper-optimization-2026-10-26/unit.txt)、[Clippy](validation/hyper-optimization-2026-10-26/clippy.txt)、[协议/产品](validation/hyper-optimization-2026-10-26/behavior.json)、[准入](validation/hyper-optimization-2026-10-26/ingress.json)、[缓存](validation/hyper-optimization-2026-10-26/cache.json)、[请求策略](validation/hyper-optimization-2026-10-26/requests.json)、[期限](validation/hyper-optimization-2026-10-26/deadlines.json)。h3 的九个既有依赖警告保留。

## 构建身份

- 操作前源码与上一轮冻结清单逐项一致；基线 release SHA-256：`553ca5ab2385b954cf79eb621aa8d04334b4a35fc23d0510a2e9e1090d27318b`。
- 最终 release SHA-256：`8a847577169142337e2e9267d5114917e8e3255763029bf566da510926419e27`。
- [369 个源码/示例文件清单](validation/hyper-optimization-2026-10-26/source-manifest.json)规范化 SHA-256：`8d9608a78731c9df4571dd617dd39e34efb261a8b7f49674cd158413ef8d805d`；包括四个保留但未参与构建的原有用户 vendor 文件。
- release 构建命令：`cargo build --release --locked --features http3 -j 2`。对照使用独立冻结二进制，测量开始前编译和其它本轮回归均已结束。

最终 release 检查及汇总见[结构化记录](validation/hyper-optimization-2026-10-26/summary.json)。

release 原始结果：[准入/恢复](validation/hyper-optimization-2026-10-26/ingress-release.json)、[产品](validation/hyper-optimization-2026-10-26/product-release.json)、[协议](validation/hyper-optimization-2026-10-26/protocols-release.json)、[缓存](validation/hyper-optimization-2026-10-26/cache-release.json)。

## 固定握手负载：CPU 改善尚未确认

使用固定 RSA 证书/私钥、TLS 1.2 完整握手，每次连接完成一次 AdmissionReview DELETE，校验服务端证书、HTTP 200、UID、allowed 及未复用会话。每窗预热 100 次、测量 4,000 次，3 轮交错 baseline/control/candidate，偶数轮反转顺序；baseline 与 control 是同一冻结二进制。服务线程绑定 vCPU 0/1，客户端主线程绑定 2/3。CPU 取服务进程全部线程的 `/proc/PID/stat` user+system ticks，包含控制器后台工作。

**9 个测量窗、36,000 个请求、0 错误**；另有 900 次预热。脚本冒烟场景（100 次预热、10 次测量）不纳入统计。事先保存的门槛要求中位 A/A 和每轮 A/A CPU 相对差异均 ≤5%，本次未通过。因此不能确认稳定 CPU 改善或回归，更不能推导业务代理吞吐、P99 或容量收益。

| 轮次 | 基线 CPU μs/请求 | 同基线控制 | 最终版 | A/A 差异 |
|---|---:|---:|---:|---:|
| 1 | 805.0 | 565.0 | 617.5 | 29.81% |
| 2 | 615.0 | 655.0 | 635.0 | 6.50% |
| 3 | 615.0 | 827.5 | 652.5 | 34.55% |
| 中位数 | 615.0 | 655.0 | 635.0 | 6.50% |

最终版中位 CPU 比基线观察高 3.25%，比控制观察低 3.05%；两者均落在本次不稳定控制范围内，不作为性能归因。能确定的改动限于取消逐连接构建基础 TLS 上下文、避免空帧压缩输出、合并已知末帧收尾，以及保留热更新与错误隔离语义。

[预设方案](validation/hyper-optimization-2026-10-26/benchmark-plan.json)、[全部窗口](validation/hyper-optimization-2026-10-26/benchmark.json)、[校准分析](validation/hyper-optimization-2026-10-26/benchmark-analysis.json)、[运行时 fixture](validation/hyper-optimization-2026-10-26/admission-benchmark.py)、[驱动](validation/hyper-optimization-2026-10-26/run-benchmark.py)。脚本复用既有控制器 fixture；证书由 `scripts/integration.py` 的 `certificate()` 生成，整组保持同一密钥。驱动中的本地路径需按复现目录调整，协议依赖沿用 `scripts/requirements-protocols.txt`。

未执行新的生产容量/P99、长时间混合负载、完整 Kubernetes 多副本或 amd64 验收。当前结果不替代这些资格。

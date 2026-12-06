# Hyper 单引擎验证（2026-10-26）

按本轮要求移除 Pingora，只保留 Hyper。保留之前尚未提交的缓存、请求体缓冲、安全重试和其他工作；未提交、推送或部署。

## 改动

- Hyper 及其基础依赖改为必选，移除 `hyper-experimental` 特性、Pingora 依赖与 patch，重新生成 Cargo.lock。`--no-default-features` 仍构建 Hyper。保留 `--engine hyper` 兼容参数；移除旧实验引擎开关。
- 移除旧代理回调、Pingora 进程宿主适配、147 个受版本控制的 Pingora vendor 文件和旧最小代理示例。四个原有未跟踪 vendor 文件原地保留，不再参与构建；非 Pingora vendor 代码未变。完整操作前备份位于 `.local/hyper-only-20261026/before.tar`，逐项差异见[保留核对](validation/hyper-only-2026-10-26/preservation.json)。
- 后台任务改用本地 Tokio 服务接口，保留原生 worker、指标分片、信号、快照和有界排空。为监控兼容保留原有后台服务指标/线程名称。
- 管理 API 与准入 Webhook 改用 Hyper HTTP/1，保留认证、审计、JSON 大小和总期限、AdmissionReview 契约。准入 TLS 由 OpenSSL 安装当前已接受证书；非法轮换保留上一有效版本。管理监听遇到 accept 错误会退避，避免描述符耗尽时忙循环。
- 原生 `http::request::Parts` / `response::Parts` 替代 Pingora 首部类型；代理错误改用 `rgnix::error`，保留原有错误分类、期限与指标行为。gzip/Brotli 直接使用已锁定版本的 flate2/brotli 编码器，保留完整流结束、Vary、ETag 和 framing 语义。
- 更新 README、中英文能力说明、迁移/部署/指标文档、Helm、构建与发布工作流和测试/剖析脚本。旧验证报告中的 Pingora 比较保留为历史证据。

配置迁移详见[单引擎迁移](hyper-only.md)。[本轮运行源码差异](validation/hyper-only-2026-10-26/runtime.diff)以操作前已包含用户未提交改动的源码为基准，不以 Git HEAD 为基准。

## OrbStack 结果

环境为 OrbStack Ubuntu 25.10、Linux aarch64、Rust 1.97.1。运行检查通过真实本机 Linux socket；控制器恢复使用本地 Kubernetes API fixture，不是完整集群验收。

| 检查 | 结果 |
|---|---:|
| Rust 单元测试，http3 | 53 通过，1 个原有微基准忽略 |
| debug Hyper 集成/生命周期 | 84 通过 |
| debug 扩展协议，含 HTTP/3 | 76 通过 |
| debug 产品策略/认证/压缩 | 119 通过 |
| debug 控制器恢复/准入 | 60 通过 |
| debug 综合集成 | 106 通过 |
| debug Gateway 期限 fixture | 164 通过 |
| debug 请求体缓冲/重试，含 HTTP/3 | 77 通过 |
| debug 缓存/响应缓冲，含 HTTP/3 | 68 通过 |
| debug 日志轮转 | 20 通过 |
| debug 迁移 | 12 通过 |
| OTLP HTTP/TLS、排空与退出刷新 | 通过 |
| Clippy http3/all-targets，`-D warnings` | 通过 |
| 无默认特性检查 | 通过 |
| `--no-default-features` 实际二进制综合集成 | 106 通过 |
| 最终 release Hyper / 扩展协议 / 产品策略 | 84 / 76 / 119 通过 |
| 最终 release 请求缓冲与重试 / 缓存 | 77 / 68 通过 |
| 最终 release 准入与控制器恢复 | 60 通过 |
| 最终源码重建的 Gateway 期限 fixture | 164 通过 |
| Helm lint/渲染、Python 编译、shell 语法、rustfmt、git diff --check | 通过（静态检查） |

新增一个单元场景以多次小帧写入和最终空 flush 验证 gzip/Brotli 均能完整解码，同时保护首部转换。控制器恢复专项增加三个准入检查：初始证书、有效轮换后非法替换保留上一版本，以及 TLS 上的 AdmissionReview UID/DELETE 接受语义。管理 API 的慢速正文总期限、超限/非法 JSON、权限和审计继续由现有产品检查保护。原有 Date 自动更新时间和显式 Date 保留继续在 Hyper 集成中验证。

专项数量与旧报告不同：缓存专项移除了旧引擎拒绝断言（69 → 68），综合集成将三项旧引擎切换检查改为两项 Hyper 启动/配置契约检查（107 → 106），没有降低正文、连接和策略断言。

## 构建与原始证据

最终 release 构建使用 `cargo build --release --locked --features http3 -j 2`。最终产物身份及 release 运行结果记录在[结构化汇总](validation/hyper-only-2026-10-26/summary.json)。[369 个源码/示例文件清单](validation/hyper-only-2026-10-26/source-manifest.json)包含四个未参与编译的原有用户文件，规范化 SHA-256 为 `98e9c7a540d1b245f3c98ff57f88cb9ce2d2f09feda294c0552502fc4eeb72fb`。

最终 release SHA-256：`553ca5ab2385b954cf79eb621aa8d04334b4a35fc23d0510a2e9e1090d27318b`。无默认特性实际二进制 SHA-256：`e83204ecf23eb3c72fe6e745f43804257f5651b473dcd643536ae74f38ee341c`。二进制分别完成运行检查，未将无默认特性的编译通过当成运行通过。

最终产物记录：[Hyper](validation/hyper-only-2026-10-26/hyper-release.json)、[协议](validation/hyper-only-2026-10-26/protocols-release.json)、[产品](validation/hyper-only-2026-10-26/product-release.json)、[请求](validation/hyper-only-2026-10-26/requests-release.json)、[缓存](validation/hyper-only-2026-10-26/cache-release.json)、[准入/恢复](validation/hyper-only-2026-10-26/ingress-release.json)、[期限](validation/hyper-only-2026-10-26/deadlines-final.json)、[无默认特性综合](validation/hyper-only-2026-10-26/no-default-integration.json)。

原始记录：[单元](validation/hyper-only-2026-10-26/unit.txt)、[Clippy](validation/hyper-only-2026-10-26/clippy.txt)、[依赖树](validation/hyper-only-2026-10-26/dependency-tree.txt)、[协议/产品](validation/hyper-only-2026-10-26/behavior.json)、[准入/恢复](validation/hyper-only-2026-10-26/ingress.json)、[综合](validation/hyper-only-2026-10-26/integration.json)、[期限](validation/hyper-only-2026-10-26/deadlines.json)、[请求策略](validation/hyper-only-2026-10-26/requests.json)、[缓存](validation/hyper-only-2026-10-26/cache.json)。保留 h3 依赖九个既有警告；业务源码通过严格 Clippy。

本轮未重新执行 Kubernetes 多副本、长时间负载、容量/P99、amd64 或真实慢盘验收，不据此声称性能提升或生产资格。

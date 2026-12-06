# 代理缓存与响应缓冲验证（2026-10-25）

本轮在当前未提交源码中实现 Hyper 的 NGINX 风格代理响应缓存与缓冲。原有四个 vendor 未跟踪文件保留，未提交、推送或发布发行包。配置、继承、支持范围和示例见[缓存与缓冲](proxy-cache.md)与[可运行配置](../examples/cache.conf)。

## 环境与产物

- OrbStack Ubuntu Linux 原生 aarch64，内核 `7.2.9-orbstack-00391-g2b298d05fbd4`。
- Rust 1.97.1，`cargo build --locked --features http3`，dev profile，系统分配器。
- 对照程序为同一 OrbStack Linux 环境的 NGINX 1.28.0（Ubuntu）。
- 工作区基准提交：`1d359b64159bef60912ba633771d3025ac8900d0`，分支 `experiment/replace-pingora`，附带本轮未提交改动。
- 最终 rgnix SHA-256：`036b46c16f8657c842b1a8739cc84ae1cdbff379a9a570d55d7eb05f8e348b20`。
- Gateway 期限 fixture SHA-256：`e9ebb005990e13a4a8b0363a07cae30fc172f866f41a98599dbb623f966cfcf7`。
- 509 个工作区源码/构建输入文件的[清单](validation/cache-buffering-2026-10-25/source-manifest.json)，规范化清单 SHA-256：`f43168a7ba95fb3ab83c55c33ff0f4e12f5951d969cc07b08cdf121a05f1a8c5`。

## 已执行结果

| 验证 | 结果 | 证据 |
|---|---:|---|
| Rust 单元测试，包含 7 个新增缓存/缓冲回归场景 | 45 通过，1 个原有路由微基准忽略 | `cargo test --locked --features http3 --lib` |
| 新缓存/缓冲专项 | 52 通过，其中 50 个运行检查、2 个配置检查 | [rgnix 原始结果](validation/cache-buffering-2026-10-25/rgnix.json) |
| NGINX 共同功能对照 | 43 通过 | [NGINX 原始结果](validation/cache-buffering-2026-10-25/nginx.json) |
| 现有 Hyper HTTP/1 与宿主生命周期 | 84 通过 | [行为结果](validation/cache-buffering-2026-10-25/behavior.json) |
| 现有产品策略、认证、压缩、治理及诊断 | 119 通过 | 同上 |
| 配置迁移，增加缓存/临时目录的迁移验证 | 11 通过 | 同上 |
| 现有扩展协议与 HTTP/3 | 76 通过 | [协议结果](validation/cache-buffering-2026-10-25/protocols.json) |
| 现有 HTTP/1/2/3 响应交付总期限 | 164 通过 | [期限与测量结果](validation/cache-buffering-2026-10-25/deadlines.json) |
| Clippy，http3、all-targets、`-D warnings` | 通过 | [汇总](validation/cache-buffering-2026-10-25/summary.json) |
| 不包含 Hyper 的 Pingora-only 编译 | 通过 | 同上 |
| rustfmt 与 git diff --check | 通过 | 同上 |

Clippy/构建仍显示 vendor/h3 的 9 个既有依赖警告；Pingora-only 编译显示 telemetry/traffic.rs 的一个既有 unused import 警告。本轮没有修改这些无关代码。忽略的单元测试为需要独立空闲 CPU 的 release 路由微基准。

新增 7 个 Rust 测试分别保护完整/Vary/重启与不完整发布、共享磁盘预算及取消、私人响应与源站有效期、活跃读者固定文件、临时文件上限与取消、最终 Content-Length 数据帧之前提交缓存，以及上游等待中的绝对期限。

网络专项覆盖 MISS/HIT、跨 HTTP/1/2 复用、HTTP/3 命中及带 body 的 GET、查询隔离、Vary、HEAD、空响应、认证/Cookie/Range/条件请求旁路、no-cache/private/Set-Cookie、回源锁及等待超时、过期替换、状态/传输错误的 STALE、失败与命中的指标语义、截断响应、8 MiB 慢客户端下载、开关及临时文件上限、X-Accel-Buffering、重启恢复与相对目录在热更新后的稳定性。

NGINX 与 rgnix 使用同一个专项脚本、独立配置与真实上游。NGINX 对照额外显式声明敏感请求的 bypass/no_cache，以对应 rgnix 的保守旁路规则；对照未覆盖 HTTP/3。rgnix 的配置拒绝、额外旁路、指标与 HTTP/3 检查单独执行，不能将两组数量解读为功能覆盖百分比。

## 限制

本轮是有明确边界的 Hyper 功能实现。请求体磁盘缓冲、后台刷新、304 重新验证、purge、NGINX 缓存文件格式和 Kubernetes 缓存策略均未实现。活跃缓存读者会阻止对应文件被淘汰，并暂缓该版本的替换；容量不足时放弃填充，继续转发响应。

未重新验证 release 性能、吞吐/P99、24 小时长测、多 Pod 缓存、原生 amd64 或物理网络故障。新增默认响应缓冲会影响执行路径，之前的容量/P99 和产品评分不能作为本轮性能提升的证据。工作区已加入 CI 回归步骤，远端 CI 尚未执行。

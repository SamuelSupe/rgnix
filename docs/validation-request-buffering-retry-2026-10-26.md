# 请求体缓冲与安全重试验证（2026-10-26）

在此前缓存与缓冲优化的未提交源码上实现请求体缓冲和安全上游切换。未提交、推送或覆盖已有工作；[本轮运行代码差异](validation/request-buffering-retry-2026-10-26/runtime.diff)相对于冻结的上一轮源码。[文件核对](validation/request-buffering-retry-2026-10-26/preservation.json)确认原有 542 个源码、示例及脚本文件未删除，345 个 vendor 文件（包括四个原有未跟踪文件）逐字节不变。已有缓存实现、响应缓冲与缓存专项脚本未修改。

## 实现与保护边界

- Hyper 的 NGINX 文件模式默认完整缓冲请求体；16 KiB 以内放内存，超过阈值使用匿名临时文件，接收完成后才选择业务上游。支持 `proxy_request_buffering`、`client_body_buffer_size`、`client_body_temp_path` 及 H/S/L 继承。保留大小限制、客户端空闲超时、trailers、100 Continue 和 RGL 预读字节，客户端流量只计一次。
- 支持 `proxy_next_upstream`、`proxy_next_upstream_tries`、`proxy_next_upstream_timeout`。仅尝试同一后端组内未尝试且健康的地址；先释放旧并发许可。POST/PATCH/LOCK 和未知方法在可能发送后默认不重试，显式 `non_idempotent` 才允许。关闭缓冲后已消费正文、已接受最终响应或已转发非 100 提示时停止切换。
- 重试窗口采用 NGINX 的“能否开始下一次尝试”语义；Gateway request/backendRequest 的绝对期限覆盖全部尝试，不按重试续期。修复期限耗尽后 STALE 缓存回退绕过期限的问题，专项实际收到 504。
- 配置的 500/502/503/504/429 计入端点失败，403/404 不驱逐端点。逻辑请求、认证、请求插件只执行一次，响应钩子处理最终响应；失败尝试保留健康与耗时记录。
- 慢速分块上传回归发现重放包装层误用零时长计时器；已修复为原始上传流单独负责计时和计费，并增加延迟分块单元回归。内存及磁盘并行重放测试同时保护字节、trailers、RGL 前缀预读和一次计费。

完整配置、默认值及差异见[请求策略文档](proxy-request.md)。Ingress/Gateway 资源生成的路由保持原有流式及不自动重试默认值，尚未新增注解/策略字段；gRPC 双向流、WebSocket 和 CONNECT 保留流式处理。Pingora 拒绝这些显式新指令。

## 环境与构建身份

- OrbStack Ubuntu 25.10，Linux aarch64，内核 `7.2.12-orbstack-00394-gbecdd6130068`，Rust 1.97.1。
- release 构建：`cargo build --release --locked --features http3 -j 2`，未修改依赖或 Cargo.lock。
- 上一轮冻结 release SHA-256：`50b2dc502fa31d45d7a84696e7913d4c307605fee6ae6fc98bf9c9ae34792aba`。
- 最终 release SHA-256：`256fd4f8d1738c470f8078f52f02d7e815b11fdf7be4061aebd113c87dc30d65`。
- [514 个构建源码/示例文件清单](validation/request-buffering-retry-2026-10-26/source-manifest.json)与最终工作区逐项一致；按排序键、紧凑 JSON 规范化的 SHA-256 为 `55c065a989f405e9210099f6173698036de1d16c5364c6dbf4506cf1243187d2`。
- [结构化汇总](validation/request-buffering-retry-2026-10-26/summary.json)。

## OrbStack 结果

| 检查 | 结果 |
|---|---:|
| Rust 单元测试，http3 | 52 通过，1 个原有微基准忽略 |
| release 请求体缓冲/重试专项，含 HTTP/3、Gateway fixture | 77 通过 |
| NGINX 1.28.0 共同契约对照 | 57 通过 |
| release 缓存/响应缓冲专项，含 HTTP/3 | 69 通过 |
| 同源码 debug 缓存专项 | 69 通过 |
| release 扩展协议，含 HTTP/3 | 76 通过 |
| 同源码 debug Hyper/生命周期 | 84 通过 |
| 同源码 debug 产品策略/认证/压缩 | 119 通过 |
| 同源码 debug Gateway 期限 fixture | 164 通过 |
| release 综合集成 | 107 通过 |
| 同源码 debug 迁移 | 12 通过 |
| Clippy http3/all-targets，`-D warnings` | 通过 |
| Pingora-only 编译 | 通过 |
| 两份示例配置的 Hyper check | 通过 |
| rustfmt、Python 编译、git diff --check | 通过（静态检查） |

请求专项覆盖：默认连接错误切换、响应首部错误、读超时、所有支持状态码、off/次数/时间窗、非幂等保护和显式重放、流式发送前后边界、截断成功响应不重试、103 停止切换、超过内存阈值落盘、上传完成前不接触上游、取消与完整上传后客户端 reset 释放匿名文件、HTTP/1/2/3 字节完整性、H2 上游切换、客户端配额一次计费、后端并发上限为 1、重试端点健康及单端点快速路径健康计数。

旧综合测试明确关闭 `/balanced` 的重试，继续独立检查被动驱逐；新专项检查重试与驱逐组合。chunked 请求允许缓冲后生成准确的 Content-Length，同时继续禁止含糊的 CL/TE 同时向上游转发，并验证连接复用与下一请求边界。流式早拒绝和慢速分块专用路由显式关闭请求缓冲，保留原有断言。

原始结果：[请求专项](validation/request-buffering-retry-2026-10-26/requests.json)、[NGINX](validation/request-buffering-retry-2026-10-26/nginx-reference.json)、[缓存](validation/request-buffering-retry-2026-10-26/cache.json)、[协议/产品/迁移](validation/request-buffering-retry-2026-10-26/behavior.json)、[期限](validation/request-buffering-retry-2026-10-26/deadlines.json)、[综合](validation/request-buffering-retry-2026-10-26/integration.json)、[单元](validation/request-buffering-retry-2026-10-26/unit.txt)、[Clippy](validation/request-buffering-retry-2026-10-26/clippy.txt)、[Pingora 编译](validation/request-buffering-retry-2026-10-26/no-default.txt)。h3 依赖仍有九个既有警告，Pingora-only 仍有一个既有 unused import 警告。

## 单独记录的既有问题

额外运行 Pingora 兼容集成时发现脚本 `--pingora` 之前没有显式选择引擎，在 Hyper 为默认引擎的构建中实际上运行了 Hyper。已修正测试命令为 `--engine pingora`。修正后，新版在 `configured Date is preserved` 断言失败；相同脚本在上述冻结的旧 release 上也在相同断言失败。因此 **Pingora 完整集成未通过**，不能把其编译通过写成运行通过；本轮未扩大范围修改 Pingora 的 Date 行为。保留[新版记录](validation/request-buffering-retry-2026-10-26/pingora.txt)与[旧版复现](validation/request-buffering-retry-2026-10-26/pingora-baseline.txt)。

NGINX 对照只执行共同契约。NGINX 1.28.0 的请求体空闲超时可能直接关闭连接，rgnix 返回 408；trailers、未知方法、103、资源指标及 Gateway 期限另作 rgnix 检查。NGINX 不提供该版本的 HTTP/2 代理上游，因此此场景仅检查 rgnix。

## 复现与未验证范围

```sh
cargo test --locked --features http3 --lib
cargo build --locked --features http3 --example gateway_deadlines
cargo build --release --locked --features http3
python3 scripts/request_buffering.py target/release/rgnix --http3 \
  --fixture target/debug/examples/gateway_deadlines --output requests.json
python3 scripts/request_buffering.py /usr/sbin/nginx --nginx --output nginx.json
```

沿用 `scripts/requirements-protocols.txt` 的协议依赖。运行时脚本保存在同目录 `*-at-run.py`；CI 已加入请求专项。语义参考 [NGINX 请求缓冲](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_request_buffering)与[失败切换](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_next_upstream)。

未对这一新默认行为重新执行容量/P99、长时间混合负载、Kubernetes 多副本、amd64 或磁盘写满故障注入。请求文件没有独立磁盘配额，需结合 `client_max_body_size` 和并发预算规划容量。旧版性能与容量结果不能作为这一版的新资格证明。

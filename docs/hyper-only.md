# Hyper 单引擎迁移

从 v0.6.0 起，rgnix 移除了 Pingora 引擎、代理回调、进程宿主适配及所有 Pingora Cargo 依赖。业务 HTTP、管理 API 和准入 Webhook 均使用 Hyper；后台任务与信号排空使用原生 Tokio。已发布的旧版本产物不受源码变更影响。

## 配置迁移

- 普通构建和 `cargo build --no-default-features` 均包含 Hyper，不再需要 `hyper-experimental` Cargo 特性。HTTP/3 使用 `--features http3`，Linux GNU 的 jemalloc 继续单独选择。
- 无需指定引擎；保留 `--engine hyper` / `RGNIX_ENGINE=hyper` 兼容现有部署。其他引擎值会在 CLI 解析时拒绝，不会静默切换。
- 删除旧 `--experimental-hyper` 参数；移除旧 `RGNIX_EXPERIMENTAL_HYPER` 环境变量，该变量不再参与运行方式选择。
- Helm 的 `engine` 可省略或设为 `hyper`。把连接限额、握手限额和 `http3` 移到 `hyper.*`，删除 `experimentalHyper`，并检查合并后的 values。遗留字段会覆盖同名的 `hyper.*` 字段，`experimentalHyper.enabled=false` 会使 Chart 渲染失败。Chart 应配合同版本镜像使用。

```sh
cargo build --release --locked --features http3
./target/release/rgnix check -c examples/request-buffering.conf
./target/release/rgnix serve -c examples/request-buffering.conf
```

## 保留的行为

原有路由、RGL、TLS/mTLS、HTTP/2/3、WebSocket、CONNECT、压缩、租户预算、缓存、请求体缓冲与安全重试继续使用同一 Hyper 请求策略。文件模式和资源生成模式的缓冲/重试默认值继续不同，见[请求策略](proxy-request.md)。

管理及准入接口使用 HTTP/1，响应后关闭连接，不占业务连接预算；各自限制 128 个在途连接，TLS 握手及首部读取各限制 5 秒，完整控制连接限制 30 秒。JSON 正文继续限制为 1 MiB、5 秒总期限。准入证书在每次新连接中安装最新已接受版本，非法轮换保留上一有效证书。

准入监听器复用基础 OpenSSL 上下文，每次连接创建独立 SSL 对象并安装当前证书；关闭会话缓存及 TLS 1.3 tickets，防止复用上下文后通过旧会话恢复已撤销身份。控制端 TLS 复用业务端的错误队列隔离，在每次异步握手和 I/O poll 前清理线程局部密码学错误。

gzip 和 Brotli 直接使用 flate2 与 brotli 的流式编码器；完整流结束、Content-Length 调整、Vary 合并和 ETag 弱化均有回归保护。请求错误分类与指标保留，后台服务的指标/线程名称保留原有前缀以避免监控标签改变。

压缩不为非终止的空 DATA 帧生成额外输出；正文已经确认结束时，将压缩尾部合并到最后一次编码，不再额外 flush 和轮询收尾。未知长度流及 trailers 仍按实际结束事件完成。

历史验证报告中对 Pingora 的描述和旧版对照命令继续保留为历史证据，不代表当前源码支持双引擎。本次验证见[Hyper 单引擎验证](archive/validations/validation-hyper-only-2026-10-26.md)。

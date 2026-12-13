# rgnix

Rust HTTP 服务、反向代理和 Kubernetes Ingress/Gateway API 控制器。支持一组 [NGINX 风格指令](compatibility.md)，可独立运行，也可在 Kubernetes 中管理路由。路由插件可以使用 RGL 或 Rust Wasm SDK。

**v1.0.4** 修复了限流容量耗尽时的请求卡顿，并按上游 Host 区分默认缓存。升级前请检查仅设置了压缩等级的配置，启用压缩需要显式设置 `gzip on;` 或 `brotli on;`。[v1.0.4 版本说明](releases/v1.0.4.md) · [安装与校验](install-binary.md) · [升级至 1.0](upgrade-1.0.md) · [English guide](en/index.md)

## 开始使用

<div class="grid cards" markdown>

- **验证并运行**

    下载 Linux amd64 或 arm64 二进制，校验 SHA-256 后运行 `rgnix check`。

    [安装 Linux 二进制](install-binary.md)

- **部署到 Kubernetes**

    为现有 Ingress 部署控制器，或为指定 Gateway 部署数据面。

    [部署与运维](deployment.md) · [Gateway API 支持范围](gateway-conformance.md)

- **编写路由策略**

    使用 RGL 按请求头或请求体前缀分流。转发时保留完整请求体。

    [RGL 语言参考](rgl.md) · [请求体检查](request-body.md)

- **迁移与升级**

    评估现有 NGINX 指令，验证代表性请求，并核对升级后的限流范围。

    [迁移指南（英文）](migration.md) · [升级至 1.0 指南](upgrade-1.0.md) · [NGINX 兼容矩阵](compatibility.md)

</div>

## 验收与故障定位

- [副本发布状态](publication.md)说明如何用 `rgnix wait` 验证配置收敛。
- [Prometheus 指标](metrics.md)和 [OTLP 导出](otlp.md)覆盖请求、资源及配置发布。
- [v1.0.0 发行验证](https://github.com/SamuelSupe/rgnix/actions/runs/48023519503)记录双架构二进制、安全扫描、MSRV 与多节点 Kubernetes Gateway 行为门禁。[生产验收](production-readiness.md)说明如何验证目标环境的容量、稳定性和故障恢复。

# rgnix

Rust HTTP 服务、反向代理和 Kubernetes Ingress/Gateway API 控制器。使用 NGINX 风格配置和 RGL 编译式路由，在独立服务或 Kubernetes 中部署。

**当前版本 v0.6.0 Preview** 默认使用 Hyper 和 OpenSSL，另有 Pingora 可供回退。路由和命名空间的请求速率按进程计数。[版本说明](releases/v0.6.0.md) · [English guide](en/index.md)

## 开始使用

<div class="grid cards" markdown>

- **验证并运行**

    下载 Linux amd64 或 arm64 二进制，校验 SHA-256 后运行 `rgnix check`。

    [安装 Linux 二进制](install-binary.md)

- **部署到 Kubernetes**

    选择标准 Ingress 或 Gateway API，核对版本兼容性和副本发布状态。

    [部署与运维](deployment.md) · [Gateway API](gateway-api.md)

- **编写路由策略**

    使用 RGL 按请求头或请求体前缀分流，并保留原始请求体的完整转发。

    [RGL 语言参考](rgl.md) · [请求体检查](request-body.md)

- **迁移与升级**

    先评估 NGINX 指令，再验证代表性的请求。升级时确认引擎和限流范围。

    [迁移指南](migration.md) · [NGINX 兼容矩阵](compatibility.md)

</div>

## 验收与故障定位

- [副本发布状态](publication.md)说明如何用 `rgnix wait` 验证配置收敛。
- [Prometheus 指标](metrics.md)和 [OTLP 导出](otlp.md)覆盖请求、资源及配置发布。
- [v0.6.0 验证范围](validation-release-0.6.0.md)记录故障注入结果。[生产验收](production-readiness.md)列出真实部署前的检查范围。

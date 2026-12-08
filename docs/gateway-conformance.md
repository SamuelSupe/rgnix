# Gateway API 支持矩阵 { #gateway-api-conformance-matrix-v161-target }

rgnix v0.7.0 预览版使用 Gateway API v1.6.1 的标准 CRD。下表记录实现范围。发行工作流运行仓库自带的 Kubernetes 行为测试，上游 Gateway API conformance 认证仍待完成。

## 已实现的能力 { #core-extended-feature-status }

| 能力 | 范围与限制 |
| --- | --- |
| `GatewayClass` 与 `Gateway` | 使用 `rgnix.io/gateway-controller`，每个 Deployment 绑定一个预置 Gateway。支持 HTTP 和终止 TLS 的 HTTPS，监听端口须与部署配置匹配。`parametersRef` 不受支持。 |
| `HTTPRoute` | 支持域名交集、方法、请求头、查询参数与路径匹配。路径优先级依次为精确、最长段前缀和正则。 |
| `GRPCRoute` | 支持精确或正则服务名、方法名及请求头匹配，支持 HTTP/2、h2c、双向流及 trailers。 |
| 正则匹配 | 使用 Rust `regex`，单条模式为 1–512 字节，有编译和缓存大小上限。 |
| `ReferenceGrant` | 授权跨命名空间引用 Service 或 TLS Secret。授权变更与撤销会重新评估现有路由。 |
| `BackendTLSPolicy` | 验证上游主机名，支持同命名空间 CA ConfigMap/Secret、系统信任库及按 TLS 策略隔离连接池。 |
| HTTP 过滤器 | 支持请求和响应头修改、重定向、URL 重写和每条规则一个镜像。镜像正文上限 64 KiB，发送期限 500 ms。 |
| 超时与重试 | `HTTPRoute` 支持 `request` 与 `backendRequest` 总期限。默认不重试，可显式配置 `retry.codes`、`attempts` 及 `backoff`。重试受请求可重放性、后端范围与期限约束。 |
| `RoutePolicy` | rgnix 扩展 CRD 在同一命名空间为单个 HTTPRoute 或 GRPCRoute 附加策略。旧策略优先，检查 `status.ancestors` 获取结果。 |

当前范围之外的能力包括自动置备 Gateway 基础设施、任意监听端口、`ListenerSet`、`TCPRoute`、`TLSRoute`、`UDPRoute`、前端 TLS 客户端证书校验、`ExtensionRef`、后端级过滤器、标准会话持久性字段，以及同一规则中的多个 `RequestMirror` 过滤器。部署、超时和授权细节见 [Gateway API 部署指南（英文）](gateway-api.md)。

## 验证行为 { #running-the-behavioral-gateway-harness }

[发行工作流](https://github.com/SamuelSupe/rgnix/actions/runs/47884499175)在 kind 多节点集群运行了 v0.7.0 的 Gateway 行为门禁。复现所需的镜像、命名空间和检查项见[生产验收](production-readiness.md)。上游测试及认证范围见 [Gateway API v1.6.1 conformance](https://github.com/kubernetes-sigs/gateway-api/tree/v1.6.1/conformance)。

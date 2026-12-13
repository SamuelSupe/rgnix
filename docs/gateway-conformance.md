# Gateway API 支持矩阵 { #gateway-api-conformance-matrix-v161-target }

rgnix 使用 Gateway API v1.6.1 的标准 CRD。下表记录实现范围、行为门禁以及上游 Gateway API v1.6.1 Conformance Suite 接入方式。

## 已实现的能力 { #core-extended-feature-status }

| 能力 | 范围与限制 |
| --- | --- |
| `GatewayClass` 与 `Gateway` | 使用 `rgnix.io/gateway-controller`，每个 Deployment 绑定一个预置 Gateway。支持 HTTP 和终止 TLS 的 HTTPS，监听端口须与部署配置匹配。Gateway 至少需要一个可接受的监听器。监听器的 `supportedKinds` 仅报告实际支持且允许的路由类型，未知类型报告 `ResolvedRefs=False` / `InvalidRouteKinds`。`parametersRef` 不受支持。 |
| `HTTPRoute` | 支持域名交集、方法、请求头、查询参数与路径匹配。路径优先级依次为精确、最长段前缀和正则。 |
| `GRPCRoute` | 支持精确或正则服务名、方法名及请求头匹配，支持 HTTP/2、h2c、双向流及 trailers。 |
| 正则匹配 | 使用 Rust `regex`，单条模式为 1–512 字节，有编译和缓存大小上限。 |
| `ReferenceGrant` | 授权跨命名空间引用 Service 或 TLS Secret。授权变更与撤销会重新评估现有路由。 |
| `BackendTLSPolicy` | 验证上游主机名，支持同命名空间 CA ConfigMap/Secret、系统信任库、上游 PQC 策略及按 TLS 策略隔离连接池。 |
| HTTP 过滤器 | 支持请求和响应头修改、重定向、URL 重写和每条规则一个镜像。镜像正文上限 64 KiB，发送期限 500 ms。 |
| 超时与重试 | `HTTPRoute` 支持 `request` 与 `backendRequest` 总期限。默认不重试。原生 `retry.codes`、`attempts` 和 `backoff` 需要包含 `rules[].retry` 的 CRD，v1.6.1 标准 CRD 不含此字段。重试受请求可重放性、后端范围与期限约束。 |
| `RoutePolicy` | rgnix 扩展 CRD（`rgnix.io/v1beta1`，兼容双服务已弃用的 `v1alpha1`）在同一命名空间为单个 HTTPRoute 或 GRPCRoute 附加策略。旧策略优先，检查 `status.ancestors` 获取结果。 |

HTTPS 监听器指定域名时，引用的证书须覆盖该域名。监听器无法加载证书时，仍会报告已获准绑定的路由数量和路由引用的解析状态，监听器保持 `Programmed=False`。

`parentRef.port` 可选择已配置的 HTTP 或 HTTPS 端口。上游 `HTTPRouteListenerPortMatching` 用例要求同一 Gateway 同时绑定多个 HTTP 端口，超出当前部署模型。

当前范围之外的能力包括自动置备 Gateway 基础设施、任意监听端口、`ListenerSet`、`TCPRoute`、`TLSRoute`、`UDPRoute`、前端 TLS 客户端证书校验、`ExtensionRef`、后端级过滤器、标准会话持久性字段，以及同一规则中的多个 `RequestMirror` 过滤器。部署、超时和授权细节见 [Gateway API 部署指南（英文）](gateway-api.md)。

## 验证行为与上游 Conformance Suite { #running-the-behavioral-gateway-harness }

1. **仓库内多节点行为门禁**：[v1.0.0 发行工作流](https://github.com/SamuelSupe/rgnix/actions/runs/48023519503)在 kind 多节点集群运行 Gateway 行为门禁（`scripts/gateway_e2e.py`）。复现所需的镜像、命名空间和检查项见[生产验收](production-readiness.md)。
2. **上游 Gateway API v1.6.1 Conformance Suite 集成**：仓库内置了锁定到 `sigs.k8s.io/gateway-api/conformance v1.6.1` 的 Go 测试套件（[`tests/gateway-conformance/`](../tests/gateway-conformance/conformance_test.go)）及包装脚本（[`scripts/gateway_conformance.py`](../scripts/gateway_conformance.py)），支持 `GATEWAY-HTTP` 与 `GATEWAY-GRPC` Profile 并输出标准 YAML `ConformanceReport`：

```sh
# 离线校验 Conformance Profile 与特性清单（无需 Kubernetes 集群）
python3 scripts/gateway_conformance.py --offline-check

# 对为每个上游测试 Gateway 配套部署 rgnix 的独立集群运行测试
python3 scripts/gateway_conformance.py \
  --context kind-rgnix \
  --gateway-class rgnix \
  --channel experimental \
  --report-output .local/gateway-conformance-report.yaml
```

完整运行已声明的功能需要在独立集群安装 Experimental CRD。v1.6.1 Standard CRD 的 HTTPRoute schema 未包含 `rules[].retry`，API Server 会裁掉该字段。上游的 CRD 升级保护默认禁止在已安装 Standard CRD 的集群上切换到 Experimental。

上游测试及认证范围见 [Gateway API v1.6.1 conformance](https://github.com/kubernetes-sigs/gateway-api/tree/v1.6.1/conformance)。

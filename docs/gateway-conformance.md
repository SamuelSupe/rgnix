# Gateway API 支持矩阵 { #gateway-api-conformance-matrix-v161-target }

rgnix 使用 Gateway API v1.6.1 的标准 CRD。下表记录实现范围、行为门禁以及上游 Gateway API v1.6.1 Conformance Suite 接入方式。

## 已实现的能力 { #core-extended-feature-status }

| 能力 | 范围与限制 |
| --- | --- |
| `GatewayClass` 与 `Gateway` | 使用 `rgnix.io/gateway-controller`，支持预置单 Gateway 模式与多 Gateway 自动置备 Operator 模式（`rgnix operator`，自动调谐 Deployment/Service、传播 `spec.infrastructure` 标签/注解并同步 `status.addresses`）。支持 HTTP、终止 TLS 的 HTTPS、TLS 透传（`Passthrough`）及 TCP 监听器；支持前端客户端证书校验（`spec.tls.frontend` / `tls.frontendValidation`）及多端口监听（`--gateway-extra-ports`）。 |
| `HTTPRoute` | 支持域名交集、方法、请求头、查询参数与路径匹配。路径优先级依次为精确、最长段前缀和正则。 |
| `GRPCRoute` | 支持精确或正则服务名、方法名及请求头匹配，支持 HTTP/2、h2c、双向流及 trailers。 |
| `TLSRoute` 与 `TCPRoute` | 支持 L4 TLS SNI 透传（不终止 TLS 握手、支持精确与通配主机名）与原始 TCP 代理，支持加权后端、跨命名空间 `ReferenceGrant` 授权及优雅排空。 |
| 正则匹配 | 使用 Rust `regex`，单条模式为 1–512 字节，有编译和缓存大小上限。 |
| `ReferenceGrant` | 授权跨命名空间引用 Service、TLS Secret 或前端 mTLS CA ConfigMap/Secret。授权变更与撤销会重新评估现有路由。 |
| `BackendTLSPolicy` | 验证上游主机名与 `subjectAltNames`（Hostname 通配与 URI SAN，如 SPIFFE），支持同命名空间 CA ConfigMap/Secret、系统信任库、上游 PQC 策略及按 TLS 策略隔离连接池。 |
| HTTP 过滤器 | 支持请求和响应头修改、声明式 `CORS`、重定向（`301`/`302`/`303`/`307`/`308`）、URL 重写和每条规则最多 4 个 `RequestMirror` 过滤器。镜像正文上限 64 KiB，发送期限 500 ms。 |
| 超时与重试 | `HTTPRoute` 支持 `request` 与 `backendRequest` 总期限。默认不重试。原生 `retry.codes`、`attempts` 和 `backoff` 需要包含 `rules[].retry` 的 CRD，v1.6.1 标准 CRD 不含此字段。重试受请求可重放性、后端范围与期限约束。 |
| `RoutePolicy` | rgnix 扩展 CRD（`rgnix.io/v1beta1`，兼容双服务已弃用的 `v1alpha1`）在同一命名空间为单个 HTTPRoute 或 GRPCRoute 附加策略。旧策略优先，检查 `status.ancestors` 获取结果。 |

HTTPS 监听器支持单证书与多证书 `certificateRefs`（优先匹配覆盖监听域名的有效证书，并兼容通配测试证书）。监听器无法加载证书时，仍会报告已获准绑定的路由数量和路由引用的解析状态，监听器保持 `Programmed=False`。

`parentRef.port` 可选择已配置的 HTTP/HTTPS/TLS/TCP 端口；通过 `rgnix operator`（或 `--gateway-extra-ports`）可自动为同一 Gateway 绑定多个端口（如 `80` + `8080` + `443` + `8443`）。

当前范围之外的能力包括 `ListenerSet`、`UDPRoute`、`ExtensionRef`、后端级过滤器及标准会话持久性字段。部署、超时和授权细节见 [Gateway API 部署指南](gateway-api.md)。

## 验证行为与上游 Conformance Suite { #running-the-behavioral-gateway-harness }

1. **仓库内多节点行为门禁与自动化 Conformance 工作流**：[v2.4.0 发行工作流](https://github.com/SamuelSupe/rgnix/actions/workflows/release.yml?query=branch%3Av2.4.0+event%3Apush)在 kind 多节点集群运行 Gateway 行为门禁（`scripts/gateway_e2e.py`），独立的 [Gateway API Conformance 工作流](https://github.com/SamuelSupe/rgnix/actions/workflows/conformance.yml) 在 kind 集群部署 `rgnix operator` 运行上游 v1.6.1 套件并产出 `gateway-conformance-report.yaml`。复现所需的镜像、命名空间和检查项见[生产验收](production-readiness.md)。
2. **上游 Gateway API v1.6.1 Conformance Suite 全量实机验收（100% 通过）：** 仓库内置锁定到 `sigs.k8s.io/gateway-api/conformance v1.6.1` 的 Go 测试套件（[`tests/gateway-conformance/`](../tests/gateway-conformance/conformance_test.go)）及包装脚本（[`scripts/gateway_conformance.py`](../scripts/gateway_conformance.py)），支持 `GATEWAY-HTTP` 与 `GATEWAY-GRPC` Profile 并输出标准 YAML `ConformanceReport`。在基于 `kind` v1.34 + MetalLB + `rgnix operator`（Experimental CRD 通道）的全量实机 CI 验证中（[运行记录 #53272071363](https://github.com/SamuelSupe/rgnix/actions/runs/53272071363)，总耗时 `195.89s`），声明的全部套件 **0 失败、0 跳过**：
   - **`GATEWAY-HTTP` Core：** **37 / 37 通过**（`result: success`）
   - **`GATEWAY-HTTP` Extended：** **36 / 36 通过**（`result: success`，覆盖全部 **30** 项扩展特性含 `HTTPRouteCORS` GEP-1767、`HTTPRouteRetry`、`BackendTLSPolicy`、`BackendTLSPolicySANValidation`、`GatewayHTTPSListenerDetectMisdirectedRequests` HTTP 421、`HTTPRoute303/307/308RedirectStatusCode`、`GatewayFrontendClientCertificateValidation` 等）
   - **`GATEWAY-GRPC` Core：** **15 / 15 通过**（`result: success`）
   - **`GATEWAY-GRPC` Extended：** **1 / 1 通过**（`result: success`）
   - **Provisional / TCPRoute：** **12 / 12 通过**（`GatewayInfrastructure`、`HTTPRoute303/307/308Redirect`、`HTTPRouteRequestPercentageMirror` 及全部 7 项 `TCPRoute*`）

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

# Gateway API

本指南适用于 **rgnix 2.3** 和 **Gateway API v1.6.1 标准 CRD**（如需 `TCPRoute`/`TLSRoute` 可配合 Experimental CRD）。要使用可选的原生 `HTTPRoute` 重试，已安装的 CRD 模式必须包含 `spec.rules[].retry`。v1.6.1 标准模式未提供此字段。实现限制和上游一致性测试状态见 [Gateway API 支持矩阵](gateway-conformance.md)。

## 部署模型

rgnix 支持两种 Kubernetes Gateway 部署模型：

1. **多 Gateway 自动置备 Operator 模式（`rgnix operator` / Helm `mode=operator`）：** 监听 `GatewayClass`、`Gateway` 与 `GatewayProxyConfig`（`rgnix.io/v1beta1`）（支持全集群或 `--watch-namespace` 命名空间隔离，并在启动后延迟安装 `GatewayProxyConfig` CRD 时自动周期重探上线），通过 `coordination.k8s.io/v1` Lease 选主（`--lease-namespace`、`--lease-name`、`--identity`）避免滚动升级期间多副本并发 SSA 写入冲突，使用按 Gateway 键控的有界调谐队列与指数退避自动调谐带 `OwnerReference` 的 `Deployment`、`Service`、可选 `PodDisruptionBudget` 与可选 `HorizontalPodAutoscaler`（覆盖 HTTP/HTTPS/TLS/TCP 及可选 HTTP/3 QUIC UDP 多端口），传播 `spec.infrastructure` 标签与注解并保护受管标签，同时统一同步 `Gateway.status.addresses`。数据面副本数（最高 1000）、`image`、`imagePullPolicy`、`imagePullSecrets`、自定义 `env`/`volumes`/`volumeMounts`、`strategy`/`minReadySeconds`、自定义 `probes`、IPv6/双栈 `runtime.listenHost`（`::`）、自定义容器端口、`runtime.http3`、`runtime.reportReplicas`、资源配额、调度约束（`nodeSelector`、`tolerations`、`affinity`、`topologySpreadConstraints`、`priorityClassName`）、HPA（启用 `autoscaling.enabled` 或 `externalManaged` 时自动省略 `Deployment.spec.replicas`，避免覆盖 HPA 扩缩容）、PDB、优雅停机（无 Shell 的 `rgnix drain-wait` `preStop` 排空、可配置 `drainFile` 与 `terminationGracePeriodSeconds`）、Service 与运行参数均可通过 `GatewayClass.spec.parametersRef` 与逐 Gateway `Gateway.spec.infrastructure.parametersRef` 指向 `GatewayProxyConfig` 声明式配置（或通过与 Operator `replicaCount` 解耦的 Helm `operator.dataPlane.*` 配置）。其 HTTP 管理端（`--admin-listen`）暴露 `/healthz`（循环存活）、`/readyz`（首次 watch 同步完成且 watch 健康前返回 `503`，备副本就绪与选主身份解耦）、`/status` 与 `/metrics`。Helm `mode=operator` 在模板渲染阶段即快速拒绝不支持的 `admin.tlsSecret` 与 `admission.enabled` 选项，为 Operator（`<release>`，仅限 `GatewayClass`/`Gateway`/`GatewayProxyConfig`/`Deployment`/`Service`/`PodDisruptionBudget`/`HorizontalPodAutoscaler` 及发布命名空间内 `leases`，不含 `Secrets`/`ConfigMaps`/路由权限）与每 Gateway 数据面 Pod（`<release>-dataplane`，CLI 默认 `rgnix-dataplane`）拆分独立最小权限 `ServiceAccount` 与 RBAC，且在配置 `watchNamespaces` 时默认按命名空间隔离各数据面 SA（`--isolate-data-plane-namespace`，可通过 `rbac.operatorCrossNamespaceWatch` 显式放开）。
2. **单预置 Gateway 模式（`rgnix gateway` / Helm `mode=gateway`）：** 每个 rgnix 部署仅服务一个通过 `namespace/name` 显式绑定的 Gateway（由 Helm 预置 Deployment 和 Service）。各副本独立监听资源并发布不可变快照，通过 Lease 选出负责写入状态的副本。

写入时保留其他控制器的父级和祖先条目。同一控制器对同一对象、监听器或引用报告的条件状态不变时，保留 `lastTransitionTime`。所有受管字段都相符时跳过状态补丁。

```sh
kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.6.1/standard-install.yaml
helm upgrade --install edge oci://ghcr.io/samuelsupe/rgnix/charts/rgnix \
  --version 2.4.0 -n edge --create-namespace \
  --set mode=operator --set gateway.className=rgnix
kubectl -n edge rollout status deployment/edge
```

将 `--set mode=operator` 改为 `--set mode=gateway --set gateway.className=edge`，则创建单个预置 `edge/edge` Gateway（80 端口 HTTP）。可在 `edge` 中应用引用此 Gateway 和已有 Service 的 HTTPRoute，或通过 `gateway.listeners[].allowedRoutes` 授权应用命名空间。设置 `gateway.createClass=false` 可复用其他 Helm 发布或外部管理的 GatewayClass。[HTTPRoute 示例](../examples/gateway.yaml)假定 `edge` 中的 `stable` 和 `canary` 两个 Service 均使用 80 端口。首次安装时，Chart 会安装自带的 `RoutePolicy` CRD。已有部署在使用新增字段前需显式应用更新后的 CRD。

等效的进程启动命令如下。

```sh
rgnix gateway --gateway edge/edge --publish-service edge/edge \
  --http-listen 0.0.0.0:8080 --https-listen 0.0.0.0:8443 \
  --http-port 80 --https-port 443 --watch-namespace edge --watch-namespace app
```

外部监听端口必须匹配 `--http-port` 和 `--https-port`，进程运行期间不能更改套接字地址。Chart 根据 `service.httpPort` 和 `service.httpsPort` 确定外部端口。更改时请同步更新 `gateway.listeners`。

## 支持范围

| 资源或行为 | 当前实现 |
| --- | --- |
| GatewayClass | `controllerName: rgnix.io/gateway-controller`，匹配的类获得 Accepted 状态；支持 `rgnix.io/GatewayProxyConfig` `parametersRef`（其他类型以 `InvalidParameters` 拒绝） |
| Gateway | HTTP、终止 TLS 的 HTTPS（支持 `spec.tls.frontend` 前端 mTLS）、TLS `Passthrough` 与 TCP 监听器；支持 `rgnix operator` / `--gateway-extra-ports` 多端口监听、逐 Gateway `infrastructure.parametersRef`（`rgnix.io/GatewayProxyConfig`）、`rgnix.io/require-security-policy: "true"` 基线删除保护与按主机名隔离 |
| 监听器授权 | Same、All、命名空间标签 Selector、允许的路由类型、parentRef 的 sectionName 和 port |
| HTTPRoute | Exact、按段匹配的 PathPrefix、有界线性时间 `RegularExpression` 路径、头字段及查询匹配，方法匹配，原生 `rule.retry`（`codes`、`attempts`、`backoff`） |
| 路由优先级 | 具体主机名、Exact > 最长 PathPrefix > RegularExpression、方法、头与查询条件的具体程度、创建时间、命名空间/名称及规则顺序 |
| GRPCRoute | 服务、方法和头字段支持 Exact 与 `RegularExpression`。识别 `application/grpc` 和 `application/grpc+…` 时不区分大小写。支持 HTTP/2、h2c、一元调用、双向流及尾部字段 |
| TLSRoute 与 TCPRoute | L4 TLS SNI 透传（不终止 TLS、精确与通配主机名、兼容 PQC 长度 ClientHello）与原始 TCP 代理（自动发现 `v1`/`v1alpha2` CRD），支持加权后端与跨命名空间 `ReferenceGrant` |
| 后端引用 | 数字 Service 端口，已就绪且未终止的 IPv4/IPv6 EndpointSlice 地址，Service UID 归属校验 |
| 分流 | 按 Service 相对权重分配，与各自的端点数量无关。零权重不分配流量 |
| HTTP 过滤器 | RequestHeaderModifier、ResponseHeaderModifier、声明式 `CORS`、RequestRedirect、URLRewrite 及每条规则最多 4 个 `RequestMirror`。校验头字段字面值，支持完整路径或前缀替换 |
| 超时 | HTTPRoute 的 request 与 backendRequest 事务时限覆盖持续流式响应。零值关闭相应时限 |
| 变更校验 | 管理端预检 Gateway、HTTPRoute、GRPCRoute 和 RoutePolicy。可为选定的 Gateway、HTTPRoute、GRPCRoute 变更启用 TLS 准入校验 |
| 发布 | 可选的逐 Pod Lease 报告及 CLI 预期摘要和最小副本数门禁 |
| 跨命名空间引用 | 通过 ReferenceGrant 授权 Service 及 TLS Secret 引用，删除或修改后重新评估 |
| TLS | 每个 HTTPS 监听器使用一个 Secret，多监听器支持多个 SNI 证书。支持证书及密钥校验、在线替换与撤销 |
| 后端 TLS | BackendTLSPolicy 可指向 Service 或命名端口。支持主机名校验、同命名空间 CA ConfigMap 或 Secret 以及系统信任库 |
| 路由策略 | 使用类型化的 [`rgnix.io/v1beta1` `RoutePolicy` CRD](route-policy.md)（同时提供已弃用的 `v1alpha1`）或 `rgnix.io/*` 注解，配置 JWT、外部认证、本地及 Envoy RLS 限流、缓存、请求缓冲与重试、发布及日志 |
| 状态 | GatewayClass 报告 Accepted，Gateway 和监听器报告 Accepted、Programmed、ResolvedRefs，路由父级报告 Accepted 和 ResolvedRefs。提供 observedGeneration 及稳定的状态转换时间戳 |
| RGL | `rgnix.io/script: configmap/main.rgl`、请求体检查和最大请求体注解。规则授权的后端可使用 `service:port` 和 `namespace/service:port` 别名 |
| 治理 | 命名空间监听范围、管理员配额与域名策略、请求和插件并发许可、请求体大小与时间限制及现有全局预算 |

Gateway 至少需要一个已接受的监听器。每个监听器在 `supportedKinds` 中列出允许的 `HTTPRoute` 和 `GRPCRoute` 类型。不支持的类型会产生 `ResolvedRefs=False`，原因为 `InvalidRouteKinds`。指定了主机名时，HTTPS 证书必须覆盖该名称。引流前检查 `Programmed`。尚未生效的监听器仍可报告挂接路由及其引用状态。

Gateway 通配符可覆盖多级 DNS 标签。精确主机名监听器无匹配路由时，不会回退到范围较广的监听器。除非 URLRewrite 改写，否则保留上游 Host。请求头操作先于插件的头字段修改执行，由现有链路追踪层负责上下文传播。禁止用头字段修改器操作消息分帧、逐跳字段及 Host，变更主机名请用 URLRewrite。

无效或未授权的后端引用仍占配置权重，相应流量返回 500。有效 Service 无就绪端点时返回 503。Gateway 路由默认流式转发且不重试。符合条件的 `HTTPRoute` 规则可通过 `retry` 开启重试。`attempts` 仅统计首次尝试之后的重试次数（1–16，默认 1）。默认重试状态码为 502、503、504，退避最多 30 秒。优先选择已选后端中尚未尝试的地址。所有合格地址均已尝试后，HTTP 状态码重试可以复用合格地址。仅命中重试状态码不会触发被动摘除端点。传输故障仍计入被动摘除，传输重试必须使用未尝试的地址。详见[请求缓冲与重试规则](proxy-request.md)。重定向保留查询串，前缀替换遵守路径段边界。

已接受的插件源码、路由规格和策略注解会异步写入控制器命名空间的 ConfigMap 检查点。当前插件编译失败时，新副本可重建上次接受的源码。检查点绑定 Gateway UID、路由类型和 UID 及源 ConfigMap UID。源缺失或重建时不能继承已删除的代码。恢复时始终重新检查配额、域名和父级授权、ReferenceGrant、Secret 及端点。认证依赖不可用时仍保留已授权的路由匹配并返回 500，避免回退到范围更广的公开路由。删除路由或源时会清理过期检查点。应监控 `rgnix_checkpoint_healthy` 和 `rgnix_checkpoint_errors_total`，允许在控制器命名空间内增删改查 ConfigMap。尚未写入检查点的变更可能在崩溃时丢失。备份 Gateway 资源时请同时备份此命名空间。

此模式下，管理员配额 `max_ingresses` 统计 HTTPRoute 和 GRPCRoute 对象数，`max_routes` 统计按主机、监听器和匹配条件展开后的条目数，`max_backends` 统计去重后的 Service 端口引用数。管理员显式域名授权同样生效。跨命名空间挂接由 Gateway allowedRoutes 控制，不会从 IngressClass 推断。

## 标准流量镜像与超时

```yaml
rules:
  - matches:
      - path: {type: PathPrefix, value: /checkout}
    backendRefs:
      - {name: checkout, port: 80}
    timeouts:
      request: 5s
      backendRequest: 2s
    filters:
      - type: RequestMirror
        requestMirror:
          backendRef: {name: checkout-shadow, port: 80}
          percent: 10
```

可用 `fraction: {numerator: 1, denominator: 10}` 替代 `percent` 按分数采样，分母默认为 100。两者都省略时镜像所有符合条件的请求，设为零则不镜像。每条规则最多支持 4 个 `RequestMirror` 过滤器。镜像引用与主流量同样校验 Service、ReferenceGrant 和 BackendTLSPolicy，占用命名空间后端配额。已配置管理员租户策略时还需 `allow_mirroring`。启用平台 `SecurityPolicy.spec.mirrorBaseline` 或 `tenancy.mirror_policy`（默认 `enforceOnGatewayApiMirrors: true`）后，标准 Gateway API `RequestMirror` 同样受目标白名单（`allowedTargetNamespaces`/`allowedTargetServices`）、强制敏感头剥离、查询/JSON 脱敏与 `omitBody` 约束，未授权目标直接以 `PolicyLocked` 拒绝。无效引用会设置 `ResolvedRefs=False` 并停用镜像，保留正常主流量。镜像引用不授权 RGL 将该 Service 选为主后端。

镜像保留转发路径、Host、修改后的头字段和完整请求体。异步执行，体积上限为 64 KiB，时限为 500 ms，共享全局及命名空间镜像并发许可。超大请求体、WebSocket 和 gRPC 会跳过并计数。不允许与 traffic-policy 注解镜像同时使用。镜像失败不会引起主请求重试或失败。超大流式请求无法保证镜像。

`request` 自请求头读取完毕开始，覆盖认证、请求体检查和请求插件。`backendRequest` 自向所选上游发起转发开始，覆盖建连、请求上传和响应流传输。两者取较早截止时间，持续收到少量响应数据也不会重置。发送响应头前超时返回 504，已发头则终止流。超时不会重新尝试上游。两项时限独立于连接、读写空闲超时，均不限制初始客户端请求头的读取。

代理在交付成功响应前再次核对绝对截止时间。延迟调度的任务若同时发现上游响应就绪且已超时，只要尚未发送最终响应头，就返回 504。

Hyper 在操作超时后生成的错误响应享有独立且不可续期的发送时限，长度为 `send_timeout`。这样正在读取的客户端仍可收到 504，也不会重新执行上游操作。错误响应在交付或取消前保留并发许可，最终刷新阻塞也有时限。正常的上游超时不应重置仍可写的 HTTP/2 连接或同连接上的其他请求。

Hyper 的绝对时限覆盖 WebSocket 升级、隧道建立及双向传输。协议升级不重置计时，活跃流量也不续期。超时会关闭双向传输并释放请求和后端并发许可，已发出的升级响应不能替换为 504。显式设置 `0s` 会关闭对应时限。

普通 HTTP/2 响应等待下游流控窗口时，绝对时限仍然生效，即使数据块已缓冲。超时只重置受影响的流并释放其请求和后端并发许可，同连接其他流继续运行。独立的 `send_timeout` 仍限制 DATA 写入阻塞的空闲时间。

时限持续到传输层完成最后一次刷新。如果已完成的响应阻塞在共用 TCP/TLS 输出队列中，超时会中止连接，释放待处理的请求和后端许可。已序列化的输出无法按流撤回，因此必须取消整条连接，套接字中仍排队的字节也会丢弃。刷新成功后取消定时器。未设绝对时限的响应继续沿用原 I/O 限制。

HTTP/3 使用相同的较早截止时间，覆盖 102/103 临时响应头、最终响应头、DATA、尾部字段、流结束及等待 QUIC 发送容量的阶段。临时响应头写到一半阻塞并超时时，已写部分随流取消。已发完整的临时响应后仍可返回最终 504。超时以 `H3_REQUEST_CANCELLED` 重置受影响的流并释放许可，其他流不受影响。已接受的 CONNECT/WebSocket 隧道会将取消传播到 QUIC 桥接层，中断阻塞写入，在对端恢复前丢弃缓冲中尚未发送的字节。显式 `0s` 仅关闭绝对时限，独立发送超时仍有效。

HTTP/3 在最终响应前按顺序发送队列中的 102 和 103，即使上游一起发出这些响应。

时长使用 Gateway API 单位 `h`、`m`、`s`、`ms`。当 `request` 有限时，`backendRequest` 不得超过它，也不能显式关闭。`0s` 关闭对应的绝对时限，不影响独立 I/O 及管理员限制。省略的时限保持未设置。管理员 `max_timeout_seconds` 限制已配置的有限时限和现有 I/O 上限，不会自动添加绝对时限。请按需设置 SSE/WebSocket 长连接预算。GRPCRoute 支持的模式不含 `timeouts`，因此设置该字段会被拒绝。

## Gateway 预检与准入 { #gateway-preflight-and-admission }

`POST /v1/validate-gateway` 接受完整的 v1 Gateway、HTTPRoute、GRPCRoute，或 `rgnix.io/v1beta1`（也支持已弃用的 `rgnix.io/v1alpha1`）RoutePolicy 对象，返回 `valid`、`errors`、`warnings`、`base_version` 和 `diff`。控制器编译器在当前缓存中 Service、授权、Secret、脚本及策略的隔离副本上运行，不会发布或写入 Kubernetes 资源。上次可用版本的恢复机制不会掩盖候选插件错误。命名空间读者和写者均可预览范围内的路由。监听器影响其他命名空间，因此仅全局写者可预览 Gateway 变更。

```sh
curl --fail-with-body -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' --data-binary @route.json \
  http://127.0.0.1:9090/v1/validate-gateway
```

与 Ingress 相同，在 Helm 中启用 `admission.enabled`，配置 `tlsSecret` 和 `caBundle`。Gateway 模式下，Chart 针对监听范围及控制器命名空间内的 Gateway、HTTPRoute、GRPCRoute 和 `rgnix.io`（`v1beta1`、`v1alpha1`）RoutePolicy 创建或更新操作注册 `/admission/gateway`。Kubernetes CEL matchConditions 在联系 Webhook 前筛选 Gateway 和 Route 的归属，避免中断影响无关资源。对于 RoutePolicy，`/admission/gateway` 跳过目标路由属于其他 Gateway 的策略，否则严格校验策略及目标路由，对 `v1alpha1` 发出不阻断请求的弃用警告。准入及可选的管理端（`admin.tlsSecret`）证书和密钥文件均支持原子重载，无需重启 Pod。轮换 CA 信任时，请按[治理指南](governance.md)使新旧证书包重叠生效。路由上由控制器维护的发布注解仍受保护。删除操作仍可执行。预检只反映校验时刻的状态，不会预留资源，也不提供跨资源原子事务。校验后依赖若有变化，需同时关注准入和控制器的处理结果。

首次启用分两步。先设置 `admission.register=false` 启动 TLS 服务，等待 Deployment 就绪，再注册 Webhook。否则 Helm 可能在 Service 就绪前注册失败时拒绝请求的 Webhook，阻止自身 Gateway 的创建或更新。将证书配置和 `admission.enabled: true` 写入 `admission-values.yaml`。

```sh
helm upgrade --install edge charts/rgnix -n edge --create-namespace \
  -f gateway-values.yaml -f admission-values.yaml \
  --set admission.register=false --wait --timeout 180s
helm upgrade edge charts/rgnix -n edge --reuse-values \
  --set admission.register=true --wait --timeout 180s
```

为兼容现有部署，`register` 默认为 true。对已注册的部署设为 false 会删除 Webhook。此开关仅用于首次引导，日常证书轮换无需修改。两步流程全程不使用 `failurePolicy: Ignore`。Webhook 仍由 Helm 管理，卸载时会正常移除。

`GET /v1/fleet`、`rgnix wait` 和失败状态见[副本发布状态](publication.md)。已执行的验证范围和可复用的门禁见[生产验收](production-readiness.md)。

## BackendTLSPolicy

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: BackendTLSPolicy
metadata:
  name: checkout-tls
  namespace: app
spec:
  targetRefs:
    - group: ""
      kind: Service
      name: checkout
      sectionName: https
  validation:
    hostname: checkout.internal.example.com
    caCertificateRefs:
      - group: ""
        kind: ConfigMap
        name: checkout-ca
```

CA 对象需包含 `ca.crt`。每条策略仅支持一个 Service 目标，省略 sectionName 时覆盖所有端口。信任公共或系统证书时，用 `wellKnownCACertificates: System` 代替 CA 引用。不接受跨命名空间 CA 引用、subjectAltNames 覆盖及实现专有选项。最多引用 8 个 CA，证书包合计不超过 1 MiB。挂接的策略无效时拒绝请求。同一目标冲突时优先使用较早创建的策略，端口级策略优于 Service 级策略。TLS 配置覆盖该后端路由的 CA/SNI 注解，仍可配置路由客户端身份和协议。不同 CA/SNI 使用独立连接池。移除策略后恢复路由声明的传输方式，若禁止明文，请保留 `appProtocol: https`。

## 功能边界

当前仍不支持的 Gateway API 特性包括覆盖 addresses、`parametersRef`、`ListenerSet`、`UDPRoute`、会话保持、后端级过滤器与 `ExtensionRef`。详见 [Gateway API 支持矩阵](gateway-conformance.md)。Gateway 后端默认使用明文 HTTP/1.1。GRPCRoute 和声明 `appProtocol: kubernetes.io/h2c` 的 Service 使用 h2c。声明 `appProtocol: https` 的 Service 必须有可用的 TLS 策略或显式 HTTPS 后端注解，不能静默回退到明文。不支持的字段及过滤器会通过状态报告诊断信息。

除明确拒绝的前端客户端证书注解外，HTTPRoute 和 GRPCRoute 也支持相同的[应用注解](product-features.md#ingress-应用注解)。JWT 和外部认证解析同命名空间依赖，恢复插件时撤销 Secret 或端点仍会生效。`auth-service` 遵循已有的 HTTP 认证 Service 契约。使用 `traffic-policy` 时，每条受影响的规则都必须通过同命名空间、数字端口的 Service backendRef 声明所有目标和镜像。仅供镜像的 Service 可设为零权重。主流量按 traffic-policy 的权重分配。发布引用缺失或未授权时，规则拒绝请求。镜像沿用有界 HTTP 实现，跳过并统计 gRPC、WebSocket 和超大流式请求体。标准 RequestMirror 使用相同的有界传输，无需重复声明主 backendRef。

发布进度及回滚版本持久化在所属 Route 上。`POST /v1/rollouts` 可选传入 `kind: HTTPRoute|GRPCRoute|Ingress` 消除命名空间和名称歧义，原有无歧义命令仍可用。支持读写角色、命名空间范围、审计、审批、暂停和恢复、稳定分群及[外部指标回滚](governance.md#外部指标门禁)。本地限流和命名空间配额按控制器进程独立生效，见[限流范围](shared-rate-limits.md)。Gateway 使用前述独立预检接口和 Webhook。经过认证的请求模拟采用当前生效的 Gateway 匹配及转发规则，使用确定性的权重采样。

为保持兼容，控制器监听、缓存和 Lease 指标沿用 `rgnix_ingress_*` 名称，以 `kind` 标签区分 Gateway 资源。配置诊断和更新耗时也覆盖 Gateway 模式。`rgnix_ingress_selected_resources` 专指 Ingress 选择。

## 复现行为验证

```sh
docker build -t rgnix:gateway-qa .
docker build -f scripts/fixtures/gateway-grpc.Dockerfile -t rgnix:gateway-grpc-fixture .
python3 scripts/gateway_e2e.py --context orbstack \
  --namespace rgnix-gateway-qa --image rgnix:gateway-qa \
  --output gateway-results.json
```

测试独占显式指定的命名空间及带 `-peer` 后缀的命名空间，运行后保留以便检查。请使用专用名称。发布 CI 在分发前于 kind 执行同样的行为检查。此工具不等同于上游 Gateway API 一致性套件。

针对 Agent 原生流量实验能力（全流量自动染色、声明式 `params.json` 镜像规则、`MirrorGuard`、`RoutePolicy.status` 收敛与准入护栏），可同时运行 `python3 scripts/agent_gateway_e2e.py`。发布 CI 会在分发前执行 Gateway 与 Agent Gateway 全套验证，详见 [Agent 原生流量实验网关](agent-gateway.md)与 [v2.0.0 发布说明](releases/v2.0.0.md)。

相关规范见 [Gateway API v1.6.1](https://github.com/kubernetes-sigs/gateway-api/releases/tag/v1.6.1) 和[实现指南](https://gateway-api.sigs.k8s.io/guides/implementers-guide/)。

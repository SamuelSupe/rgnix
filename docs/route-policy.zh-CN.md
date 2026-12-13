# RoutePolicy CRD（`rgnix.io/v1beta1`）与外部限流

`RoutePolicy` 是 Gateway API 的直接策略挂接 CRD（`charts/rgnix/crds/rgnix.io_routepolicies.yaml`），可在 `HTTPRoute` 和 `GRPCRoute` 上用类型化 YAML 声明路由策略。从 v0.9 / 1.0-rc 起，主要存储版本为 `rgnix.io/v1beta1`。为支持无停机升级，仍提供 `rgnix.io/v1alpha1` 并发出弃用警告，详见[升级至 1.0](upgrade-1.0.md)。Kubernetes API 校验 OpenAPI 模式与 CEL 规则，rgnix 在协调时校验路由引用及策略配置。

## 安装 CRD

```sh
kubectl apply --server-side -f charts/rgnix/crds/rgnix.io_routepolicies.yaml
```

集群未安装此 CRD 时，`rgnix gateway` 在启动时检测到缺失，继续处理标准 Gateway API 资源及 `rgnix.io/*` 注解，监听状态不受影响。从仅支持 `v1alpha1` 的 CRD 滚动升级时，`rgnix gateway` 先探测 `v1beta1`，若不可用则自动回退到 `v1alpha1` 监听及报告状态，直到应用双版本 CRD。

## 策略挂接规则

- **目标范围。** 每个 `RoutePolicy` 通过 `spec.targetRefs` 指向同命名空间中的一个 `HTTPRoute` 或 `GRPCRoute`。
- **冲突处理。** 较早创建的 `RoutePolicy` 优先，先按 `creationTimestamp` 再按 `namespace/name` 排序。较新的冲突策略收到 `Accepted=False, Reason=Conflicted`。
- **校验失败时拒绝请求。** 即便 `RoutePolicy` 无效，只要指向现有路由就会占用该目标，避免路由在缺少预期安全、限流或流量控制时继续提供服务。
- **状态报告。** 查看 `status.ancestors` 中的 `Accepted` 条件，获取当前结果与原因，包括 `Invalid`、`Conflicted` 和 `TargetNotFound`。
- **预检与准入。** 持久化前使用 `POST /v1/validate-gateway` 或 Gateway 校验 Webhook（`/admission/gateway`），基于当前缓存一并校验候选 `RoutePolicy` 和目标路由。后续协调状态见 `status.ancestors`。

完整可运行的清单见 [`examples/route-policy.yaml`](../examples/route-policy.yaml)。

## Kubernetes 代理缓存与安全重试

使用磁盘缓存或暂存上传数据时，需为控制器配置可写存储。Gateway 路由可使用 RoutePolicy 的 `spec.cache` 和 `spec.request`。Ingress 和 Gateway 均支持 `rgnix.io/proxy-*` 注解。

原生 HTTPRoute `rules[].retry` 同样启用请求缓冲。已安装的 CRD 必须包含重试字段，Gateway API v1.6.1 标准模式未提供此字段。重试行为见 [Gateway 指南](gateway-api.md)。

```sh
helm upgrade --install edge charts/rgnix \
  --set mode=gateway \
  --set storage.cache.enabled=true \
  --set storage.uploadTemp.enabled=true --set storage.uploadTemp.maxBytes=268435456
```

也可通过 `rgnix gateway` 或 `rgnix ingress` 的命令行参数配置。

```sh
rgnix gateway --gateway edge/edge --publish-service edge/edge \
  --cache-dir /var/cache/rgnix/proxy --cache-max-size 268435456 \
  --upload-temp-dir /var/cache/rgnix/uploads --max-upload-temp-bytes 256m
```

在 RoutePolicy 中设置 `spec.timeouts.clientBodyTotal: 30s`，或在路由上设置 `rgnix.io/client-body-total-timeout: "30s"`，限制整个上传阶段的耗时。路由超时及进程级暂存配额均默认为零，即关闭。详见[上传时限与存储](proxy-request.md)。

未启用缓存或重试的路由仍默认使用无缓冲流式传输。

## Wasm 插件交付 { #wasm-plugin-delivery }

从 v0.7.0 起，可用 `spec.script.configMapRef` 和 `spec.script.key` 引用同命名空间的插件。RGL 文本放入 ConfigMap 的 `data`，编译后的 Wasm 放入 `binaryData`。也可设置 `spec.script.artifact`，指定 `https://` 地址或固定摘要的 OCI 引用，并提供 Wasm 字节的 SHA-256 摘要。

Gateway 管理员必须通过 `--allowed-artifact-registry` 或 `--allowed-artifact-host`（Helm `artifacts.allowedRegistries` 或 `artifacts.allowedHosts`）允许相应产物来源。产物策略可通过 `pullSecretRef` 和 `signature.publicKeyRef` 引用同命名空间的拉取 Secret（`kubernetes.io/dockerconfigjson`、`token` 或 `username`/`password`）及可选的签名公钥。OCI 数据块跳转至外部 HTTPS 存储时最多跟随 3 次重定向，且不转发仓库凭据。用 `--plugin-cache-dir` 和 `--plugin-cache-max-bytes`（Helm `artifacts.cache.*`）配置有容量上限、按内容寻址的磁盘 LRU 缓存。用 `--artifact-ca-file`（Helm `artifacts.caConfigMap`）指定私有仓库 CA。

Wasm v2 策略支持在 `spec.script.config` 中提供内联 JSON，用 `configRef` 覆盖标量值，在 `metrics` 中声明指标名，并通过 `fuel` 设置每个钩子的执行预算。滚动升级时先应用新版 CRD，等所有副本支持 v2 后再更换插件。详见 [Rust Wasm SDK](../sdk/rust/README.md#wasm-abi-v2)。

## 标准 Envoy RateLimitService（gRPC v3） { #standard-envoy-ratelimitservice-grpc-v3 }

多个 rgnix 副本需共享路由配额时，请使用外部限流服务。共享计数器由该服务维护，遵循其存储和一致性规则。rgnix 使用 Envoy gRPC 契约，支持明文 HTTP/2（`h2c`、`http://`）或 TLS HTTP/2（`https://`，ALPN `h2`，混合 PQC，可用 `caSecret` 或独立模式 `ca_file=` 自定义 CA）。用逗号分隔的端点和包含多条 A/AAAA 记录的 DNS 地址（如 Kubernetes 无头 Service）均按端点独立建立 HTTP/2 连接并轮询分配请求。

- **RPC** 通过 HTTP/2（`h2c` 或 TLS `h2`）调用 `POST /envoy.service.ratelimit.v3.RateLimitService/ShouldRateLimit`。
- **兼容后端** 包括 `envoyproxy/ratelimit` 及实现 `envoy.service.ratelimit.v3.RateLimitService` 的其他 gRPC 服务。
- **描述符** 仅发送一个，依次包含 `route=<route_id>` 和 `<descriptor_key>=<selected_value>` 两项。
- **故障处理模式**
    - `local`（默认）在 RLS 失败时使用路由的进程内令牌桶。如果回退时仍需强制执行配额，请显式配置本地限流。
    - `closed` 在 RLS 不可用时返回 `503`。
    - `open` 在 RLS 不可用时允许流量通过。
- **超限处理。** RLS 判定超限时返回 429。
- **头字段限制。** 仅透传 RLS 响应中的 `retry-after` 和 `x-ratelimit-*`。
- **可观测性。** 生成独立的 `rate_limit` OTLP 客户端跨度，使用 W3C `traceparent` 传播上下文。

### 独立模式配置

```nginx
location /api/ {
    rgnix_external_rate_limit http://127.0.0.1:8081 domain=api timeout=50ms failure=local key=header:x-tenant;
    rgnix_limit_rate 100 burst=200 key=header:x-tenant; # 本地回退
    proxy_pass http://app;
}
```

### 离线模拟

在 `rgnix simulate` 请求样本中传入 `external_rate_limit`。

```json
{
  "host": "app.example.test",
  "path": "/api/orders",
  "headers": { "x-tenant": "acme" },
  "external_rate_limit": { "code": "over_limit" }
}
```

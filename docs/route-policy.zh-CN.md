# RoutePolicy CRD（`rgnix.io/v1beta1`）与外部限流

`RoutePolicy` 是 Gateway API 的直接策略挂接 CRD（`charts/rgnix/crds/rgnix.io_routepolicies.yaml`），可在 `HTTPRoute` 和 `GRPCRoute` 上用类型化 YAML 声明路由策略。主要存储版本为 `rgnix.io/v1beta1`；为支持无停机升级，仍同时提供 `rgnix.io/v1alpha1` 并发出弃用警告，详见[升级至 2.0 指南](upgrade-2.0.md)。Kubernetes API 校验 OpenAPI 模式与 CEL 规则，rgnix 在协调时校验路由引用及策略配置。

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

使用 `spec.script.configMapRef` 和 `spec.script.key` 引用同命名空间的插件。RGL 文本放入 ConfigMap 的 `data`，编译后的 Wasm 放入 `binaryData`。也可设置 `spec.script.artifact`，指定 `https://` 地址或固定摘要的 OCI 引用，并提供 Wasm 字节的 SHA-256 摘要。

Gateway 管理员必须通过 `--allowed-artifact-registry` 或 `--allowed-artifact-host`（Helm `artifacts.allowedRegistries` 或 `artifacts.allowedHosts`）允许相应产物来源。产物策略可通过 `pullSecretRef` 和 `signature.publicKeyRef` 引用同命名空间的拉取 Secret（`kubernetes.io/dockerconfigjson`、`token` 或 `username`/`password`）及可选的签名公钥。OCI 数据块跳转至外部 HTTPS 存储时最多跟随 3 次重定向，且不转发仓库凭据。用 `--plugin-cache-dir` 和 `--plugin-cache-max-bytes`（Helm `artifacts.cache.*`）配置有容量上限、按内容寻址的磁盘 LRU 缓存。用 `--artifact-ca-file`（Helm `artifacts.caConfigMap`）指定私有仓库 CA。

### 平台受控插件来源与信任策略（`--plugin-trust-policy-file`）

Wasm 运行时沙箱（fuel 限额、内存上限与宿主能力检查）保障执行期隔离，但当租户可自行创建同命名空间 ConfigMap 或 `signature.publicKeyRef` 公钥时，沙箱本身并不能证明插件的**发布者来源与供应链授权**。通过 `--plugin-trust-policy-file`（`RGNIX_PLUGIN_TRUST_POLICY_FILE`，或 Helm `tenancy.pluginTrustConfigMap.name` / `key`）挂载独立于租户路由配置的平台信任策略：

```json
{
  "require_signed_artifacts": true,
  "allow_configmap_wasm": false,
  "allow_configmap_rgl": true,
  "configmap_rgl_allowed_namespaces": ["experiments"],
  "publishers": {
    "platform-ci": {
      "public_key_pem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----",
      "allowed_namespaces": ["orders", "experiments"],
      "max_capabilities": {
        "allow_proxy": false,
        "allow_mirror": true,
        "allow_reply": false,
        "allow_path_rewrite": false,
        "allow_security_write": false,
        "max_mirrors_per_request": 2
      }
    }
  },
  "revoked_artifact_sha256": [],
  "revoked_publishers": []
}
```

- **独立热加载控制域（`plugin_trust`）**：每秒独立于 `auth`、`tenancy` 与 `metrics` 自动热更新，状态暴露于 `/v1/config.controls.plugin_trust`。
- **平台发布者签名校验**：配置平台 `publishers` 后，由受信任平台密钥签名的产物只需提供 `signature.value`（`signature.publicKeyRef` 可省略）；租户自签公钥无法满足 `require_signed_artifacts: true`。每个发布者均可绑定 `allowed_namespaces` 与 `max_capabilities` 能力上限。
- **ConfigMap 来源门禁**：可独立开关 ConfigMap Wasm 或 ConfigMap RGL，并通过 `configmap_wasm_allowed_namespaces` / `configmap_rgl_allowed_namespaces` 限定允许使用 ConfigMap 插件的命名空间。
- **立即吊销覆盖检查点与保留脚本**：将产物摘要写入 `revoked_artifact_sha256` 或将发布者写入 `revoked_publishers` 后，受影响路由立即按 `PluginRevoked` 拒绝，同时驱逐内存保留脚本并阻断检查点 ConfigMap 恢复。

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

## Agent 原生流量实验与安全镜像护栏（v2.0）

在 Kubernetes Gateway 模式下，`RoutePolicy` 承载 **Agent 原生流量实验网关** 闭环（不内置 Response Diff Worker 或指标存储，效果评估由 Agent 直接读取观测平台数据完成），完整说明见 [Agent 原生流量实验网关指南](agent-gateway.md)：

- **全流量自动版本染色（含不过 RGL 流量）：** `rgnix gateway` 自动从目标 Kubernetes `Service` 标签（`rgnix.io/variant`、`app.kubernetes.io/version` / `version`、`rgnix.io/git-sha`）提取版本信息；转发前剥离客户端伪造的 `x-rgnix-*` 头、`baggage` 中的 `rgnix.*` 键及 `x-rgnix-*` Trailer，并权威注入 `X-Rgnix-Traffic-Type`（`primary`/`canary`/`shadow`）、`X-Rgnix-Variant`、`X-Rgnix-Service-Version`、`X-Rgnix-Exp-Id`、`X-Rgnix-Pair-Id`、`X-Rgnix-Warmup` 以及 W3C `baggage`。
- **多候选异步镜像与 `MirrorGuard`：** 在 `spec.traffic` 中支持 `mirrors`（最多 4 个候选）、`maxExperimentTtl`、`expiresAt`、`experimentsDisabled`、`forceTraceSample` 与 `mirrorGuard`（`maxQps`、`maxConcurrency`、`budgetScope: cluster` 副本级配额分摊、`maxBodyBytes`、`timeout`、`newTraceId`、`allowSelfMirror: false`、fail-closed 请求头白名单 `allowHeaders`、`allowedMethods`、`allowedPathPrefixes`、`stripHeaders`、`replaceHeaderFromSecret`）。镜像请求自动携带 `X-Rgnix-Mirror: true` 与 `X-Rgnix-Mirror-ReadOnly: true`。在 `Gateway` 上设置注解 `rgnix.io/experiments-disabled: "true"` 可秒级全局关闭全部实验。
- **无脚本声明式 `params.json` 与 RGL 能力护栏：** 推荐拆分两个 ConfigMap（`spec.script.configRef` 承载 `params.json`，可选 `spec.script.configMapRef` 承载 `route.rgl`）。当 `params.json` 声明 `rules` 时，零 Wasm 原生求值并优先于 `route.rgl`，同时强制校验 `expires_at` 与 `warmup_until`。在 `spec.script` 中可配置 `capabilities`（`allowProxy: false`、`allowReply: false`、`allowPathRewrite: false`、`allowMirror: true`、`maxMirrorsPerRequest`、`protectedHeaders`）、`strictNullCheck: true` 与 `onError: failOpen | fallback | failClosed`。`params.json` 设置 `"enabled": false` 时立即跳过请求体预读与策略执行。
- **状态收敛与单通道 K8s CLI / MCP：** 控制器持续向 `RoutePolicy.status` 回写 `readyReplicas`、`observedScriptDigest`、`observedParamsDigest`（含声明式规范摘要 `decl.digest`）、`rollbackActive`、`rollbackReason` 与 `rgnix.io/Converged` 条件。AI Agent 与 CI 可通过 `rgnix rgl inspect|verify|wait` 或 `rgnix mcp`（`rgnix_inspect_route`、`rgnix_verify_rgl`、`rgnix_wait_ready`）纯经 Kubernetes API 完成闭环，无需访问 `rgnix-admin`。

完整 Kubernetes 试点清单（含仅授予 Coding Agent 写授权 ConfigMap 的最小 RBAC `Role`）见 [`examples/agent-experiment-gateway.yaml`](../examples/agent-experiment-gateway.yaml)。

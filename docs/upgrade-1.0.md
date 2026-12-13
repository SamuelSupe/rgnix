# 升级至 rgnix 1.0 指南 { #upgrade-to-1-0 }

本文档覆盖从 `v0.7.x` / `v0.8.x` 平滑升级至 `v0.9 / 1.0-rc` 及 `v1.0.0` GA 所需执行的全部变更核对、CRD 迁移步骤、破坏性变更说明与回滚预案。

## 1. 变更摘要与兼容性边界

### 移除项与行为收紧（升级前必查）

| 变更项 | 旧行为 (`v0.7.0`) | 新行为 (`v0.9 / 1.0`) | 迁移操作 |
| --- | --- | --- | --- |
| `RoutePolicy` API 版本 | 仅提供 `rgnix.io/v1alpha1` | 主存储版本升级为 **`rgnix.io/v1beta1`**；同时继续服务 `v1alpha1` 并返回弃用告警 | 先部署新版双版本 CRD，再滚动升级控制器，最后逐步将清单 `apiVersion` 改为 `rgnix.io/v1beta1` |
| `ebpf_sockmap` 配置指令 | 接受但无实际数据面生效 | **已移除**（配置校验直接报错） | 删除独立配置中的 `ebpf_sockmap` 行 |
| `quinn` 不稳定 PQC feature | 依赖私有 `__rustls-post-quantum-test` | 使用稳定 `quinn-proto` 原生封装实现 HTTP/3 混合后量子握手（`h3_tls.rs`） | 无需修改配置，重新编译时使用标准 `--features http3,jemalloc` 即可 |
| Gateway `allowedRoutes.namespaces.selector` | 畸形 JSON 选择器可能意外放行 | **严格 fail-closed**：未知字段、非对象 `matchLabels`、非字符串值、非法/空 `matchExpressions` 均拒绝匹配 | 检查所有 Gateway 监听器的 `namespace` 选择器，确保符合标准 Kubernetes `LabelSelector` |
| 资源冲突排序（`BackendTLSPolicy` / 路由 / `Ingress`） | 缺少 `creationTimestamp` 的草稿对象可能抢占已有集群资源 | 统一按 `(creationTimestamp 是否为空, creationTimestamp, namespace, name)` 排序，既有时间戳资源优先 | 无配置变更；仅影响离线预演或合成对象 |
| HTTP/3 重复 `Content-Length` | 未显式校验冲突头 | 按 RFC 9114 §4.1.2 拒绝冲突重复或非纯数字 `Content-Length` | 修复发送非法重复 `Content-Length` 的客户端 |
| 缓存与 `proxy_set_header` | 含请求头改写的缓存路由可能走简化快路径 | 自动回落至完整缓存路径以保证有效 `Vary` / `Authorization` / `Cookie` 隔离，并严格执行 `inactive` 过期 | 无需修改配置 |

### 新增生产能力

- **Admin API 原生 TLS 与原子证书热重载**：支持 `--admin-tls-cert` / `--admin-tls-key` 及 Helm `admin.tlsSecret`（配合 `admission.tlsSecret` 分别暴露独立证书到期指标）。
- **多 SNI TLS 1.2 / 1.3 会话恢复严格隔离**：通过 `client_hello_callback` + `SSL_set_session_id_context` 防止跨 SNI 票据/会话复用；任意站点开启 mTLS 时全局禁用恢复票据。
- **Envoy RateLimitService (RLS) HTTPS/TLS 与多端点负载均衡**：支持 `https://`（ALPN `h2` + 混合 PQC + `caSecret`/`ca_file=`）、逗号分隔多端点与多 A/AAAA 无头服务轮询，响应体强制有界防 OOM。
- **Wasm OCI 制品完整交付**：支持 3 跳 HTTPS 重定向（自动剥离跨域凭证 + 全量私有/NAT64/DNS SSRF 拦截）、`.dockerconfigjson` 镜像仓库凭证、有界内存/磁盘 LRU 缓存与自定义私有 CA。
- **上游 PQC 策略补齐**：`BackendTLSPolicy` 与 `RoutePolicy` `spec.upstream` 均支持 `sslPqc`（`on`/`off`/`required`）与 `sslGroups`。
- **Helm 生产加固**：新增 `admin.tlsSecret`、`podSecurityContext`、`topologySpreadConstraints`、Prometheus `ServiceMonitor` TLS 配置、以及 `artifacts.*` 制品缓存与私有 CA 挂载。

---

## 2. 零停机升级步骤（Kubernetes Gateway 模式）

### 第 1 步：升级前预检

1. 备份当前 `RoutePolicy` 资源并核对 `status.ancestors` 健康状态：
   ```sh
   kubectl get routepolicies.rgnix.io -A -o yaml > backup-routepolicies.yaml
   kubectl get gateway,httproute,grpcroute,backendtlspolicy -A
   ```
2. 如独立部署，使用新版本二进制执行离线校验：
   ```sh
   rgnix check -c /etc/rgnix/rgnix.conf
   ```
   确认输出中不存在已移除的 `ebpf_sockmap` 等配置错误。

### 第 2 步：升级 `RoutePolicy` CRD（双版本无缝过渡）

先应用新版双版本 CRD（`v1beta1` 为存储版本，`v1alpha1` 保持 `served: true` 并带弃用提示）：

```sh
kubectl apply --server-side -f charts/rgnix/crds/rgnix.io_routepolicies.yaml
```

验证 CRD 已同时提供 `v1beta1` 与 `v1alpha1`：

```sh
kubectl get crd routepolicies.rgnix.io -o jsonpath='{.spec.versions[*].name}{"\n"}'
# 预期输出: v1beta1 v1alpha1
```

> **滚动升级安全保证**：即使在升级窗口内控制器先于 CRD 启动，新版 `rgnix gateway` 也会在探测 `v1beta1` 失败时自动回落监听并上报 `v1alpha1` 状态，避免 watch 中断。

### 第 3 步：滚动升级 Helm Release 与数据面

如需同时启用 Admin API TLS 与制品缓存，可在 `values.yaml` 中配置后执行滚动升级：

```sh
helm upgrade edge charts/rgnix \
  --namespace edge \
  --set mode=gateway \
  --set image.tag=<target-version> \
  --set admin.tlsSecret=rgnix-admin-tls \
  --set admission.enabled=true
```

等待副本滚动完成。若已启用 `reportReplicas: true` 并配置全局管理令牌，可用 [`rgnix wait` 检查发布收敛](publication.md)。将 `ADMIN_URL` 设为管理接口的完整 HTTPS 地址，`TOKEN_FILE` 设为令牌文件路径，`EXPECTED_SHA256` 设为已确认对应此次发布的 64 位十六进制配置摘要。以下示例假设至少有两个副本。

```sh
kubectl -n edge rollout status deployment/edge
rgnix wait --admin-url "$ADMIN_URL" --token-file "$TOKEN_FILE" \
  --expected-sha256 "$EXPECTED_SHA256" --replicas 2 --timeout-seconds 60
```

### 第 4 步：将 `RoutePolicy` 清单迁移至 `rgnix.io/v1beta1`

`v1beta1` 与 `v1alpha1` 字段结构完全兼容（`conversion.strategy: None`）。可分批将 GitOps 清单中的首行从：

```yaml
apiVersion: rgnix.io/v1alpha1
kind: RoutePolicy
```

更新为：

```yaml
apiVersion: rgnix.io/v1beta1
kind: RoutePolicy
```

升级前可通过准入预检接口验证：

```sh
curl -fsS -X POST https://<admin-host>/v1/validate-gateway \
  -H 'Content-Type: application/json' \
  --data-binary @policy-v1beta1.json
```

`rgnix migrate ingress --emit-policy-crd` 从本版本起默认直接输出 `rgnix.io/v1beta1`。

---

## 3. 升级后验收清单

- [ ] **控制面收敛**：`rgnix_config_degraded == 0` 且 `rgnix_reload_errors_total` 无新增增长。
- [ ] **Webhook 生效**：Gateway `ValidatingWebhookConfiguration` 已包含 `rgnix.io` 的 `[v1beta1, v1alpha1]` 规则；提交非法 `RoutePolicy`（如未开启 `--cache-dir` 却开启缓存）被 `422` 拒绝。
- [ ] **证书指标正常**：若启用了 `admin.tlsSecret` 与 `admission.tlsSecret`，Prometheus 中两条独立的证书到期时间指标均正常上报。
- [ ] **TLS / PQC 指标**：核对 `rgnix_tls_handshakes_total` 中混合后量子密钥交换组及版本分布符合预期。
- [ ] **Gateway API Conformance**：在预发集群运行 `scripts/gateway_conformance.py` 验证标准行为回归，详见 [Gateway API 支持矩阵](gateway-conformance.md)。

## 4. 回滚预案

1. **回滚控制器镜像**：直接执行 `helm rollback edge <revision>`。由于新版 CRD 继续提供 `v1alpha1` API，旧版 `v0.7.x` 控制器可无损重新监听现有 `RoutePolicy` 对象。
2. **保留 CRD**：切勿在回滚时 `kubectl delete crd routepolicies.rgnix.io`（这会级联删除集群内全部 `RoutePolicy` 实例）。仅需保持双版本 CRD 或通过备份恢复清单即可。

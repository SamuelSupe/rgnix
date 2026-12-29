# 升级至 rgnix 2.0 { #upgrade-to-2-0 }

本指南帮助你将 **rgnix v1.x**（`v1.0.0`–`v1.1.0`）平滑升级至 **rgnix v2.0.0**（**Agent 原生流量实验网关**）。

## 1. 兼容性与变更摘要

| 领域 | v1.x 行为 | v2.0.0 行为 | 升级动作 |
| :--- | :--- | :--- | :--- |
| **`RoutePolicy` CRD（`rgnix.io/v1beta1`）** | 灰度、JWT/外部鉴权、限流、缓存、重试、Wasm 脚本 | 向后兼容扩展：`spec.traffic.mirrorGuard`、`maxExperimentTtl`、`experimentsDisabled`、`spec.script.strictNullCheck`、`onError`、`capabilities` 与 `status` 收敛/回滚字段 | 使用 v2.0 流量实验能力前先应用新版 CRD |
| **Gateway 全流量自动染色** | 需人工配置请求头或仅基础链路 | 自动读取 Kubernetes `Service` 标签（`rgnix.io/variant`、`app.kubernetes.io/version`、`rgnix.io/git-sha`）为全部 Gateway 请求染色，并剥离客户端伪造的 `x-rgnix-*` 头/Trailer 与 `baggage: rgnix.*` | 确认下游业务不依赖客户端自行传入的 `x-rgnix-*` 头 |
| **独立代理与 Ingress 模式** | Hyper 数据面、可选 Linux `io_uring`、HTTP/3、Envoy RLS | 完全保留兼容 | 无需修改配置 |
| **历史 `rgnix.io/v1alpha1`** | 双版本共存并带弃用提示 | 继续双版本共存并带弃用提示 | 建议将存量 `v1alpha1` 清单统一迁移至 `rgnix.io/v1beta1` |

---

## 2. Kubernetes Gateway 模式零停机滚动升级

### 第一步：备份现有 `RoutePolicy` 资源

```sh
kubectl get routepolicies.rgnix.io -A -o yaml > backup-routepolicies.yaml
kubectl get gateway,httproute,grpcroute,backendtlspolicy -A
```

### 第二步：应用新版 `RoutePolicy` CRD

```sh
kubectl apply --server-side -f charts/rgnix/crds/rgnix.io_routepolicies.yaml
```

Gateway API **v1.6.1 标准 CRD** 基线保持不变（集群已安装则无需重复变更）。

### 第三步：通过 Helm 升级至 `2.0.0`

```sh
helm upgrade edge oci://ghcr.io/samuelsupe/rgnix/charts/rgnix \
  --version 2.0.0 -n edge \
  --reuse-values \
  --set image.tag=2.0.0

kubectl -n edge rollout status deployment/edge
```

### 第四步：按需开启 Agent 原生流量实验

1. 为基线与候选 Kubernetes `Service` 添加 `rgnix.io/variant`、`app.kubernetes.io/version` 与 `rgnix.io/git-sha` 标签。
2. 在 `HTTPRoute` 中以 `weight: 0` 声明候选后端。
3. 在 `RoutePolicy` 中配置 `capabilities.allowProxy: false`、`traffic.mirrorGuard`、`maxExperimentTtl` 及拆分 ConfigMap（`spec.script.configRef` 承载声明式 `params.json`，可选 `spec.script.configMapRef` 承载 `route.rgl`）。
4. 仅授予 Coding Agent 写目标拆分 ConfigMap 的最小 RBAC 权限，并安装 [`rgnix-traffic-experiment` AI Agent 插件](../.agents/plugins/rgnix-traffic-experiment/README.md)。

完整可运行清单见 [`examples/agent-experiment-gateway.yaml`](../examples/agent-experiment-gateway.yaml)，详细架构与操作规范见 [Agent 原生流量实验网关指南](agent-gateway.md)。

---

## 3. 升级后检查清单

- [ ] **副本健康与收敛状态：** 确认 `rgnix_config_degraded == 0`，且 `RoutePolicy.status` 正确上报 `Accepted=True`、`readyReplicas` 与 `observedParamsDigest` / `observedScriptDigest`。
- [ ] **单通道 K8s CLI / MCP 验证：** 运行 `rgnix rgl inspect --k8s-namespace <ns> --route <name>` 确认后端白名单、Service 标签与能力护栏准确。
- [ ] 确认 `rgnix_mirror_requests_total` 与 `rgnix_traffic_rollbacks_total` 正常采集。若开启[详细实验指标](metrics.md#experiment-metrics)，按版本检查主请求和镜像结果，并查看 `rgnix_experiment_metrics_overflow_total` 是否有观测缺失。指标标签中不应出现配对 ID 和提交哈希。
- [ ] **紧急止血演练：** 验证将 `params.json` 置 `"enabled": false`（或设置 Gateway 注解 `rgnix.io/experiments-disabled: "true"`）可立即停止镜像且不影响 100% 主流量。

## 4. 回滚方案

1. 执行 `helm rollback edge <revision>`（或将 `image.tag` 回退为 `1.1.0`）恢复控制器镜像。
2. **切勿执行 `kubectl delete crd routepolicies.rgnix.io`**——删除 CRD 会清空集群内全部 `RoutePolicy` 实例；保持向后兼容的 `v1beta1` CRD 即可。

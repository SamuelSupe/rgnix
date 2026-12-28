# 多副本配置发布状态

适用于 Kubernetes Ingress 和 Gateway 模式；独立模式不启用。

## Gateway `RoutePolicy.status` 状态收敛（v2.0 推荐）

在 Kubernetes Gateway 模式下，`rgnix gateway` 会自动将每个策略的收敛状态与摘要回写到 `RoutePolicy.status`（包括 `readyReplicas`、`observedScriptDigest`、`observedParamsDigest`、`rollbackActive`、`rollbackReason` 以及 `rgnix.io/Converged` 条件）。

`RoutePolicy` 和 `SecurityPolicy` 的 `readyReplicas` 只统计已确认加载当前配置的就绪副本。默认只能确认发布成功的本机。多副本等待需在每个副本上启用 `--report-replicas`（Helm 使用 `reportReplicas: true`）。控制器按 Pod UID 去重，核对 20 秒内的 Lease 心跳、期望和已观察到的输入摘要、运行配置及控制配置摘要。没有匹配报告时副本数为 0，收敛状态为 `Unknown`。双栈地址不会增加确认数。

`rgnix rgl wait` 按当前代次的状态等待指定数量的副本。移除脚本或参数后，控制器会清除对应摘要。以下命令等待至少两个副本确认。

```sh
rgnix rgl wait --k8s-namespace prod --route-policy query-exp \
  --expected-sha256 "$EXPECTED_SHA256" --replicas 2 --timeout-seconds 60
```

也可以通过 `rgnix mcp` 调用等效的 `rgnix_wait_ready` 工具，完整闭环见 [Agent 原生流量实验网关](agent-gateway.md)。

## 副本 Lease 上报与 `/v1/fleet`

使用 Helm 时设置 `reportReplicas: true`。直接启动控制器时使用 `--report-replicas`。分阶段灰度也复用该报告，并按需自动启用。Chart 始终提供控制器 namespace 的 Pod get/list 和 Lease get/list/create/update 权限，无需 Pod 写权限。

控制器通过 `--publish-service namespace/name` 的 selector 查找副本，`POD_NAME` 必须对应当前 Pod。每个 Pod 使用独立 Lease 写入配置摘要、控制配置摘要、已观测输入摘要、发布时间、就绪和拒绝状态。Lease 绑定 Pod UID，由 Kubernetes 随 Pod 回收。不同 Service、IngressClass 或 Gateway 绑定使用不同报告分组。不要让发布 Service 同时选中无关工作负载。

```sh
curl --fail -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9090/v1/fleet
```

`GET /v1/fleet` 仅允许全局 reader/writer，具名 namespace 身份不可查看其他租户所在副本的配置状态。返回 `target`、`replicas`、`converged`、`observed_at` 和观测年龄。每个副本包含 Pod/节点、发布时间、拒绝数量和一个最多 512 字符的 `rejection` 原因；完整诊断继续查看相应资源状态、Event 与该实例日志。`version` 是进程内序号，跨副本应比较 SHA-256 摘要。

| state | 含义 |
|---|---|
| converged | 已就绪，输入已处理，活动快照与控制配置一致，且没有拒绝项 |
| drifted | 副本的输入、活动配置或控制配置与查询实例不同 |
| rejected | 某个配置/依赖被拒绝，可能仍在服务上一有效插件 |
| reconciling | 最新输入尚未完成处理 |
| unready | Pod 或本地数据面未就绪 |
| stale | Lease 心跳落后超过 20 秒或领先超过 5 秒 |
| missing | 已发现 Pod，但没有有效的同 UID 报告 |

状态按健康优先级分类；例如一个尚未就绪的 Pod 首先显示 unready。每约 5 秒上报和读取，单轮 API 访问最多 8 秒。观测超过 20 秒也不会返回 `converged: true`。每组最多检查 256 个匹配 selector 的 Pod（包括 API 返回的终止记录）、1024 个存留 Lease；达到上限或 API 分页未取全时报告失败，不以部分列表声称收敛。API/RBAC 故障只使发布门禁失败，不中断已有业务流量。

## 发布脚本门禁

发布变更后，从一个已确认采用目标配置的实例 `/v1/config.sha256` 或 `/v1/fleet.target.active_sha256` 取得预期摘要，再等待所有发现的活动副本一致：

```sh
rgnix wait --admin-url http://127.0.0.1:9090 \
  --token-file /run/secrets/rgnix-admin-token \
  --expected-sha256 EXPECTED_64_HEX_SHA256 \
  --replicas 2 --timeout-seconds 90
```

成功输出状态 JSON、退出 0。配置拒绝、摘要不符、副本不足、陈旧心跳或超时均不能通过；鉴权/连接错误直接退出非零。令牌不放在命令行参数中。HTTPS 验证服务端证书，不跟随重定向或使用环境代理。

必须显式确认目标摘要对应刚提交的变更；直接读取任意旧副本的摘要不能证明新版本发布成功。`--replicas` 是最少数量，不会忽略超出的活动 Pod。终止中或已终止 Pod 不参与比较，其已接纳请求仍按原快照排空。报告依据 Service 发现，不能替代 Deployment 期望副本数；设置最少副本数可避免只剩一个存活实例时误判成功。

这是一致性观测与发布等待门禁，**不是跨副本原子提交协议**。watch 传播期间仍可能存在多个版本。外部依赖变化、控制文件投影和无效配置会延迟或阻止收敛。坏配置仍保留既有恢复语义，端点和资源撤销继续生效。

## 配置新鲜度契约与可选 Fail-Closed `SecurityPolicy`

默认情况下，Kubernetes API watch 短暂中断时，rgnix 会保留上一有效快照以优先保障业务可用性。对于要求严格约束 `SecurityPolicy` 与网关配置陈旧上限的高安全场景，可启用新鲜度观测与 fail-closed 契约：

- **单副本收敛代数与 watch 陈旧遥测**：
  - `rgnix_gateway_target_generation` 与 `rgnix_gateway_acknowledged_generation` 对照展示最新观测到的 Gateway 代次与已生效快照确认代次。
  - `rgnix_control_watch_unhealthy_seconds{kind}` 持续记录各类 Kubernetes 资源 watch（含 `SecurityPolicy`、`Gateway`、`HTTPRoute`、`Secret` 等）连续失联秒数。
  - `rgnix_config_fresh` 在所有关键 watch 同步且健康时为 `1`，任一关键 watch 失步或不健康时立即降为 `0`。`/v1/config` 同步返回 `freshness` 诊断块（`target_generation`、`acknowledged_generation`、`config_fresh`、`security_stale_seconds`、`stale_policy_rejections`）。
- **按需启用 fail-closed 新鲜度契约（`SecurityPolicy.spec.freshness`）**：
  ```yaml
  spec:
    locked: true
    mode: enforce
    freshness:
      maxStaleSeconds: 60   # 10..=86400
      onStale: failClosed   # 默认: retain
  ```
  配置 `onStale: failClosed` 后，一旦该副本的 `SecurityPolicy` watch 连续不健康达到 `maxStaleSeconds`，命中路由立即 fail-closed 返回 HTTP `503`（递增 `rgnix_stale_policy_rejections_total`，即便路由 WAF `mode` 为 `off` 同样生效），并在 watch 恢复健康后自动恢复放行。当 Gateway `SecurityPolicy` 设置 `locked: true` 时，子路由策略不可将 `failClosed` 降级为 `retain` 或拉长 `maxStaleSeconds`。
- **内建告警**：开启 Helm `metrics.defensePrometheusRule.enabled=true` 自动安装 `RgnixFleetNotConverged` 与 `RgnixSecurityPolicyWatchStale` 告警规则。

## 告警

[指标目录](metrics.md)包含固定状态标签的 `rgnix_fleet_replicas`、收敛、观测时间及失败计数；[告警示例](../examples/prometheus-alerts.yaml)包含持续不收敛与心跳过期规则。每个 Pod 单独抓取指标，不能轮询一个 ClusterIP 后将不同进程的计数器当作同一实例。

# 运维指标

可选 [XDP 管理员进程](xdp.md#metrics-and-otlp-packet-events)在独立的 `127.0.0.1:9191/metrics` 暴露内核放行/丢包、规则包数/字节数、观察模式、限速预算/竞争、状态容量、发布收敛及 OTLP 输出指标；这些指标不在 HTTP 进程的 9090 端口中。

独立服务、Ingress 和 Gateway 的管理端口均提供 Prometheus `/metrics`。Chart 提供独立的采集 Service、可选的 ServiceMonitor 及[示例告警规则](../examples/prometheus-alerts.yaml)。

## 接入

独立服务默认在 `127.0.0.1:9090` 提供 `/metrics`，可通过 `--admin` 修改。下面是与服务同机运行的 Prometheus 配置；规则文件使用仓库的 [prometheus-alerts.yaml](../examples/prometheus-alerts.yaml)：

```yaml
global:
  scrape_interval: 30s
  evaluation_interval: 30s
rule_files:
  - /etc/prometheus/rgnix-alerts.yaml
scrape_configs:
  - job_name: rgnix
    static_configs:
      - targets: ["127.0.0.1:9090"]
```

Helm 默认创建 `<release>-metrics` ClusterIP Service，9090 端口指向 Pod 的管理端口。业务 LoadBalancer Service 仍只提供 HTTP/HTTPS。已有 Prometheus Operator 时启用：

```sh
helm upgrade --install rgnix charts/rgnix -n rgnix --create-namespace \
  --set image.repository=YOUR_REGISTRY/rgnix --set image.tag=YOUR_BUILD \
  --set metrics.serviceMonitor.enabled=true \
  --set metrics.serviceMonitor.labels.release=YOUR_PROMETHEUS_RELEASE
```

`labels` 必须匹配 Prometheus 的 `serviceMonitorSelector`，Prometheus 的 `serviceMonitorNamespaceSelector` 也必须选中此命名空间。默认抓取间隔 30s、超时 10s，可设置 `metrics.serviceMonitor.interval/scrapeTimeout`；超时不得大于间隔。需要预先安装 Operator 和 ServiceMonitor CRD，Chart 不负责安装它们。详见 [ServiceMonitor API](https://prometheus-operator.dev/docs/api-reference/api/#servicemonitor)。

没有 Operator 时，可在 Prometheus 使用 Kubernetes 服务发现抓取每个 Pod：

```yaml
scrape_configs:
  - job_name: rgnix
    kubernetes_sd_configs:
      - role: endpoints
        namespaces:
          names: [rgnix]
    relabel_configs:
      - source_labels: [__meta_kubernetes_service_label_app_kubernetes_io_name, __meta_kubernetes_service_label_app_kubernetes_io_component, __meta_kubernetes_endpoint_port_name]
        action: keep
        regex: rgnix;metrics;metrics
      - source_labels: [__meta_kubernetes_namespace]
        target_label: namespace
      - source_labels: [__meta_kubernetes_pod_name]
        target_label: pod
```

Prometheus 的 ServiceAccount 需要对应命名空间的 Service、Endpoints、Pod `get/list/watch` 权限。不能只把多副本 Service 的 ClusterIP 当成一个静态目标，否则轮询会混合不同 Pod 的计数器。可设置 `metrics.enabled=false` 关闭 metrics Service；这不关闭进程内 `/metrics`。

指标与健康接口无需 token；`/v1/*` 仍按管理员身份鉴权。metrics Service 指向同一管理监听端口，应仅允许管理和采集网络访问。通过 OpenTelemetry Collector 的 Prometheus receiver 也可以把这些指标转发到第三方；内置 OTLP exporter 目前只推送日志和 traces，不直接推送 metrics。

## 指标目录

使用 `rgnix_tls_pqc_capable{engine}` 判断运行时 TLS 库是否支持混合密钥交换。用 `rgnix_tls_handshakes_total{direction,protocol,tls_version,kx_group,pqc}` 查看已完成握手的实际结果。配置见[混合后量子 TLS](tls-pqc.md)。

Counter 在进程重启时清零，使用 `rate()` 或 `increase()`；Gauge 是当前值。直方图提供 `_bucket`、`_sum`、`_count`，多副本分位数先聚合 bucket 再计算。以下目录包含新增和已有的主要运维指标；可选功能的序列在功能启用或发生事件后出现。

| 范围 | 指标 | 含义与标签 |
|---|---|---|
| 副本发布 | `rgnix_fleet_reporting_active`、`rgnix_fleet_converged`、`rgnix_fleet_observation_healthy`、`rgnix_fleet_observed_timestamp_seconds`、`rgnix_fleet_errors_total` | 启用 reportReplicas 或存在分阶段发布时自动上报；结合 reporting_active 与时间判断观测故障和陈旧数据 |
| 副本分布 | `rgnix_fleet_replicas{state}` | converged/drifted/rejected/reconciling/unready/stale/missing，固定七种状态，不含 Pod 名、原始路径或配置摘要标签 |
| 实例 | `rgnix_build_info{version,mode,arch,os}` | 恒为 1；`mode` 为 standalone/ingress/gateway |
| 运行内核 | `rgnix_engine_info{engine}` | 当前运行内核 hyper，恒为 1 |
| 可用性 | `rgnix_healthy`、`rgnix_ready` | 与 `/healthz`、`/readyz` 对应，1 正常/就绪；目标无法抓取请使用 Prometheus 的 `up` |
| 流量 | `rgnix_requests_total{status}`、`rgnix_request_seconds` | 完成请求数、完整请求耗时 |
| 路由 | `rgnix_route_requests_total{route,status_class}`、`rgnix_route_request_seconds{route}` | 按配置路由统计；不使用客户端原始路径 |
| gRPC | `rgnix_grpc_requests_total{route,grpc_status}` | RPC 完成状态 |
| 字节 | `rgnix_request_body_bytes_total`、`rgnix_response_body_bytes_total` | 下游实际读取/发送的 body 字节，在请求结束时入账；不含 HTTP 头、TLS 开销；响应压缩后计数 |
| 失败 | `rgnix_request_failures_total{source,reason}` | 代理错误，包含响应头发送后的失败；`source` 为 upstream/downstream/internal；原因采用固定分类，见下文 |
| 上游结果 | `rgnix_backend_requests_total{backend,result}`、`rgnix_upstream_errors_total` | 配置后端请求结果、上游错误总数 |
| 连接获取 | `rgnix_upstream_connect_seconds{backend,reused}` | 成功拿到上游连接的耗时，包括建连/TLS 或连接池复用；`reused=true/false`，失败连接不进入此直方图 |
| 响应头 | `rgnix_upstream_header_seconds{backend}` | 从选定上游到最终响应头的时间，含上传请求体；忽略 100/103 等临时响应，101 计一次 |
| 上游耗时 | `rgnix_upstream_request_seconds{backend}` | 从选定上游到整次请求结束，包含流式传输、下游背压和失败 |
| 端点 | `rgnix_backend_endpoints{backend,state}` | 当前端点总量、可选数、被动摘除数、主动检查未就绪数；`state=total/eligible/ejected/unready`，后两类可重叠 |
| 后端占用 | `rgnix_backend_inflight{backend}`、`rgnix_backend_inflight_limit{backend}` | 持有后端租约的请求数、后端并发上限；上限 0 表示不限 |
| DNS | `rgnix_backend_dns_age_seconds{backend}` | 域名上游上次成功 DNS 解析距今秒数，含初始配置解析；IP 上游不产生该序列 |
| 故障隔离 | `rgnix_upstream_ejections_total` | 连续传输失败引起的端点摘除次数 |
| 进程预算 | `rgnix_budget_in_use{budget}`、`rgnix_budget_limit{budget}` | 当前占用和容量，`budget=inflight/plugin/mirror/simulation`；请求槽不等于 TCP 连接数 |
| 拒绝 | `rgnix_rejected_requests_total{budget}` | 请求、插件、路由速率/并发或上传临时文件配额导致的拒绝；磁盘额度使用 `budget="upload_temp_bytes"` |
| 租户预算 | `rgnix_namespace_budget_in_use{tenant_namespace,resource}`、`rgnix_namespace_budget_limit{tenant_namespace,resource}` | 命名空间 request/plugin/auth/mirror 占用及配额，按进程计数，包含仍被运行快照保留的租户状态 |
| 租户拒绝 | `rgnix_namespace_rejections_total{namespace,resource}` | 命名空间 request/rate/plugin/auth/mirror 配额拒绝；保持原有 namespace 标签，遇抓取目标同名标签时由 Prometheus 改为 exported_namespace |
| 限流器 | `rgnix_limiter_entries{tenant_namespace}`、`rgnix_limiter_capacity{tenant_namespace}` | 已分配的速率/并发限流键数与容量；独立模式为 `_standalone` |
| 插件 | `rgnix_plugin_calls_total`、`rgnix_plugin_errors_total`、`rgnix_plugin_seconds` | 钩子执行次数、trap/非法决策数、执行耗时；请求阶段含实例化 |
| Body 路由 | `rgnix_body_inspection_seconds{mode,result}`、`rgnix_body_inspected_bytes_total{mode}` | full/prefix 预读的耗时、结果和成功提供给插件的字节数；`result=complete/truncated/timeout/too_large/error` |
| 快照 | `rgnix_config_version`、`rgnix_config_info{sha256}`、`rgnix_config_resources{kind}` | 本进程版本、当前内容摘要、监听/host/路由/后端/证书/脚本路由数量 |
| 更新 | `rgnix_reloads_total`、`rgnix_reload_errors_total`、`rgnix_config_last_success_timestamp_seconds` | 发布数、拒绝更新数、最近发布 Unix 时间；独立启动也设置成功时间 |
| 更新耗时 | `rgnix_config_update_seconds{source,result}` | SIGHUP 文件更新或 Ingress 重建与发布耗时；`source=file/ingress`，`result=success/error`；不含管理员回退和离线 preflight |
| 配置诊断 | `rgnix_config_diagnostics` | 当前 Ingress 诊断数量；保留旧路由并发布有效部分属于成功发布，仍需观察该值和 reload_errors |
| 控制策略 | `rgnix_control_reloads_total`、`rgnix_control_reload_errors_total`、`rgnix_control_domain_reloads_total{domain}`、`rgnix_control_domain_reload_errors_total{domain}`、`rgnix_control_auth_generation`、`rgnix_control_auth_healthy`、`rgnix_control_auth_fail_closed` | `auth`/`tenancy`/`metrics` 独立控制域重载结果，以及管理认证代数、健康度与陈旧/禁用 fail-closed 状态 |
| Operator 健康 | `rgnix_operator_live`、`rgnix_operator_ready`、`rgnix_operator_leader`、`rgnix_operator_watch_healthy`、`rgnix_operator_queue_depth`、`rgnix_operator_reconcile_success_total`、`rgnix_operator_reconcile_errors_total`、`rgnix_operator_lease_attempts_total{result}` | 多 Gateway Operator 存活、首次同步就绪度（与选主解耦）、Lease 选主、调谐队列深度与调谐成败指标（`/metrics`） |
| 恢复 | `rgnix_checkpoint_healthy`、`rgnix_checkpoint_errors_total` | 最近持久化状态和累计失败 |
| Watch | `rgnix_ingress_watch_streams{kind,state}` | 配置的、完成初始同步的、最近事件正常的 watch 数；`state=configured/synchronized/healthy`，多命名空间时可以大于 1 |
| Watch 事件 | `rgnix_ingress_watch_events_total{kind,event}`、`rgnix_ingress_watch_errors_total{kind}` | apply/delete/init/init_apply/init_done 事件数、watch 错误数 |
| Watch 时间 | `rgnix_ingress_watch_last_event_timestamp_seconds{kind}` | 最近成功事件时间，**不是心跳**；安静的集群可以长期没有事件 |
| 控制器资源 | `rgnix_ingress_cached_resources{kind}`、`rgnix_ingress_selected_resources` | 依赖过滤前的 watch 缓存资源数、选定 class 的 Ingress 数 |
| 选主 | `rgnix_ingress_leader`、`rgnix_ingress_lease_attempts_total{result}` | 最近确认的本地 Lease 是否仍在有效期内；结果 acquired/contended/error/timeout；用于观测，不替代 Lease 授权检查 |
| 状态回写 | `rgnix_report_errors_total` | Event/status API 失败或超时 |
| 发布流程 | `rgnix_rollout_stage{owner}`、`rgnix_rollout_state{owner,state}` | 当前 Ingress / Gateway Route 的 0 起始阶段（Gateway owner 加资源 kind 前缀），以及 paused/promoted/rolled_back/approval_pending 标志 |
| 发布回退 | `rgnix_traffic_rollbacks_total`、`rgnix_mirror_requests_total{result}` | 自动回退次数、镜像结果 |
| 外部指标门禁 | `rgnix_metric_gate_passed{gate}`、`rgnix_metric_gate_checked_timestamp_seconds{gate}` | 当前控制配置下的门禁结果、上次检查时间；未检查为 0，通过结果超过 60 秒不再算通过 |
| 证书 | `rgnix_certificate_expiry_timestamp_seconds{listener,host}`、`rgnix_certificate_valid{listener,host}` | TLS 证书到期时间、时间及域名校验结果 |
| 标签容量 | `rgnix_metric_labels`、`rgnix_metric_label_limit`、`rgnix_metric_label_overflow_total{kind}`、`rgnix_metrics_omitted{kind}` | 历史标签使用量/上限、合并到 overflow 的观测次数、当前状态省略对象数 |
| Linux 进程 | `process_cpu_seconds_total`、`process_resident_memory_bytes`、`process_virtual_memory_bytes`、`process_open_fds`、`process_max_fds`、`process_threads`、`process_start_time_seconds` | 由 `/proc` 采集本进程 CPU 累计秒、RSS/虚拟内存、FD、线程数及启动时间；非 Linux 不提供 |
| 日志/OTLP | `rgnix_*logs_dropped_total`、`rgnix_log_*`、`rgnix_otlp_*` | 队列、轮转、导出重试、失败、丢弃；完整字段见[文件日志](log-rotation.md#缓冲终止与观测)、[OTLP 日志](otlp.md)和[链路](tracing.md) |
| WAF 与主动蜜罐 | `rgnix_defense_evaluations_total{route,mode,action}`、`rgnix_defense_rule_hits_total{route,ruleset,severity}`、`rgnix_defense_eval_seconds`、`rgnix_defense_taint_entries{scope}`、`rgnix_defense_taint_evictions_total{scope}`、`rgnix_defense_tarpit_active`、`rgnix_defense_tarpit_overflow_total`、`rgnix_defense_honeypot_fallback_total{fallback}`、`rgnix_defense_xdp_bans_total{reason}`、`rgnix_defense_forensic_dropped_total`、`rgnix_defense_gossip_packets_total{direction,result}`、`rgnix_defense_response_feedback_total{route,trigger}` | 内建高速 WAF 与主动蜜罐遥测（严格低基数，绝不暴露源 IP、路径或载荷作为标签）；配套 Helm `metrics.defensePrometheusRule` 与 [Grafana 看板](../charts/rgnix/dashboards/defense-waf-honeypot.json)，详见[内建高速 WAF 与主动蜜罐防御](waf-honeypot.md) |

`reason` 固定为 `connect_timeout/tls_timeout/read_timeout/write_timeout/read/write/closed/request_timeout/body_limit/http_status/other`。它描述代理错误类别；业务返回的 4xx/5xx 应查看 HTTP 状态指标。客户端断开后可能仍已发送 200 响应头，不能仅依靠 HTTP 状态发现这类失败。

所有延迟与请求计数都以请求/阶段完成为界；SSE/WebSocket 长连接未结束时看预算占用，不能把其未入账的流量当成零流量。进程 CPU/RSS 不代表容器资源配额，容器限制、OOM、重启次数仍使用 kube-state-metrics/cAdvisor 等集群指标。

## 基数和抓取行为

路由/后端/命名空间历史计数标签共享 2048 个配置身份上限，超出合并为 `_overflow` 并增加溢出计数。路径、查询参数、客户端 IP、请求头值、body、token 和错误字符串均不作为指标标签。配置中的 host/namespace/owner 等仍会出现在对应运维指标中。

当前后端、租户、发布流程与证书指标默认跟随 `--max-metric-labels` 上限（亦可通过 `RGNIX_TELEMETRY_RUNTIME_MAX_OBJECTS` 独立覆盖，范围 `128..65536`），超出数量均记录到 `rgnix_metrics_omitted{kind}`（含 `kind="certificates"`）；外部门禁受配置的 128 项上限约束。当前状态在每次抓取时读取一个快照，删除的后端和发布对象立即消失。配置更新时，网关也会回收已移除的路由、后端和实验的相关计数器。租户状态可能随旧请求或发布历史保留。不同指标族之间不是事务快照，负载变化时允许微小时间差。

采集不发起 DNS、健康检查或 Kubernetes API 请求，也不改变路由、端点健康状态或发布阶段。并行抓取使用各自的当前状态样本，避免相互清空 GaugeVec。基数限制控制单个进程内存；Prometheus 长期存储还应配置目标标签、保留周期和采样预算，参见 [Prometheus instrumentation practices](https://prometheus.io/docs/practices/instrumentation/)。

`backend` 是配置解析后的键，例如 `app`、`http://app` 或包含 TLS 策略摘要的键；多个配置别名可能共享同一后端状态。按键关联请求与健康指标，避免把所有别名的端点数或在途数相加作为物理总量。仅配置命名空间配额的租户才产生 namespace budget 指标。

## 查询与告警

```promql
# 每秒完成请求数
sum(rate(rgnix_requests_total[5m]))

# 按路由聚合多个副本的 P95 秒数
histogram_quantile(0.95, sum by (le, route) (rate(rgnix_route_request_seconds_bucket[5m])))

# 每个 Pod/进程的在途请求占用比例
rgnix_budget_in_use{budget="inflight"} / rgnix_budget_limit{budget="inflight"}

# 每个后端成功连接获取中的连接池复用比例
sum by (job, instance, backend) (rate(rgnix_upstream_connect_seconds_count{reused="true"}[5m]))
/ sum by (job, instance, backend) (rate(rgnix_upstream_connect_seconds_count[5m]))

# 每秒 CPU 秒数，1 表示平均占用一个 CPU 核
rate(process_cpu_seconds_total{job="rgnix"}[5m])

# 最早到期的证书还剩多少天
(min(rgnix_certificate_expiry_timestamp_seconds) - time()) / 86400
```

[告警规则](../examples/prometheus-alerts.yaml)覆盖未就绪、5xx 比例、预算压力、空后端、更新拒绝、watch 故障、证书到期、日志丢弃和指标省略。阈值是起点，需按 SLO、发布窗口和证书周期调整；另配置 `up{job="rgnix"} == 0` 等采集不可达告警。不要以“最后 watch 事件很旧”单独判定控制器故障。

```sh
promtool check rules examples/prometheus-alerts.yaml
curl -fsS http://127.0.0.1:9090/metrics | promtool check metrics
```

## 准入与连接排空指标 { #admission-and-drain-lifecycle-metrics }

准入 TLS 提供 `rgnix_admission_certificate_expiry_timestamp_seconds`、`rgnix_admission_certificate_valid` 和 `rgnix_admission_certificate_reload_errors_total`，可用于证书到期与更新被拒告警。开始不可逆的连接排空后，`rgnix_draining` 变为 1。显式开启上报或分阶段发布要求上报时，`rgnix_fleet_reporting_active` 为 1。用它限定副本观测告警的触发条件，避免在上报关闭时误报。

## 实验性 Hyper 连接预算

所有构建均注册以下指标。仅 Hyper 业务监听器产生连接观测，管理端口不计入其预算；原生宿主服务心跳覆盖业务和控制服务。

| 指标 | 含义 |
|---|---|
| `rgnix_hyper_connections` | 当前连接数，包括握手、空闲持久连接和 WebSocket |
| `rgnix_hyper_connection_rejections_total` | 任意连接准入限额导致关闭的新连接总数 |
| `rgnix_hyper_pending_connections` | 正在握手或等待第一份 TCP 请求首部的连接数 |
| `rgnix_hyper_admission_rejections_total{reason}` | 固定原因 `process/ip/listener/handshake/handshake_ip` 的准入拒绝数 |
| `rgnix_hyper_accept_errors_total{reason}` | TCP accept 错误；`resources/transient` 退避重试，`fatal` 触发宿主退出 |
| `rgnix_hyper_tls_handshake_errors_total` | 下游 TLS 握手失败次数 |
| `rgnix_runtime_service_healthy{service}` | 原生服务 reactor 心跳是否在配置期限内更新；所有已注册服务正常才能通过健康/就绪检查 |
| `rgnix_runtime_service_heartbeat_age_seconds{service}` | 各原生服务最后心跳的年龄，服务名称由启动配置限定 |
| `rgnix_runtime_wakeup_lag_seconds{service}` | 仅在 Hyper 启用 `--hyper-wakeup-probe` 后采样的唤醒延迟直方图；`reference` 为独立线程，其余为已注册原生服务。1 ms 诊断采样会增加开销，不代表请求耗时或宿主暂停的直接证据 |

上游连接获取仍使用 `rgnix_upstream_connect_seconds{backend,reused}`，包含真实池复用标记。详见 [Hyper 数据面](hyper-experimental.md)。


请求、路由和上游的热 counter/histogram 使用有界 producer 分片。Hyper
按所有 H1/H2 监听器的 worker 数量分配独立编号；HTTP/3 运行时另有专用
范围，线程退出时归还编号，以便阻塞线程回收后重新启动仍不碰撞。控制服务
不写这些业务指标，因此不额外占用业务分片。每个监听器仍受 1–256 worker 限制，总分片数不再截断为 256。
控制任务使用自动映射。分片内仍用原子操作，抓取时
合并相同标签的 counter、histogram count/sum 和累计 buckets，不增加 worker
标签、不延迟 flush、不删除全局或路由耗时，也保留复用连接的 acquisition
分布。抓取跨指标本来就不是全局原子快照；分片会增加随监听器和运行时线程
数量增长的内部存储和抓取工作，尚无硬件 HITM 或稳定吞吐收益结论。

普通 Hyper H1 在取得最终响应头时记录接收时间，同时用于响应头耗时与
已完成连接的闲置过期计算；响应头耗时不再包含随后归还连接池的工作。
流式响应仍以实际 body 完成时刻开始计算闲置过期，所有精确超时保持原规则。

## 流量实验与镜像指标 { #experiment-metrics }

默认关闭详细指标（`metrics.experiments.enabled=false`），保留 `rgnix_experiment_requests_total{route,variant,traffic_type,status_class}`，统计带版本信息的 Gateway 主流量和灰度流量。开启详细指标后，可将每个镜像候选版本与线上版本对比。把以下配置加入 Helm values，或在网关进程设置 `RGNIX_EXPERIMENT_METRICS=true` 并重启。这个开关只控制指标采集。启用镜像的步骤见[流量实验指南](agent-gateway.md)。

```yaml
metrics:
  experiments:
    enabled: true
    includeExperimentId: true
    includeVariant: true
    includeTrafficType: true
    includeWarmup: true
    maxActiveExperiments: 100
    maxSeriesGroups: 512
```

公共标签包括 `route`、`experiment_id`、`variant`（取 Service 的 `rgnix.io/variant` 标签，缺省取 Service 名）、`traffic_type`（`primary`、`canary`、`shadow`）和 `warmup`（`true`、`false`）。四个 `include*` 选项默认为 `true`，设为 `false` 可省略对应标签并合并该维度的统计。环境变量统一使用 `RGNIX_EXPERIMENT_METRICS_` 前缀，后缀分别为 `INCLUDE_EXPERIMENT_ID`、`INCLUDE_VARIANT`、`INCLUDE_TRAFFIC_TYPE`、`INCLUDE_WARMUP`。

实验 ID 使用 1–128 字节且不含控制字符的稳定标识。优先取 `params.json` 的 `experiment_id`，其次取 `RoutePolicy.spec.traffic.experimentId`，后者缺省取策略的 `revision`。请求 ID、配对 ID、任务 ID 和提交哈希均不作为指标标签。

开启后，原请求计数器也会包含镜像结果。统计线上流量时保留 `traffic_type` 标签，加上 `{traffic_type=~"primary|canary"}` 过滤条件。保留 ID 标签时，普通线上请求继续计入 `experiment_id=""`。设置 `includeExperimentId: false` 后，计数器仅统计有 ID 的实验。详细指标只统计带有效实验 ID 的 Gateway 上游请求。缓存命中、上游选择前的本地响应、原始 CONNECT 隧道及取证流量不计入。

| 指标 | 含义 |
|---|---|
| `rgnix_experiment_requests_total` | 公共标签加 `status_class`。主流量和灰度流量每个上游请求计一次，合并重试。每个已派发的镜像单独计数。HTTP 500 计入 `5xx`，无就绪端点或传输失败计入 `error`，上游超时计入 `timeout`。主流量和灰度请求在等待响应头时被取消计入 `cancelled`。 |
| `rgnix_experiment_request_duration_seconds` | 带公共标签的直方图。从选择上游端点开始，收到响应头、失败或取消时结束，不含响应体传输时间。 |
| `rgnix_experiment_request_bytes_total` | 带公共标签。主流量和灰度流量统计截至本次计时结束已读取的请求体字节数，镜像统计脱敏后提交给上游的请求体字节数。 |
| `rgnix_experiment_inflight` | 带公共标签。当前等待上游响应头或失败结果的请求数。 |
| `rgnix_experiment_mirror_dropped_total` | 公共标签加 `reason`（`budget`、`body_limit`、`policy`、`protocol`、`loop`、`redaction`、`cancelled`）。按候选版本记录丢弃次数，排除采样未命中和取证流量。 |
| `rgnix_experiment_active` | 按 `route` 和可选的 `experiment_id` 展示活跃状态。运行中为 1，过期或回滚后为 0。下一次配置发布会移除已停用的实验。 |
| `rgnix_experiment_metrics_overflow_total{reason}` | 发布配置时记录无效 ID（`invalid_id`）、实验或路由超限（`experiments`、`routes`）。请求期间记录超出标签组合上限的观测（`groups`）。业务请求仍正常处理。 |

每个网关进程默认最多记录 100 个实验 ID（`MAX_ACTIVE_EXPERIMENTS`，范围 1–1024）和 512 种公共标签组合（`MAX_SERIES_GROUPS`，范围 1–4096），环境变量前缀同上。后者也限制实验路由数。一个路由的一个基线版本和两个镜像版本，分别经过预热和正式阶段，默认共需 6 个组合。每种组合还会按状态类别、丢弃原因和直方图桶展开成多条时间序列。网关随配置变更回收已停用的实验序列，Prometheus 中的历史样本遵循其保留策略。超限时，已分配的组合继续计数，新组合的观测会被跳过。看板按原因展示指标溢出和镜像丢弃的累计值，进程重启、实例变化或实验回收可能使累计值下降。

导入 [AutoLoop Grafana 看板](../charts/rgnix/dashboards/autoloop-experiments.json)，选取实验及路由。保留 `warmup` 标签时，默认的 **Measured** 会排除预热请求。已关闭的维度请将筛选器设为 **All**。下列 PromQL 保留全部可选标签并排除预热流量，使用时替换示例 ID。第一条按结果统计每秒请求数，第二条计算 P95 耗时，单位为秒。

```promql
sum by (route, variant, traffic_type, status_class) (
  rate(rgnix_experiment_requests_total{experiment_id="observability-query-opt-001",warmup="false"}[5m])
)
```

```promql
histogram_quantile(0.95, sum by (le, route, variant, traffic_type) (
  rate(rgnix_experiment_request_duration_seconds_bucket{experiment_id="observability-query-opt-001",warmup="false"}[5m])
))
```

主流量计数包含可能未被镜像采样的请求。要逐个请求对比，请用 `rgnix.pair_id` 关联链路。以下运维指标独立于详细实验指标开关。

| 指标 | 含义 |
|---|---|
| `rgnix_mirror_requests_total{result}` | 汇总镜像传输结果。收到任意 HTTP 响应均记为 `sent`，包括 500。`error` 包含超时，`skipped` 表示跳过，`budget_dropped` 表示超出预算。 |
| `rgnix_budget_in_use{budget="mirror"}` / `rgnix_budget_limit{budget="mirror"}` | 当前在途镜像请求数与进程级镜像并发上限 |
| `rgnix_namespace_budget_in_use{resource="mirror"}` / `rgnix_namespace_rejections_total{resource="mirror"}` | 按命名空间统计的镜像并发占用与配额拒绝次数 |
| `rgnix_plugin_calls_total`、`rgnix_plugin_errors_total`、`rgnix_plugin_seconds` | RGL 钩子调用、trap/越权拦截与执行耗时（使用无脚本声明式 `params.json` 或 `enabled: false` 时零 Wasm 调用） |
| `rgnix_traffic_rollbacks_total` | 触发自动流量回滚次数（同步回写 `RoutePolicy.status.rollbackActive`） |

## Linux `io_uring` 指标 { #linux-io-uring-metrics }

所有构建均注册以下指标；未启用 `io-uring` 特性、非 Linux 平台或运行时探测回退时，对应启用状态 Gauge 为 `0` 并通过 `reason` 标签说明原因。配置选项见 [Hyper 数据面 — Linux `io_uring` 异步 I/O](hyper-experimental.md#linux-io-uring)。

| 指标 | 类型 | 含义 |
|---|---|---|
| `rgnix_io_uring_enabled{reason}` | Gauge | 数据面 worker 的 `io_uring` 异步文件 I/O 是否激活（1=启用，0=回退/关闭） |
| `rgnix_io_uring_net_enabled{reason}` | Gauge | 实验性 `io_uring` 网络 I/O 是否激活（1=启用，0=回退/关闭） |
| `rgnix_io_uring_submissions_total` | Counter | 已提交的 `io_uring` SQE 总数 |
| `rgnix_io_uring_completions_total` | Counter | 已收割的 `io_uring` CQE 总数 |
| `rgnix_io_uring_cancelled_ops_total` | Counter | 因 Future drop 触发取消的在途 `io_uring` 操作总数 |
| `rgnix_io_uring_errors_total` | Counter | 以 OS 错误完成的 `io_uring` 操作总数 |
| `rgnix_io_uring_accepts_total` | Counter | 通过 `io_uring` multishot `accept` 接收的 TCP 连接总数 |
| `rgnix_io_uring_recv_bytes_total` | Counter | 通过 `io_uring` 网络 `recv`/`recv_multi` 读取的字节总数 |
| `rgnix_io_uring_send_bytes_total` | Counter | 通过 `io_uring` 网络 `send`/`send_zc` 发送的字节总数 |
| `rgnix_io_uring_send_zc_total` | Counter | 在 `io_uring` 套接字上提交的零拷贝 `send_zc` 操作总数 |
| `rgnix_io_uring_buf_ring_enobufs_total` | Counter | `io_uring` provided buffer ring 暂时耗尽（`ENOBUFS`）的次数 |

## Gossip 限流与配置新鲜度指标（v2.3.1）

| 指标 | 类型 | 含义 |
|---|---|---|
| `rgnix_ratelimit_gossip_packets_total{direction,result}` | Counter | 认证 `RGL1` 分布式限流 Gossip 收发包计数（`ok`/`error`/`invalid`/`replay`），与 WAF 污点 `rgnix_defense_gossip_packets_total` 独立计数 |
| `rgnix_gossip_peers_configured` | Gauge | 当前配置或通过 Kubernetes EndpointSlice 发现的远端 Gossip 对端总数 |
| `rgnix_gossip_peers_healthy` | Gauge | 在存活 TTL（默认 15s）内收到认证报文的健康对端数量 |
| `rgnix_gossip_last_rx_timestamp_seconds` | Gauge | 最近一次收到任意对端认证 Gossip 报文的 Unix 时间戳 |
| `rgnix_ratelimit_gossip_degraded` | Gauge | Gossip 限流已启用且存在配置对端，但健康对端为 `0`（已降级为本地执行）时为 `1` |
| `rgnix_gateway_target_generation` | Gauge | 本副本观测到的最新 Kubernetes `Gateway` `metadata.generation` |
| `rgnix_gateway_acknowledged_generation` | Gauge | 本副本已编译并发布到活动快照的最新 Kubernetes `Gateway` 代次 |
| `rgnix_control_watch_unhealthy_seconds{kind}` | Gauge | 各类 Kubernetes 资源 watch（如 `SecurityPolicy`、`Gateway`、`HTTPRoute`、`Secret`）连续不健康的持续秒数 |
| `rgnix_config_fresh` | Gauge | 所有关键 Kubernetes watch 均同步且健康时为 `1`，任一关键 watch 失步或不健康时为 `0` |
| `rgnix_stale_policy_rejections_total` | Counter | 启用 `SecurityPolicy.spec.freshness`（`onStale: failClosed`）后因超过 `maxStaleSeconds` 被拒绝（HTTP `503`）的请求总数 |

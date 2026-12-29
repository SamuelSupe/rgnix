# 本地限流、Gossip 分布式限流（`RGL1`）与 Envoy RateLimitService { #本地限流与标准-envoy-ratelimitservice-grpc-v3 }

`rgnix` 提供三种互补的限流模式：

1. **进程级本地令牌桶（`scope=local`，默认）**。配置后，路由限速和命名空间总速率预算由各进程独立执行。
2. **零依赖多副本 Gossip 软一致分布式限流（`scope=gossip`、`RGL1`，v2.2+）**。多副本复用带 HMAC-SHA256 认证的 UDP Gossip 网格（`--taint-gossip-listen`、`--taint-gossip-peer`、`--taint-gossip-secret-file`）同步路由令牌消耗增量，无需部署 Redis 或任何外部服务。独立模式使用 `rgnix_limit_rate RPS [burst=N] [key=...] scope=gossip`，Gateway 模式使用 `RoutePolicy.spec.rateLimit.local.scope: gossip`。启用后 `/v1/config.rate_limit_scope` 汇报 `gossip`，自动丢弃伪造 UDP 包，各路由独立隔离，重启节点入网后即时收敛。
3. **外置强一致分布式路由限流（Envoy RateLimitService gRPC v3）**。rgnix 支持通过明文 HTTP/2（`h2c`、`http://`）或 TLS HTTP/2（`https://`，支持自定义 CA）调用 Envoy v3 `ShouldRateLimit`，并对逗号分隔多端点及 DNS 多记录（如 Kubernetes Headless Service）做逐节点 HTTP/2 轮询负载均衡。若集群使用非 `cluster.local` 的自定义域名后缀，可设置 `RGNIX_K8S_CLUSTER_DOMAIN`（或 `KUBERNETES_CLUSTER_DOMAIN`）让 Kubernetes Service DNS 与跨命名空间 `ReferenceGrant` 校验适配自定义域名；若集群 Pod/Service 网段位于 CGNAT `100.64.0.0/10`（如 AWS EKS 自定义 VPC、kops、Gardener、ACK），可通过 `RGNIX_RLS_ALLOW_CIDRS` 显式放行指定 CIDR（云元数据 `169.254.169.254`、`100.100.100.200` 与 `fd00:ec2::254` 始终强制阻断）。响应头透传同时支持传统 `X-RateLimit-*` 与 IETF 草案 `RateLimit-*` 标准头。多个副本连接同一组限流服务共享精确计数。调用失败时可放行（`open`）、返回 503（`closed`），或回退至本地令牌桶（`local`）。[配置示例](route-policy.md#standard-envoy-ratelimitservice-grpc-v3)

路由本地与 Gossip 限流使用 `rgnix_limit_rate` / `rgnix_limit_conn`，外置分布式限流使用 `rgnix_external_rate_limit`（独立模式）、`RoutePolicy.spec.rateLimit.external`（Gateway API CRD）或 `rgnix.io/external-rate-limit`（注解）。命名空间总速率继续由管理员 tenant policy 的 `requests_per_second` / `burst` 配置。详见[产品能力](product-features.md)和[平台策略](platform-policies.zh-CN.md)。

使用纯本地桶（`scope=local`）时，N 个副本的总速率可达 N 倍单副本限额；`scope=gossip` 无需外部依赖即可在多副本间实现软一致协同（单个同步周期内允许极小瞬时误差）；需要跨副本强一致共享额度时，推荐接入标准 Envoy RateLimitService，或在部署入口统一执行策略。

## Gossip（`RGL1`）故障契约与降级可观测性

`scope=gossip` 面向**健康低延迟集群网络下的软一致防滥用限流**，而非网络分区下仍保持严格精确的计费账本或强一致配额：

- **心跳保活与对端存活探测**：副本每 100 ms 批量刷新限流增量（`RGNIX_RATELIMIT_GOSSIP_FLUSH_MS`），并每 5 秒发送 62 字节认证 `RGL1` 心跳包（`n = 0`，`RGNIX_GOSSIP_HEARTBEAT_MS`）；超过 15 秒（`RGNIX_GOSSIP_PEER_TTL_MS`）未收到认证报文的对端标记为不健康。
- **丢包、分区与重启语义**：
  - 发生偶发 UDP 丢包时，丢失的增量会导致对应窗口内短暂放宽（软超调），不会阻塞请求或卡死令牌桶。
  - 发生网络分区（所有配置对端超过存活 TTL 失联）时，各节点自动降级为继续执行**本地**令牌桶限流，并将 `rgnix_ratelimit_gossip_degraded` 置为 `1`、`/v1/config.effective_rate_limit_mode` 切换为 `"local_degraded"`。
  - 副本重启后使用新的随机 `origin_id` 与初始序号 `1` 入网，对端自动接纳并重新收敛，无需人工介入。
- **独立遥测与状态面**：
  - Prometheus 指标：`rgnix_ratelimit_gossip_packets_total{direction,result}`、`rgnix_gossip_peers_configured`、`rgnix_gossip_peers_healthy`、`rgnix_gossip_last_rx_timestamp_seconds` 及 `rgnix_ratelimit_gossip_degraded`（与 WAF 污点 `rgnix_defense_gossip_packets_total` 完全解耦）。
  - `/v1/config` 输出 `effective_rate_limit_mode`（`"local"`、`"local_degraded"` 或 `"gossip"`）以及 `gossip` 健康摘要（`configured_peers`、`healthy_peers`、`last_rx_unix`、`degraded`）。
  - 当控制器未启用 Gossip 网格而 Gateway 路由配置了 `scope: gossip` 时，路由状态会自动附加 `rgnix.io/RateLimitDegraded`（`reason: GossipDisabled`）条件。
  - Helm 内置 `PrometheusRule` 提供 `RgnixRateLimitGossipDegraded` 告警规则。
- **何时改用外部 RLS**：凡需严格多租户 SLA 限额、商业 API 计量或分区时 fail-closed（`failure: closed`）的场景，均应接入标准 Envoy RateLimitService。

从使用 Redis 协调器的版本升级时：

1. 移除 `--global-rate-limit-file`。新二进制会拒绝这个旧参数。
2. 移除 Helm 的 `globalRateLimit` 配置及其专用 Secret。Chart 会拒绝仍指定协调器 Secret 的旧 values，避免静默改变限流范围。
3. 按需切换为 `scope=gossip`（零依赖多副本软一致）或 Envoy RateLimitService（强一致外置），或按副本数重新分配本地限额。
4. 更新监控：共享协调器的 `rgnix_global_rate_limit_*` 指标不再提供；使用现有请求拒绝、命名空间拒绝和限流器容量指标。启用 Gossip 限流时 `/v1/config.rate_limit_scope` 为 `gossip`，否则为 `process`。

离线请求模拟使用独立的本地令牌桶和可选的 RLS 模拟结果，实际配额不受影响。

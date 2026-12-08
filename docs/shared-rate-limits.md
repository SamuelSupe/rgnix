# 本地限流与 Envoy RateLimitService { #本地限流与标准-envoy-ratelimitservice-grpc-v3 }

`rgnix` 提供两种互补的限流模式：

1. **进程级本地令牌桶**。配置后，路由限速和命名空间总速率预算由各进程独立执行。
2. **外置分布式路由限流**。rgnix 支持通过明文 HTTP/2（`h2c`、`http://`）或 TLS HTTP/2（`https://`，支持自定义 CA）调用 Envoy v3 `ShouldRateLimit`，并对逗号分隔多端点及 DNS 多记录（如 Kubernetes Headless Service）做逐节点 HTTP/2 轮询负载均衡。多个副本可连接同一组限流服务，由该服务管理共享计数。调用失败时可以放行（`open`）、返回 503（`closed`），或使用事先配置的本地令牌桶（`local`）。[配置示例（英文）](route-policy.md#standard-envoy-ratelimitservice-grpc-v3)

路由本地限流继续使用 `rgnix_limit_rate` / `rgnix_limit_conn`，外置分布式限流使用 `rgnix_external_rate_limit`（独立模式）、`RoutePolicy.spec.rateLimit.external`（Gateway API CRD）或 `rgnix.io/external-rate-limit`（注解）。命名空间总速率继续由管理员 tenant policy 的 `requests_per_second` / `burst` 配置。详见[产品能力](product-features.md)和[平台策略](platform-policies.zh-CN.md)。

使用纯本地桶时，有 N 个副本时部署总速率可能达到 N 倍的每副本限额，burst 也分别计算。扩缩容会改变总额度，进程重启会重新初始化本地桶。需要跨副本严格共享额度时，推荐接入上述标准 Envoy RateLimitService 协议，或在部署入口统一执行策略。

从使用 Redis 协调器的版本升级时：

1. 移除 `--global-rate-limit-file`。新二进制会拒绝这个旧参数。
2. 移除 Helm 的 `globalRateLimit` 配置及其专用 Secret。Chart 会拒绝仍指定协调器 Secret 的旧 values，避免静默改变限流范围。
3. 按副本数重新分配路由和命名空间限额；旧 scope、dependency failure mode、Redis timeout 和共享键容量不再参与请求处理。
4. 更新监控：共享协调器的 `rgnix_global_rate_limit_*` 指标不再提供；使用现有请求拒绝、命名空间拒绝和限流器容量指标。`/v1/config.rate_limit_scope` 为 `process`。

离线请求模拟使用独立的本地令牌桶和可选的 RLS 模拟结果，实际配额不受影响。

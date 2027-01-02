<p align="center">
  <a href="README.md">English</a> ·
  <a href="https://samuelsupe.github.io/rgnix/zh/">官网</a> ·
  <a href="https://samuelsupe.github.io/rgnix/assets/film/rgnix-red.mp4"><strong>▶&nbsp;观看短片（1:30）</strong></a> ·
  <a href="#3-分钟快速上手">快速上手</a> ·
  <a href="#cli-一览">命令行</a> ·
  <a href="#文档目录">文档目录</a>
</p>

<p align="center">
  <a href="https://samuelsupe.github.io/rgnix/zh/"><img src="docs/assets/readme-hero.zh-CN.webp" alt="rgnix — Agent 原生流量与安全网关" width="100%"></a>
</p>

<p align="center">
  <img src="docs/assets/agent-rgnix-flow.png" alt="rgnix AutoLoop 流量实验架构。镜像期间，V1 响应用户请求，rgnix 将请求异步复制给 V2 和 V3。只有发布控制器能调整线上流量权重。" width="100%">
</p>

<p align="center">
  <a href="docs/releases/v2.4.0.zh-CN.md"><img height="17" src="https://img.shields.io/badge/%E7%89%88%E6%9C%AC-v2.4.0-86081b?style=flat-square&amp;labelColor=570312" alt="v2.4.0"></a>
  <a href="Cargo.toml"><img height="17" src="https://img.shields.io/badge/Rust-2024-86081b?style=flat-square&amp;labelColor=570312" alt="Rust 2024 版"></a>
  <a href="LICENSE"><img height="17" src="https://img.shields.io/badge/%E8%AE%B8%E5%8F%AF-Apache_2.0-86081b?style=flat-square&amp;labelColor=570312" alt="Apache 2.0"></a>
  <a href="https://github.com/SamuelSupe/rgnix/actions/workflows/ci.yml"><img height="17" src="https://img.shields.io/github/actions/workflow/status/SamuelSupe/rgnix/ci.yml?branch=main&amp;label=CI&amp;style=flat-square&amp;labelColor=570312&amp;color=86081b" alt="CI"></a>
</p>

**rgnix** 管理 Kubernetes 流量，用镜像请求验证新版本，并通过内置 WAF 拦截攻击。同一个 Rust 二进制文件既能作为 Gateway API 或 Ingress 控制器运行，也能通过 Operator 管理多个网关，或独立运行 HTTP 反向代理。[能力与边界](#能力与边界)

## 为什么选择 rgnix

<img src="docs/assets/mark.svg" width="16" alt=""> &nbsp;**[安装指南](docs/install-binary.md)** · 校验 Linux 安装包并启动示例服务。

<img src="docs/assets/mark.svg" width="16" alt=""> &nbsp;**[Gateway API](docs/gateway-api.zh-CN.md)** · 将 HTTP、gRPC、TLS 和 TCP 流量路由到 Kubernetes 服务。

<img src="docs/assets/mark.svg" width="16" alt=""> &nbsp;**[WAF 与主动蜜罐](#内建高速-waf-与主动蜜罐)** · 过滤请求，将可疑流量引导至隔离的蜜罐后端。

<img src="docs/assets/mark.svg" width="16" alt=""> &nbsp;**[Agent 流量实验](#agent-原生流量实验网关)** · 用镜像请求验证候选版本，由原服务继续响应用户请求。

## 3 分钟快速上手

从 [v2.4.0 正式版](https://github.com/SamuelSupe/rgnix/releases/tag/v2.4.0) 下载 Linux amd64 或 arm64 安装包，按[安装指南](docs/install-binary.md)用 `SHA256SUMS` 校验并启动示例服务。

部署到 Kubernetes 时，使用签名镜像 `ghcr.io/samuelsupe/rgnix:2.4.0` 和 `2.4.0` 版 Helm Chart `oci://ghcr.io/samuelsupe/rgnix/charts/rgnix`。以下命令均在仓库根目录执行。

### 方式一：Kubernetes Gateway API（单 Gateway 或多 Gateway Operator）

安装 Gateway API v1.6.1 和三个 rgnix CRD。示例使用一个预先配置的网关。如需由 Operator 自动创建多个网关的数据面，将 `--set mode=gateway` 改为 `--set mode=operator`。

```sh
kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.6.1/standard-install.yaml
kubectl apply --server-side -f charts/rgnix/crds/rgnix.io_routepolicies.yaml
kubectl apply --server-side -f charts/rgnix/crds/rgnix.io_securitypolicies.yaml
kubectl apply --server-side -f charts/rgnix/crds/rgnix.io_gatewayproxyconfigs.yaml

helm upgrade --install edge oci://ghcr.io/samuelsupe/rgnix/charts/rgnix \
  --version 2.4.0 -n edge --create-namespace \
  --set mode=gateway \
  --set gateway.className=edge \
  --set shutdown.enabled=true \
  --set storage.cache.enabled=true \
  --set storage.uploadTemp.enabled=true \
  --set metrics.defensePrometheusRule.enabled=true
```

<details>
<summary><strong>可选步骤 · 在 Kubernetes 中验证 Agent 流量实验</strong></summary>

运行示例前，请确保集群中已有 `observability` 命名空间。清单包含带版本标签的 Service、候选后端权重为零的 `HTTPRoute`、配置了 `allowProxy: false` 和 `MirrorGuard` 的 `RoutePolicy`、最小权限 RBAC `Role` 和独立的 ConfigMap。

```sh
kubectl apply -f examples/agent-experiment-gateway.yaml

# 用 jq 从路由契约中提取两个 ConfigMap 里的脚本和参数。
rgnix rgl inspect --k8s-namespace observability --route query-node > contract.json
jq -ej '.current_script' contract.json > route.rgl
jq -e '.current_params' contract.json > params.json
rgnix rgl verify route.rgl --contract contract.json --params params.json --fuzz 100 > verify.json

# 等待两个网关副本上报校验通过的脚本摘要。
rgnix rgl wait --k8s-namespace observability --route-policy query-node-policy \
  --expected-sha256 "$(jq -er 'select(.ok) | .sha256' verify.json)" --replicas 2
```

AI Coding Agent（Antigravity、Claude Code、Cursor、Codex CLI）可直接挂载 `rgnix mcp` 或安装仓库内置的 [`rgnix-traffic-experiment`](.agents/plugins/rgnix-traffic-experiment/README.md) 插件。

正式版另附两个可选插件包，分别是 `rgnix-traffic-experiment-plugin.tar.gz` 和 `rgnix-waf-defense-plugin.tar.gz`。

</details>

### 方式二：独立 NGINX 风格代理（含正则与 Rewrite）

```sh
# 在 Linux 构建（发行构建使用 Rust 1.100.1、cmake、pkg-config；纯 rustls + aws-lc-rs 单栈，零 OpenSSL 依赖）
# 在 Linux 上安装 clang 可内嵌预编译 CO-RE XDP 目标矩阵（可通过 RGNIX_XDP_REQUIRE_BUILTIN=1 强制校验）
cargo build --release --locked --features http3,jemalloc,io-uring

# 也可按部署角色通过细粒度 Cargo features 构建裁剪二进制：
#   精简数据面代理（不含 kube/wasmtime/aya/otlp/UI）：
#     cargo build --release --locked --no-default-features --features http3,jemalloc,io-uring --bin rgnix-proxy
#   轻量 Kubernetes Operator（不含 wasmtime/http3/aya/otlp/UI）：
#     cargo build --release --locked --no-default-features --features kubernetes,jemalloc --bin rgnix-operator
#   独立 CLI 与 MCP 工具：
#     cargo build --release --locked --no-default-features --features cli-tools,wasm-jit,kubernetes --bin rgnixctl

# 校验并运行示例（含正则 location、rewrite 与 RGL 插件）
./target/release/rgnix check -c examples/rewrite-regex.conf
./target/release/rgnix check -c examples/nginx.conf
./target/release/rgnix serve -c examples/nginx.conf
# 在另一个终端执行
curl --fail http://localhost:8080/health
```

健康检查应返回 `ok`。

容器运行与二进制校验说明见 [安装与部署指南](docs/deployment.md) 和 [发行流程](docs/releases.zh-CN.md)。

## 内建高速 WAF 与主动蜜罐

通过 [`SecurityPolicy`](docs/waf-honeypot.zh-CN.md) 为网关和路由统一设置安全基线。内置 WAF 检查请求后，可按策略记录、拦截或将可疑流量引导至隔离的蜜罐。

[防护指南](https://samuelsupe.github.io/rgnix/zh/waf-honeypot/) · [策略示例](examples/security-policy-waf-honeypot.yaml) · [防护插件](.agents/plugins/rgnix-waf-defense/README.md)

<details>
<summary><strong>请求检查、诱饵和策略控制</strong></summary>

[WAF 测试](docs/waf-honeypot.zh-CN.md)记录的约 **60 ns/次** 是正常 API GET 请求通过 SIMD 预过滤器的耗时。端到端延迟还包括路由和上游处理。

1. **请求检查** — 零分配清洁流量预过滤 + 线性时间抗绕过归一化（2 轮百分号/HTML 解码、任意 `/*...*/` SQL 内联注释拆分还原、8 KiB 重叠窗口扫描）与 8 套规则集（`sqli`、`xss`、`path-traversal`、`rce`、`ssrf`、`java-rce`、`xxe-ssti`、`scanner`），支持 JSON 键名/深度（`PL2`）、`multipart/form-data` 文本表单与危险上传文件名（`WAF-UPLOAD-001`）、表单键名全检及 gRPC 二进制体跳过。
2. **主动蜜罐、内置诱饵包、金丝雀 Cookie 与异步 Tarpit** — 开箱内置 5 套诱饵包（`cloud-creds`、`k8s-secrets`、`git-devops`、`cms-admin`、`api-swagger`）、`ConfigMap` 自定义诱饵、跨 IP 追踪攻击者的无状态 HMAC-SHA256 **金丝雀 Cookie 绊线**、独立预算异步 **Tarpit**，以及透明 **蜜罐后端牵引**（严格隔离共享 HTTP 缓存、fail-closed 拒绝 `CONNECT`/`WebSocket` 隧道并豁免灰度错误预算）。
3. **双作用域 TTL 污点表与多副本 UDP Gossip** — 有界 64 分片 TTL 污点表（默认 `gateway` 共享，可选单 `route` 隔离）、NAT 友好复合污点键（`ip`、`ip_ua`、`ip_header`、`cookie`）+ `noXdpBanCidrs`、404/401/403 响应阶段污点反馈、带洪泛限流的 HMAC-SHA256 多副本 UDP Gossip，以及一键应急解封（`DELETE /v1/defense/taint` + XDP `DELETE /v1/bans`）。
4. **独立 `SecurityPolicy` CRD（`rgnix.io/v1beta1`）、CLI、MCP 与 SecOps 插件** — 与研发 `HTTPRoute`/`RoutePolicy` 彻底解耦，支持 `locked: true` Gateway 防降级基线、`ReferenceGrant` 跨命名空间校验、灰度虚拟补丁（`mode: observe`、`samplePercent`、`expiresAt`）、`rgnix defense` CLI、9 个 `rgnix_defense_*` MCP 工具、便携 [`rgnix-waf-defense`](.agents/plugins/rgnix-waf-defense/README.md) AI Agent 插件、Helm `PrometheusRule` 与 Grafana 看板。

</details>

## Agent 原生流量实验网关

编码 Agent 提交路由规则，rgnix 将匹配的请求镜像到候选服务，并把原服务的响应返回给用户。在可观测性平台中通过 `rgnix.pair_id` 和 `rgnix.variant` 对比两个版本的表现。发布控制器负责灰度流量分配和回滚。

[实验指南](docs/agent-gateway.zh-CN.md) · [部署清单](examples/agent-experiment-gateway.yaml) · [流量实验插件](.agents/plugins/rgnix-traffic-experiment/README.md)

在 Helm 中设置 `metrics.experiments.enabled=true`，导入 [AutoLoop Grafana 看板](charts/rgnix/dashboards/autoloop-experiments.json)，即可按实验和版本对比主流量、灰度与镜像流量。HTTP 结果、上游响应头耗时、请求体字节数、在途请求、镜像丢弃与基数限制见 [Prometheus 配置与查询](docs/metrics.md)。

<details>
<summary><strong>流量镜像和发布控制</strong></summary>

1. **全流量自动染色（无需 RGL 即可生效）** — 自动从 Kubernetes `Service` 标签读取版本元数据（`rgnix.io/variant`、`app.kubernetes.io/version`、`rgnix.io/git-sha`），剥离客户端伪造的 `x-rgnix-*` 头与 `baggage` 中的 `rgnix.*` 键，权威注入 `X-Rgnix-*` 头、W3C `baggage` 与 OTLP 链路/日志属性（`rgnix.exp.id`、`rgnix.variant`、`rgnix.pair_id`、`rgnix.warmup`），同时保证 Prometheus 指标严格低基数。
2. **硬护栏非阻塞多候选异步镜像（`MirrorGuard` + 平台 `mirrorBaseline`）** — 同时向最多 4 个候选版本（`V2`、`V3`…）异步复制生产流量，内置平台级目标白名单（`allowedTargetNamespaces`/`allowedTargetServices`）、强制敏感头剥离（`mandatoryStripHeaders`）、查询参数与 JSON 指针 fail-closed 脱敏（`redactQueryKeys`/`redactJsonPointers`）、`omitBody`、`X-Rgnix-Mirror-Classification`、fail-closed `allowHeaders` 白名单、`replaceHeaderFromSecret` 只读凭证替换、`allowedMethods` / `allowedPathPrefixes`、防自镜像环路（`X-Rgnix-Mirror: true`）、`X-Rgnix-Mirror-ReadOnly: true`、`warmup_until` 预热期隔离、强制 `expires_at` TTL 以及按副本分摊的 `budgetScope: cluster` QPS/并发上限。慢镜像或故障候选**绝不**阻塞主请求（下游影子服务仍须配合独立只读 DB/IAM 隔离）。
3. **无脚本声明式 `params.json` + RGL/Wasm 沙箱** — 约 80% 流量实验可直接通过零 Wasm 开销的声明式 `params.json` `rules`（`methods`、`path_prefix`、`headers`、`json_eq`、`request`/`cohort` 采样、`mirrors`、`require_healthy`）完成；仅在复杂分支逻辑时切入 `strictNullCheck` RGL 或 `#![no_std]` Rust Wasm SDK。
4. **硬护栏能力隔离与安全灰度** — 通过 `allowProxy: false` 硬性禁止 Coding Agent 劫持真实用户流量；拆分 `*-params` 与 `*-rgl` ConfigMap，支持 `"enabled": false` 与 Gateway 注解 `rgnix.io/experiments-disabled: "true"` 秒级双层止血；真实流量渐进式灰度（`1% → 5% → 20% → 50% → 100%`）与指标自动回滚完全交由 `RoutePolicy` 与独立发布控制器掌控。
5. **单通道 K8s CLI / MCP + 便携 AI Agent 插件** — 内置零依赖 `rgnix mcp` stdio Server 与 CLI（`rgnix rgl inspect|verify|wait`），直接经由 Kubernetes API 暴露 3 个无副作用原子工具（`rgnix_inspect_route`、`rgnix_verify_rgl`、`rgnix_wait_ready`），配套跨平台 [`.agents/plugins/rgnix-traffic-experiment/`](.agents/plugins/rgnix-traffic-experiment/README.md) 插件（Antigravity、Claude Code、Cursor、Codex CLI）。

</details>

## 可编程路由：声明式 `params.json`、RGL 与 Rust Wasm SDK

常规镜像实验只需在 `params.json` 中声明规则。需要自定义逻辑时，可以使用 [RGL](docs/rgl.md)（`rgnix_v1`）或 [Rust Wasm SDK](sdk/rust/README.md)（`rgnix_v1` 和 `rgnix_v2`）。

<details>
<summary><strong>路由示例和开发工具</strong></summary>

每个请求使用独立的沙箱，线性内存上限为 8 MiB，累计宿主数据上限为 1 MiB。每个钩子的执行预算为 10 万个 fuel 单位，epoch 超时约 50 毫秒。沙箱禁用 WASI、网络和文件系统接口。

### 选项 A：空安全 RGL 逃生舱（加载时编译为 Cranelift 机器码）

```lua
-- route.rgl
function on_request()
    if not req.body_complete() then
        return route.pass()
    end
    if req.json_string_or("/query_type", "") ~= "dql_readonly" then
        return route.pass()
    end
    local ws = req.header_or("x-workspace-uuid", "anon")
    if cohort.bucket(ws, config.get_or("salt", "exp001"), 10000) < config.int("mirror_bps", 0) then
        if backend.healthy("query-v2:8080") then
            route.add_mirror("query-v2:8080")
        end
        exp.set_reason("dql_readonly_shadow")
    end
    return route.pass()
end
```

### 选项 B：官方 `#![no_std]` Rust Wasm SDK（无需学习新语言）

使用 [`sdk/rust/rgnix-sdk`](sdk/rust/README.md) 编写标准 Rust 插件，编译为约 2 KiB 的 `.wasm` 产物直接挂载：

```sh
cd sdk/rust/examples/canary-router
cargo build --target wasm32-unknown-unknown --release
rgnix test target/wasm32-unknown-unknown/release/rgnix_canary_router.wasm -s tests.json
```

### 配套 Agent 与插件开发工具链

```sh
rgnix mcp                                    # 零依赖 stdio JSON-RPC 2.0 MCP Server（3 原子工具）
rgnix rgl inspect --k8s-namespace ns --route r  # 探测路由契约与 Service 版本标签
rgnix rgl verify [route.rgl] --contract c.json --params p.json --fuzz 100
rgnix rgl wait --k8s-namespace ns --route-policy rp --expected-sha256 DIGEST --replicas 2
rgnix test routes.rgl -s tests.json          # 离线单元测试（同时支持 .rgl 与 .wasm）
rgnix fmt routes.rgl --check                 # 规范化 RGL 代码格式（可接入 CI）
rgnix lsp                                    # 内置 JSON-RPC Language Server（诊断/补全/悬停/格式化）
```

VS Code 用户可直接安装 [`editors/vscode-rgl/`](editors/vscode-rgl/) 获取语法高亮、代码片段与 `rgnix lsp` 实时检查。

</details>

## 能力与边界

<details>
<summary><strong>按模块查看完整能力矩阵</strong></summary>

| 领域 | 已实现能力 |
| :--- | :--- |
| **内建 WAF 与主动蜜罐** | SIMD 预过滤与内置 WAF（8 规则集、JSON 键名/深度、multipart 文本与上传、表单键名、gRPC 跳过）、5 套诱饵包、HMAC 金丝雀 Cookie 绊线、独立预算异步 Tarpit、缓存/隧道隔离蜜罐牵引、双作用域 TTL 污点表 + NAT 复合键 + 404/401/403 反馈 + HMAC UDP Gossip、独立 `SecurityPolicy` CRD（`locked: true`）、`rgnix defense` CLI/MCP + `rgnix-waf-defense` 插件 |
| **Agent 原生流量实验** | 全流量 Service 标签自动染色（`X-Rgnix-*` + W3C `baggage` + OTLP）、无脚本声明式 `params.json` 规则、多候选异步镜像（`MirrorGuard` 白名单/Secret 替换/方法路径/集群配额/防环）、`allowProxy: false`、`warmup_until`、强制 `expires_at` TTL、双层止血开关、`rgnix mcp` + 便携 Agent 插件 |
| **HTTP 与传输** | HTTP/1.1、HTTPS (TLS 1.2+ / SNI 热更新 / 混合 PQC)、客户端/上游 HTTP/2、h2c、gRPC 双向流与 trailers、WebSocket、SSE、受限 CONNECT、可选 HTTP/3 (QUIC)、Linux `io_uring` 异步文件 I/O 与可选网络 I/O |
| **路由与重写** | 精确匹配 (`=`)、优先前缀 (`^~`)、最长前缀、线性时间正则 (`~`/`~*` 与 Gateway `RegularExpression`)、`rewrite` (`last`/`break`/`redirect`/`permanent`) |
| **可编程插件** | RGL（支持 `strictNullCheck`、`*_or`、`config.*`、`backend.healthy`、`cohort.bucket`、`route.add_mirror`、`exp.set_reason`）与 Rust Wasm SDK；请求/响应钩子、JSON Pointer/query/Cookie/JWT claim/正则 API、受限完整/前缀请求体检查 |
| **缓存与重试** | Hyper 磁盘响应缓存（Vary、回源锁、过期回退、Linux sendfile）与请求体内存/磁盘缓冲 + 方法感知安全重试（独立模式与 K8s 均支持） |
| **流量与安全** | 可信真实 IP、PROXY v1/v2、CIDR ACL、声明式 CORS、JWT/JWKS、外部鉴权、客户端/上游 mTLS、独立模式内置 ACME（HTTP-01/TLS-ALPN-01/DNS-01）、本地限流、零外部依赖 **Gossip 软一致分布式限流（`RGL1`）** 与标准 **Envoy RateLimitService (gRPC v3)** |
| **Kubernetes** | Gateway API (`Gateway`/`HTTPRoute`/`GRPCRoute`/`TLSRoute` SNI 透传/`TCPRoute`/`ReferenceGrant`/`BackendTLSPolicy` + 前端 mTLS + `CORS`/多 `RequestMirror` + 原生重试)、多 Gateway 自动置备 Operator（`rgnix operator`）、`RoutePolicy`/`SecurityPolicy` CRD、标准 Ingress、持久检查点恢复 |
| **多租户与发布** | 域名显式授权、namespace 配额与 watch/RBAC 隔离、具名 reader/writer 审计、分阶段灰度、审批、外部指标门禁与自动回退 |
| **运维与迁移** | 内嵌轻量可视化 Web 控制台（`/ui` + `/v1/topology`）、完整 Grafana 看板套件、OTLP 日志/链路传播、本地日志轮转、Prometheus 低基数指标、`check`/`diff`/`explain`/`simulate`/`wait`、`migrate nginx/ingress/modsec/compare` |
| **可选 Linux 扩展** | 管理员控制的 [RGL XDP 报文策略](docs/xdp.zh-CN.md)（独立节点 DaemonSet，编译为 eBPF，与 HTTP 数据面解耦） |
| **平台策略** | 通过 [`RoutePolicy`](docs/route-policy.zh-CN.md) 和 [`SecurityPolicy`](docs/waf-honeypot.zh-CN.md) 管理路由和防护。`accessBaseline` 约束认证与上游 TLS，支持限时例外，`mirrorBaseline` 约束镜像流量。 |
| **Operator** | 使用 Lease 选主，支持有界重试队列与命名空间 RBAC，通过 `GatewayProxyConfig` 配置自动扩缩、干扰预算、调度和停机。 |

</details>

### 部署与验收边界

- **响应对比与指标存储**由外部系统负责。rgnix 会丢弃镜像响应体。请在可观测性平台中用 `rgnix.pair_id` 关联请求，按 `rgnix.variant` 对比各版本的表现。
- **Gateway API 一致性：** 同时支持单预置 Gateway 模式与基于 `rgnix operator`（Helm `mode=operator`）的多 Gateway 自动置备模式；尚未申请上游官方认证徽章。逐项实现范围与真机 v1.6.1 Conformance 结果见 [Gateway API 支持矩阵](docs/gateway-conformance.md)。
- **性能与生产容量：** 2026 年 10 月的一个开发快照在三节点 kind 集群完成一小时混合负载，记录 613,597 次请求，未报告失败。吞吐和尾延迟随场景变化，稳定容量和 24 小时运行需按目标环境独立验证。[历史性能记录](docs/performance.zh-CN.md) · [生产验收](docs/production-readiness.md)
- **不支持的 NGINX 特性：** 无完整 LuaJIT 模块兼容、无 NGINX `stream`/`mail` 配置块（Kubernetes 侧通过 Gateway API `TLSRoute`/`TCPRoute` 提供四层代理）、无嵌套/命名 `@` location、无 `map`/`if`。独立模式已内置零依赖 RFC 8555 ACME v2（HTTP-01 / TLS-ALPN-01 / DNS-01），Kubernetes 建议配合 cert-manager。详见 [NGINX 兼容矩阵](docs/compatibility.md)。

## CLI 一览

<details>
<summary><strong>网关、Operator 与独立代理</strong></summary>

```text
rgnix operator --data-plane-image ghcr.io/samuelsupe/rgnix:2.4.0 --service-type LoadBalancer
rgnix gateway  --gateway ns/name --publish-service ns/svc [--gateway-extra-ports tls:8443=18443,tcp:5432=15432]
rgnix ingress  --ingress-class rgnix --publish-service ns/svc [--cache-dir DIR]
rgnix serve    -c nginx.conf [--admin 127.0.0.1:9090] [--threads 2]  # 管理端内置 Web 控制台 /ui
```

</details>

<details>
<summary><strong>WAF 与主动蜜罐</strong></summary>

```text
rgnix mcp [--admin-url https://127.0.0.1:9090 --admin-token-file token --read-root /etc/rgnix] [--enable-defense-write ...]
rgnix defense verify   --file security-policy.yaml --corpus benign.json --attacks attacks.json --verify-cutoff
rgnix defense scaffold|audit-coverage|export-intel|kya-sign ...
rgnix defense inspect|apply|patch|rollback|wait ...
rgnix defense taint    list|clear --admin-url http://127.0.0.1:9090 --token-file token
rgnix defense events   --admin-url http://127.0.0.1:9090 --token-file token --limit 50
```

</details>

<details>
<summary><strong>Agent 流量实验</strong></summary>

```text
rgnix mcp
rgnix rgl inspect --k8s-namespace ns --route name | --manifest gateway.yaml
rgnix rgl verify  [route.rgl] --contract contract.json --params params.json --fuzz 100
rgnix rgl wait    --k8s-namespace ns --route-policy name --expected-sha256 DIGEST --replicas 2
```

</details>

<details>
<summary><strong>配置校验与迁移</strong></summary>

```text
rgnix check    -c nginx.conf
rgnix diff     -c candidate.conf --against nginx.conf
rgnix explain  -c nginx.conf --host app.example.test --path /api/v1/orders
rgnix simulate -c nginx.conf --request request.json
rgnix wait     --admin-url http://127.0.0.1:9090 --token-file token --expected-sha256 DIGEST
rgnix migrate  nginx -c /etc/nginx/nginx.conf --accept-process-differences -o rgnix.conf
rgnix migrate  ingress -f ingress.yaml --emit-policy-crd -o gateway.yaml
rgnix migrate  modsec -f crs-custom.conf --target-kind HTTPRoute --target-name api -o security-policy.yaml
rgnix migrate  compare --before old.conf --after new.conf --requests requests.json
```

</details>

<details>
<summary><strong>插件开发</strong></summary>

```text
rgnix compile  routes.rgl -o routes.wasm
rgnix test     routes.rgl -s tests.json
rgnix fmt      routes.rgl [--check]
rgnix lsp
```

</details>

<details>
<summary><strong>Linux XDP 节点代理</strong></summary>

```text
rgnix xdp      compile|check|run|status|rollback|detach ...
```

</details>

## 文档目录

| 分类 | 文档 |
| :--- | :--- |
| **Kubernetes 与 Gateway** | [Gateway API 指南](docs/gateway-api.zh-CN.md) · [RoutePolicy CRD 与外置限流](docs/route-policy.zh-CN.md) · [Gateway Conformance 矩阵](docs/gateway-conformance.md) · [多租户治理与灰度](docs/governance.md) |
| **WAF 与主动蜜罐** | [内建 WAF 与主动蜜罐指南](docs/waf-honeypot.zh-CN.md) · [SecurityPolicy 完整清单](examples/security-policy-waf-honeypot.yaml) · [SecOps AI Agent 插件](.agents/plugins/rgnix-waf-defense/README.md) · [Grafana 看板](charts/rgnix/dashboards/defense-waf-honeypot.json) |
| **Agent 原生网关** | [Agent 原生流量实验网关指南](docs/agent-gateway.zh-CN.md) · [Agent 实验完整清单](examples/agent-experiment-gateway.yaml) · [流量实验 AI Agent 插件](.agents/plugins/rgnix-traffic-experiment/README.md) |
| **插件与可编程路由** | [RGL 语言与 ABI](docs/rgl.md) · [Body 路由边界](docs/request-body.md) · [Rust Wasm SDK](sdk/rust/README.md) · [VS Code 插件](editors/vscode-rgl/README.md) |
| **代理、缓存与迁移** | [NGINX 兼容矩阵](docs/compatibility.md) · [响应缓存与缓冲](docs/proxy-cache.md) · [请求缓冲与安全重试](docs/proxy-request.md) · [限流范围与 RLS](docs/shared-rate-limits.md) · [迁移工具](docs/migration.zh-CN.md) |
| **运维与可观测性** | [部署与 Helm 运维](docs/deployment.md) · [流量策略详解](docs/product-features.md) · [OTLP 日志](docs/otlp.md) · [链路追踪](docs/tracing.md) · [日志轮转](docs/log-rotation.md) · [Prometheus 指标](docs/metrics.md) · [副本发布门禁](docs/publication.md) |
| **TLS 与 Wasm 插件** | [混合后量子 TLS](docs/tls-pqc.md) · [插件交付与配置](https://samuelsupe.github.io/rgnix/zh/route-policy/#wasm-plugin-delivery) |
| **性能对比** | [v2.4.0 与 NGINX / Envoy 对比](docs/validation-rgnix-2.4.0-nginx-2027-01-02.zh-CN.md) · [v2.3.1 与 NGINX 对比](docs/validation-rgnix-2.3.1-nginx-2026-12-28.zh-CN.md) · [v1.0.0 与 NGINX 对比报告](docs/validation-rgnix-1.0-nginx-2026-12-08.zh-CN.md) · [性能现状](docs/performance.zh-CN.md) · [生产验收](docs/production-readiness.md) |
| **可选 Linux 扩展** | [RGL XDP 报文策略](docs/xdp.zh-CN.md) · [安全报告](SECURITY.md) · [参与开发](CONTRIBUTING.md) |
| **版本发布** | [v2.4.0 发布说明](docs/releases/v2.4.0.zh-CN.md) · [Rust 库级扩展接缝](docs/library-extensions.zh-CN.md) · [升级至 2.0 指南](docs/upgrade-2.0.zh-CN.md) · [更新记录](CHANGELOG.md) |

<details>
<summary><strong>历史版本说明</strong></summary>

[v2.3.8](docs/releases/v2.3.8.zh-CN.md) · [v2.3.7](docs/releases/v2.3.7.zh-CN.md) · [v2.3.6](docs/releases/v2.3.6.zh-CN.md) · [v2.3.5](docs/releases/v2.3.5.zh-CN.md) · [v2.3.4](docs/releases/v2.3.4.zh-CN.md) · [v2.3.3](docs/releases/v2.3.3.zh-CN.md) · [v2.3.2](docs/releases/v2.3.2.zh-CN.md) · [v2.3.1](docs/releases/v2.3.1.zh-CN.md) · [v2.3.0](docs/releases/v2.3.0.zh-CN.md) · [v2.2.1](docs/releases/v2.2.1.zh-CN.md) · [v2.2.0](docs/releases/v2.2.0.zh-CN.md) · [v2.1.2](docs/releases/v2.1.2.zh-CN.md) · [v2.1.1](docs/releases/v2.1.1.zh-CN.md) · [v2.1.0](docs/releases/v2.1.0.zh-CN.md) · [v2.0.0](docs/releases/v2.0.0.zh-CN.md) · [v1.1.0](docs/releases/v1.1.0.zh-CN.md) · [v1.0.4](docs/releases/v1.0.4.zh-CN.md) · [v1.0.0](docs/releases/v1.0.0.zh-CN.md)

</details>

## 许可证

[Apache License 2.0](LICENSE)。Vendored `hyper`、`hyper-util` 与 `h3` 补丁及来源说明见 [vendor/README.md](vendor/README.md)。

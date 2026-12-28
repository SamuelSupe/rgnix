<p align="center">
  <img src="docs/assets/readme-hero.svg" alt="rgnix 2.3 — Agent 原生流量与安全网关（Kubernetes）" width="100%">
</p>

<h2 align="center">Agent 原生流量与安全网关 <sub>Kubernetes 生产流量验证与主动防御</sub></h2>

<p align="center"><strong>多 Gateway Operator、L4/L7 Gateway API、内置 ACME v2、<code>RGL1</code> Gossip 限流、~60 ns 高速 OWASP WAF、主动蜜罐与嵌入式 Web 控制台——单一 Rust 二进制。</strong></p>

<p align="center">
  <a href="https://github.com/SamuelSupe/rgnix/actions/workflows/ci.yml"><img src="https://github.com/SamuelSupe/rgnix/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="docs/releases/v2.3.1.zh-CN.md"><img src="https://img.shields.io/badge/version-v2.3.1-0f766e" alt="v2.3.1"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-0f766e" alt="Apache 2.0"></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/Rust-2024_edition-334155" alt="Rust 2024 edition"></a>
</p>

<p align="center">
  <a href="README.md">English</a> · <b>简体中文</b> · <a href="https://samuelsupe.github.io/rgnix/zh/">在线文档</a><br>
  <a href="#内建高速-waf-与主动蜜罐">WAF 与蜜罐</a> · <a href="#agent-原生流量实验网关">Agent 原生网关</a> · <a href="#为什么选择-rgnix">核心优势</a> · <a href="#3-分钟快速上手">快速上手</a> · <a href="#能力与边界">能力矩阵</a> · <a href="#文档目录">文档</a>
</p>

**rgnix 2.3** 是 **Agent 原生流量与安全网关（Kubernetes）**——一个单二进制 Rust **多 Gateway 自动编排 Operator、Kubernetes Gateway API（L4/L7）/ Ingress 控制器与独立 HTTP 反向代理**（Hyper 数据面、OpenSSL 混合后量子 TLS、内置 RFC 8555 ACME v2、可选 rustls QUIC/HTTP/3、Linux `io_uring`、可选 eBPF/XDP、零依赖 `RGL1` 多副本 Gossip 限流、内嵌 `/ui` Web 控制台以及**零外部依赖内建高速 OWASP WAF 与主动蜜罐**），同时覆盖 AI Agent 生产流量实验闭环与边缘主动安全防御。

---

## 内建高速 WAF 与主动蜜罐

> *零外部 Sidecar 或 Redis 依赖。清洁业务流量在 SIMD 预过滤热路径仅耗时 **~60 ns/op（零堆分配）**，扫描探测与漏洞利用则自动升级进入诱饵、异步粘滞陷阱、隔离蜜罐乃至内核态 XDP 动态封禁。*

1. **~60 ns NEON/SIMD OWASP Top 10 WAF** — 零分配清洁流量预过滤 + 线性时间抗绕过归一化（2 轮百分号/HTML 解码、任意 `/*...*/` SQL 内联注释拆分还原、覆盖至 64 KiB 的 8 KiB 重叠窗口扫描）与 8 套规则集（`sqli`、`xss`、`path-traversal`、`rce`、`ssrf`、`java-rce`、`xxe-ssti`、`scanner`），支持 JSON 键名/深度（`PL2`）、`multipart/form-data` 文本表单与危险上传文件名（`WAF-UPLOAD-001`）、表单键名全检及 gRPC 二进制体跳过。
2. **主动蜜罐、内置诱饵包、金丝雀 Cookie 与异步 Tarpit** — 开箱内置 5 套诱饵包（`cloud-creds`、`k8s-secrets`、`git-devops`、`cms-admin`、`api-swagger`）、`ConfigMap` 自定义诱饵、跨 IP 追踪攻击者的无状态 HMAC-SHA256 **金丝雀 Cookie 绊线**、独立预算异步 **Tarpit**，以及透明 **蜜罐后端牵引**（严格隔离共享 HTTP 缓存、fail-closed 拒绝 `CONNECT`/`WebSocket` 隧道并豁免灰度错误预算）。
3. **双作用域 TTL 污点表与多副本 UDP Gossip** — 有界 64 分片 TTL 污点表（默认 `gateway` 共享，可选单 `route` 隔离）、NAT 友好复合污点键（`ip`、`ip_ua`、`ip_header`、`cookie`）+ `noXdpBanCidrs`、404/401/403 响应阶段污点反馈、带洪泛限流的 HMAC-SHA256 多副本 UDP Gossip，以及一键应急解封（`DELETE /v1/defense/taint` + XDP `DELETE /v1/bans`）。
4. **独立 `SecurityPolicy` CRD（`rgnix.io/v1beta1`）、CLI、MCP 与 SecOps 插件** — 与研发 `HTTPRoute`/`RoutePolicy` 彻底解耦，支持 `locked: true` Gateway 防降级基线、`ReferenceGrant` 跨命名空间校验、灰度虚拟补丁（`mode: observe`、`samplePercent`、`expiresAt`）、`rgnix defense` CLI、9 个 `rgnix_defense_*` MCP 工具、便携 [`rgnix-waf-defense`](.agents/plugins/rgnix-waf-defense/README.md) AI Agent 插件、Helm `PrometheusRule` 与 Grafana 看板。

详见 [内建高速 WAF 与主动蜜罐防御完整指南](docs/waf-honeypot.zh-CN.md) 与可运行清单 [`examples/security-policy-waf-honeypot.yaml`](examples/security-policy-waf-honeypot.yaml)。

---

## Agent 原生流量实验网关

> *观测平台负责评价，Coding Agent 负责修改与迭代代码，**rgnix** 负责让新代码在真实生产流量下安全、确定性地接受验证。*

<p align="center">
  <img src="docs/assets/agent-rgnix-flow.png" alt="rgnix Agent 原生流量实验网关 AutoLoop 全流程架构图" width="100%">
</p>

1. **全流量自动染色（无需 RGL 即可生效）** — 自动从 Kubernetes `Service` 标签读取版本元数据（`rgnix.io/variant`、`app.kubernetes.io/version`、`rgnix.io/git-sha`），剥离客户端伪造的 `x-rgnix-*` 头与 `baggage` 中的 `rgnix.*` 键，权威注入 `X-Rgnix-*` 头、W3C `baggage` 与 OTLP 链路/日志属性（`rgnix.exp.id`、`rgnix.variant`、`rgnix.pair_id`、`rgnix.warmup`），同时保证 Prometheus 指标严格低基数。
2. **硬护栏非阻塞多候选异步镜像（`MirrorGuard` + 平台 `mirrorBaseline`）** — 同时向最多 4 个候选版本（`V2`、`V3`…）异步复制生产流量，内置平台级目标白名单（`allowedTargetNamespaces`/`allowedTargetServices`）、强制敏感头剥离（`mandatoryStripHeaders`）、查询参数与 JSON 指针 fail-closed 脱敏（`redactQueryKeys`/`redactJsonPointers`）、`omitBody`、`X-Rgnix-Mirror-Classification`、fail-closed `allowHeaders` 白名单、`replaceHeaderFromSecret` 只读凭证替换、`allowedMethods` / `allowedPathPrefixes`、防自镜像环路（`X-Rgnix-Mirror: true`）、`X-Rgnix-Mirror-ReadOnly: true`、`warmup_until` 预热期隔离、强制 `expires_at` TTL 以及按副本分摊的 `budgetScope: cluster` QPS/并发上限。慢镜像或故障候选**绝不**阻塞主请求（下游影子服务仍须配合独立只读 DB/IAM 隔离）。
3. **无脚本声明式 `params.json` + RGL/Wasm 沙箱** — 约 80% 流量实验可直接通过零 Wasm 开销的声明式 `params.json` `rules`（`methods`、`path_prefix`、`headers`、`json_eq`、`request`/`cohort` 采样、`mirrors`、`require_healthy`）完成；仅在复杂分支逻辑时切入 `strictNullCheck` RGL 或 `#![no_std]` Rust Wasm SDK。
4. **硬护栏能力隔离与安全灰度** — 通过 `allowProxy: false` 硬性禁止 Coding Agent 劫持真实用户流量；拆分 `*-params` 与 `*-rgl` ConfigMap，支持 `"enabled": false` 与 Gateway 注解 `rgnix.io/experiments-disabled: "true"` 秒级双层止血；真实流量渐进式灰度（`1% → 5% → 20% → 50% → 100%`）与指标自动回滚完全交由 `RoutePolicy` 与独立发布控制器掌控。
5. **单通道 K8s CLI / MCP + 便携 AI Agent 插件** — 内置零依赖 `rgnix mcp` stdio Server 与 CLI（`rgnix rgl inspect|verify|wait`），直接经由 Kubernetes API 暴露 3 个无副作用原子工具（`rgnix_inspect_route`、`rgnix_verify_rgl`、`rgnix_wait_ready`），配套跨平台 [`.agents/plugins/rgnix-traffic-experiment/`](.agents/plugins/rgnix-traffic-experiment/README.md) 插件（Antigravity、Claude Code、Cursor、Codex CLI）。

详见 [Agent 原生流量实验网关完整指南](docs/agent-gateway.zh-CN.md) 与可运行试点清单 [`examples/agent-experiment-gateway.yaml`](examples/agent-experiment-gateway.yaml)。

---

## 为什么选择 rgnix

| 维度 | rgnix 2.3 的做法 | 典型收益 |
| :--- | :--- | :--- |
| **内建高速 WAF、主动蜜罐与安全基线** | ~60 ns 零分配 SIMD OWASP WAF、5 套内置诱饵包、HMAC 金丝雀 Cookie、异步 Tarpit、缓存/隧道隔离蜜罐、双作用域 UDP 污点 Gossip、`SecurityPolicy` CRD（含不可降级 `accessBaseline` 认证/上游 TLS 基线与 TTL 例外及 `mirrorBaseline`）、`rgnix migrate modsec` 与 `rgnix-waf-defense` MCP 插件 | 零外部 Sidecar 直接在网关内拦截 OWASP Top 10、锁定平台认证与加密传输底线、平滑迁移 ModSecurity/Coraza 规则并诱捕主动攻击者 |
| **Agent 原生 AutoLoop** | 全流量自动染色（`X-Rgnix-*` + W3C `baggage` + OTLP）、`MirrorGuard` + 平台 `mirrorBaseline`、无脚本 `params.json`、`allowProxy: false`、`rgnix mcp` 与便携 SOP 插件 | AI Agent 在严格保密脱敏与可控爆炸半径下用真实生产流量验证候选代码，无需在网关侧维护重型 Diff Worker |
| **多 Gateway Operator 与 L4/L7** | 高可用 `rgnix operator`（Lease 选主、有界退避队列、`GatewayProxyConfig` CRD 支持 HPA/PDB/调度/优雅停机、按命名空间 RBAC 隔离）、`HTTPRoute`、`GRPCRoute`、`TLSRoute` SNI 透传、`TCPRoute`、前端 mTLS、原生 `CORS`、最多 4 路 `RequestMirror`、`BackendTLSPolicy`、`ReferenceGrant` 与 [`RoutePolicy`](docs/route-policy.zh-CN.md) / [`SecurityPolicy`](docs/waf-honeypot.zh-CN.md) | 自动置备每 Gateway 独立数据面并原生兼容 HPA 与 OwnerRef GC，统一 L4/L7 路由治理，原生 GitOps 且 fail-closed |
| **零依赖全栈边缘能力** | 内置独立模式 RFC 8555 ACME v2（HTTP-01/TLS-ALPN-01/DNS-01）、零外部依赖 `RGL1` 多副本 Gossip 限流、**Envoy RateLimitService (gRPC v3)**、内嵌 SHA-256 CSP `/ui` Web 控制台与 4 套 Grafana 看板 | 无需 Redis 或独立控制台集群即可开箱运行自动 HTTPS、分布式协同限流与实时拓扑可视化诊断 |
| **高性能 Linux 数据面** | Hyper HTTP/1.1/2/3、OpenSSL 3.5 混合后量子 TLS、Linux `io_uring` 异步磁盘与可选网络 I/O、磁盘缓存、RGL / `#![no_std]` [Rust Wasm SDK](sdk/rust/README.md) 沙箱插件与可选 eBPF/XDP | 单一 Rust 二进制覆盖生产边缘网关、主动安全防御、分布式配额与自主代码演进实验 |

---

## 3 分钟快速上手

在 [v2.3.1 正式版](https://github.com/SamuelSupe/rgnix/releases/tag/v2.3.1) 下载 Linux amd64/arm64 二进制包、双 AI Agent 插件包（`rgnix-traffic-experiment-plugin.tar.gz` 与 `rgnix-waf-defense-plugin.tar.gz`）及 `SHA256SUMS`。发行镜像为 `ghcr.io/samuelsupe/rgnix:2.3.1`，Helm Chart 为 `oci://ghcr.io/samuelsupe/rgnix/charts/rgnix`，版本为 `2.3.1`。[安装与校验](docs/install-binary.md) · [v2.3.1 发布说明](docs/releases/v2.3.1.zh-CN.md) · [WAF 与主动蜜罐指南](docs/waf-honeypot.zh-CN.md) · [Agent 原生网关指南](docs/agent-gateway.zh-CN.md)

### 方式一：Kubernetes Gateway API（单 Gateway 或多 Gateway Operator）

安装 Gateway API v1.6.1 标准 CRD、`RoutePolicy` CRD、`SecurityPolicy` CRD 与 `GatewayProxyConfig` CRD，再用 Helm 部署 rgnix 2.3（多 Gateway 自动编排请设置 `--set mode=operator`，单预置 Gateway 请设置 `--set mode=gateway`）：

```sh
kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.6.1/standard-install.yaml
kubectl apply --server-side -f charts/rgnix/crds/rgnix.io_routepolicies.yaml
kubectl apply --server-side -f charts/rgnix/crds/rgnix.io_securitypolicies.yaml
kubectl apply --server-side -f charts/rgnix/crds/rgnix.io_gatewayproxyconfigs.yaml

helm upgrade --install edge oci://ghcr.io/samuelsupe/rgnix/charts/rgnix \
  --version 2.3.1 -n edge --create-namespace \
  --set mode=gateway \
  --set gateway.className=edge \
  --set shutdown.enabled=true \
  --set storage.cache.enabled=true \
  --set storage.uploadTemp.enabled=true \
  --set metrics.defensePrometheusRule.enabled=true
```

部署完整的 Agent 原生流量实验闭环（含带版本/变体标签的 Service、含 `weight: 0` 候选后端的 `HTTPRoute`、带 `allowProxy: false` 与 `MirrorGuard` 的 `RoutePolicy`、最小权限 RBAC `Role` 及拆分 ConfigMap）：

```sh
kubectl apply -f examples/agent-experiment-gateway.yaml

# Agent / CI 校验门禁（单通道 K8s API，零集群副作用）：
rgnix rgl inspect --k8s-namespace guancedb --route query-node > contract.json
rgnix rgl verify --contract contract.json --params params.json --fuzz 100
rgnix rgl wait --k8s-namespace guancedb --route-policy query-node-policy \
  --expected-sha256 "$SHA256" --replicas 2
```

AI Coding Agent（Antigravity、Claude Code、Cursor、Codex CLI）可直接挂载 `rgnix mcp` 或安装仓库内置的 [`rgnix-traffic-experiment`](.agents/plugins/rgnix-traffic-experiment/README.md) 插件。

### 方式二：独立 NGINX 风格代理（含正则与 Rewrite）

```sh
# 在 Linux 构建（发行构建使用 Rust 1.100.1、cmake、pkg-config、libssl-dev）
cargo build --release --locked --features http3,jemalloc,io-uring

# 校验并运行示例（含正则 location、rewrite 与 RGL 插件）
./target/release/rgnix check -c examples/rewrite-regex.conf
./target/release/rgnix check -c examples/nginx.conf
./target/release/rgnix serve -c examples/nginx.conf
# 在另一个终端执行
curl --fail http://localhost:8080/health
```

容器运行与二进制校验说明见 [安装与部署指南](docs/deployment.md) 和 [发行流程](docs/releases.zh-CN.md)。

---

## 可编程路由：声明式 `params.json`、RGL 与 Rust Wasm SDK

常规镜像实验优先使用零 Wasm 的声明式 `params.json`；复杂场景可使用 **RGL 脚本语言**（`rgnix_v1`）或官方 **`#![no_std]` Rust Wasm SDK**（`rgnix_v1`/`rgnix_v2`），每请求运行在独立沙箱中（10 万 fuel、8 MiB 线性内存、1 MiB 累计宿主数据、~50ms epoch 硬超时、禁止 WASI/文件/网络 API）：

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

---

## 能力与边界

| 领域 | 已实现能力 |
| :--- | :--- |
| **内建 WAF 与主动蜜罐** | ~60 ns 零分配 SIMD OWASP WAF（8 规则集、JSON 键名/深度、multipart 文本与上传、表单键名、gRPC 跳过）、5 套诱饵包、HMAC 金丝雀 Cookie 绊线、独立预算异步 Tarpit、缓存/隧道隔离蜜罐牵引、双作用域 TTL 污点表 + NAT 复合键 + 404/401/403 反馈 + HMAC UDP Gossip、独立 `SecurityPolicy` CRD（`locked: true`）、`rgnix defense` CLI/MCP + `rgnix-waf-defense` 插件 |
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

### 部署与验收边界

- **无内置 Response Diff Worker 或指标存储：** rgnix 刻意丢弃镜像响应体并保持轻量化，通过 `rgnix.pair_id` + `rgnix.variant` 将评价交由观测平台（如观测云）完成。
- **Gateway API 一致性：** 同时支持单预置 Gateway 模式与基于 `rgnix operator`（Helm `mode=operator`）的多 Gateway 自动置备模式；尚未申请上游官方认证徽章。逐项实现范围与真机 v1.6.1 Conformance 结果见 [Gateway API 支持矩阵](docs/gateway-conformance.md)。
- **性能与生产容量：** 2026 年 10 月的一个开发快照在三节点 kind 集群完成一小时混合负载，记录 613,597 次请求，未报告失败。吞吐和尾延迟随场景变化，稳定容量和 24 小时运行需按目标环境独立验证。[历史性能记录](docs/performance.zh-CN.md) · [生产验收](docs/production-readiness.md)
- **不支持的 NGINX 特性：** 无完整 LuaJIT 模块兼容、无 NGINX `stream`/`mail` 配置块（Kubernetes 侧通过 Gateway API `TLSRoute`/`TCPRoute` 提供四层代理）、无嵌套/命名 `@` location、无 `map`/`if`。独立模式已内置零依赖 RFC 8555 ACME v2（HTTP-01 / TLS-ALPN-01 / DNS-01），Kubernetes 建议配合 cert-manager。详见 [NGINX 兼容矩阵](docs/compatibility.md)。

---

## CLI 一览

```text
# 数据面、多 Gateway Operator 与独立代理
rgnix operator --data-plane-image ghcr.io/samuelsupe/rgnix:2.3.1 --service-type LoadBalancer
rgnix gateway  --gateway ns/name --publish-service ns/svc [--gateway-extra-ports tls:8443=18443,tcp:5432=15432]
rgnix ingress  --ingress-class rgnix --publish-service ns/svc [--cache-dir DIR]
rgnix serve    -c nginx.conf [--admin 127.0.0.1:9090] [--threads 2]  # 管理端内置 Web 控制台 /ui

# 内建 WAF 与主动蜜罐 SecOps CLI / MCP
rgnix mcp [--admin-url https://127.0.0.1:9090 --admin-token-file token --read-root /etc/rgnix] [--enable-defense-write ...]
rgnix defense verify   -f security-policy.yaml --corpus benign.json --attacks attacks.json
rgnix defense inspect|apply|patch|rollback|wait ...
rgnix defense taint    list|clear --admin-url http://127.0.0.1:9090 --token-file token
rgnix defense events   --admin-url http://127.0.0.1:9090 --token-file token --limit 50

# Agent 原生流量实验（MCP 与单通道 K8s CLI）
rgnix mcp
rgnix rgl inspect --k8s-namespace ns --route name | --manifest gateway.yaml
rgnix rgl verify  [route.rgl] --contract contract.json --params params.json --fuzz 100
rgnix rgl wait    --k8s-namespace ns --route-policy name --expected-sha256 DIGEST --replicas 2

# 变更防呆与迁移
rgnix check    -c nginx.conf
rgnix diff     -c candidate.conf --against nginx.conf
rgnix explain  -c nginx.conf --host app.example.test --path /api/v1/orders
rgnix simulate -c nginx.conf --request request.json
rgnix wait     --admin-url http://127.0.0.1:9090 --token-file token --expected-sha256 DIGEST
rgnix migrate  nginx -c /etc/nginx/nginx.conf --accept-process-differences -o rgnix.conf
rgnix migrate  ingress -f ingress.yaml --emit-policy-crd -o gateway.yaml
rgnix migrate  modsec -f crs-custom.conf --target-kind HTTPRoute --target-name api -o security-policy.yaml
rgnix migrate  compare --before old.conf --after new.conf --requests requests.json

# 插件开发工具链
rgnix compile  routes.rgl -o routes.wasm
rgnix test     routes.rgl -s tests.json
rgnix fmt      routes.rgl [--check]
rgnix lsp

# 可选 Linux XDP 节点策略
rgnix xdp      compile|check|run|status|rollback|detach ...
```

---

## 文档目录

| 分类 | 文档 |
| :--- | :--- |
| **WAF 与主动蜜罐** | [内建 WAF 与主动蜜罐指南](docs/waf-honeypot.zh-CN.md) · [SecurityPolicy 完整清单](examples/security-policy-waf-honeypot.yaml) · [SecOps AI Agent 插件](.agents/plugins/rgnix-waf-defense/README.md) · [Grafana 看板](charts/rgnix/dashboards/defense-waf-honeypot.json) |
| **Agent 原生网关** | [Agent 原生流量实验网关指南](docs/agent-gateway.zh-CN.md) · [Agent 实验完整清单](examples/agent-experiment-gateway.yaml) · [流量实验 AI Agent 插件](.agents/plugins/rgnix-traffic-experiment/README.md) |
| **Kubernetes 与 Gateway** | [Gateway API 指南](docs/gateway-api.zh-CN.md) · [RoutePolicy CRD 与外置限流](docs/route-policy.zh-CN.md) · [Gateway Conformance 矩阵](docs/gateway-conformance.md) · [多租户治理与灰度](docs/governance.md) |
| **插件与可编程路由** | [RGL 语言与 ABI](docs/rgl.md) · [Body 路由边界](docs/request-body.md) · [Rust Wasm SDK](sdk/rust/README.md) · [VS Code 插件](editors/vscode-rgl/README.md) |
| **代理、缓存与迁移** | [NGINX 兼容矩阵](docs/compatibility.md) · [响应缓存与缓冲](docs/proxy-cache.md) · [请求缓冲与安全重试](docs/proxy-request.md) · [限流范围与 RLS](docs/shared-rate-limits.md) · [迁移工具](docs/migration.zh-CN.md) |
| **运维与可观测性** | [部署与 Helm 运维](docs/deployment.md) · [流量策略详解](docs/product-features.md) · [OTLP 日志](docs/otlp.md) · [链路追踪](docs/tracing.md) · [日志轮转](docs/log-rotation.md) · [Prometheus 指标](docs/metrics.md) · [副本发布门禁](docs/publication.md) |
| **TLS 与 Wasm 插件** | [混合后量子 TLS](docs/tls-pqc.md) · [插件交付与配置](https://samuelsupe.github.io/rgnix/zh/route-policy/#wasm-plugin-delivery) |
| **性能与发布** | [v2.3.1 发布说明](docs/releases/v2.3.1.zh-CN.md) · [v2.3.0 发布说明](docs/releases/v2.3.0.zh-CN.md) · [v2.2.1 发布说明](docs/releases/v2.2.1.zh-CN.md) · [v2.2.0 发布说明](docs/releases/v2.2.0.zh-CN.md) · [v2.1.2 发布说明](docs/releases/v2.1.2.zh-CN.md) · [v2.1.1 发布说明](docs/releases/v2.1.1.zh-CN.md) · [v2.1.0 发布说明](docs/releases/v2.1.0.zh-CN.md) · [v2.0.0 发布说明](docs/releases/v2.0.0.zh-CN.md) · [v1.1.0 发布说明](docs/releases/v1.1.0.zh-CN.md) · [v1.0.4 发布说明](docs/releases/v1.0.4.zh-CN.md) · [v1.0.0 发布说明](docs/releases/v1.0.0.zh-CN.md) · [v1.0.0 与 NGINX 对比报告](docs/validation-rgnix-1.0-nginx-2026-12-08.zh-CN.md) · [升级至 2.0 指南](docs/upgrade-2.0.zh-CN.md) · [更新记录](CHANGELOG.md) · [性能现状](docs/performance.zh-CN.md) · [生产验收](docs/production-readiness.md) |
| **可选 Linux 扩展** | [RGL XDP 报文策略](docs/xdp.zh-CN.md) · [安全报告](SECURITY.md) · [参与开发](CONTRIBUTING.md) |

## 许可证

[Apache License 2.0](LICENSE)。Vendored `hyper`、`hyper-util` 与 `h3` 补丁及来源说明见 [vendor/README.md](vendor/README.md)。

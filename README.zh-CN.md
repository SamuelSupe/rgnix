<p align="center">
  <img src="docs/assets/readme-hero.svg" alt="rgnix — 安全可编程的 Rust Kubernetes Gateway 与 HTTP 反向代理" width="100%">
</p>

<p align="center"><strong>安全可编程 Kubernetes Gateway · Wasm 沙箱路由 · 内置渐进式发布</strong></p>

<p align="center">
  <a href="https://github.com/SamuelSupe/rgnix/actions/workflows/ci.yml"><img src="https://github.com/SamuelSupe/rgnix/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="docs/releases/v1.1.0.zh-CN.md"><img src="https://img.shields.io/badge/version-v1.1.0-0f766e" alt="v1.1.0"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-0f766e" alt="Apache 2.0"></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/Rust-2024_edition-334155" alt="Rust 2024 edition"></a>
</p>

<p align="center">
  <a href="README.md">English</a> · <b>简体中文</b> · <a href="https://samuelsupe.github.io/rgnix/zh/">在线文档</a><br>
  <a href="#为什么选择-rgnix">核心优势</a> · <a href="#3-分钟快速上手">快速上手</a> · <a href="#可编程路由rgl-与-rust-wasm-sdk">可编程路由</a> · <a href="#能力与边界">能力矩阵</a> · <a href="#文档目录">文档</a>
</p>

**rgnix** 是面向多租户平台团队的 **Rust Kubernetes Gateway API / Ingress 控制器与独立 HTTP 反向代理**，数据面使用 Hyper，TCP TLS 使用 OpenSSL，可选的 HTTP/3 使用 rustls。官方 Linux 二进制动态链接 glibc 和 OpenSSL。

平台团队可用它管理路由插件、灰度发布和存量配置迁移。
1. **路由插件隔离**。使用 RGL 或 Rust Wasm SDK 编写插件。每个调用插件的请求使用独立 Wasm 实例，执行指令预算（fuel）、内存和宿主数据均有上限。控制器在插件更新失败时沿用上一有效插件，并重新评估当前资源授权。
2. **路由治理与灰度发布**。使用 `RoutePolicy` 声明阶段权重、稳定分组和指标回退。管理员可配置域名授权、预检配置，并用 `rgnix wait` 检查副本收敛。
3. **迁移与运维**。支持正则路由和受限 `rewrite`、Envoy RateLimitService 分布式限流、代理缓存和安全重试。使用 `diff`、`explain`、`simulate`、`migrate` 和 `test` 离线检查配置与插件。

---

## 为什么选择 rgnix

| 维度 | rgnix 的做法 | 典型收益 |
| :--- | :--- | :--- |
| **安全可编程边缘** | RGL 使用 `rgnix_v1` ABI，`#![no_std]` [Rust Wasm SDK](sdk/rust/README.md) 支持 v1 和 v2；每请求独立沙箱，可检查受限的请求体前缀或完整内容，转发时保留原始请求体 | 应用团队可在资源限制内运行自定义路由。使用 `rgnix test` / `fmt` / `lsp` 与 [VS Code 插件](editors/vscode-rgl/) |
| **强类型 Gateway 治理** | Gateway API (`HTTPRoute` / `GRPCRoute` / `BackendTLSPolicy` / `ReferenceGrant`) + [`rgnix.io/v1beta1` `RoutePolicy` CRD](docs/route-policy.zh-CN.md) | 告别多行嵌套 JSON 注解；直接声明灰度发布、审批、自动回退、JWT/外部鉴权、缓存与安全重试 |
| **变更检查** | 文件中的未知指令会校验失败。提供管理预检、离线模拟与副本收敛门禁 | 发布前检查路由、权限依赖和插件结果，发布后确认生效范围 |
| **标准分布式限流与缓存** | 本地进程令牌桶 + 原生 **Envoy RateLimitService (`envoy.service.ratelimit.v3`)** gRPC 客户端（`open`/`closed`/`local` 故障策略）；独立模式与 K8s 共享 Hyper 磁盘缓存与安全重试 | 由外置服务管理副本共享配额。调用失败时按配置降级 |

---

## 3 分钟快速上手

在 [v1.1.0 正式版](https://github.com/SamuelSupe/rgnix/releases/tag/v1.1.0) 下载 Linux amd64 或 arm64 二进制包及 `SHA256SUMS`。发行镜像为 `ghcr.io/samuelsupe/rgnix:1.1.0`，Helm Chart 为 `oci://ghcr.io/samuelsupe/rgnix/charts/rgnix`，版本为 `1.1.0`。[安装与校验](docs/install-binary.md) · [发布说明](docs/releases/v1.1.0.zh-CN.md) · [升级至 1.0 指南](docs/upgrade-1.0.md)

### 方式一：Kubernetes Gateway API（推荐主场景）

安装 Gateway API v1.6.1 标准 CRD，再用 Helm 部署。首次安装时 Chart 会安装附带的 `RoutePolicy` CRD，升级时如有 CRD 变更需要单独应用。从 v1.0.2–v1.0.4 升级无需变更该 CRD。

```sh
kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.6.1/standard-install.yaml

helm upgrade --install edge oci://ghcr.io/samuelsupe/rgnix/charts/rgnix \
  --version 1.1.0 -n edge --create-namespace \
  --set mode=gateway \
  --set gateway.className=edge \
  --set shutdown.enabled=true \
  --set storage.cache.enabled=true \
  --set storage.uploadTemp.enabled=true
```

在 `edge` 命名空间创建名为 `checkout` 的 `HTTPRoute` 和对应的后端 Service。Chart 的默认监听器只接受同命名空间的路由。以下策略还依赖所填地址上的 Envoy 兼容限流服务。基础路由示例见 [Gateway 部署指南](docs/gateway-api.zh-CN.md)。

```yaml
apiVersion: rgnix.io/v1beta1
kind: RoutePolicy
metadata:
  name: checkout-policy
  namespace: edge
spec:
  targetRefs:
    - group: gateway.networking.k8s.io
      kind: HTTPRoute
      name: checkout
  rateLimit:
    local:
      requestsPerSecond: 200
      burst: 400
      key: ip
    external:
      endpoint: http://ratelimit.platform.svc:8081
      domain: payments-checkout
      timeout: 50ms
      failureMode: local
      key: header:x-tenant
  request:
    buffering: true
    nextUpstream: [error, timeout, http_502, http_503, http_504]
    tries: 2
    backoff: 50ms
  cache:
    enabled: true
    valid: { "200": 30s, "404": 5s }
    lock: true
```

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

## 可编程路由：RGL 与 Rust Wasm SDK

`rgnix` 同时提供**RGL 脚本语言** 与**标准 Rust Wasm SDK**，RGL 使用 `rgnix_v1`，Rust SDK 同时支持 `rgnix_v1` 和 `rgnix_v2`。下方 RGL 示例使用 v1 沙箱限制（默认 10 万 fuel、8 MiB 线性内存、1 MiB 累计宿主数据、禁止 WASI/文件/网络 API）：

### 选项 A：轻量 RGL（加载时直接编译为 Cranelift 机器码）

```lua
-- routes.rgl
function on_request()
    local p = req.path()
    if str.regex_match(p, "^/api/v[0-9]+/") then
        req.set_path(str.regex_replace(p, "^/api/v[0-9]+(/.*)$", "$1"))
    end
    if req.header("x-canary") == "1" or req.json_string("/tenant") == "vip" then
        return route.proxy("canary")
    end
    return route.pass()
end

function on_response()
    resp.set_header("x-gateway", "rgnix")
end
```

### 选项 B：官方 `#![no_std]` Rust Wasm SDK（无需学习新语言）

使用 [`sdk/rust/rgnix-sdk`](sdk/rust/README.md) 编写标准 Rust 插件，编译为约 2 KiB 的 `.wasm` 产物直接挂载：

```sh
cd sdk/rust/examples/canary-router
cargo build --target wasm32-unknown-unknown --release
rgnix test target/wasm32-unknown-unknown/release/rgnix_canary_router.wasm -s tests.json
```

### 配套开发工具链

```sh
rgnix test routes.rgl -s tests.json          # 离线单元测试（同时支持 .rgl 与 .wasm）
rgnix fmt routes.rgl --check                 # 规范化 RGL 代码格式（可接入 CI）
rgnix lsp                                    # 内置 JSON-RPC Language Server（诊断/补全/悬停/格式化）
```

VS Code 用户可直接安装 [`editors/vscode-rgl/`](editors/vscode-rgl/) 获取语法高亮、代码片段与 `rgnix lsp` 实时检查。

---

## 能力与边界

| 领域 | 已实现能力 |
| :--- | :--- |
| **HTTP 与传输** | HTTP/1.1、HTTPS (TLS 1.2+ / SNI 热更新)、客户端/上游 HTTP/2、h2c、gRPC 双向流与 trailers、WebSocket、SSE、受限 CONNECT、可选 HTTP/3 (QUIC)、Linux `io_uring` 异步文件 I/O 与可选网络 I/O |
| **路由与重写** | 精确匹配 (`=`)、优先前缀 (`^~`)、最长前缀、线性时间正则 (`~`/`~*` 与 Gateway `RegularExpression`)、`rewrite` (`last`/`break`/`redirect`/`permanent`) |
| **可编程插件** | RGL (`rgnix_v1`) 与 Rust Wasm SDK；请求/响应钩子、JSON Pointer/query/Cookie/JWT claim/正则 API、受限的完整请求体或前缀检查 |
| **缓存与重试** | Hyper 磁盘响应缓存（Vary、回源锁、过期回退、Linux sendfile）与请求体内存/磁盘缓冲 + 方法感知安全重试（独立模式与 K8s 均支持） |
| **流量与安全** | 可信真实 IP、PROXY v1/v2、CIDR ACL、JWT/JWKS、外部鉴权、客户端/上游 mTLS、本地限流与标准 **Envoy RateLimitService (gRPC v3)** |
| **Kubernetes** | Gateway API (`Gateway`/`HTTPRoute`/`GRPCRoute`/`ReferenceGrant`/`BackendTLSPolicy` + `HTTPRoute` 超时及原生重试，重试需 CRD 支持 `rules[].retry`)、`RoutePolicy` CRD、标准 Ingress、持久检查点恢复 |
| **多租户与发布** | 域名显式授权、namespace 配额与 watch/RBAC 隔离、具名 reader/writer 审计、分阶段灰度、审批、外部指标门禁与自动回退 |
| **运维与迁移** | OTLP 日志/链路传播、本地日志轮转、Prometheus 低基数指标、`check`/`diff`/`explain`/`simulate`/`wait`、`migrate nginx/ingress/compare` |
| **可选 Linux 扩展** | 管理员控制的 [RGL XDP 报文策略](docs/xdp.zh-CN.md)（独立节点 DaemonSet，编译为 eBPF，与 HTTP 数据面解耦） |

### 部署与验收边界

- **Gateway API 一致性**。每个 Deployment 绑定一个预置 Gateway。逐项实现范围与认证状态见 [Gateway API 支持矩阵](docs/gateway-conformance.md)。
- **性能与生产容量**。2026 年 10 月的一个开发快照在三节点 kind 集群完成一小时混合负载，记录 613,597 次请求，未报告失败。吞吐和尾延迟随场景变化，稳定容量和 24 小时运行需按目标环境独立验证。[历史性能记录](docs/performance.zh-CN.md) · [生产验收](docs/production-readiness.md)
- **不支持的 NGINX 特性**：无完整 LuaJIT 模块兼容、无 `stream`/`mail` 四层代理、无嵌套/命名 `@` location、无 `map`/`if`、无内置 ACME 自动签证书（K8s 建议配合 cert-manager）。详见 [NGINX 兼容矩阵](docs/compatibility.md)。

---

## CLI 一览

```text
# 数据面与控制器
rgnix gateway --gateway ns/name --publish-service ns/svc [--cache-dir DIR]
rgnix ingress --ingress-class rgnix --publish-service ns/svc [--cache-dir DIR]
rgnix serve   -c nginx.conf [--admin 127.0.0.1:9090] [--threads 2]

# 变更防呆与迁移
rgnix check    -c nginx.conf
rgnix diff     -c candidate.conf --against nginx.conf
rgnix explain  -c nginx.conf --host app.example.test --path /api/v1/orders
rgnix simulate -c nginx.conf --request request.json
rgnix wait     --admin-url http://127.0.0.1:9090 --token-file token --expected-sha256 DIGEST
rgnix migrate  nginx -c /etc/nginx/nginx.conf --accept-process-differences -o rgnix.conf
rgnix migrate  ingress -f ingress.yaml --emit-policy-crd -o gateway.yaml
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
| **Kubernetes 与 Gateway** | [Gateway API 指南](docs/gateway-api.zh-CN.md) · [RoutePolicy CRD 与外置限流](docs/route-policy.zh-CN.md) · [Gateway Conformance 矩阵](docs/gateway-conformance.md) · [多租户治理与灰度](docs/governance.md) |
| **插件与可编程路由** | [RGL 语言与 ABI](docs/rgl.md) · [Body 路由边界](docs/request-body.md) · [Rust Wasm SDK](sdk/rust/README.md) · [VS Code 插件](editors/vscode-rgl/README.md) |
| **代理、缓存与迁移** | [NGINX 兼容矩阵](docs/compatibility.md) · [响应缓存与缓冲](docs/proxy-cache.md) · [请求缓冲与安全重试](docs/proxy-request.md) · [限流范围与 RLS](docs/shared-rate-limits.md) · [迁移工具](docs/migration.zh-CN.md) |
| **运维与可观测性** | [部署与 Helm 运维](docs/deployment.md) · [流量策略详解](docs/product-features.md) · [OTLP 日志](docs/otlp.md) · [链路追踪](docs/tracing.md) · [日志轮转](docs/log-rotation.md) · [Prometheus 指标](docs/metrics.md) · [副本发布门禁](docs/publication.md) |
| **TLS 与 Wasm 插件** | [混合后量子 TLS](docs/tls-pqc.md) · [插件交付与配置](https://samuelsupe.github.io/rgnix/zh/route-policy/#wasm-plugin-delivery) |
| **性能、发布与归档** | [v1.1.0 发布说明](docs/releases/v1.1.0.zh-CN.md) · [v1.0.4 发布说明](docs/releases/v1.0.4.zh-CN.md) · [v1.0.0 发布说明](docs/releases/v1.0.0.zh-CN.md) · [v1.0.0 与 NGINX 对比报告](docs/validation-rgnix-1.0-nginx-2026-12-08.zh-CN.md) · [升级至 1.0 指南](docs/upgrade-1.0.md) · [更新记录](CHANGELOG.md) · [性能现状](docs/performance.zh-CN.md) · [生产验收](docs/production-readiness.md) · [历史验证归档](docs/archive/README.zh-CN.md) |
| **可选 Linux 扩展** | [RGL XDP 报文策略](docs/xdp.zh-CN.md) · [安全报告](SECURITY.md) · [参与开发](CONTRIBUTING.md) |

## 许可证

[Apache License 2.0](LICENSE)。Vendored `hyper`、`hyper-util` 与 `h3` 补丁及来源说明见 [vendor/README.md](vendor/README.md)。

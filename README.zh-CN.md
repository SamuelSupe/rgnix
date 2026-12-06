<p align="center">
  <img src="docs/assets/readme-hero.svg" alt="rgnix — 内置编译式路由语言的 Rust HTTP Server、Ingress 与 Gateway API" width="100%">
</p>

<p align="center"><strong>NGINX 风格配置 · Lua 风格路由 · 编译执行</strong></p>

<p align="center">
  <a href="https://github.com/SamuelSupe/rgnix/actions/workflows/ci.yml"><img src="https://github.com/SamuelSupe/rgnix/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/SamuelSupe/rgnix/releases"><img src="https://img.shields.io/github/v/release/SamuelSupe/rgnix?include_prereleases&amp;color=ea580c" alt="最新预览版本"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-0f766e" alt="Apache 2.0"></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/Rust-2024_edition-334155" alt="Rust 2024 edition"></a>
</p>

<p align="center">
  <a href="README.md">English</a> · <b>简体中文</b><br>
  <a href="#快速运行">快速运行</a> · <a href="#编程式路由">路由插件</a> · <a href="#kubernetes-ingress">Kubernetes</a> · <a href="#日志与可观测性">可观测性</a> · <a href="#实际验证">实际验证</a>
</p>

**rgnix** 将 HTTP 服务、反向代理和 Kubernetes Ingress/Gateway API controller 放进一个 Rust 二进制。当前开发版本仅使用 Hyper 与 OpenSSL；内置 Lua 风格语言 **RGL → WebAssembly → Wasmtime/Cranelift 机器码**，在加载配置时完成编译。

> **v0.5.0 预览版**更新 HTTP/1 执行路径、后端选择、Gateway 路由索引、RGL 请求状态及 Linux 静态文件传输，同时公开 NGINX/OpenResty 对照差距和未解决的性能限制；不宣称已达到性能对等。[下载](https://github.com/SamuelSupe/rgnix/releases/tag/v0.5.0) · [发布说明](docs/releases/v0.5.0.md) · [更新记录](CHANGELOG.md)。部署前请查看[验证范围](#实际验证)和 [NGINX 兼容矩阵](docs/compatibility.md)。

当前实验分支已把 TLS/SNI、HTTP/2/h2c/gRPC、WebSocket、RGL/body 检查、认证、静态文件/压缩及 Ingress/Gateway 策略接入 Hyper 内核，并加入跨监听器连接上限和共享空闲池预算。当前开发源码已移除 Pingora，只保留 Hyper。选择方式和限制见 [Hyper 数据面](docs/hyper-experimental.md)，实际验证见[内核补齐记录](docs/validation-hyper-kernel-2026-09-28.md)；旧 HTTP/1 性能结果不能代表这一版。

## 主要能力

**HTTP 处理之前的报文策略：**[RGL XDP 入口过滤](docs/xdp.md)将 `on_xdp()` 编译为 eBPF，支持观察模式、作用范围、包和字节令牌桶、可过期地址集合、规则指标、OTLP 报文事件、自动更新、持久化回退和 PCAP 回放。可选 Helm 节点代理独立于 HTTP Deployment 运行；另提供兼容 libxdp dispatcher 的编译产物。

**更可靠的 Gateway 变更：**标准 HTTPRoute 镜像与总超时、隔离预检和准入、副本配置状态及 `rgnix wait`。准入仅作用于指定控制器，证书无须重启即可更新；灰度推进汇总各副本样本，编译受命名空间预算限制，排空在配置期限内保护活跃流。见[Gateway 契约](docs/gateway-api.md)、[发布状态](docs/publication.md)及[实测记录](docs/validation-gateway-hardening-2026-09-26.md)。

**单个二进制交付：**[Gateway API](docs/gateway-api.md)、[本地限流](docs/shared-rate-limits.md)、[迁移工具](docs/migration.md)及 Linux amd64/arm64 原生产物。Gateway 采用预置数据面，尚未取得上游 conformance 认证。

| 领域 | 已实现能力 |
| :--- | :--- |
| **HTTP 与代理** | HTTP/1.1、HTTPS、客户端/上游 HTTP/2、h2c、gRPC 双向流与 trailers、WebSocket、SSE、流式请求体 |
| **响应缓存与缓冲** | Hyper 代理磁盘缓存、Vary、回源锁、过期/失败回退、有界内存和临时文件；[支持边界](docs/proxy-cache.md) |
| **配置** | 有明确边界的 NGINX 子集、严格诊断、头部继承、URI 替换、原子热更新 |
| **编译式路由** | 有类型的 RGL、请求/响应钩子、JSON/query/Cookie/claim API、受限完整 Body 或前缀读取 |
| **流量与安全** | 可信真实 IP、PROXY v1/v2、CIDR ACL、JWT/JWKS、外部认证、客户端/上游 mTLS、限流与并发预算 |
| **后端调度** | 加权轮询、最少连接、加权哈希、黏性 Cookie、主动/被动健康检查、DNS TTL 更新 |
| **静态文件与 TLS** | root/alias、索引、条件请求、单段 Range、受限 SPA fallback、gzip/Brotli、SNI 证书热更新与到期指标 |
| **Kubernetes** | 标准 Ingress 与持久恢复；Gateway/HTTPRoute/GRPCRoute 预览、Service 权重、ReferenceGrant、EndpointSlice 与 TLS Secret 热更新 |
| **多租户治理** | 管理员配额与域名授权、限定 namespace 的 watch/RBAC、具名读写身份与操作审计 |
| **发布管理** | Service 权重、受限镜像流量、稳定分组、分阶段灰度、审批、指标门禁、错误率/时延及业务指标自动回退 |
| **运维** | OTLP 日志/链路、本地日志轮转、Prometheus 指标、模拟、配置 diff/预检、可选准入 Webhook、持久化历史回退 |
| **可选 XDP** | 编译式报文策略、观察模式、包和字节预算、地址集合、原子替换、持久化链接及独立节点代理 |

## 快速运行

### 下载 Linux amd64 或 arm64 版本

从 [v0.5.0 Release](https://github.com/SamuelSupe/rgnix/releases/tag/v0.5.0) 下载对应架构的压缩包与 **SHA256SUMS**。以下为 amd64，AArch64 请设置 `arch=arm64`：

```sh
arch=amd64
archive="rgnix-0.5.0-linux-$arch.tar.gz"
curl -fLO "https://github.com/SamuelSupe/rgnix/releases/download/v0.5.0/$archive"
curl -fLO https://github.com/SamuelSupe/rgnix/releases/download/v0.5.0/SHA256SUMS
grep " $archive\$" SHA256SUMS | sha256sum -c -
tar -xzf "$archive"
cd "rgnix-0.5.0-linux-$arch"
./rgnix check -c examples/nginx.conf
./rgnix serve -c examples/nginx.conf
```

另开终端执行 `curl http://localhost:8080/health`。静态首页可以直接访问；`/api/` 需要自行启动 **9001–9003** 端口上的应用上游。查看 [Linux 运行依赖](docs/install-binary.md)。相对路径以主配置文件目录为基准。

### 容器或源码运行

非 root 镜像包含 **linux/amd64 与 linux/arm64** 原生二进制：

```sh
git clone --branch v0.5.0 https://github.com/SamuelSupe/rgnix.git
cd rgnix
docker run --rm -p 8080:8080 -v "$PWD/examples:/etc/rgnix:ro" \
  ghcr.io/samuelsupe/rgnix:0.5.0 serve -c /etc/rgnix/nginx.conf
```

源码构建在 Linux 上使用 **Rust 1.90+**；依赖由 `Cargo.lock` 锁定，Docker 与 CI 使用 Rust 1.98.0：

```sh
# Debian / Ubuntu；Rust 需单独安装。
sudo apt-get update
sudo apt-get install -y build-essential cmake pkg-config libssl-dev
cargo build --release --locked
./target/release/rgnix serve -c examples/nginx.conf
```

普通 Cargo 构建仅包含 Hyper，继续使用系统分配器；`--no-default-features` 也使用 Hyper，`check` 按 Hyper 预检。当前开发分支的 Docker 构建与未来原生发行包默认启用 `http3,jemalloc`，镜像构建可用 `CARGO_FEATURES` 覆盖；[切换与验收记录](docs/hyper-default-rollout.md)仍保留未完成项：24 小时长测未通过，历史版本的共享 Redis 限流路径出现过 503；当前开发版本已改为本地限流，仍需重新长测。这不改变已有 v0.5.0 发行产物。

Hyper 默认构建通过了双架构 Bookworm 发行产物与镜像检查。24 小时混合负载因共享限流失败；[验证记录](docs/validation-hyper-default-2026-10-01.md)保留失败证据及当前定位状态。

[镜像签名、校验和与产物证明](docs/releases.md) · [部署文档](docs/deployment.md)。

## 编程式路由

通过 `rgnix_script` 挂载 `.rgl` 源码或已编译的 `.wasm`：

```nginx
events {}
http {
    upstream app { server 127.0.0.1:9001; }
    upstream canary { server 127.0.0.1:9002; }
    server {
        listen 8080;
        server_name app.example.com;
        location /api/ {
            proxy_pass http://app/;
            rgnix_script routes.rgl;
        }
    }
}
```

```lua
-- routes.rgl
function on_request()
    if req.header("x-canary") == "1" then
        return route.proxy("canary")
    end
    return route.pass()
end

function on_response()
    resp.set_header("x-proxy", "rgnix")
end
```

`route.pass()` 使用匹配动作和 `proxy_pass` 的 URI 替换规则；`route.proxy()` 选择获准后端并保留请求 URI。`req.set_path()` 设置最终路径，不重新匹配 location。已锁定的灰度回退优先于脚本选择的后端。

每个请求独享 Wasm 实例，默认限制为**每次钩子 10 万 fuel、8 MiB Wasm 内存、1 MiB 累计宿主数据**。宿主修改仅在钩子成功后提交；不开放 WASI、文件、网络或进程 API。RGL 是独立语言，不能直接运行任意 Lua 模块。详见[语言与 API](docs/rgl.md)。

### 按 POST Body 路由，支持截断读取前缀

| 检查策略 | 判断示例 | 转发行为 |
| :--- | :--- | :--- |
| `rgnix_request_body full 64k;` | `req.json_string("/tenant") == "vip"` | 在配置上限内缓冲，再转发完整请求体 |
| `rgnix_request_body prefix 4k;` | `req.body_contains("route=vip;")` | 只检查前 4096 字节，随后转发已读字节和剩余数据流 |

截断只影响插件用于判断的输入。**预读保留完整原始请求体；网络层是否重放由上游重试策略决定。** 读取需显式开启，受大小、时间和并发预算约束；独立服务和 Ingress 均支持。[Body API](docs/request-body.md) · [可运行示例](examples/body-routing.conf)。

## Kubernetes Ingress

安装带版本的 OCI Chart：

```sh
helm upgrade --install rgnix oci://ghcr.io/samuelsupe/rgnix/charts/rgnix \
  --version 0.5.0 --namespace rgnix-system --create-namespace \
  --set shutdown.enabled=true
kubectl -n rgnix-system rollout status deployment/rgnix
```

Chart 默认部署**两个副本**，包含 IngressClass、RBAC、Service、探针、PDB 与优雅终止，无需自定义 CRD。先准备应用 Service 与 TLS Secret，再应用 [Ingress 示例](examples/ingress.yaml)。

- 支持精确/通配域名、默认后端、命名/数字 Service 端口以及 Kubernetes `Exact`/`Prefix` 路径；`ImplementationSpecific` 定义为 Prefix。
- 使用就绪且未终止的 IPv4/IPv6 端点；无端点返回 503。通过 [Ingress 策略](examples/ingress-policies.yaml)配置 HTTPS/私有 CA 和 HTTP/2。
- 通过 `rgnix.io/script: routes/main.rgl` 引用同 namespace 的 ConfigMap 插件；脚本仅能选择当前 Ingress 声明的后端。
- 在控制器 namespace 的 ConfigMap 中保存已接受配置。坏插件更新保留上一有效版本，资源删除和端点撤销仍然生效。

### Gateway API

安装固定版本的标准 CRD 后，选择 Helm `mode=gateway`。每个 Deployment 绑定一个 Gateway，HTTPRoute、GRPCRoute 共用代理与插件内核；JWT/外部认证、BackendTLSPolicy、Service 权重、镜像和灰度控制遵循[字段与策略支持范围](docs/gateway-api.md)。

有效插件源码与路由策略存入绑定 UID 的 ConfigMap 检查点。当前源码无效时，新副本可恢复上一有效版本；权限、端点、Secret 和资源删除继续实时生效。检查点为异步持久化。[Gateway 示例](examples/gateway.yaml) · [迁移评估](docs/migration.md)。

### 租户边界与分阶段发布

管理员可以限制 watch 范围、授权域名，并按 namespace 限制配置大小、路由、请求、插件、外部认证及镜像流量。具名 reader/writer 身份限定可管理的 namespace；凭证与策略文件原子热更新。[治理指南](docs/governance.md) · [配额与变更管理](docs/platform-policies.zh-CN.md)。

通过注解声明 **90/10 Service 分流**：

```yaml
metadata:
  annotations:
    rgnix.io/traffic-policy: >-
      {"revision":"checkout-v2",
       "backends":[{"service":"checkout-stable:http","weight":90},
                   {"service":"checkout-canary:http","weight":10}]}
```

[完整灰度示例](examples/ingress-rollout.yaml)包含稳定分组、流量镜像、阶段权重、审批及错误率/p95 回退。外部 JSON 指标门禁在指标异常或不可用时阻止推进；`metric_rollback` 还可在持续失败后触发持久化回退，与本地错误率/时延回退配合使用。发布进度跨控制器重启保留。文件 diff、候选预检和可选 TLS 准入 Webhook 在发布前校验变更。

**请求速率、并发与资源预算均按进程执行。** 每个副本独立持有令牌桶，应按部署总额度分配每副本限额。配置与升级说明见[本地限流](docs/shared-rate-limits.md)。硬 CPU/内存隔离应使用独立控制器 Deployment/IngressClass、限定 watch 与 Kubernetes 资源限制。

## 日志与可观测性

将访问日志与 span 同时发送到 OpenTelemetry Collector 或支持 OTLP/HTTP protobuf 的第三方平台：

```sh
OTEL_SERVICE_NAME=rgnix-edge rgnix serve -c examples/nginx.conf \
  --otlp-logs-endpoint http://collector:4318/v1/logs \
  --otlp-traces-endpoint http://collector:4318/v1/traces \
  --trace-sample-ratio 0.1
```

支持认证头、HTTPS/私有 CA、后台有界队列、丢弃指标及退出刷新。继承并向后端传递 W3C `traceparent`、`tracestate`；业务后端、外部鉴权与镜像请求各有独立子 span。本地及 OTLP 访问日志关联 server span。Ingress 使用同一 exporter，并支持从 Helm Secret 读取凭证。[日志导出](docs/otlp.md) · [链路传播与采样](docs/tracing.md)。

传播、鉴权/镜像子 span 与日志关联的运行证据见[链路验证记录](docs/validation-tracing-2026-09-25.md)。

本地日志可以按大小或 UTC 时间轮转，设置保留份数与 gzip：

```nginx
http {
    access_log /var/log/rgnix/access.log;
    error_log /var/log/rgnix/error.log warn;
    rgnix_log_rotation size=100m interval=1d keep=7 gzip=on;
    # 添加 server 配置；预先创建可写日志目录。
}
```

本地日志与 OTLP 可以同时启用。使用 **SIGUSR1** 重开文件，配合外部 logrotate。[轮转指南](docs/log-rotation.md) · [可运行示例](examples/logging.conf)。

独立管理端口提供 `/healthz`、`/readyz` 和 `/metrics`，这些接口无需认证，应部署在受保护的管理网络。`/v1/*` 管理接口需要 token，可用于查看配置、解释路由、模拟、发布控制和历史回退。[运维与指标](docs/deployment.md)。

运维指标覆盖上游分阶段耗时/连接复用、body 流量/预读、后端与租户预算占用、watch/Lease 状态、发布门禁及 Linux CPU/RSS/FD 指标。Helm 提供独立 metrics Service 和可选 ServiceMonitor，配套[指标目录与抓取说明](docs/metrics.md)、[Prometheus 告警规则](examples/prometheus-alerts.yaml)。

## 可选 XDP 报文策略

先编译管理员控制的 RGL 策略并检查产物，再按部署文档挂载到网卡：

```sh
rgnix xdp compile examples/edge-managed.rgl -o edge.o
rgnix xdp check edge.o --config examples/xdp-policy.json
```

编译需要带 BPF 目标的 Clang；部署需要支持的 Linux 内核、网卡及 BPF 权限，建议先保留示例的观察模式。预编译对象可使用普通运行镜像加载。XDP 处理报文地址和端口，HTTP 与 body 路由仍使用 Wasm。[挂载、观察与回退](docs/xdp.md)。

## CLI 与运行架构

```text
rgnix serve -c nginx.conf [--admin 127.0.0.1:9090] [--threads 2]
rgnix check -c nginx.conf
rgnix compile routes.rgl -o routes.wasm
rgnix dump -c nginx.conf
rgnix diff -c candidate.conf --against nginx.conf
rgnix explain -c nginx.conf --host example.com --path /api
rgnix simulate -c nginx.conf --request request.json
rgnix ingress --ingress-class rgnix --publish-service namespace/service
rgnix gateway --gateway namespace/name --publish-service namespace/service
rgnix wait --admin-url http://127.0.0.1:9090 --token-file /run/secrets/admin --expected-sha256 DIGEST
rgnix xdp compile edge.rgl -o edge.o
rgnix migrate nginx -c nginx.conf
rgnix migrate ingress -f ingress-and-services.yaml -o gateway.yaml
rgnix migrate compare --before old.conf --after new.conf --requests requests.json
```

`check` 完成配置、DNS、证书和插件校验，不启动监听；`compile` 输出可移植 Wasm。**SIGHUP** 热更新独立服务的路由、脚本、证书和日志策略；**SIGTERM** 优雅终止。监听参数和工作线程变化需要重启。

```mermaid
flowchart LR
    Files[配置 + RGL] --> Build[校验与编译]
    K8s[Kubernetes 资源监听] --> Build
    Build --> Snapshot[不可变运行快照]
    Request[HTTP 请求] --> Router[域名与路径匹配]
    Snapshot --> Router
    Router --> Policy[认证、预算与请求钩子]
    Policy --> Proxy[Hyper 代理]
    Policy --> Local[静态文件或直接响应]
    Proxy --> Response[响应钩子与遥测]
    Local --> Response
```

编译仅发生在控制面。快照原子发布，在途请求保留原版本；模拟器展示最终转发计划，不发送业务请求，也不修改真实计数器。

## 实际验证

[发布流程](https://github.com/SamuelSupe/rgnix/actions/workflows/release.yml)要求原生 **amd64 与 arm64** Rust/行为回归、Clippy 和 Debian release 构建通过，再使用 amd64 产物执行 Kubernetes Gateway/TLS/gRPC 检查，之后才发布。见 [v0.5.0 发布说明](docs/releases/v0.5.0.md)和[产物校验方法](docs/releases.md)。

v0.5.0 候选版在两种架构上分别通过 **22 项 Rust 测试、340 项原生行为检查**，另通过 **61 项 XDP 检查和 115 项 Kubernetes Gateway 检查**。600 秒、200 条额外路由的混合负载完成 **105,806 次请求，零失败**，包含配置发布与 Pod 替换。这些是限定环境的行为和连续性结果。[候选产物身份、原始结果与限制](docs/validation-release-0.5.0.md)。

发布前第九轮源码通过 **640 项不同检查**，覆盖应用/RGL、Pingora 代理/HTTP/1/计时器及真实 HTTP/产品行为。这是源码验证记录，不表示发布工作流执行了同样的全部 640 项检查。[具体范围与产物身份](docs/validation-performance-round9-2026-09-27.md)。

### 性能：公开差距与剩余工作

[性能指南](docs/performance.md)区分已实现改动、历史测试产物和历史 Pingora 实验。第九轮双 worker、64 连接 HTTP/1 对照中，1 KiB 普通代理中位数为 **rgnix 103,596 req/s、NGINX 1.30.5 194,876 req/s**。64 连接相同二进制 A/A 校准仍失败（配对差异 **12.23%**），另有一个 256 连接窗口出现 **40.911 ms P99**。这些观测不能证明稳定容量或小幅百分比收益。

后续[单 worker 诊断](docs/validation-pingora-audit-2026-09-28.md)发现，使用我们**修改过的 vendor 依赖**的最小代理也明显慢于 NGINX；它不是官方原版 Pingora 的基准。新发现的头部数组、body 所有权和 vectored write 优化均**尚未实现，不属于 v0.5.0 的能力或收益**。

完整内核的[9 月 30 日 Hyper 优化](docs/validation-hyper-performance-2026-09-30.md)复用提示响应队列、避免普通代理 URI 重建，并合并小文件读取。1 KiB 代理分配/重分配调用从约 **36.5 降到 30.6 次/请求**，累计申请字节减少约 **43%**。最终 90 窗 NGINX 1.28.0 对照零错误，但没有场景的两个对照程序同时通过校准；静态文件峰值内存更高，不能宣布稳定吞吐收益或性能对等。

[最初的 NGINX/OpenResty 对照](docs/validation-nginx-openresty-2026-09-27.md)针对已发布的 v0.4.0。后续 NGINX 重测中 OpenResty 仅作为共同上游，不是更新后的 OpenResty 前端成绩。报告保留所有原始窗口、被否决的实验与适用限制。

**仍未完成的验收：**稳定生产容量、完整 Gateway conformance、24 小时压力、物理节点/网络故障、云负载均衡、生产 CNI 兼容。此前 [Gateway](docs/validation-gateway-hardening-2026-09-26.md)、[tracing](docs/validation-tracing-2026-09-25.md)及[metrics](docs/validation-metrics-2026-09-25.md)记录保持其原版本与范围。

## 范围与文档

rgnix 实现明确的 NGINX 子集，不包含完整 Lua/NGINX 兼容、正则及嵌套 location、`rewrite/map/if`、ingress-nginx 注解或不受限制的业务请求重放。文件模式 Hyper 已支持[请求体缓冲与安全重试](docs/proxy-request.md)。Gateway API 的范围见[独立兼容说明](docs/gateway-api.md)。不支持的配置会给出诊断。

| 文档 | 内容 |
| :--- | :--- |
| [兼容矩阵](docs/compatibility.md) | 指令、继承、变量及兼容差异 |
| [RGL](docs/rgl.md) · [Body 路由](docs/request-body.md) | 语言、宿主 API、ABI、沙箱与读取边界 |
| [流量策略](docs/product-features.md) | 认证、调度、静态文件、压缩和链路 |
| [治理](docs/governance.md) · [平台策略](docs/platform-policies.zh-CN.md) | 域名、配额、身份、灰度、预检、准入与回退 |
| [部署运维](docs/deployment.md) | Helm、TLS、恢复、指标与终止 |
| [发布状态](docs/publication.md) · [生产验收](docs/production-readiness.md) | 副本收敛、CLI 门禁、规模和持续负载验证 |
| [Gateway API](docs/gateway-api.md) · [迁移工具](docs/migration.md) | 资源与字段范围、迁移评估及候选配置 |
| [发行流程](docs/releases.md) · [安全报告](SECURITY.md) | 构建门禁、签名产物、版本与报告渠道 |
| [OTLP](docs/otlp.md) · [文件日志](docs/log-rotation.md) | 导出、轮转与投递边界 |
| [验证记录](docs/validation-gateway-hardening-2026-09-26.md) · [参与开发](CONTRIBUTING.md) | 运行证据、复现方法与开发检查 |

## 许可证

[Apache License 2.0](LICENSE)。Hyper 与 HTTP/3 补丁及上游来源见 [vendor/README.md](vendor/README.md)。

当前 Hyper 加固增加来源/监听器连接隔离、待建连接限额、资源耗尽后的接收恢复和服务 reactor 健康探针。路由更新保留安全等价的上游池与 TLS 会话；凭据和策略变化继续隔离。构建/发布门槛让同一产物覆盖两种内核，实际实现与运行范围见[加固记录](docs/validation-hyper-primary-2026-10-01.md)；远端发行门槛尚未执行。

Hyper 默认内核进一步支持受限 CONNECT、H2 WebSocket 转换、有界 h2c Upgrade、Linux sendfile、按配置版本隔离的 TLS 恢复、下游可配置超时和独立进程宿主。`http3` 特性提供 QUIC 下游、CONNECT、转发到 H1/H2 的 WebSocket、中间响应和包含 mTLS 的会话恢复，并支持 Helm UDP 暴露。H2 未完成首部块也有不受活跃流干扰的总时限。详见[支持边界](docs/hyper-experimental.md)、[部署验证](docs/validation-hyper-gaps-2026-10-01.md)及[协议验证](docs/validation-hyper-protocols-2026-10-01.md)。当前开发版本默认使用 Hyper；完整 Gateway conformance、24 小时稳定性和生产性能对等尚未确认。

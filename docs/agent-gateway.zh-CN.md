# Agent 原生流量实验网关（Kubernetes）

> **面向软件自主演进的 K8s 流量网关：全流量自动染色、硬护栏镜像验证与安全灰度。**

**rgnix 2.0** 从高性能 Rust Kubernetes Gateway 演进为 **Agent 原生流量实验网关（面向 AI Agent 的生产流量验证网关）**，为软件自主演进（**AutoLoop**）提供生产级流量验证基础设施。

为保持数据面极致轻量与确定性，**rgnix** 不内置 Response Diff Worker 或统计查询存储，而是将四大核心系统的职责清晰解耦：

| 系统 | 核心职责 |
| :--- | :--- |
| **rgnix（流量实验网关）** | 全流量自动版本染色（`X-Rgnix-*` + W3C `baggage`）、硬护栏非阻塞多候选异步镜像（`MirrorGuard` + 平台 `mirrorBaseline`）、无脚本声明式 `params.json` + RGL/Wasm 沙箱调度、硬性能力/TTL 护栏，以及 3 工具 CLI / MCP 校验门禁 |
| **可观测性平台** | 汇集指标、日志、链路和性能剖析数据。按 `rgnix.exp.id` 筛选实验，排除 `rgnix.warmup=true` 的预热请求。在日志或链路中用 `rgnix.pair_id` 关联请求，按 `rgnix.variant` 对比 `V1` 与 `V2/V3` 的表现。 |
| **AI Coding Agent** | 探测路由契约、编写代码优化、通过 `rgnix mcp` 校验声明式 `params.json`（或 RGL）、仅 Patch 获 RBAC 授权的拆分 ConfigMap，并直接读取观测数据做出演进决策 |
| **独立发布控制器** | 负责真实用户流量的渐进式灰度放量（`1% → 5% → 20% → 50% → 100%`）、正式晋升与自动回滚——与 Coding Agent 严格权限隔离（`allowProxy: false`） |

[![rgnix AutoLoop 流量实验架构。镜像期间，V1 响应用户请求，rgnix 将请求异步复制给 V2 和 V3。只有发布控制器能调整线上流量权重。](assets/agent-rgnix-flow.png)](assets/agent-rgnix-flow.png)

---

## 1. 全流量自动版本染色（零 RGL 基线）

经过 `rgnix gateway` 的每一条请求——**即使路由未挂载 RGL、实验已关闭（`enabled: false`）或脚本触发 `failOpen`**——都会自动从目标 Kubernetes `Service` 标签提取版本元数据并完成权威染色：

- **自动读取的 Service 标签：**
  - `rgnix.io/variant`（缺省回退至 Service 名，例如 `baseline`、`candidate-v2`、`candidate-v3`）
  - `app.kubernetes.io/version` / `version`（例如 `v1.59.2-opt1`）
  - `rgnix.io/git-sha`（例如 `a82b37f`）
- **防伪造边界：** 在任何脚本或路由决策执行前，`rgnix` 剥离客户端伪造的 `x-rgnix-*` 头及 W3C `baggage` 中的 `rgnix.*` 键（同时保留非 `rgnix.*` 业务 baggage，并在 HTTP Trailer 中拦截 `x-rgnix-*`）。
- **下游权威注入：**
  - HTTP 请求头：`X-Rgnix-Traffic-Type`（`primary` / `canary` / `shadow`）、`X-Rgnix-Variant`、`X-Rgnix-Service-Version`，以及实验激活时的 `X-Rgnix-Exp-Id`、`X-Rgnix-Pair-Id`、`X-Rgnix-Warmup`。
  - W3C `baggage`：`rgnix.traffic_type`、`rgnix.variant`、`rgnix.service_version`、`rgnix.exp_id`、`rgnix.pair_id`、`rgnix.warmup`。
  - 镜像专用安全头：`X-Rgnix-Mirror: true`（防自镜像环路）与 `X-Rgnix-Mirror-ReadOnly: true`（向下游应用传递只读镜像提示）。
- **可观测性基数纪律：**
  - **OTLP Trace 与访问日志**携带完整实验上下文（`rgnix.exp.id`、`rgnix.variant`、`rgnix.service.version`、`rgnix.git.commit`、`rgnix.traffic_type`、`rgnix.pair_id`、`rgnix.warmup`、`rgnix.script.digest`、`rgnix.script.decision`、`rgnix.script.reason`）。
  - **Prometheus** 默认保留原有请求计数。在 Helm 中设置 `metrics.experiments.enabled=true` 开启[按实验统计](metrics.md#experiment-metrics)。筛选 `warmup="false"`，按 `experiment_id` 和 `variant` 对比 `primary`、`canary` 和 `shadow`。镜像返回 HTTP 500 时，传输计数为 `sent`，实验状态类别为 `5xx`。配对 ID 和提交哈希保留在日志与链路中。

---

## 2. 无脚本声明式 `params.json`（默认路径）与 RGL 逃生舱

### 无脚本声明式 `params.json`（覆盖约 80% 实验，零 Wasm 开销）

当 `params.json`（通过 `RoutePolicy.spec.script.configRef` 挂载）包含 `rules` 数组时，`rgnix` 直接在 Rust 原生路径求值——**无需 Wasm 编译、无 fuel 风险、无语法错误**；即使同一个 `RoutePolicy` 预置了 `route.rgl` ConfigMap，声明式 `rules` 也会优先执行，移除 `rules` 即可无缝切回 `route.rgl`。

```json
{
  "enabled": true,
  "expires_at": "2026-12-25T01:00:00Z",
  "warmup_until": "2026-12-24T23:35:00Z",
  "experiment_id": "observability-query-opt-001",
  "rules": [
    {
      "name": "readonly-query-dual-shadow",
      "match": {
        "methods": ["POST"],
        "path_prefix": "/api/v1/query",
        "json_eq": { "/query_type": "dql_readonly" }
      },
      "sampling": "request",
      "mirror_bps": 500,
      "mirrors": ["query-v2:8080", "query-v3:8080"],
      "require_healthy": true,
      "reason": "dql_readonly_shadow"
    }
  ]
}
```

- **强制时间边界与预热隔离：** 当 `RoutePolicy.spec.traffic.maxExperimentTtl` 已配置且 `enabled: true` 时，必须提供不超过 `maxExperimentTtl` 的 RFC3339 UTC `expires_at`。设置 `warmup_until`（`<= expires_at`）后，预热期请求会自动打标 `X-Rgnix-Warmup: true` / `rgnix.warmup=true`，便于观测查询精准剔除冷启动毛刺。
- **无偏与粘性采样：** 镜像验证推荐使用 `"sampling": "request"` 避免大租户偏斜；需要会话/租户粘性时使用 `"sampling": "cohort"` 并指定 `cohort_header`。

### RGL 沙箱逃生舱

仅当需要声明式规则无法表达的复杂分支逻辑时，再修改独立拆分的 `route.rgl` ConfigMap（`spec.script.configMapRef`）。开启 `strictNullCheck: true` 后，编译器静态拦截未判空使用（`RGL_NULLABLE_USE`）、未声明后端（`RGL_UNKNOWN_BACKEND`）、能力越权（`RGL_CAPABILITY_FORBIDDEN`）及受保护/染色头修改（`RGL_PROTECTED_HEADER`）。详见 [RGL 语言与 Agent API 参考](rgl.md)。

---

## 3. 硬性安全护栏与可控镜像（`MirrorGuard` 与平台 `mirrorBaseline`）

- **Coding Agent 无法劫持真实流量：** 配置 `spec.script.capabilities.allowProxy: false`（以及 `allowReply: false`、`allowPathRewrite: false`、`allowMirror: true`、`maxMirrorsPerRequest: 2`），在离线门禁与数据面运行时双重禁止 `route.proxy(...)` 和声明式 `"proxy"`。
- **平台级不可降级镜像治理策略（`SecurityPolicy.spec.mirrorBaseline` 与 `tenancy.mirror_policy`）：** 平台运维可对**全部**镜像路径（包括标准 Gateway API `RequestMirror`、`RoutePolicy.spec.traffic.mirror(s)` / `rgnix.io/traffic-policy` 以及 RGL/声明式 `mirrors`）统一施加目标白名单（`allowedTargetNamespaces`、`allowedTargetServices`）、强制剥离敏感头（`mandatoryStripHeaders`，优先于租户 `allowHeaders`）、查询参数键脱敏（`redactQueryKeys`）、JSON 指针 fail-closed 脱敏（`redactJsonPointers`）、完整省略请求体（`omitBody`）、`requireHeaderAllowlist`、`requireReplacementIdentity` 与 `X-Rgnix-Mirror-Classification` 分级头；越权目标或策略违背统一返回 `PolicyLocked` fail-closed。
- **Fail-Closed 请求头白名单与只读 Secret 凭证替换：** 配置 `spec.traffic.mirrorGuard.allowHeaders` 仅向镜像候选转发显式允许的请求头（默认剥离 `Cookie` 与生产用户凭据），并通过 `replaceHeaderFromSecret` 注入只读 ServiceAccount 凭证。
- **方法/路径白名单与防自镜像环路：** 通过 `allowedMethods`、`allowedPathPrefixes`、`maxBodyBytes`、`timeout` 与 `allowSelfMirror: false`（拦截携带 `X-Rgnix-Mirror: true` 的请求及指向主后端的镜像），在网关层杜绝写放大与镜像死循环。
- **集群级配额分摊与非阻塞隔离：** `budgetScope: cluster` 按就绪 Gateway 副本数自动分摊 `maxQps` 与 `maxConcurrency`。镜像任务异步执行、受有界信号量保护且直接丢弃镜像响应体——慢镜像或故障候选**绝不**阻塞主请求、绝不泄漏信号量许可。
- **双 ConfigMap 拆分与双层紧急止血开关：** 将 `*-params` 与 `*-rgl` 拆分为两个 ConfigMap，避免 SRE 止血与 Agent 改脚本冲突；平台侧还可随时通过 `RoutePolicy.spec.traffic.experimentsDisabled: true` 或 Gateway 注解 `rgnix.io/experiments-disabled: "true"` 一键强制关闭全部实验（优先级高于 `params.json`）。

### 影子流量保密性与副作用边界

镜像复制本身**并非**绝对“零风险”——网关层的 HTTP 方法/路径限制与请求头（`X-Rgnix-Mirror-ReadOnly: true`、`X-Rgnix-Mirror-Classification`）仅是纵深防御提示，**无法从密码学或架构上证明下游影子服务无副作用**（例如 `GET` 或 `POST /query` 处理函数仍可能写审计表、发通知、调用计费接口或污染共享缓存）。生产影子实验必须与以下下游隔离措施配合：

1. **下游独立的只读凭证与权限：** 为影子工作负载授予严格只读的数据库/IAM 权限（或通过 `replaceHeaderFromSecret` 注入专用只读服务凭据），并在影子实例中关闭外部 Webhook、消息队列投递及计费副作用。
2. **隔离的影子存储与队列：** 将影子服务指向只读副本、隔离库或沙箱队列，避免与生产写存储共享状态。
3. **明确的数据分级与留存治理：** 通过平台 `mirrorBaseline` / `tenancy.mirror_policy`（`mandatoryStripHeaders`、`redactQueryKeys`、`redactJsonPointers`、`omitBody`、`allowedTargetNamespaces`/`allowedTargetServices`）阻止原始生产凭证和敏感 PII 跨信任边界流向低信任实验环境，并对影子日志与链路追踪执行合规留存与审计策略。

完整可运行的 Kubernetes 清单（含仅授予 Coding Agent 写指定 ConfigMap 的最小权限 RBAC `Role`）见 [`examples/agent-experiment-gateway.yaml`](../examples/agent-experiment-gateway.yaml)。

---

## 4. 三工具 CLI / MCP 接口与便携 AI Agent 插件

`rgnix` 通过 CLI 与零依赖 stdio JSON-RPC 2.0 MCP Server（`rgnix mcp`）暴露**三个无副作用原子工具**，默认采用**单通道 Kubernetes API**（无需向 Agent 暴露 `rgnix-admin` 端口）：

| MCP 工具 | 等效 CLI 命令 | 作用 |
| :--- | :--- | :--- |
| `rgnix_inspect_route` | `rgnix rgl inspect --k8s-namespace <ns> --route <name>` | 拉取机器可读路由契约（含 `weight: 0` 候选在内的 `allowed_backends`、Service 标签、能力护栏、`body_mode`、`max_experiment_ttl_secs`、实时 `RoutePolicy.status` 摘要与回滚状态） |
| `rgnix_verify_rgl` | `rgnix rgl verify [route.rgl] --contract <json> --params <json> --fuzz 100` | 一键执行严格空安全、能力与 TTL/预热校验、单测、100 组边界 Fuzz + Fuel 统计、语料决策 Diff，并返回确定性 `sha256` 摘要 |
| `rgnix_wait_ready` | `rgnix rgl wait --k8s-namespace <ns> --route-policy <name> --expected-sha256 <sha>` | 通过 `RoutePolicy.status`（`observedScriptDigest` / `observedParamsDigest` + `readyReplicas`）等待多副本收敛；遇 `Accepted=False` 或 `rollbackActive: true` 立即快速失败 |

### 服务端 MCP 固定边界（`v2.2.1+`）

为防止默认只读模式下通过工具参数触发 SSRF、任意本地文件读取或 Bearer Token 外泄，`rgnix mcp` 支持并强制执行服务端固定策略（CLI 参数或环境变量）：

```sh
rgnix mcp \
  --admin-url https://127.0.0.1:9090 \          # 或 RGNIX_MCP_ADMIN_URL
  --admin-token-file /etc/rgnix/admin.token \   # 或 RGNIX_MCP_ADMIN_TOKEN_FILE
  --admin-ca-file /etc/rgnix/admin-ca.pem \     # 或 RGNIX_MCP_ADMIN_CA_FILE
  --read-root /etc/rgnix/policies               # 或 RGNIX_MCP_READ_ROOT
```

- **Admin API 固定（fail-closed）：** 访问管理端 API 的工具会拒绝未固定或与服务端不匹配的 `admin_url`、`token_file` 与 `ca_file` 参数，并禁用环境变量代理（`.no_proxy()`）。
- **符号链接安全读根目录收敛：** 涉及本地文件路径的工具参数（如清单、契约、脚本、参数或语料文件）必须落在 `--read-root`（`RGNIX_MCP_READ_ROOT`）目录下；内联 YAML/JSON/RGL 载荷无需配置 `--read-root` 仍可直接使用。

### 便携 AI Agent 插件（`rgnix-traffic-experiment`）

MCP 提供校验工具，配套的英文插件 `rgnix-traffic-experiment` 说明了 AutoLoop 的六个步骤和常见诊断码的处理方法。插件还介绍了如何在可观测性平台中按 `rgnix.pair_id` 配对查询、用 `rgnix.warmup != "true"` 排除预热请求，以及如何识别共享缓存造成的评估偏差。

- **仓库内置插件目录：** [`.agents/plugins/rgnix-traffic-experiment/`](../.agents/plugins/rgnix-traffic-experiment/README.md)（支持 Antigravity、Claude Code、Cursor、Codex CLI）。
- **发行归档包：** 可直接从 [v2.0.0 GitHub Release](https://github.com/SamuelSupe/rgnix/releases/tag/v2.0.0) 下载 `rgnix-traffic-experiment-plugin.tar.gz`，或运行 `./scripts/package-plugin.sh` 本地打包。

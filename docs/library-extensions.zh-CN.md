# 作为 Rust 库嵌入 rgnix（`rgnix::ext`）

`rgnix` 通过纯 Apache-2.0、厂商中立的 `rgnix::ext` 扩展门面暴露库级扩展接缝，便于下游 Rust 二进制与企业发行版在**不分叉仓库**的前提下接入自定义审计、外部认证、KMS 加密历史与 MCP 治理能力。

## 稳定性与性能边界

- **稳定扩展契约**：下游集成方应统一从 `rgnix::ext` 导入扩展 Trait 与装配结构；相关配置结构均标记 `#[non_exhaustive]` 并通过默认 Trait 方法演进，确保向后兼容。
- **数据面热路径零动态派发**：所有 Rust Trait 接缝均位于控制面、管理面、MCP 与配置历史持久化路径；HTTP/H2/H3/L4 代理热路径与 60ns WAF 预过滤不引入任何 `dyn Trait` 回调，请求级可编程能力继续归属 RGL/Wasm 沙箱与声明式 CRD（`RoutePolicy`、`SecurityPolicy`）。

## 运行态装配（`RuntimeExtensions` + `serve_with_extensions`）

通过 `RuntimeExtensions` 组合自定义审计、认证与历史加密实现，并调用 `rgnix::ext::serve_with_extensions` 启动完整服务：

```rust
use rgnix::ext::{RuntimeExtensions, serve_with_extensions};
use std::sync::Arc;

let extensions = RuntimeExtensions::new()
    .with_audit_sink(Arc::new(my_signed_audit_sink))
    .with_auth_verifier(Arc::new(my_oidc_verifier))
    .with_history_cipher(Arc::new(my_kms_cipher))
    .with_admin_extension(Arc::new(my_admin_routes))
    .with_admission_hook(Arc::new(my_admission_policy))
    .with_admin_tls_source(Arc::new(my_spiffe_cert_source))
    .with_mcp_hook(Arc::new(my_mcp_governance))
    .with_operator_mutator(Arc::new(my_gateway_manifest_mutator))
    .with_acme_storage(Arc::new(my_shared_acme_storage))
    .with_metric_provider(Arc::new(my_prometheus_provider))
    .with_background_service("kms-rotator", Arc::new(my_bg_task));

serve_with_extensions(
    snapshot,
    compiler,
    source,
    admin_addr,
    limits,
    otlp,
    diagnostics,
    extensions,
)?;
```

开源默认入口 `rgnix::runtime::serve(...)` 内部直接委托给 `serve_with_extensions(..., RuntimeExtensions::default())`。

### 复用内置 CLI（`rgnix::cli`）

下游二进制无需复制 `src/main.rs`：可直接解析 `rgnix::ext::Cli`（或嵌入 `rgnix::ext::Command`），并通过 `rgnix::ext::run_cli_with_runtime_extensions(cli, extensions)`（或 `run_cli_with_extensions(cli, extensions, mcp_hook)`）执行，自动将 `RuntimeExtensions` 透传至所有有状态子命令：`serve`、`gateway`、`ingress`、`operator`、`xdp`、`migrate`、`mcp`、`defense` 与 `history`。

为支持多发行版 Kubernetes 共存与最小权限 RBAC，`rgnix operator`、`rgnix gateway`、`rgnix ingress`、`rgnix mcp`、`rgnix rgl wait` 与 `rgnix defense` 均支持 `--controller-name`（`RGNIX_CONTROLLER_NAME` / `RGNIX_INGRESS_CONTROLLER_NAME`）、`--field-manager`（`RGNIX_FIELD_MANAGER` / `RGNIX_OPERATOR_FIELD_MANAGER` / `RGNIX_DEFENSE_FIELD_MANAGER`）、`--allowed-secret-name`（`RGNIX_ALLOWED_SECRET_NAMES`，按具名 `GET` 轮询而非集合 `LIST`/`WATCH`）及 `--no-gateway-class-status`（Operator 自动下发至数据面 Pod）。

## 扩展接缝一览

### 1. 外部管理认证（`AuthVerifier` 与 `AuthDecision`）

实现 `AuthVerifier::verify(&self, headers) -> AuthDecision` 即可为 `/v1/*` Admin API 接入 OIDC JWT、mTLS 或企业身份网关：

- **`AuthDecision::Authenticated(AuthIdentity)`**：认证通过，并将结构化身份元数据（`principal`、`agent_id`、`human_sponsor`、`auth_method`、`groups`）透传至 `Admin` 与 `AuditSink`。
- **`AuthDecision::Abstain`**：不由当前验证器处理，继续回落内置静态 Bearer Token（`--admin-token-file`、`--admin-users-file`）。
- **`AuthDecision::Deny { reason }`**：明确 fail-closed 返回 HTTP `401`，**绝不**回退静态 Bearer Token；拒绝原因会写入 `AuditRecord.detail`。
- **热重载与紧急熔断不变式**：自定义验证器持久保存在 `Controls` 上，`--admin-users-file` 热重载不会将其清空；同时 `disabled: true` 紧急关停与 `max_stale_seconds` 陈旧熔断仍然优先于外部验证器生效。
- **非阻塞隔离**：`AuthVerifier::may_block()` 默认为 `true`，单线程 Admin 服务会自动将其隔离至 `tokio::task::spawn_blocking`，避免外部网络/加密校验阻塞 `/healthz`、`/readyz` 与 `/metrics`。

### 2. 结构化运维审计（`AuditSink` 与 `AuditRecord`）

实现 `AuditSink::record_event(&self, event: &AuditRecord<'_>)`（或兼容旧 `record_with_sync`）即可将管理操作与配置发布流式写入防篡改日志或 SIEM：

- Admin 请求在 `spawn_blocking` 中落盘并携带完整的 `AuditRecord.identity` 与 `AuditRecord.detail`。
- 配置发布在切换快照前同步写入 `"validated"` 门禁记录，在释放 `publication` 互斥锁后再记录 `"committed"`，避免远端审计慢 I/O 拉长发布锁持有时间。

### 3. 信封加密配置历史（`HistoryCipher` 与 `HistoryContext`）

实现 `HistoryCipher`（`encrypt_with_context` / `decrypt_with_context`）即可为独立模式 `--history-dir` 接入 KMS、Vault 或 HSM 信封加密：

- `HistoryContext` 提供稳定的 AAD 绑定上下文（`directory` 与 `purpose = "rgnix-history-journal-v1"`），不受配置软链接迁移影响。
- 原生支持非 JSON / 二进制自定义密文格式，不依赖字段名启发式判断，同时对明文降级攻击保持 fail-closed 拦截。
- 配套提供带 `flock` 互斥锁与 `RGNIX_HISTORY_MAX_BYTES` 上限保护的 `rewrap_journal`、`migrate_with_cipher` 与 `purge_secrets_with_cipher`。

### 4. 可治理 MCP 调度器（`McpGovernanceHook` 与 `handle_mcp_message_async`）

实现 `McpGovernanceHook` 可自定义 `initialize` 元数据（`server_name`、`server_version`、`capabilities`）、注册扩展工具、过滤内置工具、通过 `McpCallContext` 在调用生命周期内透传上下文并在 `on_complete` 统一写入签名凭证：

- **可见性即执行边界**：被 `filter_tools` 移除的工具在 `tools/call` 阶段会被强制拒绝（`MCP_TOOL_DISABLED`）。
- **防内置工具劫持**：`allow_builtin_override()` 默认为 `false`，禁止扩展工具无提示覆盖内置 `rgnix_*` 安全工具。
- **全路径完成钩子**：`on_complete` 统一观测 `Executed`、`ShortCircuited` 与 `BeforeError` 三种结果；若工具已成功提交变更但后续凭证写入失败，响应会保留 `{"committed": true, "governance_error": ..., "result": ...}` 与 `isError: true`，避免 AI Agent 误判未提交而重复变更。
- **异步传输适配**：提供 `handle_mcp_message_async`，可在基于 Tokio 的 Streamable HTTP / SSE MCP 服务中安全调用。

### 5. 自定义 Admin 路由与控制台（`AdminExtension`）

通过 `RuntimeExtensions::with_admin_extension(...)` 在既有 Admin 监听上挂载自定义认证路由（支持 `/v1/*` 及非内置前缀如 `/v2/*`、`/api/*`），自动继承身份认证、请求/响应体上限与 `AuditSink` 审计闭环，并支持以相同的 hash-pinned CSP 安全头替换 `/ui` 控制台页面（自动为所有内联 `<script>` / `<script type="module">` 块计算 SHA-256 哈希）。内置 `/healthz`、`/readyz`、`/metrics`、`/ui` 与 `/v1/*` 路由始终优先于扩展路由。

### 6. 准入校验、动态证书源与控制面扩展（`AdmissionHook`、`CertificateSource`、`BackgroundService`、`ManifestMutator`、`AcmeStorage`、`MetricProvider`）

- **`AdmissionHook`**：覆盖 `Gateway`、`HTTPRoute`、`GRPCRoute`、`TLSRoute`、`TCPRoute`、`BackendTLSPolicy`、`ReferenceGrant`、`RoutePolicy`、`SecurityPolicy`、`GatewayProxyConfig` 与 `Ingress` 的 `CREATE`/`UPDATE`/`DELETE` 请求，支持合并警告或返回自定义拒绝码，且所有准入放行/拒绝决策都会自动写入 `AuditSink`。
- **`CertificateSource`**：为 Admin、Admission、Operator 与 XDP 管理监听提供无落盘证书/私钥热加载（如 Vault PKI、SPIFFE Workload API 或 KMS）。
- **`BackgroundService` 与 `BackgroundContext`**：通过 `with_background_service(name, svc)` 注册自定义异步控制面任务，共享 `ControlGroup` 与 `ShutdownWatch` 优雅退出；覆写 `start_with_context(ctx)` 即可通过 `ctx.shared`（`Option<Arc<Shared>>`）读取运行态快照与指标。
- **`ManifestMutator` 与 `DesiredGatewayResources`**：通过 `with_operator_mutator(...)` 在 Operator 执行 Server-Side Apply 之前自定义数据面 Deployment/Service/HPA/PDB 清单。
- **`AcmeStorage` 与 `MetricProvider`**：分别支持分布式/加密 ACME 账户与证书存储（`with_acme_storage(...)`，默认 `FileAcmeStorage`）及自定义发布指标门禁评估器（`with_metric_provider(...)`）。
- **独立模式 Defense 与 XDP 历史加固**：`defense::cli::WriteGuard` 与 `xdp` 历史日志均支持 `HistoryCipher`、`AuditSink`、`flock` 互斥锁与 `0o600` 原子落盘。

## 环境变量注册表与 `GatewayProxyConfig` 安全边界

所有 `RGNIX_*` 环境变量统一在 `rgnix::runtime::tunables::REGISTERED_TUNABLES` 中登记与分级：

- `TunableScope::TenantDataPlane`：纯传输、缓冲、镜像、缓存与可观测调优变量，允许出现在 `GatewayClass` 级 `GatewayProxyConfig.env` 中。
- `TunableScope::PlatformOnly`：安全策略、控制面、Admin、历史、Gossip、XDP、WAF/Wasm 上限、OCI 信任域及 CLI 变量，仅限平台运维在进程启动参数配置；所有未登记或平台级 `RGNIX_*` 变量在 `GatewayProxyConfig.env` 中默认拒绝，并在服务启动时通过 `audit_process_env()` 告警拼写错误。

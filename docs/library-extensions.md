# Embedding rgnix as a Rust Library (`rgnix::ext`)

`rgnix` exposes a stable, Apache-2.0, vendor-neutral extension facade under `rgnix::ext` so downstream Rust binaries and platform distributions can embed the proxy, controllers, and MCP server **without forking the repository**.

## Stability & Performance Boundaries

- **Stable extension contract:** Import extension traits and builders from `rgnix::ext`. Internal modules re-exported from `src/lib.rs` remain subject to refactoring; `rgnix::ext` types use `#[non_exhaustive]` and default trait methods to preserve backward compatibility.
- **Zero data-plane hot-path overhead:** All Rust trait seams operate strictly on control-plane, management-plane, MCP, and history persistence paths. Per-request HTTP/H2/H3/L4 proxy and WAF fast paths never perform dynamic trait dispatch; request-level programmability belongs exclusively to RGL/Wasm sandboxes and declarative CRDs (`RoutePolicy`, `SecurityPolicy`).

## Runtime Assembly (`RuntimeExtensions` + `serve_with_extensions`)

Attach any combination of custom operational audit sinks, Admin API authentication verifiers, and encrypted history ciphers via `RuntimeExtensions`, then start the server with `rgnix::ext::serve_with_extensions`:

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

Standard `rgnix::runtime::serve(...)` delegates to `serve_with_extensions(..., RuntimeExtensions::default())`.

### Reusing the Built-in CLI (`rgnix::cli`)

Downstream binaries do not need to copy `src/main.rs`. Parse `rgnix::ext::Cli` (or embed `rgnix::ext::Command`) and dispatch through `rgnix::ext::run_cli_with_runtime_extensions(cli, extensions)` (or `run_cli_with_extensions(cli, extensions, mcp_hook)`), which automatically threads `RuntimeExtensions` across **every** stateful subcommand: `serve`, `gateway`, `ingress`, `operator`, `xdp`, `migrate`, `mcp`, `defense`, and `history`.

For multi-distribution Kubernetes coexistence and least-privilege RBAC, `rgnix operator`, `rgnix gateway`, `rgnix ingress`, `rgnix mcp`, `rgnix rgl wait`, and `rgnix defense` accept `--controller-name` (`RGNIX_CONTROLLER_NAME` / `RGNIX_INGRESS_CONTROLLER_NAME`), `--field-manager` (`RGNIX_FIELD_MANAGER` / `RGNIX_OPERATOR_FIELD_MANAGER` / `RGNIX_DEFENSE_FIELD_MANAGER`), `--allowed-secret-name` (`RGNIX_ALLOWED_SECRET_NAMES`, polling individual `Secret` objects via `GET` instead of collection `LIST`/`WATCH`), and `--no-gateway-class-status` (automatically injected by the Operator onto data-plane Pods).

## Extension Seams

### 1. External Admin Authentication (`AuthVerifier` & `AuthDecision`)

Implement `AuthVerifier::verify(&self, headers) -> AuthDecision` to authenticate `/v1/*` Admin API requests using OIDC JWTs, mTLS metadata, or an enterprise identity provider:

- **`AuthDecision::Authenticated(AuthIdentity)`** — Accepts the request and forwards rich identity metadata (`principal`, `agent_id`, `human_sponsor`, `auth_method`, `groups`) to `Admin` and `AuditSink`.
- **`AuthDecision::Abstain`** — Defers to built-in static bearer tokens (`--admin-token-file`, `--admin-users-file`).
- **`AuthDecision::Deny { reason }`** — Fails closed with HTTP `401` and **never** falls back to static bearer tokens; `reason` is recorded in `AuditRecord.detail`.
- **Hot-reload and kill-switch guarantees:** The custom verifier is held directly on `Controls`, so hot-reloading `--admin-users-file` never wipes it. Administrative `disabled: true` and `max_stale_seconds` fail-closed guards still take precedence over external verifiers.
- **Non-blocking isolation:** `AuthVerifier::may_block()` defaults to `true`, isolating external verifiers onto `tokio::task::spawn_blocking` so they cannot stall the single-threaded Admin server (`/healthz`, `/readyz`, `/metrics`).

### 2. Structured Operational Audit (`AuditSink` & `AuditRecord`)

Implement `AuditSink::record_event(&self, event: &AuditRecord<'_>)` (or the legacy `record_with_sync` method) to stream admin operations and configuration publications to a tamper-evident ledger or SIEM:

- Admin requests run audit persistence via `spawn_blocking` and attach `AuditRecord.identity` and `AuditRecord.detail`.
- Configuration publications record `"validated"` fail-closed before swapping snapshots and record `"committed"` after releasing the publication lock.

### 3. Envelope-Encrypted History (`HistoryCipher` & `HistoryContext`)

Implement `HistoryCipher` (`encrypt_with_context` / `decrypt_with_context`) to back standalone `--history-dir` journals with KMS, Vault, or HSM envelope encryption:

- `HistoryContext` provides stable AAD inputs (`directory` and `purpose = "rgnix-history-journal-v1"`) that survive config symlink migrations.
- Non-JSON / binary cipher envelopes are supported natively without relying on JSON field heuristics, while plaintext downgrade attempts fail closed.
- Use `rewrap_journal`, `migrate_with_cipher`, and `purge_secrets_with_cipher` for atomic `flock`-protected key rotation, path migration, and inline secret purging (all enforcing `RGNIX_HISTORY_MAX_BYTES`).

### 4. Governed MCP Server (`McpGovernanceHook` & `handle_mcp_message_async`)

Implement `McpGovernanceHook` to customize `initialize` metadata (`server_name`, `server_version`, `capabilities`), register extra tools, filter built-in tools, intercept calls with per-call `McpCallContext`, and emit signed receipts in `on_complete`:

- **Visibility enforces execution:** Any tool removed by `filter_tools` is rejected on `tools/call` with `MCP_TOOL_DISABLED`.
- **Built-in protection:** `allow_builtin_override()` defaults to `false`, preventing accidental shadowing of built-in `rgnix_*` safety tools.
- **Unified completion lifecycle:** `on_complete` observes `Executed`, `ShortCircuited`, and `BeforeError` outcomes. If post-commit receipt writing fails after a tool already succeeded, the response preserves `{"committed": true, "governance_error": ..., "result": ...}` alongside `isError: true` so agents do not blindly retry committed writes.
- **Async transport support:** Use `handle_mcp_message_async` inside Tokio-based Streamable HTTP or SSE MCP servers.

### 5. Admin Routes & Custom Console (`AdminExtension`)

Attach an `AdminExtension` via `RuntimeExtensions::with_admin_extension(...)` to mount extra authenticated routes (under `/v1/*` or any non-built-in prefix such as `/v2/*` or `/api/*`) behind `rgnix`'s existing authentication, bounded body/response limits, and `AuditSink` pipeline, or supply custom `/ui` HTML rendered with hash-pinned CSP headers (automatically hashing every inline `<script>` / `<script type="module">` block). Built-in `/healthz`, `/readyz`, `/metrics`, `/ui`, and `/v1/*` routes always take precedence over extensions.

### 6. Validating Admission, Dynamic TLS & Control-Plane Services (`AdmissionHook`, `CertificateSource`, `BackgroundService`)

- **`AdmissionHook`:** Runs on `CREATE`, `UPDATE`, and `DELETE` across Gateway/Ingress resources (`Gateway`, `HTTPRoute`, `GRPCRoute`, `TLSRoute`, `TCPRoute`, `BackendTLSPolicy`, `ReferenceGrant`, `RoutePolicy`, `SecurityPolicy`, `GatewayProxyConfig`, and `Ingress`), merges extra warnings or denies with a custom status code, and records every allow/deny decision to `AuditSink`.
- **`CertificateSource`:** Supplies PEM certificate chains and keys for Admin, Admission, Operator, and XDP management listeners (e.g., Vault PKI, SPIFFE Workload API, or KMS) without writing private keys to disk.
- **`BackgroundService` & `BackgroundContext`:** Register custom async control-plane tasks via `with_background_service(name, svc)` so they share the `ControlGroup` reactor and `ShutdownWatch` graceful shutdown lifecycle; override `start_with_context(ctx)` to read `ctx.shared` (`Option<Arc<Shared>>`) when inspecting runtime snapshots or telemetry.
- **`ManifestMutator` & `DesiredGatewayResources`:** Attach via `with_operator_mutator(...)` to inject custom labels, annotations, sidecars, or service/HPA/PDB mutations into Operator-provisioned Gateway manifests before Server-Side Apply.
- **`AcmeStorage` & `MetricProvider`:** Plug distributed/encrypted ACME account & leaf certificate persistence (`with_acme_storage(...)`, defaulting to `FileAcmeStorage`) and custom rollout metric gate evaluators (`with_metric_provider(...)`).
- **Standalone Defense & XDP History:** `defense::cli::WriteGuard` and `xdp` history journals support `HistoryCipher` and `AuditSink` with exclusive `flock` locking and `0o600` atomic writes.

## Runtime Tunables Registry & `GatewayProxyConfig` Security Boundary

All `RGNIX_*` environment variables are centrally classified in `rgnix::runtime::tunables::REGISTERED_TUNABLES`:

- `TunableScope::TenantDataPlane` — Safe transport, buffering, mirror, cache, and telemetry tuning knobs permitted inside `GatewayClass`-scoped `GatewayProxyConfig.env`.
- `TunableScope::PlatformOnly` — Security, control-plane, admin, history, gossip, XDP, WAF/Wasm ceiling, OCI trust, and CLI knobs restricted to cluster operators. All unknown `RGNIX_*` variables are rejected in `GatewayProxyConfig.env` by default and emit startup warnings via `audit_process_env()`.

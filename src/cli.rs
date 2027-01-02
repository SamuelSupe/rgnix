//! Reusable `rgnix` CLI parser and subcommand dispatcher.
//!
//! Downstream binaries can embed the full `rgnix` CLI (or individual subcommands) and attach
//! [`crate::ext::RuntimeExtensions`] and [`crate::ext::McpGovernanceHook`] via
//! [`run_with_extensions`] without copying `src/main.rs`.

#[cfg(feature = "kubernetes")]
use crate::ingress;
#[cfg(feature = "kubernetes")]
use crate::model::{Listener, RuntimeSnapshot};
#[cfg(feature = "cli-tools")]
use crate::script;
use crate::{
    config,
    runtime::{self, Source},
    script::Compiler,
};
use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::{net::SocketAddr, path::PathBuf, sync::Arc};

#[derive(Parser)]
#[command(
    name = "rgnix",
    version,
    about = "Safe, programmable Rust Kubernetes Gateway and HTTP reverse proxy"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}
#[cfg(feature = "kubernetes")]
#[derive(clap::Args)]
pub struct ControllerArgs {
    /// Restrict application watches to these namespaces; repeat for multiple namespaces.
    #[arg(long = "watch-namespace")]
    pub watch_namespaces: Vec<String>,
    #[arg(long)]
    pub publish_service: String,
    #[arg(long, default_value = "0.0.0.0:8080", env = "RGNIX_HTTP_LISTEN")]
    pub http_listen: SocketAddr,
    #[arg(long, default_value = "0.0.0.0:8443", env = "RGNIX_HTTPS_LISTEN")]
    pub https_listen: SocketAddr,
    #[arg(long, default_value = "0.0.0.0:9090", env = "RGNIX_ADMIN_LISTEN")]
    pub admin: SocketAddr,
    #[arg(long, env = "POD_NAME")]
    pub identity: Option<String>,
    /// Optional writable directory enabling Hyper proxy disk caching for Ingress/Gateway routes.
    #[arg(long)]
    pub cache_dir: Option<PathBuf>,
    /// Maximum disk cache size in bytes when --cache-dir is set (default 256 MiB).
    #[arg(long, default_value_t = 256 * 1024 * 1024)]
    pub cache_max_size: u64,
    /// Maximum in-memory cache keys index size in bytes when --cache-dir is set (default 16 MiB).
    #[arg(long, env = "RGNIX_CACHE_KEYS_SIZE", default_value_t = 16 * 1024 * 1024)]
    pub cache_keys_size: u64,
    /// Inactive cache entry expiry in seconds when --cache-dir is set (default 600s).
    #[arg(long, default_value_t = 600)]
    pub cache_inactive_secs: u64,
    /// Optional writable directory for buffered request upload spool files in Ingress/Gateway mode.
    #[arg(long)]
    pub upload_temp_dir: Option<PathBuf>,
    /// Allowed OCI/HTTPS registry URL prefixes for tenant RoutePolicy Wasm artifacts.
    #[arg(long = "allowed-artifact-registry")]
    pub allowed_artifact_registries: Vec<String>,
    /// Allowed hostnames (or *.domain wildcards) for tenant RoutePolicy Wasm artifacts.
    #[arg(long = "allowed-artifact-host")]
    pub allowed_artifact_hosts: Vec<String>,
    /// Optional local directory for content-addressed .wasm artifact caching (defaults to <cache-dir>).
    #[arg(long)]
    pub plugin_cache_dir: Option<PathBuf>,
    /// Maximum disk budget in bytes for cached .wasm plugin artifacts (default 128 MiB).
    #[arg(long, default_value_t = crate::script::artifact::DEFAULT_MAX_DISK_BYTES)]
    pub plugin_cache_max_bytes: u64,
    /// Optional PEM CA bundle for HTTPS/OCI Wasm artifact registries (added to system roots).
    #[arg(long)]
    pub artifact_ca_file: Option<PathBuf>,
    /// Optional Kubernetes label selector restricting Secret list/watch inventory (e.g. `rgnix.io/secret-usage=gateway`).
    #[arg(long, env = "RGNIX_SECRET_LABEL_SELECTOR")]
    pub secret_label_selector: Option<String>,
    /// Optional explicit Secret names to fetch via individual GET calls instead of collection LIST/WATCH.
    #[arg(
        long = "allowed-secret-name",
        value_delimiter = ',',
        env = "RGNIX_ALLOWED_SECRET_NAMES"
    )]
    pub allowed_secret_names: Vec<String>,
    /// Optional Server-Side Apply / status patch `fieldManager` override.
    #[arg(long, env = "RGNIX_FIELD_MANAGER")]
    pub field_manager: Option<String>,
    #[command(flatten)]
    pub forwarding: crate::identity::Forwarding,
    #[command(flatten)]
    pub limits: runtime::Limits,
    #[command(flatten)]
    pub otlp: crate::otlp::Options,
    #[command(flatten)]
    pub diagnostics: crate::diagnostics::Options,
}

#[cfg(feature = "kubernetes")]
impl ControllerArgs {
    fn listeners(&self, http2_plaintext: bool) -> Vec<Listener> {
        [
            (self.http_listen, false, http2_plaintext),
            (self.https_listen, true, true),
        ]
        .into_iter()
        .map(|(address, tls, http2)| Listener {
            address,
            tls,
            http2,
            proxy_protocol: self.forwarding.proxy_protocol,
            proxy_trusted: self.forwarding.trusted_proxy.clone(),
            tls_policy: Default::default(),
        })
        .collect()
    }
    fn cache_zone(&self) -> Result<Option<crate::cache::ZoneConfig>> {
        let Some(path) = &self.cache_dir else {
            return Ok(None);
        };
        anyhow::ensure!(
            self.cache_max_size >= 128 * 1024,
            "--cache-max-size must be at least 128 KiB"
        );
        anyhow::ensure!(
            self.cache_inactive_secs >= 1 && self.cache_inactive_secs <= 30 * 86400,
            "--cache-inactive-secs must be 1..=2592000"
        );
        anyhow::ensure!(
            self.cache_keys_size >= 64 * 1024 && self.cache_keys_size <= 4 * 1024 * 1024 * 1024,
            "--cache-keys-size must be 64 KiB..=4 GiB"
        );
        Ok(Some(crate::cache::ZoneConfig {
            name: "controller".into(),
            path: path.clone(),
            keys_size: self.cache_keys_size,
            max_size: self.cache_max_size,
            inactive: std::time::Duration::from_secs(self.cache_inactive_secs),
            levels: vec![1, 2],
        }))
    }
    fn identity(&self) -> String {
        self.identity
            .clone()
            .unwrap_or_else(|| format!("rgnix-{}", std::process::id()))
    }
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
pub enum Command {
    /// Wait for all discovered controller replicas to accept the expected configuration digest.
    #[cfg(feature = "kubernetes")]
    Wait(crate::fleet::WaitOptions),
    /// Compile or run an administrator-owned RGL packet filter in Linux XDP.
    #[cfg(feature = "xdp")]
    Xdp {
        #[command(subcommand)]
        command: crate::xdp::Command,
    },
    /// Assess or convert existing configurations without changing a running deployment.
    #[cfg(feature = "cli-tools")]
    Migrate {
        #[command(subcommand)]
        command: crate::migration::Command,
    },
    /// Manage standalone --history-dir journals (purge archived private keys and secrets).
    History {
        #[command(subcommand)]
        command: HistoryCommand,
    },
    /// Run the multi-Gateway auto-provisioning Operator (provisions Deployment & Service per Gateway).
    #[cfg(feature = "kubernetes")]
    Operator {
        /// Restrict Gateway watches to these namespaces; omit to watch all namespaces.
        #[arg(long = "watch-namespace")]
        watch_namespaces: Vec<String>,
        /// Container image for provisioned rgnix data-plane Deployments.
        #[arg(long, env = "RGNIX_DATA_PLANE_IMAGE")]
        data_plane_image: Option<String>,
        /// ServiceAccount name attached to provisioned data-plane Pods.
        #[arg(
            long,
            default_value = "rgnix-dataplane",
            env = "RGNIX_DATA_PLANE_SERVICE_ACCOUNT"
        )]
        service_account: String,
        /// Replicas for each provisioned Gateway data-plane Deployment.
        #[arg(long, default_value_t = 2)]
        replicas: i32,
        /// Kubernetes Service type for provisioned Gateways (LoadBalancer, ClusterIP, NodePort).
        #[arg(long, default_value = "LoadBalancer")]
        service_type: String,
        /// Admin port exposed by provisioned data-plane Pods (and default Operator health bind port).
        #[arg(long, default_value_t = 9090)]
        admin_port: u16,
        /// Optional explicit socket address for the Operator's own health/metrics server (defaults to `0.0.0.0:<admin-port>`).
        #[arg(long, env = "RGNIX_OPERATOR_ADMIN_LISTEN")]
        admin_listen: Option<SocketAddr>,
        /// Bind host IP passed to provisioned data-plane listeners (e.g. `0.0.0.0` or `::`).
        #[arg(long, default_value = "0.0.0.0", env = "RGNIX_DATA_PLANE_LISTEN_HOST")]
        data_plane_listen_host: String,
        /// Default imagePullPolicy applied to provisioned data-plane containers.
        #[arg(long, env = "RGNIX_DATA_PLANE_IMAGE_PULL_POLICY")]
        data_plane_image_pull_policy: Option<String>,
        /// Registry imagePullSecret names attached to provisioned data-plane Pods (repeatable).
        #[arg(long = "data-plane-image-pull-secret")]
        data_plane_image_pull_secrets: Vec<String>,
        /// Extra CLI flags appended to provisioned data-plane containers (repeatable).
        #[arg(long = "data-plane-extra-arg")]
        data_plane_extra_args: Vec<String>,
        /// Whether provisioned data-plane Pods enable `--report-replicas` (set false for strict least-privilege RBAC).
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        report_replicas: bool,
        /// Namespace hosting the Operator leader-election Lease (defaults to POD_NAMESPACE or in-cluster namespace).
        #[arg(long, env = "POD_NAMESPACE")]
        lease_namespace: Option<String>,
        /// Name of the coordination.k8s.io/v1 Lease used for Operator leader election.
        #[arg(long, default_value = "rgnix-operator-leader")]
        lease_name: String,
        /// Unique controller replica identity recorded in the Lease holderIdentity (defaults to POD_NAME).
        #[arg(long, env = "POD_NAME")]
        identity: Option<String>,
        /// Scope each provisioned Gateway data-plane Deployment to watch only its own namespace.
        #[arg(long, default_value_t = false)]
        isolate_data_plane_namespace: bool,
        /// Optional Kubernetes label selector restricting Secret list/watch inventory in provisioned data-plane Pods.
        #[arg(long, env = "RGNIX_SECRET_LABEL_SELECTOR")]
        secret_label_selector: Option<String>,
        /// Optional explicit Secret names forwarded to provisioned data-plane Pods (`--allowed-secret-name`).
        #[arg(
            long = "allowed-secret-name",
            value_delimiter = ',',
            env = "RGNIX_ALLOWED_SECRET_NAMES"
        )]
        allowed_secret_names: Vec<String>,
        /// Optional binary name executed in provisioned data-plane `preStop` `drain-wait` hooks (defaults to `rgnix`).
        #[arg(long, env = "RGNIX_DATA_PLANE_BINARY_NAME")]
        data_plane_binary_name: Option<String>,
        /// Optional GatewayClass `spec.controllerName` override (defaults to `rgnix.io/gateway-controller`).
        #[arg(long, env = "RGNIX_CONTROLLER_NAME")]
        controller_name: Option<String>,
        /// Optional Server-Side Apply fieldManager and `managed-by` label override (defaults to `rgnix-operator`).
        #[arg(long, env = "RGNIX_OPERATOR_FIELD_MANAGER")]
        field_manager: Option<String>,
        /// Optional XDP/eBPF ban Unix socket path forwarded to provisioned data-plane Pods (`--ebpf-ban-socket`).
        #[arg(long, env = "RGNIX_DATA_PLANE_EBPF_BAN_SOCKET")]
        data_plane_ebpf_ban_socket: Option<String>,
    },
    /// Run a pre-provisioned Gateway API data plane bound to namespace/name.
    #[cfg(feature = "kubernetes")]
    Gateway {
        #[arg(long)]
        gateway: String,
        #[arg(long, default_value_t = 80)]
        http_port: u16,
        #[arg(long, default_value_t = 443)]
        https_port: u16,
        /// Additional Gateway listener bindings: `http|https|tls|tcp:<ext_port>[=<listen_addr_or_port>]`
        /// (repeatable or comma-separated).
        #[arg(long = "gateway-extra-ports", value_delimiter = ',')]
        extra_ports: Vec<String>,
        /// Optional GatewayClass `spec.controllerName` override (defaults to `rgnix.io/gateway-controller`).
        #[arg(long, env = "RGNIX_CONTROLLER_NAME")]
        controller_name: Option<String>,
        /// Disable GatewayClass status updates (used by Operator-provisioned data-plane Pods).
        #[arg(long, default_value_t = false)]
        no_gateway_class_status: bool,
        #[command(flatten)]
        common: ControllerArgs,
    },
    Serve {
        #[arg(short = 'c', long)]
        config: PathBuf,
        #[arg(long, default_value = "127.0.0.1:9090", env = "RGNIX_ADMIN_LISTEN")]
        admin: SocketAddr,
        #[command(flatten)]
        limits: runtime::Limits,
        #[command(flatten)]
        otlp: crate::otlp::Options,
        #[command(flatten)]
        diagnostics: crate::diagnostics::Options,
    },
    Check {
        #[arg(short = 'c', long)]
        config: PathBuf,
        #[command(flatten)]
        engine: runtime::EngineOptions,
        /// Require runtime OpenSSL (>= 3.5 LTS) and rustls X25519MLKEM768 support.
        #[arg(long, env = "RGNIX_REQUIRE_PQC")]
        require_pqc: bool,
    },
    Diff {
        #[arg(short = 'c', long)]
        config: PathBuf,
        #[arg(long)]
        against: PathBuf,
    },
    Dump {
        #[arg(short = 'c', long)]
        config: PathBuf,
    },
    Explain {
        #[arg(short = 'c', long)]
        config: PathBuf,
        #[arg(long)]
        listener: Option<SocketAddr>,
        #[arg(long, default_value = "")]
        host: String,
        #[arg(long, default_value = "/")]
        path: String,
    },
    Simulate {
        #[arg(short = 'c', long)]
        config: PathBuf,
        #[arg(long)]
        request: PathBuf,
        #[arg(long)]
        live_auth: bool,
    },
    #[cfg(all(feature = "cli-tools", feature = "wasm-jit"))]
    Compile {
        source: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Run offline unit tests against an RGL (.rgl) or compiled Wasm (.wasm) plugin.
    #[cfg(all(feature = "cli-tools", feature = "wasm-jit"))]
    Test {
        plugin: PathBuf,
        #[arg(short = 's', long)]
        suite: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Inspect a compiled Wasm plugin and verify its budget, ABI, imports, and exports.
    #[cfg(all(feature = "cli-tools", feature = "wasm-jit"))]
    CheckWasm {
        plugin: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Format an RGL source file canonically (or verify formatting with --check).
    #[cfg(feature = "cli-tools")]
    Fmt {
        source: PathBuf,
        #[arg(long)]
        check: bool,
        #[arg(long)]
        stdout: bool,
    },
    /// Shell-free Kubernetes preStop helper: optionally touch a drain marker file and sleep.
    DrainWait {
        #[arg(long)]
        file: Option<PathBuf>,
        #[arg(long, default_value_t = 0)]
        sleep: u64,
    },
    /// Start the built-in RGL Language Server (JSON-RPC over stdio) for editors such as VS Code.
    #[cfg(feature = "cli-tools")]
    Lsp,
    /// Agent-oriented RGL contract inspection and unified verification gate.
    #[cfg(feature = "cli-tools")]
    Rgl {
        #[command(subcommand)]
        command: RglCommand,
    },
    /// Built-in Fast-Path WAF & active honeypot SecurityPolicy CLI (inspect, verify, apply, patch, wait, rollback).
    Defense {
        #[command(subcommand)]
        command: DefenseCommand,
    },
    /// Start the built-in MCP (Model Context Protocol) JSON-RPC server over stdio.
    #[cfg(feature = "cli-tools")]
    Mcp {
        /// Opt-in flag enabling mutating WAF/SecurityPolicy MCP tools (disabled by default for Coding Agents).
        #[arg(long, default_value_t = false)]
        enable_defense_write: bool,
        /// Kubernetes namespaces allowed for MCP SecurityPolicy writes (repeatable; required for K8s writes).
        #[arg(long = "allowed-namespace")]
        allowed_namespaces: Vec<String>,
        /// Allow MCP writes targeting Gateway-level SecurityPolicy baselines (default false).
        #[arg(long, default_value_t = false)]
        allow_gateway_policy: bool,
        /// Allow MCP writes that downgrade defense mode (e.g. enforce -> off/observe).
        #[arg(long, default_value_t = false)]
        allow_downgrade: bool,
        /// Allowlisted Standalone defense policy file paths for MCP writes (repeatable).
        #[arg(long = "allowed-defense-file")]
        allowed_defense_files: Vec<PathBuf>,
        /// Optional history directory for Standalone MCP defense file backups and rollbacks.
        #[arg(long)]
        defense_history_dir: Option<PathBuf>,
        /// Server-pinned rgnix Admin API origin for MCP tools (fail-closed if unset).
        #[arg(long, env = "RGNIX_MCP_ADMIN_URL")]
        admin_url: Option<String>,
        /// Server-pinned Admin API bearer token file path for MCP tools.
        #[arg(long, env = "RGNIX_MCP_ADMIN_TOKEN_FILE")]
        admin_token_file: Option<PathBuf>,
        /// Server-pinned Admin API HTTPS CA bundle path for MCP tools.
        #[arg(long, env = "RGNIX_MCP_ADMIN_CA_FILE")]
        admin_ca_file: Option<PathBuf>,
        /// Optional server-pinned root directory for local file reads by MCP tools.
        #[arg(long, env = "RGNIX_MCP_READ_ROOT")]
        read_root: Option<PathBuf>,
        /// Optional GatewayClass `spec.controllerName` override for Kubernetes wait/status checks.
        #[arg(long, env = "RGNIX_CONTROLLER_NAME")]
        controller_name: Option<String>,
        /// Optional Server-Side Apply fieldManager override for MCP SecurityPolicy writes.
        #[arg(long, env = "RGNIX_DEFENSE_FIELD_MANAGER")]
        defense_field_manager: Option<String>,
    },
    #[cfg(feature = "kubernetes")]
    Ingress {
        #[arg(long, default_value = "rgnix")]
        ingress_class: String,
        /// Optional IngressClass `spec.controller` override (defaults to `rgnix.io/ingress-controller`).
        #[arg(long, env = "RGNIX_INGRESS_CONTROLLER_NAME")]
        controller_name: Option<String>,
        #[command(flatten)]
        common: ControllerArgs,
    },
}
#[derive(Subcommand)]
pub enum HistoryCommand {
    /// Remove inline TLS certificates, private keys, CAs, and local JWKS from retained history revisions.
    PurgeSecrets {
        #[arg(long)]
        history_dir: PathBuf,
        #[arg(long, env = "RGNIX_HISTORY_KEY_FILE")]
        history_key_file: Option<PathBuf>,
    },
}

#[cfg(feature = "cli-tools")]
#[derive(Subcommand)]
pub enum RglCommand {
    /// Inspect a Kubernetes Gateway route contract (allowed backends, Service version tags, RGL API, guardrails, live status).
    Inspect {
        #[arg(long)]
        route: Option<String>,
        #[arg(long)]
        k8s_namespace: Option<String>,
        #[arg(long)]
        manifest: Option<PathBuf>,
        #[arg(long)]
        admin_url: Option<String>,
        #[arg(long)]
        token_file: Option<PathBuf>,
        #[arg(long)]
        ca_file: Option<PathBuf>,
    },
    /// Unified verification gate for RGL scripts or scriptless declarative params.json rules.
    Verify {
        source: Option<PathBuf>,
        #[arg(long)]
        params: Option<PathBuf>,
        #[arg(long)]
        contract: Option<PathBuf>,
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        strict: bool,
        #[arg(long)]
        tests: Option<PathBuf>,
        #[arg(long, default_value_t = 100)]
        fuzz: usize,
        #[arg(long, default_value_t = 50.0)]
        max_fuel_pct: f64,
        #[arg(long)]
        before: Option<PathBuf>,
        #[arg(long)]
        before_params: Option<PathBuf>,
        #[arg(long)]
        corpus: Option<PathBuf>,
        #[arg(long)]
        validate_admin_url: Option<String>,
        #[arg(long)]
        validate_token_file: Option<PathBuf>,
        #[arg(long)]
        validate_ca_file: Option<PathBuf>,
        #[arg(long)]
        validate_manifest: Option<PathBuf>,
    },
    /// Wait for Gateway convergence purely via Kubernetes RoutePolicy.status (no admin HTTP access needed).
    Wait {
        #[arg(long)]
        k8s_namespace: String,
        #[arg(long)]
        route_policy: String,
        #[arg(long)]
        expected_sha256: String,
        #[arg(long, default_value_t = 1)]
        replicas: usize,
        #[arg(long, default_value_t = 60)]
        timeout_seconds: u64,
        /// Optional GatewayClass `spec.controllerName` override when checking status parents.
        #[arg(long, env = "RGNIX_CONTROLLER_NAME")]
        controller_name: Option<String>,
    },
}

#[derive(clap::Args)]
pub struct DefenseTargetArgs {
    #[arg(long)]
    pub k8s_namespace: Option<String>,
    #[arg(long)]
    pub policy: Option<String>,
    #[arg(long)]
    pub target_file: Option<PathBuf>,
    #[arg(long)]
    pub history_dir: Option<PathBuf>,
    #[arg(long)]
    pub expected_sha256: Option<String>,
    #[arg(long, default_value = "cli-defense-change")]
    pub reason: String,
    #[arg(long)]
    pub dry_run: bool,
    #[arg(long)]
    pub allow_downgrade: bool,
    #[arg(long)]
    pub reload_pid: Option<u32>,
    #[arg(long, env = "RGNIX_DEFENSE_FIELD_MANAGER")]
    pub field_manager: Option<String>,
    #[arg(long, env = "RGNIX_CONTROLLER_NAME")]
    pub controller_name: Option<String>,
}

#[derive(Subcommand)]
pub enum DefenseCommand {
    Inspect {
        #[arg(long)]
        k8s_namespace: Option<String>,
        #[arg(long)]
        policy: Option<String>,
        #[arg(long)]
        file: Option<PathBuf>,
        #[arg(long)]
        gateway_baseline: Option<PathBuf>,
    },
    Diff {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        against: PathBuf,
    },
    Verify {
        #[arg(short = 'f', long)]
        file: PathBuf,
        #[arg(long)]
        gateway_policy: Option<PathBuf>,
        #[arg(long)]
        corpus: Option<PathBuf>,
        #[arg(long)]
        attacks: Option<PathBuf>,
        /// Also verify observe-vs-enforce origin write cutoff, cross-IP watermark replay, and shared-NAT safety.
        #[arg(long, default_value_t = false)]
        verify_cutoff: bool,
    },
    /// Generate a collision-free AI deception SecurityPolicy from K8s HTTPRoute/GRPCRoute manifests or OpenAPI specs.
    Scaffold {
        #[arg(long)]
        manifest: Option<PathBuf>,
        #[arg(long)]
        openapi: Option<PathBuf>,
        #[arg(long)]
        target_kind: Option<String>,
        #[arg(long)]
        target_name: Option<String>,
        #[arg(long, default_value = "default")]
        namespace: String,
        #[arg(long, default_value = "ai-deception-policy")]
        policy_name: String,
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
    },
    /// Audit AI-agent loop coverage, decoy stealth tells, and real-route path collisions.
    AuditCoverage {
        #[arg(short = 'f', long)]
        file: PathBuf,
        #[arg(long)]
        manifest: Option<PathBuf>,
        #[arg(long)]
        openapi: Option<PathBuf>,
        #[arg(long, default_value_t = 0)]
        min_percent: u8,
    },
    /// Export high-confidence trapped/banned attacker intel (json|txt|stix|cloudflare|aws-waf|crowdsec|xdp-cidr).
    ExportIntel {
        #[command(flatten)]
        admin: AdminClientArgs,
        /// Optional offline taint JSON snapshot instead of querying --admin-url.
        #[arg(long)]
        input: Option<PathBuf>,
        #[arg(long, default_value = "json")]
        format: String,
        #[arg(long, default_value = "trapped")]
        min_level: String,
        #[arg(long, default_value_t = 10)]
        min_score: u32,
        #[arg(long, default_value_t = 200)]
        limit: usize,
    },
    /// Mint signed X-KYA-* headers for authorized AI agents and CI jobs.
    KyaSign {
        #[arg(long)]
        key_id: String,
        #[arg(long, env = "RGNIX_KYA_SECRET")]
        secret: Option<String>,
        #[arg(long)]
        secret_file: Option<PathBuf>,
        #[arg(long, default_value = "authorized-agent")]
        principal: String,
        #[arg(long, default_value = "read:api")]
        scope: String,
        #[arg(long, default_value = "GET")]
        method: String,
        #[arg(long, default_value = "localhost")]
        host: String,
        #[arg(long, default_value = "/")]
        path: String,
        #[arg(long, default_value = "")]
        body: String,
        #[arg(long)]
        timestamp: Option<u64>,
        #[arg(long)]
        nonce: Option<String>,
        #[arg(long, default_value = "json")]
        format: String,
    },
    Apply {
        #[arg(long)]
        file: PathBuf,
        #[command(flatten)]
        t: DefenseTargetArgs,
        #[arg(long)]
        wait: bool,
        #[arg(long, default_value_t = 1)]
        replicas: usize,
        #[arg(long, default_value_t = 60)]
        timeout_seconds: u64,
    },
    SetMode {
        #[command(flatten)]
        t: DefenseTargetArgs,
        #[arg(long)]
        mode: String,
    },
    AddRule {
        #[command(flatten)]
        t: DefenseTargetArgs,
        #[arg(long)]
        id: String,
        #[arg(long, default_value = "all")]
        targets: String,
        #[arg(long)]
        pattern: String,
        #[arg(long, default_value_t = 10)]
        score: u32,
        #[arg(long, default_value = "medium")]
        severity: String,
        #[arg(long)]
        case_insensitive: bool,
        #[arg(long)]
        action: Option<String>,
        #[arg(long)]
        mode: Option<String>,
        #[arg(long, default_value_t = 100)]
        sample_percent: u8,
        #[arg(long)]
        expires_at: Option<String>,
    },
    RemoveRule {
        #[command(flatten)]
        t: DefenseTargetArgs,
        #[arg(long)]
        id: String,
    },
    AddExclusion {
        #[command(flatten)]
        t: DefenseTargetArgs,
        #[arg(long)]
        path_prefix: Option<String>,
        #[arg(long)]
        target: Option<String>,
        #[arg(long = "ruleset")]
        rulesets: Vec<String>,
        #[arg(long = "rule-id")]
        rule_ids: Vec<String>,
        #[arg(long)]
        skip_body: bool,
        #[arg(long)]
        expires_at: Option<String>,
    },
    RemoveExclusion {
        #[command(flatten)]
        t: DefenseTargetArgs,
        #[arg(long)]
        path_prefix: Option<String>,
        #[arg(long)]
        target: Option<String>,
    },
    AddDecoy {
        #[command(flatten)]
        t: DefenseTargetArgs,
        #[arg(long)]
        name: String,
        #[arg(long = "path")]
        paths: Vec<String>,
        #[arg(long = "arg")]
        args: Vec<String>,
        #[arg(long = "cookie")]
        cookies: Vec<String>,
        #[arg(long, default_value = "decoy_and_taint")]
        action: String,
        #[arg(long, default_value_t = 15)]
        taint_points: u32,
        #[arg(long, default_value_t = 200)]
        status: u16,
        #[arg(long, default_value = "")]
        body: String,
    },
    RemoveDecoy {
        #[command(flatten)]
        t: DefenseTargetArgs,
        #[arg(long)]
        name: String,
    },
    SetTaint {
        #[command(flatten)]
        t: DefenseTargetArgs,
        #[arg(long)]
        enabled: Option<bool>,
        #[arg(long)]
        scope: Option<String>,
        #[arg(long)]
        inherit_gateway_taint: Option<bool>,
        #[arg(long)]
        ttl: Option<String>,
        #[arg(long)]
        trap_score: Option<u32>,
        #[arg(long)]
        ban_score: Option<u32>,
        #[arg(long)]
        xdp_ban_enabled: Option<bool>,
        #[arg(long)]
        xdp_ban_ttl: Option<String>,
    },
    SetThresholds {
        #[command(flatten)]
        t: DefenseTargetArgs,
        #[arg(long)]
        forensic: Option<u32>,
        #[arg(long)]
        honeypot: Option<u32>,
        #[arg(long)]
        block: Option<u32>,
    },
    Wait {
        #[arg(long)]
        k8s_namespace: String,
        #[arg(long)]
        policy: String,
        #[arg(long)]
        expected_sha256: String,
        #[arg(long, default_value_t = 1)]
        replicas: usize,
        #[arg(long, default_value_t = 60)]
        timeout_seconds: u64,
        #[arg(long, env = "RGNIX_CONTROLLER_NAME")]
        controller_name: Option<String>,
    },
    Rollback {
        #[command(flatten)]
        t: DefenseTargetArgs,
        #[arg(long)]
        to_sha256: Option<String>,
        #[arg(long)]
        emergency_observe: bool,
    },
    /// Inspect or clear live taint entries via the rgnix Admin API.
    Taint {
        #[command(subcommand)]
        command: DefenseTaintCommand,
    },
    /// Query recent redacted forensic hit events from the live in-memory ring buffer.
    Events {
        #[command(flatten)]
        admin: AdminClientArgs,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        route: Option<String>,
        #[arg(long)]
        action: Option<String>,
        #[arg(long)]
        ip: Option<String>,
    },
}

#[derive(clap::Args)]
pub struct AdminClientArgs {
    #[arg(long, default_value = "http://127.0.0.1:9090", env = "RGNIX_ADMIN_URL")]
    pub admin_url: String,
    #[arg(long, env = "RGNIX_ADMIN_TOKEN_FILE")]
    pub token_file: Option<PathBuf>,
    #[arg(long, env = "RGNIX_ADMIN_CA_FILE")]
    pub ca_file: Option<PathBuf>,
}

#[derive(Subcommand)]
pub enum DefenseTaintCommand {
    /// List top active tainted/trapped/banned sources.
    List {
        #[command(flatten)]
        admin: AdminClientArgs,
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
    /// Emergency untaint/unban a false-positive IP, single composite/cookie actor (`--disc`), or all entries via Admin API.
    Clear {
        #[command(flatten)]
        admin: AdminClientArgs,
        #[arg(long)]
        ip: Option<String>,
        /// Optional composite/cookie actor discriminator hash (decimal u64 or 0x hex) to untaint a single actor behind shared NAT.
        #[arg(long)]
        disc: Option<String>,
        #[arg(long)]
        route_hash: Option<u64>,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        reason: Option<String>,
    },
}

/// Runs the standard open-source `rgnix` CLI command.
pub fn run(cli: Cli) -> Result<()> {
    run_with_runtime_extensions(cli, crate::ext::RuntimeExtensions::default())
}

/// Runs any `rgnix` CLI command with [`crate::ext::RuntimeExtensions`] (including `mcp_hook` and
/// `operator_mutator` attached directly on `extensions`).
pub fn run_with_runtime_extensions(
    cli: Cli,
    extensions: crate::ext::RuntimeExtensions,
) -> Result<()> {
    #[cfg(feature = "cli-tools")]
    {
        let mcp_hook = extensions.mcp_hook.clone();
        run_with_extensions(cli, extensions, mcp_hook)
    }
    #[cfg(not(feature = "cli-tools"))]
    {
        run_core(cli, extensions)
    }
}

impl Command {
    /// Returns `true` for long-lived daemons and networked/kernel operational subcommands that
    /// emit structured operational logs; short offline/stdio commands (`drain-wait`, `fmt`,
    /// `lsp`, `compile`, `check-wasm`, `test`, `diff`, `dump`, `explain`, `migrate`, `history`,
    /// `mcp`) skip eager logger setup unless `RUST_LOG` is explicitly configured.
    fn needs_logging(&self) -> bool {
        match self {
            Command::Serve { .. }
            | Command::Defense { .. }
            | Command::Check { .. }
            | Command::Simulate { .. } => true,
            #[cfg(feature = "kubernetes")]
            Command::Gateway { .. }
            | Command::Ingress { .. }
            | Command::Operator { .. }
            | Command::Wait(_) => true,
            #[cfg(feature = "xdp")]
            Command::Xdp { .. } => true,
            #[cfg(feature = "cli-tools")]
            Command::Rgl { .. } => true,
            _ => false,
        }
    }
}

/// Runs any `rgnix` CLI command with injected [`crate::ext::RuntimeExtensions`] and optional
/// [`crate::ext::McpGovernanceHook`] so downstream distributions can reuse the full CLI surface
/// without forking `src/main.rs`.
#[cfg(feature = "cli-tools")]
pub fn run_with_extensions(
    cli: Cli,
    extensions: crate::ext::RuntimeExtensions,
    mcp_hook: Option<Arc<dyn crate::ext::McpGovernanceHook>>,
) -> Result<()> {
    let mcp_hook = mcp_hook.or_else(|| extensions.mcp_hook.clone());
    run_inner(cli, extensions, mcp_hook)
}

#[cfg(not(feature = "cli-tools"))]
fn run_core(cli: Cli, extensions: crate::ext::RuntimeExtensions) -> Result<()> {
    run_inner(cli, extensions)
}

fn run_inner(
    cli: Cli,
    extensions: crate::ext::RuntimeExtensions,
    #[cfg(feature = "cli-tools")] mcp_hook: Option<Arc<dyn crate::ext::McpGovernanceHook>>,
) -> Result<()> {
    if cli.command.needs_logging() || std::env::var_os("RUST_LOG").is_some_and(|v| !v.is_empty()) {
        crate::logging::init()?;
    }
    match cli.command {
        #[cfg(feature = "kubernetes")]
        Command::Wait(options) => options.run(),
        #[cfg(feature = "xdp")]
        Command::Xdp { command } => crate::xdp::run_with_extensions(command, extensions),
        #[cfg(feature = "cli-tools")]
        Command::Migrate { command } => {
            crate::migration::run_with_extensions(command, extensions.history_cipher.as_deref())
        }
        Command::History { command } => match command {
            HistoryCommand::PurgeSecrets {
                history_dir,
                history_key_file,
            } => {
                let report = if let Some(cipher) = extensions.history_cipher.as_deref() {
                    crate::history::purge_secrets_with_cipher(&history_dir, Some(cipher))?
                } else {
                    crate::history::purge_secrets(&history_dir, history_key_file.as_deref())?
                };
                print_json(&report)
            }
        },
        #[cfg(feature = "kubernetes")]
        Command::Operator {
            watch_namespaces,
            data_plane_image,
            service_account,
            replicas,
            service_type,
            admin_port,
            admin_listen,
            data_plane_listen_host,
            data_plane_image_pull_policy,
            data_plane_image_pull_secrets,
            data_plane_extra_args,
            report_replicas,
            lease_namespace,
            lease_name,
            identity,
            isolate_data_plane_namespace,
            secret_label_selector,
            allowed_secret_names,
            data_plane_binary_name,
            controller_name,
            field_manager,
            data_plane_ebpf_ban_socket,
        } => {
            if let Some(sel) = secret_label_selector.as_deref() {
                crate::gateway::validate_secret_label_selector(sel)?;
            }
            if let Some(cn) = controller_name.as_deref() {
                crate::gateway::validate_controller_name(cn)?;
            }
            let mut opts = crate::gateway::operator::OperatorOptions {
                watch_namespaces,
                service_account,
                replicas,
                service_type,
                admin_port,
                admin_listen,
                data_plane_listen_host,
                data_plane_image_pull_policy,
                data_plane_image_pull_secrets,
                extra_args: data_plane_extra_args,
                report_replicas,
                lease_namespace,
                lease_name,
                identity,
                isolate_data_plane_namespace,
                secret_label_selector,
                allowed_secret_names,
                data_plane_binary_name,
                controller_name,
                field_manager,
                data_plane_ebpf_ban_socket,
                ..Default::default()
            };
            if let Some(img) = data_plane_image {
                opts.data_plane_image = img;
            }
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(async move {
                let (shut_tx, shut_rx) = tokio::sync::watch::channel(false);
                tokio::spawn(async move {
                    #[cfg(unix)]
                    {
                        match tokio::signal::unix::signal(
                            tokio::signal::unix::SignalKind::terminate(),
                        ) {
                            Ok(mut term) => {
                                tokio::select! {
                                    _ = tokio::signal::ctrl_c() => {}
                                    _ = term.recv() => {}
                                }
                            }
                            Err(_) => {
                                let _ = tokio::signal::ctrl_c().await;
                            }
                        }
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = tokio::signal::ctrl_c().await;
                    }
                    let _ = shut_tx.send(true);
                });
                crate::gateway::operator::run_with_extensions(opts, extensions, shut_rx).await
            })
        }
        #[cfg(feature = "kubernetes")]
        Command::Gateway {
            gateway,
            http_port,
            https_port,
            extra_ports,
            controller_name,
            no_gateway_class_status,
            common,
        } => {
            let (namespace, name) = gateway
                .split_once('/')
                .context("gateway must be namespace/name")?;
            let (publish_namespace, publish_service) = common
                .publish_service
                .split_once('/')
                .context("publish-service must be namespace/name")?;
            validate_gateway_identity(
                namespace,
                name,
                publish_namespace,
                publish_service,
                &common.watch_namespaces,
            )?;
            let (listeners, gateway_ports, l4_ports) =
                build_gateway_listeners(&common, http_port, https_port, &extra_ports)?;
            let identity = common.identity();
            let cache_zone = common.cache_zone()?;
            if let Some(sel) = common.secret_label_selector.as_deref() {
                crate::gateway::validate_secret_label_selector(sel)?;
            }
            if let Some(cn) = controller_name.as_deref() {
                crate::gateway::validate_controller_name(cn)?;
            }
            let options = crate::gateway::Options {
                namespace: namespace.into(),
                name: name.into(),
                namespaces: common.watch_namespaces,
                publish_namespace: publish_namespace.into(),
                publish_service: publish_service.into(),
                identity,
                http_port,
                https_port,
                identity_policy: common.forwarding.policy()?,
                cache_zone,
                upload_temp_dir: common.upload_temp_dir,
                artifact_policy: crate::script::artifact::ArtifactPolicy {
                    allowed_registries: common.allowed_artifact_registries,
                    allowed_hosts: common.allowed_artifact_hosts,
                    cache_dir: common.plugin_cache_dir.or(common.cache_dir),
                    ca_cert_path: common.artifact_ca_file,
                    max_disk_bytes: common.plugin_cache_max_bytes,
                    ..crate::script::artifact::ArtifactPolicy::default()
                },
                secret_label_selector: common.secret_label_selector,
                allowed_secret_names: common.allowed_secret_names,
                controller_name,
                field_manager: common.field_manager,
                manage_gateway_class_status: !no_gateway_class_status,
            };
            let mut initial = RuntimeSnapshot::empty(listeners);
            initial.gateway_ports = gateway_ports;
            initial.l4_ports = l4_ports;
            runtime::serve_with_extensions(
                initial,
                Arc::new(Compiler::for_runtime(common.limits.max_plugin_instances)?),
                Source::Gateway(options),
                common.admin,
                common.limits,
                common.otlp,
                common.diagnostics,
                extensions,
            )
        }
        Command::Diff { config, against } => {
            let compiler = Compiler::new()?;
            let before = crate::config::load(&against, &compiler, 1)?;
            let after = crate::config::load(&config, &compiler, 1)?;
            print_json(&crate::diagnostics::preflight::diff(&before, &after))
        }
        Command::Dump { config: path } => {
            let snapshot = config::load(&path, &Compiler::new()?, 1)?;
            print_json(&crate::diagnostics::describe(&snapshot))
        }
        Command::Explain {
            config: path,
            listener,
            host,
            path: uri,
        } => {
            let snapshot = config::load(&path, &Compiler::new()?, 1)?;
            let listener = listener
                .or_else(|| snapshot.listeners.first().map(|l| l.address))
                .context("missing listener")?;
            print_json(&crate::diagnostics::explain(
                &snapshot, listener, &host, &uri,
            )?)
        }
        Command::Simulate {
            config: path,
            request,
            live_auth,
        } => {
            let snapshot = config::load(&path, &Compiler::new()?, 1)?;
            let bytes = crate::controls::read_bounded(&request, 1024 * 1024)?;
            print_json(
                &tokio::runtime::Runtime::new()?.block_on(crate::diagnostics::simulate(
                    &snapshot,
                    serde_json::from_slice(&bytes)?,
                    live_auth,
                ))?,
            )
        }
        #[cfg(all(feature = "cli-tools", feature = "wasm-jit"))]
        Command::Compile { source, output } => {
            let text = script::read_source(&source)?;
            let bytes = script::compile(&text).with_context(|| source.display().to_string())?;
            Compiler::new()?.from_bytes(&bytes, true)?;
            std::fs::write(&output, &bytes)?;
            println!(
                "compiled {} -> {} ({} bytes)",
                source.display(),
                output.display(),
                bytes.len()
            );
            Ok(())
        }
        #[cfg(all(feature = "cli-tools", feature = "wasm-jit"))]
        Command::Test {
            plugin,
            suite,
            json: as_json,
        } => {
            let report = script::tools::run_tests(&plugin, &suite)?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                for case in &report.cases {
                    if case.passed {
                        println!("PASS  {} [{}]", case.name, case.decision);
                    } else {
                        println!("FAIL  {} [{}]", case.name, case.decision);
                        for err in &case.failures {
                            println!("      - {err}");
                        }
                    }
                }
                println!(
                    "\n{} passed, {} failed ({} total) — {}",
                    report.passed, report.failed, report.total, report.plugin
                );
            }
            anyhow::ensure!(
                report.failed == 0,
                "{} plugin test(s) failed",
                report.failed
            );
            Ok(())
        }
        #[cfg(feature = "cli-tools")]
        Command::Fmt {
            source,
            check,
            stdout,
        } => {
            let original = script::read_source(&source)?;
            let formatted = script::tools::format_rgl(&original)?;
            if check {
                anyhow::ensure!(
                    original == formatted,
                    "{} is not formatted; run `rgnix fmt {}`",
                    source.display(),
                    source.display()
                );
                return Ok(());
            }
            if stdout {
                print!("{formatted}");
            } else if original != formatted {
                std::fs::write(&source, formatted)?;
            }
            Ok(())
        }
        #[cfg(all(feature = "cli-tools", feature = "wasm-jit"))]
        Command::CheckWasm { plugin, json } => {
            let inspection = script::tools::check_wasm(&plugin)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&inspection)?);
            } else {
                println!(
                    "{}: abi={}, instructions={}/{}, functions={}/{}, types={}/{}, tables={} (max_elems={}/{}), memories={} ({} pages), imports=[{}], exports=[{}]",
                    plugin.display(),
                    inspection.abi,
                    inspection.instructions,
                    inspection.budget_instructions,
                    inspection.functions,
                    inspection.budget_functions,
                    inspection.types,
                    inspection.budget_types,
                    inspection.tables,
                    inspection.table_elements,
                    inspection.budget_table_elements,
                    inspection.memories,
                    inspection.initial_memory_pages,
                    inspection.imports.join(", "),
                    inspection.exports.join(", "),
                );
            }
            Ok(())
        }
        Command::DrainWait { file, sleep } => run_drain_wait(file.as_deref(), sleep),
        #[cfg(feature = "cli-tools")]
        Command::Lsp => script::tools::run_lsp(),
        #[cfg(feature = "cli-tools")]
        Command::Mcp {
            enable_defense_write,
            allowed_namespaces,
            allow_gateway_policy,
            allow_downgrade,
            allowed_defense_files,
            defense_history_dir,
            admin_url,
            admin_token_file,
            admin_ca_file,
            read_root,
            controller_name,
            defense_field_manager,
        } => {
            if let Some(cn) = controller_name.as_deref() {
                crate::gateway::validate_controller_name(cn)?;
            }
            let guard = crate::defense::cli::WriteGuard {
                enabled: enable_defense_write,
                enforce_namespace_allowlist: true,
                allowed_namespaces,
                allow_gateway_policy,
                allow_downgrade,
                enforce_file_allowlist: true,
                allowed_files: allowed_defense_files,
                history_dir: defense_history_dir,
                history_cipher: extensions.history_cipher.clone(),
                audit_sink: extensions.audit_sink.clone(),
                field_manager: defense_field_manager,
                actor: Some("mcp".into()),
            };
            let policy = script::agent::McpPolicy {
                guard,
                admin_url: admin_url
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty()),
                admin_token_file: admin_token_file.filter(|p| !p.as_os_str().is_empty()),
                admin_ca_file: admin_ca_file.filter(|p| !p.as_os_str().is_empty()),
                read_root: read_root.filter(|p| !p.as_os_str().is_empty()),
                controller_name,
            };
            if let Some(hook) = mcp_hook {
                let (stdin, stdout) = (std::io::stdin(), std::io::stdout());
                let (mut reader, mut writer) =
                    (std::io::BufReader::new(stdin.lock()), stdout.lock());
                script::agent::run_mcp_io_with_hook(
                    &mut reader,
                    &mut writer,
                    &policy,
                    Some(hook.as_ref()),
                )
            } else {
                script::agent::run_mcp_with_policy(&policy)
            }
        }
        Command::Defense { command } => run_defense_command(
            command,
            extensions.history_cipher.clone(),
            extensions.audit_sink.clone(),
        ),
        #[cfg(feature = "cli-tools")]
        Command::Rgl { command } => match command {
            RglCommand::Inspect {
                route,
                k8s_namespace,
                manifest,
                admin_url,
                token_file,
                ca_file,
            } => {
                let contract = if let Some(path) = manifest {
                    script::agent::inspect_route_from_manifest(&path, route.as_deref())?
                } else if let Some(ns) = k8s_namespace {
                    let route = route.context("--route is required with --k8s-namespace")?;
                    script::agent::inspect_route_from_k8s(&ns, &route)?
                } else if let Some(url) = admin_url {
                    let route = route.context("--route is required with --admin-url")?;
                    script::agent::inspect_route_from_admin(
                        &url,
                        token_file.as_deref(),
                        ca_file.as_deref(),
                        &route,
                    )?
                } else {
                    anyhow::bail!("provide --k8s-namespace, --manifest, or --admin-url");
                };
                print_json(&contract)
            }
            RglCommand::Verify {
                source,
                params,
                contract,
                strict,
                tests,
                fuzz,
                max_fuel_pct,
                before,
                before_params,
                corpus,
                validate_admin_url,
                validate_token_file,
                validate_ca_file,
                validate_manifest,
            } => {
                fn read_json<T: serde::de::DeserializeOwned>(
                    path: Option<&std::path::Path>,
                    limit: usize,
                ) -> Result<Option<T>> {
                    path.map(|p| {
                        Ok(serde_json::from_slice(&crate::controls::read_bounded(
                            p, limit,
                        )?)?)
                    })
                    .transpose()
                }
                let src = source
                    .as_deref()
                    .map(script::read_source)
                    .transpose()?
                    .unwrap_or_default();
                let max_cfg = crate::script::config::max_plugin_config_bytes();
                let report = script::agent::verify_rgl(script::agent::VerifyInput {
                    source: src,
                    params: read_json(params.as_deref(), max_cfg)?,
                    contract: read_json(contract.as_deref(), 4 * 1024 * 1024)?,
                    strict,
                    tests: read_json(tests.as_deref(), 4 * 1024 * 1024)?,
                    fuzz_cases: fuzz,
                    max_fuel_pct,
                    before_source: before.as_deref().map(script::read_source).transpose()?,
                    before_params: read_json(before_params.as_deref(), max_cfg)?,
                    corpus: corpus
                        .as_deref()
                        .map(|p| {
                            script::agent::parse_corpus_bytes(&crate::controls::read_bounded(
                                p,
                                16 * 1024 * 1024,
                            )?)
                        })
                        .transpose()?,
                    validate_admin_url,
                    validate_token_file,
                    validate_ca_file,
                    validate_manifest_yaml: validate_manifest
                        .as_deref()
                        .map(|p| {
                            Ok::<_, anyhow::Error>(String::from_utf8(
                                crate::controls::read_bounded(p, 4 * 1024 * 1024)?,
                            )?)
                        })
                        .transpose()?,
                })?;
                print_json(&report)?;
                anyhow::ensure!(report.ok, "RGL verification failed");
                Ok(())
            }
            RglCommand::Wait {
                k8s_namespace,
                route_policy,
                expected_sha256,
                replicas,
                timeout_seconds,
                controller_name,
            } => {
                if let Some(cn) = controller_name.as_deref() {
                    crate::gateway::validate_controller_name(cn)?;
                }
                let res = script::agent::wait_ready_from_k8s_for_controller(
                    &k8s_namespace,
                    &route_policy,
                    &expected_sha256,
                    replicas,
                    timeout_seconds,
                    controller_name
                        .as_deref()
                        .unwrap_or(crate::gateway::CONTROLLER),
                )?;
                print_json(&res)
            }
        },
        Command::Check {
            config: path,
            engine,
            require_pqc,
        } => {
            if require_pqc {
                crate::tls_policy::CryptoCapabilities::detect().verify_require_pqc()?;
                crate::tls_policy::set_control_require_pqc(true);
            }
            let compiler = Compiler::new()?;
            let snapshot = config::bundle::Bundle::load(&path, &compiler, 1)?;
            let engine = runtime::check(&snapshot, &engine)?;
            println!(
                "configuration valid: {} listeners, {} virtual hosts, {} backends, engine={}",
                snapshot.listeners.len(),
                snapshot.hosts.len(),
                snapshot.backends.len(),
                engine.name()
            );
            Ok(())
        }
        Command::Serve {
            config: path,
            admin,
            limits,
            otlp,
            diagnostics,
        } => {
            let compiler = Arc::new(Compiler::for_runtime(limits.max_plugin_instances)?);
            let path = std::path::absolute(&path)?;
            let migrate_from = diagnostics
                .history_migrate_from
                .as_deref()
                .map(std::path::absolute)
                .transpose()?;
            let hist_opts = crate::history::HistoryOptions {
                migrate_from,
                secret_mode: diagnostics.history_secret_mode,
                key_file: diagnostics.history_key_file.clone(),
                max_secret_revisions: diagnostics.history_max_secret_revisions,
                cipher: extensions.history_cipher.clone(),
            };
            let snapshot = crate::history::initial_with_options(
                &path,
                diagnostics.history_dir.as_deref(),
                &hist_opts,
                &compiler,
            )?;
            runtime::serve_with_extensions(
                snapshot,
                compiler,
                Source::File(path),
                admin,
                limits,
                otlp,
                diagnostics,
                extensions,
            )
        }
        #[cfg(feature = "kubernetes")]
        Command::Ingress {
            ingress_class,
            controller_name,
            common,
        } => {
            let (namespace, service) = common
                .publish_service
                .split_once('/')
                .context("publish-service must be namespace/name")?;
            anyhow::ensure!(
                !namespace.is_empty() && !service.is_empty(),
                "publish-service must be namespace/name"
            );
            anyhow::ensure!(
                common
                    .watch_namespaces
                    .iter()
                    .all(|n| crate::tenancy::namespace_name(n)),
                "invalid watched namespace"
            );
            let listeners = common.listeners(false);
            let identity = common.identity();
            let cache_zone = common.cache_zone()?;
            if let Some(sel) = common.secret_label_selector.as_deref() {
                crate::gateway::validate_secret_label_selector(sel)?;
            }
            if let Some(cn) = controller_name.as_deref() {
                crate::gateway::validate_controller_name(cn)?;
            }
            let options = ingress::Options {
                namespaces: common.watch_namespaces,
                class: ingress_class,
                publish_namespace: namespace.into(),
                publish_service: service.into(),
                identity,
                identity_policy: common.forwarding.policy()?,
                cache_zone,
                upload_temp_dir: common.upload_temp_dir,
                secret_label_selector: common.secret_label_selector,
                allowed_secret_names: common.allowed_secret_names,
                controller_name,
                field_manager: common.field_manager,
            };
            runtime::serve_with_extensions(
                RuntimeSnapshot::empty(listeners),
                Arc::new(Compiler::for_runtime(common.limits.max_plugin_instances)?),
                Source::Ingress(options),
                common.admin,
                common.limits,
                common.otlp,
                common.diagnostics,
                extensions,
            )
        }
    }
}

fn print_json(v: &impl serde::Serialize) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(v)?);
    Ok(())
}

fn parse_enum<T: serde::de::DeserializeOwned>(s: &str, lbl: &str) -> Result<T> {
    serde_json::from_value(serde_json::Value::String(s.to_ascii_lowercase()))
        .with_context(|| format!("invalid {lbl}"))
}

fn run_defense_command(
    cmd: DefenseCommand,
    history_cipher: Option<Arc<dyn crate::history::HistoryCipher>>,
    audit_sink: Option<Arc<dyn crate::audit::AuditSink>>,
) -> Result<()> {
    use crate::defense::{
        DefenseMode,
        cli::{self, PatchOp, WriteGuard},
        deception::DecoySpec,
        rules::{CustomRuleSpec, ExclusionSpec},
    };
    use print_json as out;
    let (t, op) = match cmd {
        DefenseCommand::Inspect {
            k8s_namespace,
            policy,
            file,
            gateway_baseline,
        } => {
            let v = if let Some(p) = file {
                cli::inspect_file(&p, gateway_baseline.as_deref())?
            } else if let Some(ns) = k8s_namespace {
                cli::inspect_k8s(&ns, &policy.context("--policy required")?)?
            } else {
                anyhow::bail!("provide --file or --k8s-namespace + --policy");
            };
            return out(&v);
        }
        DefenseCommand::Diff { file, against } => {
            return out(&cli::diff_policies(
                &cli::load_policy_file(&against)?.0,
                &cli::load_policy_file(&file)?.0,
            ));
        }
        DefenseCommand::Verify {
            file,
            gateway_policy,
            corpus,
            attacks,
            verify_cutoff,
        } => {
            let manifest = cli::load_policy_manifest(&file)?;
            let gw = gateway_policy
                .as_deref()
                .map(cli::load_policy_file)
                .transpose()?
                .map(|(p, _)| p);
            let rd = |p: Option<&std::path::Path>| -> Result<Vec<cli::CorpusSample>> {
                p.map(|p| {
                    Ok(serde_json::from_slice(&crate::controls::read_bounded(
                        p,
                        8 * 1024 * 1024,
                    )?)?)
                })
                .transpose()
                .map(Option::unwrap_or_default)
            };
            let rep = cli::verify_manifest_with_cutoff(
                &manifest,
                gw.as_ref(),
                &rd(corpus.as_deref())?,
                &rd(attacks.as_deref())?,
                verify_cutoff,
            );
            out(&rep)?;
            anyhow::ensure!(rep.ok, "defense policy verification failed");
            return Ok(());
        }
        DefenseCommand::Scaffold {
            manifest,
            openapi,
            target_kind,
            target_name,
            namespace,
            policy_name,
            output,
        } => {
            let mut terrain = crate::defense::intel::RouteTerrain::default();
            if let Some(mpath) = manifest.as_deref() {
                let raw =
                    String::from_utf8(crate::controls::read_bounded(mpath, 4 * 1024 * 1024)?)?;
                let t = crate::defense::intel::extract_terrain_from_k8s_yaml(&raw)?;
                terrain.read_paths.extend(t.read_paths);
                terrain.write_paths.extend(t.write_paths);
            }
            if let Some(opath) = openapi.as_deref() {
                let raw =
                    String::from_utf8(crate::controls::read_bounded(opath, 4 * 1024 * 1024)?)?;
                let t = crate::defense::intel::extract_terrain_from_openapi(&raw)?;
                terrain.read_paths.extend(t.read_paths);
                terrain.write_paths.extend(t.write_paths);
            }
            let report = crate::defense::intel::scaffold_policy(
                &terrain,
                target_kind.as_deref(),
                target_name.as_deref(),
                Some(&namespace),
                Some(&policy_name),
            )?;
            if let Some(out_path) = output.as_deref() {
                let yaml = match &report.k8s_manifest {
                    Some(doc) => serde_yaml_ng::to_string(doc)?,
                    None => serde_yaml_ng::to_string(&report.policy)?,
                };
                std::fs::write(out_path, yaml)?;
            }
            return out(&report);
        }
        DefenseCommand::AuditCoverage {
            file,
            manifest,
            openapi,
            min_percent,
        } => {
            let (pol, _) = cli::load_policy_file(&file)?;
            let mut terrain = crate::defense::intel::RouteTerrain::default();
            let mut has_terrain = false;
            if let Some(mpath) = manifest.as_deref() {
                let raw =
                    String::from_utf8(crate::controls::read_bounded(mpath, 4 * 1024 * 1024)?)?;
                let t = crate::defense::intel::extract_terrain_from_k8s_yaml(&raw)?;
                terrain.read_paths.extend(t.read_paths);
                terrain.write_paths.extend(t.write_paths);
                has_terrain = true;
            }
            if let Some(opath) = openapi.as_deref() {
                let raw =
                    String::from_utf8(crate::controls::read_bounded(opath, 4 * 1024 * 1024)?)?;
                let t = crate::defense::intel::extract_terrain_from_openapi(&raw)?;
                terrain.read_paths.extend(t.read_paths);
                terrain.write_paths.extend(t.write_paths);
                has_terrain = true;
            }
            let rep = crate::defense::intel::audit_coverage(
                &pol,
                has_terrain.then_some(&terrain),
                min_percent,
            );
            out(&rep)?;
            anyhow::ensure!(rep.ok, "defense coverage audit failed");
            return Ok(());
        }
        DefenseCommand::ExportIntel {
            admin,
            input,
            format,
            min_level,
            min_score,
            limit,
        } => {
            let lvl = match min_level.trim().to_ascii_lowercase().as_str() {
                "suspicious" => crate::defense::taint::TaintLevel::Suspicious,
                "trapped" => crate::defense::taint::TaintLevel::Trapped,
                "banned" => crate::defense::taint::TaintLevel::Banned,
                other => anyhow::bail!(
                    "invalid --min-level {other:?} (expected suspicious|trapped|banned)"
                ),
            };
            let exported = if let Some(in_path) = input.as_deref() {
                let val: serde_json::Value = serde_json::from_slice(
                    &crate::controls::read_bounded(in_path, 8 * 1024 * 1024)?,
                )?;
                let entries: Vec<crate::defense::taint::TaintEntryView> =
                    serde_json::from_value(val["entries"].clone()).unwrap_or_default();
                let events: Vec<crate::defense::forensic::ForensicEvent> =
                    serde_json::from_value(val["events"].clone()).unwrap_or_default();
                let inds = crate::defense::intel::build_intel_indicators(
                    &entries, &events, lvl, min_score,
                );
                crate::defense::intel::format_intel_export(&inds, &format)?
            } else {
                cli::admin_export_intel(
                    &admin.admin_url,
                    admin.token_file.as_deref(),
                    admin.ca_file.as_deref(),
                    &format,
                    lvl,
                    min_score,
                    limit,
                )?
            };
            return out(&exported);
        }
        DefenseCommand::KyaSign {
            key_id,
            secret,
            secret_file,
            principal,
            scope,
            method,
            host,
            path,
            body,
            timestamp,
            nonce,
            format,
        } => {
            let secret_bytes = if let Some(sf) = secret_file.as_deref() {
                let raw = String::from_utf8(crate::controls::read_bounded(sf, 4098)?)?;
                raw.trim().as_bytes().to_vec()
            } else if let Some(s) = secret.as_deref().filter(|s| !s.is_empty()) {
                s.as_bytes().to_vec()
            } else {
                anyhow::bail!("provide --secret, --secret-file, or RGNIX_KYA_SECRET");
            };
            let ts = timestamp.unwrap_or_else(crate::defense::gossip::now_unix_secs);
            let nonce_val = nonce.unwrap_or_else(|| {
                let a: u64 = rand::random();
                let b: u64 = rand::random();
                format!("{a:016x}{b:016x}")
            });
            let headers = crate::defense::kya::sign_kya_headers(
                &key_id,
                &secret_bytes,
                &principal,
                &scope,
                &method,
                &host,
                &path,
                body.as_bytes(),
                ts,
                &nonce_val,
            );
            if format.eq_ignore_ascii_case("curl") {
                let flags: Vec<String> = headers
                    .iter()
                    .map(|(k, v)| format!("-H '{k}: {v}'"))
                    .collect();
                println!("{}", flags.join(" "));
                return Ok(());
            }
            return out(&serde_json::json!({
                "key_id": key_id,
                "principal": principal,
                "scope": scope,
                "host": host,
                "timestamp": ts,
                "headers": headers
            }));
        }
        DefenseCommand::Apply {
            file,
            t,
            wait,
            replicas,
            timeout_seconds,
        } => {
            let manifest = cli::load_policy_manifest(&file)?;
            if let Some(cn) = t.controller_name.as_deref() {
                crate::gateway::validate_controller_name(cn)?;
            }
            let g = WriteGuard::cli_default(t.allow_downgrade, t.history_dir)
                .with_history_cipher(history_cipher.clone())
                .with_audit_sink(audit_sink.clone())
                .with_field_manager(t.field_manager.clone());
            let (exp, dry, down, pid) = (
                t.expected_sha256.as_deref(),
                t.dry_run,
                t.allow_downgrade,
                t.reload_pid,
            );
            if let Some(dest) = t.target_file {
                anyhow::ensure!(
                    manifest.policies.len() == 1,
                    "standalone --target-file apply expects 1 policy document, found {}",
                    manifest.policies.len()
                );
                return out(&cli::apply_to_file(
                    &dest,
                    &manifest.policies[0].policy,
                    &g,
                    exp,
                    dry,
                    down,
                    pid,
                )?);
            }
            let mut selected: Vec<_> = if let Some(filter_nm) = t.policy.as_deref() {
                manifest
                    .policies
                    .into_iter()
                    .filter(|e| e.name.as_deref() == Some(filter_nm))
                    .collect()
            } else {
                manifest.policies
            };
            anyhow::ensure!(
                !selected.is_empty(),
                "no matching SecurityPolicy document found in {}",
                file.display()
            );
            // Apply Gateway baseline before Route overrides so locked Gateway rules exist first.
            selected.sort_by_key(|e| e.target_kind.as_deref() != Some("Gateway"));
            let mut results = Vec::with_capacity(selected.len());
            for entry in selected {
                let doc = entry
                    .k8s_doc
                    .context("K8s apply requires SecurityPolicy manifest document(s)")?;
                let meta = |k| doc["metadata"][k].as_str().map(str::to_owned);
                let ns = t
                    .k8s_namespace
                    .clone()
                    .or_else(|| meta("namespace"))
                    .context("namespace required")?;
                let nm = t
                    .policy
                    .clone()
                    .or_else(|| meta("name"))
                    .context("policy name required")?;
                let spec: crate::gateway::security_policy::Spec =
                    serde_json::from_value(doc["spec"].clone())?;
                let res = cli::apply_to_k8s(&ns, &nm, &spec, &g, exp, &t.reason, dry, down)?;
                if wait && !dry {
                    let conv = cli::wait_declared_k8s_for_controller(
                        &ns,
                        &nm,
                        &res.new_sha256,
                        replicas,
                        timeout_seconds,
                        t.controller_name
                            .as_deref()
                            .unwrap_or(crate::gateway::CONTROLLER),
                    )?;
                    results.push(serde_json::json!({"apply": res, "convergence": conv}));
                } else {
                    results.push(serde_json::to_value(&res)?);
                }
            }
            if results.len() == 1 {
                return out(&results[0]);
            }
            return out(&serde_json::json!({"applied_count": results.len(), "results": results}));
        }
        DefenseCommand::Taint { command } => {
            let v = match command {
                DefenseTaintCommand::List { admin, limit } => cli::admin_taint_list(
                    &admin.admin_url,
                    admin.token_file.as_deref(),
                    admin.ca_file.as_deref(),
                    limit,
                )?,
                DefenseTaintCommand::Clear {
                    admin,
                    ip,
                    disc,
                    route_hash,
                    all,
                    reason,
                } => {
                    let disc_val = disc
                        .as_deref()
                        .map(cli::parse_discriminator_hash)
                        .transpose()?;
                    let g =
                        WriteGuard::cli_default(false, None).with_audit_sink(audit_sink.clone());
                    let target = if all {
                        "all".to_owned()
                    } else {
                        match (ip.as_deref(), disc_val) {
                            (Some(i), Some(d)) => format!("{i}#disc:{d}"),
                            (Some(i), None) => i.to_owned(),
                            (None, Some(d)) => format!("disc:{d}"),
                            (None, None) => "unknown".into(),
                        }
                    };
                    let detail = reason.as_deref().unwrap_or("cli-taint-clear");
                    let _ = cli::record_defense_audit(
                        &g,
                        "taint_clear",
                        &target,
                        "attempt",
                        Some(detail),
                    );
                    let res = cli::admin_taint_clear_full(
                        &admin.admin_url,
                        admin.token_file.as_deref(),
                        admin.ca_file.as_deref(),
                        ip.as_deref(),
                        disc_val,
                        route_hash,
                        all,
                        reason.as_deref(),
                    );
                    match &res {
                        Ok(_) => {
                            let _ = cli::record_defense_audit(
                                &g,
                                "taint_clear",
                                &target,
                                "committed",
                                Some(detail),
                            );
                        }
                        Err(err) => {
                            let err_msg = err.to_string();
                            let _ = cli::record_defense_audit(
                                &g,
                                "taint_clear",
                                &target,
                                "error",
                                Some(&err_msg),
                            );
                        }
                    }
                    res?
                }
            };
            return out(&v);
        }
        DefenseCommand::Events {
            admin,
            limit,
            route,
            action,
            ip,
        } => {
            return out(&cli::admin_defense_events(
                &admin.admin_url,
                admin.token_file.as_deref(),
                admin.ca_file.as_deref(),
                limit,
                route.as_deref(),
                action.as_deref(),
                ip.as_deref(),
            )?);
        }
        DefenseCommand::Wait {
            k8s_namespace: ns,
            policy: nm,
            expected_sha256: sha,
            replicas: r,
            timeout_seconds: ts,
            controller_name,
        } => {
            if let Some(cn) = controller_name.as_deref() {
                crate::gateway::validate_controller_name(cn)?;
            }
            return out(&cli::wait_k8s_for_controller(
                &ns,
                &nm,
                &sha,
                r,
                ts,
                controller_name
                    .as_deref()
                    .unwrap_or(crate::gateway::CONTROLLER),
            )?);
        }
        DefenseCommand::Rollback {
            t,
            to_sha256: sha,
            emergency_observe: eo,
        } => {
            let g = WriteGuard::cli_default(true, t.history_dir.clone())
                .with_history_cipher(history_cipher.clone())
                .with_audit_sink(audit_sink.clone())
                .with_field_manager(t.field_manager.clone());
            let sha = sha.as_deref();
            let res = if let Some(dest) = t.target_file {
                let hd = t.history_dir.context("--history-dir required")?;
                cli::rollback_file(&dest, &hd, sha, &g, t.reload_pid)?
            } else if let Some(ns) = t.k8s_namespace {
                let nm = t.policy.context("--policy required")?;
                cli::rollback_k8s(&ns, &nm, sha, eo, &t.reason, &g)?
            } else {
                anyhow::bail!(
                    "provide --target-file + --history-dir or --k8s-namespace + --policy"
                );
            };
            return out(&res);
        }
        DefenseCommand::SetMode { t, mode } => (
            t,
            PatchOp::SetMode {
                mode: DefenseMode::parse(&mode)?,
            },
        ),
        DefenseCommand::AddRule {
            t,
            id,
            targets,
            pattern,
            score,
            severity,
            case_insensitive,
            action,
            mode,
            sample_percent,
            expires_at,
        } => {
            let targets = targets
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            let mode = mode.as_deref().map(DefenseMode::parse).transpose()?;
            (
                t,
                PatchOp::UpsertRule {
                    rule: CustomRuleSpec {
                        id,
                        targets,
                        pattern,
                        score,
                        severity: parse_enum(&severity, "severity")?,
                        case_insensitive,
                        action,
                        mode,
                        sample_percent,
                        expires_at,
                    },
                },
            )
        }
        DefenseCommand::RemoveRule { t, id } => (t, PatchOp::RemoveRule { id }),
        DefenseCommand::AddExclusion {
            t,
            path_prefix,
            target,
            rulesets,
            rule_ids,
            skip_body,
            expires_at,
        } => (
            t,
            PatchOp::AddExclusion {
                exclusion: ExclusionSpec {
                    path_prefix,
                    target,
                    rulesets,
                    rule_ids,
                    skip_body,
                    expires_at,
                },
            },
        ),
        DefenseCommand::RemoveExclusion {
            t,
            path_prefix,
            target,
        } => (
            t,
            PatchOp::RemoveExclusion {
                path_prefix,
                target,
                rule_ids: None,
                rulesets: None,
            },
        ),
        DefenseCommand::AddDecoy {
            t,
            name,
            paths,
            args,
            cookies,
            action,
            taint_points,
            status,
            body,
        } => {
            let decoy = DecoySpec {
                name,
                match_paths: paths,
                match_args: args,
                match_cookies: cookies,
                action: parse_enum(&action, "decoy action")?,
                taint_points,
                status,
                body,
                ..Default::default()
            };
            (t, PatchOp::UpsertDecoy { decoy })
        }
        DefenseCommand::RemoveDecoy { t, name } => (t, PatchOp::RemoveDecoy { name }),
        DefenseCommand::SetTaint {
            t,
            enabled,
            scope,
            inherit_gateway_taint,
            ttl,
            trap_score,
            ban_score,
            xdp_ban_enabled,
            xdp_ban_ttl,
        } => {
            let scope = scope
                .as_deref()
                .map(|s| parse_enum(s, "taint scope"))
                .transpose()?;
            (
                t,
                PatchOp::SetTaint {
                    enabled,
                    scope,
                    inherit_gateway_taint,
                    key_mode: None,
                    key_header: None,
                    key_cookie: None,
                    ttl,
                    trap_score,
                    ban_score,
                    multi_class_trap_threshold: None,
                    no_xdp_ban_cidrs: None,
                    xdp_ban_enabled,
                    xdp_ban_ttl,
                    response_feedback: None,
                },
            )
        }
        DefenseCommand::SetThresholds {
            t,
            forensic,
            honeypot,
            block,
        } => (
            t,
            PatchOp::SetThresholds {
                forensic_mirror: forensic,
                honeypot,
                block,
            },
        ),
    };
    let g = WriteGuard::cli_default(t.allow_downgrade, t.history_dir)
        .with_history_cipher(history_cipher.clone())
        .with_audit_sink(audit_sink.clone())
        .with_field_manager(t.field_manager.clone());
    let (ops, exp) = ([op], t.expected_sha256.as_deref());
    let res = if let Some(p) = t.target_file {
        cli::patch_file(
            &p,
            &ops,
            &g,
            exp,
            t.dry_run,
            t.allow_downgrade,
            t.reload_pid,
        )?
    } else if let Some(ns) = t.k8s_namespace {
        cli::patch_k8s(
            &ns,
            &t.policy.context("--policy required with --k8s-namespace")?,
            &ops,
            &g,
            exp,
            &t.reason,
            t.dry_run,
            t.allow_downgrade,
        )?
    } else {
        anyhow::bail!("provide --target-file or --k8s-namespace + --policy");
    };
    out(&res)
}

#[cfg(feature = "kubernetes")]
fn validate_gateway_identity(
    namespace: &str,
    name: &str,
    publish_namespace: &str,
    publish_service: &str,
    watch_namespaces: &[String],
) -> Result<()> {
    anyhow::ensure!(
        [namespace, publish_namespace, publish_service]
            .into_iter()
            .chain(watch_namespaces.iter().map(String::as_str))
            .all(crate::tenancy::namespace_name)
            && crate::tenancy::dns_subdomain_name(name),
        "invalid Kubernetes name or namespace"
    );
    Ok(())
}

#[cfg(feature = "kubernetes")]
enum ExtraPortKind {
    Http,
    Https,
    TlsPassthrough,
    Tcp,
}

#[cfg(feature = "kubernetes")]
fn parse_gateway_extra_port(
    raw: &str,
    http_listen: SocketAddr,
    https_listen: SocketAddr,
) -> Result<(ExtraPortKind, u16, SocketAddr)> {
    let raw = raw.trim();
    let (lhs, rhs) = match raw.split_once('=') {
        Some((l, r)) => (l.trim(), Some(r.trim())),
        None => (raw, None),
    };
    let (proto, port_str) = lhs
        .split_once(':')
        .context("gateway extra port must be http|https|tls|tcp:<port>[=<addr_or_port>]")?;
    let kind = match proto.to_ascii_lowercase().as_str() {
        "http" => ExtraPortKind::Http,
        "https" => ExtraPortKind::Https,
        "tls" => ExtraPortKind::TlsPassthrough,
        "tcp" => ExtraPortKind::Tcp,
        other => anyhow::bail!(
            "unsupported gateway extra port protocol {other:?}; expected http, https, tls, or tcp"
        ),
    };
    let ext_port: u16 = port_str
        .parse()
        .with_context(|| format!("invalid external port {port_str:?}"))?;
    anyhow::ensure!(ext_port > 0, "gateway extra external port must be nonzero");
    let default_ip = match kind {
        ExtraPortKind::Https | ExtraPortKind::TlsPassthrough => https_listen.ip(),
        ExtraPortKind::Http | ExtraPortKind::Tcp => http_listen.ip(),
    };
    let bind_addr = match rhs {
        None => SocketAddr::new(default_ip, ext_port),
        Some(spec) => {
            if let Ok(bind_port) = spec.parse::<u16>() {
                anyhow::ensure!(bind_port > 0, "gateway extra bind port must be nonzero");
                SocketAddr::new(default_ip, bind_port)
            } else {
                let addr: SocketAddr = spec
                    .parse()
                    .with_context(|| format!("invalid gateway extra listen address {spec:?}"))?;
                anyhow::ensure!(addr.port() > 0, "gateway extra listen port must be nonzero");
                addr
            }
        }
    };
    Ok((kind, ext_port, bind_addr))
}

type GatewayPortMap = std::collections::BTreeMap<(bool, u16), SocketAddr>;
type GatewayL4PortMap = std::collections::BTreeMap<(crate::proxy::l4::L4Mode, u16), SocketAddr>;

#[cfg(feature = "kubernetes")]
fn build_gateway_listeners(
    common: &ControllerArgs,
    http_port: u16,
    https_port: u16,
    extra_ports: &[String],
) -> Result<(Vec<Listener>, GatewayPortMap, GatewayL4PortMap)> {
    anyhow::ensure!(
        http_port > 0
            && https_port > 0
            && http_port != https_port
            && common.http_listen != common.https_listen,
        "HTTP and HTTPS need distinct nonzero ports and addresses"
    );
    let mut listeners = common.listeners(true);
    let mut gateway_ports = std::collections::BTreeMap::new();
    let mut l4_ports = std::collections::BTreeMap::new();
    let mut used_external_ports = std::collections::BTreeSet::from([http_port, https_port]);
    let mut used_bind_addrs =
        std::collections::BTreeSet::from([common.http_listen, common.https_listen]);
    if !extra_ports.is_empty() {
        gateway_ports.insert((false, http_port), common.http_listen);
        gateway_ports.insert((true, https_port), common.https_listen);
    }
    for entry in extra_ports {
        let (kind, ext_port, bind_addr) =
            parse_gateway_extra_port(entry, common.http_listen, common.https_listen)?;
        anyhow::ensure!(
            used_external_ports.insert(ext_port),
            "duplicate Gateway external port {ext_port}"
        );
        anyhow::ensure!(
            used_bind_addrs.insert(bind_addr),
            "duplicate Gateway listen address {bind_addr}"
        );
        match kind {
            ExtraPortKind::Http | ExtraPortKind::Https => {
                let tls = matches!(kind, ExtraPortKind::Https);
                gateway_ports.insert((tls, ext_port), bind_addr);
                listeners.push(Listener {
                    address: bind_addr,
                    tls,
                    http2: true,
                    proxy_protocol: common.forwarding.proxy_protocol,
                    proxy_trusted: common.forwarding.trusted_proxy.clone(),
                    tls_policy: Default::default(),
                });
            }
            ExtraPortKind::TlsPassthrough => {
                l4_ports.insert(
                    (crate::proxy::l4::L4Mode::TlsPassthrough, ext_port),
                    bind_addr,
                );
            }
            ExtraPortKind::Tcp => {
                l4_ports.insert((crate::proxy::l4::L4Mode::Tcp, ext_port), bind_addr);
            }
        }
    }
    Ok((listeners, gateway_ports, l4_ports))
}

pub fn run_drain_wait(file: Option<&std::path::Path>, sleep_secs: u64) -> Result<()> {
    if let Some(path) = file {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create drain directory {}", parent.display()))?;
        }
        std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(path)
            .with_context(|| format!("touch drain file {}", path.display()))?;
    }
    if sleep_secs > 0 {
        std::thread::sleep(std::time::Duration::from_secs(sleep_secs.min(3600)));
    }
    Ok(())
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;

    #[test]
    fn gateway_cli_supports_ipv6_listen_dotted_gateway_names_and_extra_ports() {
        let cli = Cli::try_parse_from([
            "rgnix",
            "gateway",
            "--gateway=edge/api.prod.gateway",
            "--publish-service=edge/rgnix",
            "--http-listen=[::]:8080",
            "--https-listen=[::]:8443",
            "--admin=[::]:9090",
            "--admission-listen=[::]:9443",
            "--gateway-extra-ports=http:8080=8081,https:8443=[::]:8444",
            "--gateway-extra-ports=http:9080",
        ])
        .expect("IPv6 and multi-port Gateway CLI flags must parse cleanly");
        let Command::Gateway {
            gateway,
            http_port,
            https_port,
            extra_ports,
            common,
            ..
        } = cli.command
        else {
            panic!("expected gateway command");
        };
        assert_eq!(common.http_listen, "[::]:8080".parse().unwrap());
        assert_eq!(common.https_listen, "[::]:8443".parse().unwrap());
        assert_eq!(common.admin, "[::]:9090".parse().unwrap());
        assert_eq!(
            common.diagnostics.admission_listen,
            Some("[::]:9443".parse().unwrap())
        );

        let (ns, name) = gateway.split_once('/').unwrap();
        assert!(validate_gateway_identity(ns, name, "edge", "rgnix", &["app".into()]).is_ok());
        assert!(
            validate_gateway_identity("bad.ns", "edge", "edge", "rgnix", &[]).is_err(),
            "namespaces must remain strict DNS labels"
        );

        let (listeners, map, l4_map) =
            build_gateway_listeners(&common, http_port, https_port, &extra_ports).unwrap();
        assert_eq!(listeners.len(), 5);
        assert!(l4_map.is_empty());
        assert_eq!(map.get(&(false, 80)), Some(&"[::]:8080".parse().unwrap()));
        assert_eq!(map.get(&(true, 443)), Some(&"[::]:8443".parse().unwrap()));
        assert_eq!(map.get(&(false, 8080)), Some(&"[::]:8081".parse().unwrap()));
        assert_eq!(map.get(&(true, 8443)), Some(&"[::]:8444".parse().unwrap()));
        assert_eq!(map.get(&(false, 9080)), Some(&"[::]:9080".parse().unwrap()));

        // Verify L4 tls/tcp extra-port bindings.
        let (_, _, l4_ports) = build_gateway_listeners(
            &common,
            80,
            443,
            &["tls:9443=19443".into(), "tcp:5432=15432".into()],
        )
        .unwrap();
        assert_eq!(
            l4_ports.get(&(crate::proxy::l4::L4Mode::TlsPassthrough, 9443)),
            Some(&"[::]:19443".parse().unwrap())
        );
        assert_eq!(
            l4_ports.get(&(crate::proxy::l4::L4Mode::Tcp, 5432)),
            Some(&"[::]:15432".parse().unwrap())
        );

        // Colliding external port or bind address must be rejected.
        assert!(build_gateway_listeners(&common, 80, 443, &["http:80=8081".into()]).is_err());
        assert!(build_gateway_listeners(&common, 80, 443, &["http:8080=8080".into()]).is_err());
    }

    #[test]
    fn mcp_cli_parses_pinned_admin_and_read_root_flags() {
        let cli = Cli::try_parse_from([
            "rgnix",
            "mcp",
            "--admin-url=https://127.0.0.1:9090",
            "--admin-token-file=/etc/rgnix/admin.token",
            "--admin-ca-file=/etc/rgnix/admin-ca.pem",
            "--read-root=/etc/rgnix/policies",
        ])
        .expect("MCP server pinning flags must parse cleanly");
        let Command::Mcp {
            admin_url,
            admin_token_file,
            admin_ca_file,
            read_root,
            enable_defense_write,
            ..
        } = cli.command
        else {
            panic!("expected mcp command");
        };
        assert!(!enable_defense_write);
        assert_eq!(admin_url.as_deref(), Some("https://127.0.0.1:9090"));
        assert_eq!(
            admin_token_file,
            Some(PathBuf::from("/etc/rgnix/admin.token"))
        );
        assert_eq!(
            admin_ca_file,
            Some(PathBuf::from("/etc/rgnix/admin-ca.pem"))
        );
        assert_eq!(read_root, Some(PathBuf::from("/etc/rgnix/policies")));
    }

    #[test]
    fn drain_wait_cli_and_marker_touch_work_without_shell() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("nested/drain");
        run_drain_wait(Some(&marker), 0).unwrap();
        assert!(marker.exists(), "drain-wait must create drain marker file");
        let cli = Cli::try_parse_from([
            "rgnix",
            "drain-wait",
            "--file",
            marker.to_str().unwrap(),
            "--sleep",
            "0",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::DrainWait {
                file: Some(_),
                sleep: 0
            }
        ));
    }

    #[test]
    fn cli_parses_custom_controller_name_and_operator_field_manager() {
        let op = Cli::try_parse_from([
            "rgnix",
            "operator",
            "--controller-name=acme.io/gateway-controller",
            "--field-manager=acme-operator",
        ])
        .unwrap();
        assert!(matches!(
            op.command,
            Command::Operator {
                controller_name: Some(ref cn),
                field_manager: Some(ref fm),
                ..
            } if cn == "acme.io/gateway-controller" && fm == "acme-operator"
        ));

        let gw = Cli::try_parse_from([
            "rgnix",
            "gateway",
            "--gateway=edge/main",
            "--publish-service=edge/gw",
            "--controller-name=acme.io/gateway-controller",
        ])
        .unwrap();
        assert!(matches!(
            gw.command,
            Command::Gateway {
                controller_name: Some(ref cn),
                ..
            } if cn == "acme.io/gateway-controller"
        ));

        let ing = Cli::try_parse_from([
            "rgnix",
            "ingress",
            "--publish-service=edge/ing",
            "--controller-name=acme.io/ingress-controller",
        ])
        .unwrap();
        assert!(matches!(
            ing.command,
            Command::Ingress {
                controller_name: Some(ref cn),
                ..
            } if cn == "acme.io/ingress-controller"
        ));
    }
}

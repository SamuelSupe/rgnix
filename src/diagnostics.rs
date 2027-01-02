pub mod auth;
mod outbound;
pub mod preflight;
mod simulation;
pub mod ui;
use crate::runtime::http::{Handler, Session as ServerSession};
use crate::{
    model::RuntimeSnapshot,
    runtime::Shared,
    script::{Decision, RequestData},
};
use anyhow::{Result, ensure};
use async_trait::async_trait;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
pub use simulation::{Simulation, simulate};
use std::{collections::BTreeMap, net::SocketAddr, path::PathBuf, sync::Arc};

#[derive(Clone, Default, clap::Args)]
#[group(id = "diagnostics")]
pub struct Options {
    /// Enables protected /v1 diagnostics and rollback endpoints. File contains a bearer token.
    #[arg(long, env = "RGNIX_ADMIN_TOKEN_FILE")]
    pub admin_token_file: Option<PathBuf>,
    /// Read-only token for diagnostics and offline simulations.
    #[arg(long, env = "RGNIX_ADMIN_READ_TOKEN_FILE")]
    pub admin_read_token_file: Option<PathBuf>,
    /// Named identities with roles and namespace scopes; JSON, automatically reloaded.
    #[arg(long)]
    pub admin_users_file: Option<PathBuf>,
    /// Maximum seconds to retain stale admin credentials when credential files fail to reload (0 = retain last-known-good indefinitely).
    #[arg(long, env = "RGNIX_ADMIN_AUTH_MAX_STALE_SECONDS", default_value_t = 0)]
    pub admin_auth_max_stale_seconds: u64,
    /// JSON audit output; defaults to stderr when diagnostics are enabled.
    #[arg(long)]
    pub admin_audit_file: Option<PathBuf>,
    /// Optional TLS certificate for the management/admin listener (reloaded atomically).
    #[arg(long)]
    pub admin_tls_cert: Option<PathBuf>,
    /// Optional TLS private key for the management/admin listener.
    #[arg(long)]
    pub admin_tls_key: Option<PathBuf>,
    /// Private persistent configuration history, standalone mode only.
    #[arg(long)]
    pub history_dir: Option<PathBuf>,
    /// Previous configuration source path to verifiably migrate a legacy --history-dir journal.
    #[arg(long)]
    pub history_migrate_from: Option<PathBuf>,
    /// Standalone history secret storage mode: `inline` (default) or `reference` (retain live disk paths, never archive private keys).
    #[arg(long, value_enum, env = "RGNIX_HISTORY_SECRET_MODE", default_value_t = crate::config::bundle::SecretMode::Inline)]
    pub history_secret_mode: crate::config::bundle::SecretMode,
    /// Optional externally-managed 32-byte key or JSON keyring file enabling AES-256-GCM encryption at rest for --history-dir.
    #[arg(long, env = "RGNIX_HISTORY_KEY_FILE")]
    pub history_key_file: Option<PathBuf>,
    /// Optional cap on how many recent standalone history revisions may retain inline secret assets (older revisions are purged to disk references).
    #[arg(long, env = "RGNIX_HISTORY_MAX_SECRET_REVISIONS")]
    pub history_max_secret_revisions: Option<usize>,
    /// TLS AdmissionReview listener; requires certificate and key in Ingress/Gateway mode.
    #[arg(long, env = "RGNIX_ADMISSION_LISTEN")]
    pub admission_listen: Option<SocketAddr>,
    #[arg(long)]
    pub admission_tls_cert: Option<PathBuf>,
    #[arg(long)]
    pub admission_tls_key: Option<PathBuf>,
    /// Optional PEM CA bundle requiring client certificate (mTLS) authentication on the admission listener.
    #[arg(long)]
    pub admission_client_ca: Option<PathBuf>,
    /// Kubernetes service-account identity permitted to update controller rollout metadata.
    #[arg(long)]
    pub admission_controller_user: Option<String>,
    /// Disable the embedded lightweight Web Console at /ui on the admin listener.
    #[arg(long, env = "RGNIX_DISABLE_ADMIN_UI", default_value_t = false)]
    pub disable_admin_ui: bool,
}
impl Options {
    pub fn token_hash(path: &Option<PathBuf>) -> Result<Option<[u8; 32]>> {
        path.as_ref()
            .map(|path| {
                let value = String::from_utf8(crate::controls::read_bounded(path, 4098)?)?;
                let token = value.trim();
                ensure!(
                    (32..=4096).contains(&token.len())
                        && token.bytes().all(|b| b.is_ascii_graphic()),
                    "admin token must be 32..4096 printable bytes"
                );
                Ok(Sha256::digest(token.as_bytes()).into())
            })
            .transpose()
    }
}
/// Authenticated request passed to an [`AdminExtension`] handler.
#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct AdminRequest<'a> {
    pub method: &'a http::Method,
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub headers: &'a http::HeaderMap,
    pub body: &'a [u8],
    pub identity: &'a auth::AuthIdentity,
}

/// Response returned by an [`AdminExtension`] handler.
#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct AdminResponse {
    pub status: u16,
    pub body: Vec<u8>,
    pub content_type: String,
}

impl AdminResponse {
    pub fn json(status: u16, value: &Value) -> Self {
        Self {
            status,
            body: serde_json::to_vec(value).unwrap_or_default(),
            content_type: "application/json".into(),
        }
    }

    pub fn text(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            body: body.into().into_bytes(),
            content_type: "text/plain; charset=utf-8".into(),
        }
    }
}

/// Pluggable extension mounted behind the authenticated, audited Admin API listener.
///
/// Built-in probe/UI/metrics routes (`/healthz`, `/readyz`, `/metrics`, `/ui`) and all built-in
/// `/v1/*` routes always take precedence over extensions.
#[async_trait]
pub trait AdminExtension: Send + Sync {
    /// Returns `true` when this extension handles the given authenticated path (under `/v1/*` or any non-built-in prefix).
    fn handles_path(&self, path: &str) -> bool;

    /// Optional custom audit operation name for `path` (defaults to `path`).
    fn audit_operation(&self, _method: &http::Method, path: &str) -> String {
        path.to_owned()
    }

    async fn handle(&self, req: &AdminRequest<'_>, shared: &Arc<Shared>) -> AdminResponse;

    /// Optional replacement HTML for `/ui` (served with the same hash-pinned CSP headers).
    fn custom_ui_html(&self) -> Option<&str> {
        None
    }
}

pub struct Admin {
    pub shared: Arc<Shared>,
    pub audit: Arc<crate::audit::Audit>,
    pub extension: Option<Arc<dyn AdminExtension>>,
}
fn is_builtin_public_path(path: &str) -> bool {
    matches!(
        path,
        "/healthz" | "/readyz" | "/readyz/synced" | "/metrics" | "/ui" | "/ui/"
    )
}

fn is_builtin_admin_path(path: &str) -> bool {
    path.starts_with("/v1/rollback/")
        || matches!(
            path,
            "/v1/config"
                | "/v1/topology"
                | "/v1/diagnostics"
                | "/v1/fleet"
                | "/v1/routes"
                | "/v1/backends"
                | "/v1/history"
                | "/v1/explain"
                | "/v1/simulate"
                | "/v1/rollouts"
                | "/v1/validate"
                | "/v1/validate-ingress"
                | "/v1/validate-gateway"
                | "/v1/defense/taint"
                | "/v1/defense/events"
        )
}
#[async_trait]
impl Handler for Admin {
    async fn response(&self, session: &mut ServerSession) -> http::Response<Vec<u8>> {
        let path = session.req_header().uri.path();
        if self.shared.admin_ui
            && session.req_header().method == http::Method::GET
            && matches!(path, "/ui" | "/ui/")
        {
            return match self.extension.as_deref().and_then(|e| e.custom_ui_html()) {
                Some(html) => ui::ui_response_for_html(html),
                None => ui::ui_response(),
            };
        }
        let custom_non_v1_ext = !path.starts_with("/v1/")
            && !is_builtin_public_path(path)
            && self
                .extension
                .as_deref()
                .is_some_and(|ext| ext.handles_path(path));
        let (status, body, content_type) = if !path.starts_with("/v1/") && !custom_non_v1_ext {
            let (st, body, ct) = self.shared.telemetry.render(path);
            (st, body, ct.to_owned())
        } else {
            let auth_outcome = if self.shared.controls.has_blocking_verifier() {
                let controls = self.shared.controls.clone();
                let headers = session.req_header().headers.clone();
                match tokio::task::spawn_blocking(move || controls.authenticate(&headers)).await {
                    Ok(outcome) => outcome,
                    Err(e) => {
                        log::error!("admin verifier task failed: {e}");
                        crate::controls::AuthOutcome::Denied("verifier task failed".into())
                    }
                }
            } else {
                self.shared
                    .controls
                    .authenticate(&session.req_header().headers)
            };
            let auth_identity = auth_outcome.identity().cloned();
            let auth_detail = match &auth_outcome {
                crate::controls::AuthOutcome::Denied(reason) => Some(reason.clone()),
                _ => None,
            };
            let actor = match &auth_outcome {
                crate::controls::AuthOutcome::Authenticated(id) => id.principal.name.as_str(),
                crate::controls::AuthOutcome::Denied(_) => "auth_denied",
                crate::controls::AuthOutcome::Disabled => "auth_disabled",
                crate::controls::AuthOutcome::StaleUnavailable => "auth_stale",
                crate::controls::AuthOutcome::Unauthorized => "unauthenticated",
            };
            let operation = if path.starts_with("/v1/rollback/") {
                "rollback"
            } else {
                "diagnostics"
            };
            let handled_by_ext = !is_builtin_admin_path(path)
                && self
                    .extension
                    .as_deref()
                    .is_some_and(|ext| ext.handles_path(path));
            let audit_operation = if operation == "rollback" {
                format!(
                    "rollback/{}",
                    path.strip_prefix("/v1/rollback/")
                        .and_then(|v| v.parse::<u64>().ok())
                        .map_or_else(|| "invalid".into(), |v| v.to_string())
                )
            } else if handled_by_ext {
                self.extension
                    .as_deref()
                    .map(|ext| ext.audit_operation(&session.req_header().method, path))
                    .unwrap_or_else(|| "unknown".into())
            } else {
                match path {
                    "/v1/config"
                    | "/v1/topology"
                    | "/v1/diagnostics"
                    | "/v1/fleet"
                    | "/v1/routes"
                    | "/v1/backends"
                    | "/v1/history"
                    | "/v1/explain"
                    | "/v1/simulate"
                    | "/v1/rollouts"
                    | "/v1/validate"
                    | "/v1/validate-ingress"
                    | "/v1/validate-gateway" => path,
                    "/v1/defense/taint" if session.req_header().method == http::Method::DELETE => {
                        "defense/taint/clear"
                    }
                    "/v1/defense/taint" | "/v1/defense/events" => path,
                    _ => "unknown",
                }
                .to_string()
            };
            let version = self.shared.snapshot.load().version;
            let (st, body, ct) = match auth_outcome {
                crate::controls::AuthOutcome::Unauthorized => (
                    401,
                    serde_json::to_vec(&json!({"error":"diagnostics authentication required"}))
                        .unwrap_or_default(),
                    "application/json".to_owned(),
                ),
                crate::controls::AuthOutcome::Denied(_) => (
                    401,
                    serde_json::to_vec(&json!({"error":"authentication rejected"}))
                        .unwrap_or_default(),
                    "application/json".to_owned(),
                ),
                crate::controls::AuthOutcome::Disabled => (
                    503,
                    serde_json::to_vec(
                        &json!({"error":"management authentication is administratively disabled"}),
                    )
                    .unwrap_or_default(),
                    "application/json".to_owned(),
                ),
                crate::controls::AuthOutcome::StaleUnavailable => (
                    503,
                    serde_json::to_vec(
                        &json!({"error":"management authentication unavailable: credential state is stale"}),
                    )
                    .unwrap_or_default(),
                    "application/json".to_owned(),
                ),
                crate::controls::AuthOutcome::Authenticated(ref id)
                    if operation == "rollback"
                        && !(id.principal.writer() && id.principal.global()) =>
                {
                    (
                        403,
                        serde_json::to_vec(&json!({"error":"rollback requires a global writer"}))
                            .unwrap_or_default(),
                        "application/json".to_owned(),
                    )
                }
                crate::controls::AuthOutcome::Authenticated(ref id)
                    if self
                        .record_audit_event(
                            actor,
                            &audit_operation,
                            version,
                            "attempt",
                            true,
                            Some(id.clone()),
                            None,
                        )
                        .await
                        .is_err() =>
                {
                    (
                        503,
                        serde_json::to_vec(&json!({"error":"audit output unavailable"}))
                            .unwrap_or_default(),
                        "application/json".to_owned(),
                    )
                }
                crate::controls::AuthOutcome::Authenticated(ref id)
                    if path == "/v1/topology"
                        && session.req_header().method == http::Method::GET =>
                {
                    let p = &id.principal;
                    let current = self.shared.snapshot.load_full();
                    let scoped;
                    let snapshot: &RuntimeSnapshot = if p.global() {
                        &current
                    } else {
                        scoped = p.view(&current);
                        &scoped
                    };
                    let (code, bytes) = topology_query_bytes(
                        &self.shared,
                        snapshot,
                        p,
                        session.req_header().uri.query(),
                    );
                    (code, bytes, "application/json".to_owned())
                }
                crate::controls::AuthOutcome::Authenticated(ref id) if handled_by_ext => {
                    let ext = self.extension.clone().unwrap();
                    match read_bounded_body(session).await {
                        Ok(req_body) => {
                            let head = session.req_header();
                            let ext_req = AdminRequest {
                                method: &head.method,
                                path: head.uri.path(),
                                query: head.uri.query(),
                                headers: &head.headers,
                                body: &req_body,
                                identity: id,
                            };
                            let resp = ext.handle(&ext_req, &self.shared).await;
                            (resp.status, resp.body, resp.content_type)
                        }
                        Err((code, val)) => (
                            code,
                            serde_json::to_vec(&val).unwrap_or_default(),
                            "application/json".to_owned(),
                        ),
                    }
                }
                crate::controls::AuthOutcome::Authenticated(ref id) => {
                    let (code, val) = self.handle(session, id).await;
                    (
                        code,
                        serde_json::to_vec(&val).unwrap_or_default(),
                        "application/json".to_owned(),
                    )
                }
            };
            let durable_result =
                matches!(auth_outcome, crate::controls::AuthOutcome::Authenticated(_));
            if let Err(e) = self
                .record_audit_event(
                    actor,
                    &audit_operation,
                    self.shared.snapshot.load().version,
                    &st.to_string(),
                    durable_result,
                    auth_identity,
                    auth_detail,
                )
                .await
            {
                log::error!("admin audit: {e}");
            }
            let max_resp = admin_max_response_bytes();
            if body.len() > max_resp {
                (
                    413,
                    format!("{{\"error\":\"diagnostic response exceeds {max_resp} bytes\"}}")
                        .into_bytes(),
                    "application/json".to_owned(),
                )
            } else {
                (st, body, ct)
            }
        };
        http::Response::builder()
            .status(status)
            .header("Content-Type", content_type.as_str())
            .header("Cache-Control", "no-store")
            .body(body)
            .unwrap()
    }
}
impl Admin {
    #[allow(clippy::too_many_arguments)]
    async fn record_audit_event(
        &self,
        actor: &str,
        operation: &str,
        version: u64,
        result: &str,
        sync: bool,
        identity: Option<auth::AuthIdentity>,
        detail: Option<String>,
    ) -> Result<()> {
        let audit = self.audit.clone();
        let actor = actor.to_owned();
        let operation = operation.to_owned();
        let result = result.to_owned();
        tokio::task::spawn_blocking(move || {
            let record = crate::audit::AuditRecord::new(&actor, &operation, version, &result, sync)
                .with_identity(identity.as_ref())
                .with_detail(detail.as_deref());
            audit.record_event(&record)
        })
        .await
        .map_err(|e| anyhow::anyhow!("audit task join error: {e}"))?
    }
    async fn handle(
        &self,
        session: &mut ServerSession,
        identity: &auth::AuthIdentity,
    ) -> (u16, Value) {
        let principal = &identity.principal;
        if matches!(
            session.req_header().uri.path(),
            "/v1/validate" | "/v1/validate-ingress" | "/v1/validate-gateway"
        ) {
            return self.validate(session, principal).await;
        }
        if session.req_header().uri.path() == "/v1/rollouts" {
            #[cfg(not(feature = "kubernetes"))]
            return (
                501,
                json!({"error":"Kubernetes rollouts require building with --features kubernetes"}),
            );
            #[cfg(feature = "kubernetes")]
            {
                if !principal.writer() {
                    return (403, json!({"error":"rollout operations require a writer"}));
                }
                let command: crate::ingress::release::Command = match read_json(session).await {
                    Ok(value) => value,
                    Err(result) => return result,
                };
                let Some((namespace, _)) = command.owner.split_once('/') else {
                    return (400, json!({"error":"owner requires namespace/name"}));
                };
                if !principal.allows(namespace) {
                    return (403, json!({"error":"rollout outside identity scope"}));
                }
                let operation = format!(
                    "rollout/{}/{}/{:?}",
                    command.owner, command.revision, command.operation
                );
                if self
                    .record_audit_event(
                        &principal.name,
                        &operation,
                        self.shared.snapshot.load().version,
                        "attempt",
                        true,
                        Some(identity.clone()),
                        None,
                    )
                    .await
                    .is_err()
                {
                    return (503, json!({"error":"audit output unavailable"}));
                }
                return match crate::ingress::release::command(&self.shared, command).await {
                    Ok(()) => (
                        200,
                        json!({"accepted":true,"publication":"Kubernetes watch"}),
                    ),
                    Err(e) => (409, json!({"error":e.to_string()})),
                };
            }
        }
        if session.req_header().uri.path() == "/v1/simulate" {
            let Ok(_permit) = self.shared.simulations.try_acquire() else {
                return (429, json!({"error":"simulation budget exhausted"}));
            };
            let input: Simulation = match read_json(session).await {
                Ok(input) => input,
                Err(response) => return response,
            };
            let snapshot = self.shared.snapshot.load_full();
            if !principal.global() {
                let selected = input
                    .listener
                    .or_else(|| snapshot.listeners.first().map(|l| l.address))
                    .and_then(|listener| {
                        input
                            .routing_request()
                            .ok()
                            .and_then(|request| snapshot.route_request(listener, &request))
                    });
                if selected
                    .as_ref()
                    .is_none_or(|route| !principal.route(route))
                {
                    return (403, json!({"error":"route is outside identity scope"}));
                }
            }
            let result = tokio::task::spawn_blocking(move || {
                tokio::runtime::Handle::current().block_on(simulate(&snapshot, input, false))
            })
            .await
            .map_err(anyhow::Error::from)
            .and_then(|r| r);
            return match result {
                Ok(value) => (200, value),
                Err(e) => (400, json!({"error":e.to_string()})),
            };
        }
        let uri = &session.req_header().uri;
        let path = uri.path();
        if path == "/v1/defense/taint" {
            if !principal.global() {
                return (
                    403,
                    json!({"error":"defense taint inspection requires global scope"}),
                );
            }
            let args = query_params(uri.query());
            return match session.req_header().method {
                http::Method::GET => {
                    let limit = args
                        .get("limit")
                        .and_then(|v| v.parse::<usize>().ok())
                        .unwrap_or(100);
                    let entries = self.shared.taint.list_top(limit, std::time::Instant::now());
                    let stats = self.shared.taint.stats();
                    (
                        200,
                        json!({
                            "stats": stats,
                            "gossip_enabled": self.shared.taint_gossip.enabled,
                            "gossip_peers": self.shared.taint_gossip.peers.len(),
                            "entries": entries,
                        }),
                    )
                }
                http::Method::DELETE => {
                    if !principal.writer() {
                        return (
                            403,
                            json!({"error":"clearing taint entries requires a writer"}),
                        );
                    }
                    let clear_all = args
                        .get("all")
                        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
                    let rh = match args.get("route_hash") {
                        Some(s) => match s.parse::<u64>() {
                            Ok(v) => Some(v),
                            Err(_) => {
                                return (400, json!({"error":"invalid route_hash parameter"}));
                            }
                        },
                        None => None,
                    };
                    let disc = match args.get("disc") {
                        Some(s) => match crate::defense::cli::parse_discriminator_hash(s) {
                            Ok(v) => Some(v),
                            Err(_) => {
                                return (400, json!({"error":"invalid disc parameter"}));
                            }
                        },
                        None => None,
                    };
                    let (cleared, xdp_unban_sent, ip_str, route_hash) = if clear_all {
                        self.shared.response_feedback.clear_all();
                        (self.shared.taint.clear_all(), false, None, None)
                    } else if let Some(d) = disc {
                        let parsed_ip = match args.get("ip") {
                            Some(raw_ip) => match raw_ip.trim().parse::<std::net::IpAddr>() {
                                Ok(ip) => Some(ip),
                                Err(_) => {
                                    return (400, json!({"error":"invalid ip query parameter"}));
                                }
                            },
                            None => None,
                        };
                        self.shared
                            .response_feedback
                            .clear_discriminator(parsed_ip, d, rh);
                        let n = self.shared.taint.clear_discriminator(parsed_ip, d, rh);
                        (n, false, parsed_ip.map(|i| i.to_string()), rh)
                    } else if let Some(raw_ip) = args.get("ip") {
                        let Ok(ip) = raw_ip.trim().parse::<std::net::IpAddr>() else {
                            return (400, json!({"error":"invalid ip query parameter"}));
                        };
                        self.shared.response_feedback.clear_ip(ip, rh);
                        let n = self.shared.taint.clear_ip(ip, rh);
                        let xdp = self.shared.ban_client.unban_ip_with_v6_prefix(
                            ip,
                            crate::defense::taint::taint_ipv6_prefix(),
                        );
                        (n, xdp, Some(ip.to_string()), rh)
                    } else {
                        return (
                            400,
                            json!({"error":"specify ?ip=<addr>, ?disc=<hash>, or ?all=true"}),
                        );
                    };
                    let stats = self.shared.taint.stats();
                    for (k, v) in [
                        ("gateway", stats.gateway_entries),
                        ("route", stats.route_entries),
                    ] {
                        self.shared
                            .telemetry
                            .defense_taint_entries
                            .with_label_values(&[k])
                            .set(v as i64);
                    }
                    (
                        200,
                        json!({"cleared": cleared, "all": clear_all, "ip": ip_str, "disc": disc, "route_hash": route_hash, "xdp_unban_sent": xdp_unban_sent, "stats": stats}),
                    )
                }
                _ => (405, json!({"error":"GET or DELETE required"})),
            };
        }
        if let Some(version) = path.strip_prefix("/v1/rollback/") {
            if session.req_header().method != http::Method::POST {
                return (405, json!({"error":"rollback requires POST"}));
            }
            let result = match version.parse::<u64>() {
                Ok(version) => {
                    let shared = self.shared.clone();
                    tokio::task::spawn_blocking(move || shared.rollback(version))
                        .await
                        .map_err(anyhow::Error::from)
                        .and_then(|r| r)
                }
                Err(e) => Err(e.into()),
            };
            return match result {
                Ok(()) => (200, json!({"version":self.shared.snapshot.load().version})),
                Err(e) => (409, json!({"error":e.to_string()})),
            };
        }
        if session.req_header().method != http::Method::GET {
            return (405, json!({"error":"diagnostics require GET"}));
        }
        let current = self.shared.snapshot.load_full();
        let scoped;
        let snapshot: &RuntimeSnapshot = if principal.global() {
            &current
        } else {
            scoped = principal.view(&current);
            &scoped
        };
        let data = match path {
            "/v1/fleet" if principal.global() => {
                #[cfg(feature = "kubernetes")]
                {
                    let summary = url::form_urlencoded::parse(uri.query().unwrap_or("").as_bytes())
                        .any(|(k, v)| {
                            k == "summary" && (v == "1" || v.eq_ignore_ascii_case("true"))
                        });
                    if summary {
                        self.shared.fleet.summary()
                    } else {
                        self.shared.fleet.diagnostic()
                    }
                }
                #[cfg(not(feature = "kubernetes"))]
                {
                    json!({"enabled": false, "mode": "standalone"})
                }
            }
            "/v1/fleet" => return (403, json!({"error":"replica status requires global scope"})),
            "/v1/config" => config_payload(&self.shared, snapshot, principal),
            "/v1/topology" => match parse_topology_query(uri.query()) {
                Ok((offset, limit)) => {
                    ui::topology_payload_paged(&self.shared, snapshot, principal, offset, limit)
                }
                Err(msg) => return (400, json!({"error": msg})),
            },
            "/v1/diagnostics" => describe(snapshot),
            "/v1/routes" => routes(snapshot),
            "/v1/backends" => backends(snapshot),
            "/v1/history" if principal.global() => self.shared.history(),
            "/v1/history" => return (403, json!({"error":"history requires global scope"})),
            "/v1/defense/events" if principal.global() => {
                let args = query_params(uri.query());
                let lim = args.get("limit").and_then(|v| v.parse().ok()).unwrap_or(50);
                let evs = self.shared.forensic_ring.query(
                    lim,
                    args.get("route").map(String::as_str),
                    args.get("action").map(String::as_str),
                    args.get("ip").map(String::as_str),
                );
                json!({"count": evs.len(), "capacity": self.shared.forensic_ring.capacity(), "events": evs})
            }
            "/v1/defense/events" => {
                return (
                    403,
                    json!({"error":"defense forensic events require global scope"}),
                );
            }
            "/v1/explain" => {
                return explain_query(&current, snapshot, principal, uri.query());
            }
            _ => return (404, json!({"error":"not found"})),
        };
        (200, data)
    }
}
pub fn tls_summary(snapshot: &RuntimeSnapshot) -> Value {
    let caps = crate::tls_policy::CryptoCapabilities::detect();
    let listeners: Vec<Value> = snapshot.listeners.iter().map(|l| json!({"address": l.address, "tls": l.tls, "http2": l.http2, "tls_policy": l.tls_policy})).collect();
    let backends: BTreeMap<_, _> = snapshot
        .backends
        .iter()
        .map(|(n, b)| (n.as_str(), &b.profile.tls_policy))
        .collect();
    json!({"tls_engine": caps.tls_engine, "rustls_provider": caps.rustls_provider, "rustls_pqc_capable": caps.rustls_pqc_ready(), "pqc_groups": caps.pqc_groups(), "listeners": listeners, "backends": backends})
}

pub fn describe(snapshot: &RuntimeSnapshot) -> Value {
    json!({"version":snapshot.version,"sha256":snapshot.content_hash,"ready":snapshot.ready,"tls":tls_summary(snapshot),"listeners":snapshot.listeners,"routes":routes(snapshot),"backends":backends(snapshot),"certificates":snapshot.certificates.iter().map(|c|json!({"listener":c.listener,"name":c.name,"available":c.certificate.as_ref().is_some_and(|cert| cert.valid_time().is_ok()),"health":c.certificate.as_ref().map(|cert| cert.diagnostic(&c.name))})).collect::<Vec<_>>()})
}
fn route(route: &crate::model::Route) -> Value {
    let mut settings = serde_json::to_value(&route.settings).unwrap();
    for p in [
        "/security/external/url",
        "/security/jwt/spec/source",
        "/traffic/external_rate/endpoint",
    ] {
        if let Some(v) = settings.pointer_mut(p)
            && let Some(t) = v.as_str()
            && let Ok(mut u) = url::Url::parse(t)
        {
            let _ = (u.set_username(""), u.set_password(None));
            u.set_query(None);
            u.set_fragment(None);
            *v = Value::String(u.into());
        }
    }
    for ca_ptr in ["/traffic/external_rate/ca_pem", "/security/external/ca_pem"] {
        if let Some(v) = settings.pointer_mut(ca_ptr)
            && !v.is_null()
        {
            *v = json!("[redacted]");
        }
    }
    if let Some(v) = settings.get_mut("request_headers") {
        *v = json!(
            route
                .settings
                .request_headers
                .iter()
                .map(|(k, _)| (k, "[redacted]"))
                .collect::<Vec<_>>()
        );
    }
    if let Some(v) = settings.get_mut("response_headers") {
        *v = json!(
            route
                .settings
                .response_headers
                .iter()
                .map(|h| json!({"name":h.name,"value":"[redacted]","always":h.always}))
                .collect::<Vec<_>>()
        );
    }
    for p in [
        "/gateway/request_headers/set",
        "/gateway/request_headers/add",
        "/gateway/response_headers/set",
        "/gateway/response_headers/add",
    ] {
        if let Some(hs) = settings.pointer_mut(p).and_then(Value::as_array_mut) {
            for h in hs {
                h["value"] = json!("[redacted]");
            }
        }
    }
    let default_fuel = match route.script.as_ref().map(|s| s.abi) {
        Some(crate::script::PluginAbi::V2) => crate::script::FUEL_V2,
        _ => crate::script::FUEL,
    };
    let fuel_limit = route
        .plugin_config
        .as_ref()
        .and_then(|c| c.fuel)
        .unwrap_or(default_fuel);
    json!({"id":route.id,"match":route.matcher,"action":route.action,"settings":settings,"script":route.script.as_ref().map(|s|&s.digest),"fuel_limit":fuel_limit,"allowed_backends":route.allowed_backends,"tenant":route.tenant.as_ref().map(|t|t.diagnostic()),"traffic":route.rollout.as_ref().map(|r|r.diagnostic())})
}
fn routes(snapshot: &RuntimeSnapshot) -> Value {
    json!(snapshot.hosts.iter().map(|h|json!({"listener":h.listener,"names":h.names,"default":h.default,"source":if snapshot.gateway.is_some() {"gateway"} else if h.ingress {"ingress"} else {"file"},"routes":h.routes.iter().map(|r|route(r)).collect::<Vec<_>>()})).collect::<Vec<_>>())
}
fn backends(snapshot: &RuntimeSnapshot) -> Value {
    json!(
        snapshot
            .backends
            .iter()
            .map(|(name, b)| (name, b.diagnostic()))
            .collect::<BTreeMap<_, _>>()
    )
}
fn query_params(query: Option<&str>) -> BTreeMap<String, String> {
    url::form_urlencoded::parse(query.unwrap_or("").as_bytes())
        .into_owned()
        .collect()
}

pub(crate) fn config_payload(
    shared: &Shared,
    snapshot: &RuntimeSnapshot,
    principal: &auth::Principal,
) -> Value {
    let mut value = describe(snapshot);
    let active_controls = shared.controls.active.load();
    let has_gossip_route = snapshot.hosts.iter().flat_map(|h| &h.routes).any(|r| {
        r.settings
            .traffic
            .rate
            .as_ref()
            .is_some_and(|rl| rl.scope == crate::traffic::RateScope::Gossip)
    });
    let configured_peers = shared.taint_gossip.peers.len();
    let healthy_peers = shared.taint_gossip.peers.healthy_peer_count(
        std::time::Instant::now(),
        crate::defense::gossip::peer_liveness_ttl(),
    );
    let gossip_degraded = has_gossip_route
        && (!shared.taint_gossip.enabled || (configured_peers > 0 && healthy_peers == 0));
    value["rate_limit_scope"] = json!(if shared.taint_gossip.enabled && has_gossip_route {
        "gossip"
    } else {
        "process"
    });
    value["effective_rate_limit_mode"] = json!(if !has_gossip_route {
        "local"
    } else if gossip_degraded {
        "local_degraded"
    } else {
        "gossip"
    });
    if principal.global() {
        value["controls_sha256"] = json!(active_controls.digest);
        value["controls"] = shared.controls.diagnostic();
        let (tenancy_profile, trust_model) = match active_controls.tenant_policy.as_ref() {
            Some(p) => (
                if p.is_strict() { "strict" } else { "shared" },
                p.trust_model(),
            ),
            None => ("shared", "shared-process-trusted-teams"),
        };
        value["tenancy_profile"] = json!(tenancy_profile);
        value["trust_model"] = json!(trust_model);
        value["freshness"] = shared.telemetry.controller.freshness_diagnostic();
        value["gossip"] = json!({
            "enabled": shared.taint_gossip.enabled,
            "configured_peers": configured_peers,
            "healthy_peers": healthy_peers,
            "last_rx_timestamp_seconds": shared.taint_gossip.peers.last_rx_unix(),
            "degraded": gossip_degraded,
        });
    }
    value["principal"] =
        json!({"name":principal.name,"role":principal.role,"namespaces":principal.namespaces});
    let gates: std::collections::BTreeSet<_> = snapshot
        .hosts
        .iter()
        .flat_map(|h| &h.routes)
        .filter_map(|r| r.rollout.as_ref())
        .flat_map(|r| r.policy.metric_gates.iter().map(String::as_str))
        .collect();
    value["metric_gates"] = crate::rollout::metrics::diagnostic(shared, gates);
    value
}

pub(crate) fn parse_topology_query(
    query: Option<&str>,
) -> std::result::Result<(usize, usize), &'static str> {
    let args = query_params(query);
    let offset = match args.get("offset") {
        None => 0,
        Some(v) => v.parse::<usize>().map_err(|_| "invalid offset parameter")?,
    };
    let limit = match args.get("limit") {
        None => ui::DEFAULT_TOPOLOGY_LIMIT,
        Some(v) => v
            .parse::<usize>()
            .ok()
            .filter(|&n| n >= 1)
            .ok_or("invalid limit parameter")?,
    };
    Ok((offset, limit))
}

pub(crate) fn topology_query_bytes(
    shared: &Shared,
    snapshot: &RuntimeSnapshot,
    principal: &auth::Principal,
    query: Option<&str>,
) -> (u16, Vec<u8>) {
    match parse_topology_query(query) {
        Ok((offset, limit)) => (
            200,
            ui::topology_json_paged(shared, snapshot, principal, offset, limit),
        ),
        Err(msg) => (
            400,
            serde_json::to_vec(&json!({"error": msg})).unwrap_or_default(),
        ),
    }
}

fn explain_query(
    current: &RuntimeSnapshot,
    snapshot: &RuntimeSnapshot,
    principal: &auth::Principal,
    query: Option<&str>,
) -> (u16, Value) {
    let args = query_params(query);
    let listener = match args.get("listener") {
        Some(raw) => match raw.parse::<SocketAddr>() {
            Ok(addr) => addr,
            Err(_) => return (400, json!({"error":"invalid listener parameter"})),
        },
        None => match snapshot.listeners.first() {
            Some(l) => l.address,
            None => return (400, json!({"error":"missing listener"})),
        },
    };
    let host = args.get("host").map_or("", String::as_str);
    let path = args.get("path").map_or("/", String::as_str);
    if !principal.global()
        && crate::proxy::normalized_path(path.split('?').next().unwrap_or("/"))
            .ok()
            .and_then(|p| current.route(listener, host, &p))
            .as_ref()
            .is_none_or(|r| !principal.route(r))
    {
        return (403, json!({"error":"route is outside identity scope"}));
    }
    match explain(snapshot, listener, host, path) {
        Ok(value) => (200, value),
        Err(e) => (400, json!({"error":e.to_string()})),
    }
}

pub fn explain(
    snapshot: &RuntimeSnapshot,
    listener: SocketAddr,
    host: &str,
    path: &str,
) -> Result<Value> {
    let path = crate::proxy::normalized_path(path.split('?').next().unwrap_or("/"))?;
    let selected = snapshot.route(listener, host, &path);
    Ok(
        json!({"version":snapshot.version,"listener":listener,"host":host,"normalized_path":path,"selected":selected.as_ref().map(|r|route(r)),"result":if selected.is_some() {"matched"} else {"no route"}}),
    )
}

pub(crate) const DEFAULT_ADMIN_MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

fn admin_max_response_bytes() -> usize {
    static VAL: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *VAL.get_or_init(|| {
        crate::runtime::env_parse_clamped(
            "RGNIX_ADMIN_MAX_RESPONSE_BYTES",
            DEFAULT_ADMIN_MAX_RESPONSE_BYTES,
            256 * 1024,
            128 * 1024 * 1024,
        )
    })
}

fn admin_max_request_bytes(path: &str) -> usize {
    if path.starts_with("/v1/validate")
        || path.starts_with("/validate")
        || path.contains("admission")
    {
        static VAL: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
        *VAL.get_or_init(|| {
            crate::runtime::env_parse_clamped(
                "RGNIX_ADMISSION_MAX_BODY_BYTES",
                4 * 1024 * 1024usize,
                256 * 1024,
                32 * 1024 * 1024,
            )
        })
    } else {
        static VAL: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
        *VAL.get_or_init(|| {
            crate::runtime::env_parse_clamped(
                "RGNIX_ADMIN_MAX_REQUEST_BYTES",
                1024 * 1024usize,
                64 * 1024,
                32 * 1024 * 1024,
            )
        })
    }
}

fn admin_body_read_timeout() -> std::time::Duration {
    static VAL: std::sync::OnceLock<std::time::Duration> = std::sync::OnceLock::new();
    *VAL.get_or_init(|| {
        std::time::Duration::from_secs(crate::runtime::env_parse_clamped(
            "RGNIX_ADMIN_BODY_READ_TIMEOUT_SECS",
            5u64,
            1,
            300,
        ))
    })
}

async fn read_bounded_body(
    session: &mut ServerSession,
) -> std::result::Result<Vec<u8>, (u16, Value)> {
    let max_bytes = admin_max_request_bytes(session.req_header().uri.path());
    let timeout = admin_body_read_timeout();
    tokio::time::timeout(timeout, async {
        let mut bytes = Vec::new();
        loop {
            match session.read_request_body().await {
                Ok(Some(chunk)) if bytes.len() + chunk.len() <= max_bytes => {
                    bytes.extend_from_slice(&chunk)
                }
                Ok(None) => return Ok(bytes),
                _ => {
                    return Err((
                        413,
                        json!({"error": format!("request body unavailable or exceeds {max_bytes} bytes")}),
                    ));
                }
            }
        }
    })
    .await
    .map_err(|_| (408, json!({"error":"request body deadline exceeded"})))?
}

pub(crate) async fn read_json<T: serde::de::DeserializeOwned>(
    session: &mut ServerSession,
) -> std::result::Result<T, (u16, Value)> {
    if session.req_header().method != http::Method::POST {
        return Err((405, json!({"error":"POST required"})));
    }
    let bytes = read_bounded_body(session).await?;
    serde_json::from_slice(&bytes).map_err(|_| (400, json!({"error":"invalid request JSON"})))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Listener, MirrorGuard, PathMatch, Route, VirtualHost};

    #[tokio::test]
    async fn simulation_honors_mirror_guard_append_header_and_rate_limit_424_reason() -> Result<()>
    {
        let addr: SocketAddr = "127.0.0.1:18091".parse()?;
        let mut snap = RuntimeSnapshot::empty(vec![Listener::for_test("127.0.0.1:18091", false)]);
        snap.backends.insert(
            "primary".into(),
            Arc::new(crate::backend::Backend::new(
                vec![],
                false,
                "primary.svc".into(),
                "primary.svc".into(),
            )),
        );
        let mut route = Route::for_test("app/demo:0", PathMatch::GatewayPrefix("/".into()));
        let gw = crate::gateway::routes::Policy {
            backends: vec![(Some("primary".into()), 1)],
            mirror: Some(crate::gateway::routes::MirrorPolicy {
                backend: Some("shadow".into()),
                numerator: 1,
                denominator: 1,
            }),
            ..Default::default()
        };
        route.settings.gateway = Some(gw);
        route.settings.experiment.mirror_guard = Some(MirrorGuard {
            max_body_bytes: 128 * 1024,
            ..Default::default()
        });
        let route_arc = Arc::new(route);
        let preview = outbound::Preview {
            snapshot: &snap,
            listener: addr,
            route: &route_arc,
            request: &RequestData {
                method: "POST".into(),
                host: "demo.test".into(),
                path: "/".into(),
                headers: BTreeMap::from([("x-forwarded-for".into(), "10.0.0.1".into())]).into(),
                ..Default::default()
            },
            edits: &crate::script::Edits {
                headers: vec![crate::script::HeaderOp::Append(
                    "x-forwarded-for".into(),
                    "10.0.0.2".into(),
                )],
                ..Default::default()
            },
            backend: None,
            plugin_mirrors: &[],
            original_uri: "/",
            original_peer: "10.0.0.1",
            scheme: "http",
            body_len: 100 * 1024,
            sample: 0,
        }
        .finish()?;
        assert_eq!(preview["mirror"]["eligible"], true);
        assert_eq!(preview["headers"]["x-forwarded-for"], "10.0.0.1, 10.0.0.2");

        // Missing external_rate_limit fixture must report external_rate_limit (not external_auth).
        let mut rl_route = Route::for_test("app/rl:0", PathMatch::IngressPrefix("/".into()));
        rl_route.settings.traffic.external_rate =
            Some(crate::traffic::ExternalRateLimit::parse_args(&[
                "http://rls.app.svc:8081",
                "domain=demo",
            ])?);
        snap.hosts.push(VirtualHost {
            listener: addr,
            names: vec!["rl.test".into()],
            default: true,
            ingress: false,
            routes: vec![Arc::new(rl_route)],
            rewrites: vec![],
        });
        snap.reindex();
        let sim_out = simulate(
            &snap,
            serde_json::from_value(json!({"host": "rl.test", "path": "/"})).unwrap(),
            false,
        )
        .await?;
        assert_eq!(sim_out["status"], 424);
        assert!(
            sim_out["error"]
                .as_str()
                .unwrap_or("")
                .contains("external_rate_limit"),
            "unexpected 424 detail: {sim_out}"
        );
        Ok(())
    }

    #[test]
    fn explain_rejects_malformed_listener_query_parameter() {
        let mut snap = RuntimeSnapshot::empty(vec![Listener::for_test("127.0.0.1:18092", false)]);
        snap.reindex();
        let principal = auth::Principal {
            name: "reader".into(),
            role: auth::Role::Reader,
            namespaces: None,
        };
        let (status, body) = explain_query(
            &snap,
            &snap,
            &principal,
            Some("listener=not-an-addr&host=example.test&path=/"),
        );
        assert_eq!(status, 400, "malformed listener must return 400: {body}");
        let (ok_status, ok_body) =
            explain_query(&snap, &snap, &principal, Some("host=example.test&path=/"));
        assert_eq!(
            ok_status, 200,
            "omitted listener defaults to first: {ok_body}"
        );
    }

    #[test]
    fn admin_max_request_bytes_applies_admission_cap_to_v1_validate_routes() {
        let admission_cap = admin_max_request_bytes("/validate");
        let default_cap = admin_max_request_bytes("/v1/simulate");
        assert!(admission_cap >= 4 * 1024 * 1024);
        assert_eq!(admin_max_request_bytes("/v1/validate"), admission_cap);
        assert_eq!(
            admin_max_request_bytes("/v1/validate/gateway"),
            admission_cap
        );
        assert_eq!(admin_max_request_bytes("/admission"), admission_cap);
        assert!(default_cap <= admission_cap);
    }

    #[tokio::test]
    async fn simulate_executes_declarative_experiments_enforces_capabilities_and_previews_mirrors()
    -> Result<()> {
        use crate::model::{Action, Endpoint};
        let addr: SocketAddr = "127.0.0.1:18094".parse()?;
        let mut snap = RuntimeSnapshot::empty(vec![Listener::for_test(&addr.to_string(), false)]);
        snap.backends.insert(
            "v1".into(),
            Arc::new(crate::backend::Backend::new(
                vec![Endpoint {
                    address: "127.0.0.1:19001".parse()?,
                    weight: 1,
                }],
                false,
                "v1.svc".into(),
                "v1.svc".into(),
            )),
        );
        snap.backends.insert(
            "v2".into(),
            Arc::new(crate::backend::Backend::new(
                vec![Endpoint {
                    address: "127.0.0.1:19002".parse()?,
                    weight: 1,
                }],
                false,
                "v2.svc".into(),
                "v2.svc".into(),
            )),
        );
        let decl = crate::model::DeclarativeExperiment::from_params_value(&json!({
            "enabled": true,
            "rules": [{
                "name": "shadow-v2",
                "match": { "methods": ["GET"], "path_prefix": "/api" },
                "sampling": "request",
                "mirror_bps": 10000,
                "mirrors": ["v2"],
                "require_healthy": true
            }]
        }))?
        .unwrap();
        let mut route = Route::for_test("exp-route", PathMatch::GatewayPrefix("/api".into()));
        route.action = Action::Proxy {
            backend: "v1".into(),
            uri: None,
        };
        route.allowed_backends.insert("v1".into(), "v1".into());
        route.allowed_backends.insert("v2".into(), "v2".into());
        route.settings.experiment.declarative = Some(Arc::new(decl));
        route.settings.script_policy.capabilities.allow_mirror = true;
        snap.hosts.push(VirtualHost {
            listener: addr,
            names: vec!["exp.test".into()],
            default: false,
            ingress: false,
            routes: vec![Arc::new(route)],
            rewrites: vec![],
        });
        snap.reindex();

        let sim = simulate(
            &snap,
            serde_json::from_value(json!({"host": "exp.test", "path": "/api/items"})).unwrap(),
            false,
        )
        .await?;
        assert_eq!(sim["plugin"]["declarative"], true);
        assert_eq!(sim["plugin"]["mirrors"], json!(["v2"]));
        assert_eq!(sim["outbound"]["mirrors"][0]["source"], "plugin");
        assert_eq!(sim["outbound"]["mirrors"][0]["backend"], "v2");

        // Disabling experiments bypasses declarative execution cleanly.
        let mut snap_dis = snap.clone();
        Arc::make_mut(&mut snap_dis.hosts[0].routes[0])
            .settings
            .experiment
            .experiments_disabled = true;
        snap_dis.reindex();
        let sim_dis = simulate(
            &snap_dis,
            serde_json::from_value(json!({"host": "exp.test", "path": "/api/items"})).unwrap(),
            false,
        )
        .await?;
        assert_eq!(sim_dis["plugin"]["bypassed"], true);
        assert_eq!(sim_dis["outbound"]["mirrors"], json!([]));
        Ok(())
    }
}

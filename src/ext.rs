//! Stable, vendor-neutral library extension seams for embedding `rgnix` without forking.
//!
//! Downstream Rust binaries can depend on the `rgnix` crate and attach custom operational
//! audit sinks, external Admin API authentication verifiers, envelope-encrypted history
//! ciphers, and MCP governance hooks via [`RuntimeExtensions`] and
//! [`serve_with_extensions`]. Data-plane HTTP/H2/H3/L4 and WAF hot paths remain completely
//! free of dynamic dispatch.

use std::sync::Arc;

pub use crate::acme::{AcmeStorage, FileAcmeStorage};
#[cfg(feature = "kubernetes")]
pub use crate::admission::{AdmissionContext, AdmissionDecision, AdmissionHook};
pub use crate::audit::{Audit, AuditRecord, AuditSink};
#[cfg(feature = "cli-tools")]
pub use crate::cli::run_with_extensions as run_cli_with_extensions;
pub use crate::cli::{
    Cli, Command, run as run_cli, run_with_runtime_extensions as run_cli_with_runtime_extensions,
};
pub use crate::diagnostics::{
    AdminExtension, AdminRequest, AdminResponse,
    auth::{AuthDecision, AuthIdentity, AuthVerifier, Principal, Role},
};
#[cfg(feature = "kubernetes")]
pub use crate::gateway::operator::{DesiredGatewayResources, ManifestMutator};
pub use crate::history::{
    ENCRYPTED_HISTORY_FORMAT, EncryptedEnvelope, HISTORY_JOURNAL_AAD_PURPOSE, HistoryCipher,
    HistoryContext, HistoryKeyRing, HistoryOptions, migrate_with_cipher, purge_secrets_with_cipher,
    rewrap_journal,
};
pub use crate::rollout::metrics::MetricProvider;
pub use crate::runtime::{
    BackgroundContext, BackgroundService, ShutdownWatch, serve_with_extensions,
    tls::{CertificatePemBundle, CertificateSource},
};
#[cfg(feature = "cli-tools")]
pub use crate::script::agent::{
    McpBeforeDecision, McpCallContext, McpCallOutcome, McpGovernanceHook, McpPolicy, McpToolSpec,
    builtin_mcp_tools, handle_mcp_message_async, handle_mcp_message_with_hook,
    run_mcp_io_with_hook,
};

/// Bundle of optional control-plane and management-plane extensions injected into
/// [`serve_with_extensions`].
///
/// Marked `#[non_exhaustive]` so future optional seams can be added without breaking
/// downstream callers. Use [`RuntimeExtensions::default`] together with builder methods.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct RuntimeExtensions {
    pub audit_sink: Option<Arc<dyn AuditSink>>,
    pub auth_verifier: Option<Arc<dyn AuthVerifier>>,
    pub history_cipher: Option<Arc<dyn HistoryCipher>>,
    pub admin_extension: Option<Arc<dyn AdminExtension>>,
    #[cfg(feature = "kubernetes")]
    pub admission_hook: Option<Arc<dyn AdmissionHook>>,
    pub admin_tls_source: Option<Arc<dyn CertificateSource>>,
    pub admission_tls_source: Option<Arc<dyn CertificateSource>>,
    #[cfg(feature = "cli-tools")]
    pub mcp_hook: Option<Arc<dyn McpGovernanceHook>>,
    #[cfg(feature = "kubernetes")]
    pub operator_mutator: Option<Arc<dyn ManifestMutator>>,
    pub acme_storage: Option<Arc<dyn AcmeStorage>>,
    pub metric_provider: Option<Arc<dyn MetricProvider>>,
    pub background_services: Vec<(String, Arc<dyn BackgroundService>)>,
}

impl RuntimeExtensions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_audit_sink(mut self, sink: Arc<dyn AuditSink>) -> Self {
        self.audit_sink = Some(sink);
        self
    }

    pub fn with_auth_verifier(mut self, verifier: Arc<dyn AuthVerifier>) -> Self {
        self.auth_verifier = Some(verifier);
        self
    }

    pub fn with_history_cipher(mut self, cipher: Arc<dyn HistoryCipher>) -> Self {
        self.history_cipher = Some(cipher);
        self
    }

    pub fn with_admin_extension(mut self, extension: Arc<dyn AdminExtension>) -> Self {
        self.admin_extension = Some(extension);
        self
    }

    #[cfg(feature = "kubernetes")]
    pub fn with_admission_hook(mut self, hook: Arc<dyn AdmissionHook>) -> Self {
        self.admission_hook = Some(hook);
        self
    }

    pub fn with_admin_tls_source(mut self, source: Arc<dyn CertificateSource>) -> Self {
        self.admin_tls_source = Some(source);
        self
    }

    pub fn with_admission_tls_source(mut self, source: Arc<dyn CertificateSource>) -> Self {
        self.admission_tls_source = Some(source);
        self
    }

    #[cfg(feature = "cli-tools")]
    pub fn with_mcp_hook(mut self, hook: Arc<dyn McpGovernanceHook>) -> Self {
        self.mcp_hook = Some(hook);
        self
    }

    #[cfg(feature = "kubernetes")]
    pub fn with_operator_mutator(mut self, mutator: Arc<dyn ManifestMutator>) -> Self {
        self.operator_mutator = Some(mutator);
        self
    }

    pub fn with_acme_storage(mut self, storage: Arc<dyn AcmeStorage>) -> Self {
        self.acme_storage = Some(storage);
        self
    }

    pub fn with_metric_provider(mut self, provider: Arc<dyn MetricProvider>) -> Self {
        self.metric_provider = Some(provider);
        self
    }

    pub fn with_background_service(
        mut self,
        name: impl Into<String>,
        service: Arc<dyn BackgroundService>,
    ) -> Self {
        self.background_services.push((name.into(), service));
        self
    }
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;
    use crate::runtime::http::{Handler, Session as ServerSession};
    use std::sync::Mutex;

    #[tokio::test]
    async fn runtime_extensions_end_to_end_admin_auth_and_structured_audit() -> anyhow::Result<()> {
        #[derive(Clone, Debug)]
        struct RecordedEvent {
            actor: String,
            operation: String,
            result: String,
            agent_id: Option<String>,
            human_sponsor: Option<String>,
            detail: Option<String>,
        }
        struct RecordingAudit(Mutex<Vec<RecordedEvent>>);
        impl AuditSink for RecordingAudit {
            fn record_with_sync(
                &self,
                actor: &str,
                operation: &str,
                _version: u64,
                result: &str,
                _sync: bool,
            ) -> anyhow::Result<()> {
                self.0.lock().unwrap().push(RecordedEvent {
                    actor: actor.to_owned(),
                    operation: operation.to_owned(),
                    result: result.to_owned(),
                    agent_id: None,
                    human_sponsor: None,
                    detail: None,
                });
                Ok(())
            }
            fn record_event(&self, event: &AuditRecord<'_>) -> anyhow::Result<()> {
                self.0.lock().unwrap().push(RecordedEvent {
                    actor: event.actor.to_owned(),
                    operation: event.operation.to_owned(),
                    result: event.result.to_owned(),
                    agent_id: event.identity.and_then(|i| i.agent_id.clone()),
                    human_sponsor: event.identity.and_then(|i| i.human_sponsor.clone()),
                    detail: event.detail.map(str::to_owned),
                });
                Ok(())
            }
        }

        struct BlockingExtVerifier;
        impl AuthVerifier for BlockingExtVerifier {
            fn verify(&self, headers: &http::HeaderMap) -> AuthDecision {
                match headers.get("x-ext-jwt").and_then(|v| v.to_str().ok()) {
                    Some("good-token") => AuthDecision::Authenticated(AuthIdentity {
                        principal: Principal {
                            name: "ext-admin".into(),
                            role: Role::Writer,
                            namespaces: None,
                        },
                        agent_id: Some("agent-ext-9".into()),
                        human_sponsor: Some("secops@example.com".into()),
                        auth_method: Some("oidc_jwt".into()),
                        groups: vec!["admins".into()],
                    }),
                    Some("revoked-token") => AuthDecision::Deny {
                        reason: "jwt jti revoked".into(),
                    },
                    _ => AuthDecision::Abstain,
                }
            }
            fn may_block(&self) -> bool {
                true
            }
        }

        let audit_sink = Arc::new(RecordingAudit(Mutex::new(Vec::new())));
        let verifier: Arc<dyn AuthVerifier> = Arc::new(BlockingExtVerifier);
        let extensions = RuntimeExtensions::new()
            .with_audit_sink(audit_sink.clone())
            .with_auth_verifier(verifier);

        let limits = crate::runtime::Limits::for_test();
        let controls = Arc::new(crate::controls::Controls::new_with_verifier(
            crate::diagnostics::Options::default(),
            limits.clone(),
            extensions.auth_verifier.clone(),
        )?);
        let audit = Arc::new(Audit::from_sink(extensions.audit_sink.clone().unwrap()));

        let mut shared =
            crate::runtime::Shared::for_test(crate::model::RuntimeSnapshot::empty(vec![
                crate::model::Listener::for_test("127.0.0.1:18099", false),
            ]));
        // Replace audit & controls on a freshly built test shared handle.
        let mut snap = (*shared.snapshot.load_full()).clone();
        snap.reindex();
        shared = crate::runtime::Shared::for_test_with_extensions(snap, controls, audit.clone());

        let admin = Arc::new(crate::diagnostics::Admin {
            shared,
            audit,
            extension: None,
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let srv = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let admin = admin.clone();
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(
                        move |req: http::Request<hyper::body::Incoming>| {
                            let admin = admin.clone();
                            async move {
                                let mut session = ServerSession::from_request(req);
                                let (parts, body) = admin.response(&mut session).await.into_parts();
                                Ok::<_, std::convert::Infallible>(http::Response::from_parts(
                                    parts,
                                    http_body_util::Full::new(bytes::Bytes::from(body)),
                                ))
                            }
                        },
                    );
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let client = crate::http_client::Client::builder().no_proxy().build()?;
        let ok_resp = client
            .get(format!("http://{addr}/v1/config"))
            .header("x-ext-jwt", "good-token")
            .send()
            .await?;
        assert_eq!(ok_resp.status(), 200);

        let deny_resp = client
            .get(format!("http://{addr}/v1/config"))
            .header("x-ext-jwt", "revoked-token")
            .send()
            .await?;
        assert_eq!(deny_resp.status(), 401);
        srv.abort();

        let events = audit_sink.0.lock().unwrap();
        assert!(events.iter().any(|e| {
            e.actor == "ext-admin"
                && e.operation == "/v1/config"
                && e.result == "200"
                && e.agent_id.as_deref() == Some("agent-ext-9")
                && e.human_sponsor.as_deref() == Some("secops@example.com")
        }));
        assert!(events.iter().any(|e| {
            e.actor == "auth_denied"
                && e.operation == "/v1/config"
                && e.result == "401"
                && e.detail
                    .as_deref()
                    .is_some_and(|d| d.contains("jwt jti revoked"))
        }));
        Ok(())
    }

    #[tokio::test]
    async fn admin_extension_mounts_custom_routes_and_ui_without_shadowing_builtins()
    -> anyhow::Result<()> {
        struct CustomAdminExt;
        #[async_trait::async_trait]
        impl AdminExtension for CustomAdminExt {
            fn handles_path(&self, path: &str) -> bool {
                // Intentionally includes /v1/config to verify built-in routes always win.
                path == "/v1/approvals" || path == "/v1/config"
            }

            fn audit_operation(&self, method: &http::Method, path: &str) -> String {
                format!("ext:{method}:{path}")
            }

            async fn handle(
                &self,
                req: &AdminRequest<'_>,
                _shared: &Arc<crate::runtime::Shared>,
            ) -> AdminResponse {
                let parsed: serde_json::Value =
                    serde_json::from_slice(req.body).unwrap_or_else(|_| serde_json::json!({}));
                AdminResponse::json(
                    201,
                    &serde_json::json!({
                        "actor": req.identity.principal.name,
                        "agent_id": req.identity.agent_id,
                        "ticket": parsed["ticket"],
                    }),
                )
            }

            fn custom_ui_html(&self) -> Option<&str> {
                Some(
                    "<!doctype html><html><body>Custom Console<script>console.log(1);</script></body></html>",
                )
            }
        }

        struct SimpleVerifier;
        impl AuthVerifier for SimpleVerifier {
            fn verify(&self, headers: &http::HeaderMap) -> AuthDecision {
                if headers.get("x-key").and_then(|v| v.to_str().ok()) == Some("ok") {
                    AuthDecision::Authenticated(AuthIdentity {
                        principal: Principal {
                            name: "approver".into(),
                            role: Role::Writer,
                            namespaces: None,
                        },
                        agent_id: Some("agt-approver".into()),
                        human_sponsor: None,
                        auth_method: Some("oidc".into()),
                        groups: vec![],
                    })
                } else {
                    AuthDecision::Abstain
                }
            }
            fn may_block(&self) -> bool {
                false
            }
        }

        let ops = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
        struct OpAudit(Arc<Mutex<Vec<(String, String)>>>);
        impl AuditSink for OpAudit {
            fn record_with_sync(
                &self,
                _actor: &str,
                operation: &str,
                _version: u64,
                result: &str,
                _sync: bool,
            ) -> anyhow::Result<()> {
                self.0
                    .lock()
                    .unwrap()
                    .push((operation.to_owned(), result.to_owned()));
                Ok(())
            }
        }

        let audit = Arc::new(Audit::from_sink(Arc::new(OpAudit(ops.clone()))));
        let controls = Arc::new(crate::controls::Controls::new_with_verifier(
            crate::diagnostics::Options::default(),
            crate::runtime::Limits::for_test(),
            Some(Arc::new(SimpleVerifier)),
        )?);
        let snap = crate::model::RuntimeSnapshot::empty(vec![crate::model::Listener::for_test(
            "127.0.0.1:18101",
            false,
        )]);
        let shared =
            crate::runtime::Shared::for_test_with_extensions(snap, controls, audit.clone());
        let admin = Arc::new(crate::diagnostics::Admin {
            shared,
            audit,
            extension: Some(Arc::new(CustomAdminExt)),
        });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let srv = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let admin = admin.clone();
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(
                        move |req: http::Request<hyper::body::Incoming>| {
                            let admin = admin.clone();
                            async move {
                                let mut session = ServerSession::from_request(req);
                                let (parts, body) = admin.response(&mut session).await.into_parts();
                                Ok::<_, std::convert::Infallible>(http::Response::from_parts(
                                    parts,
                                    http_body_util::Full::new(bytes::Bytes::from(body)),
                                ))
                            }
                        },
                    );
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let client = crate::http_client::Client::builder().no_proxy().build()?;
        // 1. Custom /ui HTML is served with CSP headers.
        let ui_resp = client.get(format!("http://{addr}/ui")).send().await?;
        assert_eq!(ui_resp.status(), 200);
        assert!(ui_resp.headers().contains_key("content-security-policy"));
        assert!(ui_resp.text().await?.contains("Custom Console"));

        // 2. Unauthenticated call to custom /v1/approvals fails closed with 401.
        let unauth = client
            .post(format!("http://{addr}/v1/approvals"))
            .body(r#"{"ticket":"T-1"}"#)
            .send()
            .await?;
        assert_eq!(unauth.status(), 401);

        // 3. Authenticated call reaches AdminExtension and writes custom audit_operation.
        let ok_ext = client
            .post(format!("http://{addr}/v1/approvals"))
            .header("x-key", "ok")
            .body(r#"{"ticket":"T-9"}"#)
            .send()
            .await?;
        assert_eq!(ok_ext.status(), 201);
        let body: serde_json::Value = serde_json::from_slice(&ok_ext.bytes().await?)?;
        assert_eq!(body["actor"], "approver");
        assert_eq!(body["agent_id"], "agt-approver");
        assert_eq!(body["ticket"], "T-9");

        // 4. Built-in /v1/config cannot be shadowed by AdminExtension.
        let cfg_resp = client
            .get(format!("http://{addr}/v1/config"))
            .header("x-key", "ok")
            .send()
            .await?;
        assert_eq!(cfg_resp.status(), 200);
        let cfg_json: serde_json::Value = serde_json::from_slice(&cfg_resp.bytes().await?)?;
        assert!(cfg_json.get("version").is_some());
        srv.abort();

        let recorded = ops.lock().unwrap();
        assert!(
            recorded
                .iter()
                .any(|(op, res)| op == "ext:POST:/v1/approvals" && res == "201")
        );
        Ok(())
    }

    #[tokio::test]
    async fn admission_hook_enforces_extra_policy_and_audits_decisions() -> anyhow::Result<()> {
        struct PolicyHook;
        #[async_trait::async_trait]
        impl AdmissionHook for PolicyHook {
            async fn validate(
                &self,
                ctx: &AdmissionContext<'_>,
                _shared: &Arc<crate::runtime::Shared>,
            ) -> AdmissionDecision {
                if ctx.object["metadata"]["annotations"]["corp.io/approved"].as_str() == Some("yes")
                {
                    AdmissionDecision::Allow {
                        warnings: vec!["approved-by-hook".into()],
                    }
                } else {
                    AdmissionDecision::Deny {
                        code: 403,
                        message: "missing corp.io/approved annotation".into(),
                    }
                }
            }
        }

        type AdmAuditLog = Arc<Mutex<Vec<(String, String, Option<String>)>>>;
        let log: AdmAuditLog = Arc::new(Mutex::new(Vec::new()));
        struct AdmAudit(AdmAuditLog);
        impl AuditSink for AdmAudit {
            fn record_with_sync(
                &self,
                _actor: &str,
                operation: &str,
                _version: u64,
                result: &str,
                _sync: bool,
            ) -> anyhow::Result<()> {
                self.0
                    .lock()
                    .unwrap()
                    .push((operation.to_owned(), result.to_owned(), None));
                Ok(())
            }
            fn record_event(&self, event: &AuditRecord<'_>) -> anyhow::Result<()> {
                self.0.lock().unwrap().push((
                    event.operation.to_owned(),
                    event.result.to_owned(),
                    event.detail.map(str::to_owned),
                ));
                Ok(())
            }
        }

        let audit = Arc::new(Audit::from_sink(Arc::new(AdmAudit(log.clone()))));
        let controls = Arc::new(crate::controls::Controls::new(
            crate::diagnostics::Options::default(),
            crate::runtime::Limits::for_test(),
        )?);
        let snap = crate::model::RuntimeSnapshot::empty(vec![
            crate::model::Listener::for_test("127.0.0.1:8080", false),
            crate::model::Listener::for_test("127.0.0.1:8443", true),
        ]);
        let shared = crate::runtime::Shared::for_test_with_extensions(snap, controls, audit);
        let mut resources = crate::gateway::references::test_fixtures::basic_gateway_resources(
            "app",
            "app",
            "10.0.0.10",
        );
        resources.insert(
            "HTTPRoute".into(),
            vec![crate::gateway::references::test_fixtures::obj(
                serde_json::json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "HTTPRoute",
                    "metadata": {"name": "checkout", "namespace": "app", "uid": "rt-1"},
                    "spec": {
                        "parentRefs": [{"name": "edge", "namespace": "edge"}],
                        "rules": [{"backendRefs": [{"name": "app", "port": 80}]}]
                    }
                }),
            )],
        );
        *shared.gateway_preview.lock().unwrap() = Some(crate::gateway::PreviewInput::for_test(
            crate::gateway::Options::for_test(),
            resources,
        ));

        let admission = Arc::new(crate::admission::Admission {
            shared,
            controller_user: None,
            hook: Some(Arc::new(PolicyHook)),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let srv = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let admission = admission.clone();
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(
                        move |req: http::Request<hyper::body::Incoming>| {
                            let admission = admission.clone();
                            async move {
                                let mut session = ServerSession::from_request(req);
                                let (parts, body) =
                                    admission.response(&mut session).await.into_parts();
                                Ok::<_, std::convert::Infallible>(http::Response::from_parts(
                                    parts,
                                    http_body_util::Full::new(bytes::Bytes::from(body)),
                                ))
                            }
                        },
                    );
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let client = crate::http_client::Client::builder().no_proxy().build()?;
        let mk_review = |uid: &str, approved: bool| {
            serde_json::json!({
                "request": {
                    "uid": uid,
                    "kind": {"group": "rgnix.io", "version": "v1beta1", "kind": "RoutePolicy"},
                    "operation": "CREATE",
                    "namespace": "app",
                    "userInfo": {"username": "agent-bot"},
                    "object": {
                        "apiVersion": "rgnix.io/v1beta1",
                        "kind": "RoutePolicy",
                        "metadata": {
                            "name": "p1",
                            "namespace": "app",
                            "annotations": if approved { serde_json::json!({"corp.io/approved": "yes"}) } else { serde_json::json!({}) }
                        },
                        "spec": {
                            "targetRefs": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": "checkout"}],
                            "rateLimit": {"local": {"requestsPerSecond": 50, "burst": 100}}
                        }
                    }
                }
            })
        };

        let deny_resp = client
            .post(format!("http://{addr}/admission/gateway"))
            .header("content-type", "application/json")
            .body(serde_json::to_vec(&mk_review("u-deny", false))?)
            .send()
            .await?;
        let deny: serde_json::Value = serde_json::from_slice(&deny_resp.bytes().await?)?;
        assert_eq!(deny["response"]["allowed"], false);
        assert_eq!(deny["response"]["status"]["code"], 403);

        let allow_resp = client
            .post(format!("http://{addr}/admission/gateway"))
            .header("content-type", "application/json")
            .body(serde_json::to_vec(&mk_review("u-allow", true))?)
            .send()
            .await?;
        let allow: serde_json::Value = serde_json::from_slice(&allow_resp.bytes().await?)?;
        assert_eq!(allow["response"]["allowed"], true);
        assert!(
            allow["response"]["warnings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|w| w == "approved-by-hook")
        );
        srv.abort();

        let entries = log.lock().unwrap();
        assert!(entries.iter().any(|(op, res, detail)| {
            op == "admission/CREATE/RoutePolicy"
                && res == "denied"
                && detail
                    .as_deref()
                    .is_some_and(|d| d.contains("corp.io/approved"))
        }));
        assert!(
            entries
                .iter()
                .any(|(op, res, _)| op == "admission/CREATE/RoutePolicy" && res == "allowed")
        );
        Ok(())
    }

    #[test]
    fn certificate_source_and_defense_cli_encrypted_audited_history_work_end_to_end()
    -> anyhow::Result<()> {
        // 1. Custom in-memory CertificateSource (no PEM files on disk).
        struct MemCertSource {
            cert_pem: Vec<u8>,
            key_pem: Vec<u8>,
        }
        impl CertificateSource for MemCertSource {
            fn load(&self) -> anyhow::Result<CertificatePemBundle> {
                Ok(CertificatePemBundle {
                    cert_pem: self.cert_pem.clone(),
                    key_pem: self.key_pem.clone(),
                })
            }
        }
        let (cert, key, _) =
            crate::certificates::test_self_signed("mem.local", &["mem.local"], &[], 7);
        let reg = prometheus::Registry::new();
        let src = Arc::new(MemCertSource {
            cert_pem: cert.to_pem()?,
            key_pem: key.private_key_to_pem_pkcs8()?,
        });
        let _reloading =
            crate::admission::tls::ReloadingCertificate::from_source(src, &reg, "admin")?;
        let metric_names: Vec<String> = reg.gather().into_iter().map(|m| m.name().into()).collect();
        assert!(metric_names.contains(&"rgnix_admin_certificate_valid".to_string()));

        // 2. Standalone defense CLI history encryption (HistoryCipher) + AuditSink + flock.
        struct XorBinaryCipher(u8);
        impl HistoryCipher for XorBinaryCipher {
            fn encrypt(&self, plaintext: &[u8]) -> anyhow::Result<Vec<u8>> {
                let mut out = b"DFC1".to_vec();
                out.extend(plaintext.iter().map(|b| b ^ self.0));
                Ok(out)
            }
            fn decrypt(&self, encoded: &[u8]) -> anyhow::Result<Vec<u8>> {
                anyhow::ensure!(encoded.starts_with(b"DFC1"), "bad defense cipher header");
                Ok(encoded[4..].iter().map(|b| b ^ self.0).collect())
            }
        }

        let audit_ops = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
        struct DefAudit(Arc<Mutex<Vec<(String, String)>>>);
        impl AuditSink for DefAudit {
            fn record_with_sync(
                &self,
                _actor: &str,
                operation: &str,
                _version: u64,
                result: &str,
                _sync: bool,
            ) -> anyhow::Result<()> {
                self.0
                    .lock()
                    .unwrap()
                    .push((operation.to_owned(), result.to_owned()));
                Ok(())
            }
        }

        let dir = tempfile::tempdir()?;
        let target = dir.path().join("defense.json");
        let hist_dir = dir.path().join("defense-history");
        let cipher: Arc<dyn HistoryCipher> = Arc::new(XorBinaryCipher(0x5A));
        let guard = crate::defense::cli::WriteGuard::cli_default(true, Some(hist_dir.clone()))
            .with_history_cipher(Some(cipher))
            .with_audit_sink(Some(Arc::new(DefAudit(audit_ops.clone()))));

        let mut p1 = crate::defense::DefensePolicy {
            mode: crate::defense::DefenseMode::Enforce,
            ..Default::default()
        };
        p1.waf.thresholds.block = 20;
        let r1 =
            crate::defense::cli::apply_to_file(&target, &p1, &guard, None, false, false, None)?;

        let mut p2 = p1.clone();
        p2.waf.thresholds.block = 10;
        let _r2 =
            crate::defense::cli::apply_to_file(&target, &p2, &guard, None, false, false, None)?;

        // Saved revision file on disk must be encrypted (starts with DFC1, not plaintext JSON).
        let raw_rev = std::fs::read(hist_dir.join(format!("{}.json", r1.new_sha256)))?;
        assert!(raw_rev.starts_with(b"DFC1"));

        // Rolling back without cipher must fail closed.
        let plain_guard =
            crate::defense::cli::WriteGuard::cli_default(true, Some(hist_dir.clone()));
        assert!(
            crate::defense::cli::rollback_file(&target, &hist_dir, None, &plain_guard, None)
                .is_err()
        );

        // Rolling back with cipher succeeds and restores v1 (block=20).
        let rb = crate::defense::cli::rollback_file(&target, &hist_dir, None, &guard, None)?;
        assert_eq!(rb.new_sha256, r1.new_sha256);

        let recorded = audit_ops.lock().unwrap();
        assert!(
            recorded
                .iter()
                .filter(|(op, res)| op.starts_with("defense/apply-file:") && res == "committed")
                .count()
                >= 3
        );
        Ok(())
    }

    #[tokio::test]
    async fn admin_extension_handles_authenticated_non_v1_paths_and_background_context_passes_shared()
    -> anyhow::Result<()> {
        struct NonV1Ext;
        #[async_trait::async_trait]
        impl AdminExtension for NonV1Ext {
            fn handles_path(&self, path: &str) -> bool {
                path == "/v2/enterprise/status" || path == "/healthz"
            }
            async fn handle(
                &self,
                req: &AdminRequest<'_>,
                _shared: &Arc<crate::runtime::Shared>,
            ) -> AdminResponse {
                AdminResponse::json(
                    200,
                    &serde_json::json!({ "ok": true, "actor": req.identity.principal.name }),
                )
            }
        }

        struct StaticVerifier;
        impl AuthVerifier for StaticVerifier {
            fn verify(&self, headers: &http::HeaderMap) -> AuthDecision {
                if headers
                    .get("x-enterprise-user")
                    .and_then(|v| v.to_str().ok())
                    == Some("ops")
                {
                    AuthDecision::Authenticated(AuthIdentity {
                        principal: Principal {
                            name: "ops".into(),
                            role: Role::Writer,
                            namespaces: None,
                        },
                        agent_id: None,
                        human_sponsor: None,
                        auth_method: Some("enterprise_header".into()),
                        groups: vec![],
                    })
                } else {
                    AuthDecision::Abstain
                }
            }
        }

        struct NoopAudit;
        impl AuditSink for NoopAudit {
            fn record_with_sync(
                &self,
                _actor: &str,
                _operation: &str,
                _version: u64,
                _result: &str,
                _sync: bool,
            ) -> anyhow::Result<()> {
                Ok(())
            }
        }

        let snap = crate::model::RuntimeSnapshot::empty(vec![crate::model::Listener::for_test(
            "127.0.0.1:18098",
            false,
        )]);
        let limits = crate::runtime::Limits::for_test();
        let controls = Arc::new(crate::controls::Controls::new_with_verifier(
            crate::diagnostics::Options::default(),
            limits,
            Some(Arc::new(StaticVerifier)),
        )?);
        let audit = Arc::new(Audit::from_sink(Arc::new(NoopAudit)));
        let shared =
            crate::runtime::Shared::for_test_with_extensions(snap, controls, audit.clone());
        let admin = Arc::new(crate::diagnostics::Admin {
            shared: shared.clone(),
            audit,
            extension: Some(Arc::new(NonV1Ext)),
        });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let srv = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let admin = admin.clone();
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(
                        move |req: http::Request<hyper::body::Incoming>| {
                            let admin = admin.clone();
                            async move {
                                let mut session = ServerSession::from_request(req);
                                let (parts, body) = admin.response(&mut session).await.into_parts();
                                Ok::<_, std::convert::Infallible>(http::Response::from_parts(
                                    parts,
                                    http_body_util::Full::new(bytes::Bytes::from(body)),
                                ))
                            }
                        },
                    );
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let client = crate::http_client::Client::builder().no_proxy().build()?;

        // 1. Built-in /healthz is NEVER shadowed by AdminExtension.
        let r_health = client.get(format!("http://{addr}/healthz")).send().await?;
        assert_eq!(r_health.status(), 200);
        assert_eq!(r_health.text().await?, "ok\n");

        // 2. Unauthenticated non-/v1 extension path fails closed with 401.
        let r_unauth = client
            .get(format!("http://{addr}/v2/enterprise/status"))
            .send()
            .await?;
        assert_eq!(r_unauth.status(), 401);

        // 3. Authenticated non-/v1 extension path succeeds with verified identity.
        let r_ok = client
            .get(format!("http://{addr}/v2/enterprise/status"))
            .header("x-enterprise-user", "ops")
            .send()
            .await?;
        assert_eq!(r_ok.status(), 200);
        let body: serde_json::Value = serde_json::from_slice(&r_ok.bytes().await?)?;
        assert_eq!(body["actor"], "ops");
        srv.abort();

        // 4. BackgroundContext passes Arc<Shared> to BackgroundService::start_with_context.
        let saw_shared = Arc::new(std::sync::atomic::AtomicBool::new(false));
        struct CtxCheck(Arc<std::sync::atomic::AtomicBool>);
        #[async_trait::async_trait]
        impl BackgroundService for CtxCheck {
            async fn start(&self, mut shutdown: ShutdownWatch) {
                let _ = shutdown.changed().await;
            }
            async fn start_with_context(&self, mut ctx: BackgroundContext) {
                if ctx.shared.is_some() {
                    self.0.store(true, std::sync::atomic::Ordering::Release);
                }
                let _ = ctx.shutdown.changed().await;
            }
        }
        let (tx, rx) = tokio::sync::watch::channel(false);
        let svc = CtxCheck(saw_shared.clone());
        let task = tokio::spawn(async move {
            svc.start_with_context(BackgroundContext {
                shutdown: rx,
                shared: Some(shared),
            })
            .await;
        });
        tokio::task::yield_now().await;
        let _ = tx.send(true);
        task.await?;
        assert!(saw_shared.load(std::sync::atomic::Ordering::Acquire));
        Ok(())
    }
}

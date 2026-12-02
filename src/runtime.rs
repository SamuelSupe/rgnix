use crate::{
    config, ingress, model::RuntimeSnapshot, proxy::Proxy, script::Compiler, telemetry::Telemetry,
};
mod drain;
mod engine;
mod host;
use anyhow::{Context, Result, ensure};
use arc_swap::ArcSwap;
use async_trait::async_trait;
pub use engine::{DEFAULT_ENGINE, Engine, EngineOptions};
use futures::FutureExt;
use pingora::{
    listeners::{TlsAccept, tls::TlsSettings},
    server::{ShutdownWatch, configuration::ServerConf},
    services::{
        background::{BackgroundService, background_service},
        listening::Service,
    },
    tls::{ext, ssl::SslRef},
};
use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

mod budget;
pub use budget::{RequestBudget, RequestPermit};

pub struct Shared {
    #[cfg(feature = "hyper-experimental")]
    pub(crate) experimental_hyper: bool,
    #[cfg(feature = "hyper-experimental")]
    pub(crate) hyper_admission: Arc<crate::proxy::hyper::admission::Admission>,
    pub(crate) fleet: crate::fleet::State,
    pub audit: Arc<crate::audit::Audit>,
    pub snapshot: ArcSwap<RuntimeSnapshot>,
    pub compiler: Arc<Compiler>,
    pub telemetry: Arc<Telemetry>,
    pub requests: Arc<RequestBudget>,
    pub plugins: Arc<tokio::sync::Semaphore>,
    pub traffic: Arc<crate::traffic::Limiter>,
    pub tenants: crate::tenancy::Tenants,
    pub rollouts: crate::rollout::Rollouts,
    pub mirrors: Arc<tokio::sync::Semaphore>,
    pub simulations: Arc<tokio::sync::Semaphore>,
    pub controls: Arc<crate::controls::Controls>,
    pub metric_results:
        Mutex<std::collections::BTreeMap<String, crate::rollout::metrics::Observation>>,
    publication: Mutex<Publication>,
    controller_publication_failed: AtomicBool,
    pub file_mode: bool,
    pub(crate) ingress_preview: Mutex<Option<crate::ingress::PreviewInput>>,
    pub(crate) gateway_preview: Mutex<Option<crate::gateway::PreviewInput>>,
    pub auth_client: reqwest::Client,
    pub upstream_max_fails: usize,
    pub upstream_fail_timeout: std::time::Duration,
}
#[derive(Clone, clap::Args)]
pub struct Limits {
    #[command(flatten)]
    pub engine: EngineOptions,
    /// Maximum accepted Hyper connections across listeners, including TLS handshakes and tunnels.
    #[cfg(feature = "hyper-experimental")]
    #[arg(long, default_value_t = 16384)]
    pub hyper_max_connections: usize,
    /// Per-source IP connection limit; 0 selects min(process limit / 4, 1024).
    #[cfg(feature = "hyper-experimental")]
    #[arg(long, default_value_t = 0)]
    pub hyper_max_connections_per_ip: usize,
    /// Per-listener connection limit; 0 divides the process limit across listeners.
    #[cfg(feature = "hyper-experimental")]
    #[arg(long, default_value_t = 0)]
    pub hyper_max_connections_per_listener: usize,
    /// Pending TLS/QUIC handshakes and initial TCP requests; 0 selects an automatic limit.
    #[cfg(feature = "hyper-experimental")]
    #[arg(long, default_value_t = 0)]
    pub hyper_max_handshakes: usize,
    /// Pending handshakes/initial requests per source IP; 0 selects an automatic limit.
    #[cfg(feature = "hyper-experimental")]
    #[arg(long, default_value_t = 0)]
    pub hyper_max_handshakes_per_ip: usize,
    /// A stale native runtime heartbeat makes healthz and readyz fail.
    #[cfg(feature = "hyper-experimental")]
    #[arg(long, default_value_t = 5)]
    pub hyper_worker_stall_timeout_seconds: u64,
    /// Sample native reactor and independent-thread wakeup delay every 1 ms for diagnostics.
    #[cfg(feature = "hyper-experimental")]
    #[arg(long, default_value_t = false)]
    pub hyper_wakeup_probe: bool,
    /// Enable HTTP/3 on the UDP port of each TLS listener (requires the http3 feature).
    #[cfg(feature = "http3")]
    #[arg(long, env = "RGNIX_HYPER_HTTP3")]
    pub hyper_http3: bool,
    /// Optional administrator-owned marker file; creation starts connection draining.
    #[arg(long)]
    pub drain_file: Option<PathBuf>,
    #[arg(long, default_value_t = 5)]
    pub shutdown_grace_seconds: u64,
    #[arg(long, default_value_t = 25)]
    pub shutdown_timeout_seconds: u64,
    /// Publish per-Pod configuration acknowledgements and observe peers selected by publish-service.
    #[arg(long)]
    pub report_replicas: bool,
    /// Administrator-controlled namespace quotas and domains (JSON); automatically reloaded.
    #[arg(long)]
    pub tenant_policy_file: Option<PathBuf>,
    /// Administrator-owned HTTP metric providers for release gates (JSON).
    #[arg(long)]
    pub rollout_metrics_file: Option<PathBuf>,
    #[arg(long, default_value_t = 2)]
    pub threads: usize,
    /// Idle upstream pool budget per worker; each listener/protocol pool shares threads times this size.
    #[arg(long, default_value_t = 128)]
    pub upstream_keepalive_pool_size: usize,
    #[arg(long, default_value_t = 1024)]
    pub max_inflight: usize,
    #[arg(long, default_value_t = 32)]
    pub max_plugin_instances: usize,
    #[arg(long, default_value_t = 3)]
    pub upstream_max_fails: usize,
    #[arg(long, default_value_t = 10)]
    pub upstream_fail_timeout_secs: u64,
}
pub enum Source {
    File(PathBuf),
    Ingress(ingress::Options),
    Gateway(crate::gateway::Options),
}

#[derive(Default)]
struct Publication {
    previous: std::collections::VecDeque<Arc<RuntimeSnapshot>>,
    failures: std::collections::VecDeque<String>,
    durable: Option<crate::history::History>,
}
impl Shared {
    pub(crate) fn preview(&self) -> Self {
        Self {
            #[cfg(feature = "hyper-experimental")]
            experimental_hyper: self.experimental_hyper,
            #[cfg(feature = "hyper-experimental")]
            hyper_admission: self.hyper_admission.clone(),
            fleet: Default::default(),
            audit: self.audit.clone(),
            snapshot: ArcSwap::from(self.snapshot.load_full()),
            compiler: self.compiler.clone(),
            telemetry: self.telemetry.clone(),
            requests: Arc::new(RequestBudget::new(1)),
            plugins: Arc::new(tokio::sync::Semaphore::new(1)),
            traffic: Default::default(),
            tenants: Default::default(),
            rollouts: Default::default(),
            mirrors: Arc::new(tokio::sync::Semaphore::new(1)),
            simulations: Arc::new(tokio::sync::Semaphore::new(1)),
            controls: self.controls.clone(),
            metric_results: Mutex::new(Default::default()),
            publication: Mutex::new(Publication::default()),
            controller_publication_failed: AtomicBool::new(false),
            file_mode: self.file_mode,
            ingress_preview: Mutex::new(None),
            gateway_preview: Mutex::new(None),
            auth_client: self.auth_client.clone(),
            upstream_max_fails: self.upstream_max_fails,
            upstream_fail_timeout: self.upstream_fail_timeout,
        }
    }
    pub fn history(&self) -> serde_json::Value {
        let publication = self.publication.lock().unwrap_or_else(|e| e.into_inner());
        let current = self.snapshot.load_full();
        serde_json::json!({"current":current.version,"rollback":if self.file_mode {"file snapshots"} else {"change the Kubernetes source resources"},"versions":publication.previous.iter().chain(std::iter::once(&current)).map(|s|serde_json::json!({"version":s.version,"sha256":s.content_hash,"ready":s.ready})).collect::<Vec<_>>(),"durable_versions":publication.durable.as_ref().map(|d|d.versions()),"recent_errors":publication.failures})
    }
    pub fn rejected_update(&self, error: &str) {
        let mut publication = self.publication.lock().unwrap_or_else(|e| e.into_inner());
        publication
            .failures
            .push_back(error.chars().take(2048).collect());
        while publication.failures.len() > 16 {
            publication.failures.pop_front();
        }
    }
    pub(crate) fn reject_controller_publication(&self, controller: &str, error: &anyhow::Error) {
        let rejection = format!("{controller} publication failed: {error:#}");
        // A failed candidate may withdraw a route or permission. Reject new
        // requests even on connections that bypass Kubernetes readiness.
        self.controller_publication_failed
            .store(true, Ordering::Release);
        self.telemetry.ready.store(false, Ordering::Release);
        self.telemetry.reload_errors.inc();
        self.telemetry.config_degraded.inc();
        self.rejected_update(&rejection);
        self.fleet.complete(Some(rejection.clone()));
        log::error!("{rejection}");
    }
    pub(crate) fn publication_failed(&self) -> bool {
        self.controller_publication_failed.load(Ordering::Acquire)
    }
    pub(crate) fn finish_publication(&self, ready: bool) {
        self.controller_publication_failed
            .store(false, Ordering::Release);
        self.telemetry.ready.store(ready, Ordering::Release);
    }
    pub fn rollback(&self, version: u64) -> Result<()> {
        ensure!(
            self.file_mode,
            "Ingress versions are managed by Kubernetes; update source resources to preserve live withdrawals"
        );
        let mut publication = self.publication.lock().unwrap_or_else(|e| e.into_inner());
        let snapshot = if let Some(durable) = &publication.durable {
            durable.restore(&self.compiler, version)?
        } else {
            (**publication
                .previous
                .iter()
                .find(|s| s.version == version)
                .context("version is not retained")?)
            .clone()
        };
        self.publish_locked(snapshot, &mut publication)
    }

    pub fn publish(&self, snapshot: RuntimeSnapshot) -> Result<()> {
        let mut publication = self.publication.lock().unwrap_or_else(|e| e.into_inner());
        self.publish_locked(snapshot, &mut publication)
    }
    fn publish_locked(
        &self,
        mut snapshot: RuntimeSnapshot,
        publication: &mut Publication,
    ) -> Result<()> {
        validate_engine(&snapshot, {
            #[cfg(feature = "hyper-experimental")]
            {
                self.experimental_hyper
            }
            #[cfg(not(feature = "hyper-experimental"))]
            {
                false
            }
        })?;
        #[cfg(feature = "hyper-experimental")]
        if self.experimental_hyper {
            crate::proxy::hyper::validate(&snapshot)?;
        }
        let current = self.snapshot.load_full();
        ensure!(
            current.listeners == snapshot.listeners,
            "changing listener addresses or TLS/http2 options requires restart"
        );
        snapshot.version = current.version + 1;
        for (name, backend) in &mut snapshot.backends {
            if let Some(previous) = current.backends.get(name)
                && backend.same_config(previous)
            {
                *backend = previous.clone();
            }
        }
        snapshot.reindex();
        #[cfg(feature = "hyper-experimental")]
        if self.experimental_hyper {
            snapshot.hyper = Some(Arc::new(crate::proxy::hyper::Prepared::new(
                &snapshot,
                current.hyper.as_deref(),
                current.hyper.as_ref().unwrap().pool_size,
                current.hyper.as_ref().unwrap().workers,
                current.hyper.as_ref().unwrap().idle_budget.clone(),
                &self.telemetry,
                #[cfg(feature = "http3")]
                current.hyper.as_ref().unwrap().http3_all,
            )?));
            #[cfg(feature = "http3")]
            ensure!(
                current
                    .hyper
                    .as_ref()
                    .unwrap()
                    .quic
                    .keys()
                    .collect::<std::collections::BTreeSet<_>>()
                    == snapshot
                        .hyper
                        .as_ref()
                        .unwrap()
                        .quic
                        .keys()
                        .collect::<std::collections::BTreeSet<_>>(),
                "changing HTTP/3 UDP listeners requires restart"
            );
        }
        snapshot.content_hash = snapshot.fingerprint()?;
        self.audit
            .record("control", "publish", snapshot.version, "validated")?;
        if let Some(durable) = &mut publication.durable {
            durable.record(&snapshot)?;
        }
        crate::logging::configure(snapshot.error_log.clone());
        self.telemetry
            .files
            .configure(snapshot.log_rotation.clone());
        self.telemetry.version.set(snapshot.version as i64);
        self.telemetry.config_info.reset();
        self.telemetry
            .config_info
            .with_label_values(&[&snapshot.content_hash])
            .set(1);
        let ready = snapshot.ready;
        #[cfg(feature = "hyper-experimental")]
        let current = if self.experimental_hyper {
            // History needs configuration, not idle sockets from eight old pools.
            // In-flight requests still own the original snapshot and its clients.
            let mut history = (*current).clone();
            history.hyper = None;
            Arc::new(history)
        } else {
            current
        };
        publication.previous.push_back(current);
        while publication.previous.len() > 8 {
            publication.previous.pop_front();
        }
        self.snapshot.store(Arc::new(snapshot));
        self.telemetry.reloads.inc();
        self.telemetry
            .config_updated
            .set(k8s_openapi::chrono::Utc::now().timestamp() as f64);
        if let Err(e) = self.audit.record(
            "control",
            "publish",
            self.snapshot.load().version,
            "committed",
        ) {
            log::error!("publication audit: {e}");
        }
        self.finish_publication(ready);
        Ok(())
    }
}
struct Certificates {
    shared: Arc<Shared>,
    listener: SocketAddr,
}
#[async_trait]
impl TlsAccept for Certificates {
    async fn certificate_callback(&self, ssl: &mut SslRef) {
        let name = ssl
            .servername(openssl::ssl::NameType::HOST_NAME)
            .unwrap_or("");
        let snapshot = self.shared.snapshot.load();
        if let Some(host) = snapshot.indexed_tls_host(self.listener, name)
            && let Some(cert) = &host.certificate
            && cert.valid_time().is_ok()
        {
            let result = (|| -> Result<()> {
                host.client_auth.configure(ssl)?;
                ext::ssl_use_certificate(ssl, &cert.leaf)?;
                ext::ssl_use_private_key(ssl, &cert.key)?;
                for chain in &cert.chain {
                    ext::ssl_add_chain_cert(ssl, chain)?;
                }
                Ok(())
            })();
            if let Err(e) = result {
                log::error!("TLS certificate callback: {e}");
            }
        }
    }
    async fn handshake_complete_callback(
        &self,
        ssl: &SslRef,
    ) -> Option<Arc<dyn std::any::Any + Send + Sync>> {
        crate::security::mtls::peer(ssl)
    }
}
struct Control {
    shared: Arc<Shared>,
    source: Source,
}
#[async_trait]
impl BackgroundService for Control {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        match &self.source {
            Source::File(path) => {
                let mut hup =
                    match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
                        Ok(s) => s,
                        Err(e) => {
                            log::error!("SIGHUP listener: {e}");
                            return;
                        }
                    };
                loop {
                    tokio::select! {
                        _=shutdown.changed()=>break,
                        signal=hup.recv()=>{
                            if signal.is_none(){break;}
                            let path=path.clone();let compiler=self.shared.compiler.clone();
                            let state=self.shared.clone();
                            let started=std::time::Instant::now();
                            let result=tokio::task::spawn_blocking(move||state.publish(std::sync::Arc::new(config::bundle::Bundle::capture(&path)?).compile(&compiler,0)?)).await;
                            let result=result.context("configuration task failed").and_then(|r|r);
                            self.shared.telemetry.config_update_seconds.with_label_values(&["file",if result.is_ok(){"success"}else{"error"}]).observe(started.elapsed().as_secs_f64());
                            if let Err(e)=result {self.shared.rejected_update(&format!("{e:#}"));self.shared.telemetry.reload_errors.inc();log::error!("configuration rejected; keeping active snapshot: {e:#}");}else{log::info!("configuration reloaded");}
                        }
                    }
                }
            }
            Source::Ingress(options) => {
                let result = std::panic::AssertUnwindSafe(ingress::run(
                    self.shared.clone(),
                    options.clone(),
                    shutdown.clone(),
                ))
                .catch_unwind()
                .await;
                let result = result.unwrap_or_else(|_| Err(anyhow::anyhow!("controller panicked")));
                if let Err(e) = result {
                    log::error!("Ingress controller stopped: {e:#}");
                    self.shared.telemetry.ready.store(false, Ordering::Release);
                    self.shared
                        .telemetry
                        .healthy
                        .store(false, Ordering::Release);
                }
            }
            Source::Gateway(options) => {
                let result = std::panic::AssertUnwindSafe(crate::gateway::run(
                    self.shared.clone(),
                    options.clone(),
                    shutdown.clone(),
                ))
                .catch_unwind()
                .await;
                if !matches!(result, Ok(Ok(()))) {
                    log::error!("Gateway controller stopped: {result:?}");
                    self.shared.telemetry.ready.store(false, Ordering::Release);
                    self.shared
                        .telemetry
                        .healthy
                        .store(false, Ordering::Release);
                }
            }
        }
        self.shared.telemetry.ready.store(false, Ordering::Release);
    }
}

fn validate_engine(snapshot: &RuntimeSnapshot, hyper: bool) -> Result<()> {
    for route in snapshot.hosts.iter().flat_map(|h| &h.routes) {
        ensure!(
            hyper || (!route.settings.http3 && !route.settings.connect_tunnel),
            "http3 and rgnix_connect require --engine hyper"
        );
    }
    Ok(())
}

/// Check configuration compatibility with the selected engine without opening listeners.
pub fn check(snapshot: &RuntimeSnapshot, options: &EngineOptions) -> Result<Engine> {
    let engine = options.resolve()?;
    validate_engine(snapshot, engine == Engine::Hyper)?;
    #[cfg(feature = "hyper-experimental")]
    if engine == Engine::Hyper {
        crate::proxy::hyper::validate(snapshot)?;
    }
    Ok(engine)
}

pub fn serve(
    mut snapshot: RuntimeSnapshot,
    compiler: Arc<Compiler>,
    source: Source,
    admin: SocketAddr,
    limits: Limits,
    otlp: crate::otlp::Options,
    diagnostics: crate::diagnostics::Options,
) -> Result<()> {
    let engine = check(&snapshot, &limits.engine)?;
    log::info!("HTTP engine: {}", engine.name());
    #[cfg(feature = "http3")]
    ensure!(
        !limits.hyper_http3 || engine == Engine::Hyper,
        "--hyper-http3 requires --engine hyper"
    );
    ensure!(
        !limits.report_replicas || !matches!(source, Source::File(_)),
        "report-replicas requires Ingress or Gateway mode"
    );
    ensure!(
        diagnostics.admission_listen.is_some() == diagnostics.admission_tls_cert.is_some()
            && diagnostics.admission_listen.is_some() == diagnostics.admission_tls_key.is_some(),
        "admission-listen requires admission-tls-cert and admission-tls-key"
    );
    ensure!(
        diagnostics.admission_listen.is_none() || !matches!(source, Source::File(_)),
        "admission requires Ingress or Gateway mode"
    );
    let controls = Arc::new(crate::controls::Controls::new(
        diagnostics.clone(),
        limits.clone(),
    )?);
    ensure!(
        diagnostics.history_dir.is_none() || matches!(source, Source::File(_)),
        "history-dir is only supported in standalone mode"
    );
    let audit = Arc::new(crate::audit::Audit::open(
        diagnostics
            .admin_audit_file
            .as_deref()
            .unwrap_or(std::path::Path::new("/dev/stderr")),
    )?);
    let threads = limits.threads;
    ensure!(
        limits.upstream_max_fails <= 1000
            && (1..=3600).contains(&limits.upstream_fail_timeout_secs),
        "upstream-max-fails must be 0..1000 and upstream-fail-timeout-secs 1..3600"
    );
    ensure!(threads > 0 && threads <= 256, "threads must be 1..256");
    ensure!(
        limits.shutdown_grace_seconds <= 3600
            && (1..=86400).contains(&limits.shutdown_timeout_seconds),
        "invalid shutdown grace or timeout"
    );
    ensure!(
        limits.drain_file.as_ref().is_none_or(|p| !p.exists()),
        "drain marker exists at startup; remove it before starting a new process"
    );
    ensure!(
        (1..=65536).contains(&limits.upstream_keepalive_pool_size),
        "upstream keepalive pool size must be 1..65536 per worker"
    );
    ensure!(
        limits.max_inflight > 0 && limits.max_inflight <= 1_000_000,
        "max-inflight must be 1..1000000"
    );
    ensure!(
        limits.max_plugin_instances > 0 && limits.max_plugin_instances <= limits.max_inflight,
        "max-plugin-instances must be 1..max-inflight"
    );
    #[cfg(feature = "http3")]
    let http3_listeners: std::collections::BTreeSet<_> = snapshot
        .listeners
        .iter()
        .filter(|listener| {
            engine == Engine::Hyper
                && listener.tls
                && (limits.hyper_http3
                    || snapshot
                        .hosts
                        .iter()
                        .filter(|h| h.listener == listener.address)
                        .flat_map(|h| &h.routes)
                        .any(|r| r.settings.http3))
        })
        .map(|l| l.address)
        .collect();
    #[cfg(feature = "http3")]
    let http3_shards = http3_listeners.len()
        * (1 + (if threads > 1 { threads } else { 0 }) + (16 / threads).clamp(1, 2));
    #[cfg(not(feature = "http3"))]
    let http3_shards = 0;
    let metric_workers = if engine == Engine::Hyper {
        // Business observations come from H1/H2 workers and H3 runtime threads.
        snapshot.listeners.len() * threads + http3_shards
    } else {
        threads
    };
    let telemetry = Telemetry::with_workers(otlp, metric_workers)?;
    #[cfg(feature = "hyper-experimental")]
    ensure!(
        (1..=1_000_000).contains(&limits.hyper_max_connections),
        "hyper-max-connections must be 1..1000000"
    );
    #[cfg(feature = "hyper-experimental")]
    ensure!(
        [
            limits.hyper_max_connections_per_ip,
            limits.hyper_max_connections_per_listener,
            limits.hyper_max_handshakes,
            limits.hyper_max_handshakes_per_ip
        ]
        .iter()
        .all(|n| *n <= 1_000_000)
            && (1..=3600).contains(&limits.hyper_worker_stall_timeout_seconds),
        "Hyper admission limits must be 0..1000000 and worker stall timeout 1..3600 seconds"
    );
    snapshot.reindex();
    #[cfg(feature = "hyper-experimental")]
    if engine == Engine::Hyper {
        snapshot.hyper = Some(Arc::new(crate::proxy::hyper::Prepared::new(
            &snapshot,
            None,
            limits.upstream_keepalive_pool_size * limits.threads,
            limits.threads,
            hyper_util::client::legacy::IdlePoolBudget::new(
                limits.upstream_keepalive_pool_size * limits.threads,
            ),
            &telemetry,
            #[cfg(feature = "http3")]
            limits.hyper_http3,
        )?));
    }
    snapshot.content_hash = snapshot.fingerprint()?;
    crate::logging::install_files(telemetry.files.clone());
    crate::logging::configure(snapshot.error_log.clone());
    telemetry.files.configure(snapshot.log_rotation.clone());
    telemetry.version.set(snapshot.version as i64);
    telemetry
        .config_info
        .with_label_values(&[&snapshot.content_hash])
        .set(1);
    telemetry
        .ready
        .store(matches!(source, Source::File(_)), Ordering::Release);
    let listeners = snapshot.listeners.clone();
    let pending_listeners = Arc::new(std::sync::atomic::AtomicUsize::new(listeners.len()));
    telemetry.listeners_ready.store(
        engine == Engine::Hyper || listeners.is_empty(),
        Ordering::Release,
    );
    let file_mode = matches!(source, Source::File(_));
    if file_mode {
        telemetry
            .config_updated
            .set(k8s_openapi::chrono::Utc::now().timestamp() as f64);
    }
    let mut publication = Publication::default();
    if let (Some(directory), Source::File(path)) = (&diagnostics.history_dir, &source) {
        let mut durable = crate::history::History::open(directory, path)?;
        durable.record(&snapshot)?;
        publication.durable = Some(durable);
    }
    let shared = Arc::new(Shared {
        #[cfg(feature = "hyper-experimental")]
        experimental_hyper: engine == Engine::Hyper,
        #[cfg(feature = "hyper-experimental")]
        hyper_admission: crate::proxy::hyper::admission::Admission::new(
            &limits,
            listeners.len(),
            telemetry.clone(),
        ),
        fleet: crate::fleet::State::new(limits.report_replicas),
        audit: audit.clone(),
        snapshot: ArcSwap::from_pointee(snapshot),
        compiler,
        telemetry: telemetry.clone(),
        requests: Arc::new(RequestBudget::new(limits.max_inflight)),
        plugins: Arc::new(tokio::sync::Semaphore::new(limits.max_plugin_instances)),
        traffic: Arc::new(crate::traffic::Limiter::default()),
        tenants: Default::default(),
        rollouts: Default::default(),
        mirrors: Arc::new(tokio::sync::Semaphore::new(16)),
        simulations: Arc::new(tokio::sync::Semaphore::new(2)),
        controls,
        metric_results: Mutex::new(Default::default()),
        publication: Mutex::new(publication),
        controller_publication_failed: AtomicBool::new(false),
        file_mode,
        ingress_preview: Mutex::new(None),
        gateway_preview: Mutex::new(None),
        auth_client: reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(std::time::Duration::from_secs(3))
            .timeout(std::time::Duration::from_secs(5))
            .pool_max_idle_per_host(8)
            .build()?,
        upstream_max_fails: limits.upstream_max_fails,
        upstream_fail_timeout: std::time::Duration::from_secs(limits.upstream_fail_timeout_secs),
    });
    Telemetry::observe_runtime(&shared, &limits)?;
    let conf = ServerConf {
        threads,
        upstream_keepalive_pool_size: limits.upstream_keepalive_pool_size,
        work_stealing: false,
        daemon: false,
        // Pingora includes the first attempt in this budget.
        max_retries: 1,
        grace_period_seconds: Some(limits.shutdown_grace_seconds),
        graceful_shutdown_timeout_seconds: Some(limits.shutdown_timeout_seconds),
        // Each no-steal worker owns a blocking pool. Keep cached-file jobs from
        // starving socket polling on a small CPU allocation, and share the
        // former per-service ceiling as the worker count grows.
        max_blocking_threads: Some((16 / threads).clamp(1, 2)),
        ..ServerConf::default()
    };
    let mut server = host::Host::new(conf, shared.clone(), &limits);
    server.add_service(background_service(
        "connection-drain",
        drain::Drain {
            marker: limits.drain_file.clone(),
            telemetry: telemetry.clone(),
        },
    ));
    server.bootstrap();
    for listener in listeners {
        #[cfg(feature = "hyper-experimental")]
        if engine == Engine::Hyper {
            #[cfg(feature = "http3")]
            if http3_listeners.contains(&listener.address) {
                ensure!(
                    !listener.proxy_protocol,
                    "HTTP/3 does not accept PROXY protocol"
                );
                ensure!(
                    listener.address.port() != 0,
                    "HTTP/3 needs a fixed UDP port"
                );
                server.add_service(background_service(
                    &format!("http3-{}", listener.address),
                    crate::proxy::hyper::h3::Listener::bind(shared.clone(), &listener, &limits)?,
                ));
            }
            for worker in crate::proxy::hyper::Listener::bind(shared.clone(), &listener, &limits)? {
                let mut service = background_service(
                    &format!("hyper-{}-{}", listener.address, worker.worker),
                    worker,
                );
                service.threads = Some(1);
                server.add_service(service);
            }
            continue;
        }
        let mut service = pingora::proxy::http_proxy_service(
            &server.configuration,
            Proxy {
                shared: shared.clone(),
                listener: listener.address,
                tls: listener.tls,
            },
        );
        let pending = pending_listeners.clone();
        let listener_telemetry = telemetry.clone();
        service.set_on_listening(move || {
            if pending.fetch_sub(1, Ordering::AcqRel) == 1 {
                listener_telemetry
                    .listeners_ready
                    .store(true, Ordering::Release);
            }
        });
        if !listener.tls && listener.http2 {
            let mut options = pingora::apps::HttpServerOptions::default();
            options.h2c = true;
            service.app_logic_mut().unwrap().server_options = Some(options);
        }
        if listener.tls {
            let mut tls = TlsSettings::with_callbacks(Box::new(Certificates {
                shared: shared.clone(),
                listener: listener.address,
            }))?;
            tls.set_min_proto_version(Some(openssl::ssl::SslVersion::TLS1_2))?;
            if listener.http2 {
                tls.enable_h2();
            }
            service.add_tls_with_settings(&listener.address.to_string(), None, tls);
        } else {
            service.add_tcp(&listener.address.to_string());
        }
        if listener.proxy_protocol {
            service.endpoints().set_pre_tls_callback(Arc::new(
                crate::proxy_protocol::ProxyProtocol {
                    trusted: listener.proxy_trusted.clone(),
                },
            ));
        }
        server.add_service(service);
    }
    let mut admin_service = Service::new(
        "admin".into(),
        crate::diagnostics::Admin {
            shared: shared.clone(),
            audit,
        },
    );
    admin_service.add_tcp(&admin.to_string());
    admin_service.threads = Some(1);
    server.add_service(admin_service);
    if let Some(address) = diagnostics.admission_listen {
        let mut admission = Service::new(
            "admission".into(),
            crate::admission::Admission {
                shared: shared.clone(),
                controller_user: diagnostics.admission_controller_user.clone(),
            },
        );
        let certificate = crate::admission::tls::ReloadingCertificate::new(
            diagnostics.admission_tls_cert.clone().unwrap(),
            diagnostics.admission_tls_key.clone().unwrap(),
            &shared.telemetry.registry,
        )?;
        admission.add_tls_with_settings(
            &address.to_string(),
            None,
            TlsSettings::with_callbacks(Box::new(certificate.clone()))?,
        );
        server.add_service(background_service("admission-certificates", certificate));
        server.add_service(admission);
    }
    server.add_service(background_service(
        "upstream-maintenance",
        crate::maintenance::Maintenance(shared.clone()),
    ));
    server.add_service(background_service(
        "access-policy-watch",
        crate::controls::Watch(shared.clone()),
    ));
    server.add_service(background_service(
        "rollout-metrics",
        crate::rollout::metrics::Poller(shared.clone()),
    ));
    server.add_service(background_service("control", Control { shared, source }));
    let result = server.run();
    if let Some(exporter) = &telemetry.otlp {
        exporter.shutdown();
    }
    if let Some(exporter) = &telemetry.traces {
        exporter.shutdown();
    }
    telemetry.files.shutdown();
    result?;
    Ok(())
}

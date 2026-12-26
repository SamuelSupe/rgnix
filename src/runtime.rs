use crate::{config, ingress, model::RuntimeSnapshot, script::Compiler, telemetry::Telemetry};
mod drain;
mod engine;
mod host;
use anyhow::{Context, Result, ensure};
use arc_swap::ArcSwap;
use async_trait::async_trait;
pub use engine::{Engine, EngineOptions};
use futures::FutureExt;
pub(crate) mod http;
mod service;
use service::background_service;
pub use service::{BackgroundService, ShutdownWatch};
use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

pub(crate) mod budget;
pub use budget::{RequestBudget, RequestPermit};

pub(crate) struct WorkerSnapshot(pub(crate) Arc<RuntimeSnapshot>);

impl std::ops::Deref for WorkerSnapshot {
    type Target = RuntimeSnapshot;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

static NEXT_SHARED_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

struct WorkerSnapshotCache {
    shared_id: u64,
    seq: u64,
    snap: Arc<WorkerSnapshot>,
}

thread_local! {
    static WORKER_SNAPSHOT_CACHE: std::cell::RefCell<Option<WorkerSnapshotCache>> =
        const { std::cell::RefCell::new(None) };
}

pub(crate) fn max_admission_concurrency() -> usize {
    std::env::var("RGNIX_MAX_ADMISSION_CONCURRENCY")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map_or(32, |v| v.clamp(1, 512))
}

pub struct Shared {
    shared_id: u64,
    pub(crate) hyper_admission: Arc<crate::proxy::hyper::admission::Admission>,
    pub(crate) fleet: crate::fleet::State,
    pub audit: Arc<crate::audit::Audit>,
    pub snapshot: ArcSwap<RuntimeSnapshot>,
    pub(crate) snapshot_seq: std::sync::atomic::AtomicU64,
    pub compiler: Arc<Compiler>,
    pub(crate) artifacts: Arc<crate::script::artifact::ArtifactStore>,
    pub(crate) rcu: Arc<crate::script::rcu::RcuDomain>,
    pub telemetry: Arc<Telemetry>,
    pub requests: Arc<RequestBudget>,
    pub(crate) upload_temp_remaining: Option<Arc<std::sync::atomic::AtomicU64>>,
    pub plugins: Arc<tokio::sync::Semaphore>,
    pub traffic: Arc<crate::traffic::Limiter>,
    pub tenants: crate::tenancy::Tenants,
    pub rollouts: crate::rollout::Rollouts,
    pub mirrors: Arc<tokio::sync::Semaphore>,
    pub simulations: Arc<tokio::sync::Semaphore>,
    pub admission_validations: Arc<tokio::sync::Semaphore>,
    pub controls: Arc<crate::controls::Controls>,
    pub metric_results:
        Mutex<std::collections::BTreeMap<String, crate::rollout::metrics::Observation>>,
    publication: Mutex<Publication>,
    controller_publication_failed: AtomicBool,
    pub file_mode: bool,
    pub config_dir: Option<PathBuf>,
    pub(crate) ingress_preview: Mutex<Option<crate::ingress::PreviewInput>>,
    pub(crate) gateway_preview: Mutex<Option<crate::gateway::PreviewInput>>,
    pub auth_client: reqwest::Client,
    pub rls_client: Arc<crate::traffic::rls::Client>,
    pub upstream_max_fails: usize,
    pub upstream_fail_timeout: std::time::Duration,
    pub(crate) ban_client: Arc<crate::xdp::handoff::BanClient>,
    pub(crate) taint: Arc<crate::defense::taint::TaintTable>,
    pub(crate) taint_gossip: Arc<crate::defense::gossip::TaintGossip>,
    pub(crate) response_feedback: Arc<crate::defense::taint::ResponseFeedbackTracker>,
    pub(crate) forensic_ring: Arc<crate::defense::forensic::ForensicRing>,
    pub(crate) tarpits: Arc<crate::defense::deception::TarpitBudget>,
    pub(crate) io_uring: crate::io_uring::RuntimeConfig,
}
#[derive(Clone, clap::Args)]
pub struct Limits {
    #[command(flatten)]
    pub engine: EngineOptions,
    /// Maximum accepted Hyper connections across listeners, including TLS handshakes and tunnels.
    #[arg(long, default_value_t = 16384)]
    pub hyper_max_connections: usize,
    /// Per-source IP connection limit; 0 selects min(process limit / 4, 1024).
    #[arg(long, default_value_t = 0)]
    pub hyper_max_connections_per_ip: usize,
    /// Per-listener connection limit; 0 divides the process limit across listeners.
    #[arg(long, default_value_t = 0)]
    pub hyper_max_connections_per_listener: usize,
    /// Pending TLS/QUIC handshakes and initial TCP requests; 0 selects an automatic limit.
    #[arg(long, default_value_t = 0)]
    pub hyper_max_handshakes: usize,
    /// Pending handshakes/initial requests per source IP; 0 selects an automatic limit.
    #[arg(long, default_value_t = 0)]
    pub hyper_max_handshakes_per_ip: usize,
    /// A stale native runtime heartbeat makes healthz and readyz fail.
    #[arg(long, default_value_t = 5)]
    pub hyper_worker_stall_timeout_seconds: u64,
    /// Sample native reactor and independent-thread wakeup delay every 1 ms for diagnostics.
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
    /// Maximum combined length of live upload temporary files (bytes or k/m/g); 0 is unlimited.
    #[arg(long, default_value = "0", value_parser = crate::config::size)]
    pub max_upload_temp_bytes: u64,
    #[arg(long, default_value_t = 32)]
    pub max_plugin_instances: usize,
    /// Maximum concurrent background traffic mirror requests process-wide.
    #[arg(long, env = "RGNIX_MAX_MIRRORS", default_value_t = 64)]
    pub max_mirrors: usize,
    #[arg(long, default_value_t = 3)]
    pub upstream_max_fails: usize,
    #[arg(long, default_value_t = 10)]
    pub upstream_fail_timeout_secs: u64,
    /// Require OpenSSL (>= 3.5 LTS) and rustls X25519MLKEM768 support at startup.
    #[arg(long, env = "RGNIX_REQUIRE_PQC")]
    pub require_pqc: bool,
    /// Linux io_uring async file I/O mode: auto (probe and fallback), on (fail-fast), or off.
    #[arg(long, value_enum, env = "RGNIX_IO_URING", default_value_t = crate::io_uring::Mode::Auto)]
    pub io_uring: crate::io_uring::Mode,
    /// Per-worker io_uring submission queue entries (power of two, 64..=16384).
    #[arg(long, env = "RGNIX_IO_URING_ENTRIES", default_value_t = 1024)]
    pub io_uring_entries: u32,
    /// Experimental Linux io_uring network I/O mode (multishot accept/recv, provided buffer ring, send): off, auto, or on.
    #[arg(long, value_enum, env = "RGNIX_IO_URING_NET", default_value_t = crate::io_uring::Mode::Off)]
    pub io_uring_net: crate::io_uring::Mode,
    /// Per-worker io_uring provided buffer ring entries (power of two, 64..=4096; 16 KiB each).
    #[arg(long, env = "RGNIX_IO_URING_BUF_RING_ENTRIES", default_value_t = 256)]
    pub io_uring_buf_ring_entries: u16,
    /// Enable zero-copy TCP send (IORING_OP_SEND_ZC) for large writes (>= 16 KiB) when io_uring network I/O is active.
    #[arg(long, env = "RGNIX_IO_URING_SEND_ZC", default_value_t = false)]
    pub io_uring_send_zc: bool,
    /// Maximum concurrent asynchronous deception tarpit streams process-wide.
    #[arg(long, default_value_t = crate::defense::deception::DEFAULT_MAX_TARPIT_CONCURRENT)]
    pub max_tarpit_concurrent: usize,
    /// Maximum capacity of the dual-scope sharded TTL taint table.
    #[arg(long, default_value_t = crate::defense::taint::DEFAULT_TAINT_CAPACITY)]
    pub taint_table_capacity: usize,
    /// Optional UDP bind address enabling HMAC-authenticated multi-replica taint gossip sync.
    #[arg(long, env = "RGNIX_DEFENSE_GOSSIP_BIND")]
    pub defense_gossip_bind: Option<SocketAddr>,
    /// UDP port used when targeting peer Gateway Pods discovered via Kubernetes EndpointSlice.
    #[arg(long, env = "RGNIX_DEFENSE_GOSSIP_PORT", default_value_t = crate::defense::gossip::DEFAULT_GOSSIP_PORT)]
    pub defense_gossip_port: u16,
    /// Optional comma-separated static peer UDP addresses for taint gossip sync.
    #[arg(long, env = "RGNIX_DEFENSE_GOSSIP_PEERS", value_delimiter = ',')]
    pub defense_gossip_peers: Vec<SocketAddr>,
    /// Optional 32..=4096 byte shared secret file authenticating taint gossip packets and canary cookies.
    #[arg(long, env = "RGNIX_DEFENSE_GOSSIP_SECRET_FILE")]
    pub defense_gossip_secret_file: Option<PathBuf>,
    #[command(flatten)]
    pub ebpf: crate::xdp::handoff::EbpfHandoffArgs,
}
#[cfg(test)]
impl Limits {
    pub(crate) fn for_test() -> Self {
        Self {
            engine: EngineOptions {
                engine: Some(Engine::Hyper),
            },
            hyper_max_connections: 1024,
            hyper_max_connections_per_ip: 0,
            hyper_max_connections_per_listener: 0,
            hyper_max_handshakes: 0,
            hyper_max_handshakes_per_ip: 0,
            hyper_worker_stall_timeout_seconds: 5,
            hyper_wakeup_probe: false,
            #[cfg(feature = "http3")]
            hyper_http3: false,
            drain_file: None,
            shutdown_grace_seconds: 5,
            shutdown_timeout_seconds: 25,
            report_replicas: false,
            tenant_policy_file: None,
            rollout_metrics_file: None,
            threads: 1,
            upstream_keepalive_pool_size: 16,
            max_inflight: 64,
            max_upload_temp_bytes: 0,
            max_plugin_instances: 8,
            max_mirrors: 64,
            upstream_max_fails: 1,
            upstream_fail_timeout_secs: 60,
            require_pqc: false,
            io_uring: crate::io_uring::Mode::Auto,
            io_uring_entries: 1024,
            io_uring_net: crate::io_uring::Mode::Off,
            io_uring_buf_ring_entries: 256,
            io_uring_send_zc: false,
            max_tarpit_concurrent: crate::defense::deception::DEFAULT_MAX_TARPIT_CONCURRENT,
            taint_table_capacity: crate::defense::taint::DEFAULT_TAINT_CAPACITY,
            defense_gossip_bind: None,
            defense_gossip_port: crate::defense::gossip::DEFAULT_GOSSIP_PORT,
            defense_gossip_peers: vec![],
            defense_gossip_secret_file: None,
            ebpf: crate::xdp::handoff::EbpfHandoffArgs::default(),
        }
    }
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
    #[inline]
    pub(crate) fn worker_snapshot(&self) -> Arc<WorkerSnapshot> {
        let shared_id = self.shared_id;
        let seq = self.snapshot_seq.load(Ordering::Acquire);
        let mut evicted: Option<Arc<WorkerSnapshot>> = None;
        let result = WORKER_SNAPSHOT_CACHE.try_with(|cell| {
            let mut slot = cell.borrow_mut();
            if let Some(entry) = slot.as_mut()
                && entry.shared_id == shared_id
            {
                if entry.seq == seq {
                    return entry.snap.clone();
                }
                entry.seq = seq;
                let fresh = Arc::new(WorkerSnapshot(self.snapshot.load_full()));
                evicted = Some(std::mem::replace(&mut entry.snap, fresh.clone()));
                return fresh;
            }
            let snap = Arc::new(WorkerSnapshot(self.snapshot.load_full()));
            if let Some(prev) = slot.replace(WorkerSnapshotCache {
                shared_id,
                seq,
                snap: snap.clone(),
            }) {
                evicted = Some(prev.snap);
            }
            snap
        });
        drop(evicted);
        result.unwrap_or_else(|_| Arc::new(WorkerSnapshot(self.snapshot.load_full())))
    }

    #[inline]
    pub(crate) fn evict_stale_worker_snapshot(&self) {
        let shared_id = self.shared_id;
        let seq = self.snapshot_seq.load(Ordering::Acquire);
        let evicted = WORKER_SNAPSHOT_CACHE
            .try_with(|cell| {
                let mut slot = cell.borrow_mut();
                if slot
                    .as_ref()
                    .is_some_and(|entry| entry.shared_id == shared_id && entry.seq != seq)
                {
                    slot.take()
                } else {
                    None
                }
            })
            .ok()
            .flatten();
        drop(evicted);
    }

    pub(crate) fn clear_worker_snapshot(&self) {
        let shared_id = self.shared_id;
        let evicted = WORKER_SNAPSHOT_CACHE
            .try_with(|cell| {
                let mut slot = cell.borrow_mut();
                if slot
                    .as_ref()
                    .is_some_and(|entry| entry.shared_id == shared_id)
                {
                    slot.take()
                } else {
                    None
                }
            })
            .ok()
            .flatten();
        drop(evicted);
    }

    #[cfg(test)]
    pub(crate) fn for_test(snapshot: RuntimeSnapshot) -> Arc<Self> {
        Self::for_test_plugins(snapshot, 8)
    }

    #[cfg(test)]
    pub(crate) fn for_test_plugins(mut snapshot: RuntimeSnapshot, max_plugins: usize) -> Arc<Self> {
        let limits = Limits::for_test();
        let telemetry = Telemetry::with_workers(
            crate::otlp::Options {
                otlp_logs_endpoint: None,
                otlp_traces_endpoint: None,
                trace_sample_ratio: 0.0,
            },
            4,
        )
        .unwrap();
        snapshot.reindex();
        snapshot.hyper = Some(Arc::new(
            crate::proxy::hyper::Prepared::new(
                &snapshot,
                None,
                16,
                1,
                hyper_util::client::legacy::IdlePoolBudget::new(16),
                &telemetry,
                #[cfg(feature = "http3")]
                false,
            )
            .unwrap(),
        ));
        snapshot.content_hash = snapshot.fingerprint().unwrap();
        let diagnostics = crate::diagnostics::Options {
            admin_token_file: None,
            admin_read_token_file: None,
            admin_users_file: None,
            admin_audit_file: None,
            admin_tls_cert: None,
            admin_tls_key: None,
            history_dir: None,
            history_migrate_from: None,
            admission_listen: None,
            admission_tls_cert: None,
            admission_tls_key: None,
            admission_client_ca: None,
            admission_controller_user: None,
        };
        let controls =
            Arc::new(crate::controls::Controls::new(diagnostics, limits.clone()).unwrap());
        Arc::new(Self {
            shared_id: NEXT_SHARED_ID.fetch_add(1, Ordering::Relaxed),
            hyper_admission: crate::proxy::hyper::admission::Admission::new(
                &limits,
                snapshot.listeners.len().max(1),
                telemetry.clone(),
            ),
            fleet: crate::fleet::State::new(false),
            audit: Arc::new(
                crate::audit::Audit::open(std::path::Path::new("/dev/stderr")).unwrap(),
            ),
            snapshot: ArcSwap::from_pointee(snapshot),
            snapshot_seq: std::sync::atomic::AtomicU64::new(1),
            compiler: Arc::new(crate::script::Compiler::for_runtime(max_plugins).unwrap()),
            artifacts: Arc::new(crate::script::artifact::ArtifactStore::new()),
            rcu: Arc::new(crate::script::rcu::RcuDomain::new()),
            telemetry: telemetry.clone(),
            requests: Arc::new(RequestBudget::new(64)),
            upload_temp_remaining: None,
            plugins: Arc::new(tokio::sync::Semaphore::new(max_plugins)),
            traffic: Arc::new(crate::traffic::Limiter::default()),
            tenants: Default::default(),
            rollouts: Default::default(),
            mirrors: Arc::new(tokio::sync::Semaphore::new(4)),
            simulations: Arc::new(tokio::sync::Semaphore::new(2)),
            admission_validations: Arc::new(tokio::sync::Semaphore::new(8)),
            controls,
            metric_results: Mutex::new(Default::default()),
            publication: Mutex::new(Publication::default()),
            file_mode: true,
            config_dir: None,
            ingress_preview: Mutex::new(None),
            gateway_preview: Mutex::new(None),
            auth_client: {
                crate::tls_policy::init_crypto_provider();
                reqwest::Client::builder().no_proxy().build().unwrap()
            },
            rls_client: Arc::new(crate::traffic::rls::Client::with_max_inflight(
                limits.max_inflight.clamp(128, 4096),
            )),
            upstream_max_fails: 1,
            upstream_fail_timeout: std::time::Duration::from_secs(60),
            controller_publication_failed: AtomicBool::new(false),
            ban_client: Arc::new(crate::xdp::handoff::BanClient::disabled()),
            taint: Arc::new(crate::defense::taint::TaintTable::default()),
            taint_gossip: crate::defense::gossip::TaintGossip::disabled(),
            response_feedback: Arc::new(crate::defense::taint::ResponseFeedbackTracker::default()),
            forensic_ring: Arc::new(crate::defense::forensic::ForensicRing::default()),
            tarpits: Arc::new(crate::defense::deception::TarpitBudget::with_gauge(
                crate::defense::deception::DEFAULT_MAX_TARPIT_CONCURRENT,
                Some(telemetry.defense_tarpit_active.clone()),
            )),
            io_uring: crate::io_uring::RuntimeConfig::disabled(),
        })
    }

    pub(crate) fn preview(&self) -> Self {
        Self {
            shared_id: NEXT_SHARED_ID.fetch_add(1, Ordering::Relaxed),
            hyper_admission: self.hyper_admission.clone(),
            fleet: Default::default(),
            audit: self.audit.clone(),
            snapshot: ArcSwap::from(self.snapshot.load_full()),
            snapshot_seq: std::sync::atomic::AtomicU64::new(1),
            compiler: crate::script::Compiler::new()
                .map(Arc::new)
                .unwrap_or_else(|_| self.compiler.clone()),
            artifacts: Arc::new(crate::script::artifact::ArtifactStore::preview_only()),
            rcu: self.rcu.clone(),
            telemetry: self.telemetry.clone(),
            requests: Arc::new(RequestBudget::new(1)),
            upload_temp_remaining: self.upload_temp_remaining.clone(),
            plugins: Arc::new(tokio::sync::Semaphore::new(1)),
            traffic: Default::default(),
            tenants: Default::default(),
            rollouts: Default::default(),
            mirrors: Arc::new(tokio::sync::Semaphore::new(1)),
            simulations: Arc::new(tokio::sync::Semaphore::new(1)),
            admission_validations: Arc::new(tokio::sync::Semaphore::new(1)),
            controls: self.controls.clone(),
            metric_results: Mutex::new(Default::default()),
            publication: Mutex::new(Publication::default()),
            controller_publication_failed: AtomicBool::new(false),
            file_mode: self.file_mode,
            config_dir: self.config_dir.clone(),
            ingress_preview: Mutex::new(None),
            gateway_preview: Mutex::new(None),
            auth_client: self.auth_client.clone(),
            rls_client: self.rls_client.clone(),
            upstream_max_fails: self.upstream_max_fails,
            upstream_fail_timeout: self.upstream_fail_timeout,
            ban_client: Arc::new(crate::xdp::handoff::BanClient::disabled()),
            taint: self.taint.clone(),
            taint_gossip: self.taint_gossip.clone(),
            response_feedback: self.response_feedback.clone(),
            forensic_ring: self.forensic_ring.clone(),
            tarpits: self.tarpits.clone(),
            io_uring: self.io_uring.clone(),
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
        let mut snapshot = if let Some(durable) = &publication.durable {
            durable.restore(&self.compiler, version)?
        } else {
            (**publication
                .previous
                .iter()
                .find(|s| s.version == version)
                .context("version is not retained")?)
            .clone()
        };
        // Do not undo an explicit rollback on the next file-watch tick.
        snapshot.defense_watch_baseline = snapshot.defense_file_digests();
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
        crate::proxy::hyper::validate(&snapshot)?;
        let current = self.snapshot.load_full();
        ensure!(
            crate::model::Listener::same_bindings(&current.listeners, &snapshot.listeners),
            "changing listener addresses or TLS/http2 options requires restart"
        );
        snapshot.version = current.version + 1;
        crate::backend::Backend::reuse_on_reload(&mut snapshot.backends, &current.backends);
        snapshot.reindex();
        {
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
        if self.file_mode {
            let previous = {
                // History needs configuration, not idle sockets from eight old pools.
                // In-flight requests still own the original snapshot and its clients.
                let mut history = (*current).clone();
                history.hyper = None;
                Arc::new(history)
            };
            publication.previous.push_back(previous);
            while publication.previous.len() > 8 {
                if let Some(evicted) = publication.previous.pop_front() {
                    self.rcu.advance_and_retire(evicted);
                }
            }
        }
        snapshot.hyper.as_ref().unwrap().commit_zone_configs();
        let committed = Arc::new(snapshot);
        self.telemetry.prune_labels_for_snapshot(&committed);
        self.snapshot.store(committed);
        self.snapshot_seq.fetch_add(1, Ordering::Release);
        self.rcu.advance_and_retire(current);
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
struct Control {
    shared: Arc<Shared>,
    source: Source,
}

async fn reload_bundle(
    shared: &Arc<Shared>,
    path: &std::path::Path,
    watch: Option<Arc<RuntimeSnapshot>>,
) {
    let src = if watch.is_some() {
        "defense_file"
    } else {
        "file"
    };
    let (p, c, st, t0) = (
        path.to_path_buf(),
        shared.compiler.clone(),
        shared.clone(),
        std::time::Instant::now(),
    );
    let res = tokio::task::spawn_blocking(move || -> Result<bool> {
        if let Some(current) = &watch
            && current.defense_file_digests() == current.defense_watch_baseline
        {
            return Ok(false);
        }
        let candidate = config::bundle::Bundle::load(&p, &c, 0)?;
        let mut publication = st.publication.lock().unwrap_or_else(|e| e.into_inner());
        // A rollback while compiling invalidates this watch event.
        if let Some(current) = watch
            && current.version != st.snapshot.load().version
        {
            return Ok(false);
        }
        st.publish_locked(candidate, &mut publication)?;
        Ok(true)
    })
    .await
    .context("configuration task failed")
    .and_then(|r| r);
    if matches!(res, Ok(false)) {
        return;
    }
    shared
        .telemetry
        .config_update_seconds
        .with_label_values(&[src, if res.is_ok() { "success" } else { "error" }])
        .observe(t0.elapsed().as_secs_f64());
    if let Err(e) = res {
        shared.rejected_update(&format!("{e:#}"));
        shared.telemetry.reload_errors.inc();
        log::error!("{src} reload rejected; keeping active snapshot: {e:#}");
    } else {
        log::info!("{src} reloaded");
    }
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
                let mut watch = tokio::time::interval(std::time::Duration::from_secs(1));
                watch.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        _ = shutdown.changed() => break,
                        _ = watch.tick() => {
                            let current = self.shared.snapshot.load_full();
                            if !current.watched_defense_files.is_empty() {
                                reload_bundle(&self.shared, path, Some(current)).await;
                            }
                        }
                        sig = hup.recv() => {
                            if sig.is_none() { break; }
                            reload_bundle(&self.shared, path, None).await;
                        }
                    }
                }
            }
            Source::Ingress(_) | Source::Gateway(_) => {
                let (name, result) = match &self.source {
                    Source::Ingress(options) => (
                        "Ingress",
                        std::panic::AssertUnwindSafe(ingress::run(
                            self.shared.clone(),
                            options.clone(),
                            shutdown.clone(),
                        ))
                        .catch_unwind()
                        .await,
                    ),
                    Source::Gateway(options) => (
                        "Gateway",
                        std::panic::AssertUnwindSafe(crate::gateway::run(
                            self.shared.clone(),
                            options.clone(),
                            shutdown.clone(),
                        ))
                        .catch_unwind()
                        .await,
                    ),
                    Source::File(_) => unreachable!(),
                };
                if let Err(e) =
                    result.unwrap_or_else(|_| Err(anyhow::anyhow!("controller panicked")))
                {
                    log::error!("{name} controller stopped: {e:#}");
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

/// Validate the Hyper configuration without opening listeners.
pub fn check(snapshot: &RuntimeSnapshot, options: &EngineOptions) -> Result<Engine> {
    let engine = options.resolve()?;
    crate::proxy::hyper::validate(snapshot)?;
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
    let caps = crate::tls_policy::CryptoCapabilities::detect();
    if limits.require_pqc {
        caps.verify_require_pqc()?;
    }
    crate::io_uring::validate_entries(limits.io_uring_entries)?;
    crate::io_uring::validate_buf_ring_entries(limits.io_uring_buf_ring_entries)?;
    let io_uring_report = crate::io_uring::probe_with_net(
        limits.io_uring,
        limits.io_uring_net,
        limits.io_uring_entries,
        limits.io_uring_buf_ring_entries,
        limits.io_uring_send_zc,
    )?;
    if io_uring_report.available {
        log::info!(
            "io_uring enabled (entries={}, single_issuer={}, openat2={}, net={}, buf_ring={}, send_zc={})",
            limits.io_uring_entries,
            io_uring_report.single_issuer,
            io_uring_report.op_openat2,
            io_uring_report.net_available,
            io_uring_report.buf_ring,
            io_uring_report.send_zc_active,
        );
    } else if limits.io_uring == crate::io_uring::Mode::Auto
        && io_uring_report.reason != "disabled"
        && io_uring_report.reason != "feature_disabled"
    {
        log::warn!(
            "io_uring unavailable ({}); falling back to tokio blocking file I/O",
            io_uring_report.reason
        );
    }
    if !io_uring_report.net_available
        && limits.io_uring_net == crate::io_uring::Mode::Auto
        && io_uring_report.net_reason != "disabled"
        && io_uring_report.net_reason != "feature_disabled"
    {
        log::warn!(
            "io_uring network I/O unavailable ({}); falling back to epoll network I/O",
            io_uring_report.net_reason
        );
    }
    log::info!("HTTP engine: {}", engine.name());
    ensure!(
        !limits.report_replicas || !matches!(source, Source::File(_)),
        "report-replicas requires Ingress or Gateway mode"
    );
    ensure!(
        diagnostics.admin_tls_cert.is_some() == diagnostics.admin_tls_key.is_some(),
        "admin-tls-cert and admin-tls-key must be provided together"
    );
    ensure!(
        diagnostics.admission_listen.is_some() == diagnostics.admission_tls_cert.is_some()
            && diagnostics.admission_listen.is_some() == diagnostics.admission_tls_key.is_some(),
        "admission-listen requires admission-tls-cert and admission-tls-key"
    );
    ensure!(
        diagnostics.admission_client_ca.is_none() || diagnostics.admission_listen.is_some(),
        "admission-client-ca requires admission-listen"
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
        diagnostics.history_migrate_from.is_none() || diagnostics.history_dir.is_some(),
        "history-migrate-from requires history-dir"
    );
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
    ensure!(
        (1..=65536).contains(&limits.max_mirrors),
        "max-mirrors must be 1..65536"
    );
    #[cfg(feature = "http3")]
    let http3_listeners: std::collections::BTreeSet<_> = snapshot
        .listeners
        .iter()
        .filter(|listener| {
            listener.tls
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
        * (1 + (if threads > 1 { threads } else { 0 }) + host::http3_blocking_threads(threads));
    #[cfg(not(feature = "http3"))]
    let http3_shards = 0;
    let metric_workers = snapshot.listeners.len() * threads + http3_shards;
    let telemetry = Telemetry::with_workers(otlp, metric_workers)?;
    telemetry.data_plane.record_io_uring_probe(
        io_uring_report.available,
        io_uring_report.reason,
        io_uring_report.net_available,
        io_uring_report.net_reason,
    );
    let io_uring = crate::io_uring::RuntimeConfig::from_probe_with_modes(
        limits.io_uring_entries,
        limits.io_uring_buf_ring_entries,
        limits.io_uring,
        limits.io_uring_net,
        io_uring_report,
    );
    ensure!(
        (1..=1_000_000).contains(&limits.hyper_max_connections),
        "hyper-max-connections must be 1..1000000"
    );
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
    {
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
    telemetry.listeners_ready.store(true, Ordering::Release);
    let file_mode = matches!(source, Source::File(_));
    let config_dir = match &source {
        Source::File(path) => path
            .canonicalize()
            .ok()
            .and_then(|p| p.parent().map(std::path::Path::to_path_buf)),
        _ => None,
    };
    if file_mode {
        telemetry
            .config_updated
            .set(k8s_openapi::chrono::Utc::now().timestamp() as f64);
    }
    let mut publication = Publication::default();
    if let (Some(directory), Source::File(path)) = (&diagnostics.history_dir, &source) {
        let migrate_from = diagnostics
            .history_migrate_from
            .as_deref()
            .map(std::path::absolute)
            .transpose()?;
        let mut durable =
            crate::history::History::open_with_migration(directory, path, migrate_from.as_deref())?;
        durable.record(&snapshot)?;
        publication.durable = Some(durable);
    }
    let (ban_client, ban_rx, ban_sock_path) =
        crate::xdp::handoff::BanClient::spawn(limits.ebpf.ebpf_ban_socket.clone());
    let cluster_key = match &limits.defense_gossip_secret_file {
        Some(path) => crate::defense::gossip::load_cluster_secret(path)?,
        None => {
            ensure!(
                limits.defense_gossip_bind.is_none(),
                "defense-gossip-bind requires --defense-gossip-secret-file"
            );
            rand::random()
        }
    };
    let taint = Arc::new(crate::defense::taint::TaintTable::with_cluster_key(
        limits.taint_table_capacity,
        cluster_key,
    ));
    let (taint_gossip, gossip_task) = match limits.defense_gossip_bind {
        Some(bind) => {
            let std_sock = std::net::UdpSocket::bind(bind)
                .with_context(|| format!("bind defense gossip UDP socket {bind}"))?;
            std_sock.set_nonblocking(true)?;
            let (gossip, rx) = crate::defense::gossip::TaintGossip::prepare(
                bind,
                limits.defense_gossip_port,
                limits.defense_gossip_peers.clone(),
                &taint,
            );
            (gossip, Some((std_sock, rx)))
        }
        None => (crate::defense::gossip::TaintGossip::disabled(), None),
    };
    let shared = Arc::new(Shared {
        shared_id: NEXT_SHARED_ID.fetch_add(1, Ordering::Relaxed),
        hyper_admission: crate::proxy::hyper::admission::Admission::new(
            &limits,
            listeners.len(),
            telemetry.clone(),
        ),
        fleet: crate::fleet::State::new(limits.report_replicas),
        audit: audit.clone(),
        snapshot: ArcSwap::from_pointee(snapshot),
        snapshot_seq: std::sync::atomic::AtomicU64::new(1),
        compiler,
        artifacts: Arc::new(crate::script::artifact::ArtifactStore::new()),
        rcu: Arc::new(crate::script::rcu::RcuDomain::new()),
        telemetry: telemetry.clone(),
        requests: Arc::new(RequestBudget::new(limits.max_inflight)),
        upload_temp_remaining: (limits.max_upload_temp_bytes != 0).then(|| {
            Arc::new(std::sync::atomic::AtomicU64::new(
                limits.max_upload_temp_bytes,
            ))
        }),
        plugins: Arc::new(tokio::sync::Semaphore::new(limits.max_plugin_instances)),
        traffic: Arc::new(crate::traffic::Limiter::default()),
        tenants: Default::default(),
        rollouts: Default::default(),
        mirrors: Arc::new(tokio::sync::Semaphore::new(limits.max_mirrors)),
        simulations: Arc::new(tokio::sync::Semaphore::new(2)),
        admission_validations: Arc::new(tokio::sync::Semaphore::new(max_admission_concurrency())),
        controls,
        metric_results: Mutex::new(Default::default()),
        publication: Mutex::new(publication),
        controller_publication_failed: AtomicBool::new(false),
        file_mode,
        config_dir,
        ingress_preview: Mutex::new(None),
        gateway_preview: Mutex::new(None),
        auth_client: {
            crate::tls_policy::init_crypto_provider();
            reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(std::time::Duration::from_secs(3))
                .timeout(std::time::Duration::from_secs(5))
                .pool_max_idle_per_host(8)
                .build()?
        },
        rls_client: Arc::new(crate::traffic::rls::Client::with_max_inflight(
            limits.max_inflight.clamp(128, 4096),
        )),
        upstream_max_fails: limits.upstream_max_fails,
        upstream_fail_timeout: std::time::Duration::from_secs(limits.upstream_fail_timeout_secs),
        ban_client,
        taint,
        taint_gossip,
        response_feedback: Arc::new(crate::defense::taint::ResponseFeedbackTracker::default()),
        forensic_ring: Arc::new(crate::defense::forensic::ForensicRing::default()),
        tarpits: Arc::new(crate::defense::deception::TarpitBudget::with_gauge(
            limits.max_tarpit_concurrent,
            Some(telemetry.defense_tarpit_active.clone()),
        )),
        io_uring,
    });
    Telemetry::observe_runtime(&shared, &limits)?;
    let mut server = host::Host::new(shared.clone(), &limits);
    server.add_service(background_service(
        "connection-drain",
        drain::Drain {
            marker: limits.drain_file.clone(),
            telemetry: telemetry.clone(),
        },
    ));
    for listener in listeners {
        {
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
                let mut h3_service = background_service(
                    &format!("http3-{}", listener.address),
                    crate::proxy::hyper::h3::Listener::bind(shared.clone(), &listener, &limits)?,
                );
                h3_service.threads = Some(limits.threads);
                server.add_service(h3_service);
            }
            for worker in crate::proxy::hyper::Listener::bind(shared.clone(), &listener, &limits)? {
                let mut service = background_service(
                    &format!("hyper-{}-{}", listener.address, worker.worker),
                    worker,
                );
                service.threads = Some(1);
                service.use_io_uring = true;
                server.add_service(service);
            }
        }
    }
    let admin_cert = match (&diagnostics.admin_tls_cert, &diagnostics.admin_tls_key) {
        (Some(cert), Some(key)) => Some(crate::admission::tls::ReloadingCertificate::new_for(
            cert.clone(),
            key.clone(),
            &shared.telemetry.registry,
            "admin",
        )?),
        _ => None,
    };
    let mut admin_service = background_service(
        "admin",
        http::Listener::bind(
            admin,
            crate::diagnostics::Admin {
                shared: shared.clone(),
                audit,
            },
            admin_cert.clone().map(|cert| ("admin", cert)),
            admin_cert.as_ref().map(|_| shared.telemetry.clone()),
        )?,
    );
    admin_service.threads = Some(1);
    if let Some(cert) = admin_cert {
        server.add_service(background_service("admin-certificates", cert));
    }
    server.add_service(admin_service);
    if let Some(address) = diagnostics.admission_listen {
        let certificate = crate::admission::tls::ReloadingCertificate::new(
            diagnostics.admission_tls_cert.clone().unwrap(),
            diagnostics.admission_tls_key.clone().unwrap(),
            &shared.telemetry.registry,
        )?;
        let mut admission = background_service(
            "admission",
            http::Listener::bind_with_client_ca(
                address,
                crate::admission::Admission {
                    shared: shared.clone(),
                    controller_user: diagnostics.admission_controller_user.clone(),
                },
                Some(("admission", certificate.clone())),
                diagnostics.admission_client_ca.as_deref(),
                Some(shared.telemetry.clone()),
            )?,
        );
        admission.threads = Some(1);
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
    if let Some((std_sock, rx)) = gossip_task {
        server.add_service(background_service(
            "defense-taint-gossip",
            TaintGossipService {
                socket: Mutex::new(Some(std_sock)),
                secret: crate::defense::gossip::derive_gossip_key(&cluster_key),
                origin_id: rand::random(),
                taint: shared.taint.clone(),
                peers: shared.taint_gossip.peers.clone(),
                rx: Mutex::new(Some(rx)),
                telemetry: telemetry.clone(),
            },
        ));
    }
    server.add_service(background_service("control", Control { shared, source }));
    if let (Some(rx), Some(path)) = (ban_rx, ban_sock_path) {
        server.add_service(background_service(
            "ebpf-bans",
            BanDispatcher {
                path,
                rx: Mutex::new(Some(rx)),
            },
        ));
    }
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

struct TaintGossipService {
    socket: Mutex<Option<std::net::UdpSocket>>,
    secret: [u8; 32],
    origin_id: u64,
    taint: Arc<crate::defense::taint::TaintTable>,
    peers: Arc<crate::defense::gossip::GossipPeers>,
    rx: Mutex<Option<tokio::sync::mpsc::Receiver<crate::defense::gossip::GossipEvent>>>,
    telemetry: Arc<Telemetry>,
}

#[async_trait]
impl BackgroundService for TaintGossipService {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let std_sock = self.socket.lock().ok().and_then(|mut g| g.take());
        let rx = self.rx.lock().ok().and_then(|mut g| g.take());
        let (Some(std_sock), Some(rx)) = (std_sock, rx) else {
            let _ = shutdown.changed().await;
            return;
        };
        let Ok(sock) = tokio::net::UdpSocket::from_std(std_sock) else {
            log::error!("defense taint gossip failed to register UDP socket");
            let _ = shutdown.changed().await;
            return;
        };
        crate::defense::gossip::run_gossip_loop(
            sock,
            self.secret,
            self.origin_id,
            self.taint.clone(),
            self.peers.clone(),
            rx,
            Some(self.telemetry.clone()),
            shutdown,
        )
        .await;
    }
}

struct BanDispatcher {
    path: PathBuf,
    rx: Mutex<Option<crate::xdp::handoff::BanReceiver>>,
}

#[async_trait]
impl BackgroundService for BanDispatcher {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let Some(rx) = self.rx.lock().ok().and_then(|mut g| g.take()) else {
            let _ = shutdown.changed().await;
            return;
        };
        tokio::select! {
            _ = crate::xdp::handoff::BanClient::run_dispatcher(self.path.clone(), rx) => {}
            _ = shutdown.changed() => {}
        }
    }
}

#[cfg(test)]
mod rcu_hot_reload_tests {
    use super::*;
    use crate::model::{Action, Listener, PathMatch, Route, VirtualHost};
    use crate::script::{Decision, PluginConfig, RequestData};
    use std::sync::Weak;

    #[tokio::test]
    async fn defense_watch_tracks_committed_bytes_through_retry_rollback_and_restart() -> Result<()>
    {
        use crate::{config::bundle::Bundle, defense::DefenseMode, history::History};
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("rgnix.conf");
        let policy = dir.path().join("policy.json");
        let history_dir = dir.path().join("history");
        let config = "http { server { listen 127.0.0.1:18080; rgnix_defense_policy policy.json; location / { return 200 ok; } } }";
        let mode = |snapshot: &RuntimeSnapshot| {
            snapshot.hosts[0].routes[0]
                .settings
                .defense
                .as_ref()
                .unwrap()
                .policy
                .mode
        };
        let compiler = Compiler::new()?;
        std::fs::write(&path, config)?;
        std::fs::write(&policy, r#"{"mode":"off"}"#)?;
        let captured = Arc::new(Bundle::capture(&path)?);
        // A second filesystem write lands between capture and publication.
        std::fs::write(&policy, r#"{"mode":"observe"}"#)?;
        let first = captured.compile(&compiler, 1)?;
        assert!(first.watched_defense_files.contains(&policy));
        assert_eq!(mode(&first), DefenseMode::Off);
        let original_hash = first.content_hash.clone();
        let mut history = History::open(&history_dir, &path)?;
        history.record(&first)?;
        let shared = Shared::for_test(first);
        shared.publication.lock().unwrap().durable = Some(history);
        let stale_watch = shared.snapshot.load_full();
        let watch = || reload_bundle(&shared, &path, Some(shared.snapshot.load_full()));

        // A rejected candidate must not acknowledge the policy edit.
        std::fs::write(&path, "http {")?;
        watch().await;
        assert_eq!(shared.snapshot.load().version, 1);
        std::fs::write(&path, config)?;
        watch().await;
        let second = shared.snapshot.load_full();
        assert_eq!(second.version, 2);
        assert_eq!(mode(&second), DefenseMode::Observe);
        assert_ne!(second.content_hash, original_hash);
        shared.rollback(1)?;
        reload_bundle(&shared, &path, Some(stale_watch)).await;
        watch().await;
        let rolled_back = shared.snapshot.load_full();
        assert_eq!(rolled_back.version, 3);
        assert_eq!(rolled_back.content_hash, original_hash);
        assert_eq!(mode(&rolled_back), DefenseMode::Off);
        drop(shared);

        std::fs::remove_file(&policy)?;
        let restarted = crate::history::initial(&path, Some(&history_dir), &compiler)?;
        assert_eq!(mode(&restarted), DefenseMode::Off);
        assert_eq!(restarted.content_hash, original_hash);
        let shared = Shared::for_test(restarted);
        std::fs::write(&policy, r#"{"mode":"enforce"}"#)?;
        reload_bundle(&shared, &path, Some(shared.snapshot.load_full())).await;
        assert_eq!(mode(&shared.snapshot.load()), DefenseMode::Enforce);
        Ok(())
    }

    #[test]
    fn reload_keeps_inflight_leases_across_new_transports_and_changed_endpoints() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("limits.conf");
        let compiler = crate::script::Compiler::new().unwrap();
        let load = |port: u16, extra: &str, limit: usize| {
            std::fs::write(&path, format!(
                "http {{
                    upstream app {{ server 127.0.0.1:{port}; rgnix_max_inflight {limit}; }}
                    server {{ listen 127.0.0.1:18266; location / {{ proxy_pass http://app; }} {extra} }}
                }}"
            )).unwrap();
            crate::config::load(&path, &compiler, 1).unwrap()
        };
        let tls = "location /tls { proxy_pass https://app; }";
        let shared = Shared::for_test(load(8080, "", 1));
        let lease = shared.snapshot.load().backends["http://app"]
            .select("")
            .unwrap();
        for port in [8080, 8081] {
            shared.publish(load(port, tls, 1)).unwrap();
            let current = shared.snapshot.load();
            for key in ["app", "http://app", "https://app"] {
                assert!(
                    current.backends[key].select("").is_none(),
                    "{key} port {port}"
                );
            }
        }
        drop(lease);
        let current = shared.snapshot.load();
        let next = current.backends["https://app"].select("").unwrap();
        assert_eq!(next.address.port(), 8081);
        assert!(current.backends["http://app"].select("").is_none());

        let shared = Shared::for_test(load(8080, "", 0));
        let active = shared.snapshot.load().backends["http://app"]
            .select("")
            .unwrap();
        shared.publish(load(8080, tls, 0)).unwrap();
        shared.publish(load(8080, tls, 1)).unwrap();
        let current = shared.snapshot.load();
        assert!(current.backends["https://app"].select("").is_none());
        drop(active);
        assert!(current.backends["https://app"].select("").is_some());
    }

    #[test]
    fn rcu_50_hot_reloads_reclaim_old_wasm_modules_and_configs_zero_leak() {
        let listener_addr: SocketAddr = "127.0.0.1:18090".parse().unwrap();
        let mut initial = RuntimeSnapshot::empty(vec![Listener {
            address: listener_addr,
            tls: false,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }]);
        initial.reindex();
        let shared = Shared::for_test(initial);
        let worker_reg = shared.rcu.register_worker();

        let mut old_scripts: Vec<Weak<crate::script::CompiledScript>> = Vec::new();
        let mut old_configs: Vec<Weak<PluginConfig>> = Vec::new();

        for ver in 0..50u64 {
            let src = format!("function on_request() return resp.reply(200, \"ver-{ver}\") end");
            let script = shared.compiler.from_bytes(src.as_bytes(), false).unwrap();
            let cfg = Arc::new(
                PluginConfig::from_json_bytes(format!("{{\"v\":{ver}}}").as_bytes()).unwrap(),
            );
            old_scripts.push(Arc::downgrade(&script));
            old_configs.push(Arc::downgrade(&cfg));

            let route = Arc::new(Route {
                metrics: Default::default(),
                id: format!("r-{ver}"),
                namespace: None,
                tenant: None,
                rollout: None,
                matcher: PathMatch::NginxPrefix("/".into()),
                action: Action::Return {
                    status: 200,
                    text: "ok".into(),
                },
                settings: Default::default(),
                script: Some(script),
                plugin_config: Some(cfg),
                allowed_backends: Default::default(),
            });
            let mut snap = RuntimeSnapshot::empty(vec![Listener {
                address: listener_addr,
                tls: false,
                http2: false,
                proxy_protocol: false,
                proxy_trusted: vec![],
                tls_policy: Default::default(),
            }]);
            snap.hosts.push(VirtualHost {
                listener: listener_addr,
                names: vec![String::new()],
                default: true,
                ingress: false,
                routes: vec![route],
                rewrites: vec![],
            });
            snap.reindex();
            shared.publish(snap).unwrap();
            // Worker runs quiescent tick + even an endless-loop fuel trap doesn't wedge epoch progression.
            let loop_trap = shared
                .compiler
                .from_bytes(b"function on_request() while true do end end", false)
                .unwrap();
            assert!(loop_trap.request(RequestData::default()).is_err());
            let _ = shared.worker_snapshot();
            worker_reg.quiescent();
        }

        // Wait for grace period and verify all 49 superseded modules + configs are reclaimed (zero leaks).
        assert!(shared.rcu.synchronize(std::time::Duration::from_secs(1)));
        // Clear worker thread-local snapshot cache by advancing once more and verifying old refs dropped.
        assert!(matches!(
            shared.worker_snapshot().0.hosts[0].routes[0]
                .script
                .as_ref()
                .unwrap()
                .request(RequestData::default())
                .unwrap()
                .1
                .decision,
            Decision::Reply { status: 200, .. }
        ));
        // `file_mode` intentionally retains at most 8 previous snapshots in rollback history
        // (`publication.previous`); every older evicted module and config (`0..41`) must reclaim.
        let leaked_evicted_scripts = old_scripts[..41]
            .iter()
            .filter(|w| w.strong_count() > 0)
            .count();
        let leaked_evicted_configs = old_configs[..41]
            .iter()
            .filter(|w| w.strong_count() > 0)
            .count();
        let retained_scripts = old_scripts[..49]
            .iter()
            .filter(|w| w.strong_count() > 0)
            .count();
        let retained_configs = old_configs[..49]
            .iter()
            .filter(|w| w.strong_count() > 0)
            .count();
        assert_eq!(
            leaked_evicted_scripts, 0,
            "evicted retired Wasm modules must reclaim after RCU grace period"
        );
        assert_eq!(
            leaked_evicted_configs, 0,
            "evicted retired PluginConfigs must reclaim after RCU grace period"
        );
        assert!(retained_scripts <= 8 && retained_configs <= 8);
    }

    #[test]
    fn idle_listener_worker_does_not_pin_superseded_snapshots_across_reloads() {
        let listener_a: SocketAddr = "127.0.0.1:18091".parse().unwrap();
        let listener_b: SocketAddr = "127.0.0.1:18092".parse().unwrap();
        let listeners = vec![
            Listener {
                address: listener_a,
                tls: false,
                http2: false,
                proxy_protocol: false,
                proxy_trusted: vec![],
                tls_policy: Default::default(),
            },
            Listener {
                address: listener_b,
                tls: false,
                http2: false,
                proxy_protocol: false,
                proxy_trusted: vec![],
                tls_policy: Default::default(),
            },
        ];
        let mut initial = RuntimeSnapshot::empty(listeners.clone());
        initial.reindex();
        let shared = Shared::for_test(initial);

        // Simulate an idle listener worker thread that served one initial request, then stays idle
        // while its periodic RCU/eviction ticker runs (mirroring runtime::host::run).
        let (warmed_tx, warmed_rx) = std::sync::mpsc::channel();
        let (stop_tx, stop_rx) = std::sync::mpsc::channel();
        let idle_shared = shared.clone();
        let idle_thread = std::thread::spawn(move || {
            let rcu_reg = idle_shared.rcu.register_worker();
            // Handle one request on the idle listener, populating its thread-local snapshot cache.
            let snap = idle_shared.worker_snapshot();
            assert_eq!(snap.version, 0);
            drop(snap);
            warmed_tx.send(()).unwrap();
            while stop_rx.try_recv().is_err() {
                idle_shared.evict_stale_worker_snapshot();
                rcu_reg.quiescent();
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            idle_shared.clear_worker_snapshot();
        });
        warmed_rx.recv().unwrap();

        let active_rcu = shared.rcu.register_worker();
        let mut old_prepared: Vec<Weak<crate::proxy::hyper::Prepared>> = Vec::new();
        old_prepared.push(Arc::downgrade(
            shared.worker_snapshot().hyper.as_ref().unwrap(),
        ));

        // Perform 16 reloads while only the active worker calls worker_snapshot().
        for ver in 1..=16u64 {
            let mut snap = RuntimeSnapshot::empty(listeners.clone());
            snap.hosts.push(VirtualHost {
                listener: listener_a,
                names: vec![String::new()],
                default: true,
                ingress: false,
                routes: vec![Arc::new(Route {
                    metrics: Default::default(),
                    id: format!("reload-{ver}"),
                    namespace: None,
                    tenant: None,
                    rollout: None,
                    matcher: PathMatch::NginxPrefix("/".into()),
                    action: Action::Return {
                        status: 200,
                        text: format!("v{ver}"),
                    },
                    settings: Default::default(),
                    script: None,
                    plugin_config: None,
                    allowed_backends: Default::default(),
                })],
                rewrites: vec![],
            });
            snap.reindex();
            shared.publish(snap).unwrap();
            let current = shared.worker_snapshot();
            if ver < 16 {
                old_prepared.push(Arc::downgrade(current.hyper.as_ref().unwrap()));
            }
            drop(current);
            active_rcu.quiescent();
        }

        // Wait for the idle thread's periodic tick (without ever sending it another request).
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while std::time::Instant::now() < deadline {
            active_rcu.quiescent();
            shared.rcu.try_reclaim();
            if shared.rcu.retired_len() == 0 && old_prepared.iter().all(|w| w.strong_count() == 0) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(15));
        }

        let leaked = old_prepared.iter().filter(|w| w.strong_count() > 0).count();
        assert_eq!(
            shared.rcu.retired_len(),
            0,
            "idle listener must not block RCU epoch reclamation"
        );
        assert_eq!(
            leaked, 0,
            "all 16 superseded Prepared snapshots (and their WorkerCache fds) must be reclaimed while the other listener is idle"
        );

        let _ = stop_tx.send(());
        idle_thread.join().unwrap();
        shared.clear_worker_snapshot();
    }
}

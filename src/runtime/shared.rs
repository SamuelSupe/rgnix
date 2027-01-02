use super::{Limits, RequestBudget};
use crate::{model::RuntimeSnapshot, script::Compiler, telemetry::Telemetry};
use anyhow::{Context, Result, ensure};
use arc_swap::ArcSwap;
use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

pub(crate) struct WorkerSnapshot(pub(crate) Arc<RuntimeSnapshot>, pub(crate) u64);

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

#[derive(Default)]
pub(super) struct Publication {
    pub(super) previous: std::collections::VecDeque<Arc<RuntimeSnapshot>>,
    pub(super) failures: std::collections::VecDeque<String>,
    pub(super) durable: Option<crate::history::History>,
}

pub(super) struct SharedInit<'a> {
    pub(super) limits: &'a Limits,
    pub(super) listener_count: usize,
    pub(super) snapshot: RuntimeSnapshot,
    pub(super) compiler: Arc<Compiler>,
    pub(super) telemetry: Arc<Telemetry>,
    pub(super) audit: Arc<crate::audit::Audit>,
    pub(super) controls: Arc<crate::controls::Controls>,
    pub(super) publication: Publication,
    pub(super) file_mode: bool,
    pub(super) config_dir: Option<PathBuf>,
    pub(super) ban_client: Arc<crate::xdp::handoff::BanClient>,
    pub(super) taint: Arc<crate::defense::taint::TaintTable>,
    pub(super) taint_gossip: Arc<crate::defense::gossip::TaintGossip>,
    pub(super) acme: Option<Arc<crate::acme::AcmeState>>,
    pub(super) admin_ui: bool,
    pub(super) io_uring: crate::io_uring::RuntimeConfig,
    pub(super) max_plugins: usize,
    pub(super) max_mirrors: usize,
    pub(super) max_admission: usize,
    pub(super) metric_provider: Option<Arc<dyn crate::rollout::metrics::MetricProvider>>,
}

pub struct Shared {
    shared_id: u64,
    pub(crate) hyper_admission: Arc<crate::proxy::hyper::admission::Admission>,
    #[cfg(feature = "kubernetes")]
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
    pub metric_provider: Option<Arc<dyn crate::rollout::metrics::MetricProvider>>,
    pub metric_results:
        Mutex<std::collections::BTreeMap<String, crate::rollout::metrics::Observation>>,
    pub(super) publication: Mutex<Publication>,
    controller_publication_failed: AtomicBool,
    pub file_mode: bool,
    pub config_dir: Option<PathBuf>,
    #[cfg(feature = "kubernetes")]
    pub(crate) ingress_preview: Mutex<Option<crate::ingress::PreviewInput>>,
    #[cfg(feature = "kubernetes")]
    pub(crate) gateway_preview: Mutex<Option<crate::gateway::PreviewInput>>,
    auth_client: Arc<std::sync::OnceLock<crate::http_client::Client>>,
    pub rls_client: Arc<crate::traffic::rls::Client>,
    pub upstream_max_fails: usize,
    pub upstream_fail_timeout: std::time::Duration,
    pub(crate) ban_client: Arc<crate::xdp::handoff::BanClient>,
    pub(crate) taint: Arc<crate::defense::taint::TaintTable>,
    pub(crate) taint_gossip: Arc<crate::defense::gossip::TaintGossip>,
    pub(crate) response_feedback: Arc<crate::defense::taint::ResponseFeedbackTracker>,
    pub(crate) forensic_ring: Arc<crate::defense::forensic::ForensicRing>,
    pub(crate) tarpits: Arc<crate::defense::deception::TarpitBudget>,
    pub(crate) shadow_writes: Arc<crate::defense::shadow::ShadowWriteStore>,
    pub(crate) kya_nonces: Arc<crate::defense::kya::KyaNonceCache>,
    pub(crate) deception_delays: Arc<tokio::sync::Semaphore>,
    pub(crate) acme: Option<Arc<crate::acme::AcmeState>>,
    pub(crate) admin_ui: bool,
    pub(crate) io_uring: crate::io_uring::RuntimeConfig,
}

impl Shared {
    /// Returns `true` when `name` is handled by a static metric gate in `controls`
    /// or by a registered custom [`crate::rollout::metrics::MetricProvider`].
    pub fn has_metric_gate(&self, controls: &crate::controls::State, name: &str) -> bool {
        controls.metrics.gates.contains_key(name)
            || self
                .metric_provider
                .as_ref()
                .is_some_and(|provider| provider.handles_gate(name))
    }

    /// Lazily constructs the shared `crate::http_client::Client` used by `auth_request` and
    /// rollout metric gates so deployments without external auth never load system
    /// root CAs or TLS client pools at startup.
    pub fn auth_client(&self) -> &crate::http_client::Client {
        self.auth_client.get_or_init(|| {
            crate::tls_policy::init_crypto_provider();
            let connect_secs =
                super::env_parse_clamped("RGNIX_AUTH_CONNECT_TIMEOUT_SECS", 3u64, 1, 30);
            let request_secs =
                super::env_parse_clamped("RGNIX_AUTH_REQUEST_TIMEOUT_SECS", 30u64, 1, 300);
            let idle_per_host =
                super::env_parse_clamped("RGNIX_AUTH_POOL_IDLE_PER_HOST", 8usize, 1, 256);
            let respect_proxy = std::env::var("RGNIX_AUTH_RESPECT_PROXY")
                .ok()
                .is_some_and(|v| {
                    matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on")
                });
            let mut builder = crate::http_client::Client::builder()
                .redirect(crate::http_client::redirect::Policy::none())
                .connect_timeout(std::time::Duration::from_secs(connect_secs))
                .timeout(std::time::Duration::from_secs(request_secs))
                .pool_max_idle_per_host(idle_per_host);
            if !respect_proxy {
                builder = builder.no_proxy();
            }
            builder.build().expect("build auth HTTP client")
        })
    }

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
                let fresh = Arc::new(WorkerSnapshot(self.snapshot.load_full(), seq));
                evicted = Some(std::mem::replace(&mut entry.snap, fresh.clone()));
                return fresh;
            }
            let snap = Arc::new(WorkerSnapshot(self.snapshot.load_full(), seq));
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
        result.unwrap_or_else(|_| Arc::new(WorkerSnapshot(self.snapshot.load_full(), seq)))
    }

    #[inline]
    fn take_worker_snapshot(&self, only_if_stale: bool) {
        let shared_id = self.shared_id;
        let seq = only_if_stale.then(|| self.snapshot_seq.load(Ordering::Acquire));
        let evicted = WORKER_SNAPSHOT_CACHE
            .try_with(|cell| {
                let mut slot = cell.borrow_mut();
                if slot.as_ref().is_some_and(|entry| {
                    entry.shared_id == shared_id && seq.is_none_or(|s| entry.seq != s)
                }) {
                    slot.take()
                } else {
                    None
                }
            })
            .ok()
            .flatten();
        drop(evicted);
    }

    #[inline]
    pub(crate) fn evict_stale_worker_snapshot(&self) {
        self.take_worker_snapshot(true);
    }

    pub(crate) fn clear_worker_snapshot(&self) {
        self.take_worker_snapshot(false);
    }

    #[cfg(test)]
    pub(crate) fn for_test(snapshot: RuntimeSnapshot) -> Arc<Self> {
        Self::for_test_plugins(snapshot, 8)
    }

    #[cfg(test)]
    pub(crate) fn for_test_plugins(snapshot: RuntimeSnapshot, max_plugins: usize) -> Arc<Self> {
        let telemetry = Telemetry::with_workers(
            crate::otlp::Options {
                otlp_logs_endpoint: None,
                otlp_traces_endpoint: None,
                trace_sample_ratio: 0.0,
            },
            4,
        )
        .unwrap();
        Self::for_test_with_telemetry(snapshot, max_plugins, telemetry)
    }

    #[cfg(test)]
    pub(crate) fn for_test_with_extensions(
        mut snapshot: RuntimeSnapshot,
        controls: Arc<crate::controls::Controls>,
        audit: Arc<crate::audit::Audit>,
    ) -> Arc<Self> {
        let telemetry = Telemetry::with_workers(
            crate::otlp::Options {
                otlp_logs_endpoint: None,
                otlp_traces_endpoint: None,
                trace_sample_ratio: 0.0,
            },
            4,
        )
        .unwrap();
        let limits = Limits::for_test();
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
        let acme = snapshot.acme_state.clone();
        Self::new_arc(SharedInit {
            limits: &limits,
            listener_count: snapshot.listeners.len().max(1),
            snapshot,
            compiler: Arc::new(crate::script::Compiler::for_runtime(8).unwrap()),
            telemetry,
            audit,
            controls,
            publication: Publication::default(),
            file_mode: true,
            config_dir: None,
            ban_client: Arc::new(crate::xdp::handoff::BanClient::disabled()),
            taint: Arc::new(crate::defense::taint::TaintTable::default()),
            taint_gossip: crate::defense::gossip::TaintGossip::disabled(),
            acme,
            admin_ui: true,
            io_uring: crate::io_uring::RuntimeConfig::disabled(),
            max_plugins: 8,
            max_mirrors: 4,
            max_admission: 8,
            metric_provider: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn for_test_with_telemetry(
        mut snapshot: RuntimeSnapshot,
        max_plugins: usize,
        telemetry: Arc<Telemetry>,
    ) -> Arc<Self> {
        let limits = Limits::for_test();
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
        let controls = Arc::new(
            crate::controls::Controls::new(crate::diagnostics::Options::default(), limits.clone())
                .unwrap(),
        );
        let acme = snapshot.acme_state.clone();
        Self::new_arc(SharedInit {
            limits: &limits,
            listener_count: snapshot.listeners.len().max(1),
            snapshot,
            compiler: Arc::new(crate::script::Compiler::for_runtime(max_plugins).unwrap()),
            telemetry,
            audit: Arc::new(
                crate::audit::Audit::open(std::path::Path::new("/dev/stderr")).unwrap(),
            ),
            controls,
            publication: Publication::default(),
            file_mode: true,
            config_dir: None,
            ban_client: Arc::new(crate::xdp::handoff::BanClient::disabled()),
            taint: Arc::new(crate::defense::taint::TaintTable::default()),
            taint_gossip: crate::defense::gossip::TaintGossip::disabled(),
            acme,
            admin_ui: true,
            io_uring: crate::io_uring::RuntimeConfig::disabled(),
            max_plugins,
            max_mirrors: 4,
            max_admission: 8,
            metric_provider: None,
        })
    }

    pub(super) fn new_arc(init: SharedInit<'_>) -> Arc<Self> {
        init.telemetry.experiments.publish(&init.snapshot);
        Arc::new(Self {
            shared_id: NEXT_SHARED_ID.fetch_add(1, Ordering::Relaxed),
            hyper_admission: crate::proxy::hyper::admission::Admission::new(
                init.limits,
                init.listener_count,
                init.telemetry.clone(),
            ),
            #[cfg(feature = "kubernetes")]
            fleet: crate::fleet::State::new(init.limits.report_replicas),
            audit: init.audit,
            snapshot: ArcSwap::from_pointee(init.snapshot),
            snapshot_seq: std::sync::atomic::AtomicU64::new(1),
            compiler: init.compiler,
            artifacts: Arc::new(crate::script::artifact::ArtifactStore::new()),
            rcu: Arc::new(crate::script::rcu::RcuDomain::new()),
            telemetry: init.telemetry.clone(),
            requests: Arc::new(RequestBudget::new(init.limits.max_inflight)),
            upload_temp_remaining: (init.limits.max_upload_temp_bytes != 0).then(|| {
                Arc::new(std::sync::atomic::AtomicU64::new(
                    init.limits.max_upload_temp_bytes,
                ))
            }),
            plugins: Arc::new(tokio::sync::Semaphore::new(init.max_plugins)),
            traffic: {
                let limiter = crate::traffic::Limiter::default();
                limiter.set_capacity(init.limits.rate_limit_table_capacity.clamp(1024, 4_194_304));
                Arc::new(limiter)
            },
            tenants: Default::default(),
            rollouts: Default::default(),
            mirrors: Arc::new(tokio::sync::Semaphore::new(init.max_mirrors)),
            simulations: Arc::new(tokio::sync::Semaphore::new(
                crate::runtime::max_concurrent_simulations(),
            )),
            admission_validations: Arc::new(tokio::sync::Semaphore::new(init.max_admission)),
            controls: init.controls,
            metric_provider: init.metric_provider,
            metric_results: Mutex::new(Default::default()),
            publication: Mutex::new(init.publication),
            controller_publication_failed: AtomicBool::new(false),
            file_mode: init.file_mode,
            config_dir: init.config_dir,
            #[cfg(feature = "kubernetes")]
            ingress_preview: Mutex::new(None),
            #[cfg(feature = "kubernetes")]
            gateway_preview: Mutex::new(None),
            auth_client: Arc::new(std::sync::OnceLock::new()),
            rls_client: Arc::new(crate::traffic::rls::Client::with_max_inflight(
                crate::runtime::env_parse_clamped(
                    "RGNIX_RLS_MAX_INFLIGHT",
                    init.limits.max_inflight.clamp(128, 4096),
                    16,
                    65_536,
                ),
            )),
            upstream_max_fails: init.limits.upstream_max_fails,
            upstream_fail_timeout: std::time::Duration::from_secs(
                init.limits.upstream_fail_timeout_secs,
            ),
            ban_client: init.ban_client,
            taint: init.taint,
            taint_gossip: init.taint_gossip,
            response_feedback: Arc::new(
                crate::defense::taint::ResponseFeedbackTracker::with_capacity(
                    crate::runtime::env_parse_clamped(
                        "RGNIX_DEFENSE_RF_CAPACITY",
                        (init.limits.taint_table_capacity / 4).clamp(16_384, 1_048_576),
                        1024,
                        2_097_152,
                    ),
                ),
            ),
            forensic_ring: Arc::new(crate::defense::forensic::ForensicRing::new(
                init.limits.forensic_ring_capacity,
            )),
            tarpits: Arc::new(crate::defense::deception::TarpitBudget::with_gauge(
                init.limits.max_tarpit_concurrent,
                Some(init.telemetry.defense_tarpit_active.clone()),
            )),
            shadow_writes: Arc::new(crate::defense::shadow::ShadowWriteStore::default()),
            kya_nonces: Arc::new(crate::defense::kya::KyaNonceCache::default()),
            deception_delays: Arc::new(tokio::sync::Semaphore::new(
                crate::defense::deception::DEFAULT_MAX_DECEPTION_DELAY_CONCURRENT,
            )),
            acme: init.acme,
            admin_ui: init.admin_ui,
            io_uring: init.io_uring,
        })
    }

    pub(crate) fn preview(&self) -> Self {
        Self {
            shared_id: NEXT_SHARED_ID.fetch_add(1, Ordering::Relaxed),
            hyper_admission: self.hyper_admission.clone(),
            #[cfg(feature = "kubernetes")]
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
            metric_provider: self.metric_provider.clone(),
            metric_results: Mutex::new(Default::default()),
            publication: Mutex::new(Publication::default()),
            controller_publication_failed: AtomicBool::new(false),
            file_mode: self.file_mode,
            config_dir: self.config_dir.clone(),
            #[cfg(feature = "kubernetes")]
            ingress_preview: Mutex::new(None),
            #[cfg(feature = "kubernetes")]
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
            shadow_writes: self.shadow_writes.clone(),
            kya_nonces: self.kya_nonces.clone(),
            deception_delays: self.deception_delays.clone(),
            acme: self.acme.clone(),
            admin_ui: self.admin_ui,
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
        #[cfg(feature = "kubernetes")]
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
        let version = self.publish_locked(snapshot, &mut publication)?;
        drop(publication);
        self.record_publish_committed(version);
        Ok(())
    }

    pub fn publish(&self, snapshot: RuntimeSnapshot) -> Result<()> {
        let mut publication = self.publication.lock().unwrap_or_else(|e| e.into_inner());
        let version = self.publish_locked(snapshot, &mut publication)?;
        drop(publication);
        self.record_publish_committed(version);
        Ok(())
    }

    pub(super) fn record_publish_committed(&self, version: u64) {
        if let Err(e) = self
            .audit
            .record("control", "publish", version, "committed")
        {
            log::error!("publication audit: {e}");
        }
    }

    pub(super) fn publish_locked(
        &self,
        mut snapshot: RuntimeSnapshot,
        publication: &mut Publication,
    ) -> Result<u64> {
        crate::proxy::hyper::validate(&snapshot)?;
        let current = self.snapshot.load_full();
        ensure!(
            crate::model::Listener::same_bindings(&current.listeners, &snapshot.listeners),
            "changing listener addresses or TLS/http2 options requires restart"
        );
        snapshot.version = current.version + 1;
        snapshot.acme_state = self.acme.clone();
        if let Some(state) = &self.acme {
            state.hydrate_hosts(&mut snapshot.certificates);
        }
        crate::backend::Backend::reuse_on_reload(&mut snapshot.backends, &current.backends);
        snapshot.reindex();
        let prev_hyper = current.hyper.as_ref().unwrap();
        let next_hyper = Arc::new(crate::proxy::hyper::Prepared::new(
            &snapshot,
            Some(prev_hyper.as_ref()),
            prev_hyper.pool_size,
            prev_hyper.workers,
            prev_hyper.idle_budget.clone(),
            &self.telemetry,
            #[cfg(feature = "http3")]
            prev_hyper.http3_all,
        )?);
        #[cfg(feature = "http3")]
        ensure!(
            prev_hyper
                .quic
                .keys()
                .collect::<std::collections::BTreeSet<_>>()
                == next_hyper
                    .quic
                    .keys()
                    .collect::<std::collections::BTreeSet<_>>(),
            "changing HTTP/3 UDP listeners requires restart"
        );
        snapshot.hyper = Some(next_hyper);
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
            let keep_prev = crate::history::max_revisions().saturating_sub(1);
            publication.previous.push_back(previous);
            while publication.previous.len() > keep_prev {
                if let Some(evicted) = publication.previous.pop_front() {
                    self.rcu.advance_and_retire(evicted);
                }
            }
        }
        snapshot.hyper.as_ref().unwrap().commit_zone_configs();
        let committed = Arc::new(snapshot);
        // Pre-prune retired labels BEFORE exposing the new snapshot so workers serving
        // `committed` never observe a full registry and latch `_overflow` in `OnceLock`.
        self.telemetry.prune_labels_for_snapshot(&committed);
        self.telemetry.experiments.publish(&committed);
        self.snapshot.store(committed.clone());
        self.snapshot_seq.fetch_add(1, Ordering::Release);
        // Post-prune sweeps any retired label re-inserted by an in-flight request from
        // `current` during the transition window (fast no-op when nothing changed).
        self.telemetry.prune_labels_for_snapshot(&committed);
        self.rcu.advance_and_retire(current);
        self.telemetry.reloads.inc();
        self.telemetry
            .config_updated
            .set(chrono::Utc::now().timestamp() as f64);
        let committed_version = committed.version;
        self.finish_publication(ready);
        Ok(committed_version)
    }

    pub(crate) fn refresh_acme_certificates(&self, state: &crate::acme::AcmeState) {
        let mut publication = self.publication.lock().unwrap_or_else(|e| e.into_inner());
        if self.publication_failed() {
            return;
        }
        let current = self.snapshot.load_full();
        let mut updated = (*current).clone();
        updated.hyper = None;
        let published = if state.hydrate_hosts(&mut updated.certificates) {
            match self.publish_locked(updated, &mut publication) {
                Ok(version) => Some(version),
                Err(e) => {
                    log::error!("ACME certificate snapshot refresh failed: {e:#}");
                    None
                }
            }
        } else {
            None
        };
        drop(publication);
        if let Some(version) = published {
            self.record_publish_committed(version);
        }
    }
}

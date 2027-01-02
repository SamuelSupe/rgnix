use super::service::background_service;
use super::shared::{Publication, SharedInit};
use super::{
    BackgroundService, Engine, EngineOptions, Limits, Shared, ShutdownWatch, Source, drain, host,
    http, max_admission_concurrency,
};
#[cfg(feature = "kubernetes")]
use crate::ingress;
use crate::{config, model::RuntimeSnapshot, script::Compiler, telemetry::Telemetry};
use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
#[cfg(feature = "kubernetes")]
use futures::FutureExt;
use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex, atomic::Ordering},
};

/// Runs all low-frequency control & housekeeping tasks concurrently on a single
/// `current_thread` Tokio runtime instead of spawning 6-9 separate OS threads,
/// Tokio reactors, epoll fds, and jemalloc tcaches.
struct ControlGroup {
    shared: Option<Arc<Shared>>,
    tasks: Mutex<Vec<(String, Arc<dyn BackgroundService>)>>,
}

impl ControlGroup {
    fn new(shared: Option<Arc<Shared>>) -> Self {
        Self {
            shared,
            tasks: Mutex::new(Vec::new()),
        }
    }

    fn push(&self, name: impl Into<String>, task: impl BackgroundService + 'static) {
        self.push_arc(name, Arc::new(task));
    }

    fn push_arc(&self, name: impl Into<String>, task: Arc<dyn BackgroundService>) {
        self.tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((name.into(), task));
    }
}

#[async_trait]
impl BackgroundService for ControlGroup {
    async fn start(&self, shutdown: ShutdownWatch) {
        let tasks = std::mem::take(&mut *self.tasks.lock().unwrap_or_else(|e| e.into_inner()));
        let mut set = tokio::task::JoinSet::new();
        for (name, task) in tasks {
            let ctx = crate::runtime::BackgroundContext {
                shutdown: shutdown.clone(),
                shared: self.shared.clone(),
            };
            set.spawn(async move {
                task.start_with_context(ctx).await;
                name
            });
        }
        while let Some(res) = set.join_next().await {
            if let Err(err) = res {
                log::error!("control group task failed: {err}");
            }
        }
    }
}

struct Control {
    shared: Arc<Shared>,
    source: Source,
}

pub(super) async fn reload_bundle(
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
        let candidate = config::bundle::Bundle::load_with_secret_mode(
            &p,
            &c,
            0,
            st.controls.options().history_secret_mode,
        )?;
        let mut publication = st.publication.lock().unwrap_or_else(|e| e.into_inner());
        // A rollback while compiling invalidates this watch event.
        if let Some(current) = watch
            && current.version != st.snapshot.load().version
        {
            return Ok(false);
        }
        let committed_version = st.publish_locked(candidate, &mut publication)?;
        drop(publication);
        st.record_publish_committed(committed_version);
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
                #[cfg(unix)]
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
                    #[cfg(unix)]
                    let hup_fut = hup.recv();
                    #[cfg(not(unix))]
                    let hup_fut = std::future::pending::<Option<()>>();
                    tokio::select! {
                        _ = shutdown.changed() => break,
                        _ = watch.tick() => {
                            let current = self.shared.snapshot.load_full();
                            if !current.watched_defense_files.is_empty() {
                                reload_bundle(&self.shared, path, Some(current)).await;
                            }
                        }
                        sig = hup_fut => {
                            if sig.is_none() { break; }
                            reload_bundle(&self.shared, path, None).await;
                        }
                    }
                }
            }
            #[cfg(feature = "kubernetes")]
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
    snapshot: RuntimeSnapshot,
    compiler: Arc<Compiler>,
    source: Source,
    admin: SocketAddr,
    limits: Limits,
    otlp: crate::otlp::Options,
    diagnostics: crate::diagnostics::Options,
) -> Result<()> {
    serve_with_extensions(
        snapshot,
        compiler,
        source,
        admin,
        limits,
        otlp,
        diagnostics,
        crate::ext::RuntimeExtensions::default(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn serve_with_extensions(
    mut snapshot: RuntimeSnapshot,
    compiler: Arc<Compiler>,
    source: Source,
    admin: SocketAddr,
    limits: Limits,
    otlp: crate::otlp::Options,
    diagnostics: crate::diagnostics::Options,
    extensions: crate::ext::RuntimeExtensions,
) -> Result<()> {
    crate::runtime::tunables::audit_process_env();
    let engine = check(&snapshot, &limits.engine)?;
    let caps = crate::tls_policy::CryptoCapabilities::detect();
    if limits.require_pqc {
        caps.verify_require_pqc()?;
        crate::tls_policy::set_control_require_pqc(true);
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
        diagnostics.admission_listen.is_none()
            || extensions.admission_tls_source.is_some()
            || (diagnostics.admission_tls_cert.is_some()
                && diagnostics.admission_tls_key.is_some()),
        "admission-listen requires admission-tls-cert and admission-tls-key (or admission_tls_source)"
    );
    ensure!(
        diagnostics.admission_tls_cert.is_some() == diagnostics.admission_tls_key.is_some(),
        "admission-tls-cert and admission-tls-key must be provided together"
    );
    ensure!(
        diagnostics.admission_listen.is_some() || diagnostics.admission_tls_cert.is_none(),
        "admission-tls-cert and admission-tls-key require admission-listen"
    );
    ensure!(
        diagnostics.admission_client_ca.is_none() || diagnostics.admission_listen.is_some(),
        "admission-client-ca requires admission-listen"
    );
    ensure!(
        diagnostics.admission_listen.is_none() || !matches!(source, Source::File(_)),
        "admission requires Ingress or Gateway mode"
    );
    let controls = Arc::new(crate::controls::Controls::new_with_verifier(
        diagnostics.clone(),
        limits.clone(),
        extensions.auth_verifier.clone(),
    )?);
    ensure!(
        diagnostics.history_migrate_from.is_none() || diagnostics.history_dir.is_some(),
        "history-migrate-from requires history-dir"
    );
    ensure!(
        diagnostics.history_dir.is_none() || matches!(source, Source::File(_)),
        "history-dir is only supported in standalone mode"
    );
    let audit = match extensions.audit_sink {
        Some(sink) => Arc::new(crate::audit::Audit::from_sink(sink)),
        None => Arc::new(crate::audit::Audit::open(
            diagnostics
                .admin_audit_file
                .as_deref()
                .unwrap_or(std::path::Path::new("/dev/stderr")),
        )?),
    };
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
        * (1 + (if threads > 1 { threads } else { 0 })
            + host::effective_http3_blocking_threads(threads));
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
    let acme_config = snapshot.acme.clone();
    let acme_state = acme_config.as_ref().map(|cfg| {
        let state = crate::acme::AcmeState::new();
        for domain in &cfg.domains {
            if let Some(cert) = crate::acme::load_cached_certificate(&cfg.storage_dir, domain)
                .filter(|c| c.valid_time().is_ok())
            {
                state.set_issued(domain, cert);
            }
        }
        state
    });
    if let Some(state) = &acme_state {
        state.hydrate_hosts(&mut snapshot.certificates);
    }
    snapshot.acme_state = acme_state.clone();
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
    let l4_ports = snapshot.l4_ports.clone();
    telemetry.listeners_ready.store(true, Ordering::Release);
    let file_mode = matches!(source, Source::File(_));
    let config_dir = match &source {
        Source::File(path) => path
            .canonicalize()
            .ok()
            .and_then(|p| p.parent().map(std::path::Path::to_path_buf)),
        #[cfg(feature = "kubernetes")]
        _ => None,
    };
    if file_mode {
        telemetry
            .config_updated
            .set(chrono::Utc::now().timestamp() as f64);
    }
    let mut publication = Publication::default();
    if let (Some(directory), Source::File(path)) = (&diagnostics.history_dir, &source) {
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
        let mut durable = crate::history::History::open_with_options(directory, path, &hist_opts)?;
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
    let shared = Shared::new_arc(SharedInit {
        limits: &limits,
        listener_count: listeners.len(),
        snapshot,
        compiler,
        telemetry: telemetry.clone(),
        audit: audit.clone(),
        controls,
        publication,
        file_mode,
        config_dir,
        ban_client,
        taint,
        taint_gossip,
        acme: acme_state,
        admin_ui: !diagnostics.disable_admin_ui,
        io_uring,
        max_plugins: limits.max_plugin_instances,
        max_mirrors: limits.max_mirrors,
        max_admission: max_admission_concurrency(),
        metric_provider: extensions.metric_provider.clone(),
    });
    Telemetry::observe_runtime(&shared, &limits)?;
    let mut server = host::Host::new(shared.clone(), &limits);
    let control_group = ControlGroup::new(Some(shared.clone()));
    control_group.push(
        "connection-drain",
        drain::Drain {
            marker: limits.drain_file.clone(),
            telemetry: telemetry.clone(),
        },
    );
    for listener in listeners {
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
    for ((mode, ext_port), addr) in l4_ports {
        for worker in crate::proxy::l4::Listener::bind_workers(shared.clone(), addr, mode, &limits)?
        {
            let mut l4_service = background_service(
                &format!("l4-{mode:?}-{ext_port}-{addr}-{}", worker.worker),
                worker,
            );
            l4_service.threads = Some(1);
            server.add_service(l4_service);
        }
    }
    let admin_cert = if let Some(source) = extensions.admin_tls_source {
        Some(crate::runtime::tls::ReloadingCertificate::from_source(
            source,
            &shared.telemetry.registry,
            "admin",
        )?)
    } else {
        match (&diagnostics.admin_tls_cert, &diagnostics.admin_tls_key) {
            (Some(cert), Some(key)) => Some(crate::runtime::tls::ReloadingCertificate::new_for(
                cert.clone(),
                key.clone(),
                &shared.telemetry.registry,
                "admin",
            )?),
            _ => None,
        }
    };
    let mut admin_service = background_service(
        "admin",
        http::Listener::bind(
            admin,
            crate::diagnostics::Admin {
                shared: shared.clone(),
                audit,
                extension: extensions.admin_extension,
            },
            admin_cert.clone().map(|cert| ("admin", cert)),
            admin_cert.as_ref().map(|_| shared.telemetry.clone()),
        )?,
    );
    admin_service.threads = Some(1);
    if let Some(cert) = admin_cert {
        control_group.push("admin-certificates", cert);
    }
    server.add_service(admin_service);
    #[cfg(feature = "kubernetes")]
    if let Some(address) = diagnostics.admission_listen {
        let certificate = if let Some(source) = extensions.admission_tls_source {
            crate::runtime::tls::ReloadingCertificate::from_source(
                source,
                &shared.telemetry.registry,
                "admission",
            )?
        } else {
            crate::runtime::tls::ReloadingCertificate::new(
                diagnostics.admission_tls_cert.clone().unwrap(),
                diagnostics.admission_tls_key.clone().unwrap(),
                &shared.telemetry.registry,
            )?
        };
        let mut admission = background_service(
            "admission",
            http::Listener::bind_with_client_ca(
                address,
                crate::admission::Admission {
                    shared: shared.clone(),
                    controller_user: diagnostics.admission_controller_user.clone(),
                    hook: extensions.admission_hook,
                },
                Some(("admission", certificate.clone())),
                diagnostics.admission_client_ca.as_deref(),
                Some(shared.telemetry.clone()),
            )?,
        );
        admission.threads = Some(1);
        control_group.push("admission-certificates", certificate);
        server.add_service(admission);
    }
    #[cfg(not(feature = "kubernetes"))]
    if diagnostics.admission_listen.is_some() {
        anyhow::bail!("--admission-listen requires building rgnix with `--features kubernetes`");
    }
    control_group.push(
        "upstream-maintenance",
        crate::maintenance::Maintenance(shared.clone()),
    );
    control_group.push(
        "access-policy-watch",
        crate::controls::Watch(shared.clone()),
    );
    control_group.push(
        "rollout-metrics",
        crate::rollout::metrics::Poller::with_provider(shared.clone(), extensions.metric_provider),
    );
    if let Some((std_sock, rx)) = gossip_task {
        let bucket_key: [u8; 16] =
            crate::defense::gossip::derive_subkey(&cluster_key, b"rgnix:ratelimit:bucket:v1")[..16]
                .try_into()
                .unwrap();
        shared.traffic.set_gossip_key(bucket_key);
        control_group.push(
            "defense-taint-gossip",
            TaintGossipService {
                socket: Mutex::new(Some(std_sock)),
                secret: crate::defense::gossip::derive_gossip_key(&cluster_key),
                rate_secret: crate::traffic::gossip::derive_rate_limit_gossip_key(&cluster_key),
                origin_id: rand::random(),
                taint: shared.taint.clone(),
                limiter: shared.traffic.clone(),
                peers: shared.taint_gossip.peers.clone(),
                rx: Mutex::new(Some(rx)),
                telemetry: telemetry.clone(),
            },
        );
    }
    if let Some(cfg) = acme_config {
        control_group.push(
            "acme-certificates",
            crate::acme::AcmeService {
                shared: shared.clone(),
                config: cfg,
                storage: extensions.acme_storage,
            },
        );
    }
    control_group.push("control", Control { shared, source });
    for (name, svc) in extensions.background_services {
        control_group.push_arc(name, svc);
    }
    if let (Some(rx), Some(path)) = (ban_rx, ban_sock_path) {
        control_group.push(
            "ebpf-bans",
            BanDispatcher {
                path,
                rx: Mutex::new(Some(rx)),
            },
        );
    }
    server.add_service(background_service("control", control_group));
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
    rate_secret: [u8; 32],
    origin_id: u64,
    taint: Arc<crate::defense::taint::TaintTable>,
    limiter: Arc<crate::traffic::Limiter>,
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
        crate::defense::gossip::run_gossip_loop_with_rate_limiter(
            sock,
            self.secret,
            self.rate_secret,
            self.origin_id,
            self.taint.clone(),
            Some(self.limiter.clone()),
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

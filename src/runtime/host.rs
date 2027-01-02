use super::{Limits, Shared, service::Service};
use anyhow::{Context, Result};
use std::{sync::Arc, time::Duration};

#[cfg(all(feature = "jemalloc", target_os = "linux", target_env = "gnu"))]
pub(crate) mod jemalloc_arenas {
    // Ensure `librgnix` links `tikv-jemalloc-sys` (providing `_rjem_mallctl`) in library tests
    // and examples that do not compile `src/main.rs`.
    extern crate tikv_jemallocator as _;

    unsafe extern "C" {
        fn _rjem_mallctl(
            name: *const std::ffi::c_char,
            oldp: *mut std::ffi::c_void,
            oldlenp: *mut libc::size_t,
            newp: *const std::ffi::c_void,
            newlen: libc::size_t,
        ) -> libc::c_int;
    }

    fn user_set_narenas() -> bool {
        ["_RJEM_MALLOC_CONF", "MALLOC_CONF"].iter().any(|var| {
            std::env::var(var)
                .ok()
                .is_some_and(|v| v.contains("narenas:"))
        })
    }

    fn apply_optional_decay_override() {
        let Some(ms) =
            super::super::env_parse_opt_clamped::<i64>("RGNIX_JEMALLOC_DECAY_MS", -1, 600_000)
        else {
            return;
        };
        let decay = ms as libc::ssize_t;
        for name in [c"arenas.dirty_decay_ms", c"arenas.muzzy_decay_ms"] {
            let _ = unsafe {
                _rjem_mallctl(
                    name.as_ptr(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::from_ref(&decay).cast(),
                    std::mem::size_of::<libc::ssize_t>(),
                )
            };
        }
    }

    fn create_arena() -> Option<u32> {
        let mut arena: libc::c_uint = 0;
        let mut sz: libc::size_t = std::mem::size_of::<libc::c_uint>();
        let rc = unsafe {
            _rjem_mallctl(
                c"arenas.create".as_ptr(),
                std::ptr::from_mut(&mut arena).cast(),
                &mut sz,
                std::ptr::null(),
                0,
            )
        };
        (rc == 0).then_some(arena)
    }

    fn base_arena_count() -> u32 {
        let mut count: libc::c_uint = 0;
        let mut sz: libc::size_t = std::mem::size_of::<libc::c_uint>();
        let rc = unsafe {
            _rjem_mallctl(
                c"opt.narenas".as_ptr(),
                std::ptr::from_mut(&mut count).cast(),
                &mut sz,
                std::ptr::null(),
                0,
            )
        };
        if rc == 0 { count } else { 0 }
    }

    pub(crate) fn allocate_worker_arenas(worker_threads: usize) -> Vec<u32> {
        apply_optional_decay_override();
        if user_set_narenas() {
            return Vec::new();
        }
        let desired =
            match super::super::env_parse_opt_clamped::<usize>("RGNIX_JEMALLOC_ARENAS", 0, 256) {
                Some(0) => return Vec::new(),
                Some(n) => n,
                None => worker_threads.clamp(1, 128),
            };
        let base = (base_arena_count() as usize).min(desired);
        let mut arenas: Vec<u32> = (0..base as u32).collect();
        while arenas.len() < desired {
            let Some(id) = create_arena() else {
                break;
            };
            arenas.push(id);
        }
        arenas
    }

    pub(crate) fn bind_current_thread(arena: u32) -> bool {
        let val = arena as libc::c_uint;
        let rc = unsafe {
            _rjem_mallctl(
                c"thread.arena".as_ptr(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::from_ref(&val).cast(),
                std::mem::size_of::<libc::c_uint>(),
            )
        };
        rc == 0
    }
}

#[cfg(not(all(feature = "jemalloc", target_os = "linux", target_env = "gnu")))]
pub(crate) mod jemalloc_arenas {
    pub(crate) fn allocate_worker_arenas(_worker_threads: usize) -> Vec<u32> {
        Vec::new()
    }
    pub(crate) fn bind_current_thread(_arena: u32) -> bool {
        false
    }
}

fn worker_event_interval() -> u32 {
    super::env_parse_clamped("RGNIX_WORKER_EVENT_INTERVAL", 64u32, 1, 1024)
}

fn is_data_plane_service(name: &str) -> bool {
    let base = name.strip_prefix("BG ").unwrap_or(name);
    base.starts_with("hyper-") || base.starts_with("http3-") || base.starts_with("l4-")
}

pub(super) struct Host {
    services: Vec<Service>,
    shared: Arc<Shared>,
    limits: Limits,
}
impl Host {
    pub fn new(shared: Arc<Shared>, limits: &Limits) -> Self {
        Self {
            services: Vec::new(),
            shared,
            limits: limits.clone(),
        }
    }
    pub fn add_service(&mut self, service: Service) {
        self.services.push(service);
    }
    pub fn run(self) -> Result<()> {
        run(self.services, self.shared, self.limits)
    }
}

fn metric_thread_hooks(
    builder: &mut tokio::runtime::Builder,
    range: std::ops::Range<usize>,
    worker_arenas: Arc<[u32]>,
) {
    // Blocking threads retire and restart; returning slots prevents their
    // replacements from consuming another listener's assigned range.
    let slots = Arc::new(std::sync::Mutex::new(range.rev().collect::<Vec<_>>()));
    let starting = slots.clone();
    let arena_cursor = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    builder.on_thread_start(move || {
        let slot = starting
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop()
            .unwrap_or(0);
        crate::telemetry::sharded::register_worker(slot);
        if !worker_arenas.is_empty() {
            let idx = arena_cursor.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            jemalloc_arenas::bind_current_thread(worker_arenas[idx % worker_arenas.len()]);
        }
    });
    builder.on_thread_stop(move || {
        let slot = crate::telemetry::sharded::unregister_worker();
        if slot != 0 {
            slots.lock().unwrap_or_else(|e| e.into_inner()).push(slot);
        }
    });
}

pub(crate) fn http3_blocking_threads(threads: usize) -> usize {
    (16 / threads.max(1)).clamp(1, 2)
}

#[cfg_attr(not(feature = "http3"), allow(dead_code))]
pub(crate) fn effective_http3_blocking_threads(threads: usize) -> usize {
    super::env_parse_opt_clamped("RGNIX_WORKER_BLOCKING_THREADS", 1, 64)
        .unwrap_or_else(|| http3_blocking_threads(threads))
}

fn worker_blocking_threads_with_override(
    name: &str,
    threads: usize,
    use_io_uring: bool,
    env_override: Option<usize>,
) -> usize {
    let base = name.strip_prefix("BG ").unwrap_or(name);
    if base.starts_with("http3-") {
        env_override.unwrap_or_else(|| http3_blocking_threads(threads))
    } else if base.starts_with("hyper-") {
        env_override.unwrap_or(if use_io_uring { 2 } else { 4 })
    } else if base == "admission" {
        super::max_admission_concurrency().clamp(4, 64)
    } else if base == "control" {
        4
    } else {
        2
    }
}

fn should_use_io_uring(name: &str, explicit: bool, threads: usize, io_uring_active: bool) -> bool {
    let base = name.strip_prefix("BG ").unwrap_or(name);
    threads == 1 && io_uring_active && (explicit || base.starts_with("hyper-"))
}

fn metric_service_slots(name: &str, threads: usize, blocking_override: Option<usize>) -> usize {
    let name = name.strip_prefix("BG ").unwrap_or(name);
    if name.starts_with("hyper-") {
        1
    } else if name.starts_with("http3-") {
        1 + (if threads > 1 { threads } else { 0 })
            + blocking_override.unwrap_or_else(|| http3_blocking_threads(threads))
    } else {
        0
    }
}

#[cfg(unix)]
struct ShutdownSignals {
    interrupt: tokio::signal::unix::Signal,
    terminate: tokio::signal::unix::Signal,
    quit: tokio::signal::unix::Signal,
    _hangup: tokio::signal::unix::Signal,
}

#[cfg(unix)]
impl ShutdownSignals {
    fn register() -> std::io::Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self {
            interrupt: signal(SignalKind::interrupt())?,
            terminate: signal(SignalKind::terminate())?,
            quit: signal(SignalKind::quit())?,
            _hangup: signal(SignalKind::hangup())?,
        })
    }

    async fn recv(&mut self) -> std::io::Result<()> {
        tokio::select! {
            _ = self.interrupt.recv() => {},
            _ = self.terminate.recv() => {},
            _ = self.quit.recv() => {},
        }
        Ok(())
    }
}

#[cfg(not(unix))]
struct ShutdownSignals;

#[cfg(not(unix))]
impl ShutdownSignals {
    fn register() -> std::io::Result<Self> {
        Ok(Self)
    }

    async fn recv(&mut self) -> std::io::Result<()> {
        tokio::signal::ctrl_c().await
    }
}

fn run(services: Vec<Service>, shared: Arc<Shared>, limits: Limits) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime
        .block_on(async move {
            let mut signals = ShutdownSignals::register()?;
            let (shutdown, watch) = tokio::sync::watch::channel(false);
            let (finish, finished) = tokio::sync::watch::channel(false);
            let stopped = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let mut workers = Vec::new();
            let _wakeup_probe = shared.telemetry.data_plane.enable(
                Duration::from_secs(limits.hyper_worker_stall_timeout_seconds),
                limits.hyper_wakeup_probe,
            )?;
            let heartbeats: Vec<_> = services
                .iter()
                .map(|s| shared.telemetry.data_plane.register(s.name.clone()))
                .collect();
            crate::telemetry::sharded::register_worker(0);
            let mut next_metric_slot = 0;
            let blocking_override =
                super::env_parse_opt_clamped("RGNIX_WORKER_BLOCKING_THREADS", 1, 64);
            let event_interval = worker_event_interval();
            let worker_arenas: Arc<[u32]> =
                jemalloc_arenas::allocate_worker_arenas(limits.threads).into();
            let mut next_arena_idx = 0usize;
            for (service, heartbeat) in services.into_iter().zip(heartbeats) {
                let name = service.name.clone();
                let threads = service.threads.unwrap_or(1).max(1);
                let metric_slots = metric_service_slots(&name, threads, blocking_override);
                let metric_slot = if metric_slots > 0 {
                    next_metric_slot
                } else {
                    0
                };
                next_metric_slot += metric_slots;
                let runtime_slots = metric_slots.saturating_sub(1);
                let data_plane = is_data_plane_service(&name);
                let assigned_arena = if data_plane && !worker_arenas.is_empty() {
                    let id = worker_arenas[next_arena_idx % worker_arenas.len()];
                    next_arena_idx += 1;
                    Some(id)
                } else {
                    None
                };
                let hook_arenas: Arc<[u32]> = if data_plane && threads > 1 {
                    worker_arenas.clone()
                } else {
                    Arc::from([])
                };
                let watch = watch.clone();
                let mut finished = finished.clone();
                let stopped = stopped.clone();
                let rcu = shared.rcu.clone();
                let io_uring = shared.io_uring.clone();
                let io_uring_metrics = shared.telemetry.data_plane.io_uring_metrics();
                let worker_shared = Arc::downgrade(&shared);
                let use_io_uring =
                    should_use_io_uring(&name, service.use_io_uring, threads, io_uring.active);
                let blocking_threads = worker_blocking_threads_with_override(
                    &name,
                    threads,
                    use_io_uring,
                    blocking_override,
                );
                let worker =
                    std::thread::Builder::new()
                        .name(name)
                        .spawn(move || -> Result<()> {
                            struct StoppedGuard {
                                stopped: Arc<std::sync::atomic::AtomicUsize>,
                                recorded: bool,
                            }
                            impl StoppedGuard {
                                fn record(&mut self) {
                                    if !self.recorded {
                                        self.recorded = true;
                                        self.stopped
                                            .fetch_add(1, std::sync::atomic::Ordering::Release);
                                    }
                                }
                            }
                            impl Drop for StoppedGuard {
                                fn drop(&mut self) {
                                    self.record();
                                }
                            }
                            let mut stopped_guard = StoppedGuard {
                                stopped,
                                recorded: false,
                            };
                            if let Some(arena) = assigned_arena {
                                jemalloc_arenas::bind_current_thread(arena);
                            }
                            crate::telemetry::sharded::register_worker(metric_slot);
                            let _rcu_worker = rcu.register_worker();
                            let mut builder = if threads == 1 {
                                let mut builder = tokio::runtime::Builder::new_current_thread();
                                // Bound I/O deferral without polling the reactor after
                                // every few proxy exchanges under sustained load.
                                builder.event_interval(event_interval);
                                builder
                            } else {
                                let mut builder = tokio::runtime::Builder::new_multi_thread();
                                builder.worker_threads(threads).event_interval(event_interval);
                                builder
                            };
                            let park_shared = worker_shared.clone();
                            builder.on_thread_park(move || {
                                if let Some(shared) = park_shared.upgrade() {
                                    shared.evict_stale_worker_snapshot();
                                }
                            });
                            metric_thread_hooks(
                                &mut builder,
                                metric_slot + 1..metric_slot + 1 + runtime_slots,
                                hook_arenas,
                            );
                            let runtime = builder
                                .enable_all()
                                .max_blocking_threads(blocking_threads)
                                .build()?;
                            let uring = match runtime.block_on(async {
                                let uring = if use_io_uring {
                                    match crate::io_uring::WorkerGuard::install(
                                        &io_uring,
                                        io_uring_metrics.clone(),
                                    ) {
                                        Ok(guard) => Some(guard),
                                        Err(error) if io_uring.required || io_uring.net_required => {
                                            return Err(error.context(
                                                "worker io_uring init failed under required mode",
                                            ));
                                        }
                                        Err(error) => {
                                            log::warn!(
                                                "worker io_uring init failed; falling back to blocking file I/O: {error:#}"
                                            );
                                            None
                                        }
                                    }
                                } else {
                                    None
                                };
                                let heartbeat = tokio::spawn(heartbeat.run());
                                let rcu_poll = rcu.clone();
                                let rcu_reg = _rcu_worker;
                                let tick_shared = worker_shared.clone();
                                let rcu_ticker = tokio::spawn(async move {
                                    let mut interval =
                                        tokio::time::interval(Duration::from_millis(50));
                                    loop {
                                        interval.tick().await;
                                        if let Some(shared) = tick_shared.upgrade() {
                                            shared.evict_stale_worker_snapshot();
                                        }
                                        rcu_reg.quiescent();
                                        let _ = &rcu_poll;
                                    }
                                });
                                service.task.start(watch).await;
                                rcu_ticker.abort();
                                heartbeat.abort();
                                let _ = rcu_ticker.await;
                                let _ = heartbeat.await;
                                if let Some(shared) = worker_shared.upgrade() {
                                    shared.clear_worker_snapshot();
                                }
                                Ok::<_, anyhow::Error>(uring)
                            }) {
                                Ok(uring) => uring,
                                Err(error) => {
                                    stopped_guard.record();
                                    runtime.shutdown_timeout(Duration::from_secs(1));
                                    return Err(error);
                                }
                            };
                            stopped_guard.record();
                            // A shared H2 client can be driven by a reactor whose
                            // listener has drained before another listener's RPCs.
                            // Keep all reactors alive until every service drains.
                            runtime.block_on(async {
                                let _ = finished.changed().await;
                                if let Some(uring) = uring {
                                    uring.shutdown().await;
                                }
                            });
                            runtime.shutdown_timeout(Duration::from_secs(1));
                            Ok(())
                        })?;
                workers.push(worker);
            }
            let mut unexpected = false;
            {
                let signal = signals.recv();
                tokio::pin!(signal);
                loop {
                    tokio::select! {
                        result = &mut signal => { result?; break; }
                        _ = tokio::time::sleep(Duration::from_millis(100)) => {
                            if stopped.load(std::sync::atomic::Ordering::Acquire) != 0
                                || workers.iter().any(|worker| worker.is_finished()) {
                                unexpected = true;
                                break;
                            }
                        }
                    }
                }
            }
            shared.telemetry.draining.set(1);
            if !unexpected && limits.shutdown_grace_seconds > 0 {
                let grace = tokio::time::Instant::now()
                    + Duration::from_secs(limits.shutdown_grace_seconds);
                // Drain in-flight requests up to `shutdown_grace_seconds` (interruptible by a
                // second signal); exit immediately once no requests remain in flight.
                let second_signal = signals.recv();
                tokio::pin!(second_signal);
                while shared.requests.available_permits() < limits.max_inflight
                    && tokio::time::Instant::now() < grace
                {
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_millis(25)) => {},
                        _ = &mut second_signal => break,
                    }
                }
            }
            let _ = shutdown.send(true);
            let deadline =
                tokio::time::Instant::now() + Duration::from_secs(limits.shutdown_timeout_seconds);
            while stopped.load(std::sync::atomic::Ordering::Acquire) < workers.len()
                && tokio::time::Instant::now() < deadline
            {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            let _ = finish.send(true);
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while workers.iter().any(|worker| !worker.is_finished())
                && tokio::time::Instant::now() < deadline
            {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            for worker in workers {
                if worker.is_finished() {
                    worker
                        .join()
                        .map_err(|_| anyhow::anyhow!("service thread panicked"))??;
                } else {
                    log::warn!("service exceeded shutdown deadline");
                }
            }
            anyhow::ensure!(!unexpected, "a runtime service stopped unexpectedly");
            Ok(())
        })
        .context("native Hyper runtime")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn background_listeners_reserve_distinct_metric_slots() {
        use crate::runtime::{BackgroundService, service::background_service};
        struct Idle;
        #[async_trait::async_trait]
        impl BackgroundService for Idle {}
        let services = [
            background_service("control", Idle),
            background_service("hyper-127.0.0.1:8080-0", Idle),
            background_service("hyper-127.0.0.1:8080-1", Idle),
            background_service("hyper-127.0.0.1:8081-0", Idle),
            background_service("hyper-127.0.0.1:8081-1", Idle),
            background_service("http3-127.0.0.1:8443", Idle),
        ];
        let mut next = 0;
        let ranges: Vec<_> = services
            .iter()
            .map(|service| {
                let count = metric_service_slots(&service.name, 2, None);
                let range = next..next + count;
                next += count;
                range
            })
            .collect();
        assert_eq!(ranges, [0..0, 0..1, 1..2, 2..3, 3..4, 4..9]);
        assert_eq!(metric_service_slots("http3-127.0.0.1:8443", 1, None), 3);
        assert_eq!(metric_service_slots("http3-127.0.0.1:8443", 2, Some(8)), 11);
    }

    #[test]
    fn retired_blocking_threads_reuse_their_assigned_metric_slot() {
        let mut builder = tokio::runtime::Builder::new_current_thread();
        builder
            .max_blocking_threads(1)
            .thread_keep_alive(Duration::from_millis(10));
        metric_thread_hooks(&mut builder, 1..2, Arc::from([]));
        let runtime = builder.build().unwrap();
        let mut threads = std::collections::HashSet::new();
        for _ in 0..4 {
            let (thread, slot) = runtime.block_on(async {
                tokio::task::spawn_blocking(|| {
                    let slot = crate::telemetry::sharded::unregister_worker();
                    crate::telemetry::sharded::register_worker(slot);
                    (std::thread::current().id(), slot)
                })
                .await
                .unwrap()
            });
            assert_eq!(slot, 1);
            threads.insert(thread);
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(threads.len() > 1, "the test must exercise a retired worker");
    }

    #[test]
    fn bg_prefixed_hyper_worker_enables_io_uring_and_housekeeping_defaults_to_single_thread() {
        use crate::runtime::{BackgroundService, service::background_service};
        struct Idle;
        #[async_trait::async_trait]
        impl BackgroundService for Idle {}

        let hyper = background_service("hyper-127.0.0.1:8080-0", Idle);
        assert_eq!(hyper.name, "BG hyper-127.0.0.1:8080-0");
        assert!(should_use_io_uring(&hyper.name, false, 1, true));
        assert!(should_use_io_uring(&hyper.name, true, 1, true));
        assert!(!should_use_io_uring(&hyper.name, true, 1, false));
        assert!(!should_use_io_uring(&hyper.name, true, 2, true));

        for name in [
            "connection-drain",
            "upstream-maintenance",
            "access-policy-watch",
            "rollout-metrics",
            "control",
            "defense-taint-gossip",
            "ebpf-bans",
            "admin-certificates",
        ] {
            let svc = background_service(name, Idle);
            assert_eq!(
                svc.threads,
                Some(1),
                "housekeeping service {name} must default to 1 thread"
            );
            assert!(!should_use_io_uring(&svc.name, svc.use_io_uring, 1, true));
        }

        // Worker blocking pool defaults to >= 4 when io_uring is inactive, and respects override.
        assert!(
            worker_blocking_threads_with_override("BG hyper-127.0.0.1:8080-0", 1, false, None) >= 4
        );
        assert_eq!(
            worker_blocking_threads_with_override("BG hyper-127.0.0.1:8080-0", 1, true, None),
            2
        );
        assert_eq!(
            worker_blocking_threads_with_override("BG hyper-127.0.0.1:8080-0", 1, false, Some(12)),
            12
        );
    }

    #[test]
    fn required_io_uring_worker_install_failure_fails_fast() {
        use crate::runtime::{BackgroundService, service::background_service};
        struct Idle;
        #[async_trait::async_trait]
        impl BackgroundService for Idle {}

        let snap = crate::model::RuntimeSnapshot::empty(vec![]);
        let mut shared_inner = (*crate::runtime::Shared::for_test(snap)).preview();
        // Invalid entry count (0) causes WorkerGuard::install to fail deterministically on every platform.
        let probe = crate::io_uring::ProbeReport {
            available: true,
            ..Default::default()
        };
        shared_inner.io_uring = crate::io_uring::RuntimeConfig::from_probe_with_modes(
            0,
            256,
            crate::io_uring::Mode::On,
            crate::io_uring::Mode::Off,
            probe,
        );
        let shared = Arc::new(shared_inner);
        let limits = crate::runtime::Limits::for_test();
        let mut host = Host::new(shared, &limits);
        let mut svc = background_service("hyper-127.0.0.1:0-0", Idle);
        svc.use_io_uring = true;
        host.add_service(svc);
        let err = host
            .run()
            .expect_err("required io_uring install failure must abort Host::run");
        assert!(
            format!("{err:#}").contains("io_uring"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn worker_thread_panic_does_not_stall_shutdown_for_full_timeout() {
        use crate::runtime::{BackgroundService, service::background_service};
        struct PanickingService;
        #[async_trait::async_trait]
        impl BackgroundService for PanickingService {
            async fn start(&self, _shutdown: crate::runtime::ShutdownWatch) {
                panic!("simulated worker panic");
            }
        }
        let snap = crate::model::RuntimeSnapshot::empty(vec![]);
        let shared = crate::runtime::Shared::for_test(snap);
        let mut limits = crate::runtime::Limits::for_test();
        limits.shutdown_timeout_seconds = 30;
        let mut host = Host::new(shared, &limits);
        host.add_service(background_service("panic-worker", PanickingService));
        let started = std::time::Instant::now();
        let err = host
            .run()
            .expect_err("panicking worker must fail Host::run");
        assert!(
            format!("{err:#}").contains("panicked"),
            "unexpected error: {err:#}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "worker panic must not stall exit for shutdown_timeout_seconds (took {:?})",
            started.elapsed()
        );
    }

    #[cfg(all(feature = "jemalloc", target_os = "linux", target_env = "gnu"))]
    #[test]
    fn jemalloc_dynamic_worker_arenas_scale_and_bind() {
        let arenas = jemalloc_arenas::allocate_worker_arenas(4);
        assert_eq!(arenas.len(), 4, "expected 4 arenas for 4 workers");
        let unique: std::collections::HashSet<u32> = arenas.iter().copied().collect();
        assert_eq!(unique.len(), 4, "worker arenas must be distinct");
        let target = arenas[3];
        let bound = std::thread::spawn(move || jemalloc_arenas::bind_current_thread(target))
            .join()
            .unwrap();
        assert!(
            bound,
            "worker thread must bind to dynamically created arena"
        );
    }
}

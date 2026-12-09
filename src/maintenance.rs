use crate::runtime::Shared;
use crate::runtime::{BackgroundService, ShutdownWatch};
use async_trait::async_trait;
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    sync::Arc,
    time::Duration,
};
use tokio::task::{Id, JoinSet};

struct ActiveTasks {
    by_ptr: HashSet<usize>,
    by_id: HashMap<Id, usize>,
    tasks: JoinSet<usize>,
}

impl ActiveTasks {
    fn new() -> Self {
        Self {
            by_ptr: HashSet::new(),
            by_id: HashMap::new(),
            tasks: JoinSet::new(),
        }
    }

    fn contains(&self, ptr: usize) -> bool {
        self.by_ptr.contains(&ptr)
    }

    fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }

    fn spawn<F>(&mut self, ptr: usize, future: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        if self.by_ptr.insert(ptr) {
            let handle = self.tasks.spawn(async move {
                future.await;
                ptr
            });
            self.by_id.insert(handle.id(), ptr);
        }
    }

    fn finish(&mut self, result: Result<usize, tokio::task::JoinError>) {
        match result {
            Ok(ptr) => {
                self.by_ptr.remove(&ptr);
                self.by_id.retain(|_, v| *v != ptr);
            }
            Err(err) => {
                if let Some(ptr) = self.by_id.remove(&err.id()) {
                    self.by_ptr.remove(&ptr);
                }
            }
        }
    }

    fn reap_ready(&mut self) {
        while let Some(done) = self.tasks.try_join_next() {
            self.finish(done);
        }
    }

    fn abort_all(&mut self) {
        self.tasks.abort_all();
        self.by_ptr.clear();
        self.by_id.clear();
    }
}

const MAX_CONCURRENT_HEALTH_PROBES: usize = 32;
const MAX_CONCURRENT_DNS_LOOKUPS: usize = 16;

pub struct Maintenance(pub Arc<Shared>);

impl Maintenance {
    async fn run_with_resolver(
        shared: Arc<Shared>,
        mut shutdown: ShutdownWatch,
        resolver: Option<Arc<hickory_resolver::TokioResolver>>,
    ) {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut jwt_tasks = ActiveTasks::new();
        let mut dns_tasks = ActiveTasks::new();
        let mut health_tasks = ActiveTasks::new();
        let dns_budget = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_DNS_LOOKUPS));
        let health_budget = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_HEALTH_PROBES));
        let mut dns_cursor: usize = 0;
        let mut health_cursor: usize = 0;
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    jwt_tasks.abort_all();
                    dns_tasks.abort_all();
                    health_tasks.abort_all();
                    break;
                }
                Some(done) = jwt_tasks.tasks.join_next(), if !jwt_tasks.is_empty() => {
                    jwt_tasks.finish(done);
                }
                Some(done) = dns_tasks.tasks.join_next(), if !dns_tasks.is_empty() => {
                    dns_tasks.finish(done);
                }
                Some(done) = health_tasks.tasks.join_next(), if !health_tasks.is_empty() => {
                    health_tasks.finish(done);
                }
                _ = tick.tick() => {
                    jwt_tasks.reap_ready();
                    dns_tasks.reap_ready();
                    health_tasks.reap_ready();
                    let snapshot = shared.snapshot.load_full();
                    shared.telemetry.certificate_expiry.reset();
                    shared.telemetry.certificate_valid.reset();
                    for host in snapshot.certificates.iter().take(2048) {
                        let listener = host.listener.to_string();
                        let labels = [listener.as_str(), host.name.as_str()];
                        shared
                            .telemetry
                            .certificate_valid
                            .with_label_values(&labels)
                            .set(i64::from(host.certificate.as_ref().is_some_and(|cert| {
                                cert.valid_time().is_ok() && cert.matches_name(&host.name)
                            })));
                        if let Some(expires) = host
                            .certificate
                            .as_ref()
                            .and_then(|cert| cert.expires_at().ok())
                        {
                            shared
                                .telemetry
                                .certificate_expiry
                                .with_label_values(&labels)
                                .set(expires);
                        }
                    }
                    let mut keys = BTreeSet::new();
                    for jwt in snapshot
                        .hosts
                        .iter()
                        .flat_map(|h| &h.routes)
                        .filter_map(|r| r.settings.security.jwt.clone())
                    {
                        let ptr = Arc::as_ptr(&jwt) as usize;
                        if keys.insert(ptr) && !jwt_tasks.contains(ptr) {
                            jwt_tasks.spawn(ptr, async move {
                                jwt.refresh().await;
                            });
                        }
                    }
                    let mut unique = BTreeSet::new();
                    let has_resolver = resolver.is_some();
                    let mut due_dns = Vec::new();
                    let mut due_health = Vec::new();
                    for backend in snapshot.backends.values() {
                        let ptr = Arc::as_ptr(backend) as usize;
                        if !unique.insert(ptr) {
                            continue;
                        }
                        if has_resolver
                            && !dns_tasks.contains(ptr)
                            && backend.needs_dns(has_resolver)
                        {
                            due_dns.push((ptr, backend.clone()));
                        }
                        if !health_tasks.contains(ptr) && backend.needs_health() {
                            due_health.push((ptr, backend.clone()));
                        }
                    }
                    if let Some(resolver) = &resolver
                        && !due_dns.is_empty()
                    {
                        let offset = dns_cursor % due_dns.len();
                        due_dns.rotate_left(offset);
                        dns_cursor = dns_cursor.wrapping_add(MAX_CONCURRENT_DNS_LOOKUPS);
                        let per_backend =
                            (MAX_CONCURRENT_DNS_LOOKUPS / due_dns.len().max(1)).clamp(1, 16);
                        for (ptr, backend) in due_dns {
                            let resolver = resolver.clone();
                            let budget = dns_budget.clone();
                            dns_tasks.spawn(ptr, async move {
                                backend
                                    .maintain_dns(&resolver, Some(budget), per_backend)
                                    .await;
                            });
                        }
                    }
                    if !due_health.is_empty() {
                        let offset = health_cursor % due_health.len();
                        due_health.rotate_left(offset);
                        health_cursor = health_cursor.wrapping_add(MAX_CONCURRENT_HEALTH_PROBES);
                        let per_backend =
                            (MAX_CONCURRENT_HEALTH_PROBES / due_health.len().max(1)).clamp(1, 8);
                        for (ptr, backend) in due_health {
                            let budget = health_budget.clone();
                            health_tasks.spawn(ptr, async move {
                                backend.maintain_health(Some(budget), per_backend).await;
                            });
                        }
                    }
                }
            }
        }
    }
}

#[async_trait]
impl BackgroundService for Maintenance {
    async fn start(&self, shutdown: ShutdownWatch) {
        let resolver = hickory_resolver::Resolver::builder_tokio()
            .and_then(|builder| builder.build())
            .map(Arc::new)
            .map_err(|e| log::error!("DNS resolver initialization: {e}"))
            .ok();
        Self::run_with_resolver(self.0.clone(), shutdown, resolver).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        backend::{Backend, HealthCheck, Origin},
        model::{Endpoint, RuntimeSnapshot},
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    #[tokio::test]
    async fn slow_dns_pool_does_not_delay_independent_backend_health_recovery() {
        use hickory_resolver::{
            config::{ConnectionConfig, LookupIpStrategy, NameServerConfig, ResolverConfig},
            net::runtime::TokioRuntimeProvider,
        };
        // Blackhole UDP socket that never answers DNS queries so every lookup hits the 2s timeout.
        let blackhole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns_addr = blackhole.local_addr().unwrap();

        let mut udp = ConnectionConfig::udp();
        udp.port = dns_addr.port();
        let mut ns = NameServerConfig::udp(dns_addr.ip());
        ns.connections = vec![udp];
        let cfg = ResolverConfig::from_name_servers(vec![ns]);
        let mut builder =
            hickory_resolver::Resolver::builder_with_config(cfg, TokioRuntimeProvider::default());
        builder.options_mut().ip_strategy = LookupIpStrategy::Ipv4Only;
        builder.options_mut().timeout = Duration::from_secs(5);
        builder.options_mut().attempts = 1;
        builder.options_mut().cache_size = 0;
        let resolver = Arc::new(builder.build().unwrap());

        // Independent backend with 1s active health check that starts unhealthy (503), then flips to 200.
        let healthy_flag = Arc::new(AtomicBool::new(false));
        let hc_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hc_addr = hc_listener.local_addr().unwrap();
        let hc_flag = healthy_flag.clone();
        let server = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            while let Ok((mut stream, _)) = hc_listener.accept().await {
                let ok = hc_flag.load(Ordering::Acquire);
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = stream.read(&mut buf).await;
                    let resp = if ok {
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    } else {
                        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    };
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let mut slow_dns = Backend::new(vec![], false, "slow.test".into(), "slow.test".into());
        for i in 0..9 {
            slow_dns.origins.push(Origin {
                host: format!("slow-{i}.invalid"),
                port: 80,
                weight: 1,
            });
        }
        let mut fast_hc = Backend::new(
            vec![Endpoint {
                address: hc_addr,
                weight: 1,
            }],
            false,
            "fast.test".into(),
            "fast.test".into(),
        );
        fast_hc.options.health = Some(HealthCheck {
            path: "/health".into(),
            interval: Duration::from_secs(1),
            timeout: Duration::from_millis(500),
            status: 200,
        });
        let fast_hc = Arc::new(fast_hc);

        let mut snapshot = RuntimeSnapshot::empty(vec![]);
        snapshot.backends.insert("slow".into(), Arc::new(slow_dns));
        snapshot.backends.insert("fast".into(), fast_hc.clone());
        let shared = Shared::for_test(snapshot);

        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(Maintenance::run_with_resolver(
            shared,
            shutdown_rx,
            Some(resolver),
        ));

        // Let the initial tick observe fast_hc as unhealthy (503) while slow_dns starts timing out.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(fast_hc.select("").is_none());

        // Flip fast_hc healthy and measure recovery latency.
        let flipped_at = std::time::Instant::now();
        healthy_flag.store(true, Ordering::Release);

        let deadline = std::time::Instant::now() + Duration::from_secs(4);
        while fast_hc.select("").is_none() {
            assert!(
                std::time::Instant::now() < deadline,
                "independent healthy backend did not recover within 4s during slow DNS timeouts"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            flipped_at.elapsed() < Duration::from_secs(3),
            "recovery took {:?}, delayed by slow DNS pool",
            flipped_at.elapsed()
        );

        let _ = shutdown_tx.send(true);
        let _ = task.await;
        server.abort();
        drop(blackhole);
    }

    #[tokio::test]
    async fn global_health_probe_budget_caps_concurrency_across_280_backends_fairly() {
        use std::sync::atomic::AtomicUsize;

        let in_flight = Arc::new(AtomicUsize::new(0));
        let peak_in_flight = Arc::new(AtomicUsize::new(0));
        let total_probes = Arc::new(AtomicUsize::new(0));

        let hc_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hc_addr = hc_listener.local_addr().unwrap();
        let in_flight_srv = in_flight.clone();
        let peak_srv = peak_in_flight.clone();
        let total_srv = total_probes.clone();
        let server = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            while let Ok((mut stream, _)) = hc_listener.accept().await {
                let in_flight = in_flight_srv.clone();
                let peak = peak_srv.clone();
                let total = total_srv.clone();
                tokio::spawn(async move {
                    let cur = in_flight.fetch_add(1, Ordering::AcqRel) + 1;
                    peak.fetch_max(cur, Ordering::AcqRel);
                    total.fetch_add(1, Ordering::Relaxed);
                    let mut buf = [0u8; 256];
                    let _ = stream.read(&mut buf).await;
                    tokio::time::sleep(Duration::from_millis(8)).await;
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                    in_flight.fetch_sub(1, Ordering::AcqRel);
                });
            }
        });

        let mut snapshot = RuntimeSnapshot::empty(vec![]);
        let mut backends = Vec::with_capacity(280);
        for i in 0..280 {
            let mut backend = Backend::new(
                vec![
                    Endpoint {
                        address: hc_addr,
                        weight: 1,
                    },
                    Endpoint {
                        address: hc_addr,
                        weight: 1,
                    },
                    Endpoint {
                        address: hc_addr,
                        weight: 1,
                    },
                    Endpoint {
                        address: hc_addr,
                        weight: 1,
                    },
                ],
                false,
                format!("up-{i}.test"),
                format!("up-{i}.test"),
            );
            backend.options.health = Some(HealthCheck {
                path: "/health".into(),
                interval: Duration::from_secs(10),
                timeout: Duration::from_secs(2),
                status: 200,
            });
            let backend = Arc::new(backend);
            snapshot.backends.insert(format!("up-{i}"), backend.clone());
            backends.push(backend);
        }

        let shared = Shared::for_test(snapshot);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(Maintenance::run_with_resolver(shared, shutdown_rx, None));

        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while backends.iter().any(|b| b.select("").is_none()) {
            assert!(
                std::time::Instant::now() < deadline,
                "not all 280 backends became healthy within 10s (probes={})",
                total_probes.load(Ordering::Relaxed)
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let peak = peak_in_flight.load(Ordering::Acquire);
        assert!(
            peak <= MAX_CONCURRENT_HEALTH_PROBES,
            "peak concurrent health probes {peak} exceeded process budget {MAX_CONCURRENT_HEALTH_PROBES}"
        );
        assert!(
            peak > 1,
            "expected concurrent health probes up to budget, got peak={peak}"
        );

        let _ = shutdown_tx.send(true);
        let _ = task.await;
        server.abort();
    }
}

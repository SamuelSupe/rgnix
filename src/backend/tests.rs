use super::*;
use sha2::{Digest, Sha256};

fn legacy_choice(key: &str, endpoints: &[Endpoint]) -> Option<SocketAddr> {
    let score = |endpoint: &Endpoint| {
        let bytes = Sha256::digest(format!("{key}\0{}", endpoint.address).as_bytes());
        let value = u64::from_be_bytes(bytes[..8].try_into().unwrap());
        let uniform = (value as f64 + 1.0) / (u64::MAX as f64 + 2.0);
        -uniform.ln() / f64::from(endpoint.weight)
    };
    endpoints
        .iter()
        .filter(|e| e.weight > 0)
        .min_by(|a, b| score(a).total_cmp(&score(b)))
        .map(|e| e.address)
}

#[test]
fn hash_and_sticky_preserve_existing_assignments() {
    let endpoints: Vec<_> = [
        ("127.0.0.1:80", 1),
        ("192.0.2.1:65535", 3),
        ("[2001:db8::1]:443", 5),
        ("[fe80::1%3]:8080", 1),
        ("127.0.0.2:80", 0),
    ]
    .into_iter()
    .map(|(address, weight)| Endpoint {
        address: address.parse().unwrap(),
        weight,
    })
    .collect();
    let keys: Vec<_> = ["", "tenant-", "租户\0", &"x".repeat(4096)]
        .into_iter()
        .flat_map(|prefix| (0..256).map(move |i| format!("{prefix}{i}")))
        .chain([String::new()])
        .collect();
    for balance in [
        Balance::Hash(Key::Cookie("session".into())),
        Balance::Sticky("session".into()),
    ] {
        for entries in [vec![], endpoints[..1].to_vec(), endpoints.clone()] {
            let mut backend = Backend::new(entries.clone(), false, "test".into(), "test".into());
            backend.options.balance = balance.clone();
            let backend = Arc::new(backend);
            for key in &keys {
                assert_eq!(
                    backend.select(key).map(|lease| lease.address),
                    legacy_choice(key, &entries)
                );
            }
            assert_eq!(backend.counters.active.load(), 0);
        }
    }
}

#[test]
fn hashed_selection_preserves_health_and_lease_limits() {
    let endpoints: Vec<_> = (1..=4)
        .map(|i| Endpoint {
            address: format!("127.0.0.{i}:80").parse().unwrap(),
            weight: i,
        })
        .collect();
    let mut backend = Backend::new(endpoints.clone(), false, "test".into(), "test".into());
    backend.options.balance = Balance::Hash(Key::Header("session".into()));
    backend.options.max_inflight = 1;
    backend.options.health = Some(HealthCheck {
        path: "/health".into(),
        interval: Duration::from_secs(1),
        timeout: Duration::from_millis(100),
        status: 200,
        ..Default::default()
    });
    let backend = Arc::new(backend);
    assert!(backend.select("session").is_none());
    {
        let pool = backend.pool.lock().unwrap();
        for (_, state) in pool.endpoints.iter() {
            state.set_active_health(true, &backend.counters.health_revision);
        }
    }
    let selected = legacy_choice("session", &endpoints).unwrap();
    let lease = backend.select("session").unwrap();
    assert_eq!(lease.address, selected);
    assert!(backend.select("another").is_none());
    assert!(lease.record_result(true, 1, Duration::from_secs(60)));
    drop(lease);
    let remaining: Vec<_> = endpoints
        .iter()
        .filter(|e| e.address != selected)
        .cloned()
        .collect();
    for i in 0..256 {
        let key = format!("session-{i}");
        assert_eq!(
            backend.select(&key).unwrap().address,
            legacy_choice(&key, &remaining).unwrap()
        );
    }
    {
        let pool = backend.pool.lock().unwrap();
        for (endpoint, state) in pool.endpoints.iter() {
            if endpoint.address != selected {
                state.set_active_health(false, &backend.counters.health_revision);
            }
        }
    }
    backend.record_result(selected, false, 1, Duration::from_secs(60));
    let lease = backend.select("session").unwrap();
    assert_eq!(lease.address, selected);
    assert!(!lease.record_result(false, 1, Duration::from_secs(60)));
    drop(lease);
    assert_eq!(backend.counters.active.load(), 0);
}

async fn spawn_mock_dns(
    ttl: u32,
    cache_size: Option<u64>,
    lookup: impl Fn(&str) -> u8 + Send + Sync + 'static,
) -> Result<(hickory_resolver::TokioResolver, tokio::task::JoinHandle<()>)> {
    use hickory_resolver::{
        config::{ConnectionConfig, LookupIpStrategy, NameServerConfig, ResolverConfig},
        net::runtime::TokioRuntimeProvider,
    };
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let address = socket.local_addr()?;
    let ttl_bytes = ttl.to_be_bytes();
    let task = tokio::spawn(async move {
        let mut buffer = [0; 512];
        loop {
            let Ok((length, peer)) = socket.recv_from(&mut buffer).await else {
                break;
            };
            let mut pos = 12;
            let mut labels = Vec::new();
            while pos < length && buffer[pos] != 0 {
                let len = usize::from(buffer[pos]);
                pos += 1;
                if pos + len > length {
                    break;
                }
                labels.push(String::from_utf8_lossy(&buffer[pos..pos + len]).into_owned());
                pos += len;
            }
            let end = pos + 5;
            if end > length {
                continue;
            }
            let qname = labels.join(".").to_ascii_lowercase();
            let mut response = buffer[..end].to_vec();
            let octet = lookup(&qname);
            if octet == 0 {
                // NXDOMAIN (rcode = 3)
                response[2..12].copy_from_slice(&[0x81, 0x83, 0, 1, 0, 0, 0, 0, 0, 0]);
            } else {
                response[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
                response.extend_from_slice(&[
                    0xc0,
                    0x0c,
                    0,
                    1,
                    0,
                    1,
                    ttl_bytes[0],
                    ttl_bytes[1],
                    ttl_bytes[2],
                    ttl_bytes[3],
                    0,
                    4,
                    127,
                    0,
                    0,
                    octet,
                ]);
            }
            let _ = socket.send_to(&response, peer).await;
        }
    });
    let mut udp = ConnectionConfig::udp();
    udp.port = address.port();
    let mut ns = NameServerConfig::udp(address.ip());
    ns.connections = vec![udp];
    let config = ResolverConfig::from_name_servers(vec![ns]);
    let mut builder =
        hickory_resolver::Resolver::builder_with_config(config, TokioRuntimeProvider::default());
    builder.options_mut().ip_strategy = LookupIpStrategy::Ipv4Only;
    if let Some(size) = cache_size {
        builder.options_mut().cache_size = size;
    }
    Ok((builder.build()?, task))
}

#[tokio::test]
async fn dns_ttl_refresh_replaces_endpoints_without_invalidating_active_leases() -> Result<()> {
    let generation = Arc::new(AtomicUsize::new(1));
    let answer = generation.clone();
    let (resolver, task) =
        spawn_mock_dns(1, None, move |_| answer.load(Ordering::Relaxed) as u8).await?;
    let mut backend = Backend::new(vec![], false, "backend.test".into(), "backend.test".into());
    backend.origins = vec![Origin {
        host: "backend.test".into(),
        port: 8080,
        weight: 1,
    }];
    backend.origins.push(Origin {
        host: "127.0.0.9".into(),
        port: 8080,
        weight: 1,
    });
    backend.options.balance = Balance::Hash(Key::Ip);
    let dynamic_address = |generation| format!("127.0.0.{generation}:8080").parse().unwrap();
    let key = (0..1000)
        .map(|i| i.to_string())
        .find(|key| {
            [1, 2].into_iter().all(|generation| {
                legacy_choice(
                    key,
                    &[
                        Endpoint {
                            address: dynamic_address(generation),
                            weight: 1,
                        },
                        Endpoint {
                            address: dynamic_address(9),
                            weight: 1,
                        },
                    ],
                ) == Some(dynamic_address(generation))
            })
        })
        .unwrap();
    let backend = Arc::new(backend);
    backend.maintain(Some(&resolver)).await;
    let lease = backend.select(&key).expect("initial DNS answer");
    let snapshot = backend.pool.lock().unwrap().selection.clone().unwrap();
    assert_eq!(lease.address, "127.0.0.1:8080".parse()?);
    generation.store(2, Ordering::Relaxed);
    backend.maintain(Some(&resolver)).await;
    assert_eq!(backend.select(&key).unwrap().address, lease.address);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    backend.maintain(Some(&resolver)).await;
    assert_eq!(
        backend.select(&key).unwrap().address,
        "127.0.0.2:8080".parse()?
    );
    assert_eq!(
        backend.select_from(&snapshot, &key).unwrap().address,
        lease.address
    );
    assert_eq!(lease.address, "127.0.0.1:8080".parse()?);
    assert!(lease.record_result(true, 1, Duration::from_secs(60)));
    assert_eq!(
        backend.select(&key).unwrap().address,
        "127.0.0.2:8080".parse()?
    );
    drop(lease);
    assert_eq!(backend.counters.active.load(), 0);
    task.abort();
    Ok(())
}

async fn changing_dns() -> Result<(
    hickory_resolver::TokioResolver,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
)> {
    // 0 = NXDOMAIN for failing.test, >0 = 127.0.0.<v>
    let failing_ip = Arc::new(AtomicUsize::new(1));
    let failing_srv = failing_ip.clone();
    let (resolver, task) = spawn_mock_dns(1, Some(0), move |qname| match qname {
        "failing.test" => failing_srv.load(Ordering::Relaxed) as u8,
        "healthy.test" => 2,
        _ => 0,
    })
    .await?;
    Ok((resolver, failing_ip, task))
}

#[tokio::test]
async fn dns_nxdomain_expires_only_failed_origin_and_keeps_fixed_ip_and_healthy_dns() -> Result<()>
{
    let (resolver, failing_ip, task) = changing_dns().await?;
    let mut backend = Backend::new(vec![], false, "mix.test".into(), "mix.test".into());
    backend.origins = vec![
        Origin {
            host: "127.0.0.9".into(),
            port: 8080,
            weight: 1,
        },
        Origin {
            host: "failing.test".into(),
            port: 8080,
            weight: 1,
        },
        Origin {
            host: "healthy.test".into(),
            port: 8080,
            weight: 1,
        },
    ];
    let backend = Arc::new(backend);
    backend.maintain(Some(&resolver)).await;
    let current_addrs = |b: &Backend| -> Vec<SocketAddr> {
        b.pool
            .lock()
            .unwrap()
            .endpoints
            .iter()
            .map(|(e, _)| e.address)
            .collect()
    };
    assert_eq!(
        current_addrs(&backend),
        vec![
            "127.0.0.1:8080".parse().unwrap(),
            "127.0.0.2:8080".parse().unwrap(),
            "127.0.0.9:8080".parse().unwrap(),
        ]
    );

    // Switch failing.test to NXDOMAIN and simulate 65s elapsed since its last DNS success.
    failing_ip.store(0, Ordering::Relaxed);
    {
        let mut pool = backend.pool.lock().unwrap();
        let past = Instant::now() - Duration::from_secs(65);
        pool.next_dns = past;
        pool.dns_success = past;
        if let Some(entry) = pool.dns_origins.get_mut(&1) {
            entry.valid_until = past;
            entry.first_failure_at = Some(past);
        }
    }
    backend.maintain(Some(&resolver)).await;
    assert_eq!(
        current_addrs(&backend),
        vec![
            "127.0.0.2:8080".parse().unwrap(),
            "127.0.0.9:8080".parse().unwrap(),
        ],
        "fixed IP and healthy DNS origin must stay in pool after another DNS origin fails >60s"
    );
    assert!(backend.select("").is_some());

    // Recover failing.test to a new IP and verify it rejoins the pool cleanly.
    failing_ip.store(3, Ordering::Relaxed);
    backend.pool.lock().unwrap().next_dns = Instant::now() - Duration::from_secs(1);
    backend.maintain(Some(&resolver)).await;
    assert_eq!(
        current_addrs(&backend),
        vec![
            "127.0.0.2:8080".parse().unwrap(),
            "127.0.0.3:8080".parse().unwrap(),
            "127.0.0.9:8080".parse().unwrap(),
        ]
    );

    // A DNS-only backend with no fixed IP still expires to empty after >60s of NXDOMAIN.
    let mut dns_only = Backend::new(vec![], false, "failing.test".into(), "failing.test".into());
    dns_only.origins = vec![Origin {
        host: "failing.test".into(),
        port: 8080,
        weight: 1,
    }];
    let dns_only = Arc::new(dns_only);
    dns_only.maintain(Some(&resolver)).await;
    assert_eq!(current_addrs(&dns_only).len(), 1);
    failing_ip.store(0, Ordering::Relaxed);
    {
        let mut pool = dns_only.pool.lock().unwrap();
        let past = Instant::now() - Duration::from_secs(65);
        pool.next_dns = past;
        pool.dns_success = past;
        if let Some(entry) = pool.dns_origins.get_mut(&0) {
            entry.valid_until = past;
            entry.first_failure_at = Some(past);
        }
    }
    dns_only.maintain(Some(&resolver)).await;
    assert!(current_addrs(&dns_only).is_empty());

    // A sibling with no successful answers must not preserve withdrawn addresses
    // of the healthy name when that name returns a different answer.
    let mut partial = Backend::new(vec![], false, "mixed".into(), "mixed".into());
    partial.origins = vec![
        Origin {
            host: "missing.test".into(),
            port: 8080,
            weight: 1,
        },
        Origin {
            host: "failing.test".into(),
            port: 8080,
            weight: 1,
        },
    ];
    for octet in [4, 5] {
        failing_ip.store(octet, Ordering::Relaxed);
        partial.pool.lock().unwrap().next_dns = Instant::now();
        partial.maintain(Some(&resolver)).await;
        assert_eq!(
            current_addrs(&partial),
            [format!("127.0.0.{octet}:8080").parse::<SocketAddr>()?]
        );
    }

    task.abort();
    Ok(())
}

#[tokio::test]
async fn dns_first_failure_keeps_only_the_initial_answers_of_that_origin() -> Result<()> {
    let (resolver, _, task) = changing_dns().await?;
    let initial = Backend::resolve_origins(
        vec![Origin {
            host: "localhost".into(),
            port: 8080,
            weight: 1,
        }],
        false,
        "app".into(),
        "app".into(),
    )?;
    let mut backend = initial.transport(true, "app".into(), "app".into());
    backend.origins[0].host = "missing.test".into();
    backend.maintain(Some(&resolver)).await;
    assert_eq!(backend.observation().endpoints, initial.endpoints.len());
    {
        let mut pool = backend.pool.lock().unwrap();
        pool.next_dns = Instant::now();
        let entry = pool.dns_origins.get_mut(&0).unwrap();
        entry.valid_until -= Duration::from_secs(65);
        if let Some(first_failure) = entry.first_failure_at.as_mut() {
            *first_failure -= Duration::from_secs(65);
        }
    }
    backend.maintain(Some(&resolver)).await;
    assert_eq!(backend.observation().endpoints, 0);
    task.abort();
    Ok(())
}

#[tokio::test]
async fn dns_overlap_preserves_the_total_weight_of_each_address() -> Result<()> {
    let (resolver, octet, task) = changing_dns().await?;
    let mut backend = Backend::new(vec![], false, "app".into(), "app".into());
    backend.origins = vec![
        Origin {
            host: "127.0.0.1".into(),
            port: 8080,
            weight: 2,
        },
        Origin {
            host: "failing.test".into(),
            port: 8080,
            weight: 3,
        },
    ];
    for (ip, weights) in [(1, vec![5]), (2, vec![2, 3]), (1, vec![5]), (0, vec![5])] {
        octet.store(ip, Ordering::Relaxed);
        backend.pool.lock().unwrap().next_dns = Instant::now();
        backend.maintain(Some(&resolver)).await;
        assert_eq!(
            backend
                .pool
                .lock()
                .unwrap()
                .endpoints
                .iter()
                .map(|(endpoint, _)| endpoint.weight)
                .collect::<Vec<_>>(),
            weights
        );
    }
    task.abort();
    Ok(())
}

#[tokio::test]
async fn dns_replacement_is_probed_before_the_old_health_interval_elapses() -> Result<()> {
    let (resolver, octet, task) = changing_dns().await?;
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = origin.local_addr()?;
    let mut backend = Backend::new(vec![], false, "app".into(), "app".into());
    backend.origins = vec![Origin {
        host: "failing.test".into(),
        port: address.port(),
        weight: 1,
    }];
    backend.options.health = Some(HealthCheck {
        path: "/health".into(),
        interval: Duration::from_secs(3600),
        timeout: Duration::from_secs(2),
        status: 200,
        ..Default::default()
    });
    let backend = Arc::new(backend);
    octet.store(2, Ordering::Relaxed);
    backend.maintain_dns(&resolver, None, 1).await;
    {
        let mut pool = backend.pool.lock().unwrap();
        pool.next_health = Instant::now() + Duration::from_secs(3600);
        pool.next_dns = Instant::now();
    }
    octet.store(1, Ordering::Relaxed);
    backend.maintain_dns(&resolver, None, 1).await;
    assert!(backend.select("").is_none());
    assert!(backend.needs_health());
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut socket, _) = origin.accept().await.unwrap();
        let mut buf = [0; 11];
        socket.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"GET /health");
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
    });
    backend.maintain_health(None, 1).await;
    assert_eq!(backend.select("").unwrap().address, address);
    assert!(!backend.needs_health());
    task.abort();
    Ok(())
}

#[test]
fn concurrent_selection_respects_capacity_and_least_connection_distribution() {
    use std::{sync::Barrier, thread};
    for balance in [
        Balance::RoundRobin,
        Balance::LeastConnections,
        Balance::Hash(Key::Ip),
        Balance::Sticky("session".into()),
    ] {
        let endpoints = (1..=8)
            .map(|i| Endpoint {
                address: format!("127.0.0.{i}:80").parse().unwrap(),
                weight: 1,
            })
            .collect();
        let mut backend = Backend::new(endpoints, false, "test".into(), "test".into());
        backend.options.balance = balance.clone();
        backend.options.max_inflight = 8;
        let backend = Arc::new(backend);
        let barrier = Barrier::new(32);
        for _ in 0..16 {
            let leases = thread::scope(|scope| {
                let jobs: Vec<_> = (0..32)
                    .map(|i| {
                        let (backend, barrier) = (&backend, &barrier);
                        scope.spawn(move || {
                            barrier.wait();
                            backend.select(&i.to_string())
                        })
                    })
                    .collect();
                jobs.into_iter()
                    .filter_map(|job| job.join().unwrap())
                    .collect::<Vec<_>>()
            });
            assert_eq!(leases.len(), 8, "{balance:?}");
            assert_eq!(backend.observation().active, 8);
            assert!(backend.select("full").is_none());
            if balance == Balance::LeastConnections {
                let addresses: std::collections::BTreeSet<_> =
                    leases.iter().map(|l| l.address).collect();
                assert_eq!(addresses.len(), 8);
            }
            drop(leases);
            assert_eq!(backend.observation().active, 0);
            assert_eq!(
                backend
                    .pool
                    .lock()
                    .unwrap()
                    .endpoints
                    .iter()
                    .map(|(_, s)| s.active.load())
                    .sum::<usize>(),
                0
            );
        }
    }
}

#[test]
fn weighted_round_robin_preserves_sequence_across_health_changes() {
    let endpoints: Vec<_> = [0, 1, 3, 7]
        .into_iter()
        .enumerate()
        .map(|(i, weight)| Endpoint {
            address: format!("127.0.0.{}:80", i + 1).parse().unwrap(),
            weight,
        })
        .collect();
    let mut backend = Backend::new(endpoints.clone(), false, "test".into(), "test".into());
    backend.options.health = Some(HealthCheck {
        path: "/health".into(),
        interval: Duration::from_secs(1),
        timeout: Duration::from_millis(100),
        status: 200,
        ..Default::default()
    });
    let backend = Arc::new(backend);
    assert!(backend.select("").is_none());
    let states = backend.pool.lock().unwrap().endpoints.clone();
    for (_, state) in states.iter() {
        state.set_active_health(true, &backend.counters.health_revision);
    }
    let cursor = u64::MAX - 10;
    backend.cursor.store(cursor, Ordering::Relaxed);
    for stage in 0..5 {
        match stage {
            1 => assert!(backend.record_result(
                endpoints[2].address,
                true,
                1,
                Duration::from_secs(60)
            )),
            2 => states[3]
                .1
                .set_active_health(false, &backend.counters.health_revision),
            3 => {
                backend.record_result(endpoints[2].address, false, 1, Duration::from_secs(60));
            }
            4 => states[3]
                .1
                .set_active_health(true, &backend.counters.health_revision),
            _ => {}
        }
        let active: Vec<_> = endpoints
            .iter()
            .enumerate()
            .filter(|(i, e)| {
                e.weight > 0
                    && !((1..=2).contains(&stage) && *i == 2 || (2..=3).contains(&stage) && *i == 3)
            })
            .map(|(_, e)| e.clone())
            .collect();
        let total: usize = active.iter().map(|e| e.weight as usize).sum();
        let mut expected_current = vec![0i64; active.len()];
        let mut counts = std::collections::BTreeMap::<SocketAddr, usize>::new();
        for _ in 0..(total * 3) {
            let mut best_idx = 0usize;
            let mut best_weight = i64::MIN;
            for (idx, ep) in active.iter().enumerate() {
                expected_current[idx] += i64::from(ep.weight);
                if expected_current[idx] > best_weight {
                    best_weight = expected_current[idx];
                    best_idx = idx;
                }
            }
            expected_current[best_idx] -= total as i64;
            let chosen = backend.select("").unwrap().address;
            assert_eq!(chosen, active[best_idx].address, "stage {stage}");
            *counts.entry(chosen).or_default() += 1;
        }
        for ep in &active {
            assert_eq!(
                counts.get(&ep.address).copied().unwrap_or(0),
                ep.weight as usize * 3,
                "stage {stage} endpoint {}",
                ep.address
            );
        }
    }
}

#[test]
fn empty_selection_recovers_after_cooldown_without_maintenance() {
    for balance in [
        Balance::RoundRobin,
        Balance::LeastConnections,
        Balance::Hash(Key::Ip),
        Balance::Sticky("session".into()),
    ] {
        let endpoints: Vec<_> = (1..=2)
            .map(|i| Endpoint {
                address: format!("127.0.0.{i}:80").parse().unwrap(),
                weight: u32::MAX,
            })
            .collect();
        let mut backend = Backend::new(endpoints.clone(), false, "test".into(), "test".into());
        backend.options.balance = balance;
        let backend = Arc::new(backend);
        assert!(backend.select("warm").is_some());
        assert!(backend.record_result(endpoints[0].address, true, 1, Duration::from_secs(60)));
        assert!(backend.record_result(endpoints[1].address, true, 1, Duration::from_millis(50)));
        assert!(backend.select("blocked").is_none());
        std::thread::sleep(Duration::from_millis(70));
        for _ in 0..100 {
            assert_eq!(
                backend.select("recovered").unwrap().address,
                endpoints[1].address
            );
        }
        assert!(!backend.record_result(endpoints[0].address, false, 1, Duration::from_secs(60)));
        assert_eq!(backend.observation().eligible, 2);
        assert!(backend.select("both").is_some());
        assert_eq!(backend.observation().active, 0);
    }
}

#[test]
fn single_endpoint_preserves_health_cooldown_and_capacity() {
    let address = "127.0.0.1:80".parse().unwrap();
    for active_health in [false, true] {
        let mut backend = Backend::new(
            vec![Endpoint { address, weight: 1 }],
            false,
            "test".into(),
            "test".into(),
        );
        backend.options.max_inflight = 1;
        if active_health {
            backend.options.health = Some(HealthCheck {
                path: "/health".into(),
                interval: Duration::from_secs(1),
                timeout: Duration::from_millis(100),
                status: 200,
                ..Default::default()
            });
        }
        let backend = Arc::new(backend);
        let state = backend.pool.lock().unwrap().endpoints[0].1.clone();
        if active_health {
            assert!(backend.select("").is_none());
            state.set_active_health(true, &backend.counters.health_revision);
        }
        let lease = backend.select("").unwrap();
        assert!(backend.select("").is_none());
        assert!(lease.record_result(true, 1, Duration::from_millis(20)));
        drop(lease);
        assert!(backend.select("").is_none());
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(backend.select("").unwrap().address, address);
        if active_health {
            state.set_active_health(false, &backend.counters.health_revision);
            assert!(backend.select("").is_none());
        }
        assert_eq!(backend.observation().active, 0);
    }
}

#[test]
fn retry_selection_excludes_peers_without_bypassing_the_backend_budget() {
    for balance in [
        Balance::RoundRobin,
        Balance::LeastConnections,
        Balance::Hash(crate::traffic::Key::Ip),
        Balance::Sticky("route".into()),
    ] {
        let addresses = [
            "127.0.0.1:8001".parse().unwrap(),
            "127.0.0.1:8002".parse().unwrap(),
        ];
        let mut backend = Backend::new(
            addresses
                .into_iter()
                .map(|address| Endpoint { address, weight: 5 })
                .collect(),
            false,
            "app".into(),
            "app".into(),
        );
        backend.options.balance = balance;
        backend.options.max_inflight = 1;
        let backend = Arc::new(backend);
        let first = backend.select("tenant").unwrap();
        let address = first.address;
        assert!(backend.select_excluding("tenant", &[address]).is_none());
        drop(first);
        let next = backend.select_excluding("tenant", &[address]).unwrap();
        assert_ne!(next.address, address);
        drop(next);
        assert!(backend.select_excluding("tenant", &addresses).is_none());
        assert_eq!(backend.counters.active.load(), 0);
    }
}

#[test]
fn smooth_weighted_round_robin_matches_short_term_balance_for_scaled_and_coprime_weights() {
    let ep1: SocketAddr = "127.0.0.1:9001".parse().unwrap();
    let ep2: SocketAddr = "127.0.0.2:9002".parse().unwrap();

    // Scaled equal weights 5000:5000 must distribute 4/4 across 8 concurrent requests just like 1:1.
    let scaled = Arc::new(Backend::new(
        vec![
            Endpoint {
                address: ep1,
                weight: 5000,
            },
            Endpoint {
                address: ep2,
                weight: 5000,
            },
        ],
        false,
        "scaled".into(),
        "scaled".into(),
    ));
    let mut seq = Vec::new();
    for _ in 0..8 {
        seq.push(scaled.select("").unwrap().address);
    }
    let c1 = seq.iter().filter(|&&a| a == ep1).count();
    let c2 = seq.iter().filter(|&&a| a == ep2).count();
    assert_eq!(
        (c1, c2),
        (4, 4),
        "5000:5000 produced bursty sequence: {seq:?}"
    );

    // Coprime large weights 5001:4999 must also stay smooth in the short term and exact over a full cycle.
    let coprime = Arc::new(Backend::new(
        vec![
            Endpoint {
                address: ep1,
                weight: 5001,
            },
            Endpoint {
                address: ep2,
                weight: 4999,
            },
        ],
        false,
        "coprime".into(),
        "coprime".into(),
    ));
    let mut short = Vec::new();
    let mut total_ep1 = 0usize;
    let mut total_ep2 = 0usize;
    let mut run = 0usize;
    let mut max_run = 0usize;
    let mut prev = None;
    for i in 0..10_000 {
        let addr = coprime.select("").unwrap().address;
        if i < 8 {
            short.push(addr);
        }
        if addr == ep1 {
            total_ep1 += 1;
        } else {
            total_ep2 += 1;
        }
        if prev == Some(addr) {
            run += 1;
        } else {
            run = 1;
            prev = Some(addr);
        }
        max_run = max_run.max(run);
    }
    assert_eq!(
        (
            short.iter().filter(|&&a| a == ep1).count(),
            short.iter().filter(|&&a| a == ep2).count()
        ),
        (4, 4),
        "5001:4999 short-term distribution unbalanced: {short:?}"
    );
    assert!(
        max_run <= 2,
        "expected smooth interleaving for 5001:4999, got max run {max_run}"
    );
    assert_eq!((total_ep1, total_ep2), (5001, 4999));
}

#[test]
fn retry_excluding_failed_primary_distributes_smoothly_across_101_to_100_backups() {
    let primary: SocketAddr = "127.0.0.1:9100".parse().unwrap();
    let backup_a: SocketAddr = "127.0.0.1:9101".parse().unwrap();
    let backup_b: SocketAddr = "127.0.0.1:9102".parse().unwrap();

    let backend = Arc::new(Backend::new(
        vec![
            Endpoint {
                address: primary,
                weight: 10000,
            },
            Endpoint {
                address: backup_a,
                weight: 101,
            },
            Endpoint {
                address: backup_b,
                weight: 100,
            },
        ],
        false,
        "retry-swrr".into(),
        "retry-swrr".into(),
    ));

    // Simulate 8 concurrent requests hitting the failing primary (passive ejection disabled),
    // then each retrying via replace_lease_excluding(&[primary]).
    let mut leases: Vec<_> = (0..8).map(|_| backend.select("").unwrap()).collect();
    assert!(leases.iter().all(|l| l.address == primary));

    let mut retried_a = 0usize;
    let mut retried_b = 0usize;
    for lease in leases.drain(..) {
        let next = backend
            .replace_lease_excluding(lease, "", &[primary])
            .unwrap_or_else(|_| panic!("retry must pick a backup"));
        match next.address {
            a if a == backup_a => retried_a += 1,
            b if b == backup_b => retried_b += 1,
            other => panic!("unexpected retry target {other}"),
        }
        drop(next);
    }
    assert_eq!(
        (retried_a, retried_b),
        (4, 4),
        "101:100 backups must distribute retries smoothly (4/4), not crowd onto 101"
    );

    // Even after 51 primary picks cause backup_a to win a full-pool turn (skewing primary
    // SWRR current weights by ~10k), retrying away from primary must still distribute 4/4.
    for _ in 0..51 {
        let _ = backend.select("").unwrap();
    }
    let mut post_primary_a = 0usize;
    let mut post_primary_b = 0usize;
    for _ in 0..8 {
        let lease = backend.select_excluding("", &[primary]).unwrap();
        if lease.address == backup_a {
            post_primary_a += 1;
        } else if lease.address == backup_b {
            post_primary_b += 1;
        }
    }
    assert_eq!((post_primary_a, post_primary_b), (4, 4));
}

#[test]
fn equal_weight_hash_matches_weighted_log_formula_exactly() {
    for weight in [1u32, 7] {
        let endpoints: Vec<Endpoint> = (1..=50)
            .map(|i| Endpoint {
                address: format!("10.0.0.{i}:8080").parse().unwrap(),
                weight,
            })
            .collect();
        for balance in [
            Balance::Hash(Key::Header("x-user".into())),
            Balance::Sticky("session".into()),
        ] {
            let mut backend = Backend::new(endpoints.clone(), false, "eq".into(), "eq".into());
            backend.options.balance = balance;
            let backend = Arc::new(backend);
            for i in 0..1000 {
                let key = format!("user-session-{i}");
                assert_eq!(
                    backend.select(&key).map(|l| l.address),
                    legacy_choice(&key, &endpoints),
                    "weight={weight} key={key}"
                );
            }
            assert_eq!(backend.counters.active.load(), 0);
        }
    }
}

#[tokio::test]
async fn dns_ttl_ge_60s_retains_stale_endpoints_on_transient_error_and_expires_after_grace()
-> Result<()> {
    // 0 = NXDOMAIN, >0 = 127.0.0.<v> with TTL = 300s (>> 60s stale grace window!)
    let octet = Arc::new(AtomicUsize::new(1));
    let srv_octet = octet.clone();
    let (resolver, task) = spawn_mock_dns(300, Some(0), move |_| {
        srv_octet.load(Ordering::Relaxed) as u8
    })
    .await?;

    let mut backend = Backend::new(vec![], false, "ttl300.test".into(), "ttl300.test".into());
    backend.origins = vec![Origin {
        host: "ttl300.test".into(),
        port: 8080,
        weight: 1,
    }];
    let backend = Arc::new(backend);
    backend.maintain(Some(&resolver)).await;
    assert_eq!(backend.observation().endpoints, 1);

    // Simulate 302s passing (past the 300s TTL, e.g. 2s lookup timeout) and a transient DNS error.
    // Previously `finished - success > 60s` wiped all endpoints immediately on the very first error!
    octet.store(0, Ordering::Relaxed);
    {
        let mut pool = backend.pool.lock().unwrap();
        let ttl_expired = Instant::now() - Duration::from_secs(2);
        pool.next_dns = ttl_expired;
        pool.dns_success = Instant::now() - Duration::from_secs(302);
        pool.dns_origins.get_mut(&0).unwrap().valid_until = ttl_expired;
    }
    backend.maintain(Some(&resolver)).await;
    assert_eq!(
        backend.observation().endpoints,
        1,
        "stale endpoints must be retained during 60s grace period after TTL expiry even when TTL >= 60s"
    );
    assert!(
        backend.pool.lock().unwrap().dns_origins[&0]
            .first_failure_at
            .is_some()
    );

    // Transient recovery within grace resets first_failure_at and updates endpoint cleanly.
    octet.store(2, Ordering::Relaxed);
    backend.pool.lock().unwrap().next_dns = Instant::now() - Duration::from_secs(1);
    backend.maintain(Some(&resolver)).await;
    assert_eq!(
        backend.select("").unwrap().address,
        "127.0.0.2:8080".parse()?
    );
    assert!(
        backend.pool.lock().unwrap().dns_origins[&0]
            .first_failure_at
            .is_none()
    );

    // Sustained failure > 60s past BOTH TTL expiry and first failure must expire endpoints to empty.
    octet.store(0, Ordering::Relaxed);
    {
        let mut pool = backend.pool.lock().unwrap();
        let expired = Instant::now() - Duration::from_secs(65);
        pool.next_dns = expired;
        let entry = pool.dns_origins.get_mut(&0).unwrap();
        entry.valid_until = expired;
        entry.first_failure_at = Some(expired);
    }
    backend.maintain(Some(&resolver)).await;
    assert_eq!(backend.observation().endpoints, 0);

    // Regression for Z3 CE (formal-perf #144 #3a/#3b):
    // (a) Never evict while `finished < valid_until` even if `first_failure_at` was > 60s ago.
    // (b) First failure after `valid_until` expired > 60s ago still receives a full 60s grace.
    let base = Instant::now();
    let valid_future = base + Duration::from_secs(300);
    let fail_early = base + Duration::from_secs(10);
    assert!(
        !crate::backend::dns_stale_expired(
            valid_future,
            fail_early,
            base + Duration::from_secs(75),
        ),
        "origin with 225s of valid TTL remaining must not be evicted early"
    );
    assert!(
        crate::backend::dns_stale_expired(
            valid_future,
            fail_early,
            base + Duration::from_secs(361),
        ),
        "origin must expire once >60s past both valid_until and first_failure"
    );
    let first_fail_delayed = base + Duration::from_secs(65);
    assert!(
        !crate::backend::dns_stale_expired(base, first_fail_delayed, first_fail_delayed),
        "first observed failure after delayed refresh must receive 60s grace"
    );
    assert!(
        !crate::backend::dns_stale_expired(
            base,
            first_fail_delayed,
            first_fail_delayed + Duration::from_secs(60),
        ),
        "exact 60s boundary remains within grace"
    );
    assert!(
        crate::backend::dns_stale_expired(
            base,
            first_fail_delayed,
            first_fail_delayed + Duration::from_secs(61),
        ),
        "61s past first_failure must expire"
    );

    task.abort();
    Ok(())
}

#[tokio::test]
async fn active_health_probe_supports_cleartext_h2c_backends() -> Result<()> {
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = origin.local_addr()?;
    let server = tokio::spawn(async move {
        let (socket, _) = origin.accept().await.unwrap();
        let io = hyper_util::rt::TokioIo::new(socket);
        let svc =
            hyper::service::service_fn(|req: http::Request<hyper::body::Incoming>| async move {
                assert_eq!(req.version(), http::Version::HTTP_2);
                assert_eq!(req.uri().path(), "/healthz");
                Ok::<_, std::convert::Infallible>(http::Response::new(http_body_util::Empty::<
                    bytes::Bytes,
                >::new()))
            });
        let _ = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
            .serve_connection(io, svc)
            .await;
    });
    let mut backend = Backend::new(
        vec![Endpoint { address, weight: 1 }],
        false,
        "grpc.internal".into(),
        "grpc.internal".into(),
    );
    backend.profile.protocol = crate::upstream::Protocol::Http2;
    backend.options.health = Some(HealthCheck {
        path: "/healthz".into(),
        interval: Duration::from_secs(60),
        timeout: Duration::from_secs(2),
        status: 200,
        ..Default::default()
    });
    let backend = Arc::new(backend);
    assert!(backend.select("").is_none());
    backend.maintain_health(None, 1).await;
    assert_eq!(
        backend
            .select("")
            .expect("h2c active health probe must mark endpoint healthy")
            .address,
        address
    );
    server.abort();
    Ok(())
}

#[test]
#[ignore]
fn bench_sticky_hash_concurrent_8t() {
    let endpoints: Vec<Endpoint> = (1..=20)
        .map(|i| Endpoint {
            address: format!("10.0.0.{i}:8080").parse().unwrap(),
            weight: 1,
        })
        .collect();
    let mut backend = Backend::new(endpoints, false, "sticky".into(), "sticky".into());
    backend.options.balance = Balance::Sticky("session".into());
    let backend = Arc::new(backend);
    let keys: Arc<Vec<String>> = Arc::new((0..64).map(|i| format!("sess-hot-{i:03}")).collect());
    let threads = 8usize;
    let ops_per_thread = 50_000usize;
    let start = std::time::Instant::now();
    let handles: Vec<_> = (0..threads)
        .map(|t| {
            let backend = backend.clone();
            let keys = keys.clone();
            std::thread::spawn(move || {
                let mut ok = 0usize;
                for i in 0..ops_per_thread {
                    let key = &keys[(t * 13 + i) & 63];
                    if let Some(lease) = backend.select(key) {
                        ok += 1;
                        drop(lease);
                    }
                }
                ok
            })
        })
        .collect();
    let total: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();
    let elapsed = start.elapsed();
    assert_eq!(total, threads * ops_per_thread);
    let ops = (threads * ops_per_thread) as f64;
    println!(
        "BENCH sticky_hash_concurrent_8t: total={:.3} ms ({:.4} us/op, {:.2} Mops/s)",
        elapsed.as_secs_f64() * 1e3,
        elapsed.as_secs_f64() * 1e6 / ops,
        ops / elapsed.as_secs_f64() / 1e6
    );
}

#[test]
fn health_check_rise_fall_hysteresis_and_sticky_cookie_options() {
    let ep: SocketAddr = "127.0.0.1:9001".parse().unwrap();
    let mut backend = Backend::new(
        vec![Endpoint {
            address: ep,
            weight: 1,
        }],
        false,
        "svc".into(),
        "svc".into(),
    );
    backend.options.health = Some(HealthCheck {
        rise: 2,
        fall: 2,
        ..Default::default()
    });
    let backend = Arc::new(backend);
    let set_probe = |ok: bool| {
        let state = backend.pool.lock().unwrap().endpoints[0].1.clone();
        state.set_active_health_with_thresholds(ok, 2, 2, &backend.counters.health_revision);
    };
    // Initially unready until rise=2 consecutive successes.
    assert!(backend.select("").is_none());
    set_probe(true);
    assert!(backend.select("").is_none());
    set_probe(true);
    assert!(backend.select("").is_some());
    // fall=2: a single failure does not mark unhealthy; 2 consecutive failures do.
    set_probe(false);
    assert!(backend.select("").is_some());
    set_probe(false);
    assert!(backend.select("").is_none());
    // rise=2: a single success does not restore; 2 consecutive successes do.
    set_probe(true);
    assert!(backend.select("").is_none());
    set_probe(true);
    assert!(backend.select("").is_some());

    // StickyCookieOptions formatting & validation.
    let opts = StickyCookieOptions {
        path: "/api".into(),
        max_age_secs: Some(3600),
        same_site: "Strict".into(),
        domain: Some("example.com".into()),
        http_only: true,
        secure: Some(true),
    };
    opts.validate().unwrap();
    assert_eq!(
        opts.format_set_cookie("sid", "abc", false),
        "sid=abc; Path=/api; Domain=example.com; Max-Age=3600; HttpOnly; SameSite=Strict; Secure"
    );
    let bad_samesite_none = StickyCookieOptions {
        same_site: "None".into(),
        secure: Some(false),
        ..Default::default()
    };
    assert!(bad_samesite_none.validate().is_err());
}

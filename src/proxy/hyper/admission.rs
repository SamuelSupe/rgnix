use crate::{runtime::Limits, telemetry::Telemetry};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex, OnceLock, RwLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const PEER_SHARDS: usize = 64;

#[derive(Default)]
struct Counts {
    connections: usize,
    pending: usize,
}

#[repr(align(64))]
#[derive(Default)]
struct PeerShard(Mutex<HashMap<IpAddr, Counts>>);

#[inline]
fn peer_shard_index(peer: IpAddr) -> usize {
    static SALT: OnceLock<u64> = OnceLock::new();
    let salt = *SALT.get_or_init(rand::random);
    let mut x = match peer {
        IpAddr::V4(ip) => u64::from(u32::from(ip)) ^ salt,
        IpAddr::V6(ip) => {
            let bits = u128::from(ip);
            (bits as u64) ^ ((bits >> 64) as u64).rotate_left(29) ^ salt
        }
    };
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    (x as usize) & (PEER_SHARDS - 1)
}

pub(crate) struct Admission {
    connections: Arc<Semaphore>,
    pending: Arc<Semaphore>,
    per_ip: usize,
    per_listener: usize,
    pending_per_ip: usize,
    peers: Box<[PeerShard; PEER_SHARDS]>,
    listeners: RwLock<HashMap<SocketAddr, Arc<AtomicUsize>>>,
    telemetry: Arc<Telemetry>,
}

struct LeaseState {
    peer: Option<IpAddr>,
    pending: bool,
    pending_permit: Option<OwnedSemaphorePermit>,
}

pub(crate) struct Lease {
    admission: Arc<Admission>,
    listener_count: Arc<AtomicUsize>,
    _connection: OwnedSemaphorePermit,
    pending: AtomicBool,
    state: Mutex<LeaseState>,
}

#[inline]
fn normalize_ip(peer: IpAddr) -> IpAddr {
    match peer {
        IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4),
        ip => ip,
    }
}

impl Admission {
    pub(crate) fn new(limits: &Limits, listeners: usize, telemetry: Arc<Telemetry>) -> Arc<Self> {
        let total = limits.hyper_max_connections;
        let automatic_ip = (total / 4).max(1);
        let per_ip = if limits.hyper_max_connections_per_ip == 0 {
            automatic_ip
        } else {
            limits.hyper_max_connections_per_ip.min(total)
        };
        let per_listener = if limits.hyper_max_connections_per_listener == 0 {
            (total / listeners.max(1)).max(1)
        } else {
            limits.hyper_max_connections_per_listener.min(total)
        };
        let pending = if limits.hyper_max_handshakes == 0 {
            (total / 4).max(1)
        } else {
            limits.hyper_max_handshakes.min(total)
        };
        let pending_per_ip = if limits.hyper_max_handshakes_per_ip == 0 {
            (per_ip / 16).max((per_ip / 2).min(16)).max(1).min(pending)
        } else {
            limits.hyper_max_handshakes_per_ip.min(per_ip).min(pending)
        };
        Arc::new(Self {
            connections: Arc::new(Semaphore::new(total)),
            pending: Arc::new(Semaphore::new(pending)),
            per_ip,
            per_listener,
            pending_per_ip,
            peers: Box::new(std::array::from_fn(|_| PeerShard::default())),
            listeners: RwLock::new(HashMap::new()),
            telemetry,
        })
    }

    fn listener_counter(&self, listener: SocketAddr) -> Arc<AtomicUsize> {
        if let Some(counter) = self
            .listeners
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&listener)
            .cloned()
        {
            return counter;
        }
        let mut listeners = self.listeners.write().unwrap_or_else(|e| e.into_inner());
        listeners
            .entry(listener)
            .or_insert_with(|| Arc::new(AtomicUsize::new(0)))
            .clone()
    }

    fn release_peer(&self, peer: IpAddr, release_pending: bool) {
        let mut peers = self.peers[peer_shard_index(peer)]
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(counts) = peers.get_mut(&peer) {
            if release_pending {
                counts.pending = counts.pending.saturating_sub(1);
            }
            counts.connections = counts.connections.saturating_sub(1);
            if counts.connections == 0 {
                peers.remove(&peer);
            }
        }
    }

    fn record_rejection(&self, reason: &'static str) {
        self.telemetry.traffic.hyper_rejected.inc();
        self.telemetry
            .traffic
            .hyper_admission_rejected
            .with_label_values(&[reason])
            .inc();
    }

    pub(in crate::proxy) fn acquire(
        self: &Arc<Self>,
        listener: SocketAddr,
        peer: IpAddr,
    ) -> Result<Arc<Lease>, &'static str> {
        self.acquire_inner(listener, Some(normalize_ip(peer)))
    }

    /// Acquires global, per-listener, and handshake slots without charging per-IP
    /// limits against a trusted L4 proxy/load-balancer peer. Callers using PROXY
    /// protocol should call `Lease::rekey` with the real client IP once parsed.
    pub(super) fn acquire_trusted(
        self: &Arc<Self>,
        listener: SocketAddr,
    ) -> Result<Arc<Lease>, &'static str> {
        self.acquire_inner(listener, None)
    }

    fn acquire_inner(
        self: &Arc<Self>,
        listener: SocketAddr,
        peer: Option<IpAddr>,
    ) -> Result<Arc<Lease>, &'static str> {
        let admitted = || {
            let listener_count = self.listener_counter(listener);
            let mut peers_guard = peer.map(|ip| {
                self.peers[peer_shard_index(ip)]
                    .0
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
            });
            if let (Some(ip), Some(peers)) = (peer, peers_guard.as_ref())
                && peers.get(&ip).is_some_and(|c| c.connections >= self.per_ip)
            {
                return Err("ip");
            }
            let reserved_listener = listener_count
                .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                    (n < self.per_listener).then_some(n + 1)
                })
                .is_ok();
            if !reserved_listener {
                return Err("listener");
            }
            if let (Some(ip), Some(peers)) = (peer, peers_guard.as_ref())
                && peers
                    .get(&ip)
                    .is_some_and(|c| c.pending >= self.pending_per_ip)
            {
                listener_count.fetch_sub(1, Ordering::AcqRel);
                return Err("handshake_ip");
            }
            let connection = match self.connections.clone().try_acquire_owned() {
                Ok(permit) => permit,
                Err(_) => {
                    listener_count.fetch_sub(1, Ordering::AcqRel);
                    return Err("process");
                }
            };
            let pending = match self.pending.clone().try_acquire_owned() {
                Ok(permit) => permit,
                Err(_) => {
                    listener_count.fetch_sub(1, Ordering::AcqRel);
                    return Err("handshake");
                }
            };
            if let (Some(ip), Some(peers)) = (peer, peers_guard.as_mut()) {
                let counts = peers.entry(ip).or_default();
                counts.connections += 1;
                counts.pending += 1;
            }
            drop(peers_guard);
            self.telemetry.traffic.hyper_connections.inc();
            self.telemetry.traffic.hyper_pending.inc();
            Ok(Arc::new(Lease {
                admission: self.clone(),
                listener_count,
                _connection: connection,
                pending: AtomicBool::new(true),
                state: Mutex::new(LeaseState {
                    peer,
                    pending: true,
                    pending_permit: Some(pending),
                }),
            }))
        };
        let result = admitted();
        if let Err(reason) = result {
            self.record_rejection(reason);
        }
        result
    }
}

impl Lease {
    /// Re-keys per-IP admission accounting onto the real client IP (e.g. after
    /// parsing a PROXY protocol header from a `proxy_trusted` load balancer).
    /// Acquires the new client IP slot before releasing any previous tracked peer.
    pub(super) fn rekey(&self, new_peer: IpAddr) -> Result<(), &'static str> {
        let new_peer = normalize_ip(new_peer);
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.peer == Some(new_peer) {
            return Ok(());
        }
        let is_pending = state.pending;
        {
            let mut peers = self.admission.peers[peer_shard_index(new_peer)]
                .0
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if peers
                .get(&new_peer)
                .is_some_and(|c| c.connections >= self.admission.per_ip)
            {
                drop(peers);
                self.admission.record_rejection("ip");
                return Err("ip");
            }
            if is_pending
                && peers
                    .get(&new_peer)
                    .is_some_and(|c| c.pending >= self.admission.pending_per_ip)
            {
                drop(peers);
                self.admission.record_rejection("handshake_ip");
                return Err("handshake_ip");
            }
            let counts = peers.entry(new_peer).or_default();
            counts.connections += 1;
            if is_pending {
                counts.pending += 1;
            }
        }
        if let Some(old_peer) = state.peer.replace(new_peer) {
            self.admission.release_peer(old_peer, is_pending);
        }
        Ok(())
    }

    #[inline(always)]
    pub(in crate::proxy) fn established(&self) {
        if !self.pending.load(Ordering::Relaxed) {
            return;
        }
        self.establish_slow();
    }

    #[cold]
    #[inline(never)]
    fn establish_slow(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !state.pending {
            return;
        }
        state.pending = false;
        self.pending.store(false, Ordering::Release);
        if let Some(peer) = state.peer {
            let mut peers = self.admission.peers[peer_shard_index(peer)]
                .0
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(counts) = peers.get_mut(&peer) {
                counts.pending = counts.pending.saturating_sub(1);
            }
        }
        self.admission.telemetry.traffic.hyper_pending.dec();
        state.pending_permit.take();
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.established();
        let peer = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .peer
            .take();
        if let Some(peer) = peer {
            self.admission.release_peer(peer, false);
        }
        self.listener_count.fetch_sub(1, Ordering::AcqRel);
        self.admission.telemetry.traffic.hyper_connections.dec();
    }
}

pub(super) fn accept_error(error: &std::io::Error) -> Option<&'static str> {
    use std::io::ErrorKind;
    if matches!(
        error.kind(),
        ErrorKind::Interrupted
            | ErrorKind::WouldBlock
            | ErrorKind::ConnectionAborted
            | ErrorKind::ConnectionReset
    ) {
        return Some("transient");
    }
    #[cfg(unix)]
    match error.raw_os_error() {
        Some(libc::EMFILE | libc::ENFILE | libc::ENOMEM | libc::ENOBUFS) => {
            return Some("resources");
        }
        Some(
            libc::ENETDOWN
            | libc::EPROTO
            | libc::ENOPROTOOPT
            | libc::EHOSTUNREACH
            | libc::ENETUNREACH
            | libc::EOPNOTSUPP,
        ) => return Some("transient"),
        _ => {}
    }
    None
}

#[cfg(test)]
pub(super) fn test_telemetry() -> Arc<Telemetry> {
    Telemetry::with_workers(
        crate::otlp::Options {
            otlp_logs_endpoint: None,
            otlp_traces_endpoint: None,
            trace_sample_ratio: 0.0,
        },
        1,
    )
    .unwrap()
}

#[cfg(test)]
pub(super) fn test_limits() -> Limits {
    Limits::for_test()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automatic_defaults_scale_proportionally_and_honor_explicit_limits() {
        let mut limits = test_limits();
        limits.hyper_max_connections = 1024;
        let default_adm = Admission::new(&limits, 1, test_telemetry());
        assert_eq!(default_adm.per_ip, 256);
        assert_eq!(default_adm.pending.available_permits(), 256);
        assert_eq!(default_adm.pending_per_ip, 16);

        limits.hyper_max_connections = 100_000;
        let scaled = Admission::new(&limits, 1, test_telemetry());
        assert_eq!(scaled.per_ip, 25_000);
        assert_eq!(scaled.pending.available_permits(), 25_000);
        assert_eq!(scaled.pending_per_ip, 1_562);

        limits.hyper_max_connections_per_ip = 500;
        limits.hyper_max_handshakes = 400;
        limits.hyper_max_handshakes_per_ip = 25;
        let explicit = Admission::new(&limits, 1, test_telemetry());
        assert_eq!(explicit.per_ip, 500);
        assert_eq!(explicit.pending.available_permits(), 400);
        assert_eq!(explicit.pending_per_ip, 25);
    }

    #[test]
    fn trusted_proxy_exempt_from_pre_pp_per_ip_and_rekey_enforces_real_client_ip() {
        let mut limits = test_limits();
        limits.hyper_max_connections = 10;
        limits.hyper_max_connections_per_ip = 2;
        limits.hyper_max_handshakes = 10;
        limits.hyper_max_handshakes_per_ip = 1;
        let tel = test_telemetry();
        let adm = Admission::new(&limits, 1, tel.clone());
        let listener: SocketAddr = "127.0.0.1:8080".parse().unwrap();

        // Trusted LB can open > pending_per_ip (1) and > per_ip (2) concurrent handshakes.
        let l1 = adm.acquire_trusted(listener).unwrap();
        let l2 = adm.acquire_trusted(listener).unwrap();
        let l3 = adm.acquire_trusted(listener).unwrap();

        let client_a: IpAddr = "198.51.100.10".parse().unwrap();
        let client_b: IpAddr = "198.51.100.11".parse().unwrap();

        // Re-keying onto distinct client IPs succeeds cleanly.
        assert!(l1.rekey(client_a).is_ok());
        assert!(l2.rekey(client_b).is_ok());

        // Second concurrent pending handshake for client_a is rejected by handshake_ip.
        assert_eq!(l3.rekey(client_a), Err("handshake_ip"));

        // Once l1 is established, client_a can start a 2nd handshake (up to per_ip = 2).
        l1.established();
        assert!(l3.rekey(client_a).is_ok());
        l3.established();

        // A 3rd concurrent connection for client_a exceeds per_ip = 2.
        let l4 = adm.acquire_trusted(listener).unwrap();
        assert_eq!(l4.rekey(client_a), Err("ip"));

        drop((l1, l2, l3, l4));
        assert_eq!(tel.traffic.hyper_connections.get(), 0);
        assert_eq!(tel.traffic.hyper_pending.get(), 0);
        assert_eq!(adm.connections.available_permits(), 10);
        assert_eq!(adm.pending.available_permits(), 10);
    }

    #[test]
    fn admission_zero_total_with_explicit_handshakes_does_not_panic() {
        // Regression for Z3 CE-PROXY-3: total == 0 && hyper_max_handshakes > 0 previously
        // panicked inside `.clamp(1, pending)` when pending == 0.
        let mut limits = test_limits();
        limits.hyper_max_connections = 0;
        limits.hyper_max_handshakes = 4;
        limits.hyper_max_handshakes_per_ip = 0;
        let adm = Admission::new(&limits, 1, test_telemetry());
        assert_eq!(adm.pending_per_ip, 0);
        let listener: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let client: IpAddr = "198.51.100.1".parse().unwrap();
        assert!(adm.acquire(listener, client).is_err());
        assert!(adm.acquire_trusted(listener).is_err());
    }

    #[test]
    fn prop_admission_state_machine_exact_conservation() {
        use crate::prop_tests::{Rng, Shrink, cases, forall};

        #[derive(Clone, Debug)]
        enum Op {
            Acquire(u8, u8),
            AcquireTrusted(u8),
            Rekey(usize, u8, bool),
            Established(usize),
            DropLease(usize),
        }
        impl Shrink for Op {}

        #[derive(Clone, Debug)]
        struct Case {
            total: usize,
            per_ip: usize,
            per_listener: usize,
            pending: usize,
            pending_per_ip: usize,
            ops: Vec<Op>,
        }
        impl Shrink for Case {
            fn shrink(&self) -> Vec<Self> {
                self.ops
                    .shrink()
                    .into_iter()
                    .map(|ops| Self {
                        ops,
                        ..self.clone()
                    })
                    .collect()
            }
        }

        let listeners: [SocketAddr; 2] = [
            "127.0.0.1:8080".parse().unwrap(),
            "127.0.0.1:8443".parse().unwrap(),
        ];
        let peers_v4: [IpAddr; 4] = [
            "198.51.100.1".parse().unwrap(),
            "198.51.100.2".parse().unwrap(),
            "198.51.100.3".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
        ];
        let peers_mapped: [IpAddr; 4] = [
            "::ffff:198.51.100.1".parse().unwrap(),
            "::ffff:198.51.100.2".parse().unwrap(),
            "::ffff:198.51.100.3".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
        ];

        forall(
            "admission_state_machine_conservation",
            cases(320),
            |rng: &mut Rng| {
                let total = rng.range_usize(1, 10);
                let per_ip = rng.range_usize(1, total);
                let per_listener = rng.range_usize(1, total);
                let pending = rng.range_usize(1, total);
                let pending_per_ip = rng.range_usize(1, per_ip.min(pending));
                let n_ops = rng.range_usize(4, 60);
                let ops = (0..n_ops)
                    .map(|_| match rng.next_usize(5) {
                        0 => Op::Acquire(rng.next_usize(2) as u8, rng.next_usize(4) as u8),
                        1 => Op::AcquireTrusted(rng.next_usize(2) as u8),
                        2 => Op::Rekey(rng.next_usize(12), rng.next_usize(4) as u8, rng.bool()),
                        3 => Op::Established(rng.next_usize(12)),
                        _ => Op::DropLease(rng.next_usize(12)),
                    })
                    .collect();
                Case {
                    total,
                    per_ip,
                    per_listener,
                    pending,
                    pending_per_ip,
                    ops,
                }
            },
            |case| {
                let mut limits = test_limits();
                limits.hyper_max_connections = case.total;
                limits.hyper_max_connections_per_ip = case.per_ip;
                limits.hyper_max_connections_per_listener = case.per_listener;
                limits.hyper_max_handshakes = case.pending;
                limits.hyper_max_handshakes_per_ip = case.pending_per_ip;
                let tel = test_telemetry();
                let adm = Admission::new(&limits, 2, tel.clone());
                let mut leases: Vec<Arc<Lease>> = Vec::new();

                let check_invariants = |adm: &Admission,
                                        tel: &Telemetry,
                                        live: usize|
                 -> Result<(), String> {
                    let conn_used = case.total - adm.connections.available_permits();
                    let pend_used = case.pending - adm.pending.available_permits();
                    if conn_used != live {
                        return Err(format!("conn_used={conn_used} != live={live}"));
                    }
                    if pend_used > conn_used {
                        return Err(format!("pend_used={pend_used} > conn_used={conn_used}"));
                    }
                    if tel.traffic.hyper_connections.get() as usize != conn_used {
                        return Err("telemetry hyper_connections mismatch".into());
                    }
                    if tel.traffic.hyper_pending.get() as usize != pend_used {
                        return Err("telemetry hyper_pending mismatch".into());
                    }
                    let mut sum_ip_conn = 0usize;
                    let mut sum_ip_pend = 0usize;
                    for shard in adm.peers.iter() {
                        let map = shard.0.lock().unwrap();
                        for (ip, c) in map.iter() {
                            if c.connections == 0 {
                                return Err(format!("zero-connection entry leaked for {ip}"));
                            }
                            if c.pending > c.connections {
                                return Err(format!("pending > connections for {ip}"));
                            }
                            if c.connections > adm.per_ip {
                                return Err(format!("per_ip violated for {ip}"));
                            }
                            if c.pending > adm.pending_per_ip {
                                return Err(format!("pending_per_ip violated for {ip}"));
                            }
                            sum_ip_conn += c.connections;
                            sum_ip_pend += c.pending;
                        }
                    }
                    if sum_ip_conn > conn_used {
                        return Err(format!("sum_ip_conn={sum_ip_conn} > conn_used={conn_used}"));
                    }
                    if sum_ip_pend > pend_used {
                        return Err(format!("sum_ip_pend={sum_ip_pend} > pend_used={pend_used}"));
                    }
                    let listener_sum: usize = adm
                        .listeners
                        .read()
                        .unwrap()
                        .values()
                        .map(|c| c.load(Ordering::Acquire))
                        .sum();
                    if listener_sum != conn_used {
                        return Err(format!(
                            "listener_sum={listener_sum} != conn_used={conn_used}"
                        ));
                    }
                    Ok(())
                };

                for op in &case.ops {
                    match *op {
                        Op::Acquire(l, p) => {
                            if let Ok(lease) =
                                adm.acquire(listeners[l as usize], peers_v4[p as usize])
                            {
                                leases.push(lease);
                            }
                        }
                        Op::AcquireTrusted(l) => {
                            if let Ok(lease) = adm.acquire_trusted(listeners[l as usize]) {
                                leases.push(lease);
                            }
                        }
                        Op::Rekey(idx, p, mapped) => {
                            if !leases.is_empty() {
                                let ip = if mapped {
                                    peers_mapped[p as usize]
                                } else {
                                    peers_v4[p as usize]
                                };
                                let _ = leases[idx % leases.len()].rekey(ip);
                            }
                        }
                        Op::Established(idx) => {
                            if !leases.is_empty() {
                                leases[idx % leases.len()].established();
                            }
                        }
                        Op::DropLease(idx) => {
                            if !leases.is_empty() {
                                leases.swap_remove(idx % leases.len());
                            }
                        }
                    }
                    check_invariants(&adm, &tel, leases.len())?;
                }
                leases.clear();
                check_invariants(&adm, &tel, 0)?;
                if adm.connections.available_permits() != case.total
                    || adm.pending.available_permits() != case.pending
                {
                    return Err("permits did not return to full capacity after drops".into());
                }
                Ok(())
            },
        );
    }
}

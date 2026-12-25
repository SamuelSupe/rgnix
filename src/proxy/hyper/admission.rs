use crate::{runtime::Limits, telemetry::Telemetry};
use std::{
    collections::HashMap,
    hash::{Hash, Hasher},
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex, RwLock,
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
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    peer.hash(&mut hasher);
    (hasher.finish() as usize) & (PEER_SHARDS - 1)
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

pub(crate) struct Lease {
    admission: Arc<Admission>,
    peer: IpAddr,
    listener_count: Arc<AtomicUsize>,
    _connection: OwnedSemaphorePermit,
    pending: AtomicBool,
    pending_permit: Mutex<Option<OwnedSemaphorePermit>>,
}

impl Admission {
    pub(crate) fn new(limits: &Limits, listeners: usize, telemetry: Arc<Telemetry>) -> Arc<Self> {
        let total = limits.hyper_max_connections;
        let automatic_ip = (total / 4).clamp(1, 1024);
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
            (total / 4).clamp(1, 256)
        } else {
            limits.hyper_max_handshakes.min(total)
        };
        let pending_per_ip = if limits.hyper_max_handshakes_per_ip == 0 {
            (per_ip / 2).clamp(1, 16).min(pending)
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

    pub(super) fn acquire(
        self: &Arc<Self>,
        listener: SocketAddr,
        peer: IpAddr,
    ) -> Result<Arc<Lease>, &'static str> {
        let peer = match peer {
            IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4),
            ip => ip,
        };
        let admitted = || {
            let listener_count = self.listener_counter(listener);
            let mut peers = self.peers[peer_shard_index(peer)]
                .0
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if peers
                .get(&peer)
                .is_some_and(|c| c.connections >= self.per_ip)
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
            if peers
                .get(&peer)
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
            let counts = peers.entry(peer).or_default();
            counts.connections += 1;
            counts.pending += 1;
            drop(peers);
            self.telemetry.traffic.hyper_connections.inc();
            self.telemetry.traffic.hyper_pending.inc();
            Ok(Arc::new(Lease {
                admission: self.clone(),
                peer,
                listener_count,
                _connection: connection,
                pending: AtomicBool::new(true),
                pending_permit: Mutex::new(Some(pending)),
            }))
        };
        let result = admitted();
        if let Err(reason) = result {
            self.telemetry.traffic.hyper_rejected.inc();
            self.telemetry
                .traffic
                .hyper_admission_rejected
                .with_label_values(&[reason])
                .inc();
        }
        result
    }
}

impl Lease {
    #[inline(always)]
    pub(super) fn established(&self) {
        if !self.pending.load(Ordering::Relaxed) {
            return;
        }
        self.establish_slow();
    }

    #[cold]
    #[inline(never)]
    fn establish_slow(&self) {
        if !self.pending.swap(false, Ordering::AcqRel) {
            return;
        }
        {
            let mut peers = self.admission.peers[peer_shard_index(self.peer)]
                .0
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(counts) = peers.get_mut(&self.peer) {
                counts.pending = counts.pending.saturating_sub(1);
            }
        }
        self.admission.telemetry.traffic.hyper_pending.dec();
        self.pending_permit
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.established();
        {
            let mut peers = self.admission.peers[peer_shard_index(self.peer)]
                .0
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(counts) = peers.get_mut(&self.peer) {
                counts.connections = counts.connections.saturating_sub(1);
                if counts.connections == 0 {
                    peers.remove(&self.peer);
                }
            }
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

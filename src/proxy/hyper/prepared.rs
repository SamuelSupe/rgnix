use super::{ProxyClient, upstream::Connector};
use crate::{
    model::{Action, Route, RuntimeSnapshot},
    proxy::{Context, error, expand},
};
use anyhow::{Context as _, Result};
use http::{HeaderName, HeaderValue, uri::Authority};
use hyper_util::{
    client::legacy::Client,
    rt::{TokioExecutor, TokioTimer},
};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, OnceLock},
};

pub(crate) struct Prepared {
    zones: HashMap<std::path::PathBuf, (Arc<crate::cache::Zone>, crate::cache::ZoneConfig)>,
    pub(super) all_zones: Box<[Arc<crate::cache::Zone>]>,
    pub acceptors: HashMap<SocketAddr, super::tls::ServerAcceptor>,
    #[cfg(feature = "http3")]
    pub quic: HashMap<SocketAddr, quinn::ServerConfig>,
    #[cfg(feature = "http3")]
    pub http3_all: bool,
    pub has_plain: bool,
    pub(super) has_defense: bool,
    pub(super) cache_id: u64,
    pub slash_redirects: bool,
    pub(super) slash_redirect_paths: std::collections::HashSet<String>,
    pub pool_size: usize,
    pub workers: usize,
    pub idle_budget: hyper_util::client::legacy::IdlePoolBudget,
    worker_siblings: Vec<super::inline::Siblings>,
    // Route IDs need not be unique (exact and prefix locations can share a path).
    // These identities remain valid while the owning snapshot retains its routes.
    route_ids: HashMap<(SocketAddr, usize), usize>,
    pub(super) route_positions: Vec<Vec<usize>>,
    // Indices belong to this immutable snapshot; requests retain its owner across reloads.
    pub(super) routes: Vec<PreparedRoute>,
    clients: HashMap<ClientKey, Arc<Clients>>,
    tls_keys: HashMap<SocketAddr, [u8; 32]>,
}

pub(super) struct PreparedRoute {
    pub cache: Option<Arc<crate::cache::Zone>>,
    pub route: Arc<Route>,
    pub plain: Option<super::plain::Action>,
    pub fast_scripts: Box<[Arc<crate::script::fast::FastRequestPlan>]>,
    pub targets: HashMap<String, PreparedTarget>,
    pub request_headers: Vec<(HeaderName, Value)>,
    pub response_headers: Vec<(HeaderName, Value, bool)>,
    pub plain_blocked_trailers: Arc<Vec<HeaderName>>,
    pub full_blocked_trailers: Arc<Vec<HeaderName>>,
    pub cors: Option<crate::cors::CompiledCors>,
    pub defense_metrics: Option<crate::telemetry::DefenseRouteMetrics>,
    // Dynamic templates retain the complete original view; fixed routes capture
    // only fields read by policy and completion, before outbound header edits.
    pub original_headers: Option<Vec<HeaderName>>,
}

#[derive(Clone)]
pub(super) struct PreparedTarget {
    pub backend: Arc<PreparedBackend>,
    clients: Arc<Clients>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct ClientKey {
    name: String,
    listener: SocketAddr,
    connect: std::time::Duration,
    read: std::time::Duration,
    write: std::time::Duration,
    keepalive: std::time::Duration,
    max_buf_size: usize,
    transport: [u8; 32],
    backend: usize,
}

struct Clients {
    builder: hyper_util::client::legacy::Builder,
    connector: Connector,
    workers: Vec<OnceLock<ProxyClient>>,
    websocket_connector: Option<Connector>,
    websocket_workers: Vec<OnceLock<ProxyClient>>,
    inline: Vec<OnceLock<Arc<super::inline::Client>>>,
    observer: super::inline::Observer,
    idle_budget: hyper_util::client::legacy::IdlePoolBudget,
    worker_siblings: Vec<super::inline::Siblings>,
    maximum: usize,
    keepalive: std::time::Duration,
    max_buf_size: usize,
}

#[inline]
fn worker_slot(len: usize, worker: usize) -> usize {
    if len <= 1 { 0 } else { worker % len }
}

impl PreparedTarget {
    pub fn inline(&self, worker: usize) -> &Arc<super::inline::Client> {
        let clients = &self.clients;
        let idx = worker_slot(clients.inline.len(), worker);
        clients.inline[idx].get_or_init(|| {
            super::inline::Client::new_with_siblings(
                clients.connector.clone(),
                clients.observer.clone(),
                clients.idle_budget.clone(),
                Some(clients.worker_siblings[idx].clone()),
                clients.maximum,
                clients.keepalive,
                clients.max_buf_size,
            )
        })
    }
    pub fn websocket_client(&self, worker: usize) -> &ProxyClient {
        match &self.clients.websocket_connector {
            Some(connector) => {
                let idx = worker_slot(self.clients.websocket_workers.len(), worker);
                self.clients.websocket_workers[idx]
                    .get_or_init(|| self.clients.builder.build(connector.clone()))
            }
            None => self.client(worker),
        }
    }
    pub fn client(&self, worker: usize) -> &ProxyClient {
        // HTTP/1 pools stay on their reactor; HTTP/2 and ALPN auto retain one
        // shared multiplexer. Transport validation stays on the control plane.
        let worker = worker_slot(self.clients.workers.len(), worker);
        self.clients.workers[worker]
            .get_or_init(|| self.clients.builder.build(self.clients.connector.clone()))
    }
}

pub(super) struct PreparedBackend {
    pub backend: Arc<crate::backend::Backend>,
    pub host: HeaderValue,
    authorities: HashMap<SocketAddr, Authority>,
    metrics: OnceLock<Option<crate::telemetry::BackendMetrics>>,
}

impl PreparedBackend {
    pub fn metrics(
        &self,
        telemetry: &crate::telemetry::Telemetry,
        name: &str,
    ) -> Option<&crate::telemetry::BackendMetrics> {
        self.metrics
            .get_or_init(|| crate::telemetry::BackendMetrics::new(telemetry, name))
            .as_ref()
    }

    pub fn authority(&self, address: SocketAddr) -> Result<Authority, http::uri::InvalidUri> {
        match self.authorities.get(&address) {
            Some(authority) => Ok(authority.clone()),
            // DNS maintenance can introduce endpoints after this snapshot was prepared.
            None => address.to_string().parse(),
        }
    }
}

pub(super) enum Value {
    Constant(HeaderValue),
    CacheStatus,
    Variable(String),
}

impl Value {
    fn new(value: &str) -> Result<Self> {
        Ok(if value == "$upstream_cache_status" {
            Self::CacheStatus
        } else if value.contains('$') {
            Self::Variable(value.into())
        } else {
            Self::Constant(value.parse()?)
        })
    }

    pub fn expand(&self, ctx: &Context, host: &str) -> crate::error::Result<HeaderValue> {
        match self {
            Self::Constant(value) => Ok(value.clone()),
            Self::CacheStatus => {
                let s = ctx.cache_status.unwrap_or("");
                if s.is_empty() {
                    Ok(HeaderValue::from_static(""))
                } else {
                    HeaderValue::from_str(s).map_err(|_| error(500, "invalid cache status"))
                }
            }
            Self::Variable(value) => expand(value, ctx, false, host)
                .parse()
                .map_err(|_| error(500, "invalid expanded header")),
        }
    }
}

impl Prepared {
    // Shrinking a reused zone can unlink live entries. Only commit after all
    // fallible preparation, audit and durable history writes have succeeded.
    pub(crate) fn commit_zone_configs(&self) {
        for (zone, config) in self.zones.values() {
            zone.update_config(config);
        }
    }

    #[cfg(test)]
    pub(crate) fn original_headers_for_test(&self, idx: usize) -> Option<&[HeaderName]> {
        self.routes
            .get(idx)
            .and_then(|r| r.original_headers.as_deref())
    }
    pub fn new(
        snapshot: &RuntimeSnapshot,
        previous: Option<&Self>,
        pool_size: usize,
        workers: usize,
        idle_budget: hyper_util::client::legacy::IdlePoolBudget,
        telemetry: &Arc<crate::telemetry::Telemetry>,
        #[cfg(feature = "http3")] http3_all: bool,
    ) -> Result<Self> {
        let mut clients: HashMap<ClientKey, Arc<Clients>> = HashMap::new();
        let mut backend_transport_digests: HashMap<usize, [u8; 32]> = HashMap::new();
        let backends: HashMap<_, _> = snapshot
            .backends
            .iter()
            .map(|(name, backend)| {
                let authorities = backend
                    .endpoints
                    .iter()
                    .map(|endpoint| Ok((endpoint.address, endpoint.address.to_string().parse()?)))
                    .collect::<Result<_>>()?;
                Ok((
                    name.as_str(),
                    Arc::new(PreparedBackend {
                        backend: backend.clone(),
                        host: backend.host_header.parse()?,
                        authorities,
                        metrics: OnceLock::new(),
                    }),
                ))
            })
            .collect::<Result<_>>()?;
        let mut zones = HashMap::new();
        let mut routes = Vec::new();
        let mut route_ids = HashMap::new();
        let worker_count = workers.max(1);
        let worker_siblings: Vec<super::inline::Siblings> = match previous {
            Some(prev) if prev.worker_siblings.len() == worker_count => {
                prev.worker_siblings.clone()
            }
            _ => (0..worker_count)
                .map(|_| Arc::new(std::sync::Mutex::new(Vec::new())))
                .collect(),
        };
        for host in &snapshot.hosts {
            for route in &host.routes {
                let settings = &route.settings;
                let cache = if let Some(config) = &settings.proxy.zone {
                    let zone_key =
                        std::fs::canonicalize(&config.path).unwrap_or_else(|_| config.path.clone());
                    if !zones.contains_key(&zone_key) {
                        let zone = match previous.and_then(|p| p.zones.get(&zone_key)) {
                            Some((zone, _)) => zone.clone(),
                            None => crate::cache::Zone::open(config)?,
                        };
                        zones.insert(zone_key.clone(), (zone, config.clone()));
                    }
                    zones.get(&zone_key).map(|(zone, _)| zone.clone())
                } else {
                    None
                };
                if route_ids.contains_key(&(host.listener, Arc::as_ptr(route) as usize)) {
                    continue;
                }
                let mut names = std::collections::BTreeSet::new();
                if route.script.is_some() {
                    names.extend(route.allowed_backends.values().cloned());
                }
                if let Action::Proxy { backend, .. } = &route.action {
                    names.insert(backend.clone());
                }
                if let Some(gateway) = &settings.gateway {
                    names.extend(gateway.backends.iter().filter_map(|(name, _)| name.clone()));
                }
                if let Some(rollout) = &route.rollout {
                    names.extend(rollout.backends.values().cloned());
                }
                if let Some(defense) = &settings.defense {
                    if let Some(hp) = &defense.honeypot_backend_key {
                        names.insert(hp.clone());
                    }
                    if let Some(fm) = &defense.forensic_mirror_key {
                        names.insert(fm.clone());
                    }
                }
                let mut targets = HashMap::new();
                let mut route_transport_digest: Option<[u8; 32]> = None;
                for name in names {
                    let Some(backend) = backends.get(name.as_str()) else {
                        continue;
                    };
                    let (transport, transport_digest) = if settings.gateway.is_some() {
                        let t = &backend.backend.profile;
                        let ptr = Arc::as_ptr(&backend.backend) as usize;
                        let d = match backend_transport_digests.get(&ptr) {
                            Some(&d) => d,
                            None => {
                                let d: [u8; 32] = Sha256::digest(serde_json::to_vec(t)?).into();
                                backend_transport_digests.insert(ptr, d);
                                d
                            }
                        };
                        (t, d)
                    } else {
                        let t = &settings.upstream;
                        let d = match route_transport_digest {
                            Some(d) => d,
                            None => {
                                let d: [u8; 32] = Sha256::digest(serde_json::to_vec(t)?).into();
                                route_transport_digest = Some(d);
                                d
                            }
                        };
                        (t, d)
                    };
                    let max_buf_size =
                        super::upstream_max_header_buf_size(settings.proxy.buffer_size);
                    // A reused backend is the same validated configuration, including
                    // endpoint membership. Changed credentials or transport never share pools.
                    let key = ClientKey {
                        name: name.clone(),
                        listener: host.listener,
                        connect: settings.connect_timeout,
                        read: settings.read_timeout,
                        write: settings.write_timeout,
                        keepalive: settings.keepalive,
                        max_buf_size,
                        transport: transport_digest,
                        backend: Arc::as_ptr(&backend.backend) as usize,
                    };
                    let client = if let Some(client) = clients
                        .get(&key)
                        .or_else(|| previous.and_then(|p| p.clients.get(&key)))
                    {
                        client.clone()
                    } else {
                        let client_workers =
                            if transport.protocol == crate::upstream::Protocol::Http1 {
                                workers
                            } else {
                                static H2_WORKERS: std::sync::OnceLock<usize> =
                                    std::sync::OnceLock::new();
                                let configured = *H2_WORKERS.get_or_init(|| {
                                    crate::runtime::env_parse_clamped(
                                        "RGNIX_UPSTREAM_H2_CLIENT_WORKERS",
                                        1usize,
                                        1,
                                        64,
                                    )
                                });
                                configured.min(workers.max(1))
                            };
                        let per_worker_pool = if pool_size == 0 {
                            0
                        } else {
                            (pool_size / client_workers).max(1)
                        };
                        let mut builder = Client::builder(TokioExecutor::new());
                        builder
                            .pool_timer(TokioTimer::new())
                            .pool_idle_timeout(settings.keepalive)
                            .pool_max_idle_per_host(per_worker_pool)
                            .shared_idle_budget(idle_budget.clone())
                            .retry_canceled_requests(false)
                            .http1_max_buf_size(max_buf_size)
                            .http2_only(transport.protocol == crate::upstream::Protocol::Http2)
                            .http2_max_header_list_size(max_buf_size.min(u32::MAX as usize) as u32)
                            .http2_adaptive_window(super::h2_adaptive_window());
                        if let Some(interval) = super::upstream_h2_keepalive_interval() {
                            builder
                                .http2_keep_alive_interval(interval)
                                .http2_keep_alive_timeout(super::upstream_h2_keepalive_timeout())
                                .http2_keep_alive_while_idle(
                                    super::upstream_h2_keepalive_while_idle(),
                                );
                        }
                        if let Some(win) = super::h2_initial_stream_window() {
                            builder.http2_initial_stream_window_size(win);
                        }
                        if let Some(win) = super::h2_initial_conn_window() {
                            builder.http2_initial_connection_window_size(win);
                        }
                        if let Some(frame) = super::h2_max_frame_size() {
                            builder.http2_max_frame_size(frame);
                        }
                        let observer_telemetry = telemetry.clone();
                        let label = name.clone();
                        let observed = backend.clone();
                        let observer: super::inline::Observer = Arc::new(move |reused, elapsed| {
                            if let Some(metrics) = observed.metrics(&observer_telemetry, &label) {
                                metrics.connect[usize::from(reused)].observe_duration(elapsed);
                                return;
                            }
                            let label = observer_telemetry.label("backend", &label);
                            observer_telemetry
                                .traffic
                                .upstream_connect
                                .with_label_values(&[label, if reused { "true" } else { "false" }])
                                .observe(elapsed.as_secs_f64());
                        });
                        builder.connection_observer({
                            let observer = observer.clone();
                            move |reused, elapsed| observer(reused, elapsed)
                        });
                        let connector = Connector::new(
                            settings.connect_timeout,
                            settings.read_timeout,
                            settings.write_timeout,
                            transport,
                            &backend.backend,
                            Some(telemetry.clone()),
                        )?;
                        let websocket_connector =
                            if transport.protocol == crate::upstream::Protocol::Auto {
                                let mut transport = transport.clone();
                                transport.protocol = crate::upstream::Protocol::Http1;
                                Some(Connector::new(
                                    settings.connect_timeout,
                                    settings.read_timeout,
                                    settings.write_timeout,
                                    &transport,
                                    &backend.backend,
                                    Some(telemetry.clone()),
                                )?)
                            } else {
                                None
                            };
                        Arc::new(Clients {
                            inline: (0..client_workers).map(|_| OnceLock::new()).collect(),
                            observer,
                            idle_budget: idle_budget.clone(),
                            worker_siblings: worker_siblings[..client_workers].to_vec(),
                            maximum: per_worker_pool,
                            keepalive: settings.keepalive,
                            max_buf_size,
                            builder,
                            connector,
                            workers: (0..client_workers).map(|_| OnceLock::new()).collect(),
                            websocket_workers: if websocket_connector.is_some() {
                                (0..workers).map(|_| OnceLock::new()).collect()
                            } else {
                                Vec::new()
                            },
                            websocket_connector,
                        })
                    };
                    clients.entry(key).or_insert_with(|| client.clone());
                    targets.insert(
                        name,
                        PreparedTarget {
                            backend: backend.clone(),
                            clients: client,
                        },
                    );
                }
                let request_headers: Vec<(HeaderName, Value)> = settings
                    .request_headers
                    .iter()
                    .map(|(name, value)| Ok((name.parse()?, Value::new(value)?)))
                    .collect::<Result<Vec<_>>>()?;
                let mut plain_blocked: Vec<HeaderName> = request_headers
                    .iter()
                    .map(|(name, _)| name.clone())
                    .collect();
                for h in crate::defense::DEFENSE_PROTECTED_HEADERS
                    .iter()
                    .chain(crate::proxy::policy::STAINING_HEADERS)
                {
                    let hn = HeaderName::from_static(h);
                    if !plain_blocked.contains(&hn) {
                        plain_blocked.push(hn);
                    }
                }
                let plain_blocked_trailers = Arc::new(plain_blocked);
                let mut full_blocked = Vec::new();
                for h in crate::defense::DEFENSE_PROTECTED_HEADERS
                    .iter()
                    .chain(crate::proxy::policy::STAINING_HEADERS)
                {
                    full_blocked.push(HeaderName::from_static(h));
                }
                if let Some(ext) = &settings.security.external {
                    for h in &ext.response_headers {
                        if let Ok(name) = HeaderName::from_bytes(h.as_bytes()) {
                            full_blocked.push(name);
                        }
                    }
                }
                for (name, _) in &request_headers {
                    full_blocked.push(name.clone());
                }
                if let Some(gw) = &settings.gateway {
                    full_blocked.push(HeaderName::from_static("baggage"));
                    for h in gw
                        .request_headers
                        .set
                        .iter()
                        .chain(&gw.request_headers.add)
                        .map(|h| h.name.as_str())
                        .chain(gw.request_headers.remove.iter().map(String::as_str))
                    {
                        if let Ok(name) = HeaderName::from_bytes(h.as_bytes()) {
                            full_blocked.push(name);
                        }
                    }
                }
                let full_blocked_trailers = Arc::new(full_blocked);
                let response_headers = settings
                    .response_headers
                    .iter()
                    .map(|header| {
                        Ok((
                            header.name.parse()?,
                            Value::new(&header.value)?,
                            header.always,
                        ))
                    })
                    .collect::<Result<Vec<_>>>()?;
                let backend = match &route.action {
                    Action::Proxy { backend, .. } => Some(
                        backends
                            .get(backend.as_str())
                            .context("missing prepared Hyper backend")?
                            .clone(),
                    ),
                    _ => None,
                };
                let original_headers = original_headers(route, backend.as_deref());
                let plain = super::plain::Action::prepare(
                    route,
                    match &route.action {
                        Action::Proxy { backend, .. } => targets.get(backend),
                        _ => None,
                    },
                    &targets,
                    cache.as_ref(),
                    &response_headers,
                    workers,
                )?;
                let fast_scripts: Box<[Arc<crate::script::fast::FastRequestPlan>]> = route
                    .script
                    .as_ref()
                    .and_then(|s| s.fast_request.as_deref().filter(|f| f.is_plain_eligible()))
                    .map(|plan| {
                        (0..workers.max(1))
                            .map(|_| plan.clone_isolated())
                            .collect::<Vec<_>>()
                            .into_boxed_slice()
                    })
                    .unwrap_or_default();
                route_ids.insert((host.listener, Arc::as_ptr(route) as usize), routes.len());
                let cors = settings
                    .cors
                    .as_ref()
                    .map(crate::cors::CorsPolicy::compile)
                    .transpose()?;
                let defense_metrics =
                    settings
                        .defense
                        .as_deref()
                        .filter(|d| d.is_active())
                        .map(|d| {
                            crate::telemetry::DefenseRouteMetrics::new(
                                telemetry,
                                &route.id,
                                d.policy.mode,
                            )
                        });
                routes.push(PreparedRoute {
                    cache,
                    route: route.clone(),
                    plain,
                    fast_scripts,
                    targets,
                    request_headers,
                    response_headers,
                    plain_blocked_trailers,
                    full_blocked_trailers,
                    cors,
                    defense_metrics,
                    original_headers,
                });
            }
        }
        let route_positions = snapshot
            .hosts
            .iter()
            .map(|host| {
                host.routes
                    .iter()
                    .map(|route| route_ids[&(host.listener, Arc::as_ptr(route) as usize)])
                    .collect()
            })
            .collect();
        let mut acceptors = HashMap::new();
        let mut tls_keys = HashMap::new();
        #[cfg(feature = "http3")]
        let mut quic = HashMap::new();
        for listener in snapshot.listeners.iter().filter(|l| l.tls) {
            let certificates = snapshot
                .tls_names(listener.address)
                .cloned()
                .unwrap_or_default();
            #[cfg(feature = "http3")]
            let h3_enabled = http3_all
                || snapshot
                    .hosts
                    .iter()
                    .filter(|h| h.listener == listener.address)
                    .flat_map(|h| &h.routes)
                    .any(|r| r.settings.http3);
            #[cfg(feature = "http3")]
            let quic_idle_timeout = h3_enabled.then(|| {
                super::h3_tls::derive_max_idle_timeout(snapshot, listener.address, http3_all)
            });
            #[cfg(not(feature = "http3"))]
            let quic_idle_timeout: Option<std::time::Duration> = None;
            let key = tls_key(&certificates.hosts, listener, quic_idle_timeout)?;
            let prior = previous.filter(|p| p.tls_keys.get(&listener.address) == Some(&key));
            let acceptor = match prior.and_then(|p| p.acceptors.get(&listener.address)) {
                Some(acceptor) => acceptor.clone(),
                None => super::tls::server_acceptor(
                    certificates.clone(),
                    listener,
                    snapshot.acme_state.clone(),
                )?,
            };
            acceptors.insert(listener.address, acceptor);
            tls_keys.insert(listener.address, key);
            #[cfg(feature = "http3")]
            if let Some(idle_timeout) = quic_idle_timeout {
                let config = match prior.and_then(|p| p.quic.get(&listener.address)) {
                    Some(config) => config.clone(),
                    None => super::h3_tls::config(
                        certificates,
                        listener,
                        idle_timeout,
                        snapshot.acme_state.clone(),
                    )?,
                };
                quic.insert(listener.address, config);
            }
        }
        let all_zones = zones
            .values()
            .map(|(zone, _)| zone.clone())
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let slash_redirect_paths: std::collections::HashSet<String> = snapshot
            .hosts
            .iter()
            .flat_map(|h| &h.routes)
            .filter_map(|r| match &r.matcher {
                crate::model::PathMatch::NginxPrefix(p)
                    if p.len() > 1
                        && p.ends_with('/')
                        && matches!(r.action, Action::Proxy { .. }) =>
                {
                    Some(p[..p.len() - 1].to_owned())
                }
                _ => None,
            })
            .collect();
        let slash_redirects = !slash_redirect_paths.is_empty();
        static NEXT_PREPARED_CACHE_ID: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(1);
        let cache_id = NEXT_PREPARED_CACHE_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(Self {
            zones,
            all_zones,
            acceptors,
            #[cfg(feature = "http3")]
            quic,
            #[cfg(feature = "http3")]
            http3_all,
            has_plain: routes.iter().any(|r| r.plain.is_some()),
            has_defense: routes.iter().any(|r| r.defense_metrics.is_some()),
            cache_id,
            slash_redirects,
            slash_redirect_paths,
            pool_size,
            workers,
            routes,
            route_ids,
            route_positions,
            idle_budget,
            worker_siblings,
            clients,
            tls_keys,
        })
    }

    pub(in crate::proxy) fn backend_metrics(
        &self,
        listener: SocketAddr,
        route: &Arc<Route>,
        backend: &str,
        telemetry: &crate::telemetry::Telemetry,
    ) -> Option<&crate::telemetry::BackendMetrics> {
        let idx = *self
            .route_ids
            .get(&(listener, Arc::as_ptr(route) as usize))?;
        self.routes
            .get(idx)?
            .targets
            .get(backend)?
            .backend
            .metrics(telemetry, backend)
    }

    pub(in crate::proxy) fn route_cors(
        &self,
        listener: SocketAddr,
        route: &Arc<Route>,
    ) -> Option<&crate::cors::CompiledCors> {
        let idx = *self
            .route_ids
            .get(&(listener, Arc::as_ptr(route) as usize))?;
        self.routes.get(idx)?.cors.as_ref()
    }

    pub(super) fn route(&self, listener: SocketAddr, route: &Arc<Route>) -> &PreparedRoute {
        &self.routes[self.route_index(listener, route)]
    }

    pub(super) fn route_index(&self, listener: SocketAddr, route: &Arc<Route>) -> usize {
        self.route_ids[&(listener, Arc::as_ptr(route) as usize)]
    }
}

fn tls_key(
    hosts: &[crate::model::TlsHost],
    listener: &crate::model::Listener,
    quic_idle_timeout: Option<std::time::Duration>,
) -> Result<[u8; 32]> {
    let mut hash = Sha256::new();
    hash.update(serde_json::to_vec(listener)?);
    hash.update(serde_json::to_vec(&quic_idle_timeout)?);
    // Equal-priority and default claims use the first configured entry.
    for host in hosts {
        hash.update(serde_json::to_vec(&(
            &host.name,
            host.ingress,
            host.default,
            &host.client_auth,
        ))?);
        if let Some(cert) = &host.certificate {
            let chain: Vec<_> = std::iter::once(&cert.leaf)
                .chain(cert.chain.iter())
                .map(|c| c.to_der())
                .collect::<Result<_, _>>()?;
            hash.update(serde_json::to_vec(&chain)?);
            hash.update(cert.key.private_key_to_der()?);
        } else {
            hash.update(b"withdrawn");
        }
    }
    Ok(hash.finalize().into())
}

fn original_headers(route: &Route, backend: Option<&PreparedBackend>) -> Option<Vec<HeaderName>> {
    let settings = &route.settings;
    if settings.proxy.cache.is_some()
        || route.script.is_some()
        || route.tenant.is_some()
        || route.rollout.is_some()
        || settings.gateway.is_some()
        || settings.experiment.declarative.is_some()
        || settings.defense.as_ref().is_some_and(|d| d.is_active())
        || settings.security.jwt.is_some()
        || settings.security.external.is_some()
        || settings.compression.gzip > 0
        || settings.compression.brotli > 0
        || matches!(route.action, Action::Static)
        || backend.is_some_and(|b| {
            matches!(
                b.backend.options.balance,
                crate::backend::Balance::Sticky(_)
            )
        })
    {
        return None;
    }
    if settings
        .request_headers
        .iter()
        .any(|(_, v)| v.contains('$'))
        || settings
            .response_headers
            .iter()
            .any(|h| h.value.contains('$'))
        || matches!(&route.action, Action::Return { text, .. } if text.contains('$'))
    {
        return None;
    }
    let mut names = vec![http::header::CONTENT_TYPE];
    if settings.access_log.is_some() {
        names.extend([http::header::REFERER, http::header::USER_AGENT]);
    }
    let mut key = |key: &crate::traffic::Key| {
        let name = match key {
            crate::traffic::Key::Header(name) => name.parse().expect("validated header key"),
            crate::traffic::Key::Cookie(_) => http::header::COOKIE,
            _ => return,
        };
        if !names.contains(&name) {
            names.push(name);
        }
    };
    if let Some(rate) = &settings.traffic.rate {
        key(&rate.key);
    }
    if let Some(concurrency) = &settings.traffic.concurrency {
        key(&concurrency.key);
    }
    if let Some(external_rate) = &settings.traffic.external_rate {
        key(&external_rate.key);
    }
    if let Some(backend) = backend
        && let crate::backend::Balance::Hash(hash) = &backend.backend.options.balance
    {
        key(hash);
    }
    Some(names)
}

#[cfg(test)]
#[tokio::test]
async fn rejected_reload_does_not_shrink_or_evict_from_live_zone() -> Result<()> {
    use crate::{cache, config::bundle::Bundle, runtime::Shared, script::Compiler};
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("rgnix.conf");
    let compiler = Compiler::new()?;
    let load = |size: &str, extra: &str| {
        std::fs::write(&path, format!(
            "http {{
                proxy_cache_path cache keys_zone=a:1m max_size={size};
                proxy_cache_path invalid keys_zone=b:1m max_size=1m;
                server {{
                    listen 127.0.0.1:18080;
                    location /a {{ proxy_cache a; proxy_cache_valid 200 5m; proxy_pass http://127.0.0.1:8081; }}
                    {extra}
                }}
            }}"
        ))?;
        Bundle::load(&path, &compiler, 1)
    };
    let shared = Shared::for_test(load("1m", "")?);
    let current = shared.snapshot.load_full();
    let zone = &current.hyper.as_ref().unwrap().all_zones[0];
    let key = cache::digest("/a");
    let headers = http::HeaderMap::new();
    let policy = &current.hosts[0].routes[0].settings.proxy;
    let meta = cache::metadata(policy, key.clone(), &headers, 200, &headers).unwrap();
    let mut writer = zone.writer(meta, None).await?;
    writer.write(&vec![0; 190 * 1024]).await?;
    writer.finish().await?;
    assert!(zone.lookup(&key, &headers).await.is_some());

    std::fs::write(dir.path().join("invalid"), "regular file")?;
    let candidate = load(
        "128k",
        "location /b { proxy_cache b; proxy_pass http://127.0.0.1:8081; }",
    )?;
    assert!(shared.publish(candidate).is_err());
    assert_eq!(shared.snapshot.load().version, current.version);
    assert_eq!(zone.max_size(), 1024 * 1024);
    assert!(zone.lookup(&key, &headers).await.is_some());

    shared.publish(load("128k", "")?)?;
    assert_eq!(zone.max_size(), 128 * 1024);
    assert!(zone.lookup(&key, &headers).await.is_none());
    Ok(())
}

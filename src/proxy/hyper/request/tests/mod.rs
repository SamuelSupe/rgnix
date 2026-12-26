mod cache_gateway;
mod plugins_plain;
mod protocols;

use super::*;
use crate::{
    model::{Action, PathMatch},
    proxy::hyper::{body::Payload, io::Connection},
};
use http_body_util::BodyExt;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicUsize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
const TEST_TRACEPARENT: &str =
    "Traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\n";

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn test_listener(address: SocketAddr) -> crate::model::Listener {
    test_listener_h2(address, false)
}

fn pp_listener_cfg(address: SocketAddr, trusted: &str) -> crate::model::Listener {
    crate::model::Listener {
        address,
        tls: false,
        http2: false,
        proxy_protocol: true,
        proxy_trusted: vec![trusted.parse().unwrap()],
        tls_policy: Default::default(),
    }
}

fn return_route(
    id: &str,
    matcher: PathMatch,
    status: u16,
    text: &str,
    settings: crate::model::Settings,
) -> Arc<crate::model::Route> {
    test_route(
        id,
        matcher,
        Action::Return {
            status,
            text: text.into(),
        },
        settings,
    )
}

#[track_caller]
fn assert_cache_body(resp: &str, state: &str, suffix: &str) {
    let lower = resp.to_ascii_lowercase();
    let needle = format!("x-cache: {}", state.to_ascii_lowercase());
    assert!(
        lower.contains(&needle) && resp.ends_with(suffix),
        "expected {needle} and suffix {suffix:?}, got: {resp}"
    );
}

async fn stop_real_listener(
    stop_tx: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
) {
    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
}

fn test_listener_h2(address: SocketAddr, http2: bool) -> crate::model::Listener {
    crate::model::Listener {
        address,
        tls: false,
        http2,
        proxy_protocol: false,
        proxy_trusted: vec![],
        tls_policy: Default::default(),
    }
}

fn test_backend(
    address: SocketAddr,
    host: &str,
    host_header: &str,
) -> Arc<crate::backend::Backend> {
    Arc::new(crate::backend::Backend::new(
        vec![crate::model::Endpoint { address, weight: 1 }],
        false,
        host.into(),
        host_header.into(),
    ))
}

fn test_backend_with_origins(
    addrs: &[SocketAddr],
    host: &str,
    host_header: &str,
    balance: crate::backend::Balance,
) -> Arc<crate::backend::Backend> {
    let mut backend = crate::backend::Backend::new(
        addrs
            .iter()
            .map(|&address| crate::model::Endpoint { address, weight: 1 })
            .collect(),
        false,
        host.into(),
        host_header.into(),
    );
    backend.origins = addrs
        .iter()
        .map(|a| crate::backend::Origin {
            host: a.ip().to_string(),
            port: a.port(),
            weight: 1,
        })
        .collect();
    backend.options = crate::backend::Options {
        balance,
        ..Default::default()
    };
    Arc::new(backend)
}

fn test_cache_zone(name: &str, dir: &tempfile::TempDir) -> crate::cache::ZoneConfig {
    crate::cache::ZoneConfig {
        name: name.into(),
        path: dir.path().to_path_buf(),
        keys_size: 1024 * 1024,
        max_size: 4 * 1024 * 1024,
        inactive: Duration::from_secs(600),
        levels: vec![1, 2],
    }
}

fn test_cache_settings(
    zone: crate::cache::ZoneConfig,
    configure: impl FnOnce(&mut crate::cache::Policy),
) -> crate::model::Settings {
    let mut proxy = crate::cache::Policy {
        configured: true,
        cache: Some(zone.name.clone()),
        zone: Some(zone),
        ..Default::default()
    };
    configure(&mut proxy);
    crate::model::Settings {
        proxy,
        access_log: None,
        response_headers: vec![crate::model::AddedHeader {
            name: "X-Cache".into(),
            value: "$upstream_cache_status".into(),
            always: true,
        }],
        ..Default::default()
    }
}

fn test_route_raw(
    id: &str,
    matcher: PathMatch,
    action: Action,
    settings: crate::model::Settings,
) -> crate::model::Route {
    let allowed_backends = match &action {
        Action::Proxy { backend, .. } => BTreeMap::from([(backend.clone(), backend.clone())]),
        _ => BTreeMap::new(),
    };
    crate::model::Route {
        id: id.into(),
        metrics: Default::default(),
        namespace: None,
        tenant: None,
        rollout: None,
        matcher,
        action,
        settings,
        script: None,
        plugin_config: None,
        allowed_backends,
    }
}

fn test_route(
    id: &str,
    matcher: PathMatch,
    action: Action,
    settings: crate::model::Settings,
) -> Arc<crate::model::Route> {
    Arc::new(test_route_raw(id, matcher, action, settings))
}

fn default_vhost(
    listener: SocketAddr,
    routes: Vec<Arc<crate::model::Route>>,
) -> crate::model::VirtualHost {
    crate::model::VirtualHost {
        listener,
        names: vec![String::new()],
        default: true,
        ingress: false,
        routes,
        rewrites: vec![],
    }
}

fn rr_backend(addrs: &[SocketAddr], host: &str) -> Arc<crate::backend::Backend> {
    test_backend_with_origins(addrs, host, host, crate::backend::Balance::RoundRobin)
}

fn snapshot_with_listener(
    listener_cfg: crate::model::Listener,
    backends: Vec<(&str, Arc<crate::backend::Backend>)>,
    routes: Vec<Arc<crate::model::Route>>,
) -> crate::model::RuntimeSnapshot {
    let listen_addr = listener_cfg.address;
    let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![listener_cfg]);
    for (name, backend) in backends {
        snapshot.backends.insert(name.into(), backend);
    }
    snapshot.hosts.push(default_vhost(listen_addr, routes));
    snapshot.reindex();
    snapshot
}

fn test_snapshot(
    listen_addr: SocketAddr,
    backends: Vec<(&str, Arc<crate::backend::Backend>)>,
    routes: Vec<Arc<crate::model::Route>>,
) -> crate::model::RuntimeSnapshot {
    snapshot_with_listener(test_listener(listen_addr), backends, routes)
}

fn script_route(
    id: &str,
    matcher: PathMatch,
    action: Action,
    settings: crate::model::Settings,
    script: Arc<crate::script::CompiledScript>,
    allowed_backends: Option<BTreeMap<String, String>>,
) -> Arc<crate::model::Route> {
    let mut raw = test_route_raw(id, matcher, action, settings);
    raw.script = Some(script);
    if let Some(allowed) = allowed_backends {
        raw.allowed_backends = allowed;
    }
    Arc::new(raw)
}

fn build_v2_wasm(
    imports: &[(
        &str,
        &str,
        Vec<wasm_encoder::ValType>,
        Vec<wasm_encoder::ValType>,
    )],
    exports: &[&str],
    bodies: Vec<wasm_encoder::Function>,
    mem: &[u8],
) -> Vec<u8> {
    use wasm_encoder::{
        CodeSection, CustomSection, DataSection, EntityType, ExportKind, ExportSection,
        FunctionSection, ImportSection, MemorySection, MemoryType, Module as WasmModule,
        TypeSection, ValType,
    };
    let mut wm = WasmModule::new();
    let mut ts = TypeSection::new();
    for (_, _, p, r) in imports {
        ts.ty().function(p.clone(), r.clone());
    }
    let fn_ty = imports.len() as u32;
    ts.ty().function([], [ValType::I32]);
    wm.section(&ts);
    let mut isec = ImportSection::new();
    for (idx, (m, n, _, _)) in imports.iter().enumerate() {
        isec.import(m, n, EntityType::Function(idx as u32));
    }
    wm.section(&isec);
    let mut fsec = FunctionSection::new();
    for _ in &bodies {
        fsec.function(fn_ty);
    }
    wm.section(&fsec);
    let mut msec = MemorySection::new();
    msec.memory(MemoryType {
        minimum: 1,
        maximum: Some(2),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    wm.section(&msec);
    let mut esec = ExportSection::new();
    esec.export("memory", ExportKind::Memory, 0);
    for (i, name) in exports.iter().enumerate() {
        esec.export(name, ExportKind::Func, fn_ty + i as u32);
    }
    wm.section(&esec);
    let mut csec = CodeSection::new();
    for f in &bodies {
        csec.function(f);
    }
    wm.section(&csec);
    if !mem.is_empty() {
        let mut dsec = DataSection::new();
        dsec.active(
            0,
            &wasm_encoder::ConstExpr::i32_const(0),
            mem.iter().copied(),
        );
        wm.section(&dsec);
    }
    wm.section(&CustomSection {
        name: "rgnix.abi".into(),
        data: b"2".as_slice().into(),
    });
    wm.finish()
}

async fn spawn_h2c_mock<F, Fut>(
    max_header_list_size: Option<u32>,
    handler: F,
) -> (SocketAddr, tokio::task::JoinHandle<()>)
where
    F: Fn(Request<hyper::body::Incoming>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Response<Full<Bytes>>> + Send + 'static,
{
    let sock = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let handler = Arc::new(handler);
    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = sock.accept().await {
            let handler = handler.clone();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req| {
                    let handler = handler.clone();
                    async move { Ok::<_, Infallible>(handler(req).await) }
                });
                let mut h2 =
                    hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new());
                if let Some(limit) = max_header_list_size {
                    h2.max_header_list_size(limit);
                }
                let _ = h2
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (addr, task)
}

async fn connect_h2(
    addr: SocketAddr,
    max_header_list_size: Option<u32>,
) -> (
    hyper::client::conn::http2::SendRequest<http_body_util::Empty<Bytes>>,
    tokio::task::JoinHandle<()>,
) {
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut builder =
        hyper::client::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new());
    if let Some(limit) = max_header_list_size {
        builder.max_header_list_size(limit);
    }
    let (sender, conn) = builder
        .handshake::<_, http_body_util::Empty<Bytes>>(hyper_util::rt::TokioIo::new(tcp))
        .await
        .unwrap();
    let task = tokio::spawn(async move {
        let _ = conn.await;
    });
    (sender, task)
}

async fn wait_log_line(path: &std::path::Path) -> String {
    for _ in 0..40 {
        if let Ok(s) = std::fs::read_to_string(path)
            && !s.trim().is_empty()
        {
            return s;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    std::fs::read_to_string(path).unwrap_or_default()
}

fn gw_path_match(prefix: &str) -> crate::gateway::spec::Match {
    crate::gateway::spec::Match {
        path: Some(crate::gateway::spec::Path {
            type_: "PathPrefix".into(),
            value: prefix.into(),
        }),
        ..Default::default()
    }
}

fn gw_method_match(prefix: &str, method: &str) -> crate::gateway::spec::Match {
    let mut matcher = gw_path_match(prefix);
    matcher.method = Some(serde_json::json!(method));
    matcher
}

fn gw_header_match(prefix: &str, name: &str, value: &str) -> crate::gateway::spec::Match {
    let mut matcher = gw_path_match(prefix);
    matcher.headers.push(crate::gateway::spec::NamedMatch {
        type_: "Exact".into(),
        name: name.into(),
        value: value.into(),
    });
    matcher
}

fn gw_replace_full_path(path: &str) -> crate::gateway::spec::PathModifier {
    crate::gateway::spec::PathModifier {
        type_: "ReplaceFullPath".into(),
        replace_full_path: Some(path.into()),
        replace_prefix_match: None,
    }
}

fn gw_replace_prefix(prefix: &str) -> crate::gateway::spec::PathModifier {
    crate::gateway::spec::PathModifier {
        type_: "ReplacePrefixMatch".into(),
        replace_full_path: None,
        replace_prefix_match: Some(prefix.into()),
    }
}

fn no_log_settings() -> crate::model::Settings {
    crate::model::Settings {
        access_log: None,
        ..Default::default()
    }
}

fn proxy_action(backend: &str) -> Action {
    Action::Proxy {
        backend: backend.into(),
        uri: None,
    }
}

fn gw_backend_policy(backend: &str) -> crate::gateway::Policy {
    crate::gateway::Policy {
        backends: vec![(Some(backend.into()), 1)],
        ..Default::default()
    }
}

fn gw_rewrite(
    hostname: Option<&str>,
    path: Option<crate::gateway::spec::PathModifier>,
) -> crate::gateway::spec::Rewrite {
    crate::gateway::spec::Rewrite {
        hostname: hostname.map(Into::into),
        path,
    }
}

fn gw_svc_backend(addr: SocketAddr, svc: &str) -> Arc<crate::backend::Backend> {
    let host = format!("{svc}.default.svc");
    test_backend(addr, &host, &format!("{host}:80"))
}

fn gw_redirect_302(
    hostname: Option<&str>,
    path: Option<crate::gateway::spec::PathModifier>,
) -> crate::gateway::spec::Redirect {
    crate::gateway::spec::Redirect {
        scheme: None,
        hostname: hostname.map(Into::into),
        port: None,
        path,
        status_code: Some(302),
    }
}

fn gw_route(
    id: &str,
    prefix: &str,
    backend: Option<&str>,
    settings: crate::model::Settings,
) -> Arc<crate::model::Route> {
    let allowed_backends = backend
        .map(|b| BTreeMap::from([(b.into(), b.into())]))
        .unwrap_or_default();
    Arc::new(crate::model::Route {
        allowed_backends,
        ..test_route_raw(
            id,
            PathMatch::IngressPrefix(prefix.into()),
            Action::Unavailable,
            settings,
        )
    })
}

fn gw_entry(
    hostname: &str,
    matcher: crate::gateway::spec::Match,
    rule_idx: usize,
    route: Arc<crate::model::Route>,
) -> crate::gateway::routes::Entry {
    crate::gateway::routes::Entry {
        hostname: hostname.into(),
        matcher,
        grpc: false,
        order: (
            "2026-01-01T00:00:00Z".into(),
            "default".into(),
            "r".into(),
            rule_idx,
            0,
        ),
        route_id: route.id.clone(),
        route,
    }
}

fn gw_rule(
    id: &str,
    prefix: &str,
    backend: Option<&str>,
    rule_idx: usize,
    policy: crate::gateway::Policy,
) -> (Arc<crate::model::Route>, crate::gateway::routes::Entry) {
    let route = gw_route(
        id,
        prefix,
        backend,
        crate::model::Settings {
            gateway: Some(policy),
            ..Default::default()
        },
    );
    let entry = gw_entry("", gw_path_match(prefix), rule_idx, route.clone());
    (route, entry)
}

fn gw_snapshot(
    listen_addr: SocketAddr,
    http2: bool,
    backends: Vec<(&str, Arc<crate::backend::Backend>)>,
    routes: Vec<Arc<crate::model::Route>>,
    entries: Vec<crate::gateway::routes::Entry>,
) -> crate::model::RuntimeSnapshot {
    let mut snapshot =
        crate::model::RuntimeSnapshot::empty(vec![test_listener_h2(listen_addr, http2)]);
    for (name, backend) in backends {
        snapshot.backends.insert(name.into(), backend);
    }
    let mut gw = crate::gateway::routes::Routing::default();
    gw.listeners = vec![crate::gateway::routes::ListenerRoutes {
        address: listen_addr,
        hostname: String::new(),
        entries,
    }];
    snapshot.gateway = Some(gw);
    snapshot.hosts.push(default_vhost(listen_addr, routes));
    snapshot.reindex();
    snapshot
}

async fn start_gw_proxy(
    listen_addr: SocketAddr,
    http2: bool,
    backends: Vec<(&str, Arc<crate::backend::Backend>)>,
    routes: Vec<Arc<crate::model::Route>>,
    entries: Vec<crate::gateway::routes::Entry>,
) -> (SocketAddr, Arc<Listener>) {
    let snapshot = gw_snapshot(listen_addr, http2, backends, routes, entries);
    start_test_proxy(crate::runtime::Shared::for_test(snapshot), listen_addr).await
}

fn load_inline_config(
    filename: &str,
    conf: &str,
) -> (tempfile::TempDir, crate::model::RuntimeSnapshot) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(filename);
    std::fs::write(&path, conf).unwrap();
    let snapshot = crate::config::load(&path, &crate::script::Compiler::new().unwrap(), 1).unwrap();
    (dir, snapshot)
}

fn http_resp(status: &str, headers: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn raw_header(raw: &str, name: &str) -> Option<String> {
    raw.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case(name)
            .then(|| v.trim().to_owned())
    })
}

fn raw_request_path(raw: &str) -> &str {
    raw.lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("/")
}

fn is_plain_fast_path(listener: &Listener, uri: &str, host: &str) -> bool {
    let probe = Request::builder()
        .uri(uri)
        .header(header::HOST, host)
        .body(Payload::Full(Full::new(Bytes::new())))
        .unwrap();
    super::super::plain::selected_for_test(listener, &probe, false)
}

async fn spawn_http_mock(
    handler: impl Fn(usize, String) -> String + Send + Sync + 'static,
) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);
    let count = Arc::new(AtomicUsize::new(0));
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let handler = handler.clone();
            let count = count.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let idx = count.fetch_add(1, Ordering::SeqCst);
                    let resp = handler(idx, req);
                    if stream.write_all(resp.as_bytes()).await.is_err() {
                        break;
                    }
                    if resp.to_ascii_lowercase().contains("connection: close") {
                        break;
                    }
                }
            });
        }
    });
    addr
}

async fn start_test_proxy(
    shared: Arc<crate::runtime::Shared>,
    listen_addr: SocketAddr,
) -> (SocketAddr, Arc<Listener>) {
    let server_sock = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = server_sock.local_addr().unwrap();
    let listener = Arc::new(crate::proxy::hyper::Listener {
        worker: 0,
        shared: shared.clone(),
        worker_shared: Arc::new(crate::proxy::hyper::WorkerShared {
            shared: shared.clone(),
        }),
        address: listen_addr,
        socket: Arc::new(std::sync::Mutex::new(None)),
        drain_timeout: Duration::from_secs(1),
        config: test_listener(listen_addr),
    });
    let accept_listener = listener.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = server_sock.accept().await else {
                break;
            };
            let l = accept_listener.clone();
            tokio::spawn(async move {
                let state = Arc::new(super::super::io::Connection::default());
                let io = super::super::io::TrackedIo::new(
                    super::super::tls::Stream::Plain(stream),
                    state.clone(),
                    Duration::from_secs(5),
                    false,
                );
                let svc = hyper::service::service_fn(
                    move |req: hyper::Request<hyper::body::Incoming>| {
                        serve_h1(
                            &l,
                            req.map(super::super::body::Payload::Incoming),
                            peer,
                            &state,
                        )
                    },
                );
                let _ = hyper_util::server::conn::auto::Builder::new(
                    hyper_util::rt::TokioExecutor::new(),
                )
                .serve_connection_with_upgrades(io, svc)
                .await;
            });
        }
    });
    (proxy_addr, listener)
}

async fn start_routes_proxy(
    listen_addr: SocketAddr,
    backends: Vec<(&str, Arc<crate::backend::Backend>)>,
    routes: Vec<Arc<crate::model::Route>>,
) -> (SocketAddr, Arc<Listener>) {
    let snapshot = test_snapshot(listen_addr, backends, routes);
    start_test_proxy(crate::runtime::Shared::for_test(snapshot), listen_addr).await
}

async fn start_single_backend_cache_proxy(
    listen_addr: SocketAddr,
    upstream: SocketAddr,
    zone_name: &str,
    prefix: &str,
    configure_cache: impl FnOnce(&mut crate::cache::Policy),
) -> (tempfile::TempDir, SocketAddr, Arc<Listener>) {
    let cache_dir = tempfile::tempdir().unwrap();
    let settings = test_cache_settings(test_cache_zone(zone_name, &cache_dir), configure_cache);
    let backend = rr_backend(&[upstream], "up");
    let route = test_route(
        zone_name,
        PathMatch::NginxPrefix(prefix.into()),
        proxy_action("up"),
        settings,
    );
    let (proxy_addr, listener) =
        start_routes_proxy(listen_addr, vec![("up", backend)], vec![route]).await;
    (cache_dir, proxy_addr, listener)
}

async fn raw_http1_exchange(addr: SocketAddr, request: &str) -> String {
    let mut conn = tokio::net::TcpStream::connect(addr).await.unwrap();
    conn.write_all(request.as_bytes()).await.unwrap();
    let mut out = String::new();
    conn.read_to_string(&mut out).await.unwrap();
    out
}

async fn test_get(addr: SocketAddr, path: &str, host: &str) -> String {
    test_get_headers(addr, path, host, "").await
}

async fn test_get_headers(addr: SocketAddr, path: &str, host: &str, extra_headers: &str) -> String {
    raw_http1_exchange(
        addr,
        &format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n{extra_headers}Connection: close\r\n\r\n"),
    )
    .await
}

async fn test_req(
    addr: SocketAddr,
    method: &str,
    path: &str,
    host: &str,
    extra_headers: &str,
    body: &str,
) -> String {
    raw_http1_exchange(
        addr,
        &format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    )
    .await
}

fn spawn_h2c_duplex(
    listener: Arc<super::super::Listener>,
) -> (tokio::io::DuplexStream, tokio::task::JoinHandle<()>) {
    let conn = Arc::new(super::super::io::Connection::default());
    let (_tx, rx) = tokio::sync::watch::channel(false);
    let (client_io, server_io) = tokio::io::duplex(4096);
    let server = tokio::spawn(async move {
        let service = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
            let listener = listener.clone();
            let conn = conn.clone();
            let rx = rx.clone();
            async move {
                Ok::<_, std::convert::Infallible>(
                    super::super::h2c::upgrade(listener, req, addr("127.0.0.1:50000"), conn, rx)
                        .await,
                )
            }
        });
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(hyper_util::rt::TokioIo::new(server_io), service)
            .with_upgrades()
            .await;
    });
    (client_io, server)
}

async fn spawn_versioned_catalog_mock() -> SocketAddr {
    let version = Arc::new(AtomicUsize::new(1));
    spawn_http_mock(move |_, text| {
        if text.starts_with("PUT /catalog ") {
            version.store(2, Ordering::Release);
            "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".into()
        } else {
            let body = format!("version{}", version.load(Ordering::Acquire));
            http_resp("200 OK", "Cache-Control: max-age=60\r\n", &body)
        }
    })
    .await
}

async fn assert_split_catalog_put_invalidates_get(
    listen_addr: SocketAddr,
    zone_name: &str,
    read_backend: &str,
    write_backend: &str,
    backends: Vec<(&str, Arc<crate::backend::Backend>)>,
    failure_msg: &str,
) {
    let cache_dir = tempfile::tempdir().unwrap();
    let mut get_settings = test_cache_settings(test_cache_zone(zone_name, &cache_dir), |_| {});
    get_settings.gateway = Some(gw_backend_policy(read_backend));
    let get_route = gw_route("gw-get", "/catalog", Some(read_backend), get_settings);
    let put_route = gw_route(
        "gw-put",
        "/catalog",
        Some(write_backend),
        crate::model::Settings {
            gateway: Some(gw_backend_policy(write_backend)),
            ..Default::default()
        },
    );
    let (proxy_addr, _listener) = start_gw_proxy(
        listen_addr,
        false,
        backends,
        vec![get_route.clone(), put_route.clone()],
        vec![
            gw_entry("", gw_method_match("/catalog", "GET"), 0, get_route),
            gw_entry("", gw_method_match("/catalog", "PUT"), 1, put_route),
        ],
    )
    .await;

    let g1 = test_get(proxy_addr, "/catalog", "shop.test").await;
    assert_cache_body(&g1, "MISS", "version1");
    let g2 = test_get(proxy_addr, "/catalog", "shop.test").await;
    assert_cache_body(&g2, "HIT", "version1");

    let put = test_req(proxy_addr, "PUT", "/catalog", "shop.test", "", "v2").await;
    assert!(put.starts_with("HTTP/1.1 204"), "{put}");

    let g3 = test_get(proxy_addr, "/catalog", "shop.test").await;
    assert!(
        g3.contains("x-cache: MISS") && g3.ends_with("version2"),
        "{failure_msg}: {g3}"
    );
}

#[test]
fn failure_response_propagates_rls_headers_before_default_retry_after() {
    let err = crate::error::Error::explain(
        crate::error::ErrorType::HTTPStatus(429),
        "external rate limit exceeded",
    )
    .with_headers(vec![
        ("x-ratelimit-remaining".into(), "0".into()),
        ("retry-after".into(), "42".into()),
    ]);
    let resp = failure_response(&err);
    assert_eq!(resp.status(), 429);
    assert_eq!(resp.headers().get("x-ratelimit-remaining").unwrap(), "0");
    assert_eq!(resp.headers().get(header::RETRY_AFTER).unwrap(), "42");

    let plain_429 = crate::error::Error::explain(
        crate::error::ErrorType::HTTPStatus(429),
        "local limit exceeded",
    );
    let fallback = failure_response(&plain_429);
    assert_eq!(fallback.headers().get(header::RETRY_AFTER).unwrap(), "1");
}

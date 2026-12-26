//! Differential property tests for NGINX/Ingress routing index and Gateway API
//! HTTP+gRPC routing index (B16-B21, P5, CE-3).

use super::{Rng, Shrink, cases, forall};
use crate::{
    gateway::{
        routes::{Entry, ListenerRoutes, Policy, Routing},
        spec::{Match as RouteMatch, NamedMatch, PathModifier as PathRewrite},
    },
    model::{Action, PathMatch, Route, VirtualHost},
    routing::Index,
    script::RequestData,
};
use serde_json::json;
use std::{cmp::Ordering, collections::BTreeMap, net::SocketAddr, sync::Arc};

fn dummy_route(id: &str, matcher: PathMatch) -> Arc<Route> {
    let mut route = Route::for_test(id, matcher);
    route.action = Action::Return {
        status: 200,
        text: id.into(),
    };
    Arc::new(route)
}

fn linear_vhost_route(
    hosts: &[VirtualHost],
    listener: SocketAddr,
    host: &str,
    path: &str,
) -> Option<(usize, usize)> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let literal_wild = host.starts_with("*.");
    let mut exact = None;
    let mut best_wild: Option<(usize, usize)> = None;
    let mut default_idx = None;
    for (idx, vh) in hosts.iter().enumerate() {
        if vh.listener != listener {
            continue;
        }
        if vh.default && default_idx.is_none() {
            default_idx = Some(idx);
        }
        for name in &vh.names {
            if name.is_empty() && vh.ingress {
                default_idx.get_or_insert(idx);
            } else if let Some(suffix) = name.strip_prefix("*.") {
                if !literal_wild
                    && host.len() > suffix.len() + 1
                    && host.ends_with(suffix)
                    && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
                {
                    let prefix = &host[..host.len() - suffix.len() - 1];
                    if !vh.ingress || !prefix.contains('.') {
                        let score = suffix.len();
                        if best_wild.is_none_or(|(best_len, _)| score > best_len) {
                            best_wild = Some((score, idx));
                        }
                    }
                }
            } else if *name == host && exact.is_none() {
                exact = Some(idx);
            }
        }
    }
    let vh_idx = exact.or(best_wild.map(|(_, i)| i)).or(default_idx)?;
    let match_in = |vi: usize| -> Option<(usize, usize)> {
        let vh = &hosts[vi];
        for (ridx, route) in vh.routes.iter().enumerate() {
            if let PathMatch::Exact(p) = &route.matcher
                && p == path
            {
                return Some((vi, ridx));
            }
        }
        let mut best: Option<(usize, bool, bool, usize)> = None;
        let mut fallback = None;
        for (ridx, route) in vh.routes.iter().enumerate() {
            match &route.matcher {
                PathMatch::Exact(_) => {}
                PathMatch::NginxPrefix(p) => {
                    if path.starts_with(p.as_str()) {
                        let key = (p.len(), true);
                        if best.is_none_or(|(len, nginx, _, _)| (len, nginx) < key) {
                            best = Some((p.len(), true, false, ridx));
                        }
                    }
                }
                PathMatch::NginxPrefixPriority(p) => {
                    if path.starts_with(p.as_str()) {
                        // For identical prefix lengths, `^~` overrides plain prefix.
                        let beats = best.is_none_or(|(len, nginx, prio, _)| {
                            (len, nginx, prio) < (p.len(), true, true)
                        });
                        if beats {
                            best = Some((p.len(), true, true, ridx));
                        }
                    }
                }
                PathMatch::IngressPrefix(p) | PathMatch::GatewayPrefix(p) => {
                    let norm = p.trim_end_matches('/');
                    let matched = norm.is_empty()
                        || path == norm
                        || path
                            .strip_prefix(norm)
                            .is_some_and(|rest| rest.starts_with('/'));
                    if matched {
                        let key = (norm.len(), false);
                        if best.is_none_or(|(len, nginx, _, _)| (len, nginx) < key) {
                            best = Some((norm.len(), false, false, ridx));
                        }
                    }
                }
                PathMatch::NginxRegex(_) | PathMatch::GatewayRegex(_) => {}
                PathMatch::IngressDefault => {
                    fallback.get_or_insert(ridx);
                }
            }
        }
        if let Some((_, _, true, ridx)) = best {
            return Some((vi, ridx));
        }
        for (ridx, route) in vh.routes.iter().enumerate() {
            if let PathMatch::NginxRegex(re) | PathMatch::GatewayRegex(re) = &route.matcher
                && re.is_match(path)
            {
                return Some((vi, ridx));
            }
        }
        best.map(|(_, _, _, r)| (vi, r))
            .or_else(|| fallback.map(|r| (vi, r)))
    };
    match_in(vh_idx).or_else(|| {
        if hosts[vh_idx].ingress {
            default_idx.and_then(match_in)
        } else {
            None
        }
    })
}

type VhostSpec = (Vec<String>, bool, bool, Vec<(u8, String)>);

#[derive(Clone, Debug)]
struct RoutingTableCase {
    vhosts: Vec<VhostSpec>,
    queries: Vec<(String, String)>,
}
impl Shrink for RoutingTableCase {
    fn shrink(&self) -> Vec<Self> {
        let mut out = Vec::new();
        if self.vhosts.len() > 1 {
            out.push(Self {
                vhosts: self.vhosts[..self.vhosts.len() / 2].to_vec(),
                queries: self.queries.clone(),
            });
        }
        if self.queries.len() > 1 {
            out.push(Self {
                vhosts: self.vhosts.clone(),
                queries: self.queries[..self.queries.len() / 2].to_vec(),
            });
        }
        out
    }
}

#[test]
fn prop_b16_b18_routing_index_matches_linear_oracle() {
    let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let host_pool = [
        "app.example.com",
        "api.example.com",
        "*.example.com",
        "*.sub.example.com",
        "a.sub.example.com",
        "",
    ];
    let query_hosts = [
        "app.example.com",
        "app.example.com.",
        "APP.EXAMPLE.COM",
        "foo.example.com",
        "x.sub.example.com",
        "*.example.com",
        "unknown.invalid",
        "",
    ];
    let path_pool = [
        "/",
        "/api",
        "/api/",
        "/api/v1",
        "/api/v1/items",
        "/apiv2",
        "/a/b",
    ];
    forall(
        "b16_b18_routing_index_oracle",
        cases(200),
        |rng: &mut Rng| {
            let n_vhosts = rng.range_usize(1, 7);
            let ingress = rng.bool();
            let mut vhosts = Vec::with_capacity(n_vhosts);
            for _ in 0..n_vhosts {
                let n_names = rng.range_usize(1, 3);
                let names = (0..n_names)
                    .map(|_| (*rng.pick(&host_pool)).to_string())
                    .collect();
                let default = rng.chance(1, 3);
                let n_routes = rng.range_usize(1, 7);
                let routes = (0..n_routes)
                    .map(|_| {
                        (
                            rng.range_u64(0, 3) as u8,
                            (*rng.pick(&path_pool)).to_string(),
                        )
                    })
                    .collect();
                vhosts.push((names, default, ingress, routes));
            }
            let queries = (0..12)
                .map(|_| {
                    (
                        (*rng.pick(&query_hosts)).to_string(),
                        (*rng.pick(&path_pool)).to_string(),
                    )
                })
                .collect();
            RoutingTableCase { vhosts, queries }
        },
        |case| {
            let vhosts: Vec<VirtualHost> = case
                .vhosts
                .iter()
                .enumerate()
                .map(|(vi, (names, default, ingress, specs))| {
                    let routes = specs
                        .iter()
                        .enumerate()
                        .map(|(ri, (kind, p))| {
                            let matcher = match kind {
                                0 => PathMatch::Exact(p.clone()),
                                1 => PathMatch::NginxPrefix(p.clone()),
                                2 => PathMatch::IngressPrefix(p.clone()),
                                _ => PathMatch::IngressDefault,
                            };
                            dummy_route(&format!("v{vi}-r{ri}"), matcher)
                        })
                        .collect();
                    VirtualHost {
                        listener: addr,
                        names: names.clone(),
                        default: *default,
                        ingress: *ingress,
                        routes,
                        rewrites: vec![],
                    }
                })
                .collect();
            let index = Index::build(&vhosts);
            for (h, p) in &case.queries {
                let got = index.route(&vhosts, addr, h, p);
                let want = linear_vhost_route(&vhosts, addr, h, p);
                if got != want {
                    return Err(format!(
                        "routing mismatch for host={h:?} path={p:?}: got={got:?} want={want:?}"
                    ));
                }
            }
            Ok(())
        },
    );
}

#[derive(Clone, Debug)]
struct GwSpec {
    grpc: bool,
    host: String,
    path_kind: u8,
    path: String,
    method: Option<String>,
    grpc_svc: Option<String>,
    grpc_meth: Option<String>,
    headers: Vec<(String, String)>,
    queries: Vec<(String, String)>,
}

type GwReqSpec = (bool, String, String, String, Vec<(String, String)>, String);

#[derive(Clone, Debug)]
struct GwCase {
    routes: Vec<GwSpec>,
    requests: Vec<GwReqSpec>,
}
impl Shrink for GwCase {
    fn shrink(&self) -> Vec<Self> {
        let mut out = Vec::new();
        if self.routes.len() > 1 {
            out.push(Self {
                routes: self.routes[..self.routes.len() / 2].to_vec(),
                requests: self.requests.clone(),
            });
        }
        if self.requests.len() > 1 {
            out.push(Self {
                routes: self.routes.clone(),
                requests: self.requests[..self.requests.len() / 2].to_vec(),
            });
        }
        out
    }
}

fn linear_gateway_route(
    listeners: &[ListenerRoutes],
    address: SocketAddr,
    request: &RequestData,
) -> Option<String> {
    let req_host = request.host.trim_end_matches('.').to_ascii_lowercase();
    let literal_wild = req_host.starts_with("*.");
    let query_vec: Vec<(String, String)> = url::form_urlencoded::parse(request.query.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let mut best_id: Option<String> = None;
    let mut best_entry: Option<(usize, &Entry)> = None;

    // Gateway API selects the single most-specific matching Listener (exact > longest wildcard > catch-all;
    // last wins on equal rank) and never falls back to a less-specific Listener.
    let mut chosen_listener: Option<(usize, &ListenerRoutes)> = None;
    for listener in listeners.iter().filter(|l| l.address == address) {
        let host_rank = if listener.hostname.is_empty() {
            Some(0)
        } else if let Some(suffix) = listener.hostname.strip_prefix("*.") {
            (!literal_wild
                && req_host.len() > suffix.len() + 1
                && req_host.ends_with(suffix)
                && req_host.as_bytes()[req_host.len() - suffix.len() - 1] == b'.')
                .then_some(suffix.len() + 1)
        } else {
            (req_host == listener.hostname).then_some(usize::MAX)
        };
        if let Some(rank) = host_rank
            && chosen_listener.is_none_or(|(best_r, _)| rank >= best_r)
        {
            chosen_listener = Some((rank, listener));
        }
    }
    let (_, listener) = chosen_listener?;
    for entry in &listener.entries {
        let host_rank = if entry.hostname.is_empty() {
            Some(0)
        } else if let Some(suffix) = entry.hostname.strip_prefix("*.") {
            (!literal_wild
                && req_host.len() > suffix.len() + 1
                && req_host.ends_with(suffix)
                && req_host.as_bytes()[req_host.len() - suffix.len() - 1] == b'.')
                .then_some(suffix.len() + 1)
        } else {
            (req_host == entry.hostname).then_some(usize::MAX)
        };
        let Some(host_rank) = host_rank else {
            continue;
        };
        if !entry.route.matcher.matches(&request.path) {
            continue;
        }
        if entry.grpc {
            let is_grpc_ct = request.headers.get("content-type").is_some_and(|v| {
                v.split(';')
                    .next()
                    .is_some_and(|t| t == "application/grpc" || t.starts_with("application/grpc+"))
            });
            if request.method != "POST" || !is_grpc_ct {
                continue;
            }
            let Some((svc, meth)) = request
                .path
                .strip_prefix('/')
                .and_then(|p| p.split_once('/'))
            else {
                continue;
            };
            if let Some(m) = &entry.matcher.method {
                if m.get("service")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| s != svc)
                {
                    continue;
                }
                if m.get("method")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| s != meth)
                {
                    continue;
                }
            }
        } else if entry
            .matcher
            .method
            .as_ref()
            .and_then(|m| m.as_str())
            .is_some_and(|m| m != request.method)
        {
            continue;
        }
        if entry
            .matcher
            .headers
            .iter()
            .any(|h| request.headers.get(&h.name.to_ascii_lowercase()) != Some(h.value.as_str()))
        {
            continue;
        }
        if !entry.matcher.query_params.iter().all(|q| {
            query_vec
                .iter()
                .find(|(k, _)| k == &q.name)
                .is_some_and(|(_, v)| v == &q.value)
        }) {
            continue;
        }
        let (len, exact) = entry.route.matcher.rank();
        let meth_rank = if entry.grpc {
            entry.matcher.method.as_ref().map_or(0, |m| {
                usize::from(m.get("service").is_some()) + usize::from(m.get("method").is_some())
            })
        } else {
            usize::from(entry.matcher.method.is_some())
        };
        let prio = (
            host_rank,
            exact,
            len,
            meth_rank,
            entry.matcher.headers.len(),
            entry.matcher.query_params.len(),
        );
        let better = match best_entry {
            None => true,
            Some((bh, be)) => {
                let (bl, bex) = be.route.matcher.rank();
                let bm = if be.grpc {
                    be.matcher.method.as_ref().map_or(0, |m| {
                        usize::from(m.get("service").is_some())
                            + usize::from(m.get("method").is_some())
                    })
                } else {
                    usize::from(be.matcher.method.is_some())
                };
                let bprio = (
                    bh,
                    bex,
                    bl,
                    bm,
                    be.matcher.headers.len(),
                    be.matcher.query_params.len(),
                );
                match prio.cmp(&bprio) {
                    Ordering::Greater => true,
                    Ordering::Less => false,
                    Ordering::Equal => entry.order < be.order,
                }
            }
        };
        if better {
            best_id = Some(entry.route.id.clone());
            best_entry = Some((host_rank, entry));
        }
    }
    best_id
}

#[test]
fn prop_b19_b21_gateway_routing_index_matches_linear_oracle() {
    let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let hosts = ["api.example.com", "*.example.com", ""];
    let paths = [
        "/",
        "/api",
        "/api/v1",
        "/svc.A/Call1",
        "/svc.A/Call2",
        "/svc.B/Call1",
    ];
    let svcs = ["svc.A", "svc.B"];
    let meths = ["Call1", "Call2"];
    let hkeys = ["x-env", "x-tier"];
    let hvals = ["prod", "canary"];
    let qkeys = ["v", "mode"];
    let qvals = ["1", "2"];

    forall(
        "b19_b21_gateway_routing_oracle",
        cases(120),
        |rng: &mut Rng| {
            // Generate >= 20 routes frequently so Bucket secondary index (>16 threshold) is exercised!
            let n_routes = rng.range_usize(18, 36);
            let mut routes = Vec::with_capacity(n_routes);
            for _ in 0..n_routes {
                let grpc = rng.chance(1, 3);
                let host = (*rng.pick(&hosts)).to_string();
                let (path_kind, path, method, grpc_svc, grpc_meth) = if grpc {
                    let s = rng.chance(3, 4).then(|| (*rng.pick(&svcs)).to_string());
                    let m = (s.is_some() && rng.bool()).then(|| (*rng.pick(&meths)).to_string());
                    (1u8, "/".into(), None, s, m)
                } else {
                    let pk = rng.range_u64(0, 1) as u8;
                    let p = (*rng.pick(&["/", "/api", "/api/v1"])).to_string();
                    let m = rng
                        .bool()
                        .then(|| (*rng.pick(&["GET", "POST"])).to_string());
                    (pk, p, m, None, None)
                };
                let mut headers = Vec::new();
                if rng.bool() {
                    headers.push((
                        (*rng.pick(&hkeys)).to_string(),
                        (*rng.pick(&hvals)).to_string(),
                    ));
                }
                let mut queries = Vec::new();
                if rng.bool() {
                    queries.push((
                        (*rng.pick(&qkeys)).to_string(),
                        (*rng.pick(&qvals)).to_string(),
                    ));
                }
                routes.push(GwSpec {
                    grpc,
                    host,
                    path_kind,
                    path,
                    method,
                    grpc_svc,
                    grpc_meth,
                    headers,
                    queries,
                });
            }
            let requests = (0..12)
                .map(|_| {
                    let grpc = rng.chance(1, 3);
                    let host = (*rng.pick(&[
                        "api.example.com",
                        "api.example.com.",
                        "sub.example.com",
                        "*.example.com",
                        "other.test",
                    ]))
                    .to_string();
                    let path = (*rng.pick(&paths)).to_string();
                    let method = if grpc {
                        "POST".into()
                    } else {
                        (*rng.pick(&["GET", "POST"])).to_string()
                    };
                    let mut hdrs = Vec::new();
                    if grpc {
                        hdrs.push(("content-type".into(), "application/grpc".into()));
                    }
                    if rng.bool() {
                        hdrs.push((
                            (*rng.pick(&hkeys)).to_string(),
                            (*rng.pick(&hvals)).to_string(),
                        ));
                    }
                    // Include duplicate query keys sometimes to prove first-occurrence parity!
                    let query = match rng.next_usize(4) {
                        0 => String::new(),
                        1 => format!("{}={}", rng.pick(&qkeys), rng.pick(&qvals)),
                        2 => format!("v=1&v=2&mode={}", rng.pick(&qvals)),
                        _ => format!("mode={}&v={}", rng.pick(&qvals), rng.pick(&qvals)),
                    };
                    (grpc, host, path, method, hdrs, query)
                })
                .collect();
            GwCase { routes, requests }
        },
        |case| {
            let mut by_host: BTreeMap<String, Vec<Entry>> = BTreeMap::new();
            for (i, spec) in case.routes.iter().enumerate() {
                let matcher = if spec.path_kind == 0 {
                    PathMatch::Exact(spec.path.clone())
                } else {
                    PathMatch::IngressPrefix(spec.path.clone())
                };
                let method = if spec.grpc {
                    match (&spec.grpc_svc, &spec.grpc_meth) {
                        (Some(s), Some(m)) => Some(json!({"service": s, "method": m})),
                        (Some(s), None) => Some(json!({"service": s})),
                        _ => None,
                    }
                } else {
                    spec.method.as_ref().map(|m| json!(m))
                };
                let id = format!("gw-{i}");
                let entry = Entry {
                    hostname: spec.host.clone(),
                    route: dummy_route(&id, matcher),
                    route_id: id,
                    matcher: RouteMatch {
                        path: None,
                        headers: spec
                            .headers
                            .iter()
                            .map(|(n, v)| NamedMatch {
                                type_: "Exact".into(),
                                name: n.clone(),
                                value: v.clone(),
                            })
                            .collect(),
                        query_params: spec
                            .queries
                            .iter()
                            .map(|(n, v)| NamedMatch {
                                type_: "Exact".into(),
                                name: n.clone(),
                                value: v.clone(),
                            })
                            .collect(),
                        method,
                    },
                    grpc: spec.grpc,
                    order: (
                        format!("2026-01-01T00:00:{:02}Z", i % 60),
                        "default".into(),
                        format!("r{i:03}"),
                        i,
                        0,
                    ),
                };
                by_host.entry(spec.host.clone()).or_default().push(entry);
            }
            let listeners: Vec<ListenerRoutes> = by_host
                .into_iter()
                .map(|(hostname, entries)| ListenerRoutes {
                    address: addr,
                    hostname,
                    entries,
                })
                .collect();
            let mut routing = Routing::default();
            routing.listeners = listeners.clone();
            routing.reindex();
            for (_, host, path, method, hdrs, query) in &case.requests {
                let map: BTreeMap<String, String> = hdrs.iter().cloned().collect();
                let req = RequestData {
                    method: method.clone(),
                    host: host.clone(),
                    path: path.clone(),
                    query: query.clone(),
                    headers: map.into(),
                    ..Default::default()
                };
                let got = routing.route(addr, &req).map(|r| r.id.clone());
                let want = linear_gateway_route(&listeners, addr, &req);
                if got != want {
                    return Err(format!(
                        "gateway routing mismatch for host={host:?} path={path:?} q={query:?}: got={got:?} want={want:?}"
                    ));
                }
            }
            Ok(())
        },
    );
}

#[test]
fn prop_b20_b21_gateway_replace_prefix_and_invalid_backend_weight() {
    // B21: ReplacePrefixMatch preserves segment boundaries and root prefix.
    let prefix_api = PathMatch::IngressPrefix("/api".into());
    let rw = PathRewrite {
        type_: "ReplacePrefixMatch".into(),
        replace_full_path: None,
        replace_prefix_match: Some("/v2".into()),
    };
    assert_eq!(rw.apply("/api", &prefix_api), "/v2");
    assert_eq!(rw.apply("/api/items", &prefix_api), "/v2/items");
    let rw_root = PathRewrite {
        type_: "ReplacePrefixMatch".into(),
        replace_full_path: None,
        replace_prefix_match: Some("/".into()),
    };
    assert_eq!(rw_root.apply("/api/items", &prefix_api), "/items");
    assert_eq!(rw_root.apply("/api", &prefix_api), "/");

    // B20: Invalid (None) backend references retain weight slots so valid backends don't get 100%.
    forall(
        "b20_invalid_backend_weights",
        cases(200),
        |rng: &mut Rng| (rng.range_u64(1, 100) as u32, rng.range_u64(1, 100) as u32),
        |(w_valid, w_invalid)| {
            let policy = Policy {
                backends: vec![(Some("good".into()), *w_valid), (None, *w_invalid)],
                ..Default::default()
            };
            let total = u64::from(*w_valid) + u64::from(*w_invalid);
            let mut good = 0u64;
            let mut none = 0u64;
            for draw in 0..total {
                match policy.select_at(draw) {
                    Some(b) if b == "good" => good += 1,
                    None => none += 1,
                    other => return Err(format!("unexpected backend {other:?}")),
                }
            }
            if good != u64::from(*w_valid) || none != u64::from(*w_invalid) {
                return Err(format!(
                    "weight preservation failed: good={good}/{w_valid} none={none}/{w_invalid}"
                ));
            }
            Ok(())
        },
    );
}

#[derive(Clone, Debug)]
struct RegexRoutingCase {
    routes: Vec<(u8, String, bool)>,
    paths: Vec<String>,
}
impl Shrink for RegexRoutingCase {
    fn shrink(&self) -> Vec<Self> {
        let mut out = Vec::new();
        if self.routes.len() > 2 {
            out.push(Self {
                routes: self.routes[..self.routes.len() / 2].to_vec(),
                paths: self.paths.clone(),
            });
        }
        if self.paths.len() > 1 {
            out.push(Self {
                routes: self.routes.clone(),
                paths: self.paths[..self.paths.len() / 2].to_vec(),
            });
        }
        out
    }
}

#[test]
fn prop_v06_nginx_regex_and_preferential_prefix_matches_oracle() {
    let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let prefix_pool = ["/", "/api", "/api/v1", "/assets/", "/images/"];
    let regex_pool = [
        r"^/api/v([0-9]+)/",
        r"\.(png|jpg|svg)$",
        r"^/images/thumb/",
        r"^/USERS/[a-z]+$",
        r"^/alpha|beta/",
        r"\.wasm$",
    ];
    let path_pool = [
        "/",
        "/api",
        "/api/v1/items",
        "/api/v2/orders",
        "/assets/LOGO.PNG",
        "/images/thumb/pic.jpg",
        "/users/alice",
        "/beta/run",
        "/app/plugin.WASM",
        "/other",
    ];
    forall(
        "v06_nginx_regex_preferential_oracle",
        cases(256),
        |rng: &mut Rng| {
            let n_routes = rng.range_usize(3, 24);
            let mut routes = Vec::with_capacity(n_routes);
            for _ in 0..n_routes {
                let kind = rng.range_u64(0, 4) as u8;
                let pat = if kind == 4 {
                    (*rng.pick(&regex_pool)).to_string()
                } else {
                    (*rng.pick(&prefix_pool)).to_string()
                };
                let ci = rng.bool();
                routes.push((kind, pat, ci));
            }
            let paths = (0..10)
                .map(|_| (*rng.pick(&path_pool)).to_string())
                .collect();
            RegexRoutingCase { routes, paths }
        },
        |case| {
            let routes: Vec<Arc<Route>> = case
                .routes
                .iter()
                .enumerate()
                .map(|(i, (kind, pat, ci))| {
                    let matcher = match kind {
                        0 => PathMatch::Exact(pat.clone()),
                        1 => PathMatch::NginxPrefix(pat.clone()),
                        2 => PathMatch::NginxPrefixPriority(pat.clone()),
                        3 => PathMatch::IngressPrefix(pat.clone()),
                        _ => PathMatch::NginxRegex(
                            crate::regex_util::BoundedRegex::compile(pat, *ci).unwrap(),
                        ),
                    };
                    dummy_route(&format!("r{i}"), matcher)
                })
                .collect();
            let vhosts = vec![VirtualHost {
                listener: addr,
                names: vec!["example.test".into()],
                default: true,
                ingress: false,
                routes,
                rewrites: vec![],
            }];
            let index = Index::build(&vhosts);
            for p in &case.paths {
                let got = index.route(&vhosts, addr, "example.test", p);
                let want = linear_vhost_route(&vhosts, addr, "example.test", p);
                if got != want {
                    return Err(format!(
                        "regex routing mismatch for path={p:?}: got={got:?} want={want:?}"
                    ));
                }
            }
            Ok(())
        },
    );
}

#[test]
fn prop_v06_rewrite_bounds_and_hop_limit() {
    use crate::model::{ResolvedRoute, RewriteFlag, RewriteOutcome, RewriteRule, apply_rewrites};
    use crate::regex_util::BoundedRegex;

    let patterns = [
        (r"^/old/(.*)$", "/new/$1"),
        (r"^/swap/(.*)$", "/swap/$1"),
        (r"^/q/(.*)$", "/api/$1?page=1"),
        (r"^/drop/(.*)$", "/clean/$1?"),
        (r"^/ext/(.*)$", "https://cdn.example.com/$1"),
    ];
    let flags = [
        RewriteFlag::Last,
        RewriteFlag::Break,
        RewriteFlag::Redirect,
        RewriteFlag::Permanent,
    ];
    let paths = [
        "/old/hello",
        "/old/what?",
        "/swap/loop",
        "/q/orders?item",
        "/drop/secret",
        "/ext/file.png",
        "/old/../../etc/passwd",
        "/unmatched",
    ];
    let queries = ["", "keep=1", "a=1&b=2"];

    forall(
        "v06_rewrite_invariants",
        cases(256),
        |rng: &mut Rng| {
            let n = rng.range_usize(1, 5);
            let rules: Vec<(usize, u8)> = (0..n)
                .map(|_| (rng.next_usize(patterns.len()), rng.next_usize(4) as u8))
                .collect();
            let path = (*rng.pick(&paths)).to_string();
            let query = (*rng.pick(&queries)).to_string();
            (rules, path, query)
        },
        |(specs, path, query)| {
            let rules: Vec<RewriteRule> = specs
                .iter()
                .map(|(pi, fi)| RewriteRule {
                    regex: BoundedRegex::compile(patterns[*pi].0, false).unwrap(),
                    replacement: patterns[*pi].1.into(),
                    flag: flags[usize::from(*fi)],
                })
                .collect();

            match apply_rewrites(&rules, path, query) {
                Err(_) => Ok::<(), String>(()),
                Ok(RewriteOutcome::None) => Ok(()),
                Ok(RewriteOutcome::Redirect { status, location }) => {
                    if ![301, 302].contains(&status) {
                        return Err(format!("invalid redirect status {status}"));
                    }
                    if location.contains(['\r', '\n', '\0']) || location.len() > 8192 {
                        return Err(format!("unsafe redirect location {location:?}"));
                    }
                    Ok(())
                }
                Ok(RewriteOutcome::Continue {
                    path: new_p,
                    query: new_q,
                    ..
                }) => {
                    if !new_p.starts_with('/')
                        || new_p.contains(['\r', '\n', '\0'])
                        || new_p.contains("..")
                    {
                        return Err(format!("unsafe rewritten path {new_p:?}"));
                    }
                    // If raw incoming path had decoded `?` (`%3F`) and no rule had `?`, query must stay None.
                    if path == "/old/what?"
                        && !rules[0].replacement.contains('?')
                        && new_q.is_some()
                    {
                        return Err(format!(
                            "CE-14 violated: query corrupted on %3F capture: {new_q:?}"
                        ));
                    }
                    Ok(())
                }
            }?;

            // Self-loop `last` rules must always terminate cleanly with Err (never hang).
            let loop_rule = RewriteRule {
                regex: BoundedRegex::compile("^/swap/(.*)$", false).unwrap(),
                replacement: "/swap/$1".into(),
                flag: RewriteFlag::Last,
            };
            let addr: SocketAddr = "127.0.0.1:8088".parse().unwrap();
            let mut route = (*dummy_route("loop", PathMatch::NginxPrefix("/swap/".into()))).clone();
            route.settings.rewrites = vec![loop_rule];
            let mut snap = crate::model::RuntimeSnapshot::empty(vec![]);
            snap.hosts.push(VirtualHost {
                listener: addr,
                names: vec!["loop.test".into()],
                default: true,
                ingress: false,
                routes: vec![Arc::new(route)],
                rewrites: vec![],
            });
            snap.reindex();
            let mut req = RequestData {
                host: "loop.test".into(),
                path: "/swap/x".into(),
                ..Default::default()
            };
            let mut edits = crate::script::Edits::default();
            if snap
                .resolve_with_rewrites(addr, &mut req, &mut edits)
                .is_ok()
            {
                return Err("self-looping `rewrite last` failed to abort after 4 hops".into());
            }
            let _ = ResolvedRoute::NotFound;
            Ok(())
        },
    );
}

#[test]
fn prop_v06_rgl_lsp_utf16_never_panics_and_fmt_idempotent() {
    use crate::script::tools::{format_rgl, word_at};
    let tokens = [
        "-- 中文注释 🚀\n",
        "function on_request()\n",
        "local p = req.path()\n",
        "if str.regex_match(p, \"^[a-z]+$\") then\n",
        "req.set_header(\"x-k\", str.trim(\"  中文值  \"))\n",
        "return route.proxy(\"vip\")\n",
        "else\n",
        "return route.pass()\n",
        "end\n",
    ];
    forall(
        "v06_rgl_lsp_utf16_and_fmt",
        cases(200),
        |rng: &mut Rng| {
            let lines = rng.range_usize(1, 10);
            let mut src = String::new();
            for _ in 0..lines {
                src.push_str(rng.pick::<&str>(&tokens));
            }
            let line_idx = rng.next_usize(lines + 2);
            let utf16_col = rng.next_usize(64);
            (src, line_idx, utf16_col)
        },
        |(src, line_idx, utf16_col)| {
            // Must never panic on any UTF-8/UTF-16 cursor combination.
            let _word = word_at(src, *line_idx, *utf16_col);
            let once = format_rgl(src).map_err(|e| e.to_string())?;
            let twice = format_rgl(&once).map_err(|e| e.to_string())?;
            if once != twice {
                return Err(format!(
                    "format_rgl is not idempotent:\nonce:\n{once}\ntwice:\n{twice}"
                ));
            }
            Ok(())
        },
    );
}

#[test]
fn prop_v06_rls_header_sanitizer_and_bounds() {
    use crate::traffic::rls::{EnvoyHeaderValue, sanitize_headers};
    let names = [
        "Retry-After",
        "X-RateLimit-Limit",
        "X-RateLimit-Remaining",
        "X-RateLimit-Reset",
        "Set-Cookie",
        "Content-Length",
        "Host",
        "X-Custom-Bad",
        "bad header",
    ];
    let vals = ["0", "60", "evil\r\nInjected: 1", &"a".repeat(1500)];
    forall(
        "v06_rls_header_sanitizer",
        cases(200),
        |rng: &mut Rng| {
            let n = rng.range_usize(0, 24);
            (0..n)
                .map(|_| {
                    (
                        (*rng.pick(&names)).to_string(),
                        (*rng.pick(&vals)).to_string(),
                    )
                })
                .collect::<Vec<(String, String)>>()
        },
        |raw| {
            let entries: Vec<EnvoyHeaderValue> = raw
                .iter()
                .map(|(k, v)| EnvoyHeaderValue {
                    key: k.clone(),
                    value: v.clone(),
                })
                .collect();
            let safe = sanitize_headers(&entries);
            if safe.len() > 16 {
                return Err(format!("sanitized headers exceeded 16: {}", safe.len()));
            }
            for (k, v) in &safe {
                if k != "retry-after" && !k.starts_with("x-ratelimit-") {
                    return Err(format!("unsafe header leaked: {k}"));
                }
                if v.len() > 1024 || v.contains(['\r', '\n']) {
                    return Err(format!("invalid header value leaked for {k}: {v:?}"));
                }
            }
            Ok(())
        },
    );
}

#[derive(Clone, Debug)]
struct FullGwEntrySpec {
    grpc: bool,
    grpc_regex: bool,
    hostname: String,
    tenant: Option<String>,
    path_kind: u8, // 0=Exact, 1=GatewayPrefix, 2=IngressPrefix, 3=GatewayRegex(CS), 4=GatewayRegex(CI), 5=IngressDefault
    path_or_re: String,
    http_method: Option<String>,
    grpc_svc: Option<String>,
    grpc_meth: Option<String>,
    headers: Vec<(String, String, bool)>, // (name, val, is_regex)
    queries: Vec<(String, String, bool)>, // (name, val, is_regex)
    order_ts: usize,
}

#[derive(Clone, Debug)]
struct FullGwListenerSpec {
    port_idx: u8,
    hostname: String,
    entries: Vec<FullGwEntrySpec>,
}

#[derive(Clone, Debug)]
struct FullGwReqSpec {
    port_idx: u8,
    host: String,
    path: String,
    method: String,
    headers: Vec<(String, String)>,
    query: String,
}

#[derive(Clone, Debug)]
struct FullGwCase {
    listeners: Vec<FullGwListenerSpec>,
    requests: Vec<FullGwReqSpec>,
}

impl Shrink for FullGwCase {
    fn shrink(&self) -> Vec<Self> {
        let mut out = Vec::new();
        if self.listeners.len() > 1 {
            out.push(Self {
                listeners: self.listeners[..self.listeners.len() / 2].to_vec(),
                requests: self.requests.clone(),
            });
            out.push(Self {
                listeners: self.listeners[self.listeners.len() / 2..].to_vec(),
                requests: self.requests.clone(),
            });
        }
        for (li, l) in self.listeners.iter().enumerate() {
            if l.entries.len() > 1 {
                let mut next = self.listeners.clone();
                next[li].entries = l.entries[..l.entries.len() / 2].to_vec();
                out.push(Self {
                    listeners: next,
                    requests: self.requests.clone(),
                });
                let mut next2 = self.listeners.clone();
                next2[li].entries = l.entries[l.entries.len() / 2..].to_vec();
                out.push(Self {
                    listeners: next2,
                    requests: self.requests.clone(),
                });
                break;
            }
        }
        if self.requests.len() > 1 {
            out.push(Self {
                listeners: self.listeners.clone(),
                requests: self.requests[..self.requests.len() / 2].to_vec(),
            });
            out.push(Self {
                listeners: self.listeners.clone(),
                requests: self.requests[self.requests.len() / 2..].to_vec(),
            });
        }
        out
    }
}

/// Independent full-fidelity linear reference oracle for Gateway API v1.6.1 routing,
/// covering Exact/GatewayPrefix/IngressPrefix/GatewayRegex(CS+CI)/IngressDefault,
/// HTTP + gRPC (Exact + Regex), first-match-wins duplicate header/query dedup,
/// multi-tenant `claimed_tenants` isolation, multi-listener host precedence, and tie-breaking.
fn full_linear_gateway_oracle(
    listeners: &[ListenerRoutes],
    address: SocketAddr,
    request: &RequestData,
) -> Option<String> {
    let req_host = request.host.trim_end_matches('.').to_ascii_lowercase();
    let literal_wild = req_host.starts_with("*.");
    let host_rank = |pattern: &str| -> Option<usize> {
        if pattern.is_empty() {
            return Some(0);
        }
        if literal_wild {
            return None;
        }
        if pattern == req_host {
            return Some(usize::MAX);
        }
        let suffix = pattern.strip_prefix("*.")?;
        req_host
            .strip_suffix(suffix)?
            .strip_suffix('.')
            .filter(|p| !p.is_empty())?;
        Some(suffix.len() + 1)
    };
    let mut chosen_listener: Option<(usize, &ListenerRoutes)> = None;
    for l in listeners.iter().filter(|l| l.address == address) {
        if let Some(rank) = host_rank(&l.hostname)
            && chosen_listener.is_none_or(|(best_r, _)| rank >= best_r)
        {
            chosen_listener = Some((rank, l));
        }
    }
    let (_, listener) = chosen_listener?;
    let query_vec: Vec<(String, String)> = url::form_urlencoded::parse(request.query.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();

    // Group entries by matching hostname in strictly decreasing host_rank order so
    // multi-tenant `claimed_tenants` semantics match `Index::route`.
    let mut host_groups: BTreeMap<std::cmp::Reverse<usize>, Vec<&Entry>> = BTreeMap::new();
    for entry in &listener.entries {
        if let Some(rank) = host_rank(&entry.hostname) {
            host_groups
                .entry(std::cmp::Reverse(rank))
                .or_default()
                .push(entry);
        }
    }

    let mut claimed_tenants: Option<std::collections::BTreeSet<String>> = None;
    for (_, group) in host_groups {
        let group_tenants: std::collections::BTreeSet<String> = group
            .iter()
            .filter_map(|e| e.route.tenant.as_ref().map(|t| t.name.clone()))
            .collect();
        if let Some(owners) = &claimed_tenants
            && !group_tenants.is_empty()
            && group_tenants.is_disjoint(owners)
        {
            continue;
        }
        type GwPriority = (u8, usize, usize, usize, usize);
        let mut best: Option<(GwPriority, usize, &Entry)> = None;
        for (idx, entry) in group.iter().enumerate() {
            if let Some(owners) = &claimed_tenants
                && entry
                    .route
                    .tenant
                    .as_ref()
                    .is_some_and(|t| !owners.contains(&t.name))
            {
                continue;
            }
            if !entry.route.matcher.matches(&request.path) {
                continue;
            }
            if entry.grpc {
                let is_grpc_ct = request.headers.get("content-type").is_some_and(|v| {
                    v.split([';', '+'])
                        .next()
                        .is_some_and(|t| t.trim().eq_ignore_ascii_case("application/grpc"))
                });
                if request.method != "POST" || !is_grpc_ct {
                    continue;
                }
                let Some((svc, meth)) = request
                    .path
                    .strip_prefix('/')
                    .and_then(|p| p.split_once('/'))
                    .filter(|(s, m)| !s.is_empty() && !m.is_empty() && !m.contains('/'))
                else {
                    continue;
                };
                let is_re = entry
                    .matcher
                    .method
                    .as_ref()
                    .and_then(|m| m.get("type"))
                    .and_then(|v| v.as_str())
                    == Some("RegularExpression");
                if let Some(m) = &entry.matcher.method {
                    if let Some(sv) = m.get("service").and_then(|v| v.as_str()) {
                        let ok = if is_re {
                            crate::regex_util::BoundedRegex::compile(sv, false)
                                .is_ok_and(|r| r.is_match(svc))
                        } else {
                            sv == svc
                        };
                        if !ok {
                            continue;
                        }
                    }
                    if let Some(mv) = m.get("method").and_then(|v| v.as_str()) {
                        let ok = if is_re {
                            crate::regex_util::BoundedRegex::compile(mv, false)
                                .is_ok_and(|r| r.is_match(meth))
                        } else {
                            mv == meth
                        };
                        if !ok {
                            continue;
                        }
                    }
                }
            } else if entry
                .matcher
                .method
                .as_ref()
                .and_then(|m| m.as_str())
                .is_some_and(|m| m != request.method)
            {
                continue;
            }
            // First-match-wins duplicate header dedup (case-insensitive).
            let mut seen_h = std::collections::BTreeSet::new();
            let mut hdr_ok = true;
            for h in &entry.matcher.headers {
                let lower = h.name.to_ascii_lowercase();
                if !seen_h.insert(lower.clone()) {
                    continue;
                }
                let Some(actual) = request.headers.get(&lower) else {
                    hdr_ok = false;
                    break;
                };
                let m = if h.type_ == "RegularExpression" {
                    crate::regex_util::BoundedRegex::compile(&h.value, false)
                        .is_ok_and(|r| r.is_match(actual))
                } else {
                    actual == h.value.as_str()
                };
                if !m {
                    hdr_ok = false;
                    break;
                }
            }
            if !hdr_ok {
                continue;
            }
            // First-match-wins duplicate query dedup.
            let mut seen_q = std::collections::BTreeSet::new();
            let mut q_ok = true;
            for q in &entry.matcher.query_params {
                if !seen_q.insert(q.name.as_str()) {
                    continue;
                }
                let Some((_, actual)) = query_vec.iter().find(|(k, _)| k == &q.name) else {
                    q_ok = false;
                    break;
                };
                let m = if q.type_ == "RegularExpression" {
                    crate::regex_util::BoundedRegex::compile(&q.value, false)
                        .is_ok_and(|r| r.is_match(actual))
                } else {
                    actual == &q.value
                };
                if !m {
                    q_ok = false;
                    break;
                }
            }
            if !q_ok {
                continue;
            }
            let (len, _) = entry.route.matcher.rank();
            let mut tier = entry.route.matcher.gateway_tier();
            let path_len = if entry.route.matcher.is_regex() {
                0
            } else {
                len
            };
            let meth_rank = if entry.grpc {
                let is_re = entry
                    .matcher
                    .method
                    .as_ref()
                    .and_then(|m| m.get("type"))
                    .and_then(|v| v.as_str())
                    == Some("RegularExpression");
                let c = entry.matcher.method.as_ref().map_or(0, |m| {
                    usize::from(m.get("service").is_some()) + usize::from(m.get("method").is_some())
                });
                if is_re && c > 0 {
                    tier = 1;
                }
                c
            } else {
                usize::from(entry.matcher.method.is_some())
            };
            let prio = (tier, path_len, meth_rank, seen_h.len(), seen_q.len());
            let better = match best {
                None => true,
                Some((bp, bidx, be)) => match prio.cmp(&bp) {
                    Ordering::Greater => true,
                    Ordering::Less => false,
                    Ordering::Equal => match be.order.cmp(&entry.order) {
                        Ordering::Greater => true,
                        Ordering::Less => false,
                        Ordering::Equal => idx > bidx,
                    },
                },
            };
            if better {
                best = Some((prio, idx, entry));
            }
        }
        if let Some((_, _, e)) = best {
            return Some(e.route.id.clone());
        }
        if claimed_tenants.is_none() && !group_tenants.is_empty() {
            claimed_tenants = Some(group_tenants);
        }
    }
    None
}

#[test]
fn prop_formal_gateway_index_matches_full_linear_oracle() {
    let addrs: [SocketAddr; 2] = [
        "127.0.0.1:18080".parse().unwrap(),
        "127.0.0.1:18443".parse().unwrap(),
    ];
    let host_patterns = [
        "api.sub.example.com",
        "*.sub.example.com",
        "*.example.com",
        "",
    ];
    let prefix_paths = [
        "/",
        "/api",
        "/api/",
        "/api/v1",
        "/api/v1/",
        "/api/v1/items",
        "/svc.A/Call1",
    ];
    let regex_pats = [
        r"^/api/v[0-9]+/items$",
        r"^/api/v1/.*$",
        r"^/items/[a-z]+$",
        r"^/orders/[0-9]+$",
        r"^/API/V1/.*$",
        r"^/svc\.A/.*$",
    ];
    let req_paths = [
        "/",
        "/api",
        "/api/",
        "/api/v1",
        "/api/v1/",
        "/api/v1/items",
        "/api/v1/items/deep/nested/path",
        "/api/v2/items",
        "/items/abc",
        "/orders/42",
        "/apix",
        "/svc.A/Call1",
        "/svc.A/Call2",
        "/svc.B/Call1",
    ];
    let req_hosts = [
        "api.sub.example.com",
        "API.SUB.EXAMPLE.COM.",
        "x.sub.example.com",
        "foo.example.com",
        "*.example.com",
        "other.invalid",
    ];
    let tenants = ["tenant-a", "tenant-b"];
    let hkeys = ["X-Env", "x-env", "x-tier"];
    let hvals = ["prod", "canary"];
    let qkeys = ["v", "mode", "k+1"];
    let qvals = ["1", "2", "a b", "a+b"];
    let svcs = ["svc.A", "svc.B"];
    let meths = ["Call1", "Call2"];

    forall(
        "formal_gateway_index_full_oracle",
        cases(256),
        |rng: &mut Rng| {
            let n_listeners = rng.range_usize(1, 3);
            let mut listeners = Vec::with_capacity(n_listeners);
            for li in 0..n_listeners {
                // Mix single-entry fast path, small buckets, and >16 buckets (triggering single_query/by_query/by_header).
                let n_entries = match rng.next_usize(4) {
                    0 => 1,
                    1 => rng.range_usize(4, 14),
                    _ => rng.range_usize(18, 34),
                };
                let mut entries = Vec::with_capacity(n_entries);
                for _ in 0..n_entries {
                    let grpc = rng.chance(1, 4);
                    let grpc_regex = grpc && rng.chance(1, 3);
                    let hostname = (*rng.pick(&host_patterns)).to_string();
                    let tenant = rng.chance(1, 3).then(|| (*rng.pick(&tenants)).to_string());
                    let (path_kind, path_or_re, http_method, grpc_svc, grpc_meth) = if grpc {
                        let s = rng.chance(3, 4).then(|| {
                            if grpc_regex {
                                r"^svc\.[AB]$".into()
                            } else {
                                (*rng.pick(&svcs)).to_string()
                            }
                        });
                        let m = rng.chance(1, 2).then(|| {
                            if grpc_regex {
                                r"^Call[12]$".into()
                            } else {
                                (*rng.pick(&meths)).to_string()
                            }
                        });
                        (1u8, "/".into(), None, s, m)
                    } else {
                        let pk = rng.range_u64(0, 5) as u8;
                        let p = if pk == 3 || pk == 4 {
                            (*rng.pick(&regex_pats)).to_string()
                        } else {
                            (*rng.pick(&prefix_paths)).to_string()
                        };
                        let m = rng
                            .chance(1, 3)
                            .then(|| (*rng.pick(&["GET", "POST"])).to_string());
                        (pk, p, m, None, None)
                    };
                    let n_h = rng.next_usize(3);
                    let headers = (0..n_h)
                        .map(|_| {
                            let is_re = rng.chance(1, 4);
                            let val = if is_re {
                                r"^(prod|canary)$".into()
                            } else {
                                (*rng.pick(&hvals)).to_string()
                            };
                            ((*rng.pick(&hkeys)).to_string(), val, is_re)
                        })
                        .collect();
                    let n_q = if grpc { 0 } else { rng.next_usize(3) };
                    let queries = (0..n_q)
                        .map(|_| {
                            let is_re = rng.chance(1, 4);
                            let val = if is_re {
                                r"^[12]$".into()
                            } else {
                                (*rng.pick(&qvals)).to_string()
                            };
                            ((*rng.pick(&qkeys)).to_string(), val, is_re)
                        })
                        .collect();
                    entries.push(FullGwEntrySpec {
                        grpc,
                        grpc_regex,
                        hostname,
                        tenant,
                        path_kind,
                        path_or_re,
                        http_method,
                        grpc_svc,
                        grpc_meth,
                        headers,
                        queries,
                        order_ts: rng.next_usize(6),
                    });
                }
                listeners.push(FullGwListenerSpec {
                    port_idx: (li % 2) as u8,
                    hostname: (*rng.pick(&host_patterns)).to_string(),
                    entries,
                });
            }
            let requests = (0..16)
                .map(|_| {
                    let is_grpc = rng.chance(1, 3);
                    let mut hdrs = Vec::new();
                    if is_grpc {
                        hdrs.push((
                            "content-type".into(),
                            (*rng.pick(&[
                                "application/grpc",
                                "Application/GRPC+proto; charset=utf-8",
                            ]))
                            .to_string(),
                        ));
                    }
                    if rng.bool() {
                        hdrs.push(("x-env".into(), (*rng.pick(&hvals)).to_string()));
                    }
                    if rng.chance(1, 2) {
                        hdrs.push(("x-tier".into(), (*rng.pick(&hvals)).to_string()));
                    }
                    let query = match rng.next_usize(7) {
                        0 => String::new(),
                        1 => format!("v={}", rng.pick(&["1", "2", "a+b", "a%2Bb", "a%20b"])),
                        2 => "v=1&v=2&mode=2".into(),
                        3 => "v=2&v=1&k%2B1=a+b".into(),
                        4 => "%76=a%20b&&mode=1".into(),
                        5 => "=emptykey&v=1".into(),
                        _ => format!("mode={}&v={}", rng.pick(&["1", "2"]), rng.pick(&["1", "2"])),
                    };
                    FullGwReqSpec {
                        port_idx: rng.next_usize(2) as u8,
                        host: (*rng.pick(&req_hosts)).to_string(),
                        path: (*rng.pick(&req_paths)).to_string(),
                        method: if is_grpc {
                            "POST".into()
                        } else {
                            (*rng.pick(&["GET", "POST"])).to_string()
                        },
                        headers: hdrs,
                        query,
                    }
                })
                .collect();
            FullGwCase {
                listeners,
                requests,
            }
        },
        |case| {
            let tenant_store = crate::tenancy::Tenants::default();
            let listeners: Vec<ListenerRoutes> = case
                .listeners
                .iter()
                .enumerate()
                .map(|(li, lspec)| {
                    let entries: Vec<Entry> = lspec
                        .entries
                        .iter()
                        .enumerate()
                        .map(|(ei, espec)| {
                            let matcher = match espec.path_kind {
                                0 => PathMatch::Exact(espec.path_or_re.clone()),
                                1 => PathMatch::GatewayPrefix(espec.path_or_re.clone()),
                                2 => PathMatch::IngressPrefix(espec.path_or_re.clone()),
                                3 => PathMatch::GatewayRegex(
                                    crate::regex_util::BoundedRegex::compile(
                                        &espec.path_or_re,
                                        false,
                                    )
                                    .unwrap(),
                                ),
                                4 => PathMatch::GatewayRegex(
                                    crate::regex_util::BoundedRegex::compile(
                                        &espec.path_or_re,
                                        true,
                                    )
                                    .unwrap(),
                                ),
                                _ => PathMatch::IngressDefault,
                            };
                            let id = format!("l{li}-e{ei}");
                            let mut route = Route::for_test(&id, matcher);
                            route.action = Action::Return {
                                status: 200,
                                text: id.clone(),
                            };
                            if let Some(t) = &espec.tenant {
                                route.tenant =
                                    Some(tenant_store.tenant(t, &crate::tenancy::Quota::default()));
                            }
                            let method = if espec.grpc {
                                let mut obj = serde_json::Map::new();
                                if espec.grpc_regex {
                                    obj.insert("type".into(), json!("RegularExpression"));
                                }
                                if let Some(s) = &espec.grpc_svc {
                                    obj.insert("service".into(), json!(s));
                                }
                                if let Some(m) = &espec.grpc_meth {
                                    obj.insert("method".into(), json!(m));
                                }
                                Some(serde_json::Value::Object(obj))
                            } else {
                                espec.http_method.as_ref().map(|m| json!(m))
                            };
                            Entry {
                                hostname: espec.hostname.clone(),
                                matcher: RouteMatch {
                                    path: None,
                                    headers: espec
                                        .headers
                                        .iter()
                                        .map(|(n, v, re)| NamedMatch {
                                            type_: if *re { "RegularExpression" } else { "Exact" }
                                                .into(),
                                            name: n.clone(),
                                            value: v.clone(),
                                        })
                                        .collect(),
                                    query_params: espec
                                        .queries
                                        .iter()
                                        .map(|(n, v, re)| NamedMatch {
                                            type_: if *re { "RegularExpression" } else { "Exact" }
                                                .into(),
                                            name: n.clone(),
                                            value: v.clone(),
                                        })
                                        .collect(),
                                    method,
                                },
                                grpc: espec.grpc,
                                order: (
                                    format!("0:{:020}.000000000", espec.order_ts),
                                    "default".into(),
                                    format!("r{ei:03}"),
                                    ei,
                                    0,
                                ),
                                route_id: id,
                                route: Arc::new(route),
                            }
                        })
                        .collect();
                    ListenerRoutes {
                        address: addrs[usize::from(lspec.port_idx)],
                        hostname: lspec.hostname.clone(),
                        entries,
                    }
                })
                .collect();

            let mut routing = Routing::default();
            routing.listeners = listeners.clone();
            routing.reindex();

            for req_spec in &case.requests {
                let addr = addrs[usize::from(req_spec.port_idx)];
                let map: BTreeMap<String, String> = req_spec.headers.iter().cloned().collect();
                let req = RequestData {
                    method: req_spec.method.clone(),
                    host: req_spec.host.clone(),
                    path: req_spec.path.clone(),
                    query: req_spec.query.clone(),
                    headers: map.into(),
                    ..Default::default()
                };
                let got = routing.route(addr, &req).map(|r| r.id.clone());
                let want = full_linear_gateway_oracle(&listeners, addr, &req);
                if got != want {
                    return Err(format!(
                        "ListenerIndex diverged from full linear oracle on addr={addr} host={:?} method={:?} path={:?} q={:?}: got={got:?} want={want:?}",
                        req.host, req.method, req.path, req.query
                    ));
                }
            }
            Ok(())
        },
    );

    // Permanent regression for synthetic gRPC invalid-regex fail-closed & gRPC-regex tier invariant.
    let addr = addrs[0];
    let bad_grpc = Entry {
        hostname: "grpc.test".into(),
        matcher: RouteMatch {
            method: Some(json!({"type": "RegularExpression", "service": "[invalid"})),
            ..Default::default()
        },
        grpc: true,
        order: ("0".into(), "ns".into(), "bad".into(), 0, 0),
        route_id: "bad-grpc".into(),
        route: dummy_route("bad-grpc", PathMatch::GatewayPrefix("/".into())),
    };
    let mut routing = Routing::default();
    routing.listeners = vec![ListenerRoutes {
        address: addr,
        hostname: "grpc.test".into(),
        entries: vec![bad_grpc],
    }];
    routing.reindex();
    let grpc_req = RequestData {
        method: "POST".into(),
        host: "grpc.test".into(),
        path: "/svc.A/Call1".into(),
        headers: BTreeMap::from([("content-type".into(), "application/grpc".into())]).into(),
        ..Default::default()
    };
    assert!(
        routing.route(addr, &grpc_req).is_none(),
        "invalid gRPC regex must fail closed (ValueMatch::Never), never match all services"
    );
}

#[derive(Clone, Debug)]
struct RewriteFormalCase {
    template_idx: usize,
    flag_idx: u8,
    capture_a: String,
    capture_b: String,
    orig_query: String,
}

impl Shrink for RewriteFormalCase {
    fn shrink(&self) -> Vec<Self> {
        let mut out = Vec::new();
        for a in self.capture_a.shrink().into_iter().take(4) {
            out.push(Self {
                capture_a: a,
                ..self.clone()
            });
        }
        for b in self.capture_b.shrink().into_iter().take(4) {
            out.push(Self {
                capture_b: b,
                ..self.clone()
            });
        }
        for q in self.orig_query.shrink().into_iter().take(4) {
            out.push(Self {
                orig_query: q,
                ..self.clone()
            });
        }
        out
    }
}

#[test]
fn prop_formal_apply_rewrites_and_external_redirect_invariants() {
    use crate::model::{RewriteFlag, RewriteOutcome, RewriteRule, apply_rewrites};
    use crate::regex_util::BoundedRegex;

    let templates = [
        ("https://cdn.example.com/$1", false, false),
        ("https://cdn.example.com/$1?", true, true),
        ("https://cdn.example.com/go?$1", true, false),
        ("https://cdn.example.com/go?a=$1&b=$2?", true, true),
        ("$1/$2", false, false),
        ("$1?$2", true, false),
        ("/internal/$1/$2", false, false),
        ("/internal/$1?$2", true, false),
        ("/internal/$1?", true, true),
    ];
    let flags = [
        RewriteFlag::Last,
        RewriteFlag::Break,
        RewriteFlag::Redirect,
        RewriteFlag::Permanent,
    ];
    let cap_pool = [
        "",
        "hello",
        "a?b=1",
        "x#frag",
        "user@evil.com",
        "http://dyn.example.com",
        "https://dyn.example.com/p",
        "HTTP://UPPER.TEST",
        "bad\r\nInject: 1",
        "nul\0byte",
        "a b%20c",
    ];
    let query_pool = ["", "keep=1", "a=1&b=2", "bad\r\nX: 1"];

    forall(
        "formal_apply_rewrites_external_redirect",
        cases(512),
        |rng: &mut Rng| RewriteFormalCase {
            template_idx: rng.next_usize(templates.len()),
            flag_idx: rng.next_usize(flags.len()) as u8,
            capture_a: (*rng.pick(&cap_pool)).to_string(),
            capture_b: (*rng.pick(&cap_pool)).to_string(),
            orig_query: (*rng.pick(&query_pool)).to_string(),
        },
        |case| {
            let (tmpl, has_q, drops_orig) = templates[case.template_idx];
            let flag = flags[usize::from(case.flag_idx)];
            let rule = RewriteRule {
                regex: BoundedRegex::compile(r"(?s)^/p/([^|]*)\|(.*)$", false).unwrap(),
                replacement: tmpl.into(),
                flag,
            };
            let path = format!("/p/{}|{}", case.capture_a, case.capture_b);
            let res = apply_rewrites(std::slice::from_ref(&rule), &path, &case.orig_query);
            match res {
                Err(_) => Ok(()),
                Ok(RewriteOutcome::None) => Err("regex was constructed to always match".into()),
                Ok(RewriteOutcome::Redirect { status, location }) => {
                    let want_status = if flag == RewriteFlag::Permanent {
                        301
                    } else {
                        302
                    };
                    if status != want_status {
                        return Err(format!("status {status} != {want_status}"));
                    }
                    if location.contains(['\r', '\n', '\0']) {
                        return Err(format!("CRLF/NUL leaked into redirect: {location:?}"));
                    }
                    if location.len() > crate::regex_util::MAX_REWRITE_OUTPUT {
                        return Err(format!("redirect exceeded 8 KiB: {}", location.len()));
                    }
                    // No dangling trailing `?` or `?&` or `&&` on query composition.
                    if location.ends_with('?') || location.contains("?&") {
                        return Err(format!(
                            "malformed query separator in redirect: {location:?}"
                        ));
                    }
                    // Dropping original query with trailing `?` must never append `orig_query`.
                    if drops_orig
                        && !case.orig_query.is_empty()
                        && location.ends_with(&case.orig_query)
                    {
                        return Err(format!(
                            "trailing `?` failed to drop orig_query {:?}: {location:?}",
                            case.orig_query
                        ));
                    }
                    // Preserving original query on empty capture when not dropping must keep `orig_query`.
                    if !drops_orig
                        && !case.orig_query.is_empty()
                        && !location.ends_with(&case.orig_query)
                    {
                        return Err(format!(
                            "orig_query {:?} lost in redirect {location:?} (tmpl={tmpl})",
                            case.orig_query
                        ));
                    }
                    // Unescaped `?` or `#` inside a path capture must never split authority/query.
                    if !has_q && case.orig_query.is_empty() && location.contains('?') {
                        return Err(format!(
                            "capture injected raw `?` into external redirect: {location:?}"
                        ));
                    }
                    Ok(())
                }
                Ok(RewriteOutcome::Continue {
                    path: new_path,
                    query: new_query,
                    last,
                }) => {
                    if last != (flag == RewriteFlag::Last) {
                        return Err("last flag mismatch".into());
                    }
                    if !new_path.starts_with('/')
                        || new_path.contains(['\r', '\n', '\0', '\\'])
                        || new_path.split('/').any(|s| s == "." || s == "..")
                    {
                        return Err(format!("unnormalized or unsafe path: {new_path:?}"));
                    }
                    if drops_orig
                        && new_query.as_deref() == Some(case.orig_query.as_str())
                        && !case.orig_query.is_empty()
                    {
                        return Err(format!(
                            "trailing `?` failed to drop orig_query in Continue: {new_query:?}"
                        ));
                    }
                    Ok(())
                }
            }
        },
    );
}

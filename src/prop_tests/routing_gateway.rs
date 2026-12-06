//! Differential property tests for NGINX/Ingress routing index and Gateway API
//! HTTP+gRPC routing index (B16-B21, P5, CE-3).

use super::{Rng, Shrink, cases, forall};
use crate::{
    gateway::{
        routes::{Entry, ListenerRoutes, Policy, Routing},
        spec::{Match as RouteMatch, NamedMatch, PathModifier as PathRewrite},
    },
    model::{Action, PathMatch, Route, Settings, VirtualHost},
    routing::Index,
    script::RequestData,
};
use serde_json::json;
use std::{cmp::Ordering, collections::BTreeMap, net::SocketAddr, sync::Arc};

fn dummy_route(id: &str, matcher: PathMatch) -> Arc<Route> {
    Arc::new(Route {
        id: id.into(),
        matcher,
        action: Action::Return {
            status: 200,
            text: id.into(),
        },
        settings: Settings::default(),
        script: None,
        allowed_backends: BTreeMap::new(),
        tenant: None,
        rollout: None,
        metrics: Default::default(),
    })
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
        let mut best: Option<(usize, bool, usize)> = None;
        let mut fallback = None;
        for (ridx, route) in vh.routes.iter().enumerate() {
            match &route.matcher {
                PathMatch::Exact(_) => {}
                PathMatch::NginxPrefix(p) | PathMatch::NginxPrefixPriority(p) => {
                    if path.starts_with(p.as_str()) {
                        let key = (p.len(), true);
                        if best.is_none_or(|(len, nginx, _)| (len, nginx) < key) {
                            best = Some((p.len(), true, ridx));
                        }
                    }
                }
                PathMatch::IngressPrefix(p) => {
                    let norm = p.trim_end_matches('/');
                    let matched = norm.is_empty()
                        || path == norm
                        || path
                            .strip_prefix(norm)
                            .is_some_and(|rest| rest.starts_with('/'));
                    if matched {
                        let key = (norm.len(), false);
                        if best.is_none_or(|(len, nginx, _)| (len, nginx) < key) {
                            best = Some((norm.len(), false, ridx));
                        }
                    }
                }
                PathMatch::NginxRegex(_) | PathMatch::GatewayRegex(_) => {}
                PathMatch::IngressDefault => {
                    fallback.get_or_insert(ridx);
                }
            }
        }
        best.map(|(_, _, r)| (vi, r))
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

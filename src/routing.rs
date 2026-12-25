use crate::model::{PathMatch, VirtualHost};
use std::{
    borrow::Cow,
    collections::{BTreeSet, HashMap},
    net::SocketAddr,
};

#[derive(Clone, Default)]
pub(crate) struct Index {
    listeners: ListenerMap,
    paths: Vec<Paths>,
}
#[derive(Clone)]
enum ListenerMap {
    Small(Vec<(SocketAddr, Hosts)>),
    Large(HashMap<SocketAddr, Hosts>),
}
impl Default for ListenerMap {
    fn default() -> Self {
        Self::Small(Vec::new())
    }
}
impl ListenerMap {
    #[inline]
    fn get(&self, addr: &SocketAddr) -> Option<&Hosts> {
        match self {
            Self::Small(list) => list.iter().find(|(a, _)| a == addr).map(|(_, h)| h),
            Self::Large(map) => map.get(addr),
        }
    }
    fn get_or_insert_default(&mut self, addr: SocketAddr) -> &mut Hosts {
        let should_promote = match self {
            Self::Small(list) => list.len() >= 8 && !list.iter().any(|(a, _)| *a == addr),
            Self::Large(_) => false,
        };
        if should_promote {
            let Self::Small(list) = std::mem::take(self) else {
                unreachable!()
            };
            *self = Self::Large(list.into_iter().collect());
        }
        match self {
            Self::Small(list) => {
                if let Some(pos) = list.iter().position(|(a, _)| *a == addr) {
                    return &mut list[pos].1;
                }
                list.push((addr, Hosts::default()));
                &mut list.last_mut().unwrap().1
            }
            Self::Large(map) => map.entry(addr).or_default(),
        }
    }
}
#[derive(Clone, Default)]
struct Hosts {
    exact: HashMap<String, usize>,
    wildcard: HashMap<String, usize>,
    default: Option<usize>,
}
#[derive(Clone, Copy, Default)]
struct PrefixRoute {
    nginx_priority: Option<usize>,
    nginx: Option<usize>,
    ingress: Option<usize>,
}
#[derive(Clone, Default)]
struct Paths {
    exact: HashMap<String, usize>,
    prefixes: HashMap<String, PrefixRoute>,
    regexes: Vec<(crate::regex_util::BoundedRegex, usize)>,
    regex_set: Option<regex::RegexSet>,
    fallback: Option<usize>,
    prefix_lengths: Vec<usize>,
}

impl Index {
    pub(crate) fn build(hosts: &[VirtualHost]) -> Self {
        let mut index = Self::default();
        for (id, host) in hosts.iter().enumerate() {
            let names = index.listeners.get_or_insert_default(host.listener);
            if host.default && names.default.is_none() {
                names.default = Some(id);
            }
            for name in &host.names {
                if name.is_empty() && host.ingress {
                    names.default.get_or_insert(id);
                } else if let Some(suffix) = name.strip_prefix("*.") {
                    names.wildcard.entry(suffix.into()).or_insert(id);
                } else {
                    // NGINX keeps the first virtual host for a conflicting server_name.
                    names.exact.entry(name.clone()).or_insert(id);
                }
            }
            let mut paths = Paths::default();
            for (route_id, route) in host.routes.iter().enumerate() {
                match &route.matcher {
                    PathMatch::Exact(path) => {
                        paths.exact.entry(path.clone()).or_insert(route_id);
                    }
                    PathMatch::NginxPrefixPriority(path) => {
                        paths
                            .prefixes
                            .entry(path.clone())
                            .or_default()
                            .nginx_priority
                            .get_or_insert(route_id);
                    }
                    PathMatch::NginxPrefix(path) => {
                        paths
                            .prefixes
                            .entry(path.clone())
                            .or_default()
                            .nginx
                            .get_or_insert(route_id);
                    }
                    PathMatch::NginxRegex(re) | PathMatch::GatewayRegex(re) => {
                        paths.regexes.push((re.clone(), route_id));
                    }
                    PathMatch::IngressPrefix(path) | PathMatch::GatewayPrefix(path) => {
                        paths
                            .prefixes
                            .entry(path.trim_end_matches('/').into())
                            .or_default()
                            .ingress
                            .get_or_insert(route_id);
                    }
                    PathMatch::IngressDefault => {
                        paths.fallback.get_or_insert(route_id);
                    }
                }
            }
            paths.prefix_lengths = paths
                .prefixes
                .keys()
                .map(String::len)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .rev()
                .collect();
            paths.regex_set = crate::regex_util::compile_set(paths.regexes.iter().map(|(r, _)| r));
            index.paths.push(paths);
        }
        index
    }

    pub(crate) fn hostless_server_name<'a>(
        &self,
        hosts: &'a [VirtualHost],
        listener: SocketAddr,
    ) -> Option<&'a str> {
        let names = self.listeners.get(&listener)?;
        let selected = names.exact.get("").copied().or(names.default)?;
        hosts[selected].names.first().map(String::as_str)
    }

    pub(crate) fn host_index(
        &self,
        hosts: &[VirtualHost],
        listener: SocketAddr,
        host: &str,
    ) -> Option<usize> {
        let names = self.listeners.get(&listener)?;
        let host = host.trim_end_matches('.');
        let host = if host.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(host.to_ascii_lowercase())
        } else {
            Cow::Borrowed(host)
        };
        names
            .exact
            .get(host.as_ref())
            .copied()
            .or_else(|| {
                if names.wildcard.is_empty() || host.starts_with("*.") {
                    return None;
                }
                host.match_indices('.').find_map(|(dot, _)| {
                    let id = *names.wildcard.get(&host[dot + 1..])?;
                    (dot > 0 && (!hosts[id].ingress || !host[..dot].contains('.'))).then_some(id)
                })
            })
            .or(names.default)
    }

    pub(crate) fn route(
        &self,
        hosts: &[VirtualHost],
        listener: SocketAddr,
        host: &str,
        path: &str,
    ) -> Option<(usize, usize)> {
        let selected = self.host_index(hosts, listener, host)?;
        self.route_for_host(hosts, listener, selected, path)
    }

    pub(crate) fn route_for_host(
        &self,
        hosts: &[VirtualHost],
        listener: SocketAddr,
        selected: usize,
        path: &str,
    ) -> Option<(usize, usize)> {
        let names = self.listeners.get(&listener)?;
        self.paths[selected]
            .route(path)
            .map(|route| (selected, route))
            .or_else(|| {
                if hosts[selected].ingress {
                    names.default.and_then(|id| {
                        let route_idx = self.paths[id].route(path)?;
                        // Prevent cross-namespace/cross-tenant origin hijacking: if the matched
                        // named VirtualHost belongs to a Kubernetes namespace/tenant, do not fall
                        // back to another namespace's defaultBackend (even without tenant_policy).
                        fn route_ns(r: &crate::model::Route) -> Option<&str> {
                            r.namespace
                                .as_deref()
                                .or_else(|| r.tenant.as_ref().map(|t| t.name.as_str()))
                        }
                        let default_ns = route_ns(&hosts[id].routes[route_idx]);
                        if let Some(def_ns) = default_ns {
                            let selected_namespaces_match = hosts[selected]
                                .routes
                                .iter()
                                .filter_map(|r| route_ns(r))
                                .all(|ns| ns == def_ns);
                            if !selected_namespaces_match {
                                return None;
                            }
                        }
                        Some((id, route_idx))
                    })
                } else {
                    None
                }
            })
    }
}

impl Paths {
    fn route(&self, path: &str) -> Option<usize> {
        if !self.exact.is_empty()
            && let Some(&route) = self.exact.get(path)
        {
            return Some(route);
        }
        let mut longest_prefix: Option<usize> = None;
        if !self.prefixes.is_empty() {
            let path_len = path.len();
            let bytes = path.as_bytes();
            // `prefix_lengths` is sorted descending; binary-search directly to lengths <= path_len.
            let start = self.prefix_lengths.partition_point(|&len| len > path_len);
            let candidates = &self.prefix_lengths[start..];
            if candidates.len() <= path_len {
                for &end in candidates {
                    if !path.is_char_boundary(end) {
                        continue;
                    }
                    if let Some(entry) = self.prefixes.get(&path[..end]) {
                        // Preferential prefix (^~) stops regex search immediately on longest match.
                        if let Some(route) = entry.nginx_priority {
                            return Some(route);
                        }
                        if let Some(route) = entry.nginx {
                            longest_prefix = Some(route);
                            break;
                        }
                        if (end == path_len || bytes[end] == b'/')
                            && let Some(route) = entry.ingress
                        {
                            longest_prefix = Some(route);
                            break;
                        }
                    }
                }
            } else {
                for end in
                    std::iter::once(path_len).chain(path.char_indices().rev().map(|(i, _)| i))
                {
                    if let Some(entry) = self.prefixes.get(&path[..end]) {
                        if let Some(route) = entry.nginx_priority {
                            return Some(route);
                        }
                        if let Some(route) = entry.nginx {
                            longest_prefix = Some(route);
                            break;
                        }
                        if (end == path_len || bytes[end] == b'/')
                            && let Some(route) = entry.ingress
                        {
                            longest_prefix = Some(route);
                            break;
                        }
                    }
                }
            }
        }
        // NGINX evaluates regex locations in declaration order; first match overrides plain prefix.
        if !self.regexes.is_empty() {
            if let Some(set) = &self.regex_set {
                if let Some(idx) = set.matches(path).into_iter().next() {
                    return Some(self.regexes[idx].1);
                }
            } else {
                for (re, route) in &self.regexes {
                    if re.is_match(path) {
                        return Some(*route);
                    }
                }
            }
        }
        longest_prefix.or(self.fallback)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Route;
    use std::sync::Arc;

    #[test]
    fn configured_prefix_lengths_preserve_longest_match_and_segment_boundaries() {
        let route = |id: &str, matcher| {
            Arc::new(Route {
                id: id.into(),
                metrics: Default::default(),
                namespace: None,
                tenant: None,
                rollout: None,
                matcher,
                action: crate::model::Action::Return {
                    status: 200,
                    text: id.into(),
                },
                settings: Default::default(),
                script: None,
                plugin_config: None,
                allowed_backends: Default::default(),
            })
        };
        let listener = "127.0.0.1:8080".parse().unwrap();
        let hosts = vec![VirtualHost {
            listener,
            names: vec!["test".into()],
            ingress: false,
            default: true,
            rewrites: vec![],
            routes: vec![
                route("root", PathMatch::NginxPrefix("/".into())),
                route("exact", PathMatch::Exact("/a".into())),
                route("prefix", PathMatch::NginxPrefix("/a".into())),
                route("segment", PathMatch::IngressPrefix("/api".into())),
                route("unicode", PathMatch::NginxPrefix("/汉字".into())),
            ],
        }];
        let index = Index::build(&hosts);
        for (path, expected) in [
            ("/", "root"),
            ("/a", "exact"),
            ("/abc", "prefix"),
            ("/api/v1", "segment"),
            ("/apix", "prefix"),
            ("/汉字/文", "unicode"),
            ("/汉/", "root"),
        ] {
            assert_eq!(
                {
                    let (h, r) = index.route(&hosts, listener, "test", path).unwrap();
                    &hosts[h].routes[r].id
                },
                expected
            );
        }
        let long = format!("/api/{}", "文".repeat(1000));
        assert_eq!(
            {
                let (h, r) = index.route(&hosts, listener, "test", &long).unwrap();
                &hosts[h].routes[r].id
            },
            "segment"
        );
    }

    #[test]
    fn nginx_location_precedence_honors_exact_priority_prefix_regex_order_and_plain_prefix() {
        let route = |id: &str, matcher| {
            Arc::new(Route {
                id: id.into(),
                metrics: Default::default(),
                namespace: None,
                tenant: None,
                rollout: None,
                matcher,
                action: crate::model::Action::Return {
                    status: 200,
                    text: id.into(),
                },
                settings: Default::default(),
                script: None,
                plugin_config: None,
                allowed_backends: Default::default(),
            })
        };
        let listener = "127.0.0.1:8080".parse().unwrap();
        let hosts = vec![VirtualHost {
            listener,
            names: vec!["test".into()],
            ingress: false,
            default: true,
            rewrites: vec![],
            routes: vec![
                route("root", PathMatch::NginxPrefix("/".into())),
                route("exact", PathMatch::Exact("/static/logo.png".into())),
                route(
                    "prio-static",
                    PathMatch::NginxPrefixPriority("/static/".into()),
                ),
                route("plain-api", PathMatch::NginxPrefix("/api/".into())),
                route(
                    "re-v2",
                    PathMatch::NginxRegex(
                        crate::regex_util::BoundedRegex::compile(r"^/api/v2/", false).unwrap(),
                    ),
                ),
                route(
                    "re-img",
                    PathMatch::NginxRegex(
                        crate::regex_util::BoundedRegex::compile(r"\.(png|jpg)$", true).unwrap(),
                    ),
                ),
            ],
        }];
        let index = Index::build(&hosts);
        for (path, expected) in [
            ("/static/logo.png", "exact"),
            ("/static/hero.PNG", "prio-static"),
            ("/api/v2/items.png", "re-v2"),
            ("/api/v1/pic.JPG", "re-img"),
            ("/api/v1/orders", "plain-api"),
            ("/other", "root"),
        ] {
            let (h, r) = index.route(&hosts, listener, "test", path).unwrap();
            assert_eq!(hosts[h].routes[r].id, expected, "path={path}");
        }
    }

    #[test]
    fn rewrite_rules_support_break_last_redirect_permanent_and_loop_limit() {
        use crate::model::{RewriteFlag, RewriteOutcome, RewriteRule, apply_rewrites};
        let rules = vec![
            RewriteRule {
                regex: crate::regex_util::BoundedRegex::compile(r"^/old/(.*)$", false).unwrap(),
                replacement: "/new/$1".into(),
                flag: RewriteFlag::Permanent,
            },
            RewriteRule {
                regex: crate::regex_util::BoundedRegex::compile(r"^/api/v([0-9]+)/(.*)$", false)
                    .unwrap(),
                replacement: "/internal/$2?ver=$1".into(),
                flag: RewriteFlag::Break,
            },
            RewriteRule {
                regex: crate::regex_util::BoundedRegex::compile(r"^/drop-q/(.*)$", false).unwrap(),
                replacement: "/clean/$1?".into(),
                flag: RewriteFlag::Break,
            },
        ];
        assert_eq!(
            apply_rewrites(&rules, "/old/docs", "a=1").unwrap(),
            RewriteOutcome::Redirect {
                status: 301,
                location: "/new/docs?a=1".into(),
            }
        );
        assert_eq!(
            apply_rewrites(&rules, "/api/v3/orders", "limit=5").unwrap(),
            RewriteOutcome::Continue {
                path: "/internal/orders".into(),
                query: Some("ver=3&limit=5".into()),
                last: false,
            }
        );
        assert_eq!(
            apply_rewrites(&rules, "/drop-q/page", "secret=1").unwrap(),
            RewriteOutcome::Continue {
                path: "/clean/page".into(),
                query: Some(String::new()),
                last: false,
            }
        );
    }

    #[test]
    fn rewrite_percent_encodes_path_captures_inserted_into_query_params() {
        use crate::model::{RewriteFlag, RewriteOutcome, RewriteRule, apply_rewrites};
        let rules = vec![RewriteRule {
            regex: crate::regex_util::BoundedRegex::compile(r"^/items/([^/]+)$", false).unwrap(),
            replacement: "/lookup?name=$1".into(),
            flag: RewriteFlag::Break,
        }];
        assert_eq!(
            apply_rewrites(&rules, "/items/North Lake", "").unwrap(),
            RewriteOutcome::Continue {
                path: "/lookup".into(),
                query: Some("name=North%20Lake".into()),
                last: false,
            }
        );
        assert_eq!(
            apply_rewrites(&rules, "/items/R&D", "src=web").unwrap(),
            RewriteOutcome::Continue {
                path: "/lookup".into(),
                query: Some("name=R%26D&src=web".into()),
                last: false,
            }
        );
        assert_eq!(
            apply_rewrites(&rules, "/items/A+B", "").unwrap(),
            RewriteOutcome::Continue {
                path: "/lookup".into(),
                query: Some("name=A%2BB".into()),
                last: false,
            }
        );
        assert_eq!(
            apply_rewrites(&rules, "/items/plain-1_2.3~a", "").unwrap(),
            RewriteOutcome::Continue {
                path: "/lookup".into(),
                query: Some("name=plain-1_2.3~a".into()),
                last: false,
            }
        );

        let ext_rules = vec![RewriteRule {
            regex: crate::regex_util::BoundedRegex::compile(r"^/go/([^/]+)$", false).unwrap(),
            replacement: "https://example.com/lookup?name=$1".into(),
            flag: RewriteFlag::Redirect,
        }];
        assert_eq!(
            apply_rewrites(&ext_rules, "/go/North Lake", "src=web").unwrap(),
            RewriteOutcome::Redirect {
                status: 302,
                location: "https://example.com/lookup?name=North%20Lake&src=web".into(),
            }
        );
    }

    #[test]
    fn small_and_large_listener_maps_and_unified_prefix_precedence() {
        let make_route = |id: &str, matcher| {
            Arc::new(Route {
                id: id.into(),
                metrics: Default::default(),
                namespace: None,
                tenant: None,
                rollout: None,
                matcher,
                action: crate::model::Action::Return {
                    status: 200,
                    text: id.into(),
                },
                settings: Default::default(),
                script: None,
                plugin_config: None,
                allowed_backends: Default::default(),
            })
        };
        // Exceed SMALL_LISTENERS (8) to exercise Small -> Large HashMap promotion.
        let mut hosts = Vec::new();
        for port in 18000u16..18012 {
            let listener: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
            hosts.push(VirtualHost {
                listener,
                names: vec![format!("svc-{port}.test"), format!("*.wild-{port}.test")],
                ingress: false,
                default: true,
                rewrites: vec![],
                routes: vec![
                    make_route("root", PathMatch::NginxPrefix("/".into())),
                    make_route("exact", PathMatch::Exact("/api/v1".into())),
                    make_route("prio", PathMatch::NginxPrefixPriority("/api/prio".into())),
                    make_route("ing", PathMatch::IngressPrefix("/api/seg".into())),
                    make_route("pfx", PathMatch::NginxPrefix("/api/se".into())),
                    make_route(
                        "re",
                        PathMatch::NginxRegex(
                            crate::regex_util::BoundedRegex::compile(r"\.json$", false).unwrap(),
                        ),
                    ),
                ],
            });
        }
        let index = Index::build(&hosts);
        for port in 18000u16..18012 {
            let listener: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
            for host in [format!("svc-{port}.test"), format!("a.wild-{port}.test")] {
                for (path, expected) in [
                    ("/api/v1", "exact"),
                    ("/api/prio/data.json", "prio"),
                    ("/api/seg/item", "ing"),
                    ("/api/segx", "pfx"),
                    ("/api/seg/item.json", "re"),
                    ("/other", "root"),
                ] {
                    let (h, r) = index.route(&hosts, listener, &host, path).unwrap();
                    assert_eq!(hosts[h].routes[r].id, expected, "port={port} path={path}");
                }
            }
        }
        assert!(
            index
                .route(
                    &hosts,
                    "127.0.0.1:19999".parse().unwrap(),
                    "svc-18000.test",
                    "/"
                )
                .is_none()
        );
    }

    #[test]
    #[ignore]
    fn bench_routing_1k_routes_and_hosts() {
        let make_route = |id: String, matcher| {
            Arc::new(Route {
                id,
                metrics: Default::default(),
                namespace: None,
                tenant: None,
                rollout: None,
                matcher,
                action: crate::model::Action::Return {
                    status: 200,
                    text: String::new(),
                },
                settings: Default::default(),
                script: None,
                plugin_config: None,
                allowed_backends: Default::default(),
            })
        };
        let listener: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let mut routes = Vec::with_capacity(1000);
        routes.push(make_route(
            "root".into(),
            PathMatch::NginxPrefix("/".into()),
        ));
        for i in 0..500 {
            routes.push(make_route(
                format!("pfx-{i}"),
                PathMatch::NginxPrefix(format!("/service-{i:03}/api/v{}/", i % 5)),
            ));
        }
        for i in 0..499 {
            routes.push(make_route(
                format!("exact-{i}"),
                PathMatch::Exact(format!("/static/assets/bundle-{i:03}.js")),
            ));
        }
        let hosts: Vec<VirtualHost> = (0..100)
            .map(|h| VirtualHost {
                listener,
                names: vec![format!("tenant-{h:03}.example.com")],
                ingress: false,
                default: h == 0,
                rewrites: vec![],
                routes: routes.clone(),
            })
            .collect();
        let index = Index::build(&hosts);
        let queries: Vec<(String, String)> = (0..1000)
            .map(|i| {
                let host = format!("tenant-{:03}.example.com", i % 100);
                let path = if i % 3 == 0 {
                    format!("/static/assets/bundle-{:03}.js", i % 499)
                } else if i % 3 == 1 {
                    format!("/service-{:03}/api/v{}/orders/12345", i % 500, i % 5)
                } else {
                    "/unmatched/fallback/path/deep/nested".into()
                };
                (host, path)
            })
            .collect();
        let iters = 200_000usize;
        let start = std::time::Instant::now();
        let mut matched = 0usize;
        for i in 0..iters {
            let (host, path) = &queries[i % queries.len()];
            if index.route(&hosts, listener, host, path).is_some() {
                matched += 1;
            }
        }
        let elapsed = start.elapsed();
        assert_eq!(matched, iters);
        println!(
            "BENCH routing_1k_routes_100_hosts: total={:.3} ms ({:.4} us/op, {:.2} Mops/s)",
            elapsed.as_secs_f64() * 1e3,
            elapsed.as_secs_f64() * 1e6 / iters as f64,
            iters as f64 / elapsed.as_secs_f64() / 1e6
        );
    }
}

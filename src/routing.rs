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
#[derive(Clone, Copy)]
struct WildcardRoute {
    first: usize,
    // First non-ingress (multi-label) host for this suffix when `first` is ingress-only.
    multi_label: Option<usize>,
}

#[derive(Clone, Default)]
struct Hosts {
    exact: HashMap<String, usize>,
    wildcard: HashMap<String, WildcardRoute>,
    default: Option<usize>,
}
#[derive(Clone, Copy, Default)]
struct PrefixRoute {
    nginx_priority: Option<usize>,
    nginx: Option<usize>,
    ingress: Option<usize>,
}
const SMALL_PREFIX_LIMIT: usize = 4;
const SMALL_EXACT_LIMIT: usize = 4;

#[derive(Clone)]
enum ExactPaths {
    Small(Vec<(String, usize)>),
    Large(HashMap<String, usize>),
}
impl Default for ExactPaths {
    fn default() -> Self {
        Self::Small(Vec::new())
    }
}
impl ExactPaths {
    #[inline]
    fn get(&self, path: &str) -> Option<usize> {
        match self {
            Self::Small(list) => list.iter().find(|(p, _)| p == path).map(|(_, id)| *id),
            Self::Large(map) => map.get(path).copied(),
        }
    }
}

#[derive(Clone)]
enum PrefixPaths {
    // Sorted by descending byte length so the first match is always the longest prefix.
    Small(Vec<(String, PrefixRoute)>),
    Large {
        map: HashMap<String, PrefixRoute>,
        lengths: Vec<usize>,
    },
}
impl Default for PrefixPaths {
    fn default() -> Self {
        Self::Small(Vec::new())
    }
}

#[derive(Clone, Default)]
struct Paths {
    exact: ExactPaths,
    prefixes: PrefixPaths,
    regexes: Vec<(crate::regex_util::BoundedRegex, usize)>,
    regex_set: Option<regex::RegexSet>,
    fallback: Option<usize>,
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
                    names
                        .wildcard
                        .entry(suffix.into())
                        .and_modify(|entry| {
                            if !host.ingress && entry.multi_label.is_none() {
                                entry.multi_label = Some(id);
                            }
                        })
                        .or_insert(WildcardRoute {
                            first: id,
                            multi_label: (!host.ingress).then_some(id),
                        });
                } else {
                    // NGINX keeps the first virtual host for a conflicting server_name.
                    names.exact.entry(name.clone()).or_insert(id);
                }
            }
            let mut exact_map: HashMap<String, usize> = HashMap::new();
            let mut prefix_map: HashMap<String, PrefixRoute> = HashMap::new();
            let mut regexes = Vec::new();
            let mut fallback = None;
            for (route_id, route) in host.routes.iter().enumerate() {
                match &route.matcher {
                    PathMatch::Exact(path) => {
                        exact_map.entry(path.clone()).or_insert(route_id);
                    }
                    PathMatch::NginxPrefixPriority(path) => {
                        prefix_map
                            .entry(path.clone())
                            .or_default()
                            .nginx_priority
                            .get_or_insert(route_id);
                    }
                    PathMatch::NginxPrefix(path) => {
                        prefix_map
                            .entry(path.clone())
                            .or_default()
                            .nginx
                            .get_or_insert(route_id);
                    }
                    PathMatch::NginxRegex(re) | PathMatch::GatewayRegex(re) => {
                        regexes.push((re.clone(), route_id));
                    }
                    PathMatch::IngressPrefix(path) | PathMatch::GatewayPrefix(path) => {
                        prefix_map
                            .entry(path.trim_end_matches('/').into())
                            .or_default()
                            .ingress
                            .get_or_insert(route_id);
                    }
                    PathMatch::IngressDefault => {
                        fallback.get_or_insert(route_id);
                    }
                }
            }
            let exact = if exact_map.len() <= SMALL_EXACT_LIMIT {
                ExactPaths::Small(exact_map.into_iter().collect())
            } else {
                ExactPaths::Large(exact_map)
            };
            let prefixes = if prefix_map.len() <= SMALL_PREFIX_LIMIT {
                let mut list: Vec<(String, PrefixRoute)> = prefix_map.into_iter().collect();
                list.sort_by(|(a, _), (b, _)| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
                PrefixPaths::Small(list)
            } else {
                let lengths = prefix_map
                    .keys()
                    .map(String::len)
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .rev()
                    .collect();
                PrefixPaths::Large {
                    map: prefix_map,
                    lengths,
                }
            };
            let regex_set = crate::regex_util::compile_set(regexes.iter().map(|(r, _)| r));
            index.paths.push(Paths {
                exact,
                prefixes,
                regexes,
                regex_set,
                fallback,
            });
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
        _hosts: &[VirtualHost],
        listener: SocketAddr,
        host: &str,
    ) -> Option<usize> {
        let names = self.listeners.get(&listener)?;
        if names.exact.is_empty() && names.wildcard.is_empty() {
            return names.default;
        }
        let host = host.trim_end_matches('.');
        let host = if host.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(host.to_ascii_lowercase())
        } else {
            Cow::Borrowed(host)
        };
        if !names.exact.is_empty()
            && let Some(&id) = names.exact.get(host.as_ref())
        {
            return Some(id);
        }
        if !names.wildcard.is_empty()
            && !host.starts_with("*.")
            && let Some(id) = host.match_indices('.').find_map(|(dot, _)| {
                if dot == 0 {
                    return None;
                }
                let entry = names.wildcard.get(&host[dot + 1..])?;
                if !host[..dot].contains('.') {
                    Some(entry.first)
                } else {
                    entry.multi_label
                }
            })
        {
            return Some(id);
        }
        names.default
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
    #[inline]
    fn match_entry(entry: &PrefixRoute, bytes: &[u8], end: usize) -> Option<(usize, bool)> {
        if let Some(route) = entry.nginx_priority {
            return Some((route, true));
        }
        if let Some(route) = entry.nginx {
            return Some((route, false));
        }
        if (end == 0 || end == bytes.len() || bytes[end] == b'/')
            && let Some(route) = entry.ingress
        {
            return Some((route, false));
        }
        None
    }

    fn route(&self, path: &str) -> Option<usize> {
        if let Some(route) = self.exact.get(path) {
            return Some(route);
        }
        let mut longest_prefix: Option<usize> = None;
        let bytes = path.as_bytes();
        match &self.prefixes {
            PrefixPaths::Small(list) => {
                for (prefix, entry) in list {
                    if path.starts_with(prefix.as_str())
                        && let Some((route, priority)) =
                            Self::match_entry(entry, bytes, prefix.len())
                    {
                        if priority {
                            return Some(route);
                        }
                        longest_prefix = Some(route);
                        break;
                    }
                }
            }
            PrefixPaths::Large { map, lengths } => {
                let path_len = path.len();
                // `lengths` is sorted descending; binary-search directly to lengths <= path_len.
                let start = lengths.partition_point(|&len| len > path_len);
                let candidates = &lengths[start..];
                if candidates.len() <= path_len {
                    for &end in candidates {
                        if path.is_char_boundary(end)
                            && let Some(entry) = map.get(&path[..end])
                            && let Some((route, priority)) = Self::match_entry(entry, bytes, end)
                        {
                            if priority {
                                return Some(route);
                            }
                            longest_prefix = Some(route);
                            break;
                        }
                    }
                } else {
                    for end in
                        std::iter::once(path_len).chain(path.char_indices().rev().map(|(i, _)| i))
                    {
                        if let Some(entry) = map.get(&path[..end])
                            && let Some((route, priority)) = Self::match_entry(entry, bytes, end)
                        {
                            if priority {
                                return Some(route);
                            }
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

    fn test_route(
        id: impl Into<String>,
        matcher: PathMatch,
        text: impl Into<String>,
    ) -> Arc<Route> {
        Arc::new(Route {
            id: id.into(),
            metrics: Default::default(),
            namespace: None,
            tenant: None,
            rollout: None,
            matcher,
            action: crate::model::Action::Return {
                status: 200,
                text: text.into(),
            },
            settings: Default::default(),
            script: None,
            plugin_config: None,
            allowed_backends: Default::default(),
        })
    }

    #[test]
    fn configured_prefix_lengths_preserve_longest_match_and_segment_boundaries() {
        let route = |id: &str, matcher| test_route(id, matcher, id);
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
        let route = |id: &str, matcher| test_route(id, matcher, id);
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
        let make_route = |id: &str, matcher| test_route(id, matcher, id);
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
    fn mixed_ingress_and_nginx_same_wildcard_and_root_ingress_prefix_match_linear_oracle() {
        // Regression for Z3 CE-PROXY-6 & CE-PROXY-7:
        // 1. An ingress single-label wildcard `*.example.com` followed by a non-ingress
        //    multi-label wildcard `*.example.com` must still match `a.b.example.com` to host 1.
        // 2. `IngressPrefix("/")` must match non-slash paths such as `OPTIONS *`.
        let listener: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let hosts = vec![
            VirtualHost {
                listener,
                names: vec!["*.example.com".into()],
                ingress: true,
                default: false,
                rewrites: vec![],
                routes: vec![test_route(
                    "ing-root",
                    PathMatch::IngressPrefix("/".into()),
                    "ing",
                )],
            },
            VirtualHost {
                listener,
                names: vec!["*.example.com".into()],
                ingress: false,
                default: false,
                rewrites: vec![],
                routes: vec![test_route(
                    "ngx-root",
                    PathMatch::NginxPrefix("/".into()),
                    "ngx",
                )],
            },
        ];
        let index = Index::build(&hosts);
        assert_eq!(
            index.route(&hosts, listener, "one.example.com", "/x"),
            Some((0, 0))
        );
        assert_eq!(
            index.route(&hosts, listener, "a.b.example.com", "/x"),
            Some((1, 0))
        );
        assert_eq!(
            index.route(&hosts, listener, "one.example.com", "*"),
            Some((0, 0))
        );
    }

    #[test]
    fn prop_routing_full_differential_oracle_mixed_hosts_regex_and_small_large_tables() {
        use crate::prop_tests::{Rng, Shrink, cases, forall};

        fn reference_linear_scan(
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
                    default_idx.and_then(|id| {
                        let (di, ridx) = match_in(id)?;
                        let def_ns = hosts[di].routes[ridx].namespace.as_deref();
                        if let Some(def_ns) = def_ns
                            && !hosts[vh_idx]
                                .routes
                                .iter()
                                .filter_map(|r| r.namespace.as_deref())
                                .all(|ns| ns == def_ns)
                        {
                            return None;
                        }
                        Some((di, ridx))
                    })
                } else {
                    None
                }
            })
        }

        #[derive(Clone, Debug)]
        struct HostSpec {
            names: Vec<String>,
            ingress: bool,
            default: bool,
            ns: Option<String>,
            routes: Vec<(u8, String)>,
        }
        impl Shrink for HostSpec {}

        #[derive(Clone, Debug)]
        struct Case {
            hosts: Vec<HostSpec>,
            queries: Vec<(String, String)>,
        }
        impl Shrink for Case {
            fn shrink(&self) -> Vec<Self> {
                let mut out = Vec::new();
                for hs in self.hosts.shrink().into_iter().take(4) {
                    if !hs.is_empty() {
                        out.push(Self {
                            hosts: hs,
                            queries: self.queries.clone(),
                        });
                    }
                }
                for qs in self.queries.shrink().into_iter().take(4) {
                    if !qs.is_empty() {
                        out.push(Self {
                            hosts: self.hosts.clone(),
                            queries: qs,
                        });
                    }
                }
                out
            }
        }

        let listener: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let name_pool = [
            "app.example.com",
            "api.example.com",
            "*.example.com",
            "*.sub.example.com",
            "a.sub.example.com",
            "",
        ];
        let query_hosts = [
            "app.example.com",
            "APP.EXAMPLE.COM.",
            "one.example.com",
            "a.b.example.com",
            "x.sub.example.com",
            "a.b.sub.example.com",
            "*.example.com",
            ".example.com",
            "missing.invalid",
            "",
        ];
        let paths = [
            "/",
            "*",
            "/a",
            "/api",
            "/api/",
            "/api/v1",
            "/api/v1/items.png",
            "/api/v2/items.JPG",
            "/apix",
            "/static/logo.png",
            "/汉字/doc",
            "/s0",
            "/s1",
            "/s2",
            "/s3",
            "/s4",
        ];
        let regex_patterns = [
            (r"^/api/v2/", false),
            (r"\.(png|jpg)$", true),
            (r"^/s[0-9]$", false),
        ];
        let namespaces = [None, Some("ns-a"), Some("ns-b")];

        forall(
            "routing_full_differential_oracle",
            cases(320),
            |rng: &mut Rng| {
                let n_hosts = rng.range_usize(1, 6);
                let hosts = (0..n_hosts)
                    .map(|_| {
                        let n_names = rng.range_usize(1, 3);
                        let names = (0..n_names)
                            .map(|_| (*rng.pick(&name_pool)).to_string())
                            .collect();
                        // Exercise both Small (<=4) and Large (>4) exact/prefix tables.
                        let n_routes = rng.range_usize(1, 10);
                        let routes = (0..n_routes)
                            .map(|_| {
                                let kind = rng.range_u64(0, 6) as u8;
                                let val = if kind == 4 || kind == 5 {
                                    rng.next_usize(regex_patterns.len()).to_string()
                                } else {
                                    (*rng.pick(&paths)).to_string()
                                };
                                (kind, val)
                            })
                            .collect();
                        HostSpec {
                            names,
                            ingress: rng.bool(),
                            default: rng.chance(1, 3),
                            ns: rng.pick(&namespaces).map(str::to_owned),
                            routes,
                        }
                    })
                    .collect();
                let queries = (0..16)
                    .map(|_| {
                        (
                            (*rng.pick(&query_hosts)).to_string(),
                            (*rng.pick(&paths)).to_string(),
                        )
                    })
                    .collect();
                Case { hosts, queries }
            },
            |case| {
                let vhosts: Vec<VirtualHost> = case
                    .hosts
                    .iter()
                    .enumerate()
                    .map(|(hi, spec)| {
                        let routes = spec
                            .routes
                            .iter()
                            .enumerate()
                            .map(|(ri, (kind, val))| {
                                let matcher = match kind {
                                    0 => PathMatch::Exact(val.clone()),
                                    1 => PathMatch::NginxPrefix(val.clone()),
                                    2 => PathMatch::NginxPrefixPriority(val.clone()),
                                    3 => PathMatch::IngressPrefix(val.clone()),
                                    4 => {
                                        let (pat, ci) =
                                            regex_patterns[val.parse::<usize>().unwrap()];
                                        PathMatch::NginxRegex(
                                            crate::regex_util::BoundedRegex::compile(pat, ci)
                                                .unwrap(),
                                        )
                                    }
                                    5 => {
                                        let (pat, ci) =
                                            regex_patterns[val.parse::<usize>().unwrap()];
                                        PathMatch::GatewayRegex(
                                            crate::regex_util::BoundedRegex::compile(pat, ci)
                                                .unwrap(),
                                        )
                                    }
                                    _ => PathMatch::IngressDefault,
                                };
                                let mut r =
                                    (*test_route(format!("h{hi}-r{ri}"), matcher, "")).clone();
                                r.namespace = spec.ns.clone();
                                Arc::new(r)
                            })
                            .collect();
                        VirtualHost {
                            listener,
                            names: spec.names.clone(),
                            ingress: spec.ingress,
                            default: spec.default,
                            rewrites: vec![],
                            routes,
                        }
                    })
                    .collect();
                let index = Index::build(&vhosts);
                for (h, p) in &case.queries {
                    let got = index.route(&vhosts, listener, h, p);
                    let want = reference_linear_scan(&vhosts, listener, h, p);
                    if got != want {
                        return Err(format!(
                            "divergence host={h:?} path={p:?}: got={got:?} want={want:?}"
                        ));
                    }
                }
                Ok(())
            },
        );
    }

    #[test]
    #[ignore]
    fn bench_routing_1k_routes_and_hosts() {
        let make_route = |id: String, matcher| test_route(id, matcher, "");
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

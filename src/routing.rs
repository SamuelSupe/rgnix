use crate::model::{PathMatch, VirtualHost};
use std::{borrow::Cow, collections::BTreeMap, net::SocketAddr};

#[derive(Clone, Default)]
pub(crate) struct Index {
    listeners: BTreeMap<SocketAddr, Hosts>,
    paths: Vec<Paths>,
}
#[derive(Clone, Default)]
struct Hosts {
    exact: BTreeMap<String, usize>,
    wildcard: BTreeMap<String, usize>,
    default: Option<usize>,
}
#[derive(Clone, Default)]
struct Paths {
    exact: BTreeMap<String, usize>,
    nginx_priority: BTreeMap<String, usize>,
    nginx: BTreeMap<String, usize>,
    regexes: Vec<(crate::regex_util::BoundedRegex, usize)>,
    regex_set: Option<regex::RegexSet>,
    ingress: BTreeMap<String, usize>,
    fallback: Option<usize>,
    prefix_lengths: Vec<usize>,
}

impl Index {
    pub(crate) fn build(hosts: &[VirtualHost]) -> Self {
        let mut index = Self::default();
        for (id, host) in hosts.iter().enumerate() {
            let names = index.listeners.entry(host.listener).or_default();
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
                        paths.nginx_priority.entry(path.clone()).or_insert(route_id);
                    }
                    PathMatch::NginxPrefix(path) => {
                        paths.nginx.entry(path.clone()).or_insert(route_id);
                    }
                    PathMatch::NginxRegex(re) | PathMatch::GatewayRegex(re) => {
                        paths.regexes.push((re.clone(), route_id));
                    }
                    PathMatch::IngressPrefix(path) | PathMatch::GatewayPrefix(path) => {
                        paths
                            .ingress
                            .entry(path.trim_end_matches('/').into())
                            .or_insert(route_id);
                    }
                    PathMatch::IngressDefault => {
                        paths.fallback.get_or_insert(route_id);
                    }
                }
            }
            paths.prefix_lengths = paths
                .nginx_priority
                .keys()
                .chain(paths.nginx.keys())
                .chain(paths.ingress.keys())
                .map(String::len)
                .collect::<std::collections::BTreeSet<_>>()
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
                if host.starts_with("*.") {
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
        if let Some(route) = self.exact.get(path) {
            return Some(*route);
        }
        // Use configured lengths for long URIs, but retain the URI-length bound
        // when a configuration contains many distinct prefix lengths.
        let configured = self.prefix_lengths.len() <= path.len();
        let lengths = self
            .prefix_lengths
            .iter()
            .copied()
            .take(if configured { usize::MAX } else { 0 })
            .filter(|end| *end <= path.len() && path.is_char_boundary(*end));
        let characters = std::iter::once(path.len())
            .chain(path.char_indices().rev().map(|(i, _)| i))
            .take(if configured { 0 } else { usize::MAX });
        let ends = lengths.chain(characters);
        let mut longest_prefix: Option<usize> = None;
        for end in ends {
            let prefix = &path[..end];
            // Preferential prefix (^~) stops regex search immediately on longest match.
            if let Some(route) = self.nginx_priority.get(prefix) {
                return Some(*route);
            }
            if let Some(route) = self.nginx.get(prefix) {
                longest_prefix = Some(*route);
                break;
            }
            if (end == path.len() || path[end..].starts_with('/'))
                && let Some(route) = self.ingress.get(prefix)
            {
                longest_prefix = Some(*route);
                break;
            }
        }
        // NGINX evaluates regex locations in declaration order; first match overrides plain prefix.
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
}

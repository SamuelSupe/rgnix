use super::{Entry, ListenerRoutes, PathMatch, RequestData, Route};
use std::{
    borrow::Cow,
    cell::OnceCell,
    cmp::Ordering,
    collections::{BTreeMap, HashMap},
    net::SocketAddr,
    sync::Arc,
};

type Query<'a> = Vec<(Cow<'a, str>, Cow<'a, str>)>;

pub(super) struct Input<'a> {
    pub request: &'a RequestData,
    query: OnceCell<Query<'a>>,
}

impl<'a> Input<'a> {
    pub fn query(&self) -> &Query<'a> {
        self.query
            .get_or_init(|| url::form_urlencoded::parse(self.request.query.as_bytes()).collect())
    }
}

#[derive(Default)]
pub(super) struct Index {
    addresses: BTreeMap<SocketAddr, Hosts>,
    listeners: Vec<ListenerIndex>,
}

#[derive(Default)]
struct Hosts {
    exact: BTreeMap<String, usize>,
    wildcard: BTreeMap<String, usize>,
    fallback: Option<usize>,
}

impl Hosts {
    fn insert(&mut self, pattern: &str, id: usize) {
        if pattern.is_empty() {
            self.fallback = Some(id);
        } else if let Some(suffix) = pattern.strip_prefix("*.") {
            self.wildcard.insert(suffix.into(), id);
        } else {
            self.exact.insert(pattern.into(), id);
        }
    }

    fn matching<'a>(&'a self, host: &'a str) -> impl Iterator<Item = usize> + 'a {
        let literal_wildcard = host.starts_with("*.");
        self.exact
            .get(host)
            .copied()
            .into_iter()
            .chain(host.match_indices('.').filter_map(move |(dot, _)| {
                (!literal_wildcard && dot > 0)
                    .then(|| self.wildcard.get(&host[dot + 1..]).copied())
                    .flatten()
            }))
            .chain(self.fallback)
    }
}

#[derive(Default)]
struct Bucket {
    // Nested maps avoid per-request tuple String allocations on lookup.
    grpc_exact: HashMap<String, HashMap<String, Vec<usize>>>,
    grpc_service: HashMap<String, Vec<usize>>,
    grpc_any: Vec<usize>,
    by_query: HashMap<String, HashMap<String, Vec<usize>>>,
    by_header: HashMap<String, HashMap<String, Vec<usize>>>,
    unindexed: Vec<usize>,
}

impl Bucket {
    fn from_ids(ids: Vec<usize>, entries: &[Entry], index: &ListenerIndex) -> Self {
        let mut bucket = Self::default();
        let mut http_ids = Vec::new();
        for id in ids {
            let entry = &entries[id];
            if entry.grpc {
                let is_regex = entry
                    .matcher
                    .method
                    .as_ref()
                    .and_then(|m| m.get("type"))
                    .and_then(|v| v.as_str())
                    == Some("RegularExpression");
                if is_regex {
                    bucket.grpc_any.push(id);
                    continue;
                }
                let svc = entry
                    .matcher
                    .method
                    .as_ref()
                    .and_then(|m| m.get("service"))
                    .and_then(|v| v.as_str());
                let meth = entry
                    .matcher
                    .method
                    .as_ref()
                    .and_then(|m| m.get("method"))
                    .and_then(|v| v.as_str());
                match (svc, meth) {
                    (Some(s), Some(m)) => bucket
                        .grpc_exact
                        .entry(s.into())
                        .or_default()
                        .entry(m.into())
                        .or_default()
                        .push(id),
                    (Some(s), None) => bucket.grpc_service.entry(s.into()).or_default().push(id),
                    _ => bucket.grpc_any.push(id),
                }
            } else {
                http_ids.push(id);
            }
        }
        if http_ids.len() > 16 {
            for id in http_ids {
                let entry = &entries[id];
                if let Some(q) = entry
                    .matcher
                    .query_params
                    .iter()
                    .find(|q| q.type_ == "Exact")
                {
                    bucket
                        .by_query
                        .entry(q.name.clone())
                        .or_default()
                        .entry(q.value.clone())
                        .or_default()
                        .push(id);
                } else if let Some(h) = entry.matcher.headers.iter().find(|h| h.type_ == "Exact") {
                    bucket
                        .by_header
                        .entry(h.name.to_ascii_lowercase())
                        .or_default()
                        .entry(h.value.clone())
                        .or_default()
                        .push(id);
                } else {
                    bucket.unindexed.push(id);
                }
            }
        } else {
            bucket.unindexed = http_ids;
        }
        let sort_ids = |v: &mut Vec<usize>| {
            v.sort_unstable_by(|a, b| index.compare(*b, *a, entries));
        };
        for m in bucket.grpc_exact.values_mut() {
            for v in m.values_mut() {
                sort_ids(v);
            }
        }
        for v in bucket.grpc_service.values_mut() {
            sort_ids(v);
        }
        sort_ids(&mut bucket.grpc_any);
        for m in bucket.by_query.values_mut() {
            for v in m.values_mut() {
                sort_ids(v);
            }
        }
        for m in bucket.by_header.values_mut() {
            for v in m.values_mut() {
                sort_ids(v);
            }
        }
        sort_ids(&mut bucket.unindexed);
        bucket
    }

    fn select(
        &self,
        listener: &ListenerIndex,
        entries: &[Entry],
        input: &Input<'_>,
        best: &mut Option<usize>,
    ) {
        if !self.grpc_exact.is_empty() || !self.grpc_service.is_empty() || !self.grpc_any.is_empty()
        {
            if let Some((svc, meth)) = input
                .request
                .path
                .strip_prefix('/')
                .and_then(|p| p.split_once('/'))
                && !svc.is_empty()
                && !meth.is_empty()
                && !meth.contains('/')
            {
                if let Some(ids) = self.grpc_exact.get(svc).and_then(|m| m.get(meth)) {
                    listener.select(ids, entries, input, best);
                }
                if let Some(ids) = self.grpc_service.get(svc) {
                    listener.select(ids, entries, input, best);
                }
            }
            if !self.grpc_any.is_empty() {
                listener.select(&self.grpc_any, entries, input, best);
            }
        }
        if !self.by_query.is_empty() && !input.request.query.is_empty() {
            for (k, v) in input.query() {
                if let Some(ids) = self
                    .by_query
                    .get(k.as_ref())
                    .and_then(|m| m.get(v.as_ref()))
                {
                    listener.select(ids, entries, input, best);
                }
            }
        }
        if !self.by_header.is_empty() {
            for (name, values) in &self.by_header {
                if let Some(val) = input.request.headers.get(name)
                    && let Some(ids) = values.get(val)
                {
                    listener.select(ids, entries, input, best);
                }
            }
        }
        if !self.unindexed.is_empty() {
            listener.select(&self.unindexed, entries, input, best);
        }
    }
}

#[derive(Default)]
struct Paths {
    exact: HashMap<String, Bucket>,
    prefix: HashMap<String, Bucket>,
    regex_set: Option<regex::RegexSet>,
    regex_entries: Vec<usize>,
    other: Bucket,
}

pub(super) struct Predicate {
    pub priority: (u8, usize, usize, usize, usize),
    pub headers: Vec<(String, Option<crate::regex_util::BoundedRegex>)>,
    pub queries: Vec<Option<crate::regex_util::BoundedRegex>>,
    pub grpc_service: Option<crate::regex_util::BoundedRegex>,
    pub grpc_method: Option<crate::regex_util::BoundedRegex>,
}

struct ListenerIndex {
    hosts: Hosts,
    paths: Vec<Paths>,
    predicates: Vec<Predicate>,
}

impl Index {
    pub fn build(listeners: &[ListenerRoutes]) -> Self {
        let mut index = Self::default();
        for (id, listener) in listeners.iter().enumerate() {
            // Equal listener ranks historically select the last listener,
            // even when it has no matching route. Do not fall back from it.
            index
                .addresses
                .entry(listener.address)
                .or_default()
                .insert(&listener.hostname, id);
            index
                .listeners
                .push(ListenerIndex::build(&listener.entries));
        }
        index
    }

    pub fn route(
        &self,
        listeners: &[ListenerRoutes],
        address: SocketAddr,
        request: &RequestData,
    ) -> Option<Arc<Route>> {
        let raw_host = request.host.trim_end_matches('.');
        let host = if raw_host.bytes().any(|c| c.is_ascii_uppercase()) {
            Cow::Owned(raw_host.to_ascii_lowercase())
        } else {
            Cow::Borrowed(raw_host)
        };
        let id = self.addresses.get(&address)?.matching(&host).next()?;
        let listener = &self.listeners[id];
        let entries = &listeners[id].entries;
        let input = Input {
            request,
            query: OnceCell::new(),
        };
        if let [entry] = entries.as_slice() {
            let host_ok = !host.starts_with("*.")
                && super::host_rank(&entry.hostname, &host).is_some()
                || (entry.hostname.is_empty());
            return (host_ok
                && entry
                    .matcher
                    .matches(entry, &input, &listener.predicates[0]))
            .then(|| entry.route.clone());
        }
        for host_id in listener.hosts.matching(&host) {
            let paths = &listener.paths[host_id];
            let mut best = None;
            if let Some(bucket) = paths.exact.get(&request.path) {
                bucket.select(listener, entries, &input, &mut best);
            }
            for prefix in std::iter::once(request.path.as_str()).chain(
                request
                    .path
                    .match_indices('/')
                    .rev()
                    .filter(|(slash, _)| *slash > 0)
                    .map(|(slash, _)| &request.path[..slash]),
            ) {
                if let Some(bucket) = paths.prefix.get(prefix) {
                    bucket.select(listener, entries, &input, &mut best);
                }
            }
            if let Some(set) = &paths.regex_set {
                for idx in set.matches(&request.path) {
                    let id = paths.regex_entries[idx];
                    if best.is_some_and(|previous| !listener.compare(id, previous, entries).is_gt())
                    {
                        continue;
                    }
                    let entry = &entries[id];
                    if entry
                        .matcher
                        .matches(entry, &input, &listener.predicates[id])
                    {
                        best = Some(id);
                    }
                }
            }
            paths.other.select(listener, entries, &input, &mut best);
            if let Some(id) = best {
                return Some(entries[id].route.clone());
            }
        }
        None
    }
}

impl ListenerIndex {
    fn build(entries: &[Entry]) -> Self {
        #[derive(Default)]
        struct RawPaths {
            exact: HashMap<String, Vec<usize>>,
            prefix: HashMap<String, Vec<usize>>,
            regex: Vec<(usize, String)>,
            other: Vec<usize>,
        }
        let mut groups: BTreeMap<&str, RawPaths> = BTreeMap::new();
        let predicates = entries
            .iter()
            .enumerate()
            .map(|(id, entry)| {
                let paths = groups.entry(&entry.hostname).or_default();
                match &entry.route.matcher {
                    PathMatch::Exact(path) => paths.exact.entry(path.clone()).or_default().push(id),
                    PathMatch::IngressPrefix(path) if !path.trim_end_matches('/').is_empty() => {
                        paths
                            .prefix
                            .entry(path.trim_end_matches('/').into())
                            .or_default()
                            .push(id)
                    }
                    PathMatch::GatewayRegex(re) => {
                        paths.regex.push((id, re.pattern().to_owned()));
                    }
                    _ => paths.other.push(id),
                }
                let grpc_is_regex = entry.grpc
                    && entry
                        .matcher
                        .method
                        .as_ref()
                        .and_then(|m| m.get("type"))
                        .and_then(|v| v.as_str())
                        == Some("RegularExpression");
                let grpc_service = if grpc_is_regex {
                    entry
                        .matcher
                        .method
                        .as_ref()
                        .and_then(|m| m.get("service"))
                        .and_then(|v| v.as_str())
                        .and_then(|p| crate::regex_util::BoundedRegex::compile(p, false).ok())
                } else {
                    None
                };
                let grpc_method = if grpc_is_regex {
                    entry
                        .matcher
                        .method
                        .as_ref()
                        .and_then(|m| m.get("method"))
                        .and_then(|v| v.as_str())
                        .and_then(|p| crate::regex_util::BoundedRegex::compile(p, false).ok())
                } else {
                    None
                };
                Predicate {
                    priority: entry.priority(),
                    headers: entry
                        .matcher
                        .headers
                        .iter()
                        .map(|h| {
                            let re = (h.type_ == "RegularExpression")
                                .then(|| {
                                    crate::regex_util::BoundedRegex::compile(&h.value, false).ok()
                                })
                                .flatten();
                            (h.name.to_ascii_lowercase(), re)
                        })
                        .collect(),
                    queries: entry
                        .matcher
                        .query_params
                        .iter()
                        .map(|q| {
                            (q.type_ == "RegularExpression")
                                .then(|| {
                                    crate::regex_util::BoundedRegex::compile(&q.value, false).ok()
                                })
                                .flatten()
                        })
                        .collect(),
                    grpc_service,
                    grpc_method,
                }
            })
            .collect();
        let mut index = Self {
            hosts: Hosts::default(),
            paths: Vec::with_capacity(groups.len()),
            predicates,
        };
        for (host, mut raw) in groups {
            let (regex_set, regex_entries) = if raw.regex.len() >= 4 {
                raw.regex
                    .sort_unstable_by(|(a, _), (b, _)| index.compare(*b, *a, entries));
                let patterns: Vec<&str> = raw.regex.iter().map(|(_, p)| p.as_str()).collect();
                match regex::RegexSetBuilder::new(&patterns)
                    .size_limit(2 * 1024 * 1024)
                    .dfa_size_limit(2 * 1024 * 1024)
                    .build()
                {
                    Ok(set) => {
                        let ids = raw.regex.into_iter().map(|(id, _)| id).collect();
                        (Some(set), ids)
                    }
                    Err(_) => {
                        raw.other.extend(raw.regex.into_iter().map(|(id, _)| id));
                        (None, Vec::new())
                    }
                }
            } else {
                raw.other.extend(raw.regex.into_iter().map(|(id, _)| id));
                (None, Vec::new())
            };
            let paths = Paths {
                exact: raw
                    .exact
                    .into_iter()
                    .map(|(k, ids)| (k, Bucket::from_ids(ids, entries, &index)))
                    .collect(),
                prefix: raw
                    .prefix
                    .into_iter()
                    .map(|(k, ids)| (k, Bucket::from_ids(ids, entries, &index)))
                    .collect(),
                regex_set,
                regex_entries,
                other: Bucket::from_ids(raw.other, entries, &index),
            };
            index.hosts.insert(host, index.paths.len());
            index.paths.push(paths);
        }
        index
    }

    fn compare(&self, a: usize, b: usize, entries: &[Entry]) -> Ordering {
        self.predicates[a]
            .priority
            .cmp(&self.predicates[b].priority)
            .then_with(|| entries[b].order.cmp(&entries[a].order))
            .then_with(|| a.cmp(&b))
    }

    fn select(
        &self,
        ids: &[usize],
        entries: &[Entry],
        input: &Input<'_>,
        best: &mut Option<usize>,
    ) {
        for &id in ids {
            if best.is_some_and(|previous| !self.compare(id, previous, entries).is_gt()) {
                break;
            }
            let entry = &entries[id];
            if entry.matcher.matches(entry, input, &self.predicates[id]) {
                *best = Some(id);
                break;
            }
        }
    }
}

use super::{Entry, ListenerRoutes, PathMatch, RequestData, Route};
use crate::certificates::{FastBuildHasher, FastMap};
use std::{
    borrow::Cow,
    cell::OnceCell,
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet, HashMap},
    net::SocketAddr,
    sync::Arc,
};

type Query<'a> = Vec<(Cow<'a, str>, Cow<'a, str>)>;

#[inline]
fn new_fast_map<K, V>(hasher: FastBuildHasher) -> FastMap<K, V> {
    HashMap::with_hasher(hasher)
}

#[inline]
fn decode_form_component(raw: &str) -> Cow<'_, str> {
    if !raw.as_bytes().iter().any(|&b| b == b'%' || b == b'+') {
        return Cow::Borrowed(raw);
    }
    let bytes: Cow<'_, [u8]> = if raw.as_bytes().contains(&b'+') {
        Cow::Owned(
            raw.as_bytes()
                .iter()
                .map(|&b| if b == b'+' { b' ' } else { b })
                .collect(),
        )
    } else {
        Cow::Borrowed(raw.as_bytes())
    };
    Cow::Owned(
        percent_encoding::percent_decode(&bytes)
            .decode_utf8_lossy()
            .into_owned(),
    )
}

#[inline]
fn iter_query_raw(query: &str) -> impl Iterator<Item = (&str, &str)> {
    query
        .split('&')
        .filter(|part| !part.is_empty())
        .map(|part| part.split_once('=').unwrap_or((part, "")))
}

pub(super) struct Input<'a> {
    pub request: &'a RequestData,
    query: OnceCell<Query<'a>>,
}

impl<'a> Input<'a> {
    pub fn query(&self) -> &Query<'a> {
        self.query
            .get_or_init(|| url::form_urlencoded::parse(self.request.query.as_bytes()).collect())
    }

    /// Zero-allocation lookup of the first query parameter matching `target_name`
    /// (Gateway API v1.6.1 first-match-wins), skipping value decoding on non-matching keys.
    #[inline]
    pub fn first_query_param(&self, target_name: &str) -> Option<Cow<'_, str>> {
        if let Some(parsed) = self.query.get() {
            return parsed
                .iter()
                .find(|(name, _)| name == target_name)
                .map(|(_, value)| Cow::Borrowed(value.as_ref()));
        }
        if self.request.query.is_empty() {
            return None;
        }
        for (raw_k, raw_v) in iter_query_raw(&self.request.query) {
            if decode_form_component(raw_k).as_ref() == target_name {
                return Some(decode_form_component(raw_v));
            }
        }
        None
    }
}

#[derive(Default)]
pub(super) struct Index {
    addresses: Vec<(SocketAddr, Hosts)>,
    listeners: Vec<ListenerIndex>,
}

#[derive(Default)]
struct Hosts {
    exact: FastMap<String, usize>,
    wildcard: FastMap<String, usize>,
    fallback: Option<usize>,
}

impl Hosts {
    fn new(hasher: FastBuildHasher) -> Self {
        Self {
            exact: new_fast_map(hasher),
            wildcard: new_fast_map(hasher),
            fallback: None,
        }
    }

    fn insert(&mut self, pattern: &str, id: usize) {
        if pattern.is_empty() {
            self.fallback = Some(id);
        } else if let Some(suffix) = pattern.strip_prefix("*.") {
            self.wildcard.insert(suffix.into(), id);
        } else {
            self.exact.insert(pattern.into(), id);
        }
    }

    #[inline]
    fn first_match(&self, host: &str) -> Option<usize> {
        if !self.exact.is_empty()
            && let Some(&id) = self.exact.get(host)
        {
            return Some(id);
        }
        if !self.wildcard.is_empty() && !host.starts_with("*.") {
            for (dot, _) in host.match_indices('.') {
                if dot > 0
                    && let Some(&id) = self.wildcard.get(&host[dot + 1..])
                {
                    return Some(id);
                }
            }
        }
        self.fallback
    }

    fn for_each_matching(&self, host: &str, mut f: impl FnMut(usize) -> bool) {
        if !self.exact.is_empty()
            && let Some(&id) = self.exact.get(host)
            && f(id)
        {
            return;
        }
        if !self.wildcard.is_empty() && !host.starts_with("*.") {
            for (dot, _) in host.match_indices('.') {
                if dot > 0
                    && let Some(&id) = self.wildcard.get(&host[dot + 1..])
                    && f(id)
                {
                    return;
                }
            }
        }
        if let Some(id) = self.fallback {
            let _ = f(id);
        }
    }
}

type Priority = (u8, usize, usize, usize, usize);

#[derive(Default)]
struct Bucket {
    // Nested maps avoid per-request tuple String allocations on lookup.
    grpc_exact: FastMap<String, FastMap<String, Vec<usize>>>,
    grpc_service: FastMap<String, Vec<usize>>,
    grpc_any: Vec<usize>,
    single_query: Option<(String, FastMap<String, Vec<usize>>)>,
    by_query: FastMap<String, FastMap<String, Vec<usize>>>,
    // Contiguous slice avoids sparse HashMap bucket-scanning for the common 1..4 header keys.
    by_header: Vec<(String, FastMap<String, Vec<usize>>)>,
    unindexed: Vec<usize>,
    max_priority: Option<Priority>,
    max_grpc_service_priority: Option<Priority>,
    max_grpc_any_priority: Option<Priority>,
    max_by_query_priority: Option<Priority>,
    max_by_header_priority: Option<Priority>,
    has_grpc: bool,
    empty: bool,
}

struct SelectCtx<'a, 'b> {
    entries: &'a [Entry],
    input: &'a Input<'b>,
    allowed_tenants: Option<&'a BTreeSet<String>>,
    path_verified: bool,
    grpc_parts: Option<(&'a str, &'a str)>,
}

impl Bucket {
    fn from_ids(
        ids: Vec<usize>,
        entries: &[Entry],
        index: &ListenerIndex,
        hasher: FastBuildHasher,
    ) -> Self {
        let mut by_header_map: FastMap<String, FastMap<String, Vec<usize>>> = new_fast_map(hasher);
        let mut bucket = Self {
            grpc_exact: new_fast_map(hasher),
            grpc_service: new_fast_map(hasher),
            grpc_any: Vec::new(),
            single_query: None,
            by_query: new_fast_map(hasher),
            by_header: Vec::new(),
            unindexed: Vec::new(),
            max_priority: None,
            max_grpc_service_priority: None,
            max_grpc_any_priority: None,
            max_by_query_priority: None,
            max_by_header_priority: None,
            has_grpc: false,
            empty: ids.is_empty(),
        };
        if ids.is_empty() {
            return bucket;
        }
        let bump = |slot: &mut Option<Priority>, prio: Priority| {
            *slot = Some(slot.map_or(prio, |cur| cur.max(prio)));
        };
        let mut http_ids = Vec::new();
        for id in ids {
            let prio = index.predicates[id].priority;
            bump(&mut bucket.max_priority, prio);
            let entry = &entries[id];
            if entry.grpc {
                bucket.has_grpc = true;
                let pred = &index.predicates[id];
                if pred.grpc_is_regex {
                    bump(&mut bucket.max_grpc_any_priority, prio);
                    bucket.grpc_any.push(id);
                    continue;
                }
                match (
                    pred.grpc_exact_service.as_deref(),
                    pred.grpc_exact_method.as_deref(),
                ) {
                    (Some(s), Some(m)) => bucket
                        .grpc_exact
                        .entry(s.into())
                        .or_insert_with(|| new_fast_map(hasher))
                        .entry(m.into())
                        .or_default()
                        .push(id),
                    (Some(s), None) => {
                        bump(&mut bucket.max_grpc_service_priority, prio);
                        bucket.grpc_service.entry(s.into()).or_default().push(id);
                    }
                    _ => {
                        bump(&mut bucket.max_grpc_any_priority, prio);
                        bucket.grpc_any.push(id);
                    }
                }
            } else {
                http_ids.push(id);
            }
        }
        if http_ids.len() > 16 {
            for id in http_ids {
                let pred = &index.predicates[id];
                let prio = pred.priority;
                // Predicates are already deduplicated per Gateway API v1.6.1 first-match-wins.
                let active_exact_query = pred.queries.iter().find_map(|q| match &q.matcher {
                    ValueMatch::Exact(val) => Some((q.name.as_str(), val.as_str())),
                    _ => None,
                });
                let active_exact_header = pred.headers.iter().find_map(|h| match &h.matcher {
                    ValueMatch::Exact(val) => Some((h.name.as_str(), val.as_str())),
                    _ => None,
                });
                if let Some((qname, qval)) = active_exact_query {
                    bump(&mut bucket.max_by_query_priority, prio);
                    bucket
                        .by_query
                        .entry(qname.to_owned())
                        .or_insert_with(|| new_fast_map(hasher))
                        .entry(qval.to_owned())
                        .or_default()
                        .push(id);
                } else if let Some((hname, hval)) = active_exact_header {
                    bump(&mut bucket.max_by_header_priority, prio);
                    by_header_map
                        .entry(hname.to_owned())
                        .or_insert_with(|| new_fast_map(hasher))
                        .entry(hval.to_owned())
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
        if bucket.by_query.len() == 1 {
            bucket.single_query = bucket.by_query.drain().next();
        }
        bucket.by_header.reserve(by_header_map.len());
        for (name, mut values) in by_header_map {
            for v in values.values_mut() {
                sort_ids(v);
            }
            bucket.by_header.push((name, values));
        }
        sort_ids(&mut bucket.unindexed);
        bucket
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.empty
    }

    fn select(
        &self,
        listener: &ListenerIndex,
        entries: &[Entry],
        input: &Input<'_>,
        allowed_tenants: Option<&BTreeSet<String>>,
        path_verified: bool,
        best: &mut Option<usize>,
    ) {
        if self.empty {
            return;
        }
        let can_beat = |best: &Option<usize>, max_prio: Option<Priority>| -> bool {
            best.is_none_or(|prev| {
                max_prio.is_some_and(|m| m >= listener.predicates[prev].priority)
            })
        };
        if self.has_grpc && input.request.method == "POST" {
            let grpc_parts = input
                .request
                .path
                .strip_prefix('/')
                .and_then(|p| p.split_once('/'))
                .filter(|(svc, meth)| !svc.is_empty() && !meth.is_empty() && !meth.contains('/'));
            let ctx = SelectCtx {
                entries,
                input,
                allowed_tenants,
                path_verified,
                grpc_parts,
            };
            if let Some((svc, meth)) = grpc_parts {
                if !self.grpc_exact.is_empty()
                    && let Some(ids) = self.grpc_exact.get(svc).and_then(|m| m.get(meth))
                {
                    listener.select(ids, &ctx, best);
                }
                if !self.grpc_service.is_empty()
                    && can_beat(best, self.max_grpc_service_priority)
                    && let Some(ids) = self.grpc_service.get(svc)
                {
                    listener.select(ids, &ctx, best);
                }
            }
            if !self.grpc_any.is_empty() && can_beat(best, self.max_grpc_any_priority) {
                listener.select(&self.grpc_any, &ctx, best);
            }
        }
        let ctx = SelectCtx {
            entries,
            input,
            allowed_tenants,
            path_verified,
            grpc_parts: None,
        };
        if can_beat(best, self.max_by_query_priority) {
            if let Some((ref name, ref values)) = self.single_query {
                if let Some(val) = input.first_query_param(name)
                    && let Some(ids) = values.get(val.as_ref())
                {
                    listener.select(ids, &ctx, best);
                }
            } else if !self.by_query.is_empty() && !input.request.query.is_empty() {
                for (raw_k, raw_v) in iter_query_raw(&input.request.query) {
                    let k = decode_form_component(raw_k);
                    if let Some(values) = self.by_query.get(k.as_ref()) {
                        let v = decode_form_component(raw_v);
                        if let Some(ids) = values.get(v.as_ref()) {
                            listener.select(ids, &ctx, best);
                        }
                    }
                }
            }
        }
        if !self.by_header.is_empty() && can_beat(best, self.max_by_header_priority) {
            for (name, values) in &self.by_header {
                if let Some(val) = input.request.headers.get(name)
                    && let Some(ids) = values.get(val)
                {
                    listener.select(ids, &ctx, best);
                }
            }
        }
        if !self.unindexed.is_empty() {
            listener.select(&self.unindexed, &ctx, best);
        }
    }
}

struct Paths {
    exact: FastMap<String, Bucket>,
    prefix: FastMap<String, Bucket>,
    min_prefix_len: usize,
    max_prefix_len: usize,
    has_trailing_slash_prefix: bool,
    regex_set: Option<regex::RegexSet>,
    regex_entries: Vec<usize>,
    max_regex_priority: Option<Priority>,
    other: Bucket,
    tenants: BTreeSet<String>,
}

pub(super) enum ValueMatch {
    Exact(String),
    Regex(crate::regex_util::BoundedRegex),
    Never,
}

pub(super) struct NamedPredicate {
    pub name: String,
    pub matcher: ValueMatch,
}

pub(super) struct Predicate {
    pub priority: Priority,
    pub http_method: Option<String>,
    pub grpc_is_regex: bool,
    pub grpc_exact_service: Option<String>,
    pub grpc_exact_method: Option<String>,
    pub grpc_service: Option<ValueMatch>,
    pub grpc_method: Option<ValueMatch>,
    pub headers: Vec<NamedPredicate>,
    pub queries: Vec<NamedPredicate>,
}

struct ListenerIndex {
    hosts: Hosts,
    paths: Vec<Paths>,
    predicates: Vec<Predicate>,
}

impl Index {
    pub fn build(listeners: &[ListenerRoutes]) -> Self {
        let hasher = FastBuildHasher::default();
        let mut index = Self {
            addresses: Vec::new(),
            listeners: Vec::with_capacity(listeners.len()),
        };
        for (id, listener) in listeners.iter().enumerate() {
            // Equal listener ranks historically select the last listener,
            // even when it has no matching route. Do not fall back from it.
            if let Some((_, hosts)) = index
                .addresses
                .iter_mut()
                .find(|(addr, _)| *addr == listener.address)
            {
                hosts.insert(&listener.hostname, id);
            } else {
                let mut hosts = Hosts::new(hasher);
                hosts.insert(&listener.hostname, id);
                index.addresses.push((listener.address, hosts));
            }
            index
                .listeners
                .push(ListenerIndex::build(&listener.entries, hasher));
        }
        index
    }

    pub fn route(
        &self,
        listeners: &[ListenerRoutes],
        address: SocketAddr,
        request: &RequestData,
    ) -> Option<Arc<Route>> {
        let hosts = self
            .addresses
            .iter()
            .find(|(addr, _)| *addr == address)
            .map(|(_, h)| h)?;
        let raw_host = request.host.trim_end_matches('.');
        let host = if raw_host.bytes().any(|c| c.is_ascii_uppercase()) {
            Cow::Owned(raw_host.to_ascii_lowercase())
        } else {
            Cow::Borrowed(raw_host)
        };
        let id = hosts.first_match(&host)?;
        let listener = &self.listeners[id];
        let entries = &listeners[id].entries;
        let input = Input {
            request,
            query: OnceCell::new(),
        };
        if let [entry] = entries.as_slice() {
            let host_ok = !host.starts_with("*.")
                && super::host_rank(&entry.hostname, &host).is_some()
                || entry.hostname.is_empty();
            return (host_ok
                && entry.matcher.matches_verified(
                    entry,
                    &input,
                    &listener.predicates[0],
                    false,
                    None,
                ))
            .then(|| entry.route.clone());
        }
        let mut claimed_tenants: Option<&BTreeSet<String>> = None;
        let mut selected: Option<usize> = None;
        listener.hosts.for_each_matching(&host, |host_id| {
            let paths = &listener.paths[host_id];
            if let Some(owners) = claimed_tenants
                && !paths.tenants.is_empty()
                && paths.tenants.is_disjoint(owners)
            {
                // Multi-tenant isolation: never fall through from a more-specific hostname
                // owned by tenant A to a broader wildcard owned strictly by other tenants.
                return false;
            }
            let allowed_tenants = claimed_tenants;
            let mut best = None;
            if !paths.exact.is_empty()
                && let Some(bucket) = paths.exact.get(&request.path)
            {
                bucket.select(listener, entries, &input, allowed_tenants, true, &mut best);
                if let Some(id) = best {
                    // Exact path matches have tier 3, strictly outranking Prefix (2),
                    // RegularExpression (1), and Default/root (<= 2).
                    selected = Some(id);
                    return true;
                }
            }
            if !paths.prefix.is_empty() {
                let path_len = request.path.len();
                if path_len >= paths.min_prefix_len
                    && path_len <= paths.max_prefix_len
                    && let Some(bucket) = paths.prefix.get(&request.path)
                {
                    bucket.select(listener, entries, &input, allowed_tenants, true, &mut best);
                }
                if best.is_none() {
                    for (slash, _) in request.path.match_indices('/').rev() {
                        if slash == 0 || slash + 1 < paths.min_prefix_len {
                            break;
                        }
                        // Check both trailing-slash (`/api/`) and segment (`/api`) prefix buckets
                        // in strictly decreasing prefix-length order; first hit outranks all shorter prefixes.
                        if paths.has_trailing_slash_prefix && slash < paths.max_prefix_len {
                            let with_slash = &request.path[..=slash];
                            if with_slash != request.path
                                && let Some(bucket) = paths.prefix.get(with_slash)
                            {
                                bucket.select(
                                    listener,
                                    entries,
                                    &input,
                                    allowed_tenants,
                                    true,
                                    &mut best,
                                );
                                if best.is_some() {
                                    break;
                                }
                            }
                        }
                        if slash >= paths.min_prefix_len && slash <= paths.max_prefix_len {
                            let without_slash = &request.path[..slash];
                            if let Some(bucket) = paths.prefix.get(without_slash) {
                                bucket.select(
                                    listener,
                                    entries,
                                    &input,
                                    allowed_tenants,
                                    true,
                                    &mut best,
                                );
                                if best.is_some() {
                                    break;
                                }
                            }
                        }
                    }
                }
                if let Some(id) = best {
                    let best_prio = listener.predicates[id].priority;
                    if paths.other.max_priority.is_none_or(|p| best_prio > p) {
                        selected = Some(id);
                        return true;
                    }
                }
            }
            if let Some(set) = &paths.regex_set
                && best.is_none_or(|prev| {
                    paths
                        .max_regex_priority
                        .is_some_and(|m| m >= listener.predicates[prev].priority)
                })
            {
                for idx in set.matches(&request.path) {
                    let id = paths.regex_entries[idx];
                    if best.is_some_and(|previous| !listener.compare(id, previous, entries).is_gt())
                    {
                        break;
                    }
                    let entry = &entries[id];
                    if let Some(owners) = allowed_tenants
                        && entry
                            .route
                            .tenant
                            .as_ref()
                            .is_some_and(|t| !owners.contains(&t.name))
                    {
                        continue;
                    }
                    if entry.matcher.matches_verified(
                        entry,
                        &input,
                        &listener.predicates[id],
                        true,
                        None,
                    ) {
                        best = Some(id);
                        break;
                    }
                }
            }
            if !paths.other.is_empty()
                && best.is_none_or(|prev| {
                    paths
                        .other
                        .max_priority
                        .is_some_and(|m| m >= listener.predicates[prev].priority)
                })
            {
                paths
                    .other
                    .select(listener, entries, &input, allowed_tenants, false, &mut best);
            }
            if let Some(id) = best {
                selected = Some(id);
                return true;
            }
            if claimed_tenants.is_none() && !paths.tenants.is_empty() {
                claimed_tenants = Some(&paths.tenants);
            }
            false
        });
        selected.map(|id| entries[id].route.clone())
    }
}

impl ListenerIndex {
    fn build(entries: &[Entry], hasher: FastBuildHasher) -> Self {
        struct RawPaths {
            exact: FastMap<String, Vec<usize>>,
            prefix: FastMap<String, Vec<usize>>,
            regex: Vec<(usize, String)>,
            other: Vec<usize>,
            tenants: BTreeSet<String>,
        }
        impl RawPaths {
            fn new(hasher: FastBuildHasher) -> Self {
                Self {
                    exact: new_fast_map(hasher),
                    prefix: new_fast_map(hasher),
                    regex: Vec::new(),
                    other: Vec::new(),
                    tenants: BTreeSet::new(),
                }
            }
        }
        let mut groups: BTreeMap<&str, RawPaths> = BTreeMap::new();
        let predicates = entries
            .iter()
            .enumerate()
            .map(|(id, entry)| {
                let paths = groups
                    .entry(&entry.hostname)
                    .or_insert_with(|| RawPaths::new(hasher));
                if let Some(tenant) = &entry.route.tenant {
                    paths.tenants.insert(tenant.name.clone());
                }
                if entry.grpc {
                    // Keep all gRPC routes in `other` so `paths.exact` (tier 3) and `paths.prefix`
                    // (tier 2) invariants hold unconditionally even for synthetic entries.
                    paths.other.push(id);
                } else {
                    match &entry.route.matcher {
                        PathMatch::Exact(path) => {
                            paths.exact.entry(path.clone()).or_default().push(id)
                        }
                        PathMatch::GatewayPrefix(path) if path != "/" => {
                            paths.prefix.entry(path.clone()).or_default().push(id)
                        }
                        PathMatch::IngressPrefix(path)
                            if !path.trim_end_matches('/').is_empty() =>
                        {
                            paths
                                .prefix
                                .entry(path.trim_end_matches('/').into())
                                .or_default()
                                .push(id)
                        }
                        PathMatch::GatewayRegex(re) if !re.case_insensitive() => {
                            paths.regex.push((id, re.pattern().to_owned()));
                        }
                        _ => paths.other.push(id),
                    }
                }
                let grpc_is_regex = entry.grpc
                    && entry
                        .matcher
                        .method
                        .as_ref()
                        .and_then(|m| m.get("type"))
                        .and_then(|v| v.as_str())
                        == Some("RegularExpression");
                let compile_grpc_re = |field: &str| {
                    entry
                        .matcher
                        .method
                        .as_ref()
                        .and_then(|m| m.get(field))
                        .and_then(|v| v.as_str())
                        .map(
                            |p| match crate::regex_util::BoundedRegex::compile(p, false) {
                                Ok(re) => ValueMatch::Regex(re),
                                Err(_) => ValueMatch::Never,
                            },
                        )
                };
                let (grpc_exact_service, grpc_exact_method, grpc_service, grpc_method) =
                    if entry.grpc {
                        if grpc_is_regex {
                            (
                                None,
                                None,
                                compile_grpc_re("service"),
                                compile_grpc_re("method"),
                            )
                        } else {
                            (
                                entry
                                    .matcher
                                    .method
                                    .as_ref()
                                    .and_then(|m| m.get("service"))
                                    .and_then(|v| v.as_str())
                                    .map(str::to_owned),
                                entry
                                    .matcher
                                    .method
                                    .as_ref()
                                    .and_then(|m| m.get("method"))
                                    .and_then(|v| v.as_str())
                                    .map(str::to_owned),
                                None,
                                None,
                            )
                        }
                    } else {
                        (None, None, None, None)
                    };
                let http_method = (!entry.grpc)
                    .then(|| {
                        entry
                            .matcher
                            .method
                            .as_ref()
                            .and_then(|m| m.as_str())
                            .map(str::to_owned)
                    })
                    .flatten();
                // Pre-deduplicate headers & query params once at index build time
                // (Gateway API v1.6.1 first-match-wins), eliminating per-request BTreeSet heap allocs.
                let mut headers = Vec::with_capacity(entry.matcher.headers.len());
                for h in &entry.matcher.headers {
                    let lower = h.name.to_ascii_lowercase();
                    if headers
                        .iter()
                        .any(|existing: &NamedPredicate| existing.name == lower)
                    {
                        continue;
                    }
                    let matcher = if h.type_ == "RegularExpression" {
                        match crate::regex_util::BoundedRegex::compile(&h.value, false) {
                            Ok(re) => ValueMatch::Regex(re),
                            Err(_) => ValueMatch::Never,
                        }
                    } else {
                        ValueMatch::Exact(h.value.clone())
                    };
                    headers.push(NamedPredicate {
                        name: lower,
                        matcher,
                    });
                }
                let mut queries = Vec::with_capacity(entry.matcher.query_params.len());
                for q in &entry.matcher.query_params {
                    if queries
                        .iter()
                        .any(|existing: &NamedPredicate| existing.name == q.name)
                    {
                        continue;
                    }
                    let matcher = if q.type_ == "RegularExpression" {
                        match crate::regex_util::BoundedRegex::compile(&q.value, false) {
                            Ok(re) => ValueMatch::Regex(re),
                            Err(_) => ValueMatch::Never,
                        }
                    } else {
                        ValueMatch::Exact(q.value.clone())
                    };
                    queries.push(NamedPredicate {
                        name: q.name.clone(),
                        matcher,
                    });
                }
                Predicate {
                    priority: entry.priority(),
                    http_method,
                    grpc_is_regex,
                    grpc_exact_service,
                    grpc_exact_method,
                    grpc_service,
                    grpc_method,
                    headers,
                    queries,
                }
            })
            .collect();
        let mut index = Self {
            hosts: Hosts::new(hasher),
            paths: Vec::with_capacity(groups.len()),
            predicates,
        };
        for (host, mut raw) in groups {
            let (regex_set, regex_entries, max_regex_priority) = if raw.regex.len() >= 4 {
                raw.regex
                    .sort_unstable_by(|(a, _), (b, _)| index.compare(*b, *a, entries));
                let patterns: Vec<&str> = raw.regex.iter().map(|(_, p)| p.as_str()).collect();
                match regex::RegexSetBuilder::new(&patterns)
                    .size_limit(2 * 1024 * 1024)
                    .dfa_size_limit(2 * 1024 * 1024)
                    .build()
                {
                    Ok(set) => {
                        let max_prio = raw
                            .regex
                            .first()
                            .map(|(id, _)| index.predicates[*id].priority);
                        let ids = raw.regex.into_iter().map(|(id, _)| id).collect();
                        (Some(set), ids, max_prio)
                    }
                    Err(_) => {
                        raw.other.extend(raw.regex.into_iter().map(|(id, _)| id));
                        (None, Vec::new(), None)
                    }
                }
            } else {
                raw.other.extend(raw.regex.into_iter().map(|(id, _)| id));
                (None, Vec::new(), None)
            };
            let mut exact = new_fast_map(hasher);
            exact.reserve(raw.exact.len());
            for (k, ids) in raw.exact {
                exact.insert(k, Bucket::from_ids(ids, entries, &index, hasher));
            }
            let mut prefix = new_fast_map(hasher);
            prefix.reserve(raw.prefix.len());
            let mut min_prefix_len = usize::MAX;
            let mut max_prefix_len = 0usize;
            let mut has_trailing_slash_prefix = false;
            for (k, ids) in raw.prefix {
                min_prefix_len = min_prefix_len.min(k.len());
                max_prefix_len = max_prefix_len.max(k.len());
                has_trailing_slash_prefix |= k.ends_with('/');
                prefix.insert(k, Bucket::from_ids(ids, entries, &index, hasher));
            }
            let paths = Paths {
                exact,
                prefix,
                min_prefix_len,
                max_prefix_len,
                has_trailing_slash_prefix,
                regex_set,
                regex_entries,
                max_regex_priority,
                other: Bucket::from_ids(raw.other, entries, &index, hasher),
                tenants: raw.tenants,
            };
            index.hosts.insert(host, index.paths.len());
            index.paths.push(paths);
        }
        index
    }

    #[inline]
    fn compare(&self, a: usize, b: usize, entries: &[Entry]) -> Ordering {
        self.predicates[a]
            .priority
            .cmp(&self.predicates[b].priority)
            .then_with(|| entries[b].order.cmp(&entries[a].order))
            .then_with(|| a.cmp(&b))
    }

    fn select(&self, ids: &[usize], ctx: &SelectCtx<'_, '_>, best: &mut Option<usize>) {
        for &id in ids {
            if best.is_some_and(|previous| !self.compare(id, previous, ctx.entries).is_gt()) {
                break;
            }
            let entry = &ctx.entries[id];
            if let Some(owners) = ctx.allowed_tenants
                && entry
                    .route
                    .tenant
                    .as_ref()
                    .is_some_and(|t| !owners.contains(&t.name))
            {
                continue;
            }
            if entry.matcher.matches_verified(
                entry,
                ctx.input,
                &self.predicates[id],
                ctx.path_verified,
                ctx.grpc_parts,
            ) {
                *best = Some(id);
                break;
            }
        }
    }
}

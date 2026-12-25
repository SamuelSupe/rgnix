use super::{Entry, ListenerRoutes, PathMatch, RequestData, Route};
use std::{
    borrow::Cow,
    cell::OnceCell,
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet, HashMap, hash_map::RandomState},
    hash::{BuildHasher, Hasher},
    net::SocketAddr,
    sync::Arc,
};

type Query<'a> = Vec<(Cow<'a, str>, Cow<'a, str>)>;

#[derive(Clone, Copy)]
struct FastBuildHasher {
    seed: u64,
}

impl Default for FastBuildHasher {
    fn default() -> Self {
        let seed = RandomState::new().hash_one(0x9e37_79b9_7f4a_7c15u64);
        Self { seed }
    }
}

struct FastHasher(u64);

impl FastHasher {
    const K: u64 = 0x517c_c1b7_2722_0a95;

    #[inline]
    fn mix(&mut self, word: u64) {
        self.0 = (self.0.rotate_left(5) ^ word).wrapping_mul(Self::K);
    }
}

impl Hasher for FastHasher {
    #[inline]
    fn finish(&self) -> u64 {
        let mut h = self.0;
        h ^= h >> 33;
        h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
        h ^= h >> 33;
        h
    }

    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        self.mix(bytes.len() as u64);
        while bytes.len() >= 8 {
            let (chunk, rest) = bytes.split_at(8);
            self.mix(u64::from_ne_bytes(chunk.try_into().unwrap()));
            bytes = rest;
        }
        if bytes.len() >= 4 {
            let (chunk, rest) = bytes.split_at(4);
            self.mix(u64::from(u32::from_ne_bytes(chunk.try_into().unwrap())));
            bytes = rest;
        }
        if bytes.len() >= 2 {
            let (chunk, rest) = bytes.split_at(2);
            self.mix(u64::from(u16::from_ne_bytes(chunk.try_into().unwrap())));
            bytes = rest;
        }
        if let Some(&last) = bytes.first() {
            self.mix(u64::from(last));
        }
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.mix(i);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.mix(i as u64);
    }
}

impl BuildHasher for FastBuildHasher {
    type Hasher = FastHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FastHasher(self.seed)
    }
}

type FastMap<K, V> = HashMap<K, V, FastBuildHasher>;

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
    by_header: FastMap<String, FastMap<String, Vec<usize>>>,
    unindexed: Vec<usize>,
    max_priority: Option<Priority>,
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
        let mut bucket = Self {
            grpc_exact: new_fast_map(hasher),
            grpc_service: new_fast_map(hasher),
            grpc_any: Vec::new(),
            single_query: None,
            by_query: new_fast_map(hasher),
            by_header: new_fast_map(hasher),
            unindexed: Vec::new(),
            max_priority: None,
            has_grpc: false,
            empty: ids.is_empty(),
        };
        if ids.is_empty() {
            return bucket;
        }
        let mut http_ids = Vec::new();
        for id in ids {
            let prio = index.predicates[id].priority;
            bucket.max_priority = Some(bucket.max_priority.map_or(prio, |cur| cur.max(prio)));
            let entry = &entries[id];
            if entry.grpc {
                bucket.has_grpc = true;
                let pred = &index.predicates[id];
                if pred.grpc_is_regex {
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
                    (Some(s), None) => bucket.grpc_service.entry(s.into()).or_default().push(id),
                    _ => bucket.grpc_any.push(id),
                }
            } else {
                http_ids.push(id);
            }
        }
        if http_ids.len() > 16 {
            for id in http_ids {
                let pred = &index.predicates[id];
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
                    bucket
                        .by_query
                        .entry(qname.to_owned())
                        .or_insert_with(|| new_fast_map(hasher))
                        .entry(qval.to_owned())
                        .or_default()
                        .push(id);
                } else if let Some((hname, hval)) = active_exact_header {
                    bucket
                        .by_header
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
        for m in bucket.by_header.values_mut() {
            for v in m.values_mut() {
                sort_ids(v);
            }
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
                    && let Some(ids) = self.grpc_service.get(svc)
                {
                    listener.select(ids, &ctx, best);
                }
            }
            if !self.grpc_any.is_empty() {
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
        if !self.by_header.is_empty() {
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
    pub grpc_service: Option<crate::regex_util::BoundedRegex>,
    pub grpc_method: Option<crate::regex_util::BoundedRegex>,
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
                if let Some(bucket) = paths.prefix.get(&request.path) {
                    bucket.select(listener, entries, &input, allowed_tenants, true, &mut best);
                }
                if best.is_none() {
                    for (slash, _) in request.path.match_indices('/').rev() {
                        if slash == 0 {
                            continue;
                        }
                        // Check both trailing-slash (`/api/`) and segment (`/api`) prefix buckets
                        // in strictly decreasing prefix-length order; first hit outranks all shorter prefixes.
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
                match &entry.route.matcher {
                    PathMatch::Exact(path) => paths.exact.entry(path.clone()).or_default().push(id),
                    PathMatch::GatewayPrefix(path) if path != "/" => {
                        paths.prefix.entry(path.clone()).or_default().push(id)
                    }
                    PathMatch::IngressPrefix(path) if !path.trim_end_matches('/').is_empty() => {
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
                let grpc_is_regex = entry.grpc
                    && entry
                        .matcher
                        .method
                        .as_ref()
                        .and_then(|m| m.get("type"))
                        .and_then(|v| v.as_str())
                        == Some("RegularExpression");
                let (grpc_exact_service, grpc_exact_method, grpc_service, grpc_method) =
                    if entry.grpc {
                        if grpc_is_regex {
                            (
                                None,
                                None,
                                entry
                                    .matcher
                                    .method
                                    .as_ref()
                                    .and_then(|m| m.get("service"))
                                    .and_then(|v| v.as_str())
                                    .and_then(|p| {
                                        crate::regex_util::BoundedRegex::compile(p, false).ok()
                                    }),
                                entry
                                    .matcher
                                    .method
                                    .as_ref()
                                    .and_then(|m| m.get("method"))
                                    .and_then(|v| v.as_str())
                                    .and_then(|p| {
                                        crate::regex_util::BoundedRegex::compile(p, false).ok()
                                    }),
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
            for (k, ids) in raw.prefix {
                prefix.insert(k, Bucket::from_ids(ids, entries, &index, hasher));
            }
            let paths = Paths {
                exact,
                prefix,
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

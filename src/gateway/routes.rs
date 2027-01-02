use crate::headers::HeaderExt;
mod index;

use super::spec::*;
use crate::{
    model::{PathMatch, Route},
    script::RequestData,
};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::{collections::BTreeSet, net::SocketAddr, sync::Arc};

#[derive(Clone, Default, Debug, Serialize)]
pub struct Policy {
    pub request_headers: Headers,
    pub response_headers: Headers,
    pub redirect: Option<Redirect>,
    pub rewrite: Option<Rewrite>,
    pub backends: Vec<(Option<String>, u32)>,
    pub listener_port: u16,
    pub mirror: Option<MirrorPolicy>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mirrors: Vec<MirrorPolicy>,
    pub cors: Option<crate::cors::CorsPolicy>,
    pub timeouts: super::timeouts::Budgets,
    /// Only HTTPRoute rule.retry allows status retries on an already tried address.
    pub native_retry: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct MirrorPolicy {
    pub backend: Option<String>,
    pub numerator: u32,
    pub denominator: u32,
}
impl Policy {
    #[inline]
    pub fn has_mirrors(&self) -> bool {
        self.mirror.is_some() || !self.mirrors.is_empty()
    }
    pub fn select(&self) -> Option<String> {
        if let [(backend, weight)] = self.backends.as_slice() {
            return (*weight > 0).then(|| backend.clone()).flatten();
        }
        let total: u64 = self.backends.iter().map(|(_, w)| u64::from(*w)).sum();
        if total == 0 {
            return None;
        }
        use rand::Rng;
        self.select_at(rand::thread_rng().gen_range(0..total))
    }
    pub(crate) fn select_at(&self, sample: u64) -> Option<String> {
        let total: u64 = self.backends.iter().map(|(_, w)| u64::from(*w)).sum();
        if total == 0 {
            return None;
        }
        let mut draw = sample % total;
        for (backend, weight) in &self.backends {
            if draw < u64::from(*weight) {
                return backend.clone();
            }
            draw -= u64::from(*weight);
        }
        None
    }
    pub fn location(
        &self,
        original_uri: &str,
        request: &RequestData,
        matcher: &PathMatch,
        tls: bool,
    ) -> Option<(u16, String)> {
        let redirect = self.redirect.as_ref()?;
        let scheme = redirect
            .scheme
            .as_deref()
            .unwrap_or(if tls { "https" } else { "http" });
        let host = redirect.hostname.as_deref().unwrap_or(&request.host);
        if host.trim().is_empty() {
            return None;
        }
        let formatted_host = if host.parse::<std::net::Ipv6Addr>().is_ok() {
            std::borrow::Cow::Owned(format!("[{host}]"))
        } else {
            std::borrow::Cow::Borrowed(host)
        };
        let port = redirect.port.unwrap_or_else(|| {
            if redirect.scheme.is_some() {
                if scheme == "https" { 443 } else { 80 }
            } else {
                self.listener_port
            }
        });
        let authority = if (scheme == "https" && port == 443) || (scheme == "http" && port == 80) {
            formatted_host.into_owned()
        } else {
            format!("{formatted_host}:{port}")
        };
        let path = redirect.path.as_ref().map_or_else(
            || {
                if original_uri.is_empty() {
                    crate::proxy::encode_path(&request.path)
                } else {
                    let raw = normalize_raw_path(raw_path_from_uri(original_uri));
                    crate::proxy::encode_configured_path(&raw)
                }
            },
            |p| p.apply_encoded_uri(original_uri, &request.path, matcher),
        );
        let query = if request.query.is_empty() {
            String::new()
        } else {
            format!("?{}", request.query)
        };
        Some((
            redirect.status_code.unwrap_or(302),
            format!("{scheme}://{authority}{path}{query}"),
        ))
    }
}

impl CompiledHeaders {
    fn apply(&self, map: &mut http::HeaderMap) {
        for name in &self.remove {
            map.remove(name);
        }
        for (name, value) in &self.set {
            map.insert(name.clone(), value.clone());
        }
        for (name, value) in &self.add {
            map.append(name.clone(), value.clone());
        }
    }
}

impl Headers {
    fn compile(&self) -> Result<CompiledHeaders> {
        ensure!(
            self.set.len() + self.add.len() + self.remove.len() <= 64,
            "too many header operations"
        );
        let mut names = BTreeSet::new();
        let check_name =
            |raw: &str, names: &mut BTreeSet<String>| -> Result<http::header::HeaderName> {
                let parsed = http::header::HeaderName::from_bytes(raw.as_bytes())?;
                let lower = parsed.as_str();
                ensure!(
                    ![
                        "host",
                        "content-length",
                        "transfer-encoding",
                        "connection",
                        "upgrade",
                        "te",
                        "trailer",
                        "keep-alive",
                        "proxy-connection"
                    ]
                    .contains(&lower),
                    "header {lower} is transport-managed"
                );
                ensure!(names.insert(lower.to_owned()), "duplicate header operation");
                Ok(parsed)
            };
        let mut parse_pair = |h: &Header| -> Result<(http::header::HeaderName, http::HeaderValue)> {
            let name = check_name(&h.name, &mut names)?;
            ensure!(h.value.len() <= 8192, "header value exceeds 8 KiB");
            Ok((name, http::HeaderValue::from_str(&h.value)?))
        };
        let set = self
            .set
            .iter()
            .map(&mut parse_pair)
            .collect::<Result<Vec<_>>>()?;
        let add = self
            .add
            .iter()
            .map(&mut parse_pair)
            .collect::<Result<Vec<_>>>()?;
        let remove = self
            .remove
            .iter()
            .map(|raw| check_name(raw, &mut names))
            .collect::<Result<Vec<_>>>()?;
        Ok(CompiledHeaders { remove, set, add })
    }
    pub fn validate(&self) -> Result<()> {
        self.compile().map(|_| ())
    }
    pub(crate) fn validate_and_compile(&mut self) -> Result<()> {
        let compiled = self.compile()?;
        self.compiled = if self.is_empty() {
            None
        } else {
            Some(Arc::new(compiled))
        };
        Ok(())
    }
    fn apply(&self, headers: &mut impl HeaderExt) -> crate::error::Result<()> {
        if self.is_empty() {
            return Ok(());
        }
        if let Some(compiled) = &self.compiled {
            compiled.apply(headers.headers_mut());
            return Ok(());
        }
        for name in &self.remove {
            headers.remove_header(name);
        }
        for h in &self.set {
            headers.insert_header(h.name.as_str(), h.value.as_bytes())?;
        }
        for h in &self.add {
            headers.append_header(h.name.as_str(), h.value.as_bytes())?;
        }
        Ok(())
    }
    pub fn is_empty(&self) -> bool {
        self.set.is_empty() && self.add.is_empty() && self.remove.is_empty()
    }
    pub fn apply_map(&self, headers: &mut http::HeaderMap) {
        if self.is_empty() {
            return;
        }
        if let Some(compiled) = &self.compiled {
            compiled.apply(headers);
            return;
        }
        for name in &self.remove {
            if let Ok(name) = http::header::HeaderName::from_bytes(name.as_bytes()) {
                headers.remove(&name);
            }
        }
        for h in &self.set {
            if let (Ok(name), Ok(value)) = (
                http::header::HeaderName::from_bytes(h.name.as_bytes()),
                http::header::HeaderValue::from_str(&h.value),
            ) {
                headers.insert(name, value);
            }
        }
        for h in &self.add {
            if let (Ok(name), Ok(value)) = (
                http::header::HeaderName::from_bytes(h.name.as_bytes()),
                http::header::HeaderValue::from_str(&h.value),
            ) {
                headers.append(name, value);
            }
        }
    }
    pub fn request(&self, headers: &mut crate::headers::RequestHeader) -> crate::error::Result<()> {
        self.apply(headers)
    }
    pub fn response(
        &self,
        headers: &mut crate::headers::ResponseHeader,
    ) -> crate::error::Result<()> {
        self.apply(headers)
    }
}
impl PathModifier {
    pub fn validate(&self, prefix: bool) -> Result<()> {
        let path = match self.type_.as_str() {
            "ReplaceFullPath" if self.replace_prefix_match.is_none() => {
                self.replace_full_path.as_deref()
            }
            "ReplacePrefixMatch" if prefix && self.replace_full_path.is_none() => {
                self.replace_prefix_match.as_deref()
            }
            _ => None,
        }
        .context("invalid path modifier or ReplacePrefixMatch without PathPrefix")?;
        ensure!(
            path.starts_with('/') && !path.contains(['?', '#', '\r', '\n']) && path.len() <= 1024,
            "invalid replacement path"
        );
        Ok(())
    }
    pub fn apply(&self, path: &str, matcher: &PathMatch) -> String {
        if let Some(full) = &self.replace_full_path {
            return full.clone();
        }
        let prefix = self.replace_prefix_match.as_deref().unwrap_or("/");
        let suffix = path
            .strip_prefix(matcher.path().trim_end_matches('/'))
            .unwrap_or("");
        if suffix.is_empty() {
            return prefix.to_owned();
        }
        format!(
            "{}/{}",
            prefix.trim_end_matches('/'),
            suffix.trim_start_matches('/')
        )
    }
    pub fn apply_encoded(&self, path: &str, matcher: &PathMatch) -> String {
        if let Some(full) = &self.replace_full_path {
            return crate::proxy::encode_configured_path(full);
        }
        let prefix = self.replace_prefix_match.as_deref().unwrap_or("/");
        let suffix = path
            .strip_prefix(matcher.path().trim_end_matches('/'))
            .unwrap_or("");
        if suffix.is_empty() {
            return crate::proxy::encode_configured_path(prefix);
        }
        format!(
            "{}/{}",
            crate::proxy::encode_configured_path(prefix.trim_end_matches('/')),
            crate::proxy::encode_path(suffix.trim_start_matches('/'))
        )
    }
    pub fn apply_encoded_uri(
        &self,
        original_uri: &str,
        decoded_path: &str,
        matcher: &PathMatch,
    ) -> String {
        if let Some(full) = &self.replace_full_path {
            return crate::proxy::encode_configured_path(full);
        }
        let prefix = self.replace_prefix_match.as_deref().unwrap_or("/");
        let match_prefix = matcher.path().trim_end_matches('/');
        if !original_uri.is_empty() {
            let raw_path = normalize_raw_path(raw_path_from_uri(original_uri));
            if let Some(raw_suffix) = strip_raw_prefix(&raw_path, match_prefix) {
                if raw_suffix.is_empty() {
                    return crate::proxy::encode_configured_path(prefix);
                }
                return format!(
                    "{}/{}",
                    crate::proxy::encode_configured_path(prefix.trim_end_matches('/')),
                    crate::proxy::encode_configured_path(raw_suffix.trim_start_matches('/'))
                );
            }
        }
        self.apply_encoded(decoded_path, matcher)
    }
}

fn raw_path_from_uri(original_uri: &str) -> &str {
    let without_query = original_uri
        .split_once('?')
        .map_or(original_uri, |(path, _)| path);
    if without_query.starts_with('/') {
        return without_query;
    }
    if let Some(after_scheme) = without_query.find("://").map(|i| &without_query[i + 3..]) {
        return after_scheme
            .find('/')
            .map_or("/", |slash| &after_scheme[slash..]);
    }
    "/"
}

fn is_single_dot(seg: &str) -> bool {
    seg == "." || seg.eq_ignore_ascii_case("%2e")
}

fn is_double_dot(seg: &str) -> bool {
    seg == ".."
        || seg.eq_ignore_ascii_case("%2e%2e")
        || seg.eq_ignore_ascii_case(".%2e")
        || seg.eq_ignore_ascii_case("%2e.")
}

fn normalize_raw_path(raw_path: &str) -> std::borrow::Cow<'_, str> {
    let has_dots = raw_path.contains("//")
        || raw_path
            .split('/')
            .any(|seg| is_single_dot(seg) || is_double_dot(seg));
    if !has_dots {
        return std::borrow::Cow::Borrowed(raw_path);
    }
    let trailing_slash = raw_path.len() > 1 && raw_path.ends_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw_path.split('/') {
        if seg.is_empty() || is_single_dot(seg) {
            continue;
        }
        if is_double_dot(seg) {
            parts.pop();
            continue;
        }
        parts.push(seg);
    }
    let mut out = format!("/{}", parts.join("/"));
    if trailing_slash && out.len() > 1 {
        out.push('/');
    }
    std::borrow::Cow::Owned(out)
}

fn strip_raw_prefix<'a>(raw_path: &'a str, match_prefix: &str) -> Option<&'a str> {
    if match_prefix.is_empty() {
        return Some(raw_path);
    }
    if let Some(rest) = raw_path.strip_prefix(match_prefix)
        && (rest.is_empty() || rest.starts_with('/'))
    {
        return Some(rest);
    }
    let raw = raw_path.as_bytes();
    let target = match_prefix.as_bytes();
    let mut ri = 0usize;
    let mut ti = 0usize;
    while ti < target.len() {
        if ri >= raw.len() {
            return None;
        }
        let (byte, next_ri) = if raw[ri] == b'%' && ri + 2 < raw.len() {
            let hi = (raw[ri + 1] as char).to_digit(16)?;
            let lo = (raw[ri + 2] as char).to_digit(16)?;
            (((hi << 4) | lo) as u8, ri + 3)
        } else {
            (raw[ri], ri + 1)
        };
        if byte != target[ti] {
            return None;
        }
        ri = next_ri;
        ti += 1;
    }
    let rest = &raw_path[ri..];
    if rest.is_empty() || rest.starts_with('/') {
        Some(rest)
    } else {
        None
    }
}

pub fn filters(rule: &Rule, port: u16, prefix: bool) -> Result<Policy> {
    let mut policy = Policy {
        listener_port: port,
        native_retry: rule.retry.is_some(),
        timeouts: rule
            .timeouts
            .as_ref()
            .map(super::timeouts::Timeouts::budgets)
            .transpose()?
            .unwrap_or_default(),
        ..Default::default()
    };
    let mut seen = BTreeSet::new();
    for filter in &rule.filters {
        if filter.type_ != "RequestMirror" {
            ensure!(seen.insert(&filter.type_), "repeated filter type");
        }
        ensure!(
            usize::from(filter.request_header_modifier.is_some())
                + usize::from(filter.response_header_modifier.is_some())
                + usize::from(filter.request_redirect.is_some())
                + usize::from(filter.url_rewrite.is_some())
                + usize::from(filter.request_mirror.is_some())
                + usize::from(filter.cors.is_some())
                == 1,
            "filter must contain exactly one configuration"
        );
        match filter.type_.as_str() {
            "RequestHeaderModifier" => {
                policy.request_headers = filter
                    .request_header_modifier
                    .clone()
                    .context("missing requestHeaderModifier")?
            }
            "ResponseHeaderModifier" => {
                policy.response_headers = filter
                    .response_header_modifier
                    .clone()
                    .context("missing responseHeaderModifier")?
            }
            "RequestRedirect" => {
                policy.redirect = Some(
                    filter
                        .request_redirect
                        .clone()
                        .context("missing requestRedirect")?,
                )
            }
            "URLRewrite" => {
                policy.rewrite = Some(filter.url_rewrite.clone().context("missing urlRewrite")?)
            }
            "RequestMirror" => {
                let mirror = filter
                    .request_mirror
                    .as_ref()
                    .context("missing requestMirror")?;
                ensure!(
                    mirror.percent.is_none() || mirror.fraction.is_none(),
                    "mirror percent and fraction are mutually exclusive"
                );
                ensure!(
                    mirror.backend_ref.weight.is_none() && mirror.backend_ref.filters.is_empty(),
                    "mirror backendRef cannot have weight or filters"
                );
                let (numerator, denominator) = mirror
                    .fraction
                    .as_ref()
                    .map_or((mirror.percent.unwrap_or(100), 100), |f| {
                        (f.numerator, f.denominator.unwrap_or(100))
                    });
                ensure!(
                    (1..=1_000_000).contains(&denominator)
                        && numerator <= denominator
                        && mirror.percent.is_none_or(|p| p <= 100),
                    "invalid mirror fraction or percent"
                );
                ensure!(
                    policy.mirrors.len() < 4,
                    "at most 4 RequestMirror filters are supported per rule"
                );
                let mp = MirrorPolicy {
                    backend: None,
                    numerator,
                    denominator,
                };
                if policy.mirror.is_none() {
                    policy.mirror = Some(mp.clone());
                }
                policy.mirrors.push(mp);
            }
            "CORS" => {
                let mut cors = filter.cors.clone().context("missing cors")?;
                cors.reflect_credentialed_wildcards = true;
                cors.validate()?;
                policy.cors = Some(cors);
            }
            _ => anyhow::bail!("unsupported filter {}", filter.type_),
        }
    }
    ensure!(
        policy.redirect.is_none() || policy.rewrite.is_none(),
        "RequestRedirect and URLRewrite are incompatible"
    );
    policy.request_headers.validate_and_compile()?;
    policy.response_headers.validate_and_compile()?;
    for path in policy
        .redirect
        .iter()
        .filter_map(|r| r.path.as_ref())
        .chain(policy.rewrite.iter().filter_map(|r| r.path.as_ref()))
    {
        path.validate(prefix)?;
    }
    for host in policy
        .redirect
        .iter()
        .filter_map(|r| r.hostname.as_deref())
        .chain(policy.rewrite.iter().filter_map(|r| r.hostname.as_deref()))
    {
        ensure!(
            !host.starts_with("*.") && valid_hostname(host),
            "invalid replacement hostname"
        );
    }
    if let Some(r) = &policy.redirect {
        ensure!(
            r.scheme
                .as_ref()
                .is_none_or(|s| s == "http" || s == "https"),
            "invalid redirect scheme"
        );
        ensure!(
            [301, 302, 303, 307, 308].contains(&r.status_code.unwrap_or(302)),
            "invalid redirect status"
        );
        ensure!(r.port != Some(0), "invalid redirect port");
    }
    Ok(policy)
}

#[derive(Clone, Default, Serialize)]
pub struct Routing {
    pub listeners: Vec<ListenerRoutes>,
    #[serde(skip)]
    index: Arc<index::Index>,
}
#[derive(Clone, Serialize)]
pub struct ListenerRoutes {
    pub address: SocketAddr,
    pub hostname: String,
    pub entries: Vec<Entry>,
}
#[derive(Clone, Serialize)]
pub struct Entry {
    pub hostname: String,
    pub matcher: Match,
    pub grpc: bool,
    pub order: (String, String, String, usize, usize),
    pub route_id: String,
    #[serde(skip)]
    pub route: Arc<Route>,
}

pub fn valid_hostname(host: &str) -> bool {
    let name = host.strip_prefix("*.").unwrap_or(host);
    !name.is_empty() && name.len() <= 253 && name.split('.').all(crate::tenancy::namespace_name)
}
pub fn host_rank(pattern: &str, host: &str) -> Option<usize> {
    if pattern.is_empty() {
        return Some(0);
    }
    if pattern == host {
        return Some(usize::MAX);
    }
    let suffix = pattern.strip_prefix("*.")?;
    host.strip_suffix(suffix)?
        .strip_suffix('.')
        .filter(|p| !p.is_empty())?;
    Some(suffix.len())
}
pub fn intersect(left: &str, right: &str) -> Option<String> {
    if left.is_empty() {
        return Some(right.into());
    }
    if right.is_empty() || host_rank(right, left).is_some() {
        return Some(left.into());
    }
    host_rank(left, right).map(|_| right.into())
}
impl Match {
    pub fn path_match(&self, grpc: bool) -> Result<PathMatch> {
        ensure!(
            self.headers.len() <= 16 && self.query_params.len() <= 16,
            "too many match predicates"
        );
        for m in self.headers.iter().chain(&self.query_params) {
            match m.type_.as_str() {
                "Exact" => {}
                "RegularExpression" => {
                    crate::regex_util::BoundedRegex::compile(&m.value, false)?;
                }
                other => anyhow::bail!("unsupported header/query match type {other}"),
            }
        }
        for m in &self.headers {
            http::header::HeaderName::from_bytes(m.name.as_bytes())?;
        }
        if grpc {
            ensure!(
                self.path.is_none() && self.query_params.is_empty(),
                "invalid GRPCRoute match"
            );
            if let Some(method) = &self.method {
                let object = method.as_object().context("invalid gRPC method match")?;
                ensure!(
                    object
                        .keys()
                        .all(|k| ["type", "service", "method"].contains(&k.as_str())),
                    "unknown gRPC match field"
                );
                let kind = method
                    .get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Exact");
                ensure!(
                    matches!(kind, "Exact" | "RegularExpression"),
                    "unsupported gRPC match type {kind}"
                );
                for key in ["service", "method"] {
                    if let Some(value) = object.get(key) {
                        let s = value.as_str().context("invalid gRPC method component")?;
                        ensure!(
                            !s.is_empty() && !s.contains('/'),
                            "invalid gRPC method component"
                        );
                        if kind == "RegularExpression" {
                            crate::regex_util::BoundedRegex::compile(s, false)?;
                        }
                    }
                }
            }
            return Ok(PathMatch::GatewayPrefix("/".into()));
        }
        if let Some(method) = &self.method {
            http::Method::from_bytes(method.as_str().context("invalid HTTP method")?.as_bytes())?;
        }
        let Some(path) = &self.path else {
            return Ok(PathMatch::GatewayPrefix("/".into()));
        };
        match path.type_.as_str() {
            "Exact" => {
                ensure!(
                    path.value.starts_with('/')
                        && !path.value.contains(['?', '#'])
                        && path.value.len() <= 1024,
                    "invalid path match"
                );
                Ok(PathMatch::Exact(path.value.clone()))
            }
            "PathPrefix" => {
                ensure!(
                    path.value.starts_with('/')
                        && !path.value.contains(['?', '#'])
                        && !path.value.contains("//")
                        && path.value.len() <= 1024,
                    "invalid path match"
                );
                Ok(PathMatch::GatewayPrefix(path.value.clone()))
            }
            "RegularExpression" => {
                let re = crate::regex_util::BoundedRegex::compile(&path.value, false)?;
                Ok(PathMatch::GatewayRegex(re))
            }
            other => anyhow::bail!("unsupported path match type {other}"),
        }
    }
    #[inline]
    fn matches_verified(
        &self,
        entry: &Entry,
        input: &index::Input<'_>,
        predicate: &index::Predicate,
        path_verified: bool,
        grpc_parts: Option<(&str, &str)>,
    ) -> bool {
        let request = input.request;
        if !path_verified && !entry.route.matcher.matches(&request.path) {
            return false;
        }
        if entry.grpc {
            if request.method != "POST"
                || !request.headers.get("content-type").is_some_and(|v| {
                    v.split([';', '+'])
                        .next()
                        .is_some_and(|t| t.trim().eq_ignore_ascii_case("application/grpc"))
                })
            {
                return false;
            }
            let Some((service, method)) = grpc_parts.or_else(|| {
                request
                    .path
                    .strip_prefix('/')
                    .and_then(|p| p.split_once('/'))
                    .filter(|(svc, meth)| {
                        !svc.is_empty() && !meth.is_empty() && !meth.contains('/')
                    })
            }) else {
                return false;
            };
            if let Some(matcher) = &predicate.grpc_service {
                let ok = match matcher {
                    index::ValueMatch::Regex(re) => re.is_match(service),
                    index::ValueMatch::Exact(val) => service == val.as_str(),
                    index::ValueMatch::Never => false,
                };
                if !ok {
                    return false;
                }
            } else if let Some(expected) = predicate.grpc_exact_service.as_deref()
                && expected != service
            {
                return false;
            }
            if let Some(matcher) = &predicate.grpc_method {
                let ok = match matcher {
                    index::ValueMatch::Regex(re) => re.is_match(method),
                    index::ValueMatch::Exact(val) => method == val.as_str(),
                    index::ValueMatch::Never => false,
                };
                if !ok {
                    return false;
                }
            } else if let Some(expected) = predicate.grpc_exact_method.as_deref()
                && expected != method
            {
                return false;
            }
        } else if let Some(expected) = predicate.http_method.as_deref()
            && expected != request.method
        {
            return false;
        }
        for h in &predicate.headers {
            let Some(actual) = request.headers.get(&h.name) else {
                return false;
            };
            let matched = match &h.matcher {
                index::ValueMatch::Exact(val) => actual == val.as_str(),
                index::ValueMatch::Regex(re) => re.is_match(actual),
                index::ValueMatch::Never => false,
            };
            if !matched {
                return false;
            }
        }
        match predicate.queries.as_slice() {
            [] => true,
            [q] => input
                .first_query_param(&q.name)
                .is_some_and(|value| match &q.matcher {
                    index::ValueMatch::Exact(expected) => value.as_ref() == expected.as_str(),
                    index::ValueMatch::Regex(re) => re.is_match(value.as_ref()),
                    index::ValueMatch::Never => false,
                }),
            queries => {
                let query = input.query();
                queries.iter().all(|q| {
                    query.iter().find(|(name, _)| name == &q.name).is_some_and(
                        |(_, value)| match &q.matcher {
                            index::ValueMatch::Exact(expected) => {
                                value.as_ref() == expected.as_str()
                            }
                            index::ValueMatch::Regex(re) => re.is_match(value.as_ref()),
                            index::ValueMatch::Never => false,
                        },
                    )
                })
            }
        }
    }
}
impl Entry {
    fn priority(&self) -> (u8, usize, usize, usize, usize) {
        let (length, _) = self.route.matcher.rank();
        let mut tier = self.route.matcher.gateway_tier();
        // Per Gateway API spec, RegularExpression path matches do not rank by regex length.
        let path_len = if self.route.matcher.is_regex() {
            0
        } else {
            length
        };
        let method = if self.grpc {
            let is_regex = self
                .matcher
                .method
                .as_ref()
                .and_then(|m| m.get("type"))
                .and_then(|v| v.as_str())
                == Some("RegularExpression");
            let count = self.matcher.method.as_ref().map_or(0, |m| {
                usize::from(m.get("service").is_some()) + usize::from(m.get("method").is_some())
            });
            // Gateway API v1.6.1 GRPCRoute: Exact method matches strictly outrank
            // RegularExpression method matches.
            if is_regex && count > 0 {
                tier = 1;
            }
            count
        } else {
            usize::from(self.matcher.method.is_some())
        };
        // Count distinct header/query names so duplicate entries cannot pad priority.
        let distinct_headers = if self.matcher.headers.len() <= 1 {
            self.matcher.headers.len()
        } else {
            self.matcher
                .headers
                .iter()
                .map(|h| h.name.to_ascii_lowercase())
                .collect::<BTreeSet<_>>()
                .len()
        };
        let distinct_queries = if self.matcher.query_params.len() <= 1 {
            self.matcher.query_params.len()
        } else {
            self.matcher
                .query_params
                .iter()
                .map(|q| q.name.as_str())
                .collect::<BTreeSet<_>>()
                .len()
        };
        (tier, path_len, method, distinct_headers, distinct_queries)
    }
}
impl Routing {
    pub fn reindex(&mut self) {
        self.index = Arc::new(index::Index::build(&self.listeners));
    }
    pub fn route(&self, address: SocketAddr, request: &RequestData) -> Option<Arc<Route>> {
        self.index.route(&self.listeners, address, request)
    }
}

#[cfg(test)]
mod tests;

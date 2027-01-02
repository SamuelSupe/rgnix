use super::*;
use crate::{
    model::{Action, Route},
    proxy::planning::{Variables, outbound_uri_with_encoded},
    script::Edits,
};

pub(super) struct Preview<'a> {
    pub snapshot: &'a RuntimeSnapshot,
    pub listener: SocketAddr,
    pub route: &'a Route,
    pub request: &'a RequestData,
    pub edits: &'a Edits,
    pub backend: Option<String>,
    pub plugin_mirrors: &'a [String],
    pub original_uri: &'a str,
    pub original_peer: &'a str,
    pub scheme: &'a str,
    pub body_len: usize,
    pub sample: u64,
}
impl Preview<'_> {
    pub fn finish(self) -> Result<Value> {
        let variables = Variables {
            request: self.request,
            edits: self.edits,
            original_uri: self.original_uri,
            original_peer: self.original_peer,
            scheme: self.scheme,
            server_name: self
                .snapshot
                .hostless_server_name(self.listener)
                .unwrap_or(""),
            tls_protocol: "",
            tls_cipher: "",
            tls_curve: "",
        };
        let (backend, uri) = if let Some(backend) = self.backend {
            (
                self.route
                    .rollout
                    .as_ref()
                    .map_or_else(|| backend.clone(), |r| r.enforce(backend.clone())),
                None,
            )
        } else if let Some(policy) = &self.route.settings.gateway {
            if let Some((status, location)) = policy.location(
                self.original_uri,
                self.request,
                &self.route.matcher,
                self.scheme == "https",
            ) {
                return Ok(json!({"kind":"redirect", "status":status, "location":location}));
            }
            let Some(backend) = self.route.rollout.as_ref().map_or_else(
                || policy.select_at(self.sample),
                |r| Some(r.select_at(self.request, self.sample)),
            ) else {
                return Ok(json!({"kind":"unavailable","status":500}));
            };
            (backend, None)
        } else {
            match &self.route.action {
                Action::Proxy { backend, uri } => (
                    self.route.rollout.as_ref().map_or_else(
                        || backend.clone(),
                        |r| r.select_at(self.request, self.sample),
                    ),
                    uri.as_deref(),
                ),
                Action::Return { status, text } => {
                    return Ok(
                        json!({"kind":"return","status":status,"value":variables.expand(text,"")}),
                    );
                }
                Action::Static => {
                    return Ok(
                        json!({"kind":"static","root":self.route.settings.root,"path":self.request.path}),
                    );
                }
                Action::Unavailable => return Ok(json!({"kind":"unavailable","status":503})),
            }
        };
        let gateway_path = if self.edits.path.is_none() {
            self.route
                .settings
                .gateway
                .as_ref()
                .and_then(|p| p.rewrite.as_ref())
                .and_then(|r| r.path.as_ref())
                .map(|path| {
                    path.apply_encoded_uri(
                        self.original_uri,
                        &self.request.path,
                        &self.route.matcher,
                    )
                })
        } else {
            None
        };
        let target = outbound_uri_with_encoded(
            self.original_uri,
            self.request,
            self.edits,
            gateway_path.as_deref(),
            &self.route.matcher,
            uri,
        );
        let _: http::Uri = target.parse()?;
        let upstream = self
            .snapshot
            .backends
            .get(&backend)
            .ok_or_else(|| anyhow::anyhow!("selected backend unavailable"))?;
        let mut headers = self.request.headers.to_map();
        if let Some(connection) = headers.get("connection").cloned() {
            for token in connection.split(',') {
                headers.remove(&token.trim().to_ascii_lowercase());
            }
        }
        for name in crate::proxy::HOP_HEADER_NAMES {
            headers.remove(name);
        }
        if self.request.headers.get("te").is_some_and(|v| {
            v.split(',')
                .any(|v| v.trim().eq_ignore_ascii_case("trailers"))
        }) {
            headers.insert("te".into(), "trailers".into());
        }
        if let Some(policy) = &self.route.settings.gateway {
            let host = policy
                .rewrite
                .as_ref()
                .and_then(|r| r.hostname.as_ref())
                .unwrap_or(&self.request.host);
            headers.entry("host".into()).or_insert_with(|| host.clone());
            if policy
                .rewrite
                .as_ref()
                .is_some_and(|r| r.hostname.is_some())
            {
                headers.insert("host".into(), host.clone());
            }
            for name in &policy.request_headers.remove {
                headers.remove(&name.to_ascii_lowercase());
            }
            for h in &policy.request_headers.set {
                headers.insert(h.name.to_ascii_lowercase(), h.value.clone());
            }
            for h in &policy.request_headers.add {
                headers
                    .entry(h.name.to_ascii_lowercase())
                    .and_modify(|v| {
                        v.push_str(", ");
                        v.push_str(&h.value);
                    })
                    .or_insert_with(|| h.value.clone());
            }
        } else {
            headers.insert("host".into(), upstream.host_header.clone());
        }
        for (name, value) in &self.route.settings.request_headers {
            let value = variables.expand(value, &upstream.host_header);
            if value.is_empty() {
                headers.remove(&name.to_ascii_lowercase());
            } else {
                headers.insert(name.to_ascii_lowercase(), value);
            }
        }
        for op in &self.edits.headers {
            match op {
                crate::script::HeaderOp::Set(name, value) => {
                    headers.insert(name.clone(), value.clone());
                }
                crate::script::HeaderOp::Append(name, value) => {
                    headers
                        .entry(name.clone())
                        .and_modify(|v| {
                            v.push_str(", ");
                            v.push_str(value);
                        })
                        .or_insert_with(|| value.clone());
                }
                crate::script::HeaderOp::Remove(name) => {
                    headers.remove(name);
                }
            }
        }
        if self
            .request
            .headers
            .get("upgrade")
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
        {
            headers.insert("upgrade".into(), "websocket".into());
            headers.insert("connection".into(), "upgrade".into());
        }
        for (name, value) in &mut headers {
            if !matches!(
                name.as_str(),
                "host"
                    | "content-type"
                    | "content-length"
                    | "x-forwarded-for"
                    | "x-forwarded-proto"
                    | "x-real-ip"
                    | "te"
                    | "upgrade"
                    | "connection"
            ) {
                *value = "[redacted]".into();
            }
        }
        let grpc = self
            .request
            .headers
            .get("content-type")
            .is_some_and(|v| crate::headers::has_grpc_prefix(v.as_bytes()));
        let guard_cap = self
            .route
            .settings
            .experiment
            .mirror_guard
            .as_ref()
            .map(|g| g.max_body_bytes);
        let mut mirrors: Vec<Value> = Vec::new();
        if let Some(rollout) = self.route.rollout.as_ref() {
            for m in rollout.policy.all_mirrors() {
                let cap = guard_cap.map_or(m.max_body_bytes, |g| m.max_body_bytes.min(g));
                let protocol = grpc
                    || self
                        .request
                        .headers
                        .get("upgrade")
                        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
                let eligible = !protocol && self.body_len <= cap;
                mirrors.push(json!({"source":"rollout","backend":m.service,"eligible":eligible,"selected":eligible && self.sample % 100 < u64::from(m.percent),"percent":m.percent,"reason":if protocol {"streaming protocol"} else if self.body_len > cap {"body exceeds mirror cap"} else {"sampling"}}));
            }
        }
        if mirrors.is_empty()
            && let Some(policy) = self.route.settings.gateway.as_ref()
        {
            let mut seen = std::collections::HashSet::new();
            let cap = guard_cap.unwrap_or_else(crate::proxy::mirror::default_gw_mirror_body_bytes);
            let protocol = grpc || self.request.headers.contains_key("upgrade");
            for m in policy.mirrors.iter().chain(policy.mirror.iter()) {
                let key = (m.backend.clone(), m.numerator, m.denominator);
                if !seen.insert(key) {
                    continue;
                }
                let eligible = m.backend.is_some() && !protocol && self.body_len <= cap;
                mirrors.push(json!({"source":"gateway","backend":m.backend,"eligible":eligible,"selected":eligible && self.sample % u64::from(m.denominator) < u64::from(m.numerator),"fraction":{"numerator":m.numerator,"denominator":m.denominator},"reason":if m.backend.is_none() {"unresolved mirror reference"} else if protocol {"streaming protocol"} else if self.body_len > cap {"body exceeds mirror cap"} else {"sampling"}}));
            }
        }
        for alias in self.plugin_mirrors {
            let resolved = self.route.allowed_backends.get(alias).cloned();
            let cap = guard_cap.unwrap_or_else(crate::proxy::mirror::default_gw_mirror_body_bytes);
            let protocol = grpc || self.request.headers.contains_key("upgrade");
            let eligible = resolved.is_some() && !protocol && self.body_len <= cap;
            mirrors.push(json!({"source":"plugin","alias":alias,"backend":resolved,"eligible":eligible,"selected":eligible,"reason":if resolved.is_none() {"unresolved mirror reference"} else if protocol {"streaming protocol"} else if self.body_len > cap {"body exceeds mirror cap"} else {"staged"}}));
        }
        let mirror = mirrors.first().cloned();
        Ok(
            json!({"kind":"proxy","backend":backend,"uri":target,"headers":headers,"backend_state":upstream.diagnostic(),"traffic":self.route.rollout.as_ref().map(|r|r.diagnostic()),"mirror":mirror,"mirrors":mirrors,"io_executed":false}),
        )
    }
}

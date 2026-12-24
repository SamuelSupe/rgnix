use super::{
    Exporter, propagation,
    record::{attribute, string_attribute},
};
use opentelemetry_proto::tonic::{
    common::v1::{KeyValue, any_value::Value},
    trace::v1::{Span, SpanFlags, Status, span::SpanKind, status::StatusCode},
};
use rand::RngCore;
use std::time::{SystemTime, UNIX_EPOCH};

pub struct Trace {
    pub trace_id: [u8; 16],
    pub span_id: [u8; 8],
    pub parent: [u8; 8],
    pub sampled: bool,
    pub enabled: bool,
    pub force_sampled: bool,
    start: u64,
    state: String,
    forwarded_parent: Option<String>,
    pub upstream: Option<ClientSpan>,
    custom_attributes: Vec<KeyValue>,
    experiment_attributes: Vec<KeyValue>,
}

pub struct ClientSpan {
    span: Span,
    enabled: bool,
    forwarded_parent: Option<String>,
    pub status: Option<u16>,
}

impl Trace {
    pub fn new(headers: &http::HeaderMap, ratio: Option<f64>) -> Option<Self> {
        let parent = propagation::extract(headers);
        if ratio.is_none() && parent.is_none() {
            return None;
        }
        let trace_id = parent.as_ref().map_or_else(random_id, |p| p.trace);
        let parent_id = parent.as_ref().map_or([0; 8], |p| p.parent);
        let enabled = ratio.is_some();
        let sampled = parent.as_ref().map_or_else(
            || rand::random::<f64>() < ratio.unwrap_or(0.0),
            |p| p.sampled,
        );
        Some(Self {
            trace_id,
            span_id: if enabled { random_id() } else { parent_id },
            parent: parent_id,
            sampled,
            enabled,
            force_sampled: false,
            start: now(),
            state: parent
                .as_ref()
                .map_or_else(String::new, |p| p.state.clone()),
            forwarded_parent: parent.filter(|_| !enabled).map(|p| p.header),
            upstream: None,
            custom_attributes: Vec::new(),
            experiment_attributes: Vec::new(),
        })
    }

    pub fn push_custom_attribute(&mut self, key: &str, value: &str) {
        if self.custom_attributes.len() < 8 {
            self.custom_attributes.push(string_attribute(key, value));
        }
    }

    pub fn set_experiment_attribute(&mut self, key: &str, value: &str) {
        if let Some(existing) = self
            .experiment_attributes
            .iter_mut()
            .find(|kv| kv.key == key)
        {
            *existing = string_attribute(key, value);
        } else if self.experiment_attributes.len() < 16 {
            self.experiment_attributes
                .push(string_attribute(key, value));
        }
    }

    /// Synthesize a force-sampled W3C trace context even when no OTLP exporter is
    /// configured and the incoming request carried no valid `traceparent`.
    pub fn new_forced_sample() -> Self {
        Self {
            trace_id: random_id(),
            span_id: random_id(),
            parent: [0; 8],
            sampled: true,
            enabled: false,
            force_sampled: true,
            start: now(),
            state: String::new(),
            forwarded_parent: None,
            upstream: None,
            custom_attributes: Vec::new(),
            experiment_attributes: Vec::new(),
        }
    }

    pub fn should_inject(&self) -> bool {
        self.enabled || self.force_sampled
    }

    pub fn force_sample(&mut self) {
        self.sampled = true;
        self.force_sampled = true;
        if let Some(up) = &mut self.upstream {
            up.force_sample();
        }
        if let Some(parent) = &mut self.forwarded_parent
            && parent.len() >= 55
            && parent.as_bytes()[52] == b'-'
            && let Ok(flags) = u8::from_str_radix(&parent[53..55], 16)
        {
            *parent = format!("{}{:02x}{}", &parent[..53], flags | 1, &parent[55..]);
        }
    }

    pub fn client(&self, method: &str, backend: &str, role: &str) -> ClientSpan {
        self.client_with_options(method, backend, role, false, false, &[])
    }

    pub fn client_with_options(
        &self,
        method: &str,
        backend: &str,
        role: &str,
        new_trace_id: bool,
        force_sample: bool,
        extra_attrs: &[(&str, &str)],
    ) -> ClientSpan {
        let trace_id = if new_trace_id {
            random_id()
        } else {
            self.trace_id
        };
        let id = if self.enabled || new_trace_id {
            random_id()
        } else {
            self.span_id
        };
        let sampled = self.sampled || force_sample;
        let mut attributes = method_attributes(method);
        attributes.push(string_attribute("rgnix.upstream.name", backend));
        attributes.push(string_attribute("rgnix.upstream.role", role));
        for (k, v) in extra_attrs {
            attributes.push(string_attribute(k, v));
        }
        let mut forwarded = if new_trace_id {
            None
        } else {
            self.forwarded_parent.clone()
        };
        if force_sample
            && let Some(parent) = &mut forwarded
            && parent.len() >= 55
            && parent.as_bytes()[52] == b'-'
            && let Ok(flags) = u8::from_str_radix(&parent[53..55], 16)
        {
            *parent = format!("{}{:02x}{}", &parent[..53], flags | 1, &parent[55..]);
        }
        ClientSpan {
            span: Span {
                trace_id: trace_id.to_vec(),
                span_id: id.to_vec(),
                parent_span_id: if new_trace_id {
                    Vec::new()
                } else {
                    self.span_id.to_vec()
                },
                trace_state: self.state.clone(),
                flags: u32::from(sampled) | SpanFlags::ContextHasIsRemoteMask as u32,
                name: format!("{} {role}", known_method(method)),
                kind: SpanKind::Client as i32,
                start_time_unix_nano: now(),
                attributes,
                ..Default::default()
            },
            enabled: self.enabled,
            forwarded_parent: forwarded,
            status: None,
        }
    }

    pub fn export(
        &self,
        exporter: &Exporter,
        route: (&str, Option<&str>),
        method: &str,
        result: (u16, Option<u16>),
        error: Option<&crate::error::Error>,
    ) {
        if !self.enabled || !self.sampled {
            return;
        }
        let (status, grpc_status) = result;
        let mut attributes = method_attributes(method);
        attributes.push(string_attribute("rgnix.route.id", route.0));
        if let Some(path) = route.1 {
            attributes.push(string_attribute("http.route", path));
        }
        attributes.push(attribute(
            "http.response.status_code",
            Value::IntValue(status.into()),
        ));
        grpc_attribute(&mut attributes, grpc_status);
        let transport_error = error
            .filter(|e| !matches!(e.etype(), crate::error::ErrorType::HTTPStatus(_)))
            .map(crate::telemetry::traffic::error_reason);
        let failure = transport_error.map(str::to_owned).or_else(|| {
            if status >= 500 {
                Some(status.to_string())
            } else {
                grpc_error(grpc_status)
            }
        });
        attributes.extend(self.experiment_attributes.iter().cloned());
        attributes.extend(self.custom_attributes.iter().cloned());
        let span_status = span_status(&mut attributes, failure);
        if let Some(client) = &self.upstream {
            client.export(
                exporter,
                error
                    .filter(|e| e.esource() == &crate::error::ErrorSource::Upstream)
                    .map(crate::telemetry::traffic::error_reason),
                grpc_status,
            );
        }
        exporter.span(Span {
            trace_id: self.trace_id.to_vec(),
            span_id: self.span_id.to_vec(),
            parent_span_id: if self.parent == [0; 8] {
                vec![]
            } else {
                self.parent.to_vec()
            },
            trace_state: self.state.clone(),
            flags: u32::from(self.sampled)
                | if self.parent == [0; 8] {
                    0
                } else {
                    SpanFlags::ContextHasIsRemoteMask as u32 | SpanFlags::ContextIsRemoteMask as u32
                },
            name: route.1.map_or_else(
                || known_method(method).into(),
                |p| format!("{} {p}", known_method(method)),
            ),
            kind: SpanKind::Server as i32,
            start_time_unix_nano: self.start,
            end_time_unix_nano: now().max(self.start),
            attributes,
            status: Some(span_status),
            ..Default::default()
        });
    }
}

impl ClientSpan {
    pub fn id(&self) -> String {
        hex(&self.span.span_id)
    }

    pub fn force_sample(&mut self) {
        self.span.flags |= 1;
        if let Some(parent) = &mut self.forwarded_parent
            && parent.len() >= 55
            && parent.as_bytes()[52] == b'-'
            && let Ok(flags) = u8::from_str_radix(&parent[53..55], 16)
        {
            *parent = format!("{}{:02x}{}", &parent[..53], flags | 1, &parent[55..]);
        }
    }

    pub fn set_attribute(&mut self, key: &str, value: &str) {
        if let Some(existing) = self.span.attributes.iter_mut().find(|kv| kv.key == key) {
            *existing = string_attribute(key, value);
        } else {
            self.span.attributes.push(string_attribute(key, value));
        }
    }

    pub fn inject(&self, headers: &mut http::HeaderMap) {
        let parent = self.forwarded_parent.clone().unwrap_or_else(|| {
            format!(
                "00-{}-{}-{:02x}",
                hex(&self.span.trace_id),
                self.id(),
                self.span.flags & 1
            )
        });
        headers.insert(
            "traceparent",
            parent.parse().expect("validated traceparent"),
        );
        headers.remove("tracestate");
        if !self.span.trace_state.is_empty() {
            headers.insert(
                "tracestate",
                self.span.trace_state.parse().expect("validated tracestate"),
            );
        }
    }

    pub fn export(&self, exporter: &Exporter, error: Option<&str>, grpc_status: Option<u16>) {
        if !self.enabled || self.span.flags & 1 == 0 {
            return;
        }
        let mut span = self.span.clone();
        span.end_time_unix_nano = now().max(span.start_time_unix_nano);
        if let Some(status) = self.status {
            span.attributes.push(attribute(
                "http.response.status_code",
                Value::IntValue(status.into()),
            ));
        }
        grpc_attribute(&mut span.attributes, grpc_status);
        let failure = error
            .map(str::to_owned)
            .or_else(|| self.status.filter(|s| *s >= 400).map(|s| s.to_string()))
            .or_else(|| grpc_error(grpc_status));
        span.status = Some(span_status(&mut span.attributes, failure));
        exporter.span(span);
    }
}

fn known_method(method: &str) -> &str {
    if [
        "CONNECT", "DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT", "TRACE",
    ]
    .contains(&method)
    {
        method
    } else {
        "_OTHER"
    }
}
fn method_attributes(method: &str) -> Vec<KeyValue> {
    let mut attributes = vec![string_attribute(
        "http.request.method",
        known_method(method),
    )];
    if known_method(method) == "_OTHER" {
        attributes.push(string_attribute("http.request.method_original", method));
    }
    attributes
}
fn grpc_attribute(attributes: &mut Vec<KeyValue>, status: Option<u16>) {
    if let Some(code) = status {
        attributes.push(attribute(
            "rpc.grpc.status_code",
            Value::IntValue(code.into()),
        ));
    }
}
fn grpc_error(status: Option<u16>) -> Option<String> {
    status.filter(|s| *s != 0).map(|s| format!("grpc_{s}"))
}
fn span_status(attributes: &mut Vec<KeyValue>, error: Option<String>) -> Status {
    let failed = error.is_some();
    if let Some(reason) = error {
        attributes.push(string_attribute("error.type", &reason));
    }
    Status {
        code: if failed {
            StatusCode::Error
        } else {
            StatusCode::Unset
        } as i32,
        message: String::new(),
    }
}
fn random_id<const N: usize>() -> [u8; N] {
    let mut id = [0; N];
    loop {
        rand::thread_rng().fill_bytes(&mut id);
        if id != [0; N] {
            return id;
        }
    }
}
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .min(u64::MAX as u128) as u64
}
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

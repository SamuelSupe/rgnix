#[cfg(feature = "otlp")]
use super::record::{attribute, string_attribute};
use super::{Exporter, propagation};
#[cfg(feature = "otlp")]
use opentelemetry_proto::tonic::{
    common::v1::{KeyValue, any_value::Value},
    trace::v1::{Span, SpanFlags, Status, span::SpanKind, status::StatusCode},
};
use rand::RngCore;
#[cfg(feature = "otlp")]
use std::borrow::Cow;
use std::time::{SystemTime, UNIX_EPOCH};

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

pub struct Trace {
    pub trace_id: [u8; 16],
    pub span_id: [u8; 8],
    pub parent: [u8; 8],
    pub sampled: bool,
    pub enabled: bool,
    pub force_sampled: bool,
    start: u64,
    state: String,
    forwarded_parent: Option<http::HeaderValue>,
    pub upstream: Option<ClientSpan>,
    #[cfg(feature = "otlp")]
    custom_attributes: Vec<KeyValue>,
    #[cfg(feature = "otlp")]
    experiment_attributes: Vec<KeyValue>,
}

#[cfg(feature = "otlp")]
struct ClientSpanExport {
    parent_span_id: Option<[u8; 8]>,
    method: Cow<'static, str>,
    backend: String,
    role: Cow<'static, str>,
    start_time_unix_nano: u64,
    extra_attributes: Vec<KeyValue>,
}

pub struct ClientSpan {
    trace_id: [u8; 16],
    span_id: [u8; 8],
    flags: u8,
    trace_state: String,
    forwarded_parent: Option<http::HeaderValue>,
    #[cfg(feature = "otlp")]
    export: Option<Box<ClientSpanExport>>,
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
            start: if enabled { now() } else { 0 },
            state: parent
                .as_ref()
                .map_or_else(String::new, |p| p.state.clone()),
            forwarded_parent: parent.filter(|_| !enabled).map(|p| p.header),
            upstream: None,
            #[cfg(feature = "otlp")]
            custom_attributes: Vec::new(),
            #[cfg(feature = "otlp")]
            experiment_attributes: Vec::new(),
        })
    }

    #[cfg(feature = "otlp")]
    pub fn push_custom_attribute(&mut self, key: &str, value: &str) {
        static CAP: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
        let cap = *CAP.get_or_init(|| {
            crate::runtime::env_parse_clamped("OTEL_SPAN_ATTRIBUTE_COUNT_LIMIT", 128usize, 1, 256)
        });
        if self.custom_attributes.len() < cap {
            self.custom_attributes.push(string_attribute(key, value));
        }
    }

    #[cfg(not(feature = "otlp"))]
    pub fn push_custom_attribute(&mut self, _key: &str, _value: &str) {}

    #[cfg(feature = "otlp")]
    pub fn set_experiment_attribute(&mut self, key: &str, value: &str) {
        upsert_attr(&mut self.experiment_attributes, key, value, Some(16));
    }

    #[cfg(not(feature = "otlp"))]
    pub fn set_experiment_attribute(&mut self, _key: &str, _value: &str) {}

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
            #[cfg(feature = "otlp")]
            custom_attributes: Vec::new(),
            #[cfg(feature = "otlp")]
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
        force_sample_traceparent(&mut self.forwarded_parent);
    }

    pub fn client(&self, method: &str, backend: &str, role: &str) -> ClientSpan {
        self.client_with_options(method, backend, role, false, false, &[])
    }

    #[allow(unused_variables)]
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
        let mut forwarded = if new_trace_id {
            None
        } else {
            self.forwarded_parent.clone()
        };
        if force_sample {
            force_sample_traceparent(&mut forwarded);
        }
        #[cfg(feature = "otlp")]
        let export = self.enabled.then(|| {
            let mut extra_attributes = Vec::with_capacity(extra_attrs.len());
            for &(k, v) in extra_attrs {
                extra_attributes.push(string_attribute(k, v));
            }
            Box::new(ClientSpanExport {
                parent_span_id: (!new_trace_id).then_some(self.span_id),
                method: cow_method(method),
                backend: backend.to_owned(),
                role: cow_role(role),
                start_time_unix_nano: now(),
                extra_attributes,
            })
        });
        ClientSpan {
            trace_id,
            span_id: id,
            flags: u8::from(sampled),
            trace_state: self.state.clone(),
            forwarded_parent: forwarded,
            #[cfg(feature = "otlp")]
            export,
            status: None,
        }
    }

    #[cfg(not(feature = "otlp"))]
    pub fn export(
        &self,
        _exporter: &Exporter,
        _route: (&str, Option<&str>),
        _method: &str,
        _result: (u16, Option<u16>),
        _error: Option<&crate::error::Error>,
    ) {
        let _ = self.start;
    }

    #[cfg(feature = "otlp")]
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
        hex(&self.span_id)
    }

    pub fn force_sample(&mut self) {
        self.flags |= 1;
        force_sample_traceparent(&mut self.forwarded_parent);
    }

    #[cfg(feature = "otlp")]
    pub fn set_attribute(&mut self, key: &str, value: &str) {
        if let Some(exp) = &mut self.export {
            upsert_attr(&mut exp.extra_attributes, key, value, None);
        }
    }

    #[cfg(not(feature = "otlp"))]
    pub fn set_attribute(&mut self, _key: &str, _value: &str) {}

    pub fn inject(&self, headers: &mut http::HeaderMap) {
        let value = if let Some(parent) = &self.forwarded_parent {
            parent.clone()
        } else {
            let mut buf = [0u8; 55];
            buf[0] = b'0';
            buf[1] = b'0';
            buf[2] = b'-';
            write_hex(&self.trace_id, &mut buf[3..35]);
            buf[35] = b'-';
            write_hex(&self.span_id, &mut buf[36..52]);
            buf[52] = b'-';
            buf[53] = b'0';
            buf[54] = if (self.flags & 1) != 0 { b'1' } else { b'0' };
            http::HeaderValue::from_bytes(&buf).expect("validated traceparent")
        };
        headers.insert("traceparent", value);
        headers.remove("tracestate");
        if !self.trace_state.is_empty() {
            headers.insert(
                "tracestate",
                self.trace_state.parse().expect("validated tracestate"),
            );
        }
    }

    #[cfg(not(feature = "otlp"))]
    pub fn export(&self, _exporter: &Exporter, _error: Option<&str>, _grpc_status: Option<u16>) {}

    #[cfg(feature = "otlp")]
    pub fn export(&self, exporter: &Exporter, error: Option<&str>, grpc_status: Option<u16>) {
        let Some(exp) = self.export.as_deref() else {
            return;
        };
        if (self.flags & 1) == 0 {
            return;
        }
        let mut attributes = method_attributes(&exp.method);
        attributes.push(string_attribute("rgnix.upstream.name", &exp.backend));
        attributes.push(string_attribute("rgnix.upstream.role", &exp.role));
        for kv in &exp.extra_attributes {
            if let Some(existing) = attributes.iter_mut().find(|item| item.key == kv.key) {
                *existing = kv.clone();
            } else {
                attributes.push(kv.clone());
            }
        }
        if let Some(status) = self.status {
            attributes.push(attribute(
                "http.response.status_code",
                Value::IntValue(status.into()),
            ));
        }
        grpc_attribute(&mut attributes, grpc_status);
        let failure = error
            .map(str::to_owned)
            .or_else(|| self.status.filter(|s| *s >= 400).map(|s| s.to_string()))
            .or_else(|| grpc_error(grpc_status));
        let status = Some(span_status(&mut attributes, failure));
        exporter.span(Span {
            trace_id: self.trace_id.to_vec(),
            span_id: self.span_id.to_vec(),
            parent_span_id: exp.parent_span_id.map_or_else(Vec::new, |p| p.to_vec()),
            trace_state: self.trace_state.clone(),
            flags: u32::from(self.flags & 1) | SpanFlags::ContextHasIsRemoteMask as u32,
            name: format!("{} {}", known_method(&exp.method), exp.role),
            kind: SpanKind::Client as i32,
            start_time_unix_nano: exp.start_time_unix_nano,
            end_time_unix_nano: now().max(exp.start_time_unix_nano),
            attributes,
            status,
            ..Default::default()
        });
    }
}

fn force_sample_traceparent(forwarded: &mut Option<http::HeaderValue>) {
    if let Some(parent) = forwarded
        && let Ok(text) = parent.to_str()
        && text.len() >= 55
        && text.as_bytes()[52] == b'-'
        && let Ok(flags) = u8::from_str_radix(&text[53..55], 16)
    {
        let sampled = flags | 1;
        if sampled == flags {
            return;
        }
        let mut bytes = text.as_bytes().to_vec();
        bytes[53] = HEX_DIGITS[(sampled >> 4) as usize];
        bytes[54] = HEX_DIGITS[(sampled & 0x0f) as usize];
        if let Ok(next) = http::HeaderValue::from_bytes(&bytes) {
            *parent = next;
        }
    }
}

#[cfg(feature = "otlp")]
fn upsert_attr(attrs: &mut Vec<KeyValue>, key: &str, value: &str, limit: Option<usize>) {
    if let Some(existing) = attrs.iter_mut().find(|kv| kv.key == key) {
        *existing = string_attribute(key, value);
    } else if limit.is_none_or(|max| attrs.len() < max) {
        attrs.push(string_attribute(key, value));
    }
}

#[cfg(feature = "otlp")]
const STANDARD_METHODS: [&str; 9] = [
    "CONNECT", "DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT", "TRACE",
];

#[cfg(feature = "otlp")]
fn standard_method(method: &str) -> Option<&'static str> {
    STANDARD_METHODS.iter().copied().find(|&m| m == method)
}

#[cfg(feature = "otlp")]
fn cow_method(method: &str) -> Cow<'static, str> {
    standard_method(method)
        .map(Cow::Borrowed)
        .unwrap_or_else(|| Cow::Owned(method.to_owned()))
}

#[cfg(feature = "otlp")]
fn cow_role(role: &str) -> Cow<'static, str> {
    match role {
        "primary" => Cow::Borrowed("primary"),
        "mirror" => Cow::Borrowed("mirror"),
        "shadow" => Cow::Borrowed("shadow"),
        "fallback" => Cow::Borrowed("fallback"),
        "honeypot" => Cow::Borrowed("honeypot"),
        other => Cow::Owned(other.to_owned()),
    }
}

#[cfg(feature = "otlp")]
fn known_method(method: &str) -> &str {
    standard_method(method).unwrap_or("_OTHER")
}
#[cfg(feature = "otlp")]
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
#[cfg(feature = "otlp")]
fn grpc_attribute(attributes: &mut Vec<KeyValue>, status: Option<u16>) {
    if let Some(code) = status {
        attributes.push(attribute(
            "rpc.grpc.status_code",
            Value::IntValue(code.into()),
        ));
    }
}
#[cfg(feature = "otlp")]
fn grpc_error(status: Option<u16>) -> Option<String> {
    status.filter(|s| *s != 0).map(|s| format!("grpc_{s}"))
}
#[cfg(feature = "otlp")]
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
#[inline]
fn write_hex(bytes: &[u8], out: &mut [u8]) {
    for (i, &b) in bytes.iter().enumerate() {
        out[i * 2] = HEX_DIGITS[(b >> 4) as usize];
        out[i * 2 + 1] = HEX_DIGITS[(b & 0x0f) as usize];
    }
}

pub fn hex(bytes: &[u8]) -> String {
    let mut buf = vec![0u8; bytes.len() * 2];
    write_hex(bytes, &mut buf);
    // All bytes written by `write_hex` are ASCII hex digits (`0-9a-f`).
    String::from_utf8(buf).expect("ascii hex")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_and_client_span_inject_force_sample_preserve_w3c_format() {
        assert_eq!(hex(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
        // Pass-through traceparent with OTLP traces disabled (ratio = None).
        let mut incoming = http::HeaderMap::new();
        incoming.insert(
            "traceparent",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00"
                .parse()
                .unwrap(),
        );
        incoming.insert("tracestate", "vendor=abc".parse().unwrap());
        let mut trace = Trace::new(&incoming, None).unwrap();
        assert!(!trace.enabled);
        assert!(!trace.sampled);
        let mut client = trace.client("GET", "orders", "primary");
        let mut out = http::HeaderMap::new();
        client.inject(&mut out);
        assert_eq!(
            out["traceparent"],
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00"
        );
        assert_eq!(out["tracestate"], "vendor=abc");

        // Force sampling flips the sampled flag bit on both trace and client span.
        client.force_sample();
        trace.force_sample();
        let mut out_forced = http::HeaderMap::new();
        client.inject(&mut out_forced);
        assert_eq!(
            out_forced["traceparent"],
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
        );

        // Enabled tracing generates a fresh client span id and formats 55-byte traceparent.
        let enabled = Trace::new(&incoming, Some(0.0)).unwrap();
        assert!(enabled.enabled);
        let mut c2 = enabled.client("POST", "orders", "primary");
        c2.set_attribute("rgnix.test", "1");
        let mut out2 = http::HeaderMap::new();
        c2.inject(&mut out2);
        let tp = out2["traceparent"].to_str().unwrap();
        assert_eq!(tp.len(), 55);
        assert!(tp.starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-"));
        assert!(tp.ends_with("-00"));
        assert_eq!(&tp[36..52], c2.id());
        c2.force_sample();
        let mut out3 = http::HeaderMap::new();
        c2.inject(&mut out3);
        assert!(out3["traceparent"].to_str().unwrap().ends_with("-01"));
    }
}

use opentelemetry_proto::tonic::{
    common::v1::{AnyValue, KeyValue, any_value::Value},
    logs::v1::{LogRecord, SeverityNumber},
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Request-completion fields; no query, body, cookies or authorization headers are exported.
pub struct AccessRecord<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub host: &'a str,
    pub client: &'a str,
    pub protocol_version: &'a str,
    pub tls: bool,
    pub status: u16,
    pub response_bytes: usize,
    pub duration: Duration,
    pub route: &'a str,
    pub backend: Option<&'a str>,
    pub upstream: Option<std::net::SocketAddr>,
    pub config_hash: &'a str,
    pub config_version: u64,
    pub error_source: Option<&'a str>,
    pub trace: Option<&'a super::trace::Trace>,
    pub experiment_attrs: &'a [(String, String)],
}

impl AccessRecord<'_> {
    pub(super) fn into_log(self) -> LogRecord {
        let mut attributes = vec![
            string_attribute("http.request.method", self.method),
            string_attribute("url.path", truncate(self.path, 4096)),
            string_attribute("url.scheme", if self.tls { "https" } else { "http" }),
            string_attribute("server.address", self.host),
            string_attribute("client.address", self.client),
            string_attribute("network.protocol.name", "http"),
            string_attribute("network.protocol.version", self.protocol_version),
            attribute(
                "http.response.status_code",
                Value::IntValue(self.status.into()),
            ),
            attribute(
                "http.response.body.size",
                Value::IntValue(self.response_bytes.min(i64::MAX as usize) as i64),
            ),
            attribute(
                "rgnix.request.duration_ms",
                Value::DoubleValue(self.duration.as_secs_f64() * 1000.0),
            ),
            string_attribute("rgnix.route.id", self.route),
            string_attribute("rgnix.config.sha256", self.config_hash),
            attribute(
                "rgnix.config.version",
                Value::IntValue(self.config_version.min(i64::MAX as u64) as i64),
            ),
        ];
        if let Some(backend) = self.backend {
            attributes.push(string_attribute("rgnix.upstream.name", backend));
        }
        if let Some(upstream) = self.upstream {
            attributes.push(string_attribute(
                "rgnix.upstream.address",
                &upstream.to_string(),
            ));
        }
        if let Some(source) = self.error_source {
            attributes.push(string_attribute("rgnix.error.source", source));
        }
        for (k, v) in self.experiment_attrs {
            attributes.push(string_attribute(k, v));
        }
        if let Some(trace) = self.trace {
            if trace.enabled && trace.parent != [0; 8] {
                attributes.push(string_attribute(
                    "rgnix.parent_span_id",
                    &super::trace::hex(&trace.parent),
                ));
            }
            if trace.enabled
                && let Some(client) = &trace.upstream
            {
                attributes.push(string_attribute("rgnix.upstream.span_id", &client.id()));
            }
        }
        let severity = if self.status >= 500 || self.error_source.is_some() {
            SeverityNumber::Error
        } else if self.status >= 400 {
            SeverityNumber::Warn
        } else {
            SeverityNumber::Info
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
            .min(u64::MAX as u128) as u64;
        LogRecord {
            time_unix_nano: now,
            observed_time_unix_nano: now,
            severity_number: severity as i32,
            severity_text: match severity {
                SeverityNumber::Error => "ERROR",
                SeverityNumber::Warn => "WARN",
                _ => "INFO",
            }
            .into(),
            body: Some(AnyValue {
                value: Some(Value::StringValue("HTTP access".into())),
            }),
            attributes,
            trace_id: self.trace.map_or_else(Vec::new, |t| t.trace_id.to_vec()),
            span_id: self.trace.map_or_else(Vec::new, |t| t.span_id.to_vec()),
            flags: self.trace.map_or(0, |t| u32::from(t.sampled)),
            ..Default::default()
        }
    }
}

fn truncate(value: &str, limit: usize) -> &str {
    let mut end = value.len().min(limit);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}
fn attr_value_limit(key: &str) -> usize {
    static CONFIGURED: std::sync::OnceLock<Option<usize>> = std::sync::OnceLock::new();
    let custom = *CONFIGURED.get_or_init(|| {
        crate::runtime::env_parse_opt_clamped::<usize>(
            "OTEL_ATTRIBUTE_VALUE_LENGTH_LIMIT",
            64,
            65_536,
        )
    });
    if let Some(lim) = custom {
        return lim;
    }
    if key == "url.path" { 4096 } else { 1024 }
}

pub(super) fn string_attribute(key: &str, value: &str) -> KeyValue {
    attribute(
        key,
        Value::StringValue(truncate(value, attr_value_limit(key)).into()),
    )
}
pub(super) fn attribute(key: &str, value: Value) -> KeyValue {
    KeyValue {
        key: key.into(),
        value: Some(AnyValue { value: Some(value) }),
        ..Default::default()
    }
}

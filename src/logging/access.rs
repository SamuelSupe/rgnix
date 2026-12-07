use anyhow::{Result, ensure};
use serde::Serialize;
use serde_json::{Value, json};

#[derive(Clone, Debug, Serialize)]
pub struct Policy {
    pub json: bool,
    pub query: bool,
    pub client: bool,
    pub referer: bool,
    pub redact: Vec<String>,
    pub fields: Vec<String>,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            json: false,
            query: true,
            client: true,
            referer: true,
            redact: [
                "access_token",
                "token",
                "api_key",
                "apikey",
                "password",
                "secret",
                "authorization",
                "code",
            ]
            .map(str::to_owned)
            .to_vec(),
            fields: vec![],
        }
    }
}
impl Policy {
    pub fn validate_fields(&self) -> Result<()> {
        ensure!(
            self.fields.len() <= 20
                && self.fields.iter().all(|f| [
                    "timestamp",
                    "client",
                    "method",
                    "uri",
                    "protocol",
                    "status",
                    "bytes",
                    "referer",
                    "user_agent",
                    "route",
                    "backend",
                    "upstream",
                    "config",
                    "trace_id",
                    "span_id",
                    "parent_span_id",
                    "upstream_span_id",
                    "trace_sampled",
                    "grpc_status",
                    "ssl_protocol",
                    "ssl_cipher",
                    "ssl_curve"
                ]
                .contains(&f.as_str())),
            "unsupported access log field"
        );
        ensure!(
            self.redact.len() <= 64 && self.redact.iter().all(|s| !s.is_empty() && s.len() <= 128),
            "invalid query redaction keys"
        );
        Ok(())
    }
    pub fn uri(&self, value: &str) -> String {
        let Some((path, query)) = value.split_once('?') else {
            return value.into();
        };
        if !self.query {
            return path.into();
        }
        let mut out = String::with_capacity(value.len() + 16);
        out.push_str(path);
        out.push('?');
        for (idx, pair) in query.split('&').enumerate() {
            if idx > 0 {
                out.push('&');
            }
            let key = pair.split_once('=').map_or(pair, |p| p.0);
            let redact = if key.as_bytes().iter().any(|&b| b == b'%' || b == b'+') {
                let decoded = url::form_urlencoded::parse(key.as_bytes())
                    .next()
                    .map(|(k, _)| k)
                    .unwrap_or_default();
                self.redact
                    .iter()
                    .any(|r| r.eq_ignore_ascii_case(decoded.as_ref()))
            } else {
                self.redact.iter().any(|r| r.eq_ignore_ascii_case(key))
            };
            if redact {
                out.push_str(key);
                out.push_str("=[REDACTED]");
            } else {
                out.push_str(pair);
            }
        }
        out
    }

    pub fn render(&self, mut value: Value) -> String {
        if let Some(uri) = value["uri"].as_str() {
            let redacted = self.uri(uri);
            if redacted != uri {
                value["uri"] = json!(redacted);
            }
        }
        if let Some(uri) = value["referer"].as_str() {
            if !self.referer {
                if uri != "-" {
                    value["referer"] = json!("-");
                }
            } else {
                let redacted = self.uri(uri);
                if redacted != uri {
                    value["referer"] = json!(redacted);
                }
            }
        }
        if !self.client {
            value["client"] = json!("-");
        }
        if self.json {
            if !self.fields.is_empty() {
                value
                    .as_object_mut()
                    .unwrap()
                    .retain(|k, _| self.fields.contains(k));
            }
            return value.to_string();
        }
        let mut out = String::with_capacity(256);
        write_value_escaped(&mut out, &value["client"]);
        out.push_str(" - - [");
        write_value_escaped(&mut out, &value["timestamp"]);
        out.push_str("] \"");
        write_value_escaped(&mut out, &value["method"]);
        out.push(' ');
        write_value_escaped(&mut out, &value["uri"]);
        out.push(' ');
        write_value_escaped(&mut out, &value["protocol"]);
        out.push_str("\" ");
        write_value_escaped(&mut out, &value["status"]);
        out.push(' ');
        write_value_escaped(&mut out, &value["bytes"]);
        out.push_str(" \"");
        write_value_escaped(&mut out, &value["referer"]);
        out.push_str("\" \"");
        write_value_escaped(&mut out, &value["user_agent"]);
        out.push_str("\" route=\"");
        write_value_escaped(&mut out, &value["route"]);
        out.push_str("\" backend=\"");
        write_value_escaped(&mut out, &value["backend"]);
        out.push_str("\" upstream=\"");
        write_value_escaped(&mut out, &value["upstream"]);
        out.push_str("\" config=\"");
        write_value_escaped(&mut out, &value["config"]);
        out.push_str("\" trace_id=\"");
        write_value_escaped(&mut out, &value["trace_id"]);
        out.push_str("\" span_id=\"");
        write_value_escaped(&mut out, &value["span_id"]);
        out.push_str("\" parent_span_id=\"");
        write_value_escaped(&mut out, &value["parent_span_id"]);
        out.push_str("\" upstream_span_id=\"");
        write_value_escaped(&mut out, &value["upstream_span_id"]);
        out.push_str("\" trace_sampled=");
        write_value_escaped(&mut out, &value["trace_sampled"]);
        out
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn render_combined(
        &self,
        timestamp: &str,
        client: &str,
        method: &str,
        uri: &str,
        protocol: &str,
        status: u16,
        bytes: usize,
        referer: &str,
        user_agent: &str,
        route: &str,
        backend: &str,
        upstream: &str,
        config: &str,
        trace_id: &str,
        span_id: &str,
        parent_span_id: &str,
        upstream_span_id: &str,
        trace_sampled: bool,
    ) -> String {
        use std::fmt::Write;
        let mut out = String::with_capacity(256);
        write_str_escaped(&mut out, if self.client { client } else { "-" });
        out.push_str(" - - [");
        write_str_escaped(&mut out, timestamp);
        out.push_str("] \"");
        write_str_escaped(&mut out, method);
        out.push(' ');
        if uri.contains('?') {
            let redacted = self.uri(uri);
            write_str_escaped(&mut out, &redacted);
        } else {
            write_str_escaped(&mut out, uri);
        }
        out.push(' ');
        write_str_escaped(&mut out, protocol);
        let _ = write!(&mut out, "\" {status} {bytes} \"");
        if !self.referer {
            out.push('-');
        } else if referer.contains('?') {
            let redacted = self.uri(referer);
            write_str_escaped(&mut out, &redacted);
        } else {
            write_str_escaped(&mut out, referer);
        }
        out.push_str("\" \"");
        write_str_escaped(&mut out, user_agent);
        out.push_str("\" route=\"");
        write_str_escaped(&mut out, route);
        out.push_str("\" backend=\"");
        write_str_escaped(&mut out, backend);
        out.push_str("\" upstream=\"");
        write_str_escaped(&mut out, upstream);
        out.push_str("\" config=\"");
        write_str_escaped(&mut out, config);
        out.push_str("\" trace_id=\"");
        write_str_escaped(&mut out, trace_id);
        out.push_str("\" span_id=\"");
        write_str_escaped(&mut out, span_id);
        out.push_str("\" parent_span_id=\"");
        write_str_escaped(&mut out, parent_span_id);
        out.push_str("\" upstream_span_id=\"");
        write_str_escaped(&mut out, upstream_span_id);
        out.push_str("\" trace_sampled=");
        out.push_str(if trace_sampled { "true" } else { "false" });
        out
    }
}

fn write_str_escaped(out: &mut String, text: &str) {
    // Fast path when no escaping or control characters exist.
    if !text
        .bytes()
        .any(|b| b == b'"' || b == b'\\' || b < 0x20 || b == 0x7f || b >= 0x80)
    {
        out.push_str(text);
        return;
    }
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
}

fn write_value_escaped(out: &mut String, value: &Value) {
    use std::fmt::Write;
    match value {
        Value::String(s) => write_str_escaped(out, s),
        Value::Number(n) => {
            let _ = write!(out, "{n}");
        }
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Null => out.push_str("null"),
        other => write_str_escaped(out, &other.to_string()),
    }
}

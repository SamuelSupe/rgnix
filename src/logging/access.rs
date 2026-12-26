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

pub(crate) struct AccessJsonFields<'a> {
    pub timestamp: &'a str,
    pub client: &'a str,
    pub method: &'a str,
    pub uri: &'a str,
    pub protocol: &'a str,
    pub status: u16,
    pub bytes: usize,
    pub referer: &'a str,
    pub user_agent: &'a str,
    pub route: &'a str,
    pub backend: &'a str,
    pub upstream: &'a str,
    pub config: &'a str,
    pub trace_id: &'a str,
    pub span_id: &'a str,
    pub parent_span_id: &'a str,
    pub upstream_span_id: &'a str,
    pub trace_sampled: bool,
    pub grpc_status: Option<u16>,
    pub ssl_protocol: &'a str,
    pub ssl_cipher: &'a str,
    pub ssl_curve: &'a str,
    pub traffic_type: &'a str,
    pub variant: &'a str,
    pub service_version: &'a str,
    pub exp_id: &'a str,
    pub pair_id: &'a str,
    pub script_decision: &'a str,
    pub script_reason: &'a str,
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
    pub const ALLOWED_FIELDS: [&'static str; 29] = [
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
        "ssl_curve",
        "exp_id",
        "pair_id",
        "script_decision",
        "script_reason",
        "service_version",
        "traffic_type",
        "variant",
    ];
    pub fn validate_fields(&self) -> Result<()> {
        ensure!(
            self.fields.len() <= Self::ALLOWED_FIELDS.len()
                && self
                    .fields
                    .iter()
                    .all(|f| Self::ALLOWED_FIELDS.contains(&f.as_str())),
            "unsupported access log field"
        );
        ensure!(
            self.redact.len() <= 64 && self.redact.iter().all(|s| !s.is_empty() && s.len() <= 128),
            "invalid query redaction keys"
        );
        Ok(())
    }
    #[inline]
    fn should_redact_key(&self, key: &str) -> bool {
        if self.redact.is_empty() {
            return false;
        }
        if key.as_bytes().iter().any(|&b| b == b'%' || b == b'+') {
            let decoded = url::form_urlencoded::parse(key.as_bytes())
                .next()
                .map(|(k, _)| k)
                .unwrap_or_default();
            self.redact
                .iter()
                .any(|r| r.eq_ignore_ascii_case(decoded.as_ref()))
        } else {
            self.redact.iter().any(|r| r.eq_ignore_ascii_case(key))
        }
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
            if self.should_redact_key(key) {
                out.push_str(key);
                out.push_str("=[REDACTED]");
            } else {
                out.push_str(pair);
            }
        }
        out
    }

    fn write_uri_escaped(&self, out: &mut String, value: &str) {
        let Some((path, query)) = value.split_once('?') else {
            write_str_escaped(out, value);
            return;
        };
        write_str_escaped(out, path);
        if !self.query {
            return;
        }
        out.push('?');
        for (idx, pair) in query.split('&').enumerate() {
            if idx > 0 {
                out.push('&');
            }
            let key = pair.split_once('=').map_or(pair, |p| p.0);
            if self.should_redact_key(key) {
                write_str_escaped(out, key);
                out.push_str("=[REDACTED]");
            } else {
                write_str_escaped(out, pair);
            }
        }
    }

    pub fn render(&self, mut value: Value) -> String {
        if let Some(uri) = value["uri"].as_str()
            && uri.contains('?')
        {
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
            } else if uri.contains('?') {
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
            if !self.fields.is_empty()
                && let Some(obj) = value.as_object_mut()
            {
                obj.retain(|k, _| self.fields.contains(k));
            }
            return value.to_string();
        }
        let mut out = String::with_capacity(384);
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

    /// Zero-DOM streaming JSON access log formatter matching
    /// `Policy::render(serde_json::json!({...}))` byte-for-byte in exact
    /// alphabetical key order without intermediate `Value` or URI allocations.
    pub(crate) fn render_json(&self, f: &AccessJsonFields<'_>) -> String {
        let client_str = if self.client { f.client } else { "-" };
        let cap = (512).max(
            384 + f.timestamp.len()
                + client_str.len()
                + f.method.len()
                + f.uri.len()
                + f.protocol.len()
                + f.referer.len()
                + f.user_agent.len()
                + f.route.len()
                + f.backend.len()
                + f.upstream.len()
                + f.config.len()
                + f.trace_id.len()
                + f.span_id.len(),
        );
        let mut out = String::with_capacity(cap);
        out.push('{');
        if self.fields.is_empty() {
            macro_rules! raw_str {
                ($prefix:expr, $val:expr) => {{
                    out.push_str($prefix);
                    write_json_str_escaped(&mut out, $val);
                    out.push('"');
                }};
            }
            raw_str!("\"backend\":\"", f.backend);
            out.push_str(",\"bytes\":");
            push_usize(&mut out, f.bytes);
            raw_str!(",\"client\":\"", client_str);
            raw_str!(",\"config\":\"", f.config);
            raw_str!(",\"exp_id\":\"", f.exp_id);
            out.push_str(",\"grpc_status\":");
            match f.grpc_status {
                Some(code) => push_usize(&mut out, usize::from(code)),
                None => out.push_str("null"),
            }
            raw_str!(",\"method\":\"", f.method);
            raw_str!(",\"pair_id\":\"", f.pair_id);
            raw_str!(",\"parent_span_id\":\"", f.parent_span_id);
            raw_str!(",\"protocol\":\"", f.protocol);
            out.push_str(",\"referer\":\"");
            if !self.referer {
                out.push('-');
            } else {
                self.write_uri_json_escaped(&mut out, f.referer);
            }
            out.push('"');
            raw_str!(",\"route\":\"", f.route);
            raw_str!(",\"script_decision\":\"", f.script_decision);
            raw_str!(",\"script_reason\":\"", f.script_reason);
            raw_str!(",\"service_version\":\"", f.service_version);
            raw_str!(",\"span_id\":\"", f.span_id);
            raw_str!(",\"ssl_cipher\":\"", f.ssl_cipher);
            raw_str!(",\"ssl_curve\":\"", f.ssl_curve);
            raw_str!(",\"ssl_protocol\":\"", f.ssl_protocol);
            out.push_str(",\"status\":");
            push_usize(&mut out, usize::from(f.status));
            raw_str!(",\"timestamp\":\"", f.timestamp);
            raw_str!(",\"trace_id\":\"", f.trace_id);
            out.push_str(if f.trace_sampled {
                ",\"trace_sampled\":true"
            } else {
                ",\"trace_sampled\":false"
            });
            raw_str!(",\"traffic_type\":\"", f.traffic_type);
            raw_str!(",\"upstream\":\"", f.upstream);
            raw_str!(",\"upstream_span_id\":\"", f.upstream_span_id);
            out.push_str(",\"uri\":\"");
            self.write_uri_json_escaped(&mut out, f.uri);
            out.push('"');
            raw_str!(",\"user_agent\":\"", f.user_agent);
            raw_str!(",\"variant\":\"", f.variant);
            out.push('}');
            return out;
        }

        let include = |key: &str| self.fields.iter().any(|allowed| allowed == key);
        macro_rules! field_prefix {
            ($key:expr) => {{
                if out.len() > 1 {
                    out.push(',');
                }
                out.push('"');
                out.push_str($key);
                out.push_str("\":");
            }};
        }
        macro_rules! str_field {
            ($key:expr, $val:expr) => {
                if include($key) {
                    field_prefix!($key);
                    out.push('"');
                    write_json_str_escaped(&mut out, $val);
                    out.push('"');
                }
            };
        }

        str_field!("backend", f.backend);
        if include("bytes") {
            field_prefix!("bytes");
            push_usize(&mut out, f.bytes);
        }
        str_field!("client", client_str);
        str_field!("config", f.config);
        str_field!("exp_id", f.exp_id);
        if include("grpc_status") {
            field_prefix!("grpc_status");
            match f.grpc_status {
                Some(code) => push_usize(&mut out, usize::from(code)),
                None => out.push_str("null"),
            }
        }
        str_field!("method", f.method);
        str_field!("pair_id", f.pair_id);
        str_field!("parent_span_id", f.parent_span_id);
        str_field!("protocol", f.protocol);
        if include("referer") {
            field_prefix!("referer");
            out.push('"');
            if !self.referer {
                out.push('-');
            } else {
                self.write_uri_json_escaped(&mut out, f.referer);
            }
            out.push('"');
        }
        str_field!("route", f.route);
        str_field!("script_decision", f.script_decision);
        str_field!("script_reason", f.script_reason);
        str_field!("service_version", f.service_version);
        str_field!("span_id", f.span_id);
        str_field!("ssl_cipher", f.ssl_cipher);
        str_field!("ssl_curve", f.ssl_curve);
        str_field!("ssl_protocol", f.ssl_protocol);
        if include("status") {
            field_prefix!("status");
            push_usize(&mut out, usize::from(f.status));
        }
        str_field!("timestamp", f.timestamp);
        str_field!("trace_id", f.trace_id);
        if include("trace_sampled") {
            field_prefix!("trace_sampled");
            out.push_str(if f.trace_sampled { "true" } else { "false" });
        }
        str_field!("traffic_type", f.traffic_type);
        str_field!("upstream", f.upstream);
        str_field!("upstream_span_id", f.upstream_span_id);
        if include("uri") {
            field_prefix!("uri");
            out.push('"');
            self.write_uri_json_escaped(&mut out, f.uri);
            out.push('"');
        }
        str_field!("user_agent", f.user_agent);
        str_field!("variant", f.variant);
        out.push('}');
        out
    }

    fn write_uri_json_escaped(&self, out: &mut String, value: &str) {
        let Some((path, query)) = value.split_once('?') else {
            write_json_str_escaped(out, value);
            return;
        };
        write_json_str_escaped(out, path);
        if !self.query {
            return;
        }
        out.push('?');
        for (idx, pair) in query.split('&').enumerate() {
            if idx > 0 {
                out.push('&');
            }
            let key = pair.split_once('=').map_or(pair, |p| p.0);
            if self.should_redact_key(key) {
                write_json_str_escaped(out, key);
                out.push_str("=[REDACTED]");
            } else {
                write_json_str_escaped(out, pair);
            }
        }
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
        let client_str = if self.client { client } else { "-" };
        let referer_len = if self.referer { referer.len() } else { 1 };
        let cap = 176
            + client_str.len()
            + timestamp.len()
            + method.len()
            + uri.len()
            + protocol.len()
            + referer_len
            + user_agent.len()
            + route.len()
            + backend.len()
            + upstream.len()
            + config.len()
            + trace_id.len()
            + span_id.len()
            + parent_span_id.len()
            + upstream_span_id.len();
        let mut out = String::with_capacity(cap);
        write_str_escaped(&mut out, client_str);
        out.push_str(" - - [");
        write_str_escaped(&mut out, timestamp);
        out.push_str("] \"");
        write_str_escaped(&mut out, method);
        out.push(' ');
        self.write_uri_escaped(&mut out, uri);
        out.push(' ');
        write_str_escaped(&mut out, protocol);
        out.push_str("\" ");
        push_usize(&mut out, usize::from(status));
        out.push(' ');
        push_usize(&mut out, bytes);
        out.push_str(" \"");
        if !self.referer {
            out.push('-');
        } else {
            self.write_uri_escaped(&mut out, referer);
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

#[inline]
fn push_usize(out: &mut String, mut n: usize) {
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out.push_str(std::str::from_utf8(&buf[i..]).expect("ascii digits"));
}

#[inline]
fn write_json_str_escaped(out: &mut String, text: &str) {
    if !text.bytes().any(|b| b == b'"' || b == b'\\' || b < 0x20) {
        out.push_str(text);
        return;
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let bytes = text.as_bytes();
    let mut last = 0;
    for (i, &b) in bytes.iter().enumerate() {
        let esc = match b {
            b'"' => Some("\\\""),
            b'\\' => Some("\\\\"),
            0x08 => Some("\\b"),
            0x0c => Some("\\f"),
            b'\n' => Some("\\n"),
            b'\r' => Some("\\r"),
            b'\t' => Some("\\t"),
            0x00..=0x1f => None,
            _ => continue,
        };
        if i > last {
            out.push_str(&text[last..i]);
        }
        if let Some(s) = esc {
            out.push_str(s);
        } else {
            let buf = [
                b'\\',
                b'u',
                b'0',
                b'0',
                HEX[(b >> 4) as usize],
                HEX[(b & 0x0f) as usize],
            ];
            out.push_str(std::str::from_utf8(&buf).expect("ascii hex"));
        }
        last = i + 1;
    }
    if last < text.len() {
        out.push_str(&text[last..]);
    }
}

#[inline]
fn write_str_escaped(out: &mut String, text: &str) {
    // Fast path when no escaping or control characters exist.
    if !text
        .bytes()
        .any(|b| b == b'"' || b == b'\\' || !(0x20..0x7f).contains(&b))
    {
        out.push_str(text);
        return;
    }
    let mut last = 0;
    for (idx, c) in text.char_indices() {
        let repl = match c {
            '"' => Some("\\\""),
            '\\' => Some("\\\\"),
            c if c.is_control() => Some(" "),
            _ => None,
        };
        if let Some(repl) = repl {
            if idx > last {
                out.push_str(&text[last..idx]);
            }
            out.push_str(repl);
            last = idx + c.len_utf8();
        }
    }
    if last < text.len() {
        out.push_str(&text[last..]);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_combined_matches_value_render_across_redaction_and_escaping() {
        for (query, client, referer) in [
            (true, true, true),
            (false, true, true),
            (true, false, false),
            (false, false, false),
        ] {
            let policy = Policy {
                json: false,
                query,
                client,
                referer,
                ..Policy::default()
            };
            let uri = "/orders?page=2&token=s3cr3t&api%5Fkey=k123&q=a\"b\\c\n";
            let ref_uri = "https://app.example.com/x?password=pw&ok=1";
            let ua = "Agent \"quoted\" \\test\x07";
            let direct = policy.render_combined(
                "25/Dec/2026:12:00:00 +0000",
                "203.0.113.10",
                "GET",
                uri,
                "HTTP/1.1",
                200,
                123456,
                ref_uri,
                ua,
                "route-1",
                "backend-1",
                "10.0.0.1:8080",
                "deadbeef",
                "4bf92f3577b34da6a3ce929d0e0e4736",
                "00f067aa0ba902b7",
                "-",
                "11f067aa0ba902b8",
                true,
            );
            let via_value = policy.render(json!({
                "timestamp": "25/Dec/2026:12:00:00 +0000",
                "client": "203.0.113.10",
                "method": "GET",
                "uri": uri,
                "protocol": "HTTP/1.1",
                "status": 200,
                "bytes": 123456,
                "referer": ref_uri,
                "user_agent": ua,
                "route": "route-1",
                "backend": "backend-1",
                "upstream": "10.0.0.1:8080",
                "config": "deadbeef",
                "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
                "span_id": "00f067aa0ba902b7",
                "parent_span_id": "-",
                "upstream_span_id": "11f067aa0ba902b8",
                "trace_sampled": true,
            }));
            assert_eq!(direct, via_value);
        }
    }

    #[test]
    fn render_json_matches_value_render_byte_for_byte() {
        for (query, client, referer, fields, grpc) in [
            (true, true, true, vec![], None),
            (false, false, false, vec![], Some(0)),
            (
                true,
                true,
                true,
                vec![
                    "method".into(),
                    "uri".into(),
                    "status".into(),
                    "grpc_status".into(),
                    "trace_sampled".into(),
                ],
                Some(14),
            ),
        ] {
            let policy = Policy {
                json: true,
                query,
                client,
                referer,
                fields,
                ..Policy::default()
            };
            let uri = "/orders?page=2&token=s3cr3t&api%5Fkey=k123&q=a\"b\\c\n\x01";
            let ref_uri = "https://app.example.com/x?password=pw&ok=1";
            let ua = "Agent \"quoted\" \\test\t\x07";
            let direct = policy.render_json(&AccessJsonFields {
                timestamp: "25/Dec/2026:12:00:00 +0000",
                client: "203.0.113.10",
                method: "GET",
                uri,
                protocol: "HTTP/1.1",
                status: 200,
                bytes: 123456,
                referer: ref_uri,
                user_agent: ua,
                route: "route-1",
                backend: "backend-1",
                upstream: "10.0.0.1:8080",
                config: "deadbeef",
                trace_id: "4bf92f3577b34da6a3ce929d0e0e4736",
                span_id: "00f067aa0ba902b7",
                parent_span_id: "-",
                upstream_span_id: "11f067aa0ba902b8",
                trace_sampled: true,
                grpc_status: grpc,
                ssl_protocol: "TLSv1.3",
                ssl_cipher: "TLS_AES_128_GCM_SHA256",
                ssl_curve: "X25519MLKEM768",
                traffic_type: "primary",
                variant: "v2",
                service_version: "2.1.1",
                exp_id: "exp-1",
                pair_id: "pair-1",
                script_decision: "pass",
                script_reason: "ok\"\\line\n",
            });
            let via_value = policy.render(json!({
                "timestamp": "25/Dec/2026:12:00:00 +0000",
                "client": "203.0.113.10",
                "method": "GET",
                "uri": uri,
                "protocol": "HTTP/1.1",
                "status": 200,
                "bytes": 123456,
                "referer": ref_uri,
                "user_agent": ua,
                "route": "route-1",
                "backend": "backend-1",
                "upstream": "10.0.0.1:8080",
                "config": "deadbeef",
                "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
                "span_id": "00f067aa0ba902b7",
                "parent_span_id": "-",
                "upstream_span_id": "11f067aa0ba902b8",
                "trace_sampled": true,
                "grpc_status": grpc,
                "ssl_protocol": "TLSv1.3",
                "ssl_cipher": "TLS_AES_128_GCM_SHA256",
                "ssl_curve": "X25519MLKEM768",
                "traffic_type": "primary",
                "variant": "v2",
                "service_version": "2.1.1",
                "exp_id": "exp-1",
                "pair_id": "pair-1",
                "script_decision": "pass",
                "script_reason": "ok\"\\line\n",
            }));
            assert_eq!(direct, via_value);
        }
    }

    #[test]
    fn allowed_fields_accepts_all_experiment_and_script_json_fields() {
        let extra = [
            "exp_id",
            "pair_id",
            "script_decision",
            "script_reason",
            "service_version",
            "traffic_type",
            "variant",
        ];
        let policy = Policy {
            json: true,
            fields: extra.iter().map(|s| (*s).to_owned()).collect(),
            ..Policy::default()
        };
        policy
            .validate_fields()
            .expect("experiment and script fields must be accepted by validate_fields");
        let rendered = policy.render_json(&AccessJsonFields {
            timestamp: "25/Dec/2026:12:00:00 +0000",
            client: "127.0.0.1",
            method: "GET",
            uri: "/",
            protocol: "HTTP/1.1",
            status: 200,
            bytes: 12,
            referer: "-",
            user_agent: "-",
            route: "r1",
            backend: "b1",
            upstream: "127.0.0.1:80",
            config: "abc",
            trace_id: "-",
            span_id: "-",
            parent_span_id: "-",
            upstream_span_id: "-",
            trace_sampled: false,
            grpc_status: None,
            ssl_protocol: "-",
            ssl_cipher: "-",
            ssl_curve: "-",
            traffic_type: "canary",
            variant: "v2",
            service_version: "2.1.1",
            exp_id: "exp-42",
            pair_id: "pair-7",
            script_decision: "route",
            script_reason: "matched",
        });
        let parsed: serde_json::Value = serde_json::from_str(&rendered).unwrap();
        let obj = parsed.as_object().unwrap();
        assert_eq!(obj.len(), 7);
        assert_eq!(obj["exp_id"], "exp-42");
        assert_eq!(obj["pair_id"], "pair-7");
        assert_eq!(obj["script_decision"], "route");
        assert_eq!(obj["script_reason"], "matched");
        assert_eq!(obj["service_version"], "2.1.1");
        assert_eq!(obj["traffic_type"], "canary");
        assert_eq!(obj["variant"], "v2");

        let all = Policy {
            json: true,
            fields: Policy::ALLOWED_FIELDS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            ..Policy::default()
        };
        all.validate_fields().unwrap();
    }
}

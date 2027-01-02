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
    pub git_commit: &'a str,
    pub warmup: bool,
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
    pub const ALLOWED_FIELDS: [&'static str; 31] = [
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
        "git_commit",
        "warmup",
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
            let d = decoded.as_ref();
            self.redact
                .iter()
                .any(|r| r.len() == d.len() && r.eq_ignore_ascii_case(d))
        } else {
            self.redact
                .iter()
                .any(|r| r.len() == key.len() && r.eq_ignore_ascii_case(key))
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

    #[inline]
    fn write_uri_with(&self, out: &mut String, value: &str, esc: fn(&mut String, &str)) {
        let Some((path, query)) = value.split_once('?') else {
            esc(out, value);
            return;
        };
        esc(out, path);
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
                esc(out, key);
                out.push_str("=[REDACTED]");
            } else {
                esc(out, pair);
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
        for (prefix, key) in [
            ("", "client"),
            (" - - [", "timestamp"),
            ("] \"", "method"),
            (" ", "uri"),
            (" ", "protocol"),
            ("\" ", "status"),
            (" ", "bytes"),
            (" \"", "referer"),
            ("\" \"", "user_agent"),
            ("\" route=\"", "route"),
            ("\" backend=\"", "backend"),
            ("\" upstream=\"", "upstream"),
            ("\" config=\"", "config"),
            ("\" trace_id=\"", "trace_id"),
            ("\" span_id=\"", "span_id"),
            ("\" parent_span_id=\"", "parent_span_id"),
            ("\" upstream_span_id=\"", "upstream_span_id"),
            ("\" trace_sampled=", "trace_sampled"),
        ] {
            out.push_str(prefix);
            write_value_escaped(&mut out, &value[key]);
        }
        out
    }

    /// Zero-DOM streaming JSON access log formatter matching
    /// `Policy::render(serde_json::json!({...}))` byte-for-byte in exact
    /// alphabetical key order without intermediate `Value` or URI allocations.
    pub(crate) fn render_json(&self, f: &AccessJsonFields<'_>) -> String {
        let client_str = if self.client { f.client } else { "-" };
        let cap = 512usize.max(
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
            self.render_json_inner::<false>(f, client_str, u32::MAX, &mut out);
        } else {
            let mut mask = 0u32;
            for allowed in &self.fields {
                if let Some(bit) = Self::ALLOWED_FIELDS
                    .iter()
                    .position(|&name| name == allowed.as_str())
                {
                    mask |= 1u32 << bit;
                }
            }
            self.render_json_inner::<true>(f, client_str, mask, &mut out);
        }
        out.push('}');
        out
    }

    #[inline(always)]
    fn render_json_inner<const FILTERED: bool>(
        &self,
        f: &AccessJsonFields<'_>,
        client_str: &str,
        mask: u32,
        out: &mut String,
    ) {
        const BIT_TIMESTAMP: u32 = 1 << 0;
        const BIT_CLIENT: u32 = 1 << 1;
        const BIT_METHOD: u32 = 1 << 2;
        const BIT_URI: u32 = 1 << 3;
        const BIT_PROTOCOL: u32 = 1 << 4;
        const BIT_STATUS: u32 = 1 << 5;
        const BIT_BYTES: u32 = 1 << 6;
        const BIT_REFERER: u32 = 1 << 7;
        const BIT_USER_AGENT: u32 = 1 << 8;
        const BIT_ROUTE: u32 = 1 << 9;
        const BIT_BACKEND: u32 = 1 << 10;
        const BIT_UPSTREAM: u32 = 1 << 11;
        const BIT_CONFIG: u32 = 1 << 12;
        const BIT_TRACE_ID: u32 = 1 << 13;
        const BIT_SPAN_ID: u32 = 1 << 14;
        const BIT_PARENT_SPAN_ID: u32 = 1 << 15;
        const BIT_UPSTREAM_SPAN_ID: u32 = 1 << 16;
        const BIT_TRACE_SAMPLED: u32 = 1 << 17;
        const BIT_GRPC_STATUS: u32 = 1 << 18;
        const BIT_SSL_PROTOCOL: u32 = 1 << 19;
        const BIT_SSL_CIPHER: u32 = 1 << 20;
        const BIT_SSL_CURVE: u32 = 1 << 21;
        const BIT_EXP_ID: u32 = 1 << 22;
        const BIT_PAIR_ID: u32 = 1 << 23;
        const BIT_SCRIPT_DECISION: u32 = 1 << 24;
        const BIT_SCRIPT_REASON: u32 = 1 << 25;
        const BIT_SERVICE_VERSION: u32 = 1 << 26;
        const BIT_TRAFFIC_TYPE: u32 = 1 << 27;
        const BIT_VARIANT: u32 = 1 << 28;
        const BIT_GIT_COMMIT: u32 = 1 << 29;
        const BIT_WARMUP: u32 = 1 << 30;
        let include = |bit: u32| !FILTERED || (mask & bit) != 0;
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
        macro_rules! str_fields {
            ($($bit:expr => $key:expr => $val:expr),+ $(,)?) => {
                for (bit, key, val) in [$(($bit, $key, $val)),+] {
                    if include(bit) {
                        field_prefix!(key);
                        out.push('"');
                        write_json_str_escaped(out, val);
                        out.push('"');
                    }
                }
            };
        }

        str_fields!(BIT_BACKEND => "backend" => f.backend);
        if include(BIT_BYTES) {
            field_prefix!("bytes");
            push_usize(out, f.bytes);
        }
        str_fields!(
            BIT_CLIENT => "client" => client_str,
            BIT_CONFIG => "config" => f.config,
            BIT_EXP_ID => "exp_id" => f.exp_id,
            BIT_GIT_COMMIT => "git_commit" => f.git_commit,
        );
        if include(BIT_GRPC_STATUS) {
            field_prefix!("grpc_status");
            match f.grpc_status {
                Some(code) => push_usize(out, usize::from(code)),
                None => out.push_str("null"),
            }
        }
        str_fields!(
            BIT_METHOD => "method" => f.method,
            BIT_PAIR_ID => "pair_id" => f.pair_id,
            BIT_PARENT_SPAN_ID => "parent_span_id" => f.parent_span_id,
            BIT_PROTOCOL => "protocol" => f.protocol,
        );
        if include(BIT_REFERER) {
            field_prefix!("referer");
            out.push('"');
            if !self.referer {
                out.push('-');
            } else {
                self.write_uri_with(out, f.referer, write_json_str_escaped);
            }
            out.push('"');
        }
        str_fields!(
            BIT_ROUTE => "route" => f.route,
            BIT_SCRIPT_DECISION => "script_decision" => f.script_decision,
            BIT_SCRIPT_REASON => "script_reason" => f.script_reason,
            BIT_SERVICE_VERSION => "service_version" => f.service_version,
            BIT_SPAN_ID => "span_id" => f.span_id,
            BIT_SSL_CIPHER => "ssl_cipher" => f.ssl_cipher,
            BIT_SSL_CURVE => "ssl_curve" => f.ssl_curve,
            BIT_SSL_PROTOCOL => "ssl_protocol" => f.ssl_protocol,
        );
        if include(BIT_STATUS) {
            field_prefix!("status");
            push_usize(out, usize::from(f.status));
        }
        str_fields!(
            BIT_TIMESTAMP => "timestamp" => f.timestamp,
            BIT_TRACE_ID => "trace_id" => f.trace_id,
        );
        if include(BIT_TRACE_SAMPLED) {
            field_prefix!("trace_sampled");
            out.push_str(if f.trace_sampled { "true" } else { "false" });
        }
        str_fields!(
            BIT_TRAFFIC_TYPE => "traffic_type" => f.traffic_type,
            BIT_UPSTREAM => "upstream" => f.upstream,
            BIT_UPSTREAM_SPAN_ID => "upstream_span_id" => f.upstream_span_id,
        );
        if include(BIT_URI) {
            field_prefix!("uri");
            out.push('"');
            self.write_uri_with(out, f.uri, write_json_str_escaped);
            out.push('"');
        }
        str_fields!(
            BIT_USER_AGENT => "user_agent" => f.user_agent,
            BIT_VARIANT => "variant" => f.variant,
        );
        if include(BIT_WARMUP) {
            field_prefix!("warmup");
            out.push_str(if f.warmup { "true" } else { "false" });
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
        self.write_uri_with(&mut out, uri, write_str_escaped);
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
            self.write_uri_with(&mut out, referer, write_str_escaped);
        }
        for (prefix, val) in [
            ("\" \"", user_agent),
            ("\" route=\"", route),
            ("\" backend=\"", backend),
            ("\" upstream=\"", upstream),
            ("\" config=\"", config),
            ("\" trace_id=\"", trace_id),
            ("\" span_id=\"", span_id),
            ("\" parent_span_id=\"", parent_span_id),
            ("\" upstream_span_id=\"", upstream_span_id),
        ] {
            out.push_str(prefix);
            write_str_escaped(&mut out, val);
        }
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
            let f = sample_fields(
                "/orders?page=2&token=s3cr3t&api%5Fkey=k123&q=a\"b\\c\n",
                "https://app.example.com/x?password=pw&ok=1",
                "Agent \"quoted\" \\test\x07",
                None,
            );
            let direct = policy.render_combined(
                f.timestamp,
                f.client,
                f.method,
                f.uri,
                f.protocol,
                f.status,
                f.bytes,
                f.referer,
                f.user_agent,
                f.route,
                f.backend,
                f.upstream,
                f.config,
                f.trace_id,
                f.span_id,
                f.parent_span_id,
                f.upstream_span_id,
                f.trace_sampled,
            );
            assert_eq!(direct, policy.render(fields_to_json(&f)));
        }
    }

    fn sample_fields<'a>(
        uri: &'a str,
        referer: &'a str,
        user_agent: &'a str,
        grpc_status: Option<u16>,
    ) -> AccessJsonFields<'a> {
        AccessJsonFields {
            timestamp: "25/Dec/2026:12:00:00 +0000",
            client: "203.0.113.10",
            method: "GET",
            uri,
            protocol: "HTTP/1.1",
            status: 200,
            bytes: 123456,
            referer,
            user_agent,
            route: "route-1",
            backend: "backend-1",
            upstream: "10.0.0.1:8080",
            config: "deadbeef",
            trace_id: "4bf92f3577b34da6a3ce929d0e0e4736",
            span_id: "00f067aa0ba902b7",
            parent_span_id: "-",
            upstream_span_id: "11f067aa0ba902b8",
            trace_sampled: true,
            grpc_status,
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
            git_commit: "deadbeef",
            warmup: false,
        }
    }

    fn fields_to_json(f: &AccessJsonFields<'_>) -> Value {
        json!({
            "timestamp": f.timestamp,
            "client": f.client,
            "method": f.method,
            "uri": f.uri,
            "protocol": f.protocol,
            "status": f.status,
            "bytes": f.bytes,
            "referer": f.referer,
            "user_agent": f.user_agent,
            "route": f.route,
            "backend": f.backend,
            "upstream": f.upstream,
            "config": f.config,
            "trace_id": f.trace_id,
            "span_id": f.span_id,
            "parent_span_id": f.parent_span_id,
            "upstream_span_id": f.upstream_span_id,
            "trace_sampled": f.trace_sampled,
            "grpc_status": f.grpc_status,
            "ssl_protocol": f.ssl_protocol,
            "ssl_cipher": f.ssl_cipher,
            "ssl_curve": f.ssl_curve,
            "traffic_type": f.traffic_type,
            "variant": f.variant,
            "service_version": f.service_version,
            "exp_id": f.exp_id,
            "pair_id": f.pair_id,
            "script_decision": f.script_decision,
            "script_reason": f.script_reason,
            "git_commit": f.git_commit,
            "warmup": f.warmup,
        })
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
            let f = sample_fields(
                "/orders?page=2&token=s3cr3t&api%5Fkey=k123&q=a\"b\\c\n\x01",
                "https://app.example.com/x?password=pw&ok=1",
                "Agent \"quoted\" \\test\t\x07",
                grpc,
            );
            assert_eq!(policy.render_json(&f), policy.render(fields_to_json(&f)));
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
        let mut f = sample_fields("/", "-", "-", None);
        f.traffic_type = "canary";
        f.exp_id = "exp-42";
        f.pair_id = "pair-7";
        f.script_decision = "route";
        f.script_reason = "matched";
        let rendered = policy.render_json(&f);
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

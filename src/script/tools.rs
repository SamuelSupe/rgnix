//! RGL & Wasm plugin developer tooling:
//! - `rgnix test`: offline unit test runner for `.rgl` and `.wasm` plugins
//! - `rgnix fmt`: canonical RGL source formatter
//! - `rgnix lsp`: zero-dependency JSON-RPC Language Server Protocol server for editors

use super::{Compiler, Decision, HeaderOp, PluginAbi, PluginConfig, RequestData, codegen};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Write},
    path::Path,
};

// ---------------------------------------------------------------------------
// 1. Offline Plugin Unit Test Runner (`rgnix test`)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestSuite {
    pub cases: Vec<TestCase>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestCase {
    pub name: String,
    #[serde(default)]
    pub request: TestRequest,
    #[serde(default)]
    pub response: Option<TestResponse>,
    pub expect: TestExpect,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum HeaderValueSpec {
    One(String),
    Many(Vec<String>),
}

impl HeaderValueSpec {
    fn into_vec(self) -> Vec<String> {
        match self {
            Self::One(s) => vec![s],
            Self::Many(v) => v,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestRequest {
    #[serde(default = "default_get")]
    pub method: String,
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_root")]
    pub path: String,
    #[serde(default)]
    pub query: String,
    #[serde(default = "default_ip")]
    pub remote_addr: String,
    #[serde(default)]
    pub scheme: String,
    #[serde(default)]
    pub now_ms: u64,
    #[serde(default)]
    pub plugin_config: Option<Value>,
    #[serde(default)]
    pub allowed_metrics: Vec<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, HeaderValueSpec>,
    #[serde(default)]
    pub claims: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default = "default_true")]
    pub body_complete: bool,
}

fn default_get() -> String {
    "GET".into()
}
fn default_root() -> String {
    "/".into()
}
fn default_ip() -> String {
    "127.0.0.1".into()
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestResponse {
    pub status: u16,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestExpect {
    /// Expected request decision: "pass", "proxy", "reply", or "error"
    #[serde(default)]
    pub decision: Option<String>,
    #[serde(default)]
    pub backend: Option<String>,
    #[serde(default)]
    pub status: Option<u16>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub body_contains: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub request_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub removed_request_headers: Vec<String>,
    #[serde(default)]
    pub reply_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub logs: Vec<String>,
    #[serde(default)]
    pub response_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub removed_response_headers: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct CaseReport {
    pub name: String,
    pub passed: bool,
    pub decision: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct SuiteReport {
    pub plugin: String,
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub cases: Vec<CaseReport>,
}

pub fn run_tests(plugin: &Path, suite_path: &Path) -> Result<SuiteReport> {
    let compiler = Compiler::new()?;
    let script = compiler
        .load(plugin)
        .with_context(|| format!("load plugin {}", plugin.display()))?;
    let bytes = crate::controls::read_bounded(suite_path, 4 * 1024 * 1024)?;
    let suite: TestSuite = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse test suite {}", suite_path.display()))?;
    ensure!(
        !suite.cases.is_empty() && suite.cases.len() <= 1000,
        "test suite must contain 1..=1000 cases"
    );

    let mut reports = Vec::with_capacity(suite.cases.len());
    for case in suite.cases {
        let mut headers = BTreeMap::new();
        for (k, v) in case.request.headers {
            headers.insert(k.to_ascii_lowercase(), v.into_vec());
        }
        let body = case.request.body.map(|b| crate::body::BodyView {
            bytes: b.into(),
            complete: case.request.body_complete,
        });
        let plugin_config =
            if case.request.plugin_config.is_some() || !case.request.allowed_metrics.is_empty() {
                let val = case.request.plugin_config.unwrap_or_else(|| json!({}));
                Some(std::sync::Arc::new(
                    PluginConfig::from_value(&val, None)?
                        .with_policy(&case.request.allowed_metrics, None)?,
                ))
            } else {
                None
            };
        let req = std::sync::Arc::new(RequestData {
            claims: case.request.claims,
            method: case.request.method,
            path: case.request.path,
            query: case.request.query,
            host: case.request.host,
            remote_addr: case.request.remote_addr,
            scheme: if case.request.scheme.is_empty() {
                "http".into()
            } else {
                case.request.scheme
            },
            now_ms: case.request.now_ms,
            headers: super::RequestHeaders::from_multi(headers),
            body,
        });
        let mut failures = Vec::new();
        let decision_label;
        match script.request_with_config(req, plugin_config) {
            Err(err) => {
                decision_label = format!("error({err:#})");
                if case.expect.decision.as_deref() != Some("error") {
                    failures.push(format!("unexpected plugin error: {err:#}"));
                }
            }
            Ok((mut exec, outcome)) => {
                let actual_body_str = match &outcome.decision {
                    Decision::Reply { body, .. } => {
                        Some(String::from_utf8_lossy(body).into_owned())
                    }
                    _ => None,
                };
                let (kind, actual_backend, actual_status, actual_reply_headers, actual_reason) =
                    match &outcome.decision {
                        Decision::Pass => ("pass", None, None, None, None),
                        Decision::Proxy(b) => ("proxy", Some(b.as_str()), None, None, None),
                        Decision::Reply {
                            status,
                            headers,
                            reason,
                            ..
                        } => (
                            "reply",
                            None,
                            Some(*status),
                            Some(headers.as_slice()),
                            reason.as_deref(),
                        ),
                    };
                let actual_body = actual_body_str.as_deref();
                decision_label = match &outcome.decision {
                    Decision::Pass => "pass".into(),
                    Decision::Proxy(b) => format!("proxy({b})"),
                    Decision::Reply { status, .. } => format!("reply({status})"),
                };
                if let Some(expected) = &case.expect.decision
                    && expected != kind
                {
                    failures.push(format!("decision: expected {expected}, got {kind}"));
                }
                if let Some(expected) = &case.expect.backend
                    && actual_backend != Some(expected.as_str())
                {
                    failures.push(format!(
                        "backend: expected {expected:?}, got {actual_backend:?}"
                    ));
                }
                if let Some(expected) = case.expect.status
                    && actual_status != Some(expected)
                {
                    failures.push(format!(
                        "reply status: expected {expected}, got {actual_status:?}"
                    ));
                }
                if let Some(expected) = &case.expect.body
                    && actual_body != Some(expected.as_str())
                {
                    failures.push(format!(
                        "reply body: expected {expected:?}, got {actual_body:?}"
                    ));
                }
                if let Some(needle) = &case.expect.body_contains
                    && !actual_body.is_some_and(|b| b.contains(needle.as_str()))
                {
                    failures.push(format!(
                        "reply body missing substring {needle:?} (got {actual_body:?})"
                    ));
                }
                if let Some(expected_reason) = &case.expect.reason {
                    let got_reason = actual_reason.or_else(|| {
                        outcome
                            .trace_attrs
                            .iter()
                            .find(|(k, _)| k == "rgnix.plugin.reason")
                            .map(|(_, v)| v.as_str())
                    });
                    if got_reason != Some(expected_reason.as_str()) {
                        failures.push(format!(
                            "reason: expected {expected_reason:?}, got {got_reason:?}"
                        ));
                    }
                }
                for (k, v) in &case.expect.reply_headers {
                    let key = k.to_ascii_lowercase();
                    let found = actual_reply_headers.and_then(|hdrs| {
                        hdrs.iter()
                            .rev()
                            .find(|(hk, _, _)| hk.eq_ignore_ascii_case(&key))
                            .map(|(_, hv, _)| hv.as_str())
                    });
                    if found != Some(v.as_str()) {
                        failures.push(format!("reply header {key}: expected {v:?}, got {found:?}"));
                    }
                }
                for needle in &case.expect.logs {
                    if !outcome.logs.iter().any(|(_, msg)| msg.contains(needle)) {
                        failures.push(format!("expected plugin log containing {needle:?}"));
                    }
                }
                if let Some(expected) = &case.expect.path
                    && outcome.edits.path.as_deref() != Some(expected.as_str())
                {
                    failures.push(format!(
                        "rewritten path: expected {expected:?}, got {:?}",
                        outcome.edits.path
                    ));
                }
                if let Some(expected) = &case.expect.query
                    && outcome.edits.query.as_deref() != Some(expected.as_str())
                {
                    failures.push(format!(
                        "rewritten query: expected {expected:?}, got {:?}",
                        outcome.edits.query
                    ));
                }
                for (k, v) in &case.expect.request_headers {
                    let key = k.to_ascii_lowercase();
                    let actual = outcome.edits.get_last(&key).and_then(|o| o);
                    if actual != Some(v.as_str()) {
                        failures.push(format!(
                            "request header {key}: expected {v:?}, got {actual:?}"
                        ));
                    }
                }
                for k in &case.expect.removed_request_headers {
                    let key = k.to_ascii_lowercase();
                    if outcome.edits.get_last(&key) != Some(None) {
                        failures.push(format!("expected request header {key} to be removed"));
                    }
                }
                if let Some(resp) = case.response {
                    let mut resp_headers = BTreeMap::new();
                    for (k, v) in resp.headers {
                        resp_headers.insert(k.to_ascii_lowercase(), v);
                    }
                    match exec.response(resp.status, resp_headers) {
                        Err(err) => failures.push(format!("on_response error: {err:#}")),
                        Ok(resp_outcome) => {
                            let edits = &resp_outcome.edits;
                            let last_edit = |key: &str| {
                                let mut seen = None;
                                for op in edits {
                                    match op {
                                        HeaderOp::Set(hk, hv) | HeaderOp::Append(hk, hv)
                                            if hk.eq_ignore_ascii_case(key) =>
                                        {
                                            seen = Some(Some(hv.as_str()));
                                        }
                                        HeaderOp::Remove(hk) if hk.eq_ignore_ascii_case(key) => {
                                            seen = Some(None);
                                        }
                                        _ => {}
                                    }
                                }
                                seen
                            };
                            for (k, v) in &case.expect.response_headers {
                                let key = k.to_ascii_lowercase();
                                let actual = last_edit(&key).and_then(|o| o);
                                if actual != Some(v.as_str()) {
                                    failures.push(format!(
                                        "response header {key}: expected {v:?}, got {actual:?}"
                                    ));
                                }
                            }
                            for k in &case.expect.removed_response_headers {
                                let key = k.to_ascii_lowercase();
                                if last_edit(&key) != Some(None) {
                                    failures.push(format!(
                                        "expected response header {key} to be removed"
                                    ));
                                }
                            }
                        }
                    }
                } else if !case.expect.response_headers.is_empty()
                    || !case.expect.removed_response_headers.is_empty()
                {
                    failures.push(
                        "response_headers expectations require a `response` block in the test case"
                            .into(),
                    );
                }
            }
        }
        reports.push(CaseReport {
            name: case.name,
            passed: failures.is_empty(),
            decision: decision_label,
            failures,
        });
    }

    let passed = reports.iter().filter(|r| r.passed).count();
    let total = reports.len();
    Ok(SuiteReport {
        plugin: plugin.display().to_string(),
        total,
        passed,
        failed: total - passed,
        cases: reports,
    })
}

pub fn check_wasm(path: &Path) -> Result<super::budget::ModuleInspection> {
    let bytes = crate::controls::read_bounded(path, 2 * 1024 * 1024)?;
    ensure!(
        super::has_wasm_magic(&bytes),
        "{} is not a valid Wasm binary (missing \\0asm magic)",
        path.display()
    );
    let mut saw_v1 = false;
    let mut saw_v2 = false;
    let mut declared = None;
    for payload in wasmparser::Parser::new(0).parse_all(&bytes) {
        match payload? {
            wasmparser::Payload::ImportSection(imports) => {
                for import in imports {
                    let import = import?;
                    if import.module == "rgnix_v1" {
                        saw_v1 = true;
                    } else if import.module == super::v2::MODULE {
                        saw_v2 = true;
                    }
                }
            }
            wasmparser::Payload::CustomSection(s) if s.name() == "rgnix.abi" => {
                declared = match s.data() {
                    b"2" | [2] => Some(PluginAbi::V2),
                    b"1" | [1] => Some(PluginAbi::V1),
                    _ => None,
                };
            }
            _ => {}
        }
    }
    ensure!(
        !(saw_v1 && saw_v2),
        "module mixes rgnix_v1 and rgnix_v2 imports"
    );
    let abi = declared.unwrap_or(if saw_v2 { PluginAbi::V2 } else { PluginAbi::V1 });
    let inspection = super::budget::validate(&bytes, abi)?;
    // Also run full Compiler verification to ensure instantiate + export signatures pass.
    let compiler = Compiler::new()?;
    compiler.from_bytes(&bytes, true)?;
    Ok(inspection)
}

// ---------------------------------------------------------------------------
// 2. Canonical RGL Source Formatter (`rgnix fmt`)
// ---------------------------------------------------------------------------

pub fn format_rgl(source: &str) -> Result<String> {
    ensure!(source.len() <= 256 * 1024, "RGL source exceeds 256 KiB");
    let mut out = String::with_capacity(source.len());
    let mut indent: usize = 0;
    let mut prev_blank = false;

    for raw_line in source.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            if !out.is_empty() && !prev_blank {
                out.push('\n');
                prev_blank = true;
            }
            continue;
        }
        prev_blank = false;
        let code = strip_line_comment(trimmed).trim();
        let leading = first_word(code);
        let dedent_before = matches!(leading, "end" | "else" | "elseif");
        if dedent_before {
            indent = indent.saturating_sub(1);
        }
        for _ in 0..indent {
            out.push_str("    ");
        }
        out.push_str(trimmed);
        out.push('\n');

        let opens_block = matches!(leading, "function" | "if" | "elseif" | "else" | "while");
        let closes_same_line =
            opens_block && last_word(code) == "end" && leading != "else" && leading != "elseif";
        if opens_block && !closes_same_line {
            indent += 1;
        }
    }
    while out.ends_with("\n\n") {
        out.pop();
    }
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

fn strip_line_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn first_word(s: &str) -> &str {
    s.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .next()
        .unwrap_or("")
}

fn last_word(s: &str) -> &str {
    s.rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .find(|w| !w.is_empty())
        .unwrap_or("")
}

// ---------------------------------------------------------------------------
// 3. Language Server Protocol (`rgnix lsp`)
// ---------------------------------------------------------------------------

struct ApiDoc {
    name: &'static str,
    signature: &'static str,
    doc: &'static str,
}

const API_DOCS: &[ApiDoc] = &[
    ApiDoc {
        name: "req.method",
        signature: "req.method() -> string",
        doc: "HTTP request method (e.g. \"GET\", \"POST\").",
    },
    ApiDoc {
        name: "req.path",
        signature: "req.path() -> string",
        doc: "Normalized decoded request path (or staged path from req.set_path).",
    },
    ApiDoc {
        name: "req.query",
        signature: "req.query() -> string",
        doc: "Raw query string without leading `?`.",
    },
    ApiDoc {
        name: "req.host",
        signature: "req.host() -> string",
        doc: "Lowercase request authority host without port.",
    },
    ApiDoc {
        name: "req.remote_addr",
        signature: "req.remote_addr() -> string",
        doc: "Client IP resolved by the trusted-proxy policy.",
    },
    ApiDoc {
        name: "req.header",
        signature: "req.header(name: string) -> string?",
        doc: "Case-insensitive request header lookup; nil if absent.",
    },
    ApiDoc {
        name: "req.arg",
        signature: "req.arg(name: string) -> string?",
        doc: "First form-decoded query parameter matching `name`; nil if absent.",
    },
    ApiDoc {
        name: "req.cookie",
        signature: "req.cookie(name: string) -> string?",
        doc: "First raw Cookie value matching `name`; nil if absent.",
    },
    ApiDoc {
        name: "req.claim",
        signature: "req.claim(name: string) -> string?",
        doc: "Verified scalar JWT claim (available after JWT authentication).",
    },
    ApiDoc {
        name: "req.body",
        signature: "req.body() -> string?",
        doc: "Visible UTF-8 request body view when `rgnix_request_body` is enabled.",
    },
    ApiDoc {
        name: "req.body_len",
        signature: "req.body_len() -> int",
        doc: "Length in bytes of the visible request body view.",
    },
    ApiDoc {
        name: "req.body_complete",
        signature: "req.body_complete() -> bool",
        doc: "True when the full request body was buffered.",
    },
    ApiDoc {
        name: "req.body_truncated",
        signature: "req.body_truncated() -> bool",
        doc: "True when only a prefix of the body was inspected.",
    },
    ApiDoc {
        name: "req.body_contains",
        signature: "req.body_contains(pattern: string) -> bool",
        doc: "Subslice byte search across the visible request body (works on non-UTF-8).",
    },
    ApiDoc {
        name: "req.json_string",
        signature: "req.json_string(pointer: string) -> string?",
        doc: "RFC 6901 JSON Pointer string lookup on complete JSON bodies.",
    },
    ApiDoc {
        name: "req.json_int",
        signature: "req.json_int(pointer: string, fallback: int) -> int",
        doc: "RFC 6901 JSON Pointer i64 lookup with fallback.",
    },
    ApiDoc {
        name: "req.json_bool",
        signature: "req.json_bool(pointer: string, fallback: bool) -> bool",
        doc: "RFC 6901 JSON Pointer boolean lookup with fallback.",
    },
    ApiDoc {
        name: "req.set_path",
        signature: "req.set_path(path: string)",
        doc: "Rewrite outbound decoded path (must start with `/`, max 8 KiB).",
    },
    ApiDoc {
        name: "req.set_query",
        signature: "req.set_query(query: string)",
        doc: "Set raw outbound query string (empty string clears query).",
    },
    ApiDoc {
        name: "req.set_header",
        signature: "req.set_header(name: string, value: string)",
        doc: "Set/replace an outbound request header (transport headers forbidden).",
    },
    ApiDoc {
        name: "req.remove_header",
        signature: "req.remove_header(name: string)",
        doc: "Remove an outbound request header.",
    },
    ApiDoc {
        name: "route.pass",
        signature: "route.pass() -> Action",
        doc: "Continue with the matched route's default action.",
    },
    ApiDoc {
        name: "route.proxy",
        signature: "route.proxy(backend: string) -> Action",
        doc: "Route to an authorized upstream alias or `service:port`.",
    },
    ApiDoc {
        name: "resp.reply",
        signature: "resp.reply(status: int, body: string) -> Action",
        doc: "Short-circuit with a direct HTTP response (200..599, max 64 KiB).",
    },
    ApiDoc {
        name: "resp.status",
        signature: "resp.status() -> int",
        doc: "Response status code (only in `on_response`).",
    },
    ApiDoc {
        name: "resp.header",
        signature: "resp.header(name: string) -> string?",
        doc: "Read response header in `on_response`.",
    },
    ApiDoc {
        name: "resp.set_header",
        signature: "resp.set_header(name: string, value: string)",
        doc: "Set response header in `on_response`.",
    },
    ApiDoc {
        name: "resp.remove_header",
        signature: "resp.remove_header(name: string)",
        doc: "Remove response header in `on_response`.",
    },
    ApiDoc {
        name: "str.concat",
        signature: "str.concat(a: string, b: string) -> string",
        doc: "Concatenate two strings (max 64 KiB).",
    },
    ApiDoc {
        name: "str.eq",
        signature: "str.eq(a: string?, b: string?) -> bool",
        doc: "Compare two strings safely (nil-safe).",
    },
    ApiDoc {
        name: "str.starts_with",
        signature: "str.starts_with(s: string, prefix: string) -> bool",
        doc: "Check whether `s` starts with `prefix`.",
    },
    ApiDoc {
        name: "str.ends_with",
        signature: "str.ends_with(s: string, suffix: string) -> bool",
        doc: "Check whether `s` ends with `suffix`.",
    },
    ApiDoc {
        name: "str.contains",
        signature: "str.contains(s: string, needle: string) -> bool",
        doc: "Check whether `s` contains `needle`.",
    },
    ApiDoc {
        name: "str.len",
        signature: "str.len(s: string) -> int",
        doc: "UTF-8 byte length of `s`.",
    },
    ApiDoc {
        name: "str.lower",
        signature: "str.lower(s: string) -> string",
        doc: "ASCII lowercase copy of `s`.",
    },
    ApiDoc {
        name: "str.trim",
        signature: "str.trim(s: string) -> string",
        doc: "Strip leading and trailing Unicode whitespace.",
    },
    ApiDoc {
        name: "str.int_to_str",
        signature: "str.int_to_str(n: int) -> string",
        doc: "Format a 64-bit integer as base-10 text.",
    },
    ApiDoc {
        name: "str.hash",
        signature: "str.hash(s: string) -> int",
        doc: "Deterministic non-negative SHA-256 prefix hash for stable bucketing.",
    },
    ApiDoc {
        name: "str.regex_match",
        signature: "str.regex_match(s: string, pattern: string) -> bool",
        doc: "Bounded linear-time RE2 regex match (no catastrophic backtracking).",
    },
    ApiDoc {
        name: "str.regex_replace",
        signature: "str.regex_replace(s: string, pattern: string, repl: string) -> string",
        doc: "Bounded linear-time RE2 regex replace supporting `$1..$9` captures.",
    },
    ApiDoc {
        name: "pkt.src_in",
        signature: "pkt.src_in(cidr: string) -> bool",
        doc: "XDP only: check whether packet source IP belongs to CIDR.",
    },
    ApiDoc {
        name: "pkt.src_in_set",
        signature: "pkt.src_in_set(name: string) -> bool",
        doc: "XDP only: check dynamic LPM address set membership.",
    },
    ApiDoc {
        name: "pkt.tcp_syn",
        signature: "pkt.tcp_syn() -> bool",
        doc: "XDP/TC only: true for TCP SYN without ACK.",
    },
    ApiDoc {
        name: "pkt.tcp_ack",
        signature: "pkt.tcp_ack() -> bool",
        doc: "XDP/TC only: true when TCP ACK flag is set.",
    },
    ApiDoc {
        name: "pkt.tcp_rst",
        signature: "pkt.tcp_rst() -> bool",
        doc: "XDP/TC only: true when TCP RST flag is set.",
    },
    ApiDoc {
        name: "pkt.tcp_fin",
        signature: "pkt.tcp_fin() -> bool",
        doc: "XDP/TC only: true when TCP FIN flag is set.",
    },
    ApiDoc {
        name: "pkt.tcp_flags",
        signature: "pkt.tcp_flags() -> int",
        doc: "XDP/TC only: return raw 8-bit TCP flags bitmask.",
    },
    ApiDoc {
        name: "pkt.tcp_invalid_flags",
        signature: "pkt.tcp_invalid_flags() -> bool",
        doc: "XDP/TC only: true for malformed TCP flag combinations (NULL, XMAS, SYN+FIN, SYN+RST).",
    },
    ApiDoc {
        name: "pkt.icmp_type",
        signature: "pkt.icmp_type() -> int",
        doc: "XDP/TC only: return ICMPv4/ICMPv6 type or -1 if not ICMP.",
    },
    ApiDoc {
        name: "pkt.icmp_code",
        signature: "pkt.icmp_code() -> int",
        doc: "XDP/TC only: return ICMPv4/ICMPv6 code or -1 if not ICMP.",
    },
    ApiDoc {
        name: "pkt.skb_mark",
        signature: "pkt.skb_mark() -> int",
        doc: "TC only: read sk_buff->mark.",
    },
    ApiDoc {
        name: "xdp.allow",
        signature: "xdp.allow(id: string, key: string, rate: int, burst: int) -> bool",
        doc: "XDP/TC only: consume 1 packet token from named GCRA bucket.",
    },
    ApiDoc {
        name: "xdp.pass",
        signature: "xdp.pass(rule: string)",
        doc: "XDP only: pass packet with named metric rule.",
    },
    ApiDoc {
        name: "xdp.drop",
        signature: "xdp.drop(rule: string)",
        doc: "XDP only: drop packet with named metric rule.",
    },
    ApiDoc {
        name: "tc.pass",
        signature: "tc.pass(rule: string)",
        doc: "TC only: pass packet with named metric rule.",
    },
    ApiDoc {
        name: "tc.drop",
        signature: "tc.drop(rule: string)",
        doc: "TC only: drop packet with named metric rule.",
    },
    ApiDoc {
        name: "tc.set_mark",
        signature: "tc.set_mark(mark: int)",
        doc: "TC only: set sk_buff->mark.",
    },
    ApiDoc {
        name: "tc.set_dscp",
        signature: "tc.set_dscp(dscp: int)",
        doc: "TC only: rewrite DSCP bits in IPv4/IPv6 header.",
    },
    ApiDoc {
        name: "tc.pace_bps",
        signature: "tc.pace_bps(bps: int)",
        doc: "TC egress only: pace packet via EDT skb->tstamp.",
    },
];

pub fn run_lsp() -> Result<()> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = stdout.lock();
    let mut docs: BTreeMap<String, String> = BTreeMap::new();

    while let Some(msg) = read_lsp_message(&mut reader)? {
        let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
        let id = msg.get("id").cloned();
        match method {
            "initialize" => {
                if let Some(id) = id {
                    write_lsp_message(
                        &mut writer,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "capabilities": {
                                    "textDocumentSync": 1,
                                    "completionProvider": { "triggerCharacters": ["."] },
                                    "hoverProvider": true,
                                    "documentFormattingProvider": true
                                },
                                "serverInfo": {
                                    "name": "rgnix-lsp",
                                    "version": env!("CARGO_PKG_VERSION")
                                }
                            }
                        }),
                    )?;
                }
            }
            "shutdown" => {
                if let Some(id) = id {
                    write_lsp_message(
                        &mut writer,
                        &json!({"jsonrpc":"2.0","id":id,"result":null}),
                    )?;
                }
            }
            "exit" => break,
            "textDocument/didOpen" => {
                if let Some(td) = msg.pointer("/params/textDocument")
                    && let (Some(uri), Some(text)) = (td["uri"].as_str(), td["text"].as_str())
                {
                    docs.insert(uri.to_owned(), text.to_owned());
                    publish_diagnostics(&mut writer, uri, text)?;
                }
            }
            "textDocument/didChange" => {
                if let Some(uri) = msg
                    .pointer("/params/textDocument/uri")
                    .and_then(Value::as_str)
                    && let Some(text) = msg
                        .pointer("/params/contentChanges/0/text")
                        .and_then(Value::as_str)
                {
                    docs.insert(uri.to_owned(), text.to_owned());
                    publish_diagnostics(&mut writer, uri, text)?;
                }
            }
            "textDocument/didSave" => {
                if let Some(uri) = msg
                    .pointer("/params/textDocument/uri")
                    .and_then(Value::as_str)
                    && let Some(text) = docs.get(uri)
                {
                    publish_diagnostics(&mut writer, uri, text)?;
                }
            }
            "textDocument/didClose" => {
                if let Some(uri) = msg
                    .pointer("/params/textDocument/uri")
                    .and_then(Value::as_str)
                {
                    docs.remove(uri);
                    publish_diagnostics_list(&mut writer, uri, Vec::new())?;
                }
            }
            "textDocument/completion" => {
                if let Some(id) = id {
                    let prefix = msg
                        .pointer("/params/textDocument/uri")
                        .and_then(Value::as_str)
                        .and_then(|u| docs.get(u))
                        .and_then(|text| {
                            let line = msg.pointer("/params/position/line")?.as_u64()? as usize;
                            let ch = msg.pointer("/params/position/character")?.as_u64()? as usize;
                            Some(word_at(text, line, ch))
                        })
                        .unwrap_or_default();
                    let items: Vec<Value> = API_DOCS
                        .iter()
                        .filter(|d| prefix.is_empty() || d.name.starts_with(&prefix))
                        .map(|d| {
                            let insert = if let Some(dot) = prefix.rfind('.') {
                                d.name.strip_prefix(&prefix[..=dot]).unwrap_or(d.name)
                            } else {
                                d.name
                            };
                            json!({
                                "label": d.name,
                                "kind": 3,
                                "detail": d.signature,
                                "documentation": d.doc,
                                "insertText": insert
                            })
                        })
                        .collect();
                    write_lsp_message(
                        &mut writer,
                        &json!({"jsonrpc":"2.0","id":id,"result":items}),
                    )?;
                }
            }
            "textDocument/hover" => {
                if let Some(id) = id {
                    let result = msg
                        .pointer("/params/textDocument/uri")
                        .and_then(Value::as_str)
                        .and_then(|u| docs.get(u))
                        .and_then(|text| {
                            let line = msg.pointer("/params/position/line")?.as_u64()? as usize;
                            let ch = msg.pointer("/params/position/character")?.as_u64()? as usize;
                            let sym = word_at(text, line, ch);
                            API_DOCS.iter().find(|d| d.name == sym)
                        })
                        .map(|doc| {
                            json!({
                                "contents": {
                                    "kind": "markdown",
                                    "value": format!("```lua\n{}\n```\n\n{}", doc.signature, doc.doc)
                                }
                            })
                        })
                        .unwrap_or(Value::Null);
                    write_lsp_message(
                        &mut writer,
                        &json!({"jsonrpc":"2.0","id":id,"result":result}),
                    )?;
                }
            }
            "textDocument/formatting" => {
                if let Some(id) = id {
                    let edits = msg
                        .pointer("/params/textDocument/uri")
                        .and_then(Value::as_str)
                        .and_then(|u| docs.get(u))
                        .and_then(|text| {
                            let formatted = format_rgl(text).ok()?;
                            let lines = text.lines().count() + 1;
                            Some(json!([{
                                "range": {
                                    "start": {"line": 0, "character": 0},
                                    "end": {"line": lines, "character": 0}
                                },
                                "newText": formatted
                            }]))
                        })
                        .unwrap_or_else(|| json!([]));
                    write_lsp_message(
                        &mut writer,
                        &json!({"jsonrpc":"2.0","id":id,"result":edits}),
                    )?;
                }
            }
            _ => {
                if let Some(id) = id {
                    write_lsp_message(
                        &mut writer,
                        &json!({"jsonrpc":"2.0","id":id,"result":null}),
                    )?;
                }
            }
        }
    }
    Ok(())
}

pub fn diagnose_source(source: &str) -> Vec<Value> {
    let check = if source.contains("function on_xdp") {
        super::syntax::parse_entry(source, "on_xdp").map(|_| ())
    } else if source.contains("function on_tc_ingress") {
        super::syntax::parse_entry(source, "on_tc_ingress").map(|_| ())
    } else if source.contains("function on_tc_egress") {
        super::syntax::parse_entry(source, "on_tc_egress").map(|_| ())
    } else {
        codegen::compile(source).map(|_| ())
    };
    match check {
        Ok(()) => vec![],
        Err(err) => {
            let msg = format!("{err:#}");
            let (line, col) = extract_line_col(&msg).unwrap_or((1, 1));
            let line0 = line.saturating_sub(1);
            let col0 = col.saturating_sub(1);
            vec![json!({
                "range": {
                    "start": {"line": line0, "character": col0},
                    "end": {"line": line0, "character": col0 + 1}
                },
                "severity": 1,
                "source": "rgnix",
                "message": msg
            })]
        }
    }
}

fn publish_diagnostics(writer: &mut impl Write, uri: &str, source: &str) -> Result<()> {
    let diagnostics = diagnose_source(source);
    publish_diagnostics_list(writer, uri, diagnostics)
}

fn publish_diagnostics_list(
    writer: &mut impl Write,
    uri: &str,
    diagnostics: Vec<Value>,
) -> Result<()> {
    write_lsp_message(
        writer,
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {
                "uri": uri,
                "diagnostics": diagnostics
            }
        }),
    )
}

fn extract_line_col(msg: &str) -> Option<(usize, usize)> {
    // Matches rgnix parser diagnostics formatted like "line:col: ..." or "line N col M"
    for token in msg.split_whitespace() {
        let trimmed = token.trim_end_matches(':');
        if let Some((l, c)) = trimmed.split_once(':')
            && let (Ok(line), Ok(col)) = (l.parse::<usize>(), c.parse::<usize>())
            && line > 0
            && col > 0
        {
            return Some((line, col));
        }
    }
    None
}

fn utf16_to_byte_idx(line: &str, utf16_col: usize) -> usize {
    let mut units = 0usize;
    for (byte_idx, ch) in line.char_indices() {
        if units >= utf16_col {
            return byte_idx;
        }
        units += ch.len_utf16();
    }
    line.len()
}

pub(crate) fn word_at(text: &str, line: usize, character: usize) -> String {
    let Some(row) = text.lines().nth(line) else {
        return String::new();
    };
    let bytes = row.as_bytes();
    let pos = utf16_to_byte_idx(row, character);
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'.';
    let mut start = pos;
    while start > 0 && is_ident(bytes[start - 1]) {
        start -= 1;
    }
    let mut end = pos;
    while end < bytes.len() && is_ident(bytes[end]) {
        end += 1;
    }
    row[start..end].to_owned()
}

fn read_lsp_message(reader: &mut impl BufRead) -> Result<Option<Value>> {
    let mut content_length: Option<usize> = None;
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            return Ok(None);
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some(len) = trimmed
            .strip_prefix("Content-Length:")
            .or_else(|| trimmed.strip_prefix("content-length:"))
        {
            content_length = Some(len.trim().parse().context("invalid Content-Length")?);
        }
    }
    let Some(len) = content_length else {
        bail!("missing Content-Length header in LSP message");
    };
    ensure!(len <= 4 * 1024 * 1024, "LSP message exceeds 4 MiB");
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    Ok(Some(serde_json::from_slice(&buf)?))
}

fn write_lsp_message(writer: &mut impl Write, payload: &Value) -> Result<()> {
    let body = serde_json::to_vec(payload)?;
    write!(writer, "Content-Length: {}\r\n\r\n", body.len())?;
    writer.write_all(&body)?;
    writer.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rgl_formatter_is_idempotent_and_preserves_comments() {
        let messy = "-- route canary\nfunction on_request()\nif req.header(\"x-canary\") == \"1\" then\nreturn route.proxy(\"canary\")\nelse\nreturn route.pass()\nend\nend\n";
        let formatted = format_rgl(messy).unwrap();
        assert_eq!(
            formatted,
            "-- route canary\nfunction on_request()\n    if req.header(\"x-canary\") == \"1\" then\n        return route.proxy(\"canary\")\n    else\n        return route.pass()\n    end\nend\n"
        );
        assert_eq!(format_rgl(&formatted).unwrap(), formatted);
    }

    #[test]
    fn rgl_new_string_builtins_and_unit_test_runner_work_end_to_end() {
        let dir = tempfile::tempdir().unwrap();
        let script_path = dir.path().join("route.rgl");
        std::fs::write(
            &script_path,
            r#"
function on_request()
    local p = req.path()
    if str.regex_match(p, "^/api/v[0-9]+/") then
        local rewritten = str.regex_replace(p, "^/api/v([0-9]+)/(.*)$", "/internal/$2")
        req.set_path(rewritten)
        req.set_header("x-len", str.int_to_str(str.len(str.trim("  ok  "))))
        if str.ends_with(rewritten, "/vip") then
            return route.proxy("vip")
        end
    end
    return route.pass()
end

function on_response()
    resp.set_header("x-rgl", "tested")
end
"#,
        )
        .unwrap();
        let suite_path = dir.path().join("suite.json");
        std::fs::write(
            &suite_path,
            serde_json::to_string_pretty(&json!({
                "cases": [
                    {
                        "name": "regex rewrite and vip proxy",
                        "request": { "path": "/api/v2/orders/vip" },
                        "response": { "status": 200 },
                        "expect": {
                            "decision": "proxy",
                            "backend": "vip",
                            "path": "/internal/orders/vip",
                            "request_headers": { "x-len": "2" },
                            "response_headers": { "x-rgl": "tested" }
                        }
                    },
                    {
                        "name": "non matching path passes through",
                        "request": { "path": "/health" },
                        "expect": { "decision": "pass" }
                    }
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        let report = run_tests(&script_path, &suite_path).unwrap();
        assert_eq!(report.total, 2);
        assert_eq!(report.failed, 0, "{:?}", report.cases);
    }

    #[test]
    fn lsp_diagnostics_and_utf16_word_lookup_handle_multibyte_lines() {
        assert!(diagnose_source("function on_request() return route.pass() end").is_empty());
        let errs = diagnose_source("function on_request()\n    return 42\nend");
        assert_eq!(errs.len(), 1);

        let src = "-- 中文注释\nlocal ok = str.regex_match(\"中文\", \"^[a-z]+\")\n";
        // UTF-16 offset 2 on line 0 lands inside multi-byte UTF-8 without panicking.
        assert_eq!(word_at(src, 0, 2), "");
        // Line 1: `local ok = str.regex_match(...)` -> UTF-16 col 16 points inside `str.regex_match`.
        assert_eq!(word_at(src, 1, 16), "str.regex_match");
        assert_eq!(word_at(src, 1, 4), "local");
    }
}

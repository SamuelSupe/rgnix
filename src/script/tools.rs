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

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum HeaderValueSpec {
    One(String),
    Many(Vec<String>),
}

#[derive(Clone, Debug, Default, Deserialize)]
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
    #[serde(default)]
    pub healthy_backends: Vec<String>,
    #[serde(default)]
    pub unhealthy_backends: Vec<String>,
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
    #[serde(default)]
    pub mirrors: Option<Vec<String>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CaseReport {
    pub name: String,
    pub passed: bool,
    pub decision: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SuiteReport {
    pub plugin: String,
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub cases: Vec<CaseReport>,
}

pub(crate) fn test_request_to_data(
    req: &TestRequest,
    default_healthy: Option<&std::collections::BTreeSet<String>>,
) -> RequestData {
    let mut headers = BTreeMap::new();
    for (k, v) in &req.headers {
        let vals = match v {
            HeaderValueSpec::One(s) => vec![s.clone()],
            HeaderValueSpec::Many(list) => list.clone(),
        };
        headers.insert(k.to_ascii_lowercase(), vals);
    }
    let body = req.body.as_ref().map(|b| crate::body::BodyView {
        bytes: bytes::Bytes::from(b.clone()),
        complete: req.body_complete,
    });
    let mut backend_health = BTreeMap::new();
    if req.healthy_backends.is_empty() {
        if let Some(allowed) = default_healthy {
            for b in allowed {
                backend_health.insert(b.clone(), true);
            }
        }
    } else {
        for b in &req.healthy_backends {
            backend_health.insert(b.clone(), true);
        }
    }
    for b in &req.unhealthy_backends {
        backend_health.insert(b.clone(), false);
    }
    RequestData {
        claims: req.claims.clone().into(),
        method: req.method.clone(),
        path: req.path.clone(),
        query: req.query.clone(),
        host: req.host.clone(),
        remote_addr: req.remote_addr.clone(),
        scheme: if req.scheme.is_empty() {
            "http".into()
        } else {
            req.scheme.clone()
        },
        now_ms: req.now_ms,
        headers: super::RequestHeaders::from_multi(headers),
        body,
        backend_health,
        defense: Default::default(),
    }
}

pub fn run_tests(plugin: &Path, suite_path: &Path) -> Result<SuiteReport> {
    let compiler = Compiler::new()?;
    let script = compiler
        .load(plugin)
        .with_context(|| format!("load plugin {}", plugin.display()))?;
    let bytes = crate::controls::read_bounded(suite_path, 4 * 1024 * 1024)?;
    let suite: TestSuite = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse test suite {}", suite_path.display()))?;
    run_tests_compiled(&plugin.display().to_string(), &script, suite, None)
}

pub(crate) fn run_tests_compiled(
    plugin_label: &str,
    script: &super::CompiledScript,
    suite: TestSuite,
    default_config: Option<std::sync::Arc<PluginConfig>>,
) -> Result<SuiteReport> {
    ensure!(
        !suite.cases.is_empty() && suite.cases.len() <= 1000,
        "test suite must contain 1..=1000 cases"
    );

    let mut reports = Vec::with_capacity(suite.cases.len());
    for case in suite.cases {
        let plugin_config =
            if case.request.plugin_config.is_some() || !case.request.allowed_metrics.is_empty() {
                let val = case
                    .request
                    .plugin_config
                    .clone()
                    .unwrap_or_else(|| json!({}));
                Some(std::sync::Arc::new(
                    PluginConfig::from_value(&val, None)?
                        .with_policy(&case.request.allowed_metrics, None)?,
                ))
            } else {
                default_config.clone()
            };
        let req = std::sync::Arc::new(test_request_to_data(&case.request, None));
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
                if let Some(expected) = &case.expect.mirrors {
                    let mut got = outcome.mirrors.clone();
                    got.sort();
                    let mut expected = expected.clone();
                    expected.sort();
                    if got != expected {
                        failures.push(format!("mirrors: expected {expected:?}, got {got:?}"));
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
        plugin: plugin_label.to_owned(),
        total,
        passed,
        failed: total - passed,
        cases: reports,
    })
}

pub(crate) fn run_tests_declarative(
    plugin_label: &str,
    decl: &crate::model::DeclarativeExperiment,
    suite: TestSuite,
) -> Result<SuiteReport> {
    ensure!(
        !suite.cases.is_empty() && suite.cases.len() <= 1000,
        "test suite must contain 1..=1000 cases"
    );
    let mut reports = Vec::with_capacity(suite.cases.len());
    for (idx, case) in suite.cases.into_iter().enumerate() {
        let req = test_request_to_data(&case.request, None);
        let default_healthy_when_unspecified = case.request.healthy_backends.is_empty();
        let mut roll_state = (idx as u32).wrapping_mul(2654435761);
        let outcome = decl.evaluate(
            &req,
            |backend| {
                req.backend_health
                    .get(backend)
                    .copied()
                    .unwrap_or(default_healthy_when_unspecified)
            },
            || {
                roll_state = roll_state.wrapping_add(1013904223);
                roll_state % 10_000
            },
        );
        let mut failures = Vec::new();
        let actual_body_str = match &outcome.decision {
            Decision::Reply { body, .. } => Some(String::from_utf8_lossy(body).into_owned()),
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
        let decision_label = match &outcome.decision {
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
        if let Some(expected) = &case.expect.mirrors {
            let mut got = outcome.mirrors.clone();
            got.sort();
            let mut expected = expected.clone();
            expected.sort();
            if got != expected {
                failures.push(format!("mirrors: expected {expected:?}, got {got:?}"));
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
        plugin: plugin_label.to_owned(),
        total,
        passed,
        failed: total - passed,
        cases: reports,
    })
}

pub fn check_wasm(path: &Path) -> Result<super::budget::ModuleInspection> {
    let bytes = crate::controls::read_bounded(path, super::artifact::max_artifact_bytes())?;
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
        let closes_same_line = opens_block && last_word(code) == "end";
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

macro_rules! api_docs {
    ($(($name:expr, $sig:expr, $doc:expr)),* $(,)?) => {
        &[$(ApiDoc { name: $name, signature: $sig, doc: $doc }),*]
    };
}
const API_DOCS: &[ApiDoc] = api_docs![
    (
        "req.method",
        "req.method() -> string",
        "HTTP request method (e.g. \"GET\", \"POST\")."
    ),
    (
        "req.path",
        "req.path() -> string",
        "Normalized decoded request path (or staged path from req.set_path)."
    ),
    (
        "req.query",
        "req.query() -> string",
        "Raw query string without leading `?`."
    ),
    (
        "req.host",
        "req.host() -> string",
        "Lowercase request authority host without port."
    ),
    (
        "req.remote_addr",
        "req.remote_addr() -> string",
        "Client IP resolved by the trusted-proxy policy."
    ),
    (
        "req.header",
        "req.header(name: string) -> string?",
        "Case-insensitive request header lookup; nil if absent."
    ),
    (
        "req.arg",
        "req.arg(name: string) -> string?",
        "First form-decoded query parameter matching `name`; nil if absent."
    ),
    (
        "req.cookie",
        "req.cookie(name: string) -> string?",
        "First raw Cookie value matching `name`; nil if absent."
    ),
    (
        "req.claim",
        "req.claim(name: string) -> string?",
        "Verified scalar JWT claim (available after JWT authentication)."
    ),
    (
        "req.body",
        "req.body() -> string?",
        "Visible UTF-8 request body view when `rgnix_request_body` is enabled."
    ),
    (
        "req.body_len",
        "req.body_len() -> int",
        "Length in bytes of the visible request body view."
    ),
    (
        "req.body_complete",
        "req.body_complete() -> bool",
        "True when the full request body was buffered."
    ),
    (
        "req.body_truncated",
        "req.body_truncated() -> bool",
        "True when only a prefix of the body was inspected."
    ),
    (
        "req.body_contains",
        "req.body_contains(pattern: string) -> bool",
        "Subslice byte search across the visible request body (works on non-UTF-8)."
    ),
    (
        "req.json_string",
        "req.json_string(pointer: string) -> string?",
        "RFC 6901 JSON Pointer string lookup on complete JSON bodies."
    ),
    (
        "req.json_int",
        "req.json_int(pointer: string, fallback: int) -> int",
        "RFC 6901 JSON Pointer i64 lookup with fallback."
    ),
    (
        "req.json_bool",
        "req.json_bool(pointer: string, fallback: bool) -> bool",
        "RFC 6901 JSON Pointer boolean lookup with fallback."
    ),
    (
        "req.set_path",
        "req.set_path(path: string)",
        "Rewrite outbound decoded path (must start with `/`, max 8 KiB)."
    ),
    (
        "req.set_query",
        "req.set_query(query: string)",
        "Set raw outbound query string (empty string clears query)."
    ),
    (
        "req.set_header",
        "req.set_header(name: string, value: string)",
        "Set/replace an outbound request header (transport headers forbidden)."
    ),
    (
        "req.remove_header",
        "req.remove_header(name: string)",
        "Remove an outbound request header."
    ),
    (
        "route.pass",
        "route.pass() -> Action",
        "Continue with the matched route's default action."
    ),
    (
        "route.proxy",
        "route.proxy(backend: string) -> Action",
        "Route to an authorized upstream alias or `service:port`."
    ),
    (
        "resp.reply",
        "resp.reply(status: int, body: string) -> Action",
        "Short-circuit with a direct HTTP response (200..599, max 64 KiB)."
    ),
    (
        "resp.status",
        "resp.status() -> int",
        "Response status code (only in `on_response`)."
    ),
    (
        "resp.header",
        "resp.header(name: string) -> string?",
        "Read response header in `on_response`."
    ),
    (
        "resp.set_header",
        "resp.set_header(name: string, value: string)",
        "Set response header in `on_response`."
    ),
    (
        "resp.remove_header",
        "resp.remove_header(name: string)",
        "Remove response header in `on_response`."
    ),
    (
        "str.concat",
        "str.concat(a: string, b: string) -> string",
        "Concatenate two strings (max 64 KiB)."
    ),
    (
        "str.eq",
        "str.eq(a: string?, b: string?) -> bool",
        "Compare two strings safely (nil-safe)."
    ),
    (
        "str.starts_with",
        "str.starts_with(s: string, prefix: string) -> bool",
        "Check whether `s` starts with `prefix`."
    ),
    (
        "str.ends_with",
        "str.ends_with(s: string, suffix: string) -> bool",
        "Check whether `s` ends with `suffix`."
    ),
    (
        "str.contains",
        "str.contains(s: string, needle: string) -> bool",
        "Check whether `s` contains `needle`."
    ),
    (
        "str.len",
        "str.len(s: string) -> int",
        "UTF-8 byte length of `s`."
    ),
    (
        "str.lower",
        "str.lower(s: string) -> string",
        "ASCII lowercase copy of `s`."
    ),
    (
        "str.trim",
        "str.trim(s: string) -> string",
        "Strip leading and trailing Unicode whitespace."
    ),
    (
        "str.int_to_str",
        "str.int_to_str(n: int) -> string",
        "Format a 64-bit integer as base-10 text."
    ),
    (
        "str.hash",
        "str.hash(s: string) -> int",
        "Deterministic non-negative SHA-256 prefix hash for stable bucketing."
    ),
    (
        "str.regex_match",
        "str.regex_match(s: string, pattern: string) -> bool",
        "Bounded linear-time RE2 regex match (no catastrophic backtracking)."
    ),
    (
        "str.regex_replace",
        "str.regex_replace(s: string, pattern: string, repl: string) -> string",
        "Bounded linear-time RE2 regex replace supporting `$1..$9` captures."
    ),
    (
        "pkt.src_in",
        "pkt.src_in(cidr: string) -> bool",
        "XDP/TC only: check whether packet source IP belongs to CIDR."
    ),
    (
        "pkt.dst_in",
        "pkt.dst_in(cidr: string) -> bool",
        "XDP/TC only: check whether packet destination IP belongs to CIDR."
    ),
    (
        "pkt.src_in_set",
        "pkt.src_in_set(name: string) -> bool",
        "XDP/TC only: check dynamic LPM address set membership for source IP."
    ),
    (
        "pkt.dst_in_set",
        "pkt.dst_in_set(name: string) -> bool",
        "XDP/TC only: check dynamic LPM address set membership for destination IP."
    ),
    (
        "pkt.ip_version",
        "pkt.ip_version() -> int",
        "XDP/TC only: IP version (4 or 6, or 0 for non-IP)."
    ),
    (
        "pkt.protocol",
        "pkt.protocol() -> int",
        "XDP/TC only: L4 IP protocol number (e.g. 6=TCP, 17=UDP, 1=ICMP, 58=ICMPv6)."
    ),
    (
        "pkt.src_port",
        "pkt.src_port() -> int",
        "XDP/TC only: L4 source port (0 when unavailable)."
    ),
    (
        "pkt.dst_port",
        "pkt.dst_port() -> int",
        "XDP/TC only: L4 destination port (0 when unavailable)."
    ),
    (
        "pkt.len",
        "pkt.len() -> int",
        "XDP/TC only: total Ethernet frame length in bytes."
    ),
    (
        "pkt.is_tcp",
        "pkt.is_tcp() -> bool",
        "XDP/TC only: true when IP protocol is TCP (6)."
    ),
    (
        "pkt.is_udp",
        "pkt.is_udp() -> bool",
        "XDP/TC only: true when IP protocol is UDP (17)."
    ),
    (
        "pkt.has_ports",
        "pkt.has_ports() -> bool",
        "XDP/TC only: true when L4 TCP/UDP ports were parsed."
    ),
    (
        "pkt.fragmented",
        "pkt.fragmented() -> bool",
        "XDP/TC only: true when the packet is an IPv4 or IPv6 fragment."
    ),
    (
        "pkt.tcp_syn",
        "pkt.tcp_syn() -> bool",
        "XDP/TC only: true for TCP SYN without ACK."
    ),
    (
        "pkt.tcp_ack",
        "pkt.tcp_ack() -> bool",
        "XDP/TC only: true when TCP ACK flag is set."
    ),
    (
        "pkt.tcp_rst",
        "pkt.tcp_rst() -> bool",
        "XDP/TC only: true when TCP RST flag is set."
    ),
    (
        "pkt.tcp_fin",
        "pkt.tcp_fin() -> bool",
        "XDP/TC only: true when TCP FIN flag is set."
    ),
    (
        "pkt.tcp_flags",
        "pkt.tcp_flags() -> int",
        "XDP/TC only: return raw 8-bit TCP flags bitmask."
    ),
    (
        "pkt.tcp_invalid_flags",
        "pkt.tcp_invalid_flags() -> bool",
        "XDP/TC only: true for malformed TCP flag combinations (NULL, XMAS, SYN+FIN, SYN+RST)."
    ),
    (
        "pkt.icmp_type",
        "pkt.icmp_type() -> int",
        "XDP/TC only: return ICMPv4/ICMPv6 type or 65535 if not ICMP."
    ),
    (
        "pkt.icmp_code",
        "pkt.icmp_code() -> int",
        "XDP/TC only: return ICMPv4/ICMPv6 code or 65535 if not ICMP."
    ),
    (
        "pkt.skb_mark",
        "pkt.skb_mark() -> int",
        "TC only: read sk_buff->mark."
    ),
    (
        "xdp.allow",
        "xdp.allow(id: string, key: string, rate: int, burst: int) -> bool",
        "XDP/TC only: consume 1 packet token from named GCRA bucket."
    ),
    (
        "xdp.allow_bytes",
        "xdp.allow_bytes(id: string, key: string, rate: int, burst: int) -> bool",
        "XDP/TC only: consume packet byte-length tokens from named GCRA bucket."
    ),
    (
        "xdp.allow_rate",
        "xdp.allow_rate(pps: int) -> bool",
        "XDP/TC only: legacy fixed-window per-second packet rate limiter."
    ),
    (
        "xdp.pass",
        "xdp.pass(rule: string)",
        "XDP only: pass packet with named metric rule."
    ),
    (
        "xdp.drop",
        "xdp.drop(rule: string)",
        "XDP only: drop packet with named metric rule."
    ),
    (
        "tc.pass",
        "tc.pass(rule: string)",
        "TC only: pass packet with named metric rule."
    ),
    (
        "tc.drop",
        "tc.drop(rule: string)",
        "TC only: drop packet with named metric rule."
    ),
    (
        "config.get",
        "config.get(key: string) -> string?",
        "Read scalar value from RoutePolicy script config / params.json; nil if absent."
    ),
    (
        "config.get_or",
        "config.get_or(key: string, default: string) -> string",
        "Read scalar value from script config / params.json, returning `default` if absent."
    ),
    (
        "config.int",
        "config.int(key: string, fallback: int) -> int",
        "Read integer parameter from script config / params.json, returning `fallback` if missing or non-integer."
    ),
    (
        "route.add_mirror",
        "route.add_mirror(backend: string)",
        "Stage an asynchronous shadow mirror target (up to 4 per request); composes with route.pass() or route.proxy()."
    ),
    (
        "backend.healthy",
        "backend.healthy(backend: string) -> bool",
        "Return true when the declared backend has at least one eligible endpoint and is below max_inflight."
    ),
    (
        "cohort.bucket",
        "cohort.bucket(key: string, salt: string, buckets: int) -> int",
        "Deterministic Full64 SHA-256 cohort bucketing in [0, buckets) matching RoutePolicy cohortHash: full64."
    ),
    (
        "req.header_or",
        "req.header_or(name: string, default: string) -> string",
        "Case-insensitive request header lookup returning `default` when absent."
    ),
    (
        "req.arg_or",
        "req.arg_or(name: string, default: string) -> string",
        "Form-decoded query parameter lookup returning `default` when absent."
    ),
    (
        "req.json_string_or",
        "req.json_string_or(pointer: string, default: string) -> string",
        "JSON Pointer string lookup on complete request body returning `default` when missing or non-string."
    ),
    (
        "exp.set_reason",
        "exp.set_reason(reason: string)",
        "Attach a low-cardinality scheduling reason tag to OTel trace and access log."
    ),
    (
        "sec.waf_score",
        "sec.waf_score() -> int",
        "Return the effective L1 WAF anomaly score (including taint boost) computed for this request."
    ),
    (
        "sec.is_trapped",
        "sec.is_trapped() -> bool",
        "Return true if the resolved client IP is currently marked Trapped or Banned in the taint table."
    ),
    (
        "sec.has_tag",
        "sec.has_tag(tag: string) -> bool",
        "Return true if L1 defense recorded the given tag (e.g., `sqli`, `xss`, `scanner`, `decoy`, `trapped`)."
    ),
    (
        "resp.reply_with",
        "resp.reply_with(status: int, content_type: string, body: string) -> Action",
        "Respond directly with custom Content-Type (up to 64 KiB body), useful for JSON/HTML decoys."
    ),
];

pub(crate) fn find_api_doc(name: &str) -> Option<(&'static str, &'static str)> {
    API_DOCS
        .iter()
        .find(|d| d.name == name)
        .map(|d| (d.signature, d.doc))
}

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
    let check = match super::syntax::parse_functions(source) {
        Err(err) => Err(err),
        Ok(funcs) => {
            #[cfg(feature = "xdp")]
            let has = |name: &str| funcs.iter().any(|f| f.name == name);
            #[cfg(not(feature = "xdp"))]
            let _ = &funcs;
            #[cfg(feature = "xdp")]
            if has("on_xdp") && !has("on_request") {
                crate::xdp::compiler::translate_hook(
                    source,
                    None,
                    crate::xdp::config::HookKind::Xdp,
                )
                .map(|_| ())
            } else if has("on_tc_ingress") && !has("on_request") {
                crate::xdp::compiler::translate_hook(
                    source,
                    None,
                    crate::xdp::config::HookKind::TcIngress,
                )
                .map(|_| ())
            } else if has("on_tc_egress") && !has("on_request") {
                crate::xdp::compiler::translate_hook(
                    source,
                    None,
                    crate::xdp::config::HookKind::TcEgress,
                )
                .map(|_| ())
            } else {
                codegen::compile(source).map(|_| ())
            }
            #[cfg(not(feature = "xdp"))]
            {
                codegen::compile(source).map(|_| ())
            }
        }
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
    use std::io::Read;
    const MAX_LSP_HEADER_LINE: usize = 8192;
    const MAX_LSP_HEADER_LINES: usize = 32;
    let mut content_length: Option<usize> = None;
    let mut raw = Vec::new();
    let mut header_lines = 0usize;
    loop {
        raw.clear();
        let n = reader
            .by_ref()
            .take((MAX_LSP_HEADER_LINE + 1) as u64)
            .read_until(b'\n', &mut raw)?;
        if n == 0 {
            return Ok(None);
        }
        ensure!(
            raw.len() <= MAX_LSP_HEADER_LINE,
            "LSP header line exceeds {MAX_LSP_HEADER_LINE} bytes"
        );
        let line = std::str::from_utf8(&raw).context("LSP header is not valid UTF-8")?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        header_lines += 1;
        ensure!(
            header_lines <= MAX_LSP_HEADER_LINES,
            "LSP frame exceeds {MAX_LSP_HEADER_LINES} header lines"
        );
        if let Some((hdr, val)) = trimmed.split_once(':')
            && hdr.trim().eq_ignore_ascii_case("content-length")
        {
            let parsed: usize = val.trim().parse().context("invalid Content-Length")?;
            if let Some(prev) = content_length {
                ensure!(prev == parsed, "conflicting Content-Length headers");
            }
            content_length = Some(parsed);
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

        // Single-line `else ... end` / `elseif ... end` must close the block without drifting indent.
        let single_else = "function on_request()\nif req.path() == \"/a\" then\nreturn route.proxy(\"a\")\nelse return route.pass() end\nend\n";
        let fmt_else = format_rgl(single_else).unwrap();
        assert_eq!(
            fmt_else,
            "function on_request()\n    if req.path() == \"/a\" then\n        return route.proxy(\"a\")\n    else return route.pass() end\nend\n"
        );
        assert_eq!(format_rgl(&fmt_else).unwrap(), fmt_else);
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

    #[test]
    fn lsp_reader_handles_case_insensitive_content_length_and_bounds_headers() {
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
        let frame = format!("content-length: {}\r\n\r\n{}", body.len(), body);
        let mut cursor = std::io::Cursor::new(frame.as_bytes());
        let msg = read_lsp_message(&mut cursor).unwrap().unwrap();
        assert_eq!(msg["method"], "ping");

        // Oversized header line (> 8 KiB) must be rejected without unbounded allocation.
        let huge_hdr = format!("X-Junk: {}\r\n\r\n", "a".repeat(10_000));
        let mut cursor_huge = std::io::Cursor::new(huge_hdr.as_bytes());
        assert!(read_lsp_message(&mut cursor_huge).is_err());

        // Excess header lines (> 32) must be rejected.
        let many_hdrs = "X-A: 1\r\n".repeat(40) + "\r\n";
        let mut cursor_many = std::io::Cursor::new(many_hdrs.as_bytes());
        assert!(read_lsp_message(&mut cursor_many).is_err());

        // Conflicting Content-Length headers must be rejected.
        let conflict = format!(
            "Content-Length: {}\r\nContent-Length: 99\r\n\r\n{}",
            body.len(),
            body
        );
        let mut cursor_conflict = std::io::Cursor::new(conflict.as_bytes());
        assert!(read_lsp_message(&mut cursor_conflict).is_err());
    }
}

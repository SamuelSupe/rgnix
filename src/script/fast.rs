//! Zero-Wasmtime native evaluator for pure deterministic RGL `on_request` policies.
//!
//! Compiles side-effect-bounded RGL request scripts (header/method/path/query/host checks,
//! local variables, `if/elseif/else`, header/path/query edits, and `route.pass`/`route.proxy`/`resp.reply`)
//! directly into pre-validated HTTP primitives (`HeaderName`, `HeaderValue`, `StatusCode`, `Bytes`)
//! when `on_response` is absent. Complex RGL scripts (loops, regex, claims, body inspection, logging,
//! metrics, config lookup) return `None` from `compile()` and execute through Wasmtime unchanged.

use super::{
    syntax::{self, Expr, Stmt},
    validate_header_edit, validate_header_edit_for, validate_rewrite_uri,
};
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use std::{borrow::Cow, collections::HashMap, sync::Arc};

#[derive(Clone, Debug)]
pub enum FastValue {
    Int(i64),
    Bool(bool),
    Str(Option<String>),
    Nil,
}

impl FastValue {
    #[inline]
    fn truthy(&self) -> bool {
        match self {
            Self::Bool(b) => *b,
            Self::Int(n) => *n != 0,
            Self::Str(Some(_)) => true,
            Self::Str(None) | Self::Nil => false,
        }
    }

    #[inline]
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => s.as_deref(),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub enum FastExpr {
    Int(i64),
    Bool(bool),
    Str(String),
    Nil,
    Local(usize),
    Method,
    Path,
    Query,
    Host,
    Header(HeaderName),
    Not(Box<FastExpr>),
    Eq(Box<FastExpr>, Box<FastExpr>),
    Ne(Box<FastExpr>, Box<FastExpr>),
    And(Box<FastExpr>, Box<FastExpr>),
    Or(Box<FastExpr>, Box<FastExpr>),
    Concat(Box<FastExpr>, Box<FastExpr>),
    StartsWith(Box<FastExpr>, Box<FastExpr>),
    EndsWith(Box<FastExpr>, Box<FastExpr>),
    Contains(Box<FastExpr>, Box<FastExpr>),
    StrLen(Box<FastExpr>),
    StrLower(Box<FastExpr>),
    StrTrim(Box<FastExpr>),
}

#[derive(Clone, Debug)]
pub enum HeaderValSpec {
    Const(HeaderValue),
    Dynamic(FastExpr),
}

#[derive(Clone, Debug)]
pub enum FastDecision {
    Pass,
    Proxy(Box<str>),
    Reply { status: StatusCode, body: Bytes },
}

#[derive(Debug)]
pub enum FastDecisionRef<'a> {
    Pass,
    Proxy(&'a str),
    Reply { status: StatusCode, body: &'a Bytes },
}

#[derive(Debug)]
pub enum FastHeaderOp {
    Set(HeaderName, HeaderValue),
    Remove(HeaderName),
}

#[derive(Debug)]
pub struct FastEvalResult<'a> {
    pub decision: FastDecisionRef<'a>,
    pub header_ops: Vec<FastHeaderOp>,
    pub rewritten_path: Option<String>,
}

#[derive(Clone, Debug)]
pub enum FastStmt {
    Local(usize, FastExpr),
    If(Vec<(FastExpr, Vec<FastStmt>)>, Vec<FastStmt>),
    SetHeader {
        name: HeaderName,
        val: HeaderValSpec,
    },
    RemoveHeader(HeaderName),
    SetPath(FastExpr),
    SetQuery(FastExpr),
    Return(Option<FastDecision>),
}

#[derive(Debug)]
pub struct FastRequestPlan {
    locals_count: usize,
    uses_host: bool,
    uses_path: bool,
    uses_query: bool,
    mutates_uri: bool,
    body: Vec<FastStmt>,
}

#[derive(Debug)]
pub enum FastEvalError {
    BadPathRewrite(String),
    BadHeaderEdit(String),
    NilString,
    StringTooLong,
}

impl std::fmt::Display for FastEvalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadPathRewrite(msg) => write!(f, "invalid rewrite URI: {msg}"),
            Self::BadHeaderEdit(msg) => write!(f, "invalid header edit: {msg}"),
            Self::NilString => f.write_str("nil string"),
            Self::StringTooLong => f.write_str("string exceeds 64 KiB"),
        }
    }
}

const MAX_FAST_NODES: usize = 128;
const MAX_FAST_HEADER_OPS: usize = 32;
const MAX_FAST_LITERAL_BYTES: usize = 16 * 1024;
const MAX_FAST_EVAL_BYTES: usize = super::HOST_LIMIT;
const MAX_FAST_EVAL_OPS: usize = 256;

#[derive(Default)]
struct LowerCtx {
    locals: HashMap<String, usize>,
    next_slot: usize,
    nodes: usize,
    header_ops: usize,
    literal_bytes: usize,
    uses_host: bool,
    uses_path: bool,
    uses_query: bool,
    mutates_uri: bool,
}

impl LowerCtx {
    fn bump_node(&mut self) -> Option<()> {
        self.nodes += 1;
        (self.nodes <= MAX_FAST_NODES).then_some(())
    }
    fn bump_literal(&mut self, len: usize) -> Option<()> {
        self.literal_bytes = self.literal_bytes.saturating_add(len);
        (self.literal_bytes <= MAX_FAST_LITERAL_BYTES).then_some(())
    }
    fn bump_header_op(&mut self) -> Option<()> {
        self.header_ops += 1;
        (self.header_ops <= MAX_FAST_HEADER_OPS).then_some(())
    }
    fn resolve_local(&self, name: &str) -> Option<usize> {
        self.locals.get(name).copied()
    }
    fn declare_local(&mut self, name: &str) -> Option<usize> {
        if self.next_slot >= 16 {
            return None;
        }
        let idx = self.next_slot;
        self.next_slot += 1;
        self.locals.insert(name.to_owned(), idx);
        Some(idx)
    }
}

fn lower_expr(expr: &Expr, ctx: &mut LowerCtx) -> Option<FastExpr> {
    ctx.bump_node()?;
    match expr {
        Expr::Int(n) => Some(FastExpr::Int(*n)),
        Expr::Bool(b) => Some(FastExpr::Bool(*b)),
        Expr::Str(s) => {
            ctx.bump_literal(s.len())?;
            Some(FastExpr::Str(s.clone()))
        }
        Expr::Nil => Some(FastExpr::Nil),
        Expr::Var(name) => ctx.resolve_local(name).map(FastExpr::Local),
        Expr::Unary(op, inner) if op == "not" || op == "!" => {
            Some(FastExpr::Not(Box::new(lower_expr(inner, ctx)?)))
        }
        Expr::Binary(op, a, b) => match op.as_str() {
            "==" => Some(FastExpr::Eq(
                Box::new(lower_expr(a, ctx)?),
                Box::new(lower_expr(b, ctx)?),
            )),
            "~=" | "!=" => Some(FastExpr::Ne(
                Box::new(lower_expr(a, ctx)?),
                Box::new(lower_expr(b, ctx)?),
            )),
            "and" | "&&" => Some(FastExpr::And(
                Box::new(lower_expr(a, ctx)?),
                Box::new(lower_expr(b, ctx)?),
            )),
            "or" | "||" => Some(FastExpr::Or(
                Box::new(lower_expr(a, ctx)?),
                Box::new(lower_expr(b, ctx)?),
            )),
            ".." => Some(FastExpr::Concat(
                Box::new(lower_expr(a, ctx)?),
                Box::new(lower_expr(b, ctx)?),
            )),
            _ => None,
        },
        Expr::Call(name, args) => match (name.as_str(), args.as_slice()) {
            ("req.method", []) => Some(FastExpr::Method),
            ("req.path", []) => {
                ctx.uses_path = true;
                Some(FastExpr::Path)
            }
            ("req.query", []) => {
                ctx.uses_query = true;
                Some(FastExpr::Query)
            }
            ("req.host", []) => {
                ctx.uses_host = true;
                Some(FastExpr::Host)
            }
            ("req.header", [Expr::Str(k)]) => {
                let hn = HeaderName::from_bytes(k.as_bytes()).ok()?;
                Some(FastExpr::Header(hn))
            }
            ("str.eq", [a, b]) => Some(FastExpr::Eq(
                Box::new(lower_expr(a, ctx)?),
                Box::new(lower_expr(b, ctx)?),
            )),
            ("str.concat", [a, b]) => Some(FastExpr::Concat(
                Box::new(lower_expr(a, ctx)?),
                Box::new(lower_expr(b, ctx)?),
            )),
            ("str.starts_with", [a, b]) => Some(FastExpr::StartsWith(
                Box::new(lower_expr(a, ctx)?),
                Box::new(lower_expr(b, ctx)?),
            )),
            ("str.ends_with", [a, b]) => Some(FastExpr::EndsWith(
                Box::new(lower_expr(a, ctx)?),
                Box::new(lower_expr(b, ctx)?),
            )),
            ("str.contains", [a, b]) => Some(FastExpr::Contains(
                Box::new(lower_expr(a, ctx)?),
                Box::new(lower_expr(b, ctx)?),
            )),
            ("str.len", [a]) => Some(FastExpr::StrLen(Box::new(lower_expr(a, ctx)?))),
            ("str.lower", [a]) => Some(FastExpr::StrLower(Box::new(lower_expr(a, ctx)?))),
            ("str.trim", [a]) => Some(FastExpr::StrTrim(Box::new(lower_expr(a, ctx)?))),
            _ => None,
        },
        _ => None,
    }
}

fn lower_block(stmts: &[Stmt], ctx: &mut LowerCtx) -> Option<Vec<FastStmt>> {
    let outer_locals = ctx.locals.clone();
    let mut out = Vec::with_capacity(stmts.len());
    for stmt in stmts {
        ctx.bump_node()?;
        match stmt {
            Stmt::Local(name, expr) => {
                let val = lower_expr(expr, ctx)?;
                let idx = ctx.declare_local(name)?;
                out.push(FastStmt::Local(idx, val));
            }
            Stmt::Assign(name, expr) => {
                let idx = ctx.resolve_local(name)?;
                let val = lower_expr(expr, ctx)?;
                out.push(FastStmt::Local(idx, val));
            }
            Stmt::If(branches, else_body) => {
                let mut fast_branches = Vec::with_capacity(branches.len());
                for (cond, body) in branches {
                    fast_branches.push((lower_expr(cond, ctx)?, lower_block(body, ctx)?));
                }
                let fast_else = lower_block(else_body, ctx)?;
                out.push(FastStmt::If(fast_branches, fast_else));
            }
            Stmt::Call(Expr::Call(name, args)) => match (name.as_str(), args.as_slice()) {
                ("req.set_header", [Expr::Str(k), val_expr]) => {
                    ctx.bump_header_op()?;
                    let hn = HeaderName::from_bytes(k.as_bytes()).ok()?;
                    let spec = if let Expr::Str(v) = val_expr {
                        ctx.bump_literal(v.len())?;
                        let (_, cleaned) =
                            validate_header_edit_for(k, Some(v.clone()), false).ok()?;
                        let hv = HeaderValue::from_str(&cleaned?).ok()?;
                        HeaderValSpec::Const(hv)
                    } else {
                        validate_header_edit(k, Some(String::new())).ok()?;
                        HeaderValSpec::Dynamic(lower_expr(val_expr, ctx)?)
                    };
                    out.push(FastStmt::SetHeader {
                        name: hn,
                        val: spec,
                    });
                }
                ("req.remove_header", [Expr::Str(k)]) => {
                    ctx.bump_header_op()?;
                    let (cleaned_k, _) = validate_header_edit(k, None).ok()?;
                    let hn = HeaderName::from_bytes(cleaned_k.as_bytes()).ok()?;
                    out.push(FastStmt::RemoveHeader(hn));
                }
                ("req.set_path", [expr]) => {
                    ctx.mutates_uri = true;
                    out.push(FastStmt::SetPath(lower_expr(expr, ctx)?));
                }
                ("req.set_query", [expr]) => {
                    ctx.mutates_uri = true;
                    out.push(FastStmt::SetQuery(lower_expr(expr, ctx)?));
                }
                _ => return None,
            },
            Stmt::Return(None) => out.push(FastStmt::Return(None)),
            Stmt::Return(Some(Expr::Call(name, args))) => match (name.as_str(), args.as_slice()) {
                ("route.pass", []) => out.push(FastStmt::Return(Some(FastDecision::Pass))),
                ("route.proxy", [Expr::Str(backend)]) => {
                    if backend.is_empty() || backend.len() > 512 {
                        return None;
                    }
                    out.push(FastStmt::Return(Some(FastDecision::Proxy(
                        backend.as_str().into(),
                    ))));
                }
                ("resp.reply", [Expr::Int(status), Expr::Str(body)]) => {
                    let code = u16::try_from(*status).ok()?;
                    if !(200..=599).contains(&code) || body.len() > 65536 {
                        return None;
                    }
                    let status = StatusCode::from_u16(code).ok()?;
                    out.push(FastStmt::Return(Some(FastDecision::Reply {
                        status,
                        body: Bytes::copy_from_slice(body.as_bytes()),
                    })));
                }
                _ => return None,
            },
            Stmt::While(_, _) | Stmt::Return(Some(_)) | Stmt::Call(_) => return None,
        }
    }
    ctx.locals = outer_locals;
    Some(out)
}

impl FastRequestPlan {
    /// Deep-clone this plan with fresh `HeaderName`, `HeaderValue`, and `Bytes`
    /// allocations so worker threads never contend on shared atomic refcounts.
    pub fn clone_isolated(&self) -> Arc<Self> {
        fn iso_name(n: &HeaderName) -> HeaderName {
            HeaderName::from_bytes(n.as_str().as_bytes()).expect("validated header name")
        }
        fn iso_val(v: &HeaderValue) -> HeaderValue {
            HeaderValue::from_bytes(v.as_bytes()).expect("validated header value")
        }
        fn iso_expr(e: &FastExpr) -> FastExpr {
            match e {
                FastExpr::Int(n) => FastExpr::Int(*n),
                FastExpr::Bool(b) => FastExpr::Bool(*b),
                FastExpr::Str(s) => FastExpr::Str(s.clone()),
                FastExpr::Nil => FastExpr::Nil,
                FastExpr::Local(i) => FastExpr::Local(*i),
                FastExpr::Method => FastExpr::Method,
                FastExpr::Path => FastExpr::Path,
                FastExpr::Query => FastExpr::Query,
                FastExpr::Host => FastExpr::Host,
                FastExpr::Header(hn) => FastExpr::Header(iso_name(hn)),
                FastExpr::Not(a) => FastExpr::Not(Box::new(iso_expr(a))),
                FastExpr::Eq(a, b) => FastExpr::Eq(Box::new(iso_expr(a)), Box::new(iso_expr(b))),
                FastExpr::Ne(a, b) => FastExpr::Ne(Box::new(iso_expr(a)), Box::new(iso_expr(b))),
                FastExpr::And(a, b) => FastExpr::And(Box::new(iso_expr(a)), Box::new(iso_expr(b))),
                FastExpr::Or(a, b) => FastExpr::Or(Box::new(iso_expr(a)), Box::new(iso_expr(b))),
                FastExpr::Concat(a, b) => {
                    FastExpr::Concat(Box::new(iso_expr(a)), Box::new(iso_expr(b)))
                }
                FastExpr::StartsWith(a, b) => {
                    FastExpr::StartsWith(Box::new(iso_expr(a)), Box::new(iso_expr(b)))
                }
                FastExpr::EndsWith(a, b) => {
                    FastExpr::EndsWith(Box::new(iso_expr(a)), Box::new(iso_expr(b)))
                }
                FastExpr::Contains(a, b) => {
                    FastExpr::Contains(Box::new(iso_expr(a)), Box::new(iso_expr(b)))
                }
                FastExpr::StrLen(a) => FastExpr::StrLen(Box::new(iso_expr(a))),
                FastExpr::StrLower(a) => FastExpr::StrLower(Box::new(iso_expr(a))),
                FastExpr::StrTrim(a) => FastExpr::StrTrim(Box::new(iso_expr(a))),
            }
        }
        fn iso_block(stmts: &[FastStmt]) -> Vec<FastStmt> {
            stmts
                .iter()
                .map(|s| match s {
                    FastStmt::Local(i, e) => FastStmt::Local(*i, iso_expr(e)),
                    FastStmt::If(branches, else_body) => FastStmt::If(
                        branches
                            .iter()
                            .map(|(c, b)| (iso_expr(c), iso_block(b)))
                            .collect(),
                        iso_block(else_body),
                    ),
                    FastStmt::SetHeader { name, val } => FastStmt::SetHeader {
                        name: iso_name(name),
                        val: match val {
                            HeaderValSpec::Const(hv) => HeaderValSpec::Const(iso_val(hv)),
                            HeaderValSpec::Dynamic(e) => HeaderValSpec::Dynamic(iso_expr(e)),
                        },
                    },
                    FastStmt::RemoveHeader(hn) => FastStmt::RemoveHeader(iso_name(hn)),
                    FastStmt::SetPath(e) => FastStmt::SetPath(iso_expr(e)),
                    FastStmt::SetQuery(e) => FastStmt::SetQuery(iso_expr(e)),
                    FastStmt::Return(d) => FastStmt::Return(d.as_ref().map(|d| match d {
                        FastDecision::Pass => FastDecision::Pass,
                        FastDecision::Proxy(b) => FastDecision::Proxy(b.as_ref().into()),
                        FastDecision::Reply { status, body } => FastDecision::Reply {
                            status: *status,
                            body: if body.is_empty() {
                                Bytes::new()
                            } else {
                                Bytes::copy_from_slice(body.as_ref())
                            },
                        },
                    })),
                })
                .collect()
        }
        Arc::new(Self {
            locals_count: self.locals_count,
            uses_host: self.uses_host,
            uses_path: self.uses_path,
            uses_query: self.uses_query,
            mutates_uri: self.mutates_uri,
            body: iso_block(&self.body),
        })
    }

    pub fn visit_proxy_targets<'a>(&'a self, f: &mut impl FnMut(&'a str)) {
        fn walk<'a>(stmts: &'a [FastStmt], f: &mut impl FnMut(&'a str)) {
            for stmt in stmts {
                match stmt {
                    FastStmt::If(branches, otherwise) => {
                        for (_, branch) in branches {
                            walk(branch, f);
                        }
                        walk(otherwise, f);
                    }
                    FastStmt::Return(Some(FastDecision::Proxy(name))) => f(name.as_ref()),
                    _ => {}
                }
            }
        }
        walk(&self.body, f);
    }

    pub fn compile(source: &str) -> Option<Arc<Self>> {
        let parsed = syntax::parse_located(source, "on_request").ok()?;
        if parsed.functions.len() != 1 {
            return None;
        }
        let func = &parsed.functions[0];
        if func.name != "on_request" || !func.params.is_empty() {
            return None;
        }
        let mut ctx = LowerCtx::default();
        let body = lower_block(&func.body, &mut ctx)?;
        Some(Arc::new(Self {
            locals_count: ctx.next_slot,
            uses_host: ctx.uses_host,
            uses_path: ctx.uses_path,
            uses_query: ctx.uses_query,
            mutates_uri: ctx.mutates_uri,
            body,
        }))
    }

    #[cfg(test)]
    #[inline]
    pub fn eval_request<'a, B>(
        &'a self,
        request: &mut http::Request<B>,
    ) -> Result<FastDecisionRef<'a>, FastEvalError> {
        self.eval_request_detailed(request).map(|r| r.decision)
    }

    #[inline]
    pub fn eval_request_detailed<'a, B>(
        &'a self,
        request: &mut http::Request<B>,
    ) -> Result<FastEvalResult<'a>, FastEvalError> {
        let method = request.method().clone();
        let norm_path = if self.uses_path {
            crate::proxy::normalized_path_view(request.uri().path())
                .map(Cow::into_owned)
                .unwrap_or_else(|_| request.uri().path().to_owned())
        } else {
            String::new()
        };
        let raw_query = if self.uses_query || self.mutates_uri {
            request.uri().query().map(str::to_owned)
        } else {
            None
        };
        let orig_path = if self.mutates_uri {
            request.uri().path().to_owned()
        } else {
            String::new()
        };
        let host = if self.uses_host {
            crate::proxy::request_host_parts(request.headers(), request.uri(), request.version())
                .map(Cow::into_owned)
                .unwrap_or_default()
        } else {
            String::new()
        };
        let (result, rewritten_uri) = self.eval_parts_detailed(
            method.as_str(),
            &norm_path,
            &orig_path,
            raw_query.as_deref(),
            &host,
            request.headers_mut(),
        )?;
        if let Some(new_uri) = rewritten_uri {
            *request.uri_mut() = new_uri;
        }
        Ok(result)
    }

    /// Evaluate a `FastRequestPlan` directly against `RequestData` (for `serve_full`
    /// routes that run RGL without `on_response`), avoiding Wasmtime instantiation.
    pub fn eval_request_data(
        &self,
        req: &crate::script::RequestData,
    ) -> anyhow::Result<crate::script::RequestOutcome> {
        let mut locals = [const { FastValue::Nil }; 16];
        let mut path_buf: Option<String> = None;
        let mut query_buf: Option<String> = None;
        let mut header_ops = Vec::new();
        let mut headers = req.headers.http_headers().into_owned();
        let mut budget = EvalBudget::default();
        let view = EvalContext {
            method: &req.method,
            raw_path: &req.path,
            raw_query: &req.query,
            host: &req.host,
            first_value: req.headers.is_first_value(),
            gateway_fallback: req.headers.is_first_value().then_some(&req.headers),
        };
        let decision_ref = eval_block(
            &self.body,
            &view,
            &mut headers,
            &mut header_ops,
            &mut path_buf,
            &mut query_buf,
            &mut locals[..self.locals_count],
            &mut budget,
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        let decision = match decision_ref.unwrap_or(FastDecisionRef::Pass) {
            FastDecisionRef::Pass => crate::script::Decision::Pass,
            FastDecisionRef::Proxy(target) => crate::script::Decision::Proxy(target.to_owned()),
            FastDecisionRef::Reply { status, body } => {
                crate::script::Decision::reply(status.as_u16(), body.as_ref())
            }
        };
        let mut edits = crate::script::Edits {
            path: path_buf,
            query: query_buf,
            ..Default::default()
        };
        for op in header_ops {
            match op {
                FastHeaderOp::Set(name, val) => {
                    edits.headers.push(crate::script::HeaderOp::Set(
                        name.as_str().to_owned(),
                        val.to_str().unwrap_or("").to_owned(),
                    ));
                }
                FastHeaderOp::Remove(name) => {
                    edits
                        .headers
                        .push(crate::script::HeaderOp::Remove(name.as_str().to_owned()));
                }
            }
        }
        Ok(crate::script::RequestOutcome {
            decision,
            edits,
            ..Default::default()
        })
    }

    #[inline]
    fn eval_parts_detailed<'a>(
        &'a self,
        method: &str,
        norm_path: &str,
        orig_uri_path: &str,
        raw_query: Option<&str>,
        host: &str,
        headers: &mut HeaderMap,
    ) -> Result<(FastEvalResult<'a>, Option<http::Uri>), FastEvalError> {
        let mut locals = [const { FastValue::Nil }; 16];
        let mut path_buf: Option<String> = None;
        let mut query_buf: Option<String> = None;
        let mut header_ops = Vec::new();
        let mut budget = EvalBudget::default();
        let view = EvalContext {
            method,
            raw_path: norm_path,
            raw_query: raw_query.unwrap_or(""),
            host,
            first_value: false,
            gateway_fallback: None,
        };
        let decision = eval_block(
            &self.body,
            &view,
            headers,
            &mut header_ops,
            &mut path_buf,
            &mut query_buf,
            &mut locals[..self.locals_count],
            &mut budget,
        )?;
        let rewritten = if path_buf.is_some() || query_buf.is_some() {
            let encoded = match path_buf.as_deref() {
                Some(raw) => Cow::Owned(crate::proxy::encode_path(raw)),
                // Untouched `orig_uri_path` is already percent-encoded.
                None => Cow::Borrowed(orig_uri_path),
            };
            let q = query_buf.as_deref().or(raw_query);
            let target = match q {
                Some(q) if !q.is_empty() => format!("{encoded}?{q}"),
                _ => encoded.into_owned(),
            };
            Some(
                target
                    .parse::<http::Uri>()
                    .map_err(|_| FastEvalError::BadPathRewrite(target))?,
            )
        } else {
            None
        };
        Ok((
            FastEvalResult {
                decision: decision.unwrap_or(FastDecisionRef::Pass),
                header_ops,
                rewritten_path: path_buf,
            },
            rewritten,
        ))
    }
}

#[derive(Default)]
struct EvalBudget {
    ops: usize,
    bytes: usize,
}
impl EvalBudget {
    #[inline]
    fn charge(&mut self, ops: usize, bytes: usize) -> Result<(), FastEvalError> {
        self.ops = self.ops.saturating_add(ops);
        self.bytes = self.bytes.saturating_add(bytes);
        if self.ops > MAX_FAST_EVAL_OPS || self.bytes > MAX_FAST_EVAL_BYTES {
            return Err(FastEvalError::StringTooLong);
        }
        Ok(())
    }
}

struct EvalContext<'a> {
    method: &'a str,
    raw_path: &'a str,
    raw_query: &'a str,
    host: &'a str,
    first_value: bool,
    gateway_fallback: Option<&'a crate::script::RequestHeaders>,
}

#[inline]
fn header_lookup<'a>(
    ctx: &EvalContext<'a>,
    headers: &'a HeaderMap,
    header_ops: &[FastHeaderOp],
    name: &HeaderName,
) -> Option<std::borrow::Cow<'a, str>> {
    let val_to_cow = |v: &'a http::HeaderValue| match v.to_str() {
        Ok(s) => std::borrow::Cow::Borrowed(s),
        Err(_) => String::from_utf8_lossy(v.as_bytes()),
    };
    if ctx.first_value {
        let mutated = header_ops.iter().any(|op| match op {
            FastHeaderOp::Set(n, _) | FastHeaderOp::Remove(n) => n == name,
        });
        if !mutated && let Some(gw) = ctx.gateway_fallback {
            return gw.get(name.as_str()).map(std::borrow::Cow::Borrowed);
        }
        headers.get(name).map(val_to_cow)
    } else {
        let all = headers.get_all(name);
        all.iter()
            .rev()
            .find_map(|v| v.to_str().ok().map(std::borrow::Cow::Borrowed))
            .or_else(|| all.iter().next_back().map(val_to_cow))
    }
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn eval_eq(
    a: &FastExpr,
    b: &FastExpr,
    ctx: &EvalContext<'_>,
    headers: &HeaderMap,
    header_ops: &[FastHeaderOp],
    path_buf: &Option<String>,
    query_buf: &Option<String>,
    locals: &[FastValue],
    budget: &mut EvalBudget,
) -> Result<bool, FastEvalError> {
    budget.charge(1, 0)?;
    // Fast zero-allocation specialization when comparing a header directly against a literal string.
    match (a, b) {
        (FastExpr::Header(hn), FastExpr::Str(lit)) | (FastExpr::Str(lit), FastExpr::Header(hn)) => {
            return Ok(header_lookup(ctx, headers, header_ops, hn).as_deref() == Some(lit.as_str()));
        }
        (FastExpr::Header(hn), FastExpr::Nil) | (FastExpr::Nil, FastExpr::Header(hn)) => {
            return Ok(header_lookup(ctx, headers, header_ops, hn).is_none());
        }
        (FastExpr::Host, FastExpr::Str(lit)) | (FastExpr::Str(lit), FastExpr::Host) => {
            return Ok(ctx.host == lit.as_str());
        }
        (FastExpr::Method, FastExpr::Str(lit)) | (FastExpr::Str(lit), FastExpr::Method) => {
            return Ok(ctx.method == lit.as_str());
        }
        (FastExpr::Path, FastExpr::Str(lit)) | (FastExpr::Str(lit), FastExpr::Path) => {
            let p = path_buf.as_deref().unwrap_or(ctx.raw_path);
            return Ok(p == lit.as_str());
        }
        _ => {}
    }
    let va = eval_expr(
        a, ctx, headers, header_ops, path_buf, query_buf, locals, budget,
    )?;
    let vb = eval_expr(
        b, ctx, headers, header_ops, path_buf, query_buf, locals, budget,
    )?;
    Ok(match (va, vb) {
        (FastValue::Nil, FastValue::Nil) => true,
        (FastValue::Int(x), FastValue::Int(y)) => x == y,
        (FastValue::Bool(x), FastValue::Bool(y)) => x == y,
        (FastValue::Str(x), FastValue::Str(y)) => x == y,
        (FastValue::Str(None), FastValue::Nil) | (FastValue::Nil, FastValue::Str(None)) => true,
        _ => false,
    })
}

#[allow(clippy::too_many_arguments)]
fn eval_expr(
    expr: &FastExpr,
    ctx: &EvalContext<'_>,
    headers: &HeaderMap,
    header_ops: &[FastHeaderOp],
    path_buf: &Option<String>,
    query_buf: &Option<String>,
    locals: &[FastValue],
    budget: &mut EvalBudget,
) -> Result<FastValue, FastEvalError> {
    budget.charge(1, 0)?;
    Ok(match expr {
        FastExpr::Int(n) => FastValue::Int(*n),
        FastExpr::Bool(b) => FastValue::Bool(*b),
        FastExpr::Str(s) => {
            budget.charge(0, s.len())?;
            FastValue::Str(Some(s.clone()))
        }
        FastExpr::Nil => FastValue::Nil,
        FastExpr::Local(idx) => {
            let val = locals[*idx].clone();
            if let FastValue::Str(Some(s)) = &val {
                budget.charge(0, s.len())?;
            }
            val
        }
        FastExpr::Method => FastValue::Str(Some(ctx.method.to_owned())),
        FastExpr::Path => {
            let p = path_buf.as_deref().unwrap_or(ctx.raw_path);
            budget.charge(0, p.len())?;
            FastValue::Str(Some(p.to_owned()))
        }
        FastExpr::Query => {
            let q = query_buf.as_deref().unwrap_or(ctx.raw_query);
            budget.charge(0, q.len())?;
            FastValue::Str(Some(q.to_owned()))
        }
        FastExpr::Host => {
            budget.charge(0, ctx.host.len())?;
            FastValue::Str(Some(ctx.host.to_owned()))
        }
        FastExpr::Header(hn) => {
            let val = header_lookup(ctx, headers, header_ops, hn);
            if let Some(s) = &val {
                budget.charge(0, s.len())?;
            }
            FastValue::Str(val.map(|s| s.into_owned()))
        }
        FastExpr::Not(e) => FastValue::Bool(
            !eval_expr(
                e, ctx, headers, header_ops, path_buf, query_buf, locals, budget,
            )?
            .truthy(),
        ),
        FastExpr::Eq(a, b) => FastValue::Bool(eval_eq(
            a, b, ctx, headers, header_ops, path_buf, query_buf, locals, budget,
        )?),
        FastExpr::Ne(a, b) => FastValue::Bool(!eval_eq(
            a, b, ctx, headers, header_ops, path_buf, query_buf, locals, budget,
        )?),
        FastExpr::And(a, b) => FastValue::Bool(
            eval_expr(
                a, ctx, headers, header_ops, path_buf, query_buf, locals, budget,
            )?
            .truthy()
                && eval_expr(
                    b, ctx, headers, header_ops, path_buf, query_buf, locals, budget,
                )?
                .truthy(),
        ),
        FastExpr::Or(a, b) => FastValue::Bool(
            eval_expr(
                a, ctx, headers, header_ops, path_buf, query_buf, locals, budget,
            )?
            .truthy()
                || eval_expr(
                    b, ctx, headers, header_ops, path_buf, query_buf, locals, budget,
                )?
                .truthy(),
        ),
        FastExpr::Concat(a, b) => {
            let va = eval_expr(
                a, ctx, headers, header_ops, path_buf, query_buf, locals, budget,
            )?;
            let vb = eval_expr(
                b, ctx, headers, header_ops, path_buf, query_buf, locals, budget,
            )?;
            let sa = va.as_str().ok_or(FastEvalError::NilString)?;
            let sb = vb.as_str().ok_or(FastEvalError::NilString)?;
            if sa.len() + sb.len() > 65536 {
                return Err(FastEvalError::StringTooLong);
            }
            budget.charge(0, sa.len() + sb.len())?;
            let mut out = String::with_capacity(sa.len() + sb.len());
            out.push_str(sa);
            out.push_str(sb);
            FastValue::Str(Some(out))
        }
        FastExpr::StartsWith(a, b) => {
            let va = eval_expr(
                a, ctx, headers, header_ops, path_buf, query_buf, locals, budget,
            )?;
            let vb = eval_expr(
                b, ctx, headers, header_ops, path_buf, query_buf, locals, budget,
            )?;
            let sa = va.as_str().ok_or(FastEvalError::NilString)?;
            let sb = vb.as_str().ok_or(FastEvalError::NilString)?;
            FastValue::Bool(sa.starts_with(sb))
        }
        FastExpr::EndsWith(a, b) => {
            let va = eval_expr(
                a, ctx, headers, header_ops, path_buf, query_buf, locals, budget,
            )?;
            let vb = eval_expr(
                b, ctx, headers, header_ops, path_buf, query_buf, locals, budget,
            )?;
            let sa = va.as_str().ok_or(FastEvalError::NilString)?;
            let sb = vb.as_str().ok_or(FastEvalError::NilString)?;
            FastValue::Bool(sa.ends_with(sb))
        }
        FastExpr::Contains(a, b) => {
            let va = eval_expr(
                a, ctx, headers, header_ops, path_buf, query_buf, locals, budget,
            )?;
            let vb = eval_expr(
                b, ctx, headers, header_ops, path_buf, query_buf, locals, budget,
            )?;
            let sa = va.as_str().ok_or(FastEvalError::NilString)?;
            let sb = vb.as_str().ok_or(FastEvalError::NilString)?;
            budget.charge(0, sa.len())?;
            FastValue::Bool(sa.contains(sb))
        }
        FastExpr::StrLen(a) => {
            let va = eval_expr(
                a, ctx, headers, header_ops, path_buf, query_buf, locals, budget,
            )?;
            let sa = va.as_str().ok_or(FastEvalError::NilString)?;
            FastValue::Int(sa.len() as i64)
        }
        FastExpr::StrLower(a) => {
            let va = eval_expr(
                a, ctx, headers, header_ops, path_buf, query_buf, locals, budget,
            )?;
            let sa = va.as_str().ok_or(FastEvalError::NilString)?;
            budget.charge(0, sa.len())?;
            FastValue::Str(Some(sa.to_ascii_lowercase()))
        }
        FastExpr::StrTrim(a) => {
            let va = eval_expr(
                a, ctx, headers, header_ops, path_buf, query_buf, locals, budget,
            )?;
            let sa = va.as_str().ok_or(FastEvalError::NilString)?;
            budget.charge(0, sa.len())?;
            FastValue::Str(Some(sa.trim().to_owned()))
        }
    })
}

#[allow(clippy::too_many_arguments)]
fn eval_cond(
    cond: &FastExpr,
    ctx: &EvalContext<'_>,
    headers: &HeaderMap,
    header_ops: &[FastHeaderOp],
    path_buf: &Option<String>,
    query_buf: &Option<String>,
    locals: &[FastValue],
    budget: &mut EvalBudget,
) -> Result<bool, FastEvalError> {
    match cond {
        FastExpr::Eq(a, b) => eval_eq(
            a, b, ctx, headers, header_ops, path_buf, query_buf, locals, budget,
        ),
        FastExpr::Ne(a, b) => Ok(!eval_eq(
            a, b, ctx, headers, header_ops, path_buf, query_buf, locals, budget,
        )?),
        FastExpr::Not(inner) => Ok(!eval_cond(
            inner, ctx, headers, header_ops, path_buf, query_buf, locals, budget,
        )?),
        FastExpr::And(a, b) => Ok(eval_cond(
            a, ctx, headers, header_ops, path_buf, query_buf, locals, budget,
        )? && eval_cond(
            b, ctx, headers, header_ops, path_buf, query_buf, locals, budget,
        )?),
        FastExpr::Or(a, b) => Ok(eval_cond(
            a, ctx, headers, header_ops, path_buf, query_buf, locals, budget,
        )? || eval_cond(
            b, ctx, headers, header_ops, path_buf, query_buf, locals, budget,
        )?),
        _ => Ok(eval_expr(
            cond, ctx, headers, header_ops, path_buf, query_buf, locals, budget,
        )?
        .truthy()),
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_block<'a>(
    stmts: &'a [FastStmt],
    ctx: &EvalContext<'_>,
    headers: &mut HeaderMap,
    header_ops: &mut Vec<FastHeaderOp>,
    path_buf: &mut Option<String>,
    query_buf: &mut Option<String>,
    locals: &mut [FastValue],
    budget: &mut EvalBudget,
) -> Result<Option<FastDecisionRef<'a>>, FastEvalError> {
    for stmt in stmts {
        budget.charge(1, 0)?;
        match stmt {
            FastStmt::Local(idx, expr) => {
                locals[*idx] = eval_expr(
                    expr, ctx, headers, header_ops, path_buf, query_buf, locals, budget,
                )?;
            }
            FastStmt::If(branches, else_body) => {
                let mut matched = false;
                for (cond, body) in branches {
                    if eval_cond(
                        cond, ctx, headers, header_ops, path_buf, query_buf, locals, budget,
                    )? {
                        matched = true;
                        if let Some(d) = eval_block(
                            body, ctx, headers, header_ops, path_buf, query_buf, locals, budget,
                        )? {
                            return Ok(Some(d));
                        }
                        break;
                    }
                }
                if !matched
                    && let Some(d) = eval_block(
                        else_body, ctx, headers, header_ops, path_buf, query_buf, locals, budget,
                    )?
                {
                    return Ok(Some(d));
                }
            }
            FastStmt::SetHeader { name, val } => match val {
                HeaderValSpec::Const(hv) => {
                    budget.charge(1, name.as_str().len() + hv.len())?;
                    headers.insert(name.clone(), hv.clone());
                    header_ops.push(FastHeaderOp::Set(name.clone(), hv.clone()));
                }
                HeaderValSpec::Dynamic(expr) => {
                    let v = eval_expr(
                        expr, ctx, headers, header_ops, path_buf, query_buf, locals, budget,
                    )?;
                    let s = v.as_str().ok_or(FastEvalError::NilString)?;
                    let (_, cleaned) =
                        validate_header_edit_for(name.as_str(), Some(s.to_owned()), false)
                            .map_err(|e| FastEvalError::BadHeaderEdit(e.to_string()))?;
                    let val_str = cleaned.as_deref().unwrap_or("");
                    budget.charge(1, name.as_str().len() + val_str.len())?;
                    let hv = HeaderValue::from_str(val_str)
                        .map_err(|e| FastEvalError::BadHeaderEdit(e.to_string()))?;
                    headers.insert(name.clone(), hv.clone());
                    header_ops.push(FastHeaderOp::Set(name.clone(), hv));
                }
            },
            FastStmt::RemoveHeader(hn) => {
                budget.charge(1, hn.as_str().len())?;
                headers.remove(hn);
                header_ops.push(FastHeaderOp::Remove(hn.clone()));
            }
            FastStmt::SetPath(expr) => {
                let v = eval_expr(
                    expr, ctx, headers, header_ops, path_buf, query_buf, locals, budget,
                )?;
                let raw = v.as_str().ok_or(FastEvalError::NilString)?;
                validate_rewrite_uri(raw, true)
                    .map_err(|e| FastEvalError::BadPathRewrite(e.to_string()))?;
                let norm = crate::proxy::normalized_decoded_path(raw)
                    .map_err(|e| FastEvalError::BadPathRewrite(e.to_string()))?;
                budget.charge(1, norm.len())?;
                *path_buf = Some(norm);
            }
            FastStmt::SetQuery(expr) => {
                let v = eval_expr(
                    expr, ctx, headers, header_ops, path_buf, query_buf, locals, budget,
                )?;
                let raw = v.as_str().ok_or(FastEvalError::NilString)?;
                validate_rewrite_uri(raw, false)
                    .map_err(|e| FastEvalError::BadPathRewrite(e.to_string()))?;
                budget.charge(1, raw.len())?;
                *query_buf = Some(raw.to_owned());
            }
            FastStmt::Return(dec) => {
                return Ok(Some(match dec {
                    None | Some(FastDecision::Pass) => FastDecisionRef::Pass,
                    Some(FastDecision::Proxy(name)) => FastDecisionRef::Proxy(name.as_ref()),
                    Some(FastDecision::Reply { status, body }) => FastDecisionRef::Reply {
                        status: *status,
                        body,
                    },
                }));
            }
        }
    }
    Ok(None)
}

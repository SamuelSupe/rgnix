//! Zero-Wasmtime, zero-copy native evaluator for deterministic RGL `on_request` policies.

use super::{
    PluginConfig, RequestData, RequestHeaders, RequestOutcome, json,
    syntax::{self, Expr, Stmt},
    validate_header_edit, validate_header_edit_for, validate_rewrite_uri,
};
use crate::{defense::DefenseContext, regex_util::BoundedRegex};
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use sha2::{Digest, Sha256};
use std::{borrow::Cow, collections::HashMap, sync::Arc};

#[derive(Clone, Debug)]
enum FastValue<'a> {
    Int(i64),
    Bool(bool),
    Str(Option<Cow<'a, str>>),
    Nil,
}

impl<'a> FastValue<'a> {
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
            Self::Str(Some(s)) => Some(s.as_ref()),
            _ => None,
        }
    }
    #[inline]
    fn as_int(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum ReqField {
    Method,
    Path,
    Query,
    Host,
    RemoteAddr,
    BodyComplete,
    BodyTruncated,
    BodyLen,
    SecWafScore,
    SecIsTrapped,
}

#[derive(Clone, Copy, Debug)]
enum LookupKind {
    Arg,
    Cookie,
    Claim,
    JsonString,
    ConfigGet,
    BackendHealthy,
}

#[derive(Clone, Copy, Debug)]
enum TypedKind {
    JsonInt,
    JsonBool,
    ConfigInt,
}

#[derive(Clone, Copy, Debug)]
enum UnOp {
    Not,
    Neg,
    StrLen,
    StrLower,
    StrTrim,
    StrHash,
    StrIntToStr,
    BodyContains,
}

#[derive(Clone, Copy, Debug)]
enum BinOp {
    Eq,
    Ne,
    And,
    Or,
    Concat,
    StartsWith,
    EndsWith,
    Contains,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Clone, Debug)]
enum FastExpr {
    Int(i64),
    Bool(bool),
    Str(String),
    Nil,
    Local(usize),
    Field(ReqField),
    Header(HeaderName),
    Lookup(LookupKind, String),
    SecHasTag(Box<FastExpr>),
    SecHasTagConst(String),
    RegexMatch(Box<FastExpr>, BoundedRegex),
    OrDefault(Box<FastExpr>, Box<FastExpr>),
    TypedDefault(TypedKind, String, Box<FastExpr>),
    CohortBucket(Box<FastExpr>, Box<FastExpr>, Box<FastExpr>),
    Un(UnOp, Box<FastExpr>),
    Bin(BinOp, Box<FastExpr>, Box<FastExpr>),
}

#[derive(Clone, Debug)]
enum HeaderValSpec {
    Const(HeaderValue),
    Dynamic(FastExpr),
}

#[derive(Clone, Debug)]
enum FastDecision {
    Pass,
    Proxy(Box<str>),
    Reply {
        status: StatusCode,
        body: Bytes,
    },
    ReplyWith {
        status: StatusCode,
        content_type: Box<str>,
        body: Bytes,
    },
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
enum FastStmt {
    Local(usize, FastExpr),
    If(Vec<(FastExpr, Vec<FastStmt>)>, Vec<FastStmt>),
    SetHeader {
        name: HeaderName,
        val: HeaderValSpec,
    },
    RemoveHeader(HeaderName),
    SetPath(FastExpr),
    SetQuery(FastExpr),
    AddMirror(FastExpr),
    SetReason(FastExpr),
    Return(Option<FastDecision>),
}

#[derive(Debug)]
pub struct FastRequestPlan {
    locals_count: usize,
    uses_host: bool,
    uses_path: bool,
    uses_query: bool,
    mutates_uri: bool,
    mutates_headers: bool,
    uses_extended: bool,
    body: Vec<FastStmt>,
}

#[derive(Debug)]
pub enum FastEvalError {
    BadPathRewrite(String),
    BadHeaderEdit(String),
    NilString,
    StringTooLong,
    InvalidArg(&'static str),
    Arithmetic,
}

impl std::fmt::Display for FastEvalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadPathRewrite(m) => write!(f, "invalid rewrite URI: {m}"),
            Self::BadHeaderEdit(m) => write!(f, "invalid header edit: {m}"),
            Self::NilString => f.write_str("nil string"),
            Self::StringTooLong => f.write_str("string exceeds 64 KiB"),
            Self::InvalidArg(m) => f.write_str(m),
            Self::Arithmetic => f.write_str("integer division or overflow"),
        }
    }
}

const MAX_FAST_NODES: usize = 256;
const MAX_FAST_HEADER_OPS: usize = 32;
const MAX_FAST_LITERAL_BYTES: usize = 16 * 1024;
const MAX_FAST_EVAL_BYTES: usize = super::HOST_LIMIT;
const MAX_FAST_EVAL_OPS: usize = 512;
const MAX_FAST_LOCALS: usize = 32;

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
    mutates_headers: bool,
    uses_extended: bool,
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
        self.mutates_headers = true;
        (self.header_ops <= MAX_FAST_HEADER_OPS).then_some(())
    }
    fn declare_local(&mut self, name: &str) -> Option<usize> {
        (self.next_slot < MAX_FAST_LOCALS).then(|| {
            let idx = self.next_slot;
            self.next_slot += 1;
            self.locals.insert(name.to_owned(), idx);
            idx
        })
    }
    fn ext<T>(&mut self, val: T) -> Option<T> {
        self.uses_extended = true;
        Some(val)
    }
}

fn valid_json_ptr(ptr: &str) -> bool {
    ptr.len() <= 1024 && ptr.bytes().filter(|b| *b == b'/').count() <= 32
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
        Expr::Var(name) => ctx.locals.get(name).copied().map(FastExpr::Local),
        Expr::Unary(op, inner) => {
            let u = match op.as_str() {
                "not" | "!" => UnOp::Not,
                "-" => UnOp::Neg,
                _ => return None,
            };
            Some(FastExpr::Un(u, Box::new(lower_expr(inner, ctx)?)))
        }
        Expr::Binary(op, a, b) => {
            let bin = match op.as_str() {
                "==" => BinOp::Eq,
                "~=" | "!=" => BinOp::Ne,
                "and" | "&&" => BinOp::And,
                "or" | "||" => BinOp::Or,
                ".." => BinOp::Concat,
                "+" => BinOp::Add,
                "-" => BinOp::Sub,
                "*" => BinOp::Mul,
                "/" => BinOp::Div,
                "%" => BinOp::Mod,
                "<" => BinOp::Lt,
                "<=" => BinOp::Le,
                ">" => BinOp::Gt,
                ">=" => BinOp::Ge,
                _ => return None,
            };
            Some(FastExpr::Bin(
                bin,
                Box::new(lower_expr(a, ctx)?),
                Box::new(lower_expr(b, ctx)?),
            ))
        }
        Expr::Call(name, args) => match (name.as_str(), args.as_slice()) {
            ("req.method", []) => Some(FastExpr::Field(ReqField::Method)),
            ("req.path", []) => {
                ctx.uses_path = true;
                Some(FastExpr::Field(ReqField::Path))
            }
            ("req.query", []) => {
                ctx.uses_query = true;
                Some(FastExpr::Field(ReqField::Query))
            }
            ("req.host", []) => {
                ctx.uses_host = true;
                Some(FastExpr::Field(ReqField::Host))
            }
            ("req.remote_addr", []) => ctx.ext(FastExpr::Field(ReqField::RemoteAddr)),
            ("req.body_complete", []) => ctx.ext(FastExpr::Field(ReqField::BodyComplete)),
            ("req.body_truncated", []) => ctx.ext(FastExpr::Field(ReqField::BodyTruncated)),
            ("req.body_len", []) => ctx.ext(FastExpr::Field(ReqField::BodyLen)),
            ("req.header", [Expr::Str(k)]) => {
                Some(FastExpr::Header(HeaderName::from_bytes(k.as_bytes()).ok()?))
            }
            ("req.header_or", [Expr::Str(k), def]) => {
                let hn = HeaderName::from_bytes(k.as_bytes()).ok()?;
                let d = lower_expr(def, ctx)?;
                ctx.ext(FastExpr::OrDefault(
                    Box::new(FastExpr::Header(hn)),
                    Box::new(d),
                ))
            }
            ("req.arg", [Expr::Str(k)]) if k.len() <= 256 => {
                ctx.uses_query = true;
                ctx.ext(FastExpr::Lookup(LookupKind::Arg, k.clone()))
            }
            ("req.arg_or", [Expr::Str(k), def]) if k.len() <= 256 => {
                ctx.uses_query = true;
                let d = lower_expr(def, ctx)?;
                ctx.ext(FastExpr::OrDefault(
                    Box::new(FastExpr::Lookup(LookupKind::Arg, k.clone())),
                    Box::new(d),
                ))
            }
            ("req.cookie", [Expr::Str(k)]) if k.len() <= 256 => {
                ctx.ext(FastExpr::Lookup(LookupKind::Cookie, k.clone()))
            }
            ("req.claim", [Expr::Str(k)]) => {
                ctx.ext(FastExpr::Lookup(LookupKind::Claim, k.clone()))
            }
            ("req.json_string", [Expr::Str(p)]) if valid_json_ptr(p) => {
                ctx.ext(FastExpr::Lookup(LookupKind::JsonString, p.clone()))
            }
            ("req.json_string_or", [Expr::Str(p), def]) if valid_json_ptr(p) => {
                let d = lower_expr(def, ctx)?;
                ctx.ext(FastExpr::OrDefault(
                    Box::new(FastExpr::Lookup(LookupKind::JsonString, p.clone())),
                    Box::new(d),
                ))
            }
            ("req.json_int", [Expr::Str(p), def]) if valid_json_ptr(p) => {
                let d = lower_expr(def, ctx)?;
                ctx.ext(FastExpr::TypedDefault(
                    TypedKind::JsonInt,
                    p.clone(),
                    Box::new(d),
                ))
            }
            ("req.json_bool", [Expr::Str(p), def]) if valid_json_ptr(p) => {
                let d = lower_expr(def, ctx)?;
                ctx.ext(FastExpr::TypedDefault(
                    TypedKind::JsonBool,
                    p.clone(),
                    Box::new(d),
                ))
            }
            ("config.get", [Expr::Str(k)]) if k.len() <= 512 => {
                ctx.ext(FastExpr::Lookup(LookupKind::ConfigGet, k.clone()))
            }
            ("config.get_or", [Expr::Str(k), def]) if k.len() <= 512 => {
                let d = lower_expr(def, ctx)?;
                ctx.ext(FastExpr::OrDefault(
                    Box::new(FastExpr::Lookup(LookupKind::ConfigGet, k.clone())),
                    Box::new(d),
                ))
            }
            ("config.int", [Expr::Str(k), def]) if k.len() <= 512 => {
                let d = lower_expr(def, ctx)?;
                ctx.ext(FastExpr::TypedDefault(
                    TypedKind::ConfigInt,
                    k.clone(),
                    Box::new(d),
                ))
            }
            ("backend.healthy", [Expr::Str(b)]) if b.len() <= 512 => {
                ctx.ext(FastExpr::Lookup(LookupKind::BackendHealthy, b.clone()))
            }
            ("cohort.bucket", [k, s, b]) => {
                let (lk, ls, lb) = (
                    lower_expr(k, ctx)?,
                    lower_expr(s, ctx)?,
                    lower_expr(b, ctx)?,
                );
                ctx.ext(FastExpr::CohortBucket(
                    Box::new(lk),
                    Box::new(ls),
                    Box::new(lb),
                ))
            }
            ("str.eq", [a, b]) => Some(FastExpr::Bin(
                BinOp::Eq,
                Box::new(lower_expr(a, ctx)?),
                Box::new(lower_expr(b, ctx)?),
            )),
            ("str.concat", [a, b]) => Some(FastExpr::Bin(
                BinOp::Concat,
                Box::new(lower_expr(a, ctx)?),
                Box::new(lower_expr(b, ctx)?),
            )),
            ("str.starts_with", [a, b]) => Some(FastExpr::Bin(
                BinOp::StartsWith,
                Box::new(lower_expr(a, ctx)?),
                Box::new(lower_expr(b, ctx)?),
            )),
            ("str.ends_with", [a, b]) => Some(FastExpr::Bin(
                BinOp::EndsWith,
                Box::new(lower_expr(a, ctx)?),
                Box::new(lower_expr(b, ctx)?),
            )),
            ("str.contains", [a, b]) => Some(FastExpr::Bin(
                BinOp::Contains,
                Box::new(lower_expr(a, ctx)?),
                Box::new(lower_expr(b, ctx)?),
            )),
            ("str.len", [a]) => Some(FastExpr::Un(UnOp::StrLen, Box::new(lower_expr(a, ctx)?))),
            ("str.lower", [a]) => Some(FastExpr::Un(UnOp::StrLower, Box::new(lower_expr(a, ctx)?))),
            ("str.trim", [a]) => Some(FastExpr::Un(UnOp::StrTrim, Box::new(lower_expr(a, ctx)?))),
            ("str.hash", [a]) => {
                let la = lower_expr(a, ctx)?;
                ctx.ext(FastExpr::Un(UnOp::StrHash, Box::new(la)))
            }
            ("str.int_to_str", [a]) => {
                let la = lower_expr(a, ctx)?;
                ctx.ext(FastExpr::Un(UnOp::StrIntToStr, Box::new(la)))
            }
            ("req.body_contains", [a]) => {
                let la = lower_expr(a, ctx)?;
                ctx.ext(FastExpr::Un(UnOp::BodyContains, Box::new(la)))
            }
            ("sec.waf_score", []) => ctx.ext(FastExpr::Field(ReqField::SecWafScore)),
            ("sec.is_trapped", []) => ctx.ext(FastExpr::Field(ReqField::SecIsTrapped)),
            ("sec.has_tag", [Expr::Str(tag)]) if tag.len() <= 64 => {
                ctx.ext(FastExpr::SecHasTagConst(tag.clone()))
            }
            ("sec.has_tag", [a]) => {
                let la = lower_expr(a, ctx)?;
                ctx.ext(FastExpr::SecHasTag(Box::new(la)))
            }
            ("str.regex_match", [a, Expr::Str(pat)]) => {
                let re = BoundedRegex::compile(pat, false).ok()?;
                let la = lower_expr(a, ctx)?;
                ctx.ext(FastExpr::RegexMatch(Box::new(la), re))
            }
            _ => None,
        },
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
                out.push(FastStmt::Local(ctx.declare_local(name)?, val));
            }
            Stmt::Assign(name, expr) => {
                let idx = ctx.locals.get(name).copied()?;
                out.push(FastStmt::Local(idx, lower_expr(expr, ctx)?));
            }
            Stmt::If(branches, else_body) => {
                let fb = branches
                    .iter()
                    .map(|(c, b)| Some((lower_expr(c, ctx)?, lower_block(b, ctx)?)))
                    .collect::<Option<Vec<_>>>()?;
                out.push(FastStmt::If(fb, lower_block(else_body, ctx)?));
            }
            Stmt::Call(Expr::Call(name, args)) => match (name.as_str(), args.as_slice()) {
                ("req.set_header", [Expr::Str(k), val_expr]) => {
                    ctx.bump_header_op()?;
                    let hn = HeaderName::from_bytes(k.as_bytes()).ok()?;
                    let val = if let Expr::Str(v) = val_expr {
                        ctx.bump_literal(v.len())?;
                        let (_, cleaned) =
                            validate_header_edit_for(k, Some(v.clone()), false).ok()?;
                        HeaderValSpec::Const(HeaderValue::from_str(&cleaned?).ok()?)
                    } else {
                        validate_header_edit(k, Some(String::new())).ok()?;
                        HeaderValSpec::Dynamic(lower_expr(val_expr, ctx)?)
                    };
                    out.push(FastStmt::SetHeader { name: hn, val });
                }
                ("req.remove_header", [Expr::Str(k)]) => {
                    ctx.bump_header_op()?;
                    let (ck, _) = validate_header_edit(k, None).ok()?;
                    out.push(FastStmt::RemoveHeader(
                        HeaderName::from_bytes(ck.as_bytes()).ok()?,
                    ));
                }
                ("req.set_path", [e]) => {
                    ctx.mutates_uri = true;
                    out.push(FastStmt::SetPath(lower_expr(e, ctx)?));
                }
                ("req.set_query", [e]) => {
                    ctx.mutates_uri = true;
                    out.push(FastStmt::SetQuery(lower_expr(e, ctx)?));
                }
                ("route.add_mirror", [e]) => {
                    ctx.uses_extended = true;
                    out.push(FastStmt::AddMirror(lower_expr(e, ctx)?));
                }
                ("exp.set_reason", [e]) => {
                    ctx.uses_extended = true;
                    out.push(FastStmt::SetReason(lower_expr(e, ctx)?));
                }
                _ => return None,
            },
            Stmt::Return(None) => out.push(FastStmt::Return(None)),
            Stmt::Return(Some(Expr::Call(name, args))) => match (name.as_str(), args.as_slice()) {
                ("route.pass", []) => out.push(FastStmt::Return(Some(FastDecision::Pass))),
                ("route.proxy", [Expr::Str(b)]) if !b.is_empty() && b.len() <= 512 => {
                    out.push(FastStmt::Return(Some(FastDecision::Proxy(
                        b.as_str().into(),
                    ))));
                }
                ("resp.reply", [Expr::Int(st), Expr::Str(body)]) => {
                    let code = u16::try_from(*st).ok()?;
                    if !(200..=599).contains(&code) || body.len() > 65536 {
                        return None;
                    }
                    out.push(FastStmt::Return(Some(FastDecision::Reply {
                        status: StatusCode::from_u16(code).ok()?,
                        body: Bytes::copy_from_slice(body.as_bytes()),
                    })));
                }
                ("resp.reply_with", [Expr::Int(st), Expr::Str(ct), Expr::Str(body)]) => {
                    let code = u16::try_from(*st).ok()?;
                    if !(200..=599).contains(&code)
                        || ct.is_empty()
                        || ct.len() > 256
                        || body.len() > 65536
                        || HeaderValue::from_str(ct).is_err()
                    {
                        return None;
                    }
                    ctx.uses_extended = true;
                    out.push(FastStmt::Return(Some(FastDecision::ReplyWith {
                        status: StatusCode::from_u16(code).ok()?,
                        content_type: ct.as_str().into(),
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
    #[inline]
    pub fn is_plain_eligible(&self) -> bool {
        !self.uses_extended
    }

    pub fn clone_isolated(&self) -> Arc<Self> {
        fn iso_name(n: &HeaderName) -> HeaderName {
            HeaderName::from_bytes(n.as_str().as_bytes()).expect("validated header name")
        }
        fn iso_expr(e: &FastExpr) -> FastExpr {
            match e {
                FastExpr::Header(hn) => FastExpr::Header(iso_name(hn)),
                FastExpr::SecHasTag(a) => FastExpr::SecHasTag(Box::new(iso_expr(a))),
                FastExpr::RegexMatch(a, re) => {
                    FastExpr::RegexMatch(Box::new(iso_expr(a)), re.clone())
                }
                FastExpr::OrDefault(a, b) => {
                    FastExpr::OrDefault(Box::new(iso_expr(a)), Box::new(iso_expr(b)))
                }
                FastExpr::TypedDefault(k, s, d) => {
                    FastExpr::TypedDefault(*k, s.clone(), Box::new(iso_expr(d)))
                }
                FastExpr::CohortBucket(a, b, c) => FastExpr::CohortBucket(
                    Box::new(iso_expr(a)),
                    Box::new(iso_expr(b)),
                    Box::new(iso_expr(c)),
                ),
                FastExpr::Un(op, a) => FastExpr::Un(*op, Box::new(iso_expr(a))),
                FastExpr::Bin(op, a, b) => {
                    FastExpr::Bin(*op, Box::new(iso_expr(a)), Box::new(iso_expr(b)))
                }
                other => other.clone(),
            }
        }
        fn iso_block(stmts: &[FastStmt]) -> Vec<FastStmt> {
            stmts
                .iter()
                .map(|s| match s {
                    FastStmt::Local(i, e) => FastStmt::Local(*i, iso_expr(e)),
                    FastStmt::If(bs, el) => FastStmt::If(
                        bs.iter()
                            .map(|(c, b)| (iso_expr(c), iso_block(b)))
                            .collect(),
                        iso_block(el),
                    ),
                    FastStmt::SetHeader { name, val } => FastStmt::SetHeader {
                        name: iso_name(name),
                        val: match val {
                            HeaderValSpec::Const(hv) => HeaderValSpec::Const(
                                HeaderValue::from_bytes(hv.as_bytes()).expect("validated"),
                            ),
                            HeaderValSpec::Dynamic(e) => HeaderValSpec::Dynamic(iso_expr(e)),
                        },
                    },
                    FastStmt::RemoveHeader(hn) => FastStmt::RemoveHeader(iso_name(hn)),
                    FastStmt::SetPath(e) => FastStmt::SetPath(iso_expr(e)),
                    FastStmt::SetQuery(e) => FastStmt::SetQuery(iso_expr(e)),
                    FastStmt::AddMirror(e) => FastStmt::AddMirror(iso_expr(e)),
                    FastStmt::SetReason(e) => FastStmt::SetReason(iso_expr(e)),
                    FastStmt::Return(d) => FastStmt::Return(d.as_ref().map(|d| match d {
                        FastDecision::Pass => FastDecision::Pass,
                        FastDecision::Proxy(b) => FastDecision::Proxy(b.as_ref().into()),
                        FastDecision::Reply { status, body } => FastDecision::Reply {
                            status: *status,
                            body: if body.is_empty() {
                                Bytes::new()
                            } else {
                                Bytes::copy_from_slice(body)
                            },
                        },
                        FastDecision::ReplyWith {
                            status,
                            content_type,
                            body,
                        } => FastDecision::ReplyWith {
                            status: *status,
                            content_type: content_type.as_ref().into(),
                            body: if body.is_empty() {
                                Bytes::new()
                            } else {
                                Bytes::copy_from_slice(body)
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
            mutates_headers: self.mutates_headers,
            uses_extended: self.uses_extended,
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
        if parsed.functions.len() != 1
            || parsed.functions[0].name != "on_request"
            || !parsed.functions[0].params.is_empty()
        {
            return None;
        }
        let mut ctx = LowerCtx::default();
        let body = lower_block(&parsed.functions[0].body, &mut ctx)?;
        Some(Arc::new(Self {
            locals_count: ctx.next_slot,
            uses_host: ctx.uses_host,
            uses_path: ctx.uses_path,
            uses_query: ctx.uses_query,
            mutates_uri: ctx.mutates_uri,
            mutates_headers: ctx.mutates_headers,
            uses_extended: ctx.uses_extended,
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
        let (decision, state, rewritten_uri) = {
            let norm_path = if self.uses_path {
                crate::proxy::normalized_path_view(request.uri().path())
                    .unwrap_or_else(|_| Cow::Borrowed(request.uri().path()))
            } else {
                Cow::Borrowed("")
            };
            let raw_query = request.uri().query().unwrap_or("");
            let host = if self.uses_host {
                crate::proxy::request_host_parts(
                    request.headers(),
                    request.uri(),
                    request.version(),
                )
                .unwrap_or(Cow::Borrowed(""))
            } else {
                Cow::Borrowed("")
            };
            let mut state = EvalState::default();
            let view = EvalContext {
                method: request.method().as_str(),
                raw_path: norm_path.as_ref(),
                raw_query,
                host: host.as_ref(),
                remote_addr: "",
                req_headers: None,
                claims: None,
                body: None,
                config: None,
                backend_health: None,
                health_fn: None,
                defense: None,
                mutates_headers: self.mutates_headers,
            };
            let decision = eval_with_locals(
                &self.body,
                self.locals_count,
                &view,
                Some(request.headers()),
                &mut state,
            )?;
            let rewritten_uri = if state.path_buf.is_some() || state.query_buf.is_some() {
                let encoded = state
                    .path_buf
                    .as_deref()
                    .map_or(Cow::Borrowed(request.uri().path()), |raw| {
                        Cow::Owned(crate::proxy::encode_path(raw))
                    });
                let q_opt = state.query_buf.as_deref().or_else(|| request.uri().query());
                let target = match q_opt {
                    Some(q) if !q.is_empty() => format!("{encoded}?{q}"),
                    _ => encoded.into_owned(),
                };
                let parsed: http::Uri = target
                    .parse()
                    .map_err(|_| FastEvalError::BadPathRewrite(target))?;
                Some(parsed)
            } else {
                None
            };
            (decision, state, rewritten_uri)
        };
        // Reject ReplyWith before committing header/URI edits so eval_request_detailed never
        // silently drops custom Content-Type or leaks partial mutations on extended plans.
        let decision_ref = match decision {
            None | Some(FastDecision::Pass) => FastDecisionRef::Pass,
            Some(FastDecision::Proxy(n)) => FastDecisionRef::Proxy(n.as_ref()),
            Some(FastDecision::Reply { status, body }) => FastDecisionRef::Reply {
                status: *status,
                body,
            },
            Some(FastDecision::ReplyWith { .. }) => {
                return Err(FastEvalError::InvalidArg(
                    "resp.reply_with requires full request evaluation",
                ));
            }
        };
        // Commit header and URI edits transactionally only after evaluation succeeds.
        if !state.header_ops.is_empty() {
            let hdrs = request.headers_mut();
            for op in &state.header_ops {
                match op {
                    FastHeaderOp::Set(n, v) => {
                        hdrs.insert(n.clone(), v.clone());
                    }
                    FastHeaderOp::Remove(n) => {
                        hdrs.remove(n);
                    }
                }
            }
        }
        if let Some(uri) = rewritten_uri {
            *request.uri_mut() = uri;
        }
        Ok(FastEvalResult {
            decision: decision_ref,
            header_ops: state.header_ops,
            rewritten_path: state.path_buf,
        })
    }

    #[cfg(test)]
    pub fn eval_request_data(&self, req: &RequestData) -> anyhow::Result<RequestOutcome> {
        self.eval_request_with_config(req, None, None)
    }

    /// Native zero-Wasmtime, zero-`HeaderMap`-clone evaluation against `RequestData`,
    /// optional `PluginConfig`, and optional lock-free backend health callback.
    pub fn eval_request_with_config(
        &self,
        req: &RequestData,
        config: Option<&PluginConfig>,
        health_fn: Option<&dyn Fn(&str) -> bool>,
    ) -> anyhow::Result<RequestOutcome> {
        let mut state = EvalState::default();
        let view = EvalContext {
            method: &req.method,
            raw_path: &req.path,
            raw_query: &req.query,
            host: &req.host,
            remote_addr: &req.remote_addr,
            req_headers: Some(&req.headers),
            claims: Some(&req.claims),
            body: req.body.as_ref(),
            config,
            backend_health: Some(&req.backend_health),
            health_fn,
            defense: Some(&req.defense),
            mutates_headers: self.mutates_headers,
        };
        let decision_opt = eval_with_locals(&self.body, self.locals_count, &view, None, &mut state)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let decision = match decision_opt {
            None | Some(FastDecision::Pass) => super::Decision::Pass,
            Some(FastDecision::Proxy(target)) => super::Decision::Proxy(target.as_ref().to_owned()),
            Some(FastDecision::Reply { status, body }) => {
                super::Decision::reply(status.as_u16(), body.as_ref())
            }
            Some(FastDecision::ReplyWith {
                status,
                content_type,
                body,
            }) => super::Decision::Reply {
                status: status.as_u16(),
                headers: vec![(
                    "content-type".into(),
                    content_type.as_ref().to_owned(),
                    false,
                )],
                body: body.to_vec(),
                reason: None,
            },
        };
        let mut edits = super::Edits {
            path: state.path_buf,
            query: state.query_buf,
            ..Default::default()
        };
        for op in state.header_ops {
            edits.headers.push(match op {
                FastHeaderOp::Set(n, v) => {
                    super::HeaderOp::Set(n.as_str().to_owned(), v.to_str().unwrap_or("").to_owned())
                }
                FastHeaderOp::Remove(n) => super::HeaderOp::Remove(n.as_str().to_owned()),
            });
        }
        Ok(RequestOutcome {
            decision,
            edits,
            mirrors: state.mirrors,
            trace_attrs: state.trace_attrs,
            ..Default::default()
        })
    }
}

#[derive(Default)]
struct EvalState {
    path_buf: Option<String>,
    query_buf: Option<String>,
    header_ops: Vec<FastHeaderOp>,
    mirrors: Vec<String>,
    trace_attrs: Vec<(String, String)>,
    ops: usize,
    bytes: usize,
}
impl EvalState {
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
    remote_addr: &'a str,
    req_headers: Option<&'a RequestHeaders>,
    claims: Option<&'a std::collections::BTreeMap<String, String>>,
    body: Option<&'a crate::body::BodyView>,
    config: Option<&'a PluginConfig>,
    backend_health: Option<&'a std::collections::BTreeMap<String, bool>>,
    health_fn: Option<&'a dyn Fn(&str) -> bool>,
    defense: Option<&'a DefenseContext>,
    mutates_headers: bool,
}

#[inline]
fn header_lookup<'a>(
    ctx: &EvalContext<'a>,
    headers: Option<&'a HeaderMap>,
    header_ops: &[FastHeaderOp],
    name: &HeaderName,
) -> Option<Cow<'a, str>> {
    if ctx.mutates_headers && !header_ops.is_empty() {
        for op in header_ops.iter().rev() {
            match op {
                FastHeaderOp::Set(n, v) if n == name => {
                    return Some(Cow::Owned(v.to_str().map(str::to_owned).unwrap_or_else(
                        |_| String::from_utf8_lossy(v.as_bytes()).into_owned(),
                    )));
                }
                FastHeaderOp::Remove(n) if n == name => return None,
                _ => {}
            }
        }
    }
    if let Some(rh) = ctx.req_headers {
        return rh.get(name.as_str()).map(Cow::Borrowed);
    }
    let all = headers?.get_all(name);
    all.iter()
        .rev()
        .find_map(|v| v.to_str().ok().map(Cow::Borrowed))
        .or_else(|| {
            all.iter()
                .next_back()
                .map(|v| Cow::Owned(String::from_utf8_lossy(v.as_bytes()).into_owned()))
        })
}

#[inline]
pub(crate) fn query_arg_fast<'a>(query: &'a str, key: &str) -> Option<Cow<'a, str>> {
    if memchr::memchr2(b'%', b'+', query.as_bytes()).is_none() {
        for part in query.split('&') {
            if part.is_empty() {
                continue;
            }
            let (k, v) = part.split_once('=').unwrap_or((part, ""));
            if k == key {
                return Some(Cow::Borrowed(v));
            }
        }
        return None;
    }
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(ak, _)| ak == key)
        .map(|(_, v)| Cow::Owned(v.into_owned()))
}

#[inline]
fn json_raw<'a>(
    ctx: &EvalContext<'a>,
    ptr: &str,
    state: &mut EvalState,
) -> Result<Option<&'a serde_json::value::RawValue>, FastEvalError> {
    let Some(body) = ctx.body.filter(|b| b.complete) else {
        return Ok(None);
    };
    let scan_ops = (body.bytes.len() / 8192).max(1);
    let raw = json::value_at(&body.bytes, ptr);
    let out_bytes = raw.map_or(0, |v| v.get().len());
    state.charge(scan_ops, 1024usize.saturating_add(out_bytes))?;
    Ok(raw)
}

#[inline]
fn json_str_fast<'a>(raw: &'a str) -> Option<Cow<'a, str>> {
    let b = raw.as_bytes();
    if b.len() >= 2 && b[0] == b'"' && b[b.len() - 1] == b'"' {
        let inner = &raw[1..raw.len() - 1];
        if memchr::memchr(b'\\', inner.as_bytes()).is_none() {
            return Some(Cow::Borrowed(inner));
        }
        return serde_json::from_str::<String>(raw).ok().map(Cow::Owned);
    }
    None
}

#[inline]
fn eval_eq<'a>(
    a: &'a FastExpr,
    b: &'a FastExpr,
    ctx: &EvalContext<'a>,
    headers: Option<&'a HeaderMap>,
    state: &mut EvalState,
    locals: &[FastValue<'a>],
) -> Result<bool, FastEvalError> {
    state.charge(1, 0)?;
    match (a, b) {
        (FastExpr::Header(hn), FastExpr::Str(lit)) | (FastExpr::Str(lit), FastExpr::Header(hn)) => {
            return Ok(
                header_lookup(ctx, headers, &state.header_ops, hn).as_deref() == Some(lit.as_str()),
            );
        }
        (FastExpr::Header(hn), FastExpr::Nil) | (FastExpr::Nil, FastExpr::Header(hn)) => {
            return Ok(header_lookup(ctx, headers, &state.header_ops, hn).is_none());
        }
        (FastExpr::Field(ReqField::Host), FastExpr::Str(l))
        | (FastExpr::Str(l), FastExpr::Field(ReqField::Host)) => return Ok(ctx.host == l),
        (FastExpr::Field(ReqField::Method), FastExpr::Str(l))
        | (FastExpr::Str(l), FastExpr::Field(ReqField::Method)) => return Ok(ctx.method == l),
        (FastExpr::Field(ReqField::Path), FastExpr::Str(l))
        | (FastExpr::Str(l), FastExpr::Field(ReqField::Path)) => {
            return Ok(state.path_buf.as_deref().unwrap_or(ctx.raw_path) == l);
        }
        (FastExpr::Lookup(LookupKind::ConfigGet, k), FastExpr::Str(l))
        | (FastExpr::Str(l), FastExpr::Lookup(LookupKind::ConfigGet, k)) => {
            return Ok(ctx.config.and_then(|c| c.lookup(k)) == Some(l.as_str()));
        }
        (FastExpr::Lookup(LookupKind::Claim, k), FastExpr::Str(l))
        | (FastExpr::Str(l), FastExpr::Lookup(LookupKind::Claim, k)) => {
            return Ok(ctx.claims.and_then(|c| c.get(k)).map(String::as_str) == Some(l.as_str()));
        }
        (FastExpr::Lookup(LookupKind::Arg, k), FastExpr::Str(l))
        | (FastExpr::Str(l), FastExpr::Lookup(LookupKind::Arg, k)) => {
            let q = state.query_buf.as_deref().unwrap_or(ctx.raw_query);
            return Ok(query_arg_fast(q, k).as_deref() == Some(l.as_str()));
        }
        (FastExpr::Local(i), FastExpr::Str(l)) | (FastExpr::Str(l), FastExpr::Local(i)) => {
            return Ok(locals[*i].as_str() == Some(l.as_str()));
        }
        (FastExpr::Local(i), FastExpr::Int(n)) | (FastExpr::Int(n), FastExpr::Local(i)) => {
            return Ok(locals[*i].as_int() == Some(*n));
        }
        (FastExpr::Local(i), FastExpr::Nil) | (FastExpr::Nil, FastExpr::Local(i)) => {
            return Ok(matches!(locals[*i], FastValue::Nil | FastValue::Str(None)));
        }
        (FastExpr::OrDefault(inner, def), FastExpr::Str(lit))
        | (FastExpr::Str(lit), FastExpr::OrDefault(inner, def))
            if matches!(def.as_ref(), FastExpr::Str(_)) =>
        {
            let FastExpr::Str(def_s) = def.as_ref() else {
                unreachable!()
            };
            let v = eval_expr(inner, ctx, headers, state, locals)?;
            return Ok(v.as_str().unwrap_or(def_s.as_str()) == lit.as_str());
        }
        _ => {}
    }
    let va = eval_expr(a, ctx, headers, state, locals)?;
    let vb = eval_expr(b, ctx, headers, state, locals)?;
    Ok(match (va, vb) {
        (FastValue::Nil, FastValue::Nil) => true,
        (FastValue::Int(x), FastValue::Int(y)) => x == y,
        (FastValue::Bool(x), FastValue::Bool(y)) => x == y,
        (FastValue::Str(x), FastValue::Str(y)) => x.as_deref() == y.as_deref(),
        (FastValue::Str(None), FastValue::Nil) | (FastValue::Nil, FastValue::Str(None)) => true,
        _ => false,
    })
}

fn eval_expr<'a>(
    expr: &'a FastExpr,
    ctx: &EvalContext<'a>,
    headers: Option<&'a HeaderMap>,
    state: &mut EvalState,
    locals: &[FastValue<'a>],
) -> Result<FastValue<'a>, FastEvalError> {
    state.charge(1, 0)?;
    Ok(match expr {
        FastExpr::Int(n) => FastValue::Int(*n),
        FastExpr::Bool(b) => FastValue::Bool(*b),
        FastExpr::Str(s) => {
            state.charge(0, s.len())?;
            FastValue::Str(Some(Cow::Borrowed(s.as_str())))
        }
        FastExpr::Nil => FastValue::Nil,
        FastExpr::Local(idx) => {
            let val = locals[*idx].clone();
            if let Some(s) = val.as_str() {
                state.charge(0, s.len())?;
            }
            val
        }
        FastExpr::Field(f) => match f {
            ReqField::Method => FastValue::Str(Some(Cow::Borrowed(ctx.method))),
            ReqField::Path => {
                let p = match state.path_buf.as_deref() {
                    Some(b) => Cow::Owned(b.to_owned()),
                    None => Cow::Borrowed(ctx.raw_path),
                };
                state.charge(0, p.len())?;
                FastValue::Str(Some(p))
            }
            ReqField::Query => {
                let q = match state.query_buf.as_deref() {
                    Some(b) => Cow::Owned(b.to_owned()),
                    None => Cow::Borrowed(ctx.raw_query),
                };
                state.charge(0, q.len())?;
                FastValue::Str(Some(q))
            }
            ReqField::Host => {
                state.charge(0, ctx.host.len())?;
                FastValue::Str(Some(Cow::Borrowed(ctx.host)))
            }
            ReqField::RemoteAddr => {
                state.charge(0, ctx.remote_addr.len())?;
                FastValue::Str(Some(Cow::Borrowed(ctx.remote_addr)))
            }
            ReqField::BodyComplete => FastValue::Bool(ctx.body.is_some_and(|b| b.complete)),
            ReqField::BodyTruncated => FastValue::Bool(ctx.body.is_some_and(|b| !b.complete)),
            ReqField::BodyLen => FastValue::Int(ctx.body.map_or(0, |b| b.bytes.len() as i64)),
            ReqField::SecWafScore => FastValue::Int(ctx.defense.map_or(0, |d| i64::from(d.score))),
            ReqField::SecIsTrapped => FastValue::Bool(ctx.defense.is_some_and(|d| d.trapped)),
        },
        FastExpr::Header(hn) => {
            let val = header_lookup(ctx, headers, &state.header_ops, hn);
            if let Some(s) = &val {
                state.charge(0, s.len())?;
            }
            FastValue::Str(val)
        }
        FastExpr::Lookup(kind, k) => match kind {
            LookupKind::Arg => {
                let v = match state.query_buf.as_deref() {
                    Some(q) => query_arg_fast(q, k).map(|c| Cow::Owned(c.into_owned())),
                    None => query_arg_fast(ctx.raw_query, k),
                };
                if let Some(s) = &v {
                    state.charge(0, s.len())?;
                }
                FastValue::Str(v)
            }
            LookupKind::Cookie => {
                let edited = if ctx.mutates_headers {
                    state.header_ops.iter().rev().find_map(|op| match op {
                        FastHeaderOp::Set(n, v) if *n == http::header::COOKIE => {
                            Some(Some(v.to_str().unwrap_or("")))
                        }
                        FastHeaderOp::Remove(n) if *n == http::header::COOKIE => Some(None),
                        _ => None,
                    })
                } else {
                    None
                };
                let v = if let Some(ed) = edited {
                    ed.and_then(|v| super::headers::find_cookie_in_header(v, k))
                        .map(|cv| Cow::Owned(cv.to_owned()))
                } else if let Some(rh) = ctx.req_headers {
                    rh.cookie(k).map(Cow::Borrowed)
                } else {
                    headers.and_then(|hm| {
                        hm.get_all(http::header::COOKIE).iter().find_map(|hv| {
                            hv.to_str()
                                .ok()
                                .and_then(|s| super::headers::find_cookie_in_header(s, k))
                                .map(Cow::Borrowed)
                        })
                    })
                };
                if let Some(s) = &v {
                    state.charge(0, s.len())?;
                }
                FastValue::Str(v)
            }
            LookupKind::Claim => {
                let v = ctx
                    .claims
                    .and_then(|c| c.get(k).map(|s| Cow::Borrowed(s.as_str())));
                if let Some(s) = &v {
                    state.charge(0, s.len())?;
                }
                FastValue::Str(v)
            }
            LookupKind::JsonString => {
                let v = json_raw(ctx, k, state)?.and_then(|raw| json_str_fast(raw.get()));
                if let Some(s) = &v {
                    state.charge(0, s.len())?;
                }
                FastValue::Str(v)
            }
            LookupKind::ConfigGet => {
                let v = ctx.config.and_then(|c| c.lookup(k)).map(Cow::Borrowed);
                if let Some(s) = &v {
                    state.charge(0, s.len())?;
                }
                FastValue::Str(v)
            }
            LookupKind::BackendHealthy => FastValue::Bool(if let Some(f) = ctx.health_fn {
                f(k)
            } else {
                ctx.backend_health
                    .and_then(|m| m.get(k).copied())
                    .unwrap_or(false)
            }),
        },
        FastExpr::SecHasTagConst(tag) => {
            FastValue::Bool(ctx.defense.is_some_and(|d| d.tags.contains(tag)))
        }
        FastExpr::SecHasTag(inner) => {
            let v = eval_expr(inner, ctx, headers, state, locals)?;
            let tag = v.as_str().ok_or(FastEvalError::NilString)?;
            FastValue::Bool(ctx.defense.is_some_and(|d| d.tags.contains(tag)))
        }
        FastExpr::RegexMatch(inner, re) => {
            let v = eval_expr(inner, ctx, headers, state, locals)?;
            let s = v.as_str().ok_or(FastEvalError::NilString)?;
            state.charge(4, s.len())?;
            FastValue::Bool(re.is_match(s))
        }
        FastExpr::OrDefault(inner, def) => {
            let def_v = if matches!(def.as_ref(), FastExpr::Str(_)) {
                None
            } else {
                let v = eval_expr(def, ctx, headers, state, locals)?;
                let _ = v.as_str().ok_or(FastEvalError::NilString)?;
                Some(v)
            };
            let v = eval_expr(inner, ctx, headers, state, locals)?;
            if v.as_str().is_some() {
                v
            } else if let Some(dv) = def_v {
                dv
            } else {
                eval_expr(def, ctx, headers, state, locals)?
            }
        }
        FastExpr::TypedDefault(kind, k, def) => match kind {
            TypedKind::JsonInt => {
                let fb = eval_expr(def, ctx, headers, state, locals)?
                    .as_int()
                    .ok_or(FastEvalError::InvalidArg("expected int"))?;
                FastValue::Int(
                    json_raw(ctx, k, state)?
                        .and_then(|r| serde_json::from_str::<i64>(r.get()).ok())
                        .unwrap_or(fb),
                )
            }
            TypedKind::JsonBool => {
                let fb = eval_expr(def, ctx, headers, state, locals)?.truthy();
                FastValue::Bool(
                    json_raw(ctx, k, state)?
                        .and_then(|r| serde_json::from_str::<bool>(r.get()).ok())
                        .unwrap_or(fb),
                )
            }
            TypedKind::ConfigInt => {
                let fb = eval_expr(def, ctx, headers, state, locals)?
                    .as_int()
                    .ok_or(FastEvalError::InvalidArg("expected int"))?;
                FastValue::Int(
                    ctx.config
                        .and_then(|c| c.lookup(k))
                        .and_then(|s| s.parse::<i64>().ok())
                        .unwrap_or(fb),
                )
            }
        },
        FastExpr::CohortBucket(k, s, b) => {
            let (kv, sv, bv) = (
                eval_expr(k, ctx, headers, state, locals)?,
                eval_expr(s, ctx, headers, state, locals)?,
                eval_expr(b, ctx, headers, state, locals)?,
            );
            let (ks, ss) = (
                kv.as_str().ok_or(FastEvalError::NilString)?,
                sv.as_str().ok_or(FastEvalError::NilString)?,
            );
            let buckets = bv
                .as_int()
                .ok_or(FastEvalError::InvalidArg("expected int buckets"))?;
            if !(1..=1_000_000).contains(&buckets) {
                return Err(FastEvalError::InvalidArg(
                    "cohort.bucket buckets must be 1..=1000000",
                ));
            }
            FastValue::Int(i64::from(super::cohort_bucket_u32(ks, ss, buckets as u32)))
        }
        FastExpr::Un(op, a) => {
            let va = eval_expr(a, ctx, headers, state, locals)?;
            match op {
                UnOp::Not => FastValue::Bool(!va.truthy()),
                UnOp::Neg => {
                    FastValue::Int(0i64.wrapping_sub(va.as_int().ok_or(FastEvalError::Arithmetic)?))
                }
                UnOp::StrLen => {
                    FastValue::Int(va.as_str().ok_or(FastEvalError::NilString)?.len() as i64)
                }
                UnOp::StrLower => match va {
                    FastValue::Str(Some(Cow::Borrowed(s))) => {
                        state.charge(0, s.len())?;
                        if s.bytes().any(|b| b.is_ascii_uppercase()) {
                            FastValue::Str(Some(Cow::Owned(s.to_ascii_lowercase())))
                        } else {
                            FastValue::Str(Some(Cow::Borrowed(s)))
                        }
                    }
                    FastValue::Str(Some(Cow::Owned(mut s))) => {
                        state.charge(0, s.len())?;
                        s.make_ascii_lowercase();
                        FastValue::Str(Some(Cow::Owned(s)))
                    }
                    _ => return Err(FastEvalError::NilString),
                },
                UnOp::StrTrim => match va {
                    FastValue::Str(Some(Cow::Borrowed(s))) => {
                        state.charge(0, s.len())?;
                        FastValue::Str(Some(Cow::Borrowed(s.trim())))
                    }
                    FastValue::Str(Some(Cow::Owned(s))) => {
                        state.charge(0, s.len())?;
                        let trimmed = s.trim();
                        if trimmed.len() == s.len() {
                            FastValue::Str(Some(Cow::Owned(s)))
                        } else {
                            FastValue::Str(Some(Cow::Owned(trimmed.to_owned())))
                        }
                    }
                    _ => return Err(FastEvalError::NilString),
                },
                UnOp::StrHash => {
                    let h = Sha256::digest(va.as_str().ok_or(FastEvalError::NilString)?.as_bytes());
                    FastValue::Int(
                        (u64::from_be_bytes(h[..8].try_into().unwrap()) & i64::MAX as u64) as i64,
                    )
                }
                UnOp::StrIntToStr => {
                    let s = va.as_int().ok_or(FastEvalError::Arithmetic)?.to_string();
                    state.charge(0, s.len())?;
                    FastValue::Str(Some(Cow::Owned(s)))
                }
                UnOp::BodyContains => {
                    let ns = va.as_str().ok_or(FastEvalError::NilString)?;
                    if ns.len() > 8192 {
                        return Err(FastEvalError::InvalidArg(
                            "body search pattern exceeds 8 KiB",
                        ));
                    }
                    FastValue::Bool(
                        ctx.body.is_some_and(|b| {
                            memchr::memmem::find(&b.bytes, ns.as_bytes()).is_some()
                        }),
                    )
                }
            }
        }
        FastExpr::Bin(op, a, b) => match op {
            BinOp::Eq => FastValue::Bool(eval_eq(a, b, ctx, headers, state, locals)?),
            BinOp::Ne => FastValue::Bool(!eval_eq(a, b, ctx, headers, state, locals)?),
            BinOp::And => FastValue::Bool(
                eval_expr(a, ctx, headers, state, locals)?.truthy()
                    && eval_expr(b, ctx, headers, state, locals)?.truthy(),
            ),
            BinOp::Or => FastValue::Bool(
                eval_expr(a, ctx, headers, state, locals)?.truthy()
                    || eval_expr(b, ctx, headers, state, locals)?.truthy(),
            ),
            BinOp::Concat | BinOp::StartsWith | BinOp::EndsWith | BinOp::Contains => {
                let (va, vb) = (
                    eval_expr(a, ctx, headers, state, locals)?,
                    eval_expr(b, ctx, headers, state, locals)?,
                );
                let (sa, sb) = (
                    va.as_str().ok_or(FastEvalError::NilString)?,
                    vb.as_str().ok_or(FastEvalError::NilString)?,
                );
                match op {
                    BinOp::Concat => {
                        if sa.len() + sb.len() > 65536 {
                            return Err(FastEvalError::StringTooLong);
                        }
                        state.charge(0, sa.len() + sb.len())?;
                        FastValue::Str(Some(Cow::Owned(format!("{sa}{sb}"))))
                    }
                    BinOp::StartsWith => FastValue::Bool(sa.starts_with(sb)),
                    BinOp::EndsWith => FastValue::Bool(sa.ends_with(sb)),
                    BinOp::Contains => {
                        state.charge(0, sa.len())?;
                        FastValue::Bool(sa.contains(sb))
                    }
                    _ => unreachable!(),
                }
            }
            _ => {
                let x = eval_expr(a, ctx, headers, state, locals)?
                    .as_int()
                    .ok_or(FastEvalError::Arithmetic)?;
                let y = eval_expr(b, ctx, headers, state, locals)?
                    .as_int()
                    .ok_or(FastEvalError::Arithmetic)?;
                match op {
                    BinOp::Add => FastValue::Int(x.wrapping_add(y)),
                    BinOp::Sub => FastValue::Int(x.wrapping_sub(y)),
                    BinOp::Mul => FastValue::Int(x.wrapping_mul(y)),
                    BinOp::Div => {
                        if y == 0 || (x == i64::MIN && y == -1) {
                            return Err(FastEvalError::Arithmetic);
                        }
                        FastValue::Int(x / y)
                    }
                    BinOp::Mod => {
                        if y == 0 {
                            return Err(FastEvalError::Arithmetic);
                        }
                        FastValue::Int(if x == i64::MIN && y == -1 { 0 } else { x % y })
                    }
                    BinOp::Lt => FastValue::Bool(x < y),
                    BinOp::Le => FastValue::Bool(x <= y),
                    BinOp::Gt => FastValue::Bool(x > y),
                    BinOp::Ge => FastValue::Bool(x >= y),
                    _ => unreachable!(),
                }
            }
        },
    })
}

fn eval_cond<'a>(
    cond: &'a FastExpr,
    ctx: &EvalContext<'a>,
    headers: Option<&'a HeaderMap>,
    state: &mut EvalState,
    locals: &[FastValue<'a>],
) -> Result<bool, FastEvalError> {
    match cond {
        FastExpr::Bin(BinOp::Eq, a, b) => eval_eq(a, b, ctx, headers, state, locals),
        FastExpr::Bin(BinOp::Ne, a, b) => Ok(!eval_eq(a, b, ctx, headers, state, locals)?),
        FastExpr::Un(UnOp::Not, inner) => Ok(!eval_cond(inner, ctx, headers, state, locals)?),
        FastExpr::Bin(BinOp::And, a, b) => Ok(eval_cond(a, ctx, headers, state, locals)?
            && eval_cond(b, ctx, headers, state, locals)?),
        FastExpr::Bin(BinOp::Or, a, b) => Ok(eval_cond(a, ctx, headers, state, locals)?
            || eval_cond(b, ctx, headers, state, locals)?),
        FastExpr::Field(ReqField::SecIsTrapped) => {
            state.charge(1, 0)?;
            Ok(ctx.defense.is_some_and(|d| d.trapped))
        }
        FastExpr::SecHasTagConst(tag) => {
            state.charge(1, 0)?;
            Ok(ctx.defense.is_some_and(|d| d.tags.contains(tag)))
        }
        FastExpr::RegexMatch(inner, re) => match inner.as_ref() {
            FastExpr::Field(ReqField::Path) => {
                let plen = state.path_buf.as_deref().unwrap_or(ctx.raw_path).len();
                state.charge(6, plen)?;
                Ok(re.is_match(state.path_buf.as_deref().unwrap_or(ctx.raw_path)))
            }
            _ => {
                state.charge(5, 0)?;
                let v = eval_expr(inner, ctx, headers, state, locals)?;
                let s = v.as_str().ok_or(FastEvalError::NilString)?;
                state.charge(0, s.len())?;
                Ok(re.is_match(s))
            }
        },
        FastExpr::Bin(op @ (BinOp::Ge | BinOp::Gt | BinOp::Le | BinOp::Lt), a, b)
            if matches!(
                (a.as_ref(), b.as_ref()),
                (FastExpr::Field(ReqField::SecWafScore), FastExpr::Int(_))
            ) =>
        {
            state.charge(3, 0)?;
            let x = ctx.defense.map_or(0, |d| i64::from(d.score));
            let FastExpr::Int(y) = b.as_ref() else {
                unreachable!()
            };
            Ok(match op {
                BinOp::Ge => x >= *y,
                BinOp::Gt => x > *y,
                BinOp::Le => x <= *y,
                BinOp::Lt => x < *y,
                _ => unreachable!(),
            })
        }
        _ => Ok(eval_expr(cond, ctx, headers, state, locals)?.truthy()),
    }
}

/// Avoids initializing and dropping 32 `FastValue` stack slots (~1 KiB) on plans with 0..=8 locals.
#[inline]
fn eval_with_locals<'a, 'b>(
    stmts: &'a [FastStmt],
    locals_count: usize,
    ctx: &EvalContext<'b>,
    headers: Option<&'b HeaderMap>,
    state: &mut EvalState,
) -> Result<Option<&'a FastDecision>, FastEvalError>
where
    'a: 'b,
{
    if locals_count == 0 {
        eval_block(stmts, ctx, headers, state, &mut [])
    } else if locals_count <= 8 {
        let mut locals = [const { FastValue::Nil }; 8];
        eval_block(stmts, ctx, headers, state, &mut locals[..locals_count])
    } else {
        let mut locals = [const { FastValue::Nil }; MAX_FAST_LOCALS];
        eval_block(stmts, ctx, headers, state, &mut locals[..locals_count])
    }
}

fn eval_block<'a, 'b>(
    stmts: &'a [FastStmt],
    ctx: &EvalContext<'b>,
    headers: Option<&'b HeaderMap>,
    state: &mut EvalState,
    locals: &mut [FastValue<'b>],
) -> Result<Option<&'a FastDecision>, FastEvalError>
where
    'a: 'b,
{
    for stmt in stmts {
        state.charge(1, 0)?;
        match stmt {
            FastStmt::Local(idx, expr) => {
                locals[*idx] = eval_expr(expr, ctx, headers, state, locals)?;
            }
            FastStmt::If(branches, else_body) => {
                let mut matched = false;
                for (cond, body) in branches {
                    if eval_cond(cond, ctx, headers, state, locals)? {
                        matched = true;
                        if let Some(d) = eval_block(body, ctx, headers, state, locals)? {
                            return Ok(Some(d));
                        }
                        break;
                    }
                }
                if !matched && let Some(d) = eval_block(else_body, ctx, headers, state, locals)? {
                    return Ok(Some(d));
                }
            }
            FastStmt::SetHeader { name, val } => {
                let hv = match val {
                    HeaderValSpec::Const(hv) => {
                        state.charge(1, name.as_str().len() + hv.len())?;
                        hv.clone()
                    }
                    HeaderValSpec::Dynamic(expr) => {
                        let v = eval_expr(expr, ctx, headers, state, locals)?;
                        let s = v.as_str().ok_or(FastEvalError::NilString)?;
                        // `name` was already validated against HeaderName & FORBIDDEN_TRANSPORT_HEADERS
                        // at lower_block compile time; validate only runtime Host authority & HeaderValue
                        // directly on `&str` without allocating intermediate `String` copies.
                        if s.len() > 8192 {
                            return Err(FastEvalError::BadHeaderEdit(
                                "header value exceeds 8 KiB".into(),
                            ));
                        }
                        if *name == http::header::HOST {
                            let auth = s.parse::<http::uri::Authority>().map_err(|_| {
                                FastEvalError::BadHeaderEdit("invalid Host header authority".into())
                            })?;
                            if auth.host().is_empty() || s.contains('@') {
                                return Err(FastEvalError::BadHeaderEdit(
                                    "invalid Host header authority".into(),
                                ));
                            }
                        }
                        let hv = HeaderValue::from_str(s)
                            .map_err(|e| FastEvalError::BadHeaderEdit(e.to_string()))?;
                        state.charge(1, name.as_str().len() + s.len())?;
                        hv
                    }
                };
                state.header_ops.push(FastHeaderOp::Set(name.clone(), hv));
            }
            FastStmt::RemoveHeader(hn) => {
                state.charge(1, hn.as_str().len())?;
                state.header_ops.push(FastHeaderOp::Remove(hn.clone()));
            }
            FastStmt::SetPath(expr) => {
                let v = eval_expr(expr, ctx, headers, state, locals)?;
                let raw = v.as_str().ok_or(FastEvalError::NilString)?;
                let norm = super::validate_and_normalize_path(raw)
                    .map_err(|e| FastEvalError::BadPathRewrite(e.to_string()))?;
                state.charge(1, norm.len())?;
                state.path_buf = Some(norm);
            }
            FastStmt::SetQuery(expr) => {
                let v = eval_expr(expr, ctx, headers, state, locals)?;
                let raw = v.as_str().ok_or(FastEvalError::NilString)?;
                validate_rewrite_uri(raw, false)
                    .map_err(|e| FastEvalError::BadPathRewrite(e.to_string()))?;
                state.charge(1, raw.len())?;
                state.query_buf = Some(raw.to_owned());
            }
            FastStmt::AddMirror(expr) => {
                let v = eval_expr(expr, ctx, headers, state, locals)?;
                let backend = v.as_str().ok_or(FastEvalError::NilString)?;
                if backend.is_empty() || backend.len() > 512 {
                    return Err(FastEvalError::InvalidArg("invalid mirror backend name"));
                }
                state.charge(1, backend.len() + 32)?;
                if !state.mirrors.iter().any(|m| m == backend) {
                    if state.mirrors.len() >= 4 {
                        return Err(FastEvalError::InvalidArg(
                            "at most 4 mirror targets may be staged per request",
                        ));
                    }
                    state.mirrors.push(backend.to_owned());
                }
            }
            FastStmt::SetReason(expr) => {
                let v = eval_expr(expr, ctx, headers, state, locals)?;
                let reason = v.as_str().ok_or(FastEvalError::NilString)?;
                if reason.is_empty()
                    || reason.len() > 128
                    || !reason
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
                {
                    return Err(FastEvalError::InvalidArg("invalid experiment reason"));
                }
                state.charge(1, reason.len() + 32)?;
                if let Some((_, val)) = state
                    .trace_attrs
                    .iter_mut()
                    .find(|(k, _)| k == "rgnix.plugin.reason")
                {
                    *val = reason.to_owned();
                } else if state.trace_attrs.len() < 8 {
                    state
                        .trace_attrs
                        .push(("rgnix.plugin.reason".into(), reason.to_owned()));
                }
            }
            FastStmt::Return(dec) => {
                return Ok(Some(dec.as_ref().unwrap_or(&FastDecision::Pass)));
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        defense::{DefenseAction, DefenseContext, TagMask},
        script::{Compiler, RequestData},
    };

    #[test]
    fn fast_plan_lowers_defense_builtins_and_regex_match_with_wasm_parity() {
        let src = r#"
function on_request()
    if sec.is_trapped() or (sec.waf_score() >= 10 and sec.has_tag("sqli")) then
        return resp.reply_with(403, "application/json", "{\"blocked\":true}")
    end
    if str.regex_match(req.path(), "^/api/v[0-9]+/admin") then
        req.set_header("x-matched", str.lower(str.trim("  ADMIN  ")))
        return route.proxy("admin")
    end
    return route.pass()
end
"#;
        let plan = FastRequestPlan::compile(src).expect("L2 defense + regex_match must lower");
        assert!(plan.uses_extended);
        assert!(!plan.is_plain_eligible());

        let compiler = Compiler::new().unwrap();
        let wasm = crate::script::compile(src).unwrap();
        let compiled = compiler.from_bytes(&wasm, true).unwrap();

        let mut sqli_tags = TagMask::default();
        sqli_tags.insert("sqli");
        let cases = [
            RequestData {
                path: "/api/v1/items".into(),
                ..Default::default()
            },
            RequestData {
                path: "/api/v2/admin/panel".into(),
                ..Default::default()
            },
            RequestData {
                path: "/api/v1/items".into(),
                defense: DefenseContext {
                    score: 12,
                    trapped: false,
                    tags: sqli_tags,
                    action: DefenseAction::Block,
                },
                ..Default::default()
            },
            RequestData {
                path: "/api/v1/items".into(),
                defense: DefenseContext {
                    score: 0,
                    trapped: true,
                    tags: TagMask::default(),
                    action: DefenseAction::Honeypot,
                },
                ..Default::default()
            },
        ];

        for req in cases {
            let fast_out = plan.eval_request_with_config(&req, None, None).unwrap();
            let (_, wasm_out) = compiled.request(req).unwrap();
            assert_eq!(fast_out.decision, wasm_out.decision);
            assert_eq!(fast_out.edits, wasm_out.edits);
        }
    }

    #[test]
    fn eval_request_detailed_is_transactional_on_error() {
        let src = r#"
function on_request()
    req.set_header("x-should-not-leak", "1")
    local h = req.header("x-missing")
    -- Concatenating nil triggers NilString error after set_header.
    req.set_header("x-after", h .. "-suffix")
    return route.pass()
end
"#;
        let plan = FastRequestPlan::compile(src).expect("plan lowers");
        let mut req = http::Request::builder()
            .uri("/test")
            .header("x-orig", "keep")
            .body(())
            .unwrap();
        let err = plan.eval_request_detailed(&mut req);
        assert!(err.is_err());
        assert!(
            req.headers().get("x-should-not-leak").is_none(),
            "failed fast evaluation must not leak partial header edits"
        );
        assert_eq!(req.headers().get("x-orig").unwrap(), "keep");

        // ReplyWith must fail cleanly on eval_request_detailed without dropping Content-Type or
        // leaking partial header edits.
        let reply_with_src = r#"
function on_request()
    req.set_header("x-should-not-leak", "1")
    return resp.reply_with(403, "application/json", "{\"blocked\":true}")
end
"#;
        let rw_plan = FastRequestPlan::compile(reply_with_src).unwrap();
        let mut rw_req = http::Request::builder()
            .uri("/test")
            .header("x-orig", "keep")
            .body(())
            .unwrap();
        assert!(rw_plan.eval_request_detailed(&mut rw_req).is_err());
        assert!(rw_req.headers().get("x-should-not-leak").is_none());
        assert_eq!(rw_req.headers().get("x-orig").unwrap(), "keep");

        // Cookie lookup handles whitespace around `=` and works on eval_request_detailed HeaderMap.
        let ck_plan = FastRequestPlan::compile(
            r#"function on_request()
                if req.cookie("sid") == "vip" then return route.proxy("vip") end
                return route.pass()
            end"#,
        )
        .unwrap();
        let mut ck_req = http::Request::builder()
            .uri("/test")
            .header("cookie", "a=1; sid = vip")
            .body(())
            .unwrap();
        assert!(matches!(
            ck_plan.eval_request(&mut ck_req).unwrap(),
            FastDecisionRef::Proxy("vip")
        ));
    }

    #[test]
    #[ignore]
    fn bench_l2_defense_rgl_fast_plan_vs_wasm() {
        let src = r#"
function on_request()
    if sec.is_trapped() or (sec.waf_score() >= 10 and sec.has_tag("sqli")) then
        return resp.reply_with(403, "application/json", "{\"blocked\":true}")
    end
    if str.regex_match(req.path(), "^/api/v[0-9]+/items") then
        return route.proxy("items")
    end
    return route.pass()
end
"#;
        let plan = FastRequestPlan::compile(src).unwrap();
        let compiler = Compiler::new().unwrap();
        let wasm = crate::script::compile(src).unwrap();
        let compiled = compiler.from_bytes(&wasm, true).unwrap();
        let req = Arc::new(RequestData {
            path: "/api/v2/items".into(),
            ..Default::default()
        });
        let iters = 20_000usize;
        let t0 = std::time::Instant::now();
        for _ in 0..iters {
            let out = compiled.eval_request_fast(Arc::clone(&req), None).unwrap();
            std::hint::black_box(out);
        }
        let wasm_dt = t0.elapsed();
        let t1 = std::time::Instant::now();
        for _ in 0..iters {
            let out = plan.eval_request_with_config(&req, None, None).unwrap();
            std::hint::black_box(out);
        }
        let fast_dt = t1.elapsed();
        println!(
            "l2_defense_rgl ({iters} calls): wasm={:.3}ms ({:.3}us/op) fast={:.3}ms ({:.3}us/op) speedup={:.1}x",
            wasm_dt.as_secs_f64() * 1e3,
            wasm_dt.as_secs_f64() * 1e6 / iters as f64,
            fast_dt.as_secs_f64() * 1e3,
            fast_dt.as_secs_f64() * 1e6 / iters as f64,
            wasm_dt.as_secs_f64() / fast_dt.as_secs_f64()
        );
    }
}

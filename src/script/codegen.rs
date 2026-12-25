use super::syntax::{self, Expr, Stmt};
use crate::model::ScriptCapabilities;
use anyhow::{Context, Result, ensure};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
};
use wasm_encoder::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Type {
    Int,
    Bool,
    String,
    OptionalString,
    Nil,
    Action,
    Void,
}

#[derive(Clone, Debug, Default)]
pub struct CompileOptions {
    pub strict_null_check: bool,
    pub allowed_backends: Option<BTreeSet<std::string::String>>,
    pub capabilities: Option<ScriptCapabilities>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CompileDiagnostic {
    pub error_code: std::string::String,
    pub line: usize,
    pub col: usize,
    pub message: std::string::String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<std::string::String>,
}

#[derive(Clone, Debug)]
pub struct CompileError {
    pub diagnostic: CompileDiagnostic,
}

impl std::fmt::Display for CompileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.diagnostic.line > 0 {
            write!(
                f,
                "{}:{}: [{}] {}",
                self.diagnostic.line,
                self.diagnostic.col,
                self.diagnostic.error_code,
                self.diagnostic.message
            )
        } else {
            write!(
                f,
                "[{}] {}",
                self.diagnostic.error_code, self.diagnostic.message
            )
        }
    }
}

impl std::error::Error for CompileError {}

impl CompileError {
    fn new(
        code: &str,
        line: usize,
        col: usize,
        message: impl Into<std::string::String>,
        hint: Option<std::string::String>,
    ) -> Self {
        Self {
            diagnostic: CompileDiagnostic {
                error_code: code.to_owned(),
                line,
                col,
                message: message.into(),
                hint,
            },
        }
    }
}

fn diag_err(
    code: &str,
    line: usize,
    col: usize,
    message: impl Into<std::string::String>,
    hint: Option<&str>,
) -> anyhow::Error {
    CompileError::new(code, line, col, message, hint.map(str::to_owned)).into()
}

/// Extracts a structured `CompileDiagnostic` from any RGL compile/parse error.
pub fn extract_diagnostic(err: &anyhow::Error) -> CompileDiagnostic {
    if let Some(ce) = err.downcast_ref::<CompileError>() {
        return ce.diagnostic.clone();
    }
    let msg = format!("{err:#}");
    let (line, col, clean_msg) = parse_line_col_prefix(&msg);
    let error_code = if msg.contains("expected ")
        || msg.contains("unterminated")
        || msg.contains("unexpected character")
    {
        "RGL_SYNTAX_ERROR"
    } else if msg.contains("on_request() is required") {
        "RGL_MISSING_ENTRY"
    } else {
        "RGL_COMPILE_ERROR"
    };
    CompileDiagnostic {
        error_code: error_code.to_owned(),
        line,
        col,
        message: clean_msg,
        hint: None,
    }
}

fn parse_line_col_prefix(msg: &str) -> (usize, usize, std::string::String) {
    let mut parts = msg.splitn(3, ':');
    if let (Some(l), Some(c), Some(rest)) = (parts.next(), parts.next(), parts.next())
        && let (Ok(line), Ok(col)) = (l.trim().parse::<usize>(), c.trim().parse::<usize>())
    {
        return (line, col, rest.trim().to_owned());
    }
    (0, 0, msg.to_owned())
}

pub struct Builtin {
    pub name: &'static str,
    pub args: &'static [Type],
    pub result: Type,
    pub nullable_in_strict: bool,
}
use Type::*;
macro_rules! builtins {
    ($(($name:expr, [$($arg:expr),*], $res:expr $(, nullable = $null:expr)?)),* $(,)?) => {
        &[$(Builtin {
            name: $name,
            args: &[$($arg),*],
            result: $res,
            nullable_in_strict: false $(|| $null)?,
        }),*]
    };
}
pub const BUILTINS: &[Builtin] = builtins![
    ("literal", [Int, Int], String),
    ("constant", [Int, Int], String),
    ("req.method", [], String),
    ("req.path", [], String),
    ("req.query", [], String),
    ("req.host", [], String),
    ("req.remote_addr", [], String),
    ("req.header", [String], String, nullable = true),
    ("req.set_path", [String], Void),
    ("req.set_query", [String], Void),
    ("req.set_header", [String, String], Void),
    ("req.remove_header", [String], Void),
    ("resp.status", [], Int),
    ("resp.header", [String], String, nullable = true),
    ("resp.set_header", [String, String], Void),
    ("resp.remove_header", [String], Void),
    ("route.pass", [], Action),
    ("route.proxy", [String], Action),
    ("resp.reply", [Int, String], Action),
    ("str.concat", [String, String], String),
    ("str.eq", [OptionalString, OptionalString], Bool),
    ("str.starts_with", [String, String], Bool),
    ("str.contains", [String, String], Bool),
    ("str.len", [String], Int),
    ("str.lower", [String], String),
    ("req.body", [], String, nullable = true),
    ("req.body_len", [], Int),
    ("req.body_complete", [], Bool),
    ("req.body_truncated", [], Bool),
    ("req.body_contains", [String], Bool),
    ("req.json_string", [String], String, nullable = true),
    ("req.json_int", [String, Int], Int),
    ("req.json_bool", [String, Bool], Bool),
    ("req.claim", [String], String, nullable = true),
    ("req.arg", [String], String, nullable = true),
    ("req.cookie", [String], String, nullable = true),
    ("str.hash", [String], Int),
    ("str.ends_with", [String, String], Bool),
    ("str.trim", [String], String),
    ("str.int_to_str", [Int], String),
    ("str.regex_match", [String, String], Bool),
    ("str.regex_replace", [String, String, String], String),
    ("str.read", [String, Int, Int], Int),
    // Incremental traffic-scheduling extensions (rgnix_v1 compatible i64 ABI)
    ("config.get", [String], String, nullable = true),
    ("config.get_or", [String, String], String),
    ("config.int", [String, Int], Int),
    ("route.add_mirror", [String], Void),
    ("backend.healthy", [String], Bool),
    ("cohort.bucket", [String, String, Int], Int),
    ("req.header_or", [String, String], String),
    ("req.arg_or", [String, String], String),
    ("req.json_string_or", [String, String], String),
    ("exp.set_reason", [String], Void),
    // Built-in L1 defense read-only context & typed decoy reply helpers
    ("sec.waf_score", [], Int),
    ("sec.is_trapped", [], Bool),
    ("sec.has_tag", [String], Bool),
    ("resp.reply_with", [Int, String, String], Action),
];

pub fn compile(source: &str) -> Result<Vec<u8>> {
    compile_with_options(source, &CompileOptions::default())
}

pub fn compile_with_options(source: &str, options: &CompileOptions) -> Result<Vec<u8>> {
    // CLI and control-plane workers must have the same bounded compiler stack.
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("rgl-compiler".into())
            .stack_size(8 * 1024 * 1024)
            .spawn_scoped(scope, || compile_inner(source, options))?
            .join()
            .map_err(|_| anyhow::anyhow!("RGL compiler panicked"))?
    })
}

fn compile_inner(source: &str, options: &CompileOptions) -> Result<Vec<u8>> {
    let ast = syntax::parse(source)?;
    ensure!(
        ast.iter()
            .all(|f| !matches!(f.name.as_str(), "on_xdp" | "on_tc_ingress" | "on_tc_egress")),
        "on_xdp, on_tc_ingress, and on_tc_egress require a separate administrator-owned policy loaded with rgnix xdp"
    );
    let mut builder = Builder {
        ast: ast.into_iter().map(|f| (f.name.clone(), f)).collect(),
        functions: vec![],
        signatures: BTreeMap::new(),
        active: BTreeSet::new(),
        data: vec![],
        depth: 0,
        options: options.clone(),
    };
    let (request, ty) = builder.function("on_request", &[], 0, 0)?;
    if !matches!(ty, Action | Void) {
        let (l, c) = builder
            .ast
            .get("on_request")
            .map_or((1, 1), |f| (f.line, f.col));
        return Err(diag_err(
            "RGL_TYPE_ERROR",
            l,
            c,
            "on_request must return a route action or nothing",
            Some("Return route.pass(), route.proxy(backend), or resp.reply(status, body)"),
        ));
    }
    let response = if builder.ast.contains_key("on_response") {
        let (id, ty) = builder.function("on_response", &[], 0, 0)?;
        if ty != Void {
            let (l, c) = builder
                .ast
                .get("on_response")
                .map_or((1, 1), |f| (f.line, f.col));
            return Err(diag_err(
                "RGL_TYPE_ERROR",
                l,
                c,
                "on_response cannot return a value",
                None,
            ));
        }
        Some(id)
    } else {
        None
    };
    let compiled = builder
        .functions
        .into_iter()
        .collect::<Option<Vec<_>>>()
        .context("incomplete function")?;
    let mut used = vec![false; BUILTINS.len()];
    for function in &compiled {
        for instruction in &function.code {
            if let Instruction::Call(index) = instruction
                && let Some(used) = used.get_mut(*index as usize)
            {
                *used = true;
            }
        }
    }
    // Resolve the builder's stable function IDs after dropping unused imports.
    // Each retained host function otherwise adds per-instance Wasmtime state.
    let mut indices = vec![0; BUILTINS.len() + compiled.len()];
    let mut import_count = 0;
    for (index, used) in used.iter().enumerate() {
        if *used {
            indices[index] = import_count;
            import_count += 1;
        }
    }
    for index in 0..compiled.len() {
        indices[BUILTINS.len() + index] = import_count + index as u32;
    }
    let mut module = Module::new();
    module.section(&CustomSection {
        name: Cow::Borrowed("rgnix.abi"),
        data: Cow::Borrowed(b"1"),
    });
    let mut types = TypeSection::new();
    let mut imports = ImportSection::new();
    for (i, b) in BUILTINS.iter().enumerate() {
        if !used[i] {
            continue;
        }
        types
            .ty()
            .function(vec![ValType::I64; b.args.len()], [ValType::I64]);
        imports.import("rgnix_v1", b.name, EntityType::Function(indices[i]));
    }
    let mut functions = FunctionSection::new();
    let mut code = CodeSection::new();
    for (i, f) in compiled.into_iter().enumerate() {
        types
            .ty()
            .function(vec![ValType::I64; f.params], [ValType::I64]);
        functions.function(import_count + i as u32);
        let mut body = wasm_encoder::Function::new([(f.locals, ValType::I64)]);
        for instruction in &f.code {
            if let Instruction::Call(index) = instruction {
                body.instruction(&Instruction::Call(indices[*index as usize]));
            } else {
                body.instruction(instruction);
            }
        }
        code.function(&body);
    }
    module.section(&types);
    module.section(&imports);
    module.section(&functions);
    let mut exports = ExportSection::new();
    exports.export("on_request", ExportKind::Func, indices[request as usize]);
    if let Some(id) = response {
        exports.export("on_response", ExportKind::Func, indices[id as usize]);
    }
    module.section(&exports);
    module.section(&code);
    module.section(&CustomSection {
        name: Cow::Borrowed("rgnix.constants"),
        data: Cow::Owned(builder.data),
    });
    Ok(module.finish())
}

struct BuiltFunction {
    params: usize,
    locals: u32,
    code: Vec<Instruction<'static>>,
}
struct Builder {
    ast: BTreeMap<std::string::String, syntax::Function>,
    functions: Vec<Option<BuiltFunction>>,
    signatures: BTreeMap<std::string::String, (u32, Vec<Type>, Type)>,
    active: BTreeSet<std::string::String>,
    data: Vec<u8>,
    depth: usize,
    options: CompileOptions,
}
impl Builder {
    fn enter(&mut self) -> Result<()> {
        self.depth += 1;
        ensure!(
            self.depth <= 128,
            "combined compiler traversal depth exceeds 128"
        );
        Ok(())
    }
    fn function(
        &mut self,
        name: &str,
        args: &[Type],
        call_line: usize,
        call_col: usize,
    ) -> Result<(u32, Type)> {
        self.enter()?;
        let result = self.function_inner(name, args, call_line, call_col);
        self.depth -= 1;
        result
    }
    fn function_inner(
        &mut self,
        name: &str,
        args: &[Type],
        call_line: usize,
        call_col: usize,
    ) -> Result<(u32, Type)> {
        if self.active.contains(name) {
            return Err(diag_err(
                "RGL_RECURSION",
                call_line,
                call_col,
                format!("recursive call to {name} is unsupported"),
                None,
            ));
        }
        if let Some((id, known, ty)) = self.signatures.get(name) {
            if known != args {
                return Err(diag_err(
                    "RGL_TYPE_ERROR",
                    call_line,
                    call_col,
                    format!("function {name} called with inconsistent argument types"),
                    None,
                ));
            }
            return Ok((*id, *ty));
        }
        let Some(ast) = self.ast.get(name).cloned() else {
            return Err(diag_err(
                "RGL_UNKNOWN_FUNCTION",
                call_line,
                call_col,
                format!("unknown function {name}"),
                Some("Run `rgnix rgl inspect` to list available RGL builtins"),
            ));
        };
        if ast.params.len() != args.len() {
            return Err(diag_err(
                "RGL_ARITY_MISMATCH",
                call_line,
                call_col,
                format!(
                    "wrong argument count for {name}: expected {}, got {}",
                    ast.params.len(),
                    args.len()
                ),
                None,
            ));
        }
        ensure!(self.active.len() < 64, "call depth exceeds 64");
        self.active.insert(name.into());
        let slot = self.functions.len();
        let id = (BUILTINS.len() + slot) as u32;
        self.functions.push(None);
        let locals = ast
            .params
            .iter()
            .zip(args)
            .enumerate()
            .map(|(i, (n, t))| (n.clone(), (i as u32, *t)))
            .collect();
        let mut f = FunctionCompiler {
            builder: self,
            vars: locals,
            next: args.len() as u32,
            code: vec![],
            result: None,
            stmt_locations: ast.stmt_locations,
            loc_cursor: 0,
            cur_line: ast.line,
            cur_col: ast.col,
        };
        f.block(&ast.body)?;
        let ty = f.result.unwrap_or(Void);
        if !(name == "on_request" || ty == Void || returns(&ast.body)) {
            return Err(diag_err(
                "RGL_MISSING_RETURN",
                ast.line,
                ast.col,
                format!("function {name} must return on every path"),
                None,
            ));
        }
        f.code.extend([Instruction::I64Const(0), Instruction::End]);
        let built = BuiltFunction {
            params: args.len(),
            locals: f.next - args.len() as u32,
            code: f.code,
        };
        self.functions[slot] = Some(built);
        self.active.remove(name);
        self.signatures.insert(name.into(), (id, args.to_vec(), ty));
        Ok((id, ty))
    }
}

fn compatible(expected: Type, actual: Type, strict: bool) -> bool {
    if expected == actual {
        return true;
    }
    match (expected, actual) {
        (OptionalString, String | Nil) => true,
        (String, Nil) => !strict,
        (String, OptionalString) => !strict,
        _ => false,
    }
}

fn is_string_like(t: Type) -> bool {
    matches!(t, String | OptionalString | Nil)
}

fn returns(body: &[Stmt]) -> bool {
    body.last().is_some_and(|s| match s {
        Stmt::Return(_) => true,
        Stmt::If(branches, other) => returns(other) && branches.iter().all(|(_, b)| returns(b)),
        _ => false,
    })
}

/// Extracts variable names proven non-nil when `expr` evaluates to `true` vs `false`.
fn extract_narrowing(expr: &Expr) -> (Vec<std::string::String>, Vec<std::string::String>) {
    match expr {
        Expr::Binary(op, a, b) if op == "~=" => match (&**a, &**b) {
            (Expr::Var(v), Expr::Nil) | (Expr::Nil, Expr::Var(v)) => (vec![v.clone()], vec![]),
            _ => (vec![], vec![]),
        },
        Expr::Binary(op, a, b) if op == "==" => match (&**a, &**b) {
            (Expr::Var(v), Expr::Nil) | (Expr::Nil, Expr::Var(v)) => (vec![], vec![v.clone()]),
            _ => (vec![], vec![]),
        },
        Expr::Binary(op, a, b) if op == "and" => {
            let (mut ta, _) = extract_narrowing(a);
            let (tb, _) = extract_narrowing(b);
            ta.extend(tb);
            (ta, vec![])
        }
        Expr::Binary(op, a, b) if op == "or" => {
            let (_, mut fa) = extract_narrowing(a);
            let (_, fb) = extract_narrowing(b);
            fa.extend(fb);
            (vec![], fa)
        }
        Expr::Unary(op, inner) if op == "not" => {
            let (t, f) = extract_narrowing(inner);
            (f, t)
        }
        _ => (vec![], vec![]),
    }
}

struct FunctionCompiler<'a> {
    builder: &'a mut Builder,
    vars: BTreeMap<std::string::String, (u32, Type)>,
    next: u32,
    code: Vec<Instruction<'static>>,
    result: Option<Type>,
    stmt_locations: Vec<(usize, usize)>,
    loc_cursor: usize,
    cur_line: usize,
    cur_col: usize,
}
impl FunctionCompiler<'_> {
    fn strict(&self) -> bool {
        self.builder.options.strict_null_check
    }

    fn err(
        &self,
        code: &str,
        msg: impl Into<std::string::String>,
        hint: Option<&str>,
    ) -> anyhow::Error {
        diag_err(code, self.cur_line, self.cur_col, msg, hint)
    }

    fn narrow_vars(&mut self, names: &[std::string::String]) {
        if !self.strict() {
            return;
        }
        for name in names {
            if let Some((_, ty)) = self.vars.get_mut(name)
                && *ty == OptionalString
            {
                *ty = String;
            }
        }
    }

    fn block(&mut self, body: &[Stmt]) -> Result<()> {
        self.builder.enter()?;
        let result = self.block_inner(body);
        self.builder.depth -= 1;
        result
    }
    fn block_inner(&mut self, body: &[Stmt]) -> Result<()> {
        let outer = self.vars.clone();
        for s in body {
            self.statement(s)?;
        }
        self.vars = outer;
        Ok(())
    }
    fn statement(&mut self, s: &Stmt) -> Result<()> {
        if let Some(&(l, c)) = self.stmt_locations.get(self.loc_cursor) {
            self.cur_line = l;
            self.cur_col = c;
            self.loc_cursor += 1;
        }
        match s {
            Stmt::Local(name, e) => {
                let ty = self.expr(e)?;
                if matches!(ty, Void | Nil) {
                    return Err(self.err(
                        "RGL_TYPE_ERROR",
                        format!("local {name} needs a concrete non-void type"),
                        Some(
                            "Initialize with a concrete string, integer, boolean, or builtin call",
                        ),
                    ));
                }
                let id = self.next;
                self.next += 1;
                self.vars.insert(name.clone(), (id, ty));
                self.code.push(Instruction::LocalSet(id));
            }
            Stmt::Assign(name, e) => {
                let Some(&(id, ty)) = self.vars.get(name) else {
                    return Err(self.err(
                        "RGL_UNKNOWN_VAR",
                        format!("unknown variable {name}"),
                        None,
                    ));
                };
                let actual = self.expr(e)?;
                if !compatible(ty, actual, self.strict()) {
                    return Err(self.err(
                        "RGL_TYPE_ERROR",
                        format!("assignment changes type of {name}"),
                        if ty == String && matches!(actual, OptionalString | Nil) {
                            Some("Cannot assign nullable string/nil into a non-null string variable in strict mode")
                        } else {
                            None
                        },
                    ));
                }
                self.code.push(Instruction::LocalSet(id));
            }
            Stmt::Call(e) => {
                self.expr(e)?;
                self.code.push(Instruction::Drop);
            }
            Stmt::Return(e) => {
                let ty = if let Some(e) = e {
                    self.expr(e)?
                } else {
                    self.code.push(Instruction::I64Const(0));
                    Void
                };
                if let Some(expected) = self.result {
                    let unified = if expected == ty {
                        Some(expected)
                    } else if matches!(
                        (expected, ty),
                        (OptionalString, String | Nil)
                            | (String | Nil, OptionalString)
                            | (String, Nil)
                            | (Nil, String)
                    ) {
                        Some(if self.strict() {
                            OptionalString
                        } else {
                            String
                        })
                    } else {
                        None
                    };
                    match unified {
                        Some(u) => self.result = Some(u),
                        None => {
                            return Err(self.err(
                                "RGL_TYPE_ERROR",
                                "inconsistent function return types",
                                None,
                            ));
                        }
                    }
                } else {
                    self.result = Some(ty);
                }
                self.code.push(Instruction::Return);
            }
            Stmt::While(e, body) => {
                self.code.extend([
                    Instruction::Block(BlockType::Empty),
                    Instruction::Loop(BlockType::Empty),
                ]);
                if self.expr(e)? != Bool {
                    return Err(self.err(
                        "RGL_TYPE_ERROR",
                        "while condition must be boolean",
                        None,
                    ));
                }
                self.code
                    .extend([Instruction::I64Eqz, Instruction::BrIf(1)]);
                self.block(body)?;
                self.code
                    .extend([Instruction::Br(0), Instruction::End, Instruction::End]);
            }
            Stmt::If(branches, other) => {
                let early_narrow =
                    if branches.len() == 1 && other.is_empty() && returns(&branches[0].1) {
                        extract_narrowing(&branches[0].0).1
                    } else {
                        vec![]
                    };
                self.branch(branches, other)?;
                // Guard-clause narrowing: `if h == nil then return ... end` proves `h` non-null after.
                self.narrow_vars(&early_narrow);
            }
        }
        Ok(())
    }
    fn branch(&mut self, branches: &[(Expr, Vec<Stmt>)], other: &[Stmt]) -> Result<()> {
        self.builder.enter()?;
        let result = self.branch_inner(branches, other);
        self.builder.depth -= 1;
        result
    }
    fn branch_inner(&mut self, branches: &[(Expr, Vec<Stmt>)], other: &[Stmt]) -> Result<()> {
        if let Some(((condition, body), rest)) = branches.split_first() {
            if self.expr(condition)? != Bool {
                return Err(self.err(
                    "RGL_TYPE_ERROR",
                    "if condition must be boolean",
                    Some("RGL does not implicitly coerce strings/nil to booleans; use `x ~= nil`"),
                ));
            }
            let (if_true, if_false) = extract_narrowing(condition);
            self.code.extend([
                Instruction::I64Eqz,
                Instruction::I32Eqz,
                Instruction::If(BlockType::Empty),
            ]);
            let saved = self.vars.clone();
            self.narrow_vars(&if_true);
            self.block(body)?;
            self.vars = saved.clone();
            self.code.push(Instruction::Else);
            self.narrow_vars(&if_false);
            self.branch(rest, other)?;
            self.vars = saved;
            self.code.push(Instruction::End);
        } else {
            self.block(other)?;
        }
        Ok(())
    }
    fn call_builtin(&mut self, name: &str) -> Result<Type> {
        let (id, b) = BUILTINS
            .iter()
            .enumerate()
            .find(|(_, b)| b.name == name)
            .context("missing compiler builtin")?;
        self.code.push(Instruction::Call(id as u32));
        Ok(if self.strict() && b.nullable_in_strict {
            OptionalString
        } else {
            b.result
        })
    }
    fn expr(&mut self, e: &Expr) -> Result<Type> {
        self.builder.enter()?;
        let result = self.expr_inner(e);
        self.builder.depth -= 1;
        result
    }
    fn check_static_call_guards(&self, name: &str, args: &[Expr]) -> Result<()> {
        if let Some(caps) = &self.builder.options.capabilities {
            if matches!(name, "resp.reply" | "resp.reply_with") && !caps.allow_reply {
                return Err(self.err(
                    "RGL_CAPABILITY_FORBIDDEN",
                    format!(
                        "{name} is disabled by RoutePolicy script.capabilities.allowReply=false"
                    ),
                    Some("Return route.pass() or route.proxy(...) instead"),
                ));
            }
            if name == "route.proxy" && !caps.allow_proxy {
                return Err(self.err(
                    "RGL_CAPABILITY_FORBIDDEN",
                    "route.proxy is disabled by RoutePolicy script.capabilities.allowProxy=false",
                    Some("Return route.pass() and use route.add_mirror(...) for shadow traffic; canary traffic weights are managed by the release controller"),
                ));
            }
            if matches!(name, "req.set_path" | "req.set_query") && !caps.allow_path_rewrite {
                return Err(self.err(
                    "RGL_CAPABILITY_FORBIDDEN",
                    format!("{name} is disabled by RoutePolicy script.capabilities.allowPathRewrite=false"),
                    None,
                ));
            }
            if name == "route.add_mirror" && !caps.allow_mirror {
                return Err(self.err(
                    "RGL_CAPABILITY_FORBIDDEN",
                    "route.add_mirror is disabled by RoutePolicy script.capabilities.allowMirror=false",
                    None,
                ));
            }
            if matches!(
                name,
                "req.set_header" | "req.remove_header" | "resp.set_header" | "resp.remove_header"
            ) && let Some(Expr::Str(hdr)) = args.first()
            {
                let lower = hdr.to_ascii_lowercase();
                if caps.is_header_protected(&lower) {
                    return Err(self.err(
                        "RGL_PROTECTED_HEADER",
                        format!("cannot modify protected header {hdr:?}"),
                        Some("Protected headers (including x-rgnix-* staining headers) cannot be modified by scripts"),
                    ));
                }
            }
        }
        if matches!(name, "route.proxy" | "route.add_mirror" | "backend.healthy")
            && let Some(allowed) = &self.builder.options.allowed_backends
            && let Some(Expr::Str(backend)) = args.first()
            && !allowed.contains(backend)
        {
            let list: Vec<&str> = allowed.iter().map(std::string::String::as_str).collect();
            return Err(self.err(
                "RGL_UNKNOWN_BACKEND",
                format!("{name} references undeclared backend {backend:?}"),
                Some(&format!("Allowed backends: {}", list.join(", "))),
            ));
        }
        if (self.strict()
            || self.builder.options.capabilities.is_some()
            || self.builder.options.allowed_backends.is_some())
            && matches!(name, "str.regex_match" | "str.regex_replace")
            && let Some(Expr::Str(pattern)) = args.get(1)
            && let Err(re_err) = crate::regex_util::compile_raw(pattern, false)
        {
            return Err(self.err(
                "RGL_INVALID_REGEX",
                format!("invalid regex pattern {pattern:?}: {re_err}"),
                None,
            ));
        }
        Ok(())
    }
    fn expr_inner(&mut self, e: &Expr) -> Result<Type> {
        match e {
            Expr::Int(n) => {
                self.code.push(Instruction::I64Const(*n));
                Ok(Int)
            }
            Expr::Bool(b) => {
                self.code.push(Instruction::I64Const(i64::from(*b)));
                Ok(Bool)
            }
            Expr::Nil => {
                self.code.push(Instruction::I64Const(0));
                Ok(Nil)
            }
            Expr::Str(s) => {
                ensure!(s.len() <= 65536, "string literal exceeds 64 KiB");
                let offset = self.builder.data.len();
                self.builder.data.extend_from_slice(s.as_bytes());
                ensure!(
                    self.builder.data.len() <= 8 * 1024 * 1024,
                    "literal memory exceeds limit"
                );
                self.code.extend([
                    Instruction::I64Const(offset as i64),
                    Instruction::I64Const(s.len() as i64),
                ]);
                self.call_builtin("constant")
            }
            Expr::Var(n) => {
                let Some(&(id, ty)) = self.vars.get(n) else {
                    return Err(self.err("RGL_UNKNOWN_VAR", format!("unknown variable {n}"), None));
                };
                self.code.push(Instruction::LocalGet(id));
                Ok(ty)
            }
            Expr::Call(name, args) => {
                if name == "literal" {
                    return Err(self.err("RGL_RESERVED", "literal is reserved", None));
                }
                if name.starts_with("xdp.") || name.starts_with("tc.") || name.starts_with("pkt.") {
                    return Err(self.err(
                        "RGL_XDP_ONLY",
                        format!("{name} requires a separate administrator-owned policy loaded with rgnix xdp"),
                        None,
                    ));
                }
                self.check_static_call_guards(name, args)?;
                let types = args
                    .iter()
                    .map(|e| self.expr(e))
                    .collect::<Result<Vec<_>>>()?;
                // The constant import is compiler-only. Do not reserve an
                // ordinary function name that existing RGL programs may use.
                if let Some((id, b)) = BUILTINS
                    .iter()
                    .enumerate()
                    .find(|(_, b)| b.name == name && b.name != "constant")
                {
                    if b.args.len() != types.len() {
                        return Err(self.err(
                            "RGL_ARITY_MISMATCH",
                            format!(
                                "wrong argument count for {name}: expected {}, got {}",
                                b.args.len(),
                                types.len()
                            ),
                            None,
                        ));
                    }
                    for (idx, (&expected, &actual)) in b.args.iter().zip(&types).enumerate() {
                        if !compatible(expected, actual, self.strict()) {
                            if self.strict()
                                && expected == String
                                && matches!(actual, OptionalString | Nil)
                            {
                                return Err(self.err(
                                    "RGL_NULLABLE_USE",
                                    format!(
                                        "argument {} of {name} may be nil in strict null-safety mode",
                                        idx + 1
                                    ),
                                    Some("Check `val ~= nil` first or use a `*_or(..., default)` helper"),
                                ));
                            }
                            return Err(self.err(
                                "RGL_TYPE_ERROR",
                                format!("wrong arguments for {name}"),
                                None,
                            ));
                        }
                    }
                    self.code.push(Instruction::Call(id as u32));
                    Ok(if self.strict() && b.nullable_in_strict {
                        OptionalString
                    } else {
                        b.result
                    })
                } else {
                    let (id, ty) =
                        self.builder
                            .function(name, &types, self.cur_line, self.cur_col)?;
                    self.code.push(Instruction::Call(id));
                    Ok(ty)
                }
            }
            Expr::Unary(op, e) => {
                if op == "-" {
                    self.code.push(Instruction::I64Const(0));
                    if self.expr(e)? != Int {
                        return Err(self.err("RGL_TYPE_ERROR", "negation requires integer", None));
                    }
                    self.code.push(Instruction::I64Sub);
                    Ok(Int)
                } else {
                    if self.expr(e)? != Bool {
                        return Err(self.err("RGL_TYPE_ERROR", "not requires boolean", None));
                    }
                    self.code
                        .extend([Instruction::I64Eqz, Instruction::I64ExtendI32U]);
                    Ok(Bool)
                }
            }
            Expr::Binary(op, a, b) => {
                let left = self.expr(a)?;
                if op == "and" || op == "or" {
                    if left != Bool {
                        return Err(self.err(
                            "RGL_TYPE_ERROR",
                            "logical operands must be boolean",
                            None,
                        ));
                    }
                    let (if_true, if_false) = extract_narrowing(a);
                    self.code.extend([
                        Instruction::I64Eqz,
                        Instruction::I32Eqz,
                        Instruction::If(BlockType::Result(ValType::I64)),
                    ]);
                    if op == "and" {
                        let saved = self.vars.clone();
                        self.narrow_vars(&if_true);
                        let rhs = self.expr(b)?;
                        self.vars = saved;
                        if rhs != Bool {
                            return Err(self.err(
                                "RGL_TYPE_ERROR",
                                "logical operands must be boolean",
                                None,
                            ));
                        }
                    } else {
                        self.code.push(Instruction::I64Const(1));
                    }
                    self.code.push(Instruction::Else);
                    if op == "or" {
                        let saved = self.vars.clone();
                        self.narrow_vars(&if_false);
                        let rhs = self.expr(b)?;
                        self.vars = saved;
                        if rhs != Bool {
                            return Err(self.err(
                                "RGL_TYPE_ERROR",
                                "logical operands must be boolean",
                                None,
                            ));
                        }
                    } else {
                        self.code.push(Instruction::I64Const(0));
                    }
                    self.code.push(Instruction::End);
                    return Ok(Bool);
                }
                let right = self.expr(b)?;
                if op == ".." {
                    if self.strict()
                        && (matches!(left, OptionalString | Nil)
                            || matches!(right, OptionalString | Nil))
                    {
                        return Err(self.err(
                            "RGL_NULLABLE_USE",
                            "concatenation (`..`) operands may be nil in strict null-safety mode",
                            Some("Check `val ~= nil` first or use a `*_or(..., default)` helper"),
                        ));
                    }
                    if !(compatible(String, left, self.strict())
                        && compatible(String, right, self.strict()))
                    {
                        return Err(self.err(
                            "RGL_TYPE_ERROR",
                            "concatenation requires strings",
                            None,
                        ));
                    }
                    return self.call_builtin("str.concat");
                }
                if ["==", "~="].contains(&op.as_str()) {
                    let comparable = compatible(left, right, self.strict())
                        || compatible(right, left, self.strict())
                        || (is_string_like(left) && is_string_like(right));
                    if !comparable {
                        return Err(self.err(
                            "RGL_TYPE_ERROR",
                            "cannot compare different types",
                            None,
                        ));
                    }
                    if is_string_like(left) && is_string_like(right) {
                        self.call_builtin("str.eq")?;
                        if op == "~=" {
                            self.code
                                .extend([Instruction::I64Eqz, Instruction::I64ExtendI32U]);
                        }
                    } else {
                        self.code.push(if op == "==" {
                            Instruction::I64Eq
                        } else {
                            Instruction::I64Ne
                        });
                        self.code.push(Instruction::I64ExtendI32U);
                    }
                    return Ok(Bool);
                }
                if left != Int || right != Int {
                    return Err(self.err(
                        "RGL_TYPE_ERROR",
                        format!("operator {op} requires integers"),
                        None,
                    ));
                }
                let (instruction, comparison) = match op.as_str() {
                    "+" => (Instruction::I64Add, false),
                    "-" => (Instruction::I64Sub, false),
                    "*" => (Instruction::I64Mul, false),
                    "/" => (Instruction::I64DivS, false),
                    "%" => (Instruction::I64RemS, false),
                    "<" => (Instruction::I64LtS, true),
                    ">" => (Instruction::I64GtS, true),
                    "<=" => (Instruction::I64LeS, true),
                    ">=" => (Instruction::I64GeS, true),
                    _ => {
                        return Err(self.err(
                            "RGL_UNSUPPORTED_OP",
                            format!("unsupported operator {op}"),
                            None,
                        ));
                    }
                };
                self.code.push(instruction);
                if comparison {
                    self.code.push(Instruction::I64ExtendI32U);
                }
                Ok(if comparison { Bool } else { Int })
            }
        }
    }
}

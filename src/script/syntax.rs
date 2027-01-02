use anyhow::{Result, bail, ensure};
use std::borrow::Cow;

#[derive(Clone, Debug)]
pub enum Expr {
    Int(i64),
    Str(String),
    Bool(bool),
    Nil,
    Var(String),
    Call(String, Vec<Expr>),
    Unary(String, Box<Expr>),
    Binary(String, Box<Expr>, Box<Expr>),
}
#[derive(Clone, Debug)]
pub enum Stmt {
    Local(String, Expr),
    Assign(String, Expr),
    Call(Expr),
    Return(Option<Expr>),
    If(Vec<(Expr, Vec<Stmt>)>, Vec<Stmt>),
    While(Expr, Vec<Stmt>),
}
#[derive(Clone, Debug)]
pub struct Function {
    pub name: String,
    pub params: Vec<String>,
    pub body: Vec<Stmt>,
    pub line: usize,
    pub col: usize,
    pub stmt_locations: Vec<(usize, usize)>,
}
#[derive(Clone, Debug)]
struct Token<'a> {
    value: Cow<'a, str>,
    string: bool,
    line: usize,
    col: usize,
}

pub fn parse(source: &str) -> Result<Vec<Function>> {
    parse_entry(source, "on_request")
}

pub(crate) fn parse_entry(source: &str, entry: &str) -> Result<Vec<Function>> {
    Ok(parse_located(source, entry)?.functions)
}

pub(crate) fn parse_functions(source: &str) -> Result<Vec<Function>> {
    Ok(parse_located_opt(source, None)?.functions)
}

pub(crate) struct Parsed {
    pub functions: Vec<Function>,
    pub locations: Vec<(usize, usize)>,
}
pub(crate) fn parse_located(source: &str, entry: &str) -> Result<Parsed> {
    parse_located_opt(source, Some(entry))
}
fn parse_located_opt(source: &str, entry: Option<&str>) -> Result<Parsed> {
    ensure!(source.len() <= 256 * 1024, "RGL source exceeds 256 KiB");
    let tokens = lex(source)?;
    let mut parser = Parser {
        tokens,
        pos: 0,
        depth: 0,
        locations: vec![],
    };
    let mut functions = vec![];
    let mut seen_functions = std::collections::HashSet::new();
    while !parser.at("<eof>") {
        let (fn_line, fn_col) = (
            parser.tokens[parser.pos].line,
            parser.tokens[parser.pos].col,
        );
        parser.expect("function")?;
        let name = parser.ident()?;
        ensure!(
            seen_functions.insert(name.clone()),
            "{fn_line}:{fn_col}: duplicate function {name}",
        );
        parser.expect("(")?;
        let mut params = vec![];
        if !parser.at(")") {
            loop {
                let p = parser.ident()?;
                ensure!(
                    !params.contains(&p),
                    "{fn_line}:{fn_col}: duplicate parameter {p}",
                );
                params.push(p);
                if !parser.eat(",") {
                    break;
                }
            }
        }
        parser.expect(")")?;
        let start_loc = parser.locations.len();
        let body = parser.block()?;
        parser.expect("end")?;
        let stmt_locations = parser.locations[start_loc..].to_vec();
        functions.push(Function {
            name,
            params,
            body,
            line: fn_line,
            col: fn_col,
            stmt_locations,
        });
    }
    if let Some(entry) = entry {
        ensure!(
            functions.iter().any(|f| f.name == entry),
            "{entry}() is required"
        );
    }
    Ok(Parsed {
        functions,
        locations: parser.locations,
    })
}

fn lex(source: &str) -> Result<Vec<Token<'_>>> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let (mut line, mut col) = (1usize, 1usize);
    let mut out = Vec::with_capacity((len / 4).clamp(16, 4096));
    while i < len {
        let b = bytes[i];
        if b == b'\n' {
            i += 1;
            line += 1;
            col = 1;
            continue;
        }
        if matches!(b, b' ' | b'\t' | b'\r' | 0x0B | 0x0C) {
            i += 1;
            col += 1;
            continue;
        }
        if b == b'-' && bytes.get(i + 1) == Some(&b'-') {
            i += 2;
            col += 2;
            if let Some(nl) = memchr::memchr(b'\n', &bytes[i..]) {
                i += nl;
                // Next loop iteration will consume '\n' and reset col = 1.
            } else {
                col += source[i..].chars().count();
                i = len;
            }
            continue;
        }
        let (start_line, start_col) = (line, col);
        if b == b'\'' || b == b'"' {
            let quote = b;
            i += 1;
            col += 1;
            let content_start = i;
            if let Some(rel) = memchr::memchr3(quote, b'\\', b'\n', &bytes[i..]) {
                let hit = bytes[i + rel];
                if hit == quote {
                    let s = &source[content_start..i + rel];
                    col += if s.is_ascii() {
                        s.len() + 1
                    } else {
                        s.chars().count() + 1
                    };
                    i += rel + 1;
                    out.push(Token {
                        value: Cow::Borrowed(s),
                        string: true,
                        line: start_line,
                        col: start_col,
                    });
                    ensure!(out.len() <= 65536, "too many tokens");
                    continue;
                }
                if hit == b'\n' {
                    bail!("{start_line}:{start_col}: string must not span lines");
                }
            } else {
                bail!("{start_line}:{start_col}: unterminated string");
            }
            // Escaped string slow path.
            let mut value = String::new();
            let mut closed = false;
            let mut it = source[content_start..].char_indices();
            while let Some((off, next)) = it.next() {
                col += 1;
                if next as u32 == quote as u32 {
                    i = content_start + off + 1;
                    closed = true;
                    break;
                }
                if next == '\n' {
                    bail!("{start_line}:{start_col}: string must not span lines");
                }
                if next == '\\' {
                    let (_, escaped) = it
                        .next()
                        .ok_or_else(|| anyhow::anyhow!("{line}:{col}: incomplete escape"))?;
                    col += 1;
                    value.push(match escaped {
                        'n' => '\n',
                        'r' => '\r',
                        't' => '\t',
                        '\\' => '\\',
                        '\'' => '\'',
                        '"' => '"',
                        _ => bail!("{line}:{col}: unsupported escape"),
                    });
                } else {
                    value.push(next);
                }
            }
            ensure!(closed, "{start_line}:{start_col}: unterminated string");
            out.push(Token {
                value: Cow::Owned(value),
                string: true,
                line: start_line,
                col: start_col,
            });
            ensure!(out.len() <= 65536, "too many tokens");
            continue;
        }
        if b.is_ascii_alphanumeric() || b == b'_' {
            let start = i;
            i += 1;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            col += i - start;
            out.push(Token {
                value: Cow::Borrowed(&source[start..i]),
                string: false,
                line: start_line,
                col: start_col,
            });
            ensure!(out.len() <= 65536, "too many tokens");
            continue;
        }
        if matches!(
            b,
            b'(' | b')'
                | b'+'
                | b'-'
                | b'*'
                | b'/'
                | b'%'
                | b'='
                | b'~'
                | b'<'
                | b'>'
                | b'.'
                | b','
                | b';'
        ) {
            let start = i;
            i += 1;
            col += 1;
            if let Some(&next) = bytes.get(i)
                && matches!(
                    (b, next),
                    (b'=', b'=') | (b'~', b'=') | (b'<', b'=') | (b'>', b'=') | (b'.', b'.')
                )
            {
                i += 1;
                col += 1;
            }
            out.push(Token {
                value: Cow::Borrowed(&source[start..i]),
                string: false,
                line: start_line,
                col: start_col,
            });
            ensure!(out.len() <= 65536, "too many tokens");
            continue;
        }
        // Non-ASCII or unexpected character.
        let c = source[i..].chars().next().unwrap();
        i += c.len_utf8();
        col += 1;
        if c.is_whitespace() {
            continue;
        }
        bail!("{line}:{col}: unexpected character {c}");
    }
    out.push(Token {
        value: Cow::Borrowed("<eof>"),
        string: false,
        line,
        col,
    });
    Ok(out)
}

struct Parser<'a> {
    tokens: Vec<Token<'a>>,
    pos: usize,
    depth: usize,
    locations: Vec<(usize, usize)>,
}
impl Parser<'_> {
    #[inline]
    fn at(&self, value: &str) -> bool {
        let t = &self.tokens[self.pos];
        !t.string && t.value.as_ref() == value
    }
    #[inline]
    fn eat(&mut self, value: &str) -> bool {
        if self.at(value) {
            self.pos += 1;
            true
        } else {
            false
        }
    }
    fn expect(&mut self, value: &str) -> Result<()> {
        if !self.eat(value) {
            let t = &self.tokens[self.pos];
            bail!("{}:{}: expected {value}, got {}", t.line, t.col, t.value);
        }
        Ok(())
    }
    fn ident(&mut self) -> Result<String> {
        let t = &self.tokens[self.pos];
        let v = t.value.as_ref();
        ensure!(
            !t.string
                && v.as_bytes()
                    .first()
                    .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
                && !matches!(
                    v,
                    "if" | "then"
                        | "else"
                        | "elseif"
                        | "end"
                        | "while"
                        | "do"
                        | "return"
                        | "function"
                        | "local"
                        | "true"
                        | "false"
                        | "nil"
                        | "and"
                        | "or"
                        | "not"
                ),
            "{}:{}: expected identifier",
            t.line,
            t.col
        );
        let value = v.to_owned();
        self.pos += 1;
        Ok(value)
    }
    fn block(&mut self) -> Result<Vec<Stmt>> {
        self.depth += 1;
        ensure!(self.depth <= 64, "block nesting exceeds 64");
        let mut statements = vec![];
        while !matches!(
            (
                !self.tokens[self.pos].string,
                self.tokens[self.pos].value.as_ref()
            ),
            (true, "end" | "else" | "elseif" | "<eof>")
        ) {
            statements.push(self.statement()?);
            self.eat(";");
        }
        self.depth -= 1;
        Ok(statements)
    }
    fn statement(&mut self) -> Result<Stmt> {
        let token = &self.tokens[self.pos];
        self.locations.push((token.line, token.col));
        if self.eat("local") {
            let name = self.ident()?;
            self.expect("=")?;
            return Ok(Stmt::Local(name, self.expr(0)?));
        }
        if self.eat("return") {
            let empty = matches!(
                (
                    !self.tokens[self.pos].string,
                    self.tokens[self.pos].value.as_ref()
                ),
                (true, "end" | "else" | "elseif" | ";" | "<eof>")
            );
            return Ok(Stmt::Return(if empty { None } else { Some(self.expr(0)?) }));
        }
        if self.eat("if") {
            let mut branches = vec![];
            loop {
                let expr = self.expr(0)?;
                self.expect("then")?;
                let body = self.block()?;
                branches.push((expr, body));
                ensure!(branches.len() <= 64, "if has more than 64 branches");
                if !self.eat("elseif") {
                    break;
                }
            }
            let other = if self.eat("else") {
                self.block()?
            } else {
                vec![]
            };
            self.expect("end")?;
            return Ok(Stmt::If(branches, other));
        }
        if self.eat("while") {
            let e = self.expr(0)?;
            self.expect("do")?;
            let b = self.block()?;
            self.expect("end")?;
            return Ok(Stmt::While(e, b));
        }
        let e = self.expr(0)?;
        if self.eat("=") {
            if let Expr::Var(name) = e {
                return Ok(Stmt::Assign(name, self.expr(0)?));
            }
            bail!("assignment target must be a local variable");
        }
        ensure!(
            matches!(e, Expr::Call(..)),
            "only calls may be used as expression statements"
        );
        Ok(Stmt::Call(e))
    }
    fn expr(&mut self, min: u8) -> Result<Expr> {
        Ok(self.expr_with_depth(min)?.0)
    }
    fn expr_with_depth(&mut self, min: u8) -> Result<(Expr, usize)> {
        self.depth += 1;
        ensure!(self.depth <= 128, "expression nesting exceeds 128");
        let (mut left, mut left_depth) = if self.eat("not") {
            let (e, d) = self.expr_with_depth(7)?;
            (Expr::Unary("not".into(), Box::new(e)), d + 1)
        } else if self.eat("-") {
            let (e, d) = self.expr_with_depth(7)?;
            (Expr::Unary("-".into(), Box::new(e)), d + 1)
        } else if self.eat("(") {
            let pair = self.expr_with_depth(0)?;
            self.expect(")")?;
            pair
        } else if self.tokens[self.pos].string {
            let s = self.tokens[self.pos].value.as_ref().to_owned();
            self.pos += 1;
            (Expr::Str(s), 1)
        } else if self.tokens[self.pos]
            .value
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_digit)
            && let Ok(n) = self.tokens[self.pos].value.parse::<i64>()
        {
            self.pos += 1;
            (Expr::Int(n), 1)
        } else if self.eat("true") {
            (Expr::Bool(true), 1)
        } else if self.eat("false") {
            (Expr::Bool(false), 1)
        } else if self.eat("nil") {
            (Expr::Nil, 1)
        } else {
            let mut name = self.ident()?;
            if self.eat(".") {
                name.push('.');
                name.push_str(&self.ident()?);
            }
            if self.eat("(") {
                let mut args = vec![];
                let mut max_arg_depth = 0usize;
                if !self.at(")") {
                    loop {
                        let (arg, d) = self.expr_with_depth(0)?;
                        max_arg_depth = max_arg_depth.max(d);
                        args.push(arg);
                        if !self.eat(",") {
                            break;
                        }
                    }
                }
                self.expect(")")?;
                (Expr::Call(name, args), 1 + max_arg_depth)
            } else {
                (Expr::Var(name), 1)
            }
        };
        self.check_depth(left_depth)?;
        loop {
            let tok = &self.tokens[self.pos];
            let precedence = if tok.string {
                0
            } else {
                match tok.value.as_ref() {
                    "or" => 1,
                    "and" => 2,
                    "==" | "~=" | "<" | ">" | "<=" | ">=" => 3,
                    ".." => 4,
                    "+" | "-" => 5,
                    "*" | "/" | "%" => 6,
                    _ => 0,
                }
            };
            if precedence == 0 || precedence < min {
                break;
            }
            let op = tok.value.as_ref().to_owned();
            self.pos += 1;
            let (right, right_depth) = self.expr_with_depth(precedence + 1)?;
            left = Expr::Binary(op, Box::new(left), Box::new(right));
            left_depth = 1 + left_depth.max(right_depth);
            // Flat operator chains grow the AST without increasing Pratt parser recursion.
            self.check_depth(left_depth)?;
        }
        self.depth -= 1;
        Ok((left, left_depth))
    }
    fn check_depth(&self, depth: usize) -> Result<()> {
        let token = &self.tokens[self.pos];
        ensure!(
            depth <= 128,
            "{}:{}: expression tree depth exceeds 128",
            token.line,
            token.col
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_alloc_lexer_handles_escapes_comments_operators_and_errors() {
        let src = "-- header comment\nfunction on_request()\n  local a = \"hello\\nworld\"\n  local b = 'plain'\n  if a ~= b and (1 <= 2) and (3 >= 3) then\n    return route.proxy(\"b\" .. \"1\") -- trailing comment\n  end\n  return route.pass()\nend";
        let fns = parse(src).unwrap();
        assert_eq!(fns.len(), 1);
        assert_eq!(fns[0].name, "on_request");

        // Unterminated string, multiline string, and invalid escape must still report errors.
        assert!(parse("function on_request() local x = \"abc\ndef\" end").is_err());
        assert!(parse("function on_request() local x = \"abc\\q\" end").is_err());
        assert!(parse("function on_request() local x = \"abc").is_err());
        assert!(parse("function on_request() local x = @ end").is_err());
    }
}

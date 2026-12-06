use anyhow::{Context, Result, ensure};
use regex::{Regex, RegexBuilder};
use serde::Serialize;
use std::{
    collections::HashMap,
    hash::{Hash, Hasher},
    sync::{Arc, Mutex, OnceLock},
};

/// Maximum length of a single regular expression pattern across NGINX, Gateway and RGL.
pub const MAX_PATTERN_LEN: usize = 512;
/// Linear-time NFA compilation limit (256 KiB).
pub const REGEX_SIZE_LIMIT: usize = 256 * 1024;
/// Linear-time DFA cache limit (512 KiB).
pub const REGEX_DFA_SIZE_LIMIT: usize = 512 * 1024;
/// Maximum size of a runtime regex cache (for RGL host functions).
const RUNTIME_CACHE_CAPACITY: usize = 256;
/// Maximum rewritten output length.
pub const MAX_REWRITE_OUTPUT: usize = 8192;

/// A compiled, linear-time, ReDoS-safe regular expression with deterministic equality and hashing.
#[derive(Clone, Debug)]
pub struct BoundedRegex {
    pattern: String,
    case_insensitive: bool,
    compiled: Arc<Regex>,
}

impl BoundedRegex {
    pub fn compile(pattern: &str, case_insensitive: bool) -> Result<Self> {
        let compiled = compile_raw(pattern, case_insensitive)?;
        Ok(Self {
            pattern: pattern.to_owned(),
            case_insensitive,
            compiled: Arc::new(compiled),
        })
    }

    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    pub fn case_insensitive(&self) -> bool {
        self.case_insensitive
    }

    pub fn is_match(&self, text: &str) -> bool {
        self.compiled.is_match(text)
    }

    /// Apply regex substitution supporting `$1..$9`, `${1}..${9}`, `$0`, and `$$`.
    /// Returns `None` if the pattern does not match `text`.
    pub fn replace_first(&self, text: &str, replacement: &str) -> Result<Option<String>> {
        let Some(captures) = self.compiled.captures(text) else {
            return Ok(None);
        };
        let mut out = String::with_capacity(replacement.len().min(MAX_REWRITE_OUTPUT));
        let bytes = replacement.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'$' && i + 1 < bytes.len() {
                let next = bytes[i + 1];
                if next == b'$' {
                    out.push('$');
                    i += 2;
                    continue;
                }
                if next.is_ascii_digit() {
                    let idx = usize::from(next - b'0');
                    if let Some(m) = captures.get(idx) {
                        ensure!(
                            out.len() + m.as_str().len() <= MAX_REWRITE_OUTPUT,
                            "rewrite output exceeds 8 KiB"
                        );
                        out.push_str(m.as_str());
                    }
                    i += 2;
                    continue;
                }
                if next == b'{'
                    && let Some(end) = replacement[i + 2..].find('}')
                {
                    let inner = &replacement[i + 2..i + 2 + end];
                    if let Ok(idx) = inner.parse::<usize>()
                        && idx <= 9
                    {
                        if let Some(m) = captures.get(idx) {
                            ensure!(
                                out.len() + m.as_str().len() <= MAX_REWRITE_OUTPUT,
                                "rewrite output exceeds 8 KiB"
                            );
                            out.push_str(m.as_str());
                        }
                        i += 3 + end;
                        continue;
                    }
                }
            }
            let ch = replacement[i..].chars().next().unwrap();
            ensure!(
                out.len() + ch.len_utf8() <= MAX_REWRITE_OUTPUT,
                "rewrite output exceeds 8 KiB"
            );
            out.push(ch);
            i += ch.len_utf8();
        }
        Ok(Some(out))
    }

    /// Replace all non-overlapping matches inside `text` with `replacement` (for RGL `str.regex_replace`).
    pub fn replace_all(&self, text: &str, replacement: &str, max_output: usize) -> Result<String> {
        let mut out = String::new();
        let mut last = 0;
        for caps in self.compiled.captures_iter(text) {
            let m = caps.get(0).unwrap();
            let prefix = &text[last..m.start()];
            ensure!(
                out.len() + prefix.len() <= max_output,
                "regex replacement exceeds size limit"
            );
            out.push_str(prefix);
            let bytes = replacement.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'$' && i + 1 < bytes.len() {
                    let next = bytes[i + 1];
                    if next == b'$' {
                        ensure!(
                            out.len() < max_output,
                            "regex replacement exceeds size limit"
                        );
                        out.push('$');
                        i += 2;
                        continue;
                    }
                    if next.is_ascii_digit() {
                        let idx = usize::from(next - b'0');
                        if let Some(g) = caps.get(idx) {
                            ensure!(
                                out.len() + g.as_str().len() <= max_output,
                                "regex replacement exceeds size limit"
                            );
                            out.push_str(g.as_str());
                        }
                        i += 2;
                        continue;
                    }
                }
                let ch = replacement[i..].chars().next().unwrap();
                ensure!(
                    out.len() + ch.len_utf8() <= max_output,
                    "regex replacement exceeds size limit"
                );
                out.push(ch);
                i += ch.len_utf8();
            }
            last = m.end();
        }
        let tail = &text[last..];
        ensure!(
            out.len() + tail.len() <= max_output,
            "regex replacement exceeds size limit"
        );
        out.push_str(tail);
        Ok(out)
    }
}

impl PartialEq for BoundedRegex {
    fn eq(&self, other: &Self) -> bool {
        self.pattern == other.pattern && self.case_insensitive == other.case_insensitive
    }
}

impl Eq for BoundedRegex {}

impl Hash for BoundedRegex {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.pattern.hash(state);
        self.case_insensitive.hash(state);
    }
}

impl Serialize for BoundedRegex {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        if self.case_insensitive {
            serializer.serialize_str(&format!("(?i){}", self.pattern))
        } else {
            serializer.serialize_str(&self.pattern)
        }
    }
}

pub fn compile_raw(pattern: &str, case_insensitive: bool) -> Result<Regex> {
    ensure!(
        !pattern.is_empty() && pattern.len() <= MAX_PATTERN_LEN,
        "regular expression must be 1..={MAX_PATTERN_LEN} bytes"
    );
    ensure!(
        !pattern.contains('\0'),
        "regular expression cannot contain NUL"
    );
    RegexBuilder::new(pattern)
        .case_insensitive(case_insensitive)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
        .build()
        .with_context(|| format!("invalid regular expression {pattern:?}"))
}

/// Cached compilation for RGL runtime regex functions. Bounded to prevent unbounded memory use.
pub fn cached(pattern: &str, case_insensitive: bool) -> Result<BoundedRegex> {
    static CACHE: OnceLock<Mutex<HashMap<(String, bool), BoundedRegex>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let key = (pattern.to_owned(), case_insensitive);
    if let Some(existing) = cache.lock().unwrap_or_else(|e| e.into_inner()).get(&key) {
        return Ok(existing.clone());
    }
    let compiled = BoundedRegex::compile(pattern, case_insensitive)?;
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= RUNTIME_CACHE_CAPACITY {
        guard.clear();
    }
    guard.insert(key, compiled.clone());
    Ok(compiled)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_regex_captures_and_rejects_oversized_patterns() {
        let re = BoundedRegex::compile(r"^/api/v([0-9]+)/(.*)$", false).unwrap();
        assert!(re.is_match("/api/v2/orders/42"));
        assert!(!re.is_match("/web/v2/orders"));
        assert_eq!(
            re.replace_first("/api/v2/orders/42", "/internal/$2?ver=$1")
                .unwrap()
                .as_deref(),
            Some("/internal/orders/42?ver=2")
        );
        assert_eq!(re.replace_first("/other", "/x").unwrap(), None);

        let ci = BoundedRegex::compile(r"\.(png|jpg)$", true).unwrap();
        assert!(ci.is_match("/assets/LOGO.PNG"));

        assert!(BoundedRegex::compile("", false).is_err());
        assert!(BoundedRegex::compile(&"a".repeat(MAX_PATTERN_LEN + 1), false).is_err());
        // Huge repetition fails the finite-automaton size limit cleanly instead of OOM/ReDoS.
        assert!(BoundedRegex::compile("a{1000000}", false).is_err());
    }
}

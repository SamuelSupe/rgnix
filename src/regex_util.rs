use anyhow::{Context, Result, ensure};
use regex::{Captures, Regex, RegexBuilder, RegexSet, RegexSetBuilder};
use serde::Serialize;
use std::{
    collections::{HashMap, VecDeque},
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
        append_captures(
            &mut out,
            &captures,
            replacement,
            MAX_REWRITE_OUTPUT,
            "rewrite output exceeds 8 KiB",
            CaptureEncoding::Raw,
        )?;
        Ok(Some(out))
    }

    /// Apply substitution for an external `http(s)://` redirect without a literal `?`
    /// in the template, percent-encoding `?`, `#`, `%`, whitespace, and controls inside
    /// regex captures so decoded path characters cannot inject query/fragment delimiters.
    pub fn replace_first_external(&self, text: &str, replacement: &str) -> Result<Option<String>> {
        let Some(captures) = self.compiled.captures(text) else {
            return Ok(None);
        };
        let mut out = String::with_capacity(replacement.len().min(MAX_REWRITE_OUTPUT));
        append_captures(
            &mut out,
            &captures,
            replacement,
            MAX_REWRITE_OUTPUT,
            "rewrite output exceeds 8 KiB",
            CaptureEncoding::ExternalPath,
        )?;
        Ok(Some(out))
    }

    /// Apply split path + query substitution for external `http(s)://` redirects,
    /// percent-encoding captures in both the path prefix and query portions.
    pub fn replace_first_external_split(
        &self,
        text: &str,
        prefix_repl: &str,
        query_repl: &str,
    ) -> Result<Option<(String, String)>> {
        let Some(captures) = self.compiled.captures(text) else {
            return Ok(None);
        };
        let mut prefix_out = String::with_capacity(prefix_repl.len().min(MAX_REWRITE_OUTPUT));
        append_captures(
            &mut prefix_out,
            &captures,
            prefix_repl,
            MAX_REWRITE_OUTPUT,
            "rewrite output exceeds 8 KiB",
            CaptureEncoding::ExternalPath,
        )?;
        let mut query_out = String::with_capacity(query_repl.len().min(MAX_REWRITE_OUTPUT));
        append_captures(
            &mut query_out,
            &captures,
            query_repl,
            MAX_REWRITE_OUTPUT,
            "rewrite output exceeds 8 KiB",
            CaptureEncoding::Query,
        )?;
        Ok(Some((prefix_out, query_out)))
    }

    /// Apply split path + query substitution in a single regex match (`CE-14`),
    /// percent-encoding regex captures substituted into the query string.
    pub fn replace_first_split(
        &self,
        text: &str,
        path_repl: &str,
        query_repl: &str,
    ) -> Result<Option<(String, String)>> {
        let Some(captures) = self.compiled.captures(text) else {
            return Ok(None);
        };
        let mut path_out = String::with_capacity(path_repl.len().min(MAX_REWRITE_OUTPUT));
        append_captures(
            &mut path_out,
            &captures,
            path_repl,
            MAX_REWRITE_OUTPUT,
            "rewrite output exceeds 8 KiB",
            CaptureEncoding::Raw,
        )?;
        let mut query_out = String::with_capacity(query_repl.len().min(MAX_REWRITE_OUTPUT));
        append_captures(
            &mut query_out,
            &captures,
            query_repl,
            MAX_REWRITE_OUTPUT,
            "rewrite output exceeds 8 KiB",
            CaptureEncoding::Query,
        )?;
        Ok(Some((path_out, query_out)))
    }

    /// Replace all non-overlapping matches inside `text` with `replacement` (for RGL `str.regex_replace`).
    pub fn replace_all(&self, text: &str, replacement: &str, max_output: usize) -> Result<String> {
        let mut out = String::with_capacity(text.len().min(max_output));
        let mut last = 0;
        for caps in self.compiled.captures_iter(text) {
            let m = caps.get(0).unwrap();
            let prefix = &text[last..m.start()];
            ensure!(
                out.len() + prefix.len() <= max_output,
                "regex replacement exceeds size limit"
            );
            out.push_str(prefix);
            append_captures(
                &mut out,
                &caps,
                replacement,
                max_output,
                "regex replacement exceeds size limit",
                CaptureEncoding::Raw,
            )?;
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

#[derive(Clone, Copy)]
enum CaptureEncoding {
    Raw,
    Query,
    ExternalPath,
}

const QUERY_CAPTURE_ENCODE_SET: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

const EXTERNAL_PATH_CAPTURE_ENCODE_SET: &percent_encoding::AsciiSet = &percent_encoding::CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'?')
    .add(b'<')
    .add(b'>')
    .add(b'`')
    .add(b'{')
    .add(b'}')
    .add(b'@')
    .add(b'\\');

fn append_capture_value(
    out: &mut String,
    value: &str,
    max_output: usize,
    err_msg: &'static str,
    encoding: CaptureEncoding,
) -> Result<()> {
    match encoding {
        CaptureEncoding::Query => {
            let encoded: std::borrow::Cow<'_, str> =
                percent_encoding::utf8_percent_encode(value, QUERY_CAPTURE_ENCODE_SET).into();
            ensure!(out.len() + encoded.len() <= max_output, "{err_msg}");
            out.push_str(&encoded);
        }
        CaptureEncoding::ExternalPath => {
            ensure!(
                !value.contains(['\r', '\n', '\0']),
                "rewrite redirect contains invalid control characters"
            );
            let encoded: std::borrow::Cow<'_, str> =
                percent_encoding::utf8_percent_encode(value, EXTERNAL_PATH_CAPTURE_ENCODE_SET)
                    .into();
            ensure!(out.len() + encoded.len() <= max_output, "{err_msg}");
            out.push_str(&encoded);
        }
        CaptureEncoding::Raw => {
            ensure!(out.len() + value.len() <= max_output, "{err_msg}");
            out.push_str(value);
        }
    }
    Ok(())
}

fn append_captures(
    out: &mut String,
    captures: &Captures<'_>,
    replacement: &str,
    max_output: usize,
    err_msg: &'static str,
    encoding: CaptureEncoding,
) -> Result<()> {
    if !replacement.as_bytes().contains(&b'$') {
        ensure!(out.len() + replacement.len() <= max_output, "{err_msg}");
        out.push_str(replacement);
        return Ok(());
    }
    let bytes = replacement.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            if i + 1 < bytes.len() {
                let next = bytes[i + 1];
                if next == b'$' {
                    ensure!(out.len() < max_output, "{err_msg}");
                    out.push('$');
                    i += 2;
                    continue;
                }
                if next.is_ascii_digit() {
                    let idx = usize::from(next - b'0');
                    if let Some(m) = captures.get(idx) {
                        append_capture_value(out, m.as_str(), max_output, err_msg, encoding)?;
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
                            append_capture_value(out, m.as_str(), max_output, err_msg, encoding)?;
                        }
                        i += 3 + end;
                        continue;
                    }
                }
            }
            ensure!(out.len() < max_output, "{err_msg}");
            out.push('$');
            i += 1;
            continue;
        }
        let next_dollar = bytes[i..]
            .iter()
            .position(|&b| b == b'$')
            .map_or(bytes.len(), |pos| i + pos);
        let lit = &replacement[i..next_dollar];
        ensure!(out.len() + lit.len() <= max_output, "{err_msg}");
        out.push_str(lit);
        i = next_dollar;
    }
    Ok(())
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

/// Compile a bounded multi-pattern `RegexSet` so multi-regex routes scan paths in a single DFA pass.
pub fn compile_set<'a>(items: impl IntoIterator<Item = &'a BoundedRegex>) -> Option<RegexSet> {
    let patterns: Vec<String> = items
        .into_iter()
        .map(|re| {
            if re.case_insensitive {
                format!("(?i:{})", re.pattern)
            } else {
                re.pattern.clone()
            }
        })
        .collect();
    if patterns.len() < 2 {
        return None;
    }
    RegexSetBuilder::new(patterns)
        .size_limit(REGEX_SIZE_LIMIT * 4)
        .dfa_size_limit(REGEX_DFA_SIZE_LIMIT * 4)
        .build()
        .ok()
}

#[derive(Default)]
struct RuntimeCache {
    exact: HashMap<Arc<str>, Arc<BoundedRegex>>,
    nocase: HashMap<Arc<str>, Arc<BoundedRegex>>,
    order: VecDeque<(Arc<str>, bool)>,
}

impl RuntimeCache {
    fn get(&self, pattern: &str, case_insensitive: bool) -> Option<Arc<BoundedRegex>> {
        let map = if case_insensitive {
            &self.nocase
        } else {
            &self.exact
        };
        map.get(pattern).cloned()
    }

    fn insert(&mut self, pattern: &str, case_insensitive: bool, compiled: Arc<BoundedRegex>) {
        let map = if case_insensitive {
            &mut self.nocase
        } else {
            &mut self.exact
        };
        if map.contains_key(pattern) {
            return;
        }
        while self.exact.len() + self.nocase.len() >= RUNTIME_CACHE_CAPACITY {
            let Some((old_pat, old_ci)) = self.order.pop_front() else {
                break;
            };
            if old_ci {
                self.nocase.remove(old_pat.as_ref());
            } else {
                self.exact.remove(old_pat.as_ref());
            }
        }
        let key: Arc<str> = Arc::from(pattern);
        if case_insensitive {
            self.nocase.insert(key.clone(), compiled);
        } else {
            self.exact.insert(key.clone(), compiled);
        }
        self.order.push_back((key, case_insensitive));
    }
}

/// Lock-free thread-local L1 + shared L2 cached `Arc<BoundedRegex>` lookup for Wasm v2 & RGL.
/// Returns `(compiled_regex, compiled_fresh)` where `compiled_fresh` indicates a new L2 compile.
pub fn cached_arc_with_status(
    pattern: &str,
    case_insensitive: bool,
) -> Result<(Arc<BoundedRegex>, bool)> {
    const TLS_CACHE_CAP: usize = 16;
    struct TlsLru {
        map: HashMap<(String, bool), Arc<BoundedRegex>>,
        order: VecDeque<(String, bool)>,
    }
    thread_local! {
        static TLS_CACHE: std::cell::RefCell<TlsLru> = std::cell::RefCell::new(TlsLru {
            map: HashMap::new(),
            order: VecDeque::new(),
        });
    }
    if let Some(hit) = TLS_CACHE.with(|cell| {
        let lru = cell.borrow();
        lru.map
            .iter()
            .find(|((p, ci), _)| *ci == case_insensitive && p.as_str() == pattern)
            .map(|(_, re)| Arc::clone(re))
    }) {
        return Ok((hit, false));
    }
    static CACHE: OnceLock<Mutex<RuntimeCache>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(RuntimeCache::default()));
    let (compiled, fresh) = if let Some(existing) = cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(pattern, case_insensitive)
    {
        (existing, false)
    } else {
        let re = Arc::new(BoundedRegex::compile(pattern, case_insensitive)?);
        cache.lock().unwrap_or_else(|e| e.into_inner()).insert(
            pattern,
            case_insensitive,
            Arc::clone(&re),
        );
        (re, true)
    };
    TLS_CACHE.with(|cell| {
        let mut lru = cell.borrow_mut();
        let key = (pattern.to_owned(), case_insensitive);
        if !lru.map.contains_key(&key) {
            while lru.map.len() >= TLS_CACHE_CAP {
                if let Some(oldest) = lru.order.pop_front() {
                    lru.map.remove(&oldest);
                } else {
                    lru.map.clear();
                    break;
                }
            }
            lru.order.push_back(key.clone());
        }
        lru.map.insert(key, Arc::clone(&compiled));
    });
    Ok((compiled, fresh))
}

pub fn cached_arc(pattern: &str, case_insensitive: bool) -> Result<Arc<BoundedRegex>> {
    Ok(cached_arc_with_status(pattern, case_insensitive)?.0)
}

/// Cached compilation for RGL runtime regex functions. Bounded FIFO cache with zero-allocation hits.
pub fn cached(pattern: &str, case_insensitive: bool) -> Result<BoundedRegex> {
    Ok((*cached_arc(pattern, case_insensitive)?).clone())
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
        assert_eq!(
            re.replace_all("/api/v2/orders/42", "/internal/${1}_$2$$", 256)
                .unwrap(),
            "/internal/2_orders/42$"
        );
        assert_eq!(re.replace_first("/other", "/x").unwrap(), None);

        let ci = BoundedRegex::compile(r"\.(png|jpg)$", true).unwrap();
        assert!(ci.is_match("/assets/LOGO.PNG"));

        let cached_a = cached("^/cached/([0-9]+)$", false).unwrap();
        let cached_b = cached("^/cached/([0-9]+)$", false).unwrap();
        assert_eq!(cached_a, cached_b);

        assert!(BoundedRegex::compile("", false).is_err());
        assert!(BoundedRegex::compile(&"a".repeat(MAX_PATTERN_LEN + 1), false).is_err());
        // Huge repetition fails the finite-automaton size limit cleanly instead of OOM/ReDoS.
        assert!(BoundedRegex::compile("a{1000000}", false).is_err());
    }
}

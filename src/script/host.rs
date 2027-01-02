//! Host state, rgnix_v1 host-call dispatcher, zero-alloc header overlays, and URI/header validators.

#[cfg(feature = "wasm-jit")]
use super::{
    Decision, HOST_LIMIT, PluginAbi, PluginConfig, ReplySpec, RequestData, RequestOutcome,
    cohort_bucket_u32, fast, json,
};
use super::{FORBIDDEN_TRANSPORT_HEADERS, HeaderOp, RequestHeaders, headers};
#[cfg(feature = "wasm-jit")]
use anyhow::{Context, bail};
use anyhow::{Result, ensure};
#[cfg(feature = "wasm-jit")]
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
#[cfg(feature = "wasm-jit")]
use std::sync::Arc;
#[cfg(feature = "wasm-jit")]
use wasmtime::{Caller, StoreLimits, StoreLimitsBuilder};

#[cfg(feature = "wasm-jit")]
pub struct Host {
    pub(crate) constants: Arc<str>,
    pub(crate) plugin_config: Option<Arc<PluginConfig>>,
    pub(crate) request: Arc<RequestData>,
    pub(crate) guest_memory: Option<wasmtime::Memory>,
    pub(crate) outcome: RequestOutcome,
    pub(crate) decision_set: bool,
    pub(crate) reply_in_progress: Option<ReplySpec>,
    pub(crate) response: bool,
    pub(crate) status: u16,
    pub(crate) response_headers: BTreeMap<String, String>,
    pub(crate) response_header_map: Option<http::HeaderMap>,
    pub(crate) response_edits: Vec<HeaderOp>,
    pub(crate) phase_ctx: Option<Box<[u8]>>,
    pub(crate) logs: Vec<(u8, String)>,
    pub(crate) dropped_logs: u64,
    pub(crate) strings: Vec<String>,
    pub(crate) allocated: usize,
    pub(crate) limits: StoreLimits,
}

#[inline]
fn overlay_tail<'a>(ops: &'a [HeaderOp], name: &str) -> (bool, Option<&'a str>, &'a [HeaderOp]) {
    for (idx, op) in ops.iter().enumerate().rev() {
        match op {
            HeaderOp::Set(k, v) if k.eq_ignore_ascii_case(name) => {
                return (false, Some(v.as_str()), &ops[idx + 1..]);
            }
            HeaderOp::Remove(k) if k.eq_ignore_ascii_case(name) => {
                return (false, None, &ops[idx + 1..]);
            }
            _ => {}
        }
    }
    (true, None, ops)
}

#[inline]
fn overlay_count(base_count: usize, ops: &[HeaderOp], name: &str) -> usize {
    let (use_base, set_val, tail) = overlay_tail(ops, name);
    let appends = tail
        .iter()
        .filter(|op| matches!(op, HeaderOp::Append(k, _) if k.eq_ignore_ascii_case(name)))
        .count();
    usize::from(use_base) * base_count + usize::from(set_val.is_some()) + appends
}

#[inline]
fn overlay_nth_as<'a, T>(
    base_count: usize,
    base_nth: impl FnOnce(usize) -> Option<T>,
    ops: &'a [HeaderOp],
    name: &str,
    idx: usize,
    map_str: impl FnOnce(&'a str) -> T + Copy,
) -> Option<T> {
    let (use_base, set_val, tail) = overlay_tail(ops, name);
    let head_len = if use_base {
        if idx < base_count {
            return base_nth(idx);
        }
        base_count
    } else if let Some(val) = set_val {
        if idx == 0 {
            return Some(map_str(val));
        }
        1
    } else {
        0
    };
    let tail_idx = idx - head_len;
    tail.iter()
        .filter_map(|op| match op {
            HeaderOp::Append(k, v) if k.eq_ignore_ascii_case(name) => Some(map_str(v.as_str())),
            _ => None,
        })
        .nth(tail_idx)
}

#[inline]
pub(crate) fn effective_header_count(base: &RequestHeaders, ops: &[HeaderOp], name: &str) -> usize {
    let base_count = if overlay_tail(ops, name).0 {
        base.count_raw_all(name)
    } else {
        0
    };
    overlay_count(base_count, ops, name)
}

#[inline]
pub(crate) fn effective_header_nth_bytes<'a>(
    base: &'a RequestHeaders,
    ops: &'a [HeaderOp],
    name: &str,
    idx: usize,
) -> Option<&'a [u8]> {
    let base_count = if overlay_tail(ops, name).0 {
        base.count_raw_all(name)
    } else {
        0
    };
    overlay_nth_as(
        base_count,
        |i| base.nth_raw_bytes(name, i),
        ops,
        name,
        idx,
        str::as_bytes,
    )
}

#[inline]
#[allow(dead_code)]
pub(crate) fn effective_header_nth<'a>(
    base: &'a RequestHeaders,
    ops: &'a [HeaderOp],
    name: &str,
    idx: usize,
) -> Option<&'a str> {
    let base_count = if overlay_tail(ops, name).0 {
        base.count_all(name)
    } else {
        0
    };
    overlay_nth_as(base_count, |i| base.nth_all(name, i), ops, name, idx, |s| s)
}

#[inline]
pub(crate) fn effective_header_byte_len(
    base: &RequestHeaders,
    ops: &[HeaderOp],
    name: &str,
) -> usize {
    let (use_base, set_val, tail) = overlay_tail(ops, name);
    let base_len: usize = if use_base {
        base.iter_all(name).map(str::len).sum()
    } else {
        0
    };
    let set_len = set_val.map_or(0, str::len);
    let tail_len: usize = tail
        .iter()
        .filter_map(|op| match op {
            HeaderOp::Append(k, v) if k.eq_ignore_ascii_case(name) => Some(v.len()),
            _ => None,
        })
        .sum();
    base_len + set_len + tail_len
}

#[inline]
pub(crate) fn effective_cookie_find<'a>(
    base: &'a RequestHeaders,
    ops: &'a [HeaderOp],
    cookie_name: &str,
) -> Option<&'a str> {
    let (use_base, set_val, tail) = overlay_tail(ops, "cookie");
    if use_base {
        if let Some(v) = base.cookie(cookie_name) {
            return Some(v);
        }
    } else if let Some(v) = set_val.and_then(|h| headers::find_cookie_in_header(h, cookie_name)) {
        return Some(v);
    }
    tail.iter().find_map(|op| match op {
        HeaderOp::Append(k, v) if k.eq_ignore_ascii_case("cookie") => {
            headers::find_cookie_in_header(v, cookie_name)
        }
        _ => None,
    })
}

#[inline]
pub(crate) fn effective_resp_header_count(
    map: Option<&http::HeaderMap>,
    legacy: &BTreeMap<String, String>,
    ops: &[HeaderOp],
    name: &str,
) -> usize {
    let base_count = if overlay_tail(ops, name).0 {
        match map {
            Some(m) => m.get_all(name).iter().count(),
            None => usize::from(legacy.contains_key(name)),
        }
    } else {
        0
    };
    overlay_count(base_count, ops, name)
}

#[inline]
pub(crate) fn effective_resp_header_nth_bytes<'a>(
    map: Option<&'a http::HeaderMap>,
    legacy: &'a BTreeMap<String, String>,
    ops: &'a [HeaderOp],
    name: &str,
    idx: usize,
) -> Option<&'a [u8]> {
    let base_count = if overlay_tail(ops, name).0 {
        match map {
            Some(m) => m.get_all(name).iter().count(),
            None => usize::from(legacy.contains_key(name)),
        }
    } else {
        0
    };
    overlay_nth_as(
        base_count,
        |i| match map {
            Some(m) => m
                .get_all(name)
                .iter()
                .nth(i)
                .map(http::HeaderValue::as_bytes),
            None => (i == 0)
                .then(|| legacy.get(name).map(String::as_bytes))
                .flatten(),
        },
        ops,
        name,
        idx,
        str::as_bytes,
    )
}

#[inline]
#[allow(dead_code)]
pub(crate) fn effective_resp_header_nth<'a>(
    map: Option<&'a http::HeaderMap>,
    legacy: &'a BTreeMap<String, String>,
    ops: &'a [HeaderOp],
    name: &str,
    idx: usize,
) -> Option<&'a str> {
    let base_count = if overlay_tail(ops, name).0 {
        match map {
            Some(m) => m
                .get_all(name)
                .iter()
                .filter(|v| v.to_str().is_ok())
                .count(),
            None => usize::from(legacy.contains_key(name)),
        }
    } else {
        0
    };
    overlay_nth_as(
        base_count,
        |i| match map {
            Some(m) => m
                .get_all(name)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .nth(i),
            None => (i == 0)
                .then(|| legacy.get(name).map(String::as_str))
                .flatten(),
        },
        ops,
        name,
        idx,
        |s| s,
    )
}

#[inline]
pub(crate) fn effective_resp_header_last<'a>(
    map: Option<&'a http::HeaderMap>,
    legacy: &'a BTreeMap<String, String>,
    ops: &'a [HeaderOp],
    name: &str,
) -> Option<&'a str> {
    for op in ops.iter().rev() {
        match op {
            HeaderOp::Set(k, v) | HeaderOp::Append(k, v) if k.eq_ignore_ascii_case(name) => {
                return Some(v.as_str());
            }
            HeaderOp::Remove(k) if k.eq_ignore_ascii_case(name) => return None,
            _ => {}
        }
    }
    match map {
        Some(m) => m
            .get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .next_back(),
        None => legacy.get(name).map(String::as_str),
    }
}

#[cfg(test)]
fn apply_header_ops_vec(mut vals: Vec<String>, ops: &[HeaderOp], name: &str) -> Vec<String> {
    for op in ops {
        match op {
            HeaderOp::Set(k, v) if k.eq_ignore_ascii_case(name) => {
                vals.clear();
                vals.push(v.clone());
            }
            HeaderOp::Append(k, v) if k.eq_ignore_ascii_case(name) => vals.push(v.clone()),
            HeaderOp::Remove(k) if k.eq_ignore_ascii_case(name) => vals.clear(),
            _ => {}
        }
    }
    vals
}

#[cfg(test)]
pub(crate) fn effective_header_values(
    base: &RequestHeaders,
    ops: &[HeaderOp],
    name: &str,
) -> Vec<String> {
    apply_header_ops_vec(
        base.get_all(name).into_iter().map(str::to_owned).collect(),
        ops,
        name,
    )
}

#[cfg(test)]
pub(crate) fn effective_resp_header_values(
    map: Option<&http::HeaderMap>,
    legacy: &BTreeMap<String, String>,
    ops: &[HeaderOp],
    name: &str,
) -> Vec<String> {
    let vals = match map {
        Some(map) => map
            .get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_owned))
            .collect(),
        None => legacy.get(name).cloned().into_iter().collect(),
    };
    apply_header_ops_vec(vals, ops, name)
}

pub(crate) fn validate_and_normalize_path(value: &str) -> Result<String> {
    let max_uri = crate::proxy::max_uri_bytes();
    ensure!(
        value.len() <= max_uri
            && !value.contains(['\r', '\n', '#', '\0'])
            && value.starts_with('/')
            && !value.contains('?'),
        "set_path requires an absolute path without query"
    );
    crate::proxy::normalized_decoded_path(value)
}

pub(crate) fn validate_rewrite_uri(value: &str, is_path: bool) -> Result<()> {
    if is_path {
        validate_and_normalize_path(value)?;
        return Ok(());
    }
    let max_uri = crate::proxy::max_uri_bytes();
    ensure!(
        value.len() <= max_uri && !value.contains(['\r', '\n', '#', '\0']),
        "invalid rewritten URI"
    );
    ensure!(
        value.bytes().all(|b| (0x21..=0x7e).contains(&b)
            && !matches!(
                b,
                b'<' | b'>' | b'"' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}'
            )),
        "set_query requires valid RFC 3986 ASCII URI query characters"
    );
    Ok(())
}

pub(crate) fn validate_header_edit(
    name: &str,
    value: Option<String>,
) -> Result<(String, Option<String>)> {
    validate_header_edit_inner(name, value, false, false)
}

pub(crate) fn validate_header_edit_for(
    name: &str,
    value: Option<String>,
    is_response: bool,
) -> Result<(String, Option<String>)> {
    validate_header_edit_inner(name, value, is_response, true)
}

fn validate_header_edit_inner(
    name: &str,
    value: Option<String>,
    is_response: bool,
    check_host_value: bool,
) -> Result<(String, Option<String>)> {
    let key = name.to_ascii_lowercase();
    http::header::HeaderName::from_bytes(key.as_bytes())?;
    ensure!(
        !FORBIDDEN_TRANSPORT_HEADERS.contains(&key.as_str()),
        "plugin cannot modify transport header {key}"
    );
    if key == "host" {
        ensure!(!is_response, "plugin cannot modify transport header host");
        ensure!(value.is_some(), "plugin cannot remove Host header");
        if check_host_value && let Some(val) = &value {
            let auth = val
                .parse::<http::uri::Authority>()
                .map_err(|_| anyhow::anyhow!("invalid Host header authority"))?;
            ensure!(
                !auth.host().is_empty() && !val.contains('@'),
                "invalid Host header authority"
            );
        }
    }
    if let Some(val) = &value {
        ensure!(val.len() <= 8192, "header value exceeds 8 KiB");
        http::HeaderValue::from_str(val)?;
    }
    Ok((key, value))
}

#[cfg(feature = "wasm-jit")]
impl Host {
    pub(crate) fn new_empty(constants: Arc<str>, abi: PluginAbi) -> Self {
        Self {
            constants,
            plugin_config: None,
            request: Arc::default(),
            guest_memory: None,
            outcome: RequestOutcome::default(),
            decision_set: false,
            reply_in_progress: None,
            response: false,
            status: 0,
            response_headers: BTreeMap::new(),
            response_header_map: None,
            response_edits: Vec::new(),
            phase_ctx: None,
            logs: Vec::new(),
            dropped_logs: 0,
            strings: Vec::new(),
            allocated: 0,
            limits: StoreLimitsBuilder::new()
                .memory_size(super::engine::wasm_memory_limit_bytes())
                .memories(1)
                .tables(if abi == PluginAbi::V2 { 1 } else { 0 })
                .table_elements(4096)
                .instances(1)
                .trap_on_grow_failure(true)
                .build(),
        }
    }

    #[inline]
    pub(crate) fn clear_request_state(&mut self) {
        self.outcome.decision = Decision::Pass;
        self.outcome.mirrors.clear();
        self.outcome.fuel_used = 0;
        self.outcome.edits.path = None;
        self.outcome.edits.query = None;
        self.outcome.edits.headers.clear();
        if self.outcome.edits.headers.capacity() > 256 {
            self.outcome.edits.headers.shrink_to(64);
        }
        self.outcome.phase_ctx = None;
        self.outcome.logs.clear();
        self.outcome.dropped_logs = 0;
        self.outcome.trace_attrs.clear();
        self.outcome.metrics.clear();
        self.decision_set = false;
        self.reply_in_progress = None;
        self.response = false;
        self.status = 0;
        self.response_headers.clear();
        self.response_header_map = None;
        self.response_edits.clear();
        if self.response_edits.capacity() > 256 {
            self.response_edits.shrink_to(64);
        }
        self.logs.clear();
        self.dropped_logs = 0;
        self.strings.clear();
        if self.strings.capacity() > 256 {
            self.strings.shrink_to(64);
        }
    }

    fn decide(&mut self, decision: Decision) -> Result<i64> {
        self.request_phase()?;
        // ABI v1 returns action kinds, so it cannot identify a superseded action value.
        ensure!(
            !self.decision_set,
            "only one routing decision is allowed per request hook"
        );
        let action = match &decision {
            Decision::Pass => 0,
            Decision::Proxy(_) => 1,
            Decision::Reply { .. } => 2,
        };
        self.outcome.decision = decision;
        self.decision_set = true;
        Ok(action)
    }

    pub(crate) fn decide_v2(&mut self, decision: Decision) -> Result<()> {
        self.request_phase()?;
        ensure!(
            !self.decision_set,
            "only one routing decision is allowed per request hook"
        );
        self.outcome.decision = decision;
        self.decision_set = true;
        Ok(())
    }

    pub(crate) fn charge(&mut self, n: usize) -> Result<()> {
        self.charge_limit(n, HOST_LIMIT)
    }

    pub(crate) fn charge_limit(&mut self, n: usize, limit: usize) -> Result<()> {
        self.allocated = self
            .allocated
            .checked_add(n)
            .context("host allocation overflow")?;
        ensure!(
            self.allocated <= limit,
            "plugin host allocation limit exceeded"
        );
        Ok(())
    }

    fn string(&self, handle: i64) -> Result<&str> {
        ensure!(handle != 0, "nil string");
        if handle < 0 {
            let offset = ((handle as u64 >> 32) & 0x7fff_ffff) as usize;
            let length = (handle as u64 & 0xffff_ffff) as usize;
            ensure!(length <= 65536, "constant exceeds 64 KiB");
            let end = offset
                .checked_add(length)
                .context("invalid constant range")?;
            return self
                .constants
                .get(offset..end)
                .context("invalid constant bounds or UTF-8 boundary");
        }
        self.strings
            .get((handle - 1) as usize)
            .map(String::as_str)
            .context("invalid string handle")
    }

    fn put(&mut self, string: String) -> Result<i64> {
        self.charge(string.len() + 32)?;
        self.strings.push(string);
        Ok(self.strings.len() as i64)
    }

    pub(crate) fn request_phase(&self) -> Result<()> {
        ensure!(
            !self.response,
            "request mutation is unavailable in on_response"
        );
        Ok(())
    }

    pub(crate) fn response_phase(&self) -> Result<()> {
        ensure!(
            self.response,
            "response headers are only available in on_response"
        );
        Ok(())
    }
}

#[cfg(feature = "wasm-jit")]
pub(crate) fn host_call(caller: &mut Caller<'_, Host>, name: &str, args: &[i64]) -> Result<i64> {
    // Wasm instruction fuel does not account for host calls; charge every crossing as well.
    let fuel = caller.get_fuel()?;
    ensure!(fuel >= 100, "plugin host-call fuel exhausted");
    caller.set_fuel(fuel - 100)?;
    if name == "constant" {
        let offset = u32::try_from(args[0])?;
        let length = u32::try_from(args[1])?;
        ensure!(
            offset <= i32::MAX as u32 && length <= 65536,
            "invalid constant range"
        );
        // Negative handles name immutable module bytes, positive handles name
        // request-owned strings. Neither can address another request's data.
        let handle = (i64::MIN as u64 | (u64::from(offset) << 32) | u64::from(length)) as i64;
        caller.data().string(handle)?;
        caller.data_mut().charge(length as usize + 32)?;
        return Ok(handle);
    }
    if name == "literal" {
        let ptr = usize::try_from(args[0])?;
        let len = usize::try_from(args[1])?;
        ensure!(len <= 65536, "literal exceeds 64 KiB");
        let end = ptr.checked_add(len).context("invalid literal range")?;
        let memory = caller
            .data()
            .guest_memory
            .or_else(|| caller.get_export("memory").and_then(|e| e.into_memory()))
            .context("missing memory")?;
        let text = std::str::from_utf8(
            memory
                .data(&*caller)
                .get(ptr..end)
                .context("literal out of bounds")?,
        )?
        .to_owned();
        return caller.data_mut().put(text);
    }
    if name == "str.read" {
        let text = caller.data().string(args[0])?.to_owned();
        let ptr = usize::try_from(args[1])?;
        let cap = usize::try_from(args[2])?;
        ensure!(cap <= 65536, "str.read capacity exceeds 64 KiB");
        let n = text.len().min(cap);
        let end = ptr.checked_add(n).context("invalid str.read destination")?;
        let memory = caller
            .data()
            .guest_memory
            .or_else(|| caller.get_export("memory").and_then(|e| e.into_memory()))
            .context("missing memory")?;
        let slice = memory
            .data_mut(&mut *caller)
            .get_mut(ptr..end)
            .context("str.read out of bounds")?;
        slice.copy_from_slice(&text.as_bytes()[..n]);
        return Ok(n as i64);
    }
    if matches!(
        name,
        "str.hash"
            | "cohort.bucket"
            | "str.contains"
            | "str.regex_match"
            | "str.regex_replace"
            | "req.arg"
            | "req.arg_or"
            | "req.cookie"
    ) {
        let bytes = match name {
            "str.hash" | "str.contains" => caller.data().string(args[0])?.len(),
            "cohort.bucket" => {
                caller.data().string(args[0])?.len() + caller.data().string(args[1])?.len()
            }
            "str.regex_match" | "str.regex_replace" => {
                caller.data().string(args[0])?.len()
                    + caller.data().string(args[1])?.len().saturating_mul(4)
            }
            "req.arg" | "req.arg_or" => caller
                .data()
                .outcome
                .edits
                .query
                .as_ref()
                .unwrap_or(&caller.data().request.query)
                .len(),
            _ => effective_header_byte_len(
                &caller.data().request.headers,
                &caller.data().outcome.edits.headers,
                "cookie",
            ),
        };
        let base = if matches!(name, "str.regex_match" | "str.regex_replace") {
            500u64
        } else {
            0u64
        };
        let cost = base.saturating_add((bytes / 32) as u64);
        let fuel = caller.get_fuel()?;
        ensure!(fuel >= cost, "plugin parsing/hash fuel exhausted");
        caller.set_fuel(fuel - cost)?;
    }
    if name == "str.regex_match" {
        let (compiled_fresh, matched) = {
            let host = caller.data();
            let text = host.string(args[0])?;
            let pattern = host.string(args[1])?;
            let (re, fresh) = crate::regex_util::cached_arc_with_status(pattern, false)?;
            (fresh, re.is_match(text))
        };
        if compiled_fresh {
            let fuel = caller.get_fuel()?;
            ensure!(fuel >= 10_000, "plugin regex compilation fuel exhausted");
            caller.set_fuel(fuel - 10_000)?;
        }
        return Ok(i64::from(matched));
    }
    if name == "str.regex_replace" {
        let (compiled_fresh, replaced) = {
            let host = caller.data();
            let text = host.string(args[0])?;
            let pattern = host.string(args[1])?;
            let replacement = host.string(args[2])?;
            let (re, fresh) = crate::regex_util::cached_arc_with_status(pattern, false)?;
            (fresh, re.replace_all(text, replacement, 65536)?)
        };
        if compiled_fresh {
            let fuel = caller.get_fuel()?;
            ensure!(fuel >= 10_000, "plugin regex compilation fuel exhausted");
            caller.set_fuel(fuel - 10_000)?;
        }
        return caller.data_mut().put(replaced);
    }
    if matches!(
        name,
        "req.body"
            | "req.body_contains"
            | "req.json_string"
            | "req.json_string_or"
            | "req.json_int"
            | "req.json_bool"
    ) {
        let bytes = caller
            .data()
            .request
            .body
            .as_ref()
            .map_or(0, |body| body.bytes.len());
        if name.starts_with("req.json_") {
            let pointer = caller.data().string(args[0])?;
            ensure!(
                pointer.len() <= 1024 && pointer.bytes().filter(|b| *b == b'/').count() <= 32,
                "JSON pointer exceeds 1024 bytes or 32 components"
            );
        }
        // `json::value_at` performs a single zero-DOM streaming pass over the buffered bytes.
        let cost = (bytes / 32) as u64;
        let fuel = caller.get_fuel()?;
        ensure!(fuel >= cost, "plugin body inspection fuel exhausted");
        caller.set_fuel(fuel - cost)?;
    }
    let host = caller.data_mut();
    match name {
        "req.body" => {
            let value = host
                .request
                .body
                .as_ref()
                .and_then(|b| std::str::from_utf8(&b.bytes).ok())
                .map(str::to_owned);
            value.map_or(Ok(0), |v| host.put(v))
        }
        "req.body_len" => Ok(host.request.body.as_ref().map_or(0, |b| b.bytes.len()) as i64),
        "req.body_complete" => Ok(i64::from(
            host.request.body.as_ref().is_some_and(|b| b.complete),
        )),
        "req.body_truncated" => Ok(i64::from(
            host.request.body.as_ref().is_some_and(|b| !b.complete),
        )),
        "req.body_contains" => {
            let needle = host.string(args[0])?;
            ensure!(needle.len() <= 8192, "body search pattern exceeds 8 KiB");
            Ok(i64::from(host.request.body.as_ref().is_some_and(|b| {
                memchr::memmem::find(&b.bytes, needle.as_bytes()).is_some()
            })))
        }
        "req.json_string" | "req.json_string_or" | "req.json_int" | "req.json_bool" => {
            let fallback = args.get(1).copied().unwrap_or(0);
            if name == "req.json_string_or" {
                // Validate fallback handle is a valid non-nil string even on hit.
                let _ = host.string(fallback)?;
            }
            let Some(body) = &host.request.body else {
                return Ok(fallback);
            };
            if !body.complete {
                return Ok(fallback);
            }
            let bytes = body.bytes.clone();
            // `body.bytes` is already charged in `request_host_bytes`, `Bytes::clone` is zero-copy,
            // and `json::value_at` streams without building a DOM; charge only streaming scratch
            // here (`host.put` charges actual extracted string output bytes below).
            host.charge(1024)?;
            let Some(value) = json::value_at(&bytes, host.string(args[0])?) else {
                return Ok(fallback);
            };
            match name {
                "req.json_int" => Ok(serde_json::from_str::<i64>(value.get()).unwrap_or(fallback)),
                "req.json_bool" => Ok(serde_json::from_str::<bool>(value.get())
                    .map(i64::from)
                    .unwrap_or(fallback)),
                "req.json_string_or" => serde_json::from_str::<String>(value.get())
                    .ok()
                    .map_or(Ok(fallback), |v| host.put(v)),
                _ => serde_json::from_str::<String>(value.get())
                    .ok()
                    .map_or(Ok(0), |v| host.put(v)),
            }
        }
        "req.arg" | "req.arg_or" | "req.cookie" => {
            let key = host.string(args[0])?;
            ensure!(
                key.len() <= 256,
                "argument or cookie name exceeds 256 bytes"
            );
            let fallback = if name == "req.arg_or" {
                let _ = host.string(args[1])?;
                args[1]
            } else {
                0
            };
            let value = if matches!(name, "req.arg" | "req.arg_or") {
                let query = host
                    .outcome
                    .edits
                    .query
                    .as_ref()
                    .unwrap_or(&host.request.query);
                fast::query_arg_fast(query, key).map(std::borrow::Cow::into_owned)
            } else if let Some(edited) = host.outcome.edits.get_last("cookie") {
                edited.and_then(|v| headers::find_cookie_in_header(v, key).map(str::to_owned))
            } else {
                host.request.headers.cookie(key).map(str::to_owned)
            };
            value.map_or(Ok(fallback), |v| host.put(v))
        }
        "req.header_or" => {
            let key = host.string(args[0])?.to_ascii_lowercase();
            let _ = host.string(args[1])?;
            let value = match host.outcome.edits.get_last(&key) {
                Some(v) => v.map(str::to_owned),
                None => host.request.headers.get(&key).map(str::to_owned),
            };
            value.map_or(Ok(args[1]), |v| host.put(v))
        }
        "config.get" | "config.get_or" => {
            let key = host.string(args[0])?;
            ensure!(key.len() <= 512, "config key exceeds 512 bytes");
            let fallback = if name == "config.get_or" {
                let _ = host.string(args[1])?;
                args[1]
            } else {
                0
            };
            let value = host
                .plugin_config
                .as_ref()
                .and_then(|c| c.lookup(key))
                .map(str::to_owned);
            value.map_or(Ok(fallback), |v| host.put(v))
        }
        "config.int" => {
            let key = host.string(args[0])?;
            ensure!(key.len() <= 512, "config key exceeds 512 bytes");
            let fallback = args[1];
            let parsed = host
                .plugin_config
                .as_ref()
                .and_then(|c| c.lookup(key))
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(fallback);
            Ok(parsed)
        }
        "route.add_mirror" => {
            host.request_phase()?;
            let backend = host.string(args[0])?.to_owned();
            ensure!(
                !backend.is_empty() && backend.len() <= 512,
                "invalid mirror backend name"
            );
            host.charge(backend.len() + 32)?;
            if host.outcome.mirrors.contains(&backend) {
                return Ok(0);
            }
            ensure!(
                host.outcome.mirrors.len() < 4,
                "at most 4 mirror targets may be staged per request"
            );
            host.outcome.mirrors.push(backend);
            Ok(0)
        }
        "backend.healthy" => {
            let backend = host.string(args[0])?;
            ensure!(backend.len() <= 512, "backend name too long");
            Ok(i64::from(
                host.request
                    .backend_health
                    .get(backend)
                    .copied()
                    .unwrap_or(false),
            ))
        }
        "cohort.bucket" => {
            let key = host.string(args[0])?;
            let salt = host.string(args[1])?;
            let buckets = args[2];
            ensure!(
                (1..=1_000_000).contains(&buckets),
                "cohort.bucket buckets must be 1..=1000000"
            );
            Ok(i64::from(cohort_bucket_u32(key, salt, buckets as u32)))
        }
        "exp.set_reason" => {
            host.request_phase()?;
            let reason = host.string(args[0])?.to_owned();
            ensure!(
                !reason.is_empty()
                    && reason.len() <= 128
                    && reason
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')),
                "invalid experiment reason"
            );
            host.charge(reason.len() + 32)?;
            if let Some((_, val)) = host
                .outcome
                .trace_attrs
                .iter_mut()
                .find(|(k, _)| k == "rgnix.plugin.reason")
            {
                *val = reason;
            } else if host.outcome.trace_attrs.len() < 8 {
                host.outcome
                    .trace_attrs
                    .push(("rgnix.plugin.reason".into(), reason));
            }
            Ok(0)
        }
        "str.hash" => {
            let value = host.string(args[0])?;
            let hash = Sha256::digest(value.as_bytes());
            Ok((u64::from_be_bytes(hash[..8].try_into().unwrap()) & i64::MAX as u64) as i64)
        }
        "req.method" => host.put(host.request.method.clone()),
        "req.path" => host.put(
            host.outcome
                .edits
                .path
                .as_ref()
                .unwrap_or(&host.request.path)
                .clone(),
        ),
        "req.query" => host.put(
            host.outcome
                .edits
                .query
                .as_ref()
                .unwrap_or(&host.request.query)
                .clone(),
        ),
        "req.host" => host.put(host.request.host.clone()),
        "req.remote_addr" => host.put(host.request.remote_addr.clone()),
        "req.claim" => {
            let key = host.string(args[0])?;
            let value = host.request.claims.get(key).cloned();
            value.map_or(Ok(0), |v| host.put(v))
        }
        "req.header" | "resp.header" => {
            let key = host.string(args[0])?.to_ascii_lowercase();
            let value = if name == "req.header" {
                match host.outcome.edits.get_last(&key) {
                    Some(v) => v.map(str::to_owned),
                    None => host.request.headers.get(&key).map(str::to_owned),
                }
            } else {
                host.response_phase()?;
                effective_resp_header_last(
                    host.response_header_map.as_ref(),
                    &host.response_headers,
                    &host.response_edits,
                    &key,
                )
                .map(str::to_owned)
            };
            value.map_or(Ok(0), |v| host.put(v))
        }
        "req.set_path" | "req.set_query" => {
            host.request_phase()?;
            let raw = host.string(args[0])?;
            let is_path = name == "req.set_path";
            let value = if is_path {
                validate_and_normalize_path(raw)?
            } else {
                validate_rewrite_uri(raw, false)?;
                raw.to_owned()
            };
            host.charge(value.len())?;
            if is_path {
                host.outcome.edits.path = Some(value);
            } else {
                host.outcome.edits.query = Some(value);
            }
            Ok(0)
        }
        "req.set_header" | "req.remove_header" | "resp.set_header" | "resp.remove_header" => {
            let response = name.starts_with("resp.");
            if response {
                host.response_phase()?;
            } else {
                host.request_phase()?;
            }
            let raw_key = host.string(args[0])?.to_owned();
            let raw_val = if name.ends_with("set_header") {
                Some(host.string(args[1])?.to_owned())
            } else {
                None
            };
            let (key, value) = validate_header_edit_for(&raw_key, raw_val, response)?;
            host.charge(key.len() + value.as_ref().map_or(0, String::len) + 64)?;
            let op = match value {
                Some(v) => HeaderOp::Set(key, v),
                None => HeaderOp::Remove(key),
            };
            if response {
                host.response_edits.push(op);
            } else {
                host.outcome.edits.headers.push(op);
            }
            Ok(0)
        }
        "resp.status" => {
            host.response_phase()?;
            Ok(i64::from(host.status))
        }
        "route.pass" => host.decide(Decision::Pass),
        "route.proxy" => {
            host.request_phase()?;
            let backend = host.string(args[0])?.to_owned();
            ensure!(backend.len() <= 512, "backend name too long");
            host.charge(backend.len())?;
            host.decide(Decision::Proxy(backend))
        }
        "resp.reply" => {
            host.request_phase()?;
            let status = u16::try_from(args[0])?;
            ensure!((200..=599).contains(&status), "invalid response status");
            let body = host.string(args[1])?.to_owned();
            ensure!(body.len() <= 65536, "reply exceeds 64 KiB");
            host.charge(body.len())?;
            host.decide(Decision::reply(status, body))
        }
        "resp.reply_with" => {
            host.request_phase()?;
            let status = u16::try_from(args[0])?;
            ensure!((200..=599).contains(&status), "invalid response status");
            let content_type = host.string(args[1])?.to_owned();
            ensure!(
                !content_type.is_empty() && content_type.len() <= 256,
                "invalid content-type"
            );
            http::HeaderValue::from_str(&content_type).context("invalid content-type header")?;
            let body = host.string(args[2])?.to_owned();
            ensure!(body.len() <= 65536, "reply exceeds 64 KiB");
            host.charge(content_type.len() + body.len())?;
            host.decide(Decision::Reply {
                status,
                headers: vec![("content-type".into(), content_type, false)],
                body: body.into_bytes(),
                reason: None,
            })
        }
        "sec.waf_score" => Ok(i64::from(host.request.defense.score)),
        "sec.is_trapped" => Ok(i64::from(host.request.defense.trapped)),
        "sec.has_tag" => {
            let tag = host.string(args[0])?;
            Ok(i64::from(host.request.defense.tags.contains(tag)))
        }
        "str.eq" => {
            if args[0] == 0 || args[1] == 0 {
                Ok(i64::from(args[0] == args[1]))
            } else {
                Ok(i64::from(host.string(args[0])? == host.string(args[1])?))
            }
        }
        "str.concat" => {
            let a = host.string(args[0])?;
            let b = host.string(args[1])?;
            ensure!(a.len() + b.len() <= 65536, "string exceeds 64 KiB");
            host.put(format!("{a}{b}"))
        }
        "str.starts_with" => Ok(i64::from(
            host.string(args[0])?.starts_with(host.string(args[1])?),
        )),
        "str.ends_with" => Ok(i64::from(
            host.string(args[0])?.ends_with(host.string(args[1])?),
        )),
        "str.trim" => {
            let trimmed = host.string(args[0])?.trim().to_owned();
            host.put(trimmed)
        }
        "str.int_to_str" => host.put(args[0].to_string()),
        "str.contains" => Ok(i64::from(
            host.string(args[0])?.contains(host.string(args[1])?),
        )),
        "str.len" => Ok(host.string(args[0])?.len() as i64),
        "str.lower" => {
            let value = host.string(args[0])?.to_ascii_lowercase();
            host.put(value)
        }
        _ => bail!("unknown host call {name}"),
    }
}

use super::{
    Decision, HeaderOp, Host, MAX_HOST_BYTES_V2, ReplySpec, effective_cookie_find,
    effective_header_count, effective_header_nth_bytes, effective_resp_header_count,
    effective_resp_header_nth_bytes, fast::query_arg_fast, validate_and_normalize_path,
    validate_header_edit_for, validate_rewrite_uri,
};
use crate::defense::{gossip::hmac_sha256_any_key, waf::truncate_utf8};
use anyhow::{Context, Result, ensure};
#[cfg(test)]
use openssl::{hash::MessageDigest, pkey::PKey, sign::Signer};
use sha2::{Digest, Sha256};
#[cfg(test)]
use std::collections::BTreeMap;
use wasmtime::{Caller, Engine, Linker, Memory};

pub const MODULE: &str = "rgnix_v2";
const BASE_HOST_FUEL: u64 = 20;
const MAX_PHASE_CTX: usize = 4096;
const MAX_PLUGIN_LOGS: usize = 4;
const MAX_PLUGIN_LOG_BYTES: usize = 512;
const MAX_TRACE_ATTRS: usize = 8;

pub const APPROVED_IMPORTS: &[&str] = &[
    "req_meta",
    "req_header_count",
    "req_header_get",
    "req_arg_get",
    "req_cookie_get",
    "req_claim_get",
    "req_body_info",
    "req_body_read",
    "req_set_path",
    "req_set_query",
    "req_edit_header",
    "config_read",
    "config_lookup",
    "decide_pass",
    "decide_proxy",
    "decide_reply_begin",
    "decide_reply_header",
    "decide_reply_body",
    "resp_status",
    "resp_header_count",
    "resp_header_get",
    "resp_edit_header",
    "phase_ctx_set",
    "phase_ctx_get",
    "host_regex_match",
    "host_hmac_sha256",
    "host_sha256",
    "host_constant_time_eq",
    "host_log",
    "host_trace_attr",
    "host_metric_inc",
    "sec_info",
    "sec_has_tag",
];

#[inline]
fn guest_memory(caller: &mut Caller<'_, Host>) -> Result<Memory> {
    if let Some(mem) = caller.data().guest_memory {
        return Ok(mem);
    }
    caller
        .get_export("memory")
        .and_then(|e| e.into_memory())
        .context("rgnix_v2 import requires an exported memory")
}

#[inline]
fn charge_fuel(caller: &mut Caller<'_, Host>, bytes_len: usize, extra: u64) -> Result<()> {
    let cost = BASE_HOST_FUEL
        .saturating_add((bytes_len as u64) / 32)
        .saturating_add(extra);
    let fuel = caller.get_fuel()?;
    ensure!(fuel >= cost, "plugin host-call fuel exhausted");
    caller.set_fuel(fuel - cost)?;
    Ok(())
}

#[inline]
fn guest_slice<'a>(
    mem: Memory,
    store: &'a Caller<'_, Host>,
    ptr: i32,
    len: i32,
    max: usize,
) -> Result<&'a [u8]> {
    ensure!(ptr >= 0 && len >= 0, "negative guest pointer or length");
    let ptr = ptr as usize;
    let len = len as usize;
    ensure!(len <= max, "guest buffer exceeds {max} byte limit");
    if len == 0 {
        return Ok(&[]);
    }
    let end = ptr
        .checked_add(len)
        .context("guest memory read out of bounds")?;
    mem.data(store)
        .get(ptr..end)
        .context("guest memory read out of bounds")
}

#[inline]
fn read_guest_bytes(
    caller: &mut Caller<'_, Host>,
    ptr: i32,
    len: i32,
    max: usize,
) -> Result<Vec<u8>> {
    let mem = guest_memory(caller)?;
    Ok(guest_slice(mem, &*caller, ptr, len, max)?.to_vec())
}

#[inline]
fn read_guest_str(caller: &mut Caller<'_, Host>, ptr: i32, len: i32, max: usize) -> Result<String> {
    let mem = guest_memory(caller)?;
    let bytes = guest_slice(mem, &*caller, ptr, len, max)?;
    Ok(std::str::from_utf8(bytes)
        .context("guest string is not valid UTF-8")?
        .to_owned())
}

#[inline]
fn read_guest_str_stack<'a>(
    mem: Memory,
    caller: &Caller<'_, Host>,
    ptr: i32,
    len: i32,
    buf: &'a mut [u8],
    lowercase_ascii: bool,
) -> Result<&'a str> {
    let slice = guest_slice(mem, caller, ptr, len, buf.len())?;
    std::str::from_utf8(slice).context("guest string is not valid UTF-8")?;
    let dst = &mut buf[..slice.len()];
    if lowercase_ascii {
        for (d, &b) in dst.iter_mut().zip(slice.iter()) {
            *d = b.to_ascii_lowercase();
        }
    } else {
        dst.copy_from_slice(slice);
    }
    Ok(unsafe { std::str::from_utf8_unchecked(dst) })
}

#[inline]
fn write_guest_buf(
    caller: &mut Caller<'_, Host>,
    out_ptr: i32,
    out_cap: i32,
    bytes: &[u8],
) -> Result<i64> {
    ensure!(
        out_ptr >= 0 && out_cap >= 0,
        "negative guest output pointer or capacity"
    );
    let cap = out_cap as usize;
    let ptr = out_ptr as usize;
    if bytes.len() > cap {
        charge_fuel(caller, 0, 0)?;
        let req = i64::try_from(bytes.len()).context("output size overflow")?;
        return Ok(-(req + 2));
    }
    charge_fuel(caller, bytes.len(), 0)?;
    if !bytes.is_empty() {
        let memory = guest_memory(caller)?;
        memory
            .write(caller, ptr, bytes)
            .context("guest memory write out of bounds")?;
    }
    Ok(bytes.len() as i64)
}

#[inline]
fn write_guest_fixed(caller: &mut Caller<'_, Host>, out_ptr: i32, bytes: &[u8]) -> Result<()> {
    ensure!(out_ptr >= 0, "negative guest output pointer");
    let memory = guest_memory(caller)?;
    memory
        .write(caller, out_ptr as usize, bytes)
        .context("guest memory write out of bounds")?;
    Ok(())
}

#[allow(clippy::large_enum_variant)]
enum StackOrVec {
    Stack([u8; 512], usize),
    Heap(Vec<u8>),
}

impl StackOrVec {
    #[inline]
    fn from_slice(s: &[u8]) -> Self {
        if s.len() <= 512 {
            let mut buf = [0u8; 512];
            buf[..s.len()].copy_from_slice(s);
            Self::Stack(buf, s.len())
        } else {
            Self::Heap(s.to_vec())
        }
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Stack(buf, len) => &buf[..*len],
            Self::Heap(vec) => vec.as_slice(),
        }
    }
}

#[allow(clippy::large_enum_variant)]
enum CopyOrTooSmall {
    Fits(StackOrVec),
    TooSmall(usize),
}

impl CopyOrTooSmall {
    #[inline]
    fn from_slice(s: &[u8], cap: usize) -> Self {
        if s.len() > cap {
            Self::TooSmall(s.len())
        } else {
            Self::Fits(StackOrVec::from_slice(s))
        }
    }
}

#[inline]
fn write_optional_capped(
    caller: &mut Caller<'_, Host>,
    out_ptr: i32,
    out_cap: i32,
    found: Option<CopyOrTooSmall>,
) -> Result<i64> {
    ensure!(
        out_ptr >= 0 && out_cap >= 0,
        "negative guest output pointer or capacity"
    );
    match found {
        Some(CopyOrTooSmall::TooSmall(len)) => {
            charge_fuel(caller, 0, 0)?;
            let req = i64::try_from(len).context("output size overflow")?;
            Ok(-(req + 2))
        }
        Some(CopyOrTooSmall::Fits(v)) => write_guest_buf(caller, out_ptr, out_cap, v.as_slice()),
        None => {
            charge_fuel(caller, 0, 0)?;
            Ok(-1)
        }
    }
}

fn header_count_impl(
    caller: &mut Caller<'_, Host>,
    name_ptr: i32,
    name_len: i32,
    is_response: bool,
) -> Result<i64> {
    if is_response {
        caller.data().response_phase()?;
    }
    let edits_len = if is_response {
        caller.data().response_edits.len()
    } else {
        caller.data().outcome.edits.headers.len()
    };
    charge_fuel(caller, edits_len.saturating_mul(16), 0)?;
    let mem = guest_memory(caller)?;
    let mut name_buf = [0u8; 256];
    let name = read_guest_str_stack(mem, &*caller, name_ptr, name_len, &mut name_buf, true)?;
    let d = caller.data();
    let count = if is_response {
        effective_resp_header_count(
            d.response_header_map.as_ref(),
            &d.response_headers,
            &d.response_edits,
            name,
        )
    } else {
        effective_header_count(&d.request.headers, &d.outcome.edits.headers, name)
    };
    Ok(count as i64)
}

fn header_get_impl(
    caller: &mut Caller<'_, Host>,
    name_ptr: i32,
    name_len: i32,
    idx: i32,
    out_ptr: i32,
    out_cap: i32,
    is_response: bool,
) -> Result<i64> {
    ensure!(idx >= 0, "negative header index");
    ensure!(
        out_ptr >= 0 && out_cap >= 0,
        "negative guest output pointer or capacity"
    );
    if is_response {
        caller.data().response_phase()?;
    }
    let edits_len = if is_response {
        caller.data().response_edits.len()
    } else {
        caller.data().outcome.edits.headers.len()
    };
    charge_fuel(caller, edits_len.saturating_mul(16), 0)?;
    let mem = guest_memory(caller)?;
    let mut name_buf = [0u8; 256];
    let name = read_guest_str_stack(mem, &*caller, name_ptr, name_len, &mut name_buf, true)?;
    let cap = out_cap as usize;
    let d = caller.data();
    let found = if is_response {
        effective_resp_header_nth_bytes(
            d.response_header_map.as_ref(),
            &d.response_headers,
            &d.response_edits,
            name,
            idx as usize,
        )
    } else {
        effective_header_nth_bytes(
            &d.request.headers,
            &d.outcome.edits.headers,
            name,
            idx as usize,
        )
    }
    .map(|v| CopyOrTooSmall::from_slice(v, cap));
    write_optional_capped(caller, out_ptr, out_cap, found)
}

fn header_edit_impl(
    caller: &mut Caller<'_, Host>,
    name_ptr: i32,
    name_len: i32,
    val_ptr: i32,
    val_len: i32,
    mode: i32,
    is_response: bool,
) -> Result<i32> {
    if is_response {
        caller.data().response_phase()?;
    } else {
        caller.data().request_phase()?;
    }
    ensure!((0..=2).contains(&mode), "invalid header edit mode");
    let name = read_guest_str(caller, name_ptr, name_len, 256)?;
    let value = if mode == 2 {
        None
    } else {
        Some(read_guest_str(caller, val_ptr, val_len, 8192)?)
    };
    let (key, value) = validate_header_edit_for(&name, value, is_response)?;
    ensure!(
        !(mode == 1 && key == "host"),
        "appending duplicate Host header is not allowed"
    );
    let op_bytes = key.len() + value.as_ref().map_or(0, String::len);
    charge_fuel(caller, op_bytes, 0)?;
    let host = caller.data_mut();
    host.charge_limit(op_bytes + 32, MAX_HOST_BYTES_V2)?;
    let op = match (mode, value) {
        (0, Some(v)) => HeaderOp::Set(key, v),
        (1, Some(v)) => HeaderOp::Append(key, v),
        (2, None) => HeaderOp::Remove(key),
        _ => unreachable!(),
    };
    if is_response {
        host.response_edits.push(op);
    } else {
        host.outcome.edits.headers.push(op);
    }
    Ok(0)
}

pub fn make_linker(engine: &Engine) -> Result<Linker<Host>> {
    let mut linker = Linker::new(engine);

    linker.func_wrap(
        MODULE,
        "req_meta",
        |mut caller: Caller<'_, Host>, out_ptr: i32, out_cap: i32| -> Result<i64> {
            ensure!(
                out_ptr >= 0 && out_cap >= 0,
                "negative guest output pointer or capacity"
            );
            let total = {
                let d = caller.data();
                let req = &d.request;
                let p = d.outcome.edits.path.as_deref().unwrap_or(&req.path);
                let q = d.outcome.edits.query.as_deref().unwrap_or(&req.query);
                19 + req.method.len() + p.len() + q.len() + req.host.len() + req.remote_addr.len()
            };
            if total > out_cap as usize {
                charge_fuel(&mut caller, 0, 0)?;
                let req = i64::try_from(total).context("output size overflow")?;
                return Ok(-(req + 2));
            }
            let write_meta = |dst: &mut [u8], d: &Host| -> Result<()> {
                let req = &d.request;
                let m = req.method.as_bytes();
                let p = d
                    .outcome
                    .edits
                    .path
                    .as_deref()
                    .unwrap_or(&req.path)
                    .as_bytes();
                let q = d
                    .outcome
                    .edits
                    .query
                    .as_deref()
                    .unwrap_or(&req.query)
                    .as_bytes();
                let h = req.host.as_bytes();
                let r = req.remote_addr.as_bytes();
                dst[0..8].copy_from_slice(&req.now_ms.to_le_bytes());
                dst[8] = u8::from(req.scheme == "https");
                dst[9..11].copy_from_slice(&(u16::try_from(m.len())?).to_le_bytes());
                dst[11..13].copy_from_slice(&(u16::try_from(p.len())?).to_le_bytes());
                dst[13..15].copy_from_slice(&(u16::try_from(q.len())?).to_le_bytes());
                dst[15..17].copy_from_slice(&(u16::try_from(h.len())?).to_le_bytes());
                dst[17..19].copy_from_slice(&(u16::try_from(r.len())?).to_le_bytes());
                let mut off = 19;
                for s in [m, p, q, h, r] {
                    dst[off..off + s.len()].copy_from_slice(s);
                    off += s.len();
                }
                Ok(())
            };
            if total <= 1024 {
                let mut stack = [0u8; 1024];
                write_meta(&mut stack[..total], caller.data())?;
                charge_fuel(&mut caller, total, 0)?;
                let mem = guest_memory(&mut caller)?;
                mem.write(&mut caller, out_ptr as usize, &stack[..total])
                    .context("guest memory write out of bounds")?;
            } else {
                let mut vec = vec![0u8; total];
                write_meta(&mut vec, caller.data())?;
                charge_fuel(&mut caller, total, 0)?;
                let mem = guest_memory(&mut caller)?;
                mem.write(&mut caller, out_ptr as usize, &vec)
                    .context("guest memory write out of bounds")?;
            }
            Ok(total as i64)
        },
    )?;

    let register_headers =
        |linker: &mut Linker<Host>, prefix: &str, is_response: bool| -> Result<()> {
            linker.func_wrap(
                MODULE,
                &format!("{prefix}_header_count"),
                move |mut caller: Caller<'_, Host>, n: i32, l: i32| {
                    header_count_impl(&mut caller, n, l, is_response)
                },
            )?;
            linker.func_wrap(
                MODULE,
                &format!("{prefix}_header_get"),
                move |mut caller: Caller<'_, Host>, n: i32, l: i32, i: i32, op: i32, oc: i32| {
                    header_get_impl(&mut caller, n, l, i, op, oc, is_response)
                },
            )?;
            linker.func_wrap(
                MODULE,
                &format!("{prefix}_edit_header"),
                move |mut caller: Caller<'_, Host>, np: i32, nl: i32, vp: i32, vl: i32, m: i32| {
                    header_edit_impl(&mut caller, np, nl, vp, vl, m, is_response)
                },
            )?;
            Ok(())
        };
    register_headers(&mut linker, "req", false)?;
    register_headers(&mut linker, "resp", true)?;

    macro_rules! wrap_lookup {
        ($name:expr, $buf_len:expr, |$d:ident, $key:ident| $body:expr) => {
            linker.func_wrap(
                MODULE,
                $name,
                |mut caller: Caller<'_, Host>, kp: i32, kl: i32, op: i32, oc: i32| -> Result<i64> {
                    ensure!(
                        op >= 0 && oc >= 0,
                        "negative guest output pointer or capacity"
                    );
                    let mem = guest_memory(&mut caller)?;
                    let mut buf = [0u8; $buf_len];
                    let $key = read_guest_str_stack(mem, &caller, kp, kl, &mut buf, false)?;
                    let cap = oc as usize;
                    let $d = caller.data();
                    let found = $body.map(|v: &[u8]| CopyOrTooSmall::from_slice(v, cap));
                    write_optional_capped(&mut caller, op, oc, found)
                },
            )?;
        };
    }
    linker.func_wrap(
        MODULE,
        "req_arg_get",
        |mut caller: Caller<'_, Host>, kp: i32, kl: i32, op: i32, oc: i32| -> Result<i64> {
            ensure!(
                op >= 0 && oc >= 0,
                "negative guest output pointer or capacity"
            );
            let scan_bytes = caller
                .data()
                .outcome
                .edits
                .query
                .as_deref()
                .unwrap_or(&caller.data().request.query)
                .len();
            charge_fuel(&mut caller, scan_bytes, 0)?;
            let mem = guest_memory(&mut caller)?;
            let mut buf = [0u8; 256];
            let name = read_guest_str_stack(mem, &caller, kp, kl, &mut buf, false)?;
            let cap = oc as usize;
            let d = caller.data();
            let query = d.outcome.edits.query.as_deref().unwrap_or(&d.request.query);
            let found =
                query_arg_fast(query, name).map(|v| CopyOrTooSmall::from_slice(v.as_bytes(), cap));
            write_optional_capped(&mut caller, op, oc, found)
        },
    )?;
    linker.func_wrap(
        MODULE,
        "req_cookie_get",
        |mut caller: Caller<'_, Host>, kp: i32, kl: i32, op: i32, oc: i32| -> Result<i64> {
            ensure!(
                op >= 0 && oc >= 0,
                "negative guest output pointer or capacity"
            );
            let scan_bytes = {
                let d = caller.data();
                let header_bytes: usize = d.request.headers.iter_all("cookie").map(str::len).sum();
                let edit_bytes: usize = d
                    .outcome
                    .edits
                    .headers
                    .iter()
                    .map(|op| match op {
                        HeaderOp::Set(k, v) | HeaderOp::Append(k, v) if k == "cookie" => v.len(),
                        _ => 16,
                    })
                    .sum();
                header_bytes.saturating_add(edit_bytes)
            };
            charge_fuel(&mut caller, scan_bytes, 0)?;
            let mem = guest_memory(&mut caller)?;
            let mut buf = [0u8; 256];
            let name = read_guest_str_stack(mem, &caller, kp, kl, &mut buf, false)?;
            let cap = oc as usize;
            let d = caller.data();
            let found = effective_cookie_find(&d.request.headers, &d.outcome.edits.headers, name)
                .map(|v| CopyOrTooSmall::from_slice(v.as_bytes(), cap));
            write_optional_capped(&mut caller, op, oc, found)
        },
    )?;
    wrap_lookup!("req_claim_get", 256, |d, name| {
        d.request.claims.get(name).map(String::as_bytes)
    });
    wrap_lookup!("config_lookup", 512, |d, key| {
        d.plugin_config
            .as_ref()
            .and_then(|c| c.lookup(key))
            .map(str::as_bytes)
    });

    linker.func_wrap(
        MODULE,
        "req_body_info",
        |mut caller: Caller<'_, Host>| -> Result<i64> {
            charge_fuel(&mut caller, 0, 0)?;
            let Some(body) = caller.data().request.body.as_ref() else {
                return Ok(-1);
            };
            let encoded = ((body.bytes.len() as u64) & 0xffff_ffff)
                | (u64::from(body.complete) << 32)
                | (u64::from(!body.complete) << 33)
                | (1u64 << 34);
            Ok(encoded as i64)
        },
    )?;

    linker.func_wrap(
        MODULE,
        "req_body_read",
        |mut caller: Caller<'_, Host>, offset: i32, out_ptr: i32, out_cap: i32| -> Result<i64> {
            ensure!(
                offset >= 0 && out_ptr >= 0 && out_cap >= 0,
                "negative req_body_read argument"
            );
            let Some(body_bytes) = caller.data().request.body.as_ref().map(|b| b.bytes.clone())
            else {
                charge_fuel(&mut caller, 0, 0)?;
                return Ok(-1);
            };
            let off = offset as usize;
            let slice = if off >= body_bytes.len() {
                &[][..]
            } else {
                let end = off.saturating_add(out_cap as usize).min(body_bytes.len());
                &body_bytes[off..end]
            };
            charge_fuel(&mut caller, slice.len(), 0)?;
            if !slice.is_empty() {
                let memory = guest_memory(&mut caller)?;
                memory
                    .write(&mut caller, out_ptr as usize, slice)
                    .context("guest memory write out of bounds")?;
            }
            Ok(slice.len() as i64)
        },
    )?;

    linker.func_wrap(
        MODULE,
        "req_set_path",
        |mut caller: Caller<'_, Host>, ptr: i32, len: i32| -> Result<i32> {
            caller.data().request_phase()?;
            let raw = read_guest_str(&mut caller, ptr, len, crate::proxy::max_uri_bytes())?;
            let value = validate_and_normalize_path(&raw)?;
            charge_fuel(&mut caller, value.len(), 0)?;
            caller
                .data_mut()
                .charge_limit(value.len(), MAX_HOST_BYTES_V2)?;
            caller.data_mut().outcome.edits.path = Some(value);
            Ok(0)
        },
    )?;

    linker.func_wrap(
        MODULE,
        "req_set_query",
        |mut caller: Caller<'_, Host>, ptr: i32, len: i32| -> Result<i32> {
            caller.data().request_phase()?;
            let value = read_guest_str(&mut caller, ptr, len, crate::proxy::max_uri_bytes())?;
            validate_rewrite_uri(&value, false)?;
            charge_fuel(&mut caller, value.len(), 0)?;
            caller
                .data_mut()
                .charge_limit(value.len(), MAX_HOST_BYTES_V2)?;
            caller.data_mut().outcome.edits.query = Some(value);
            Ok(0)
        },
    )?;

    linker.func_wrap(
        MODULE,
        "config_read",
        |mut caller: Caller<'_, Host>, offset: i32, out_ptr: i32, out_cap: i32| -> Result<i64> {
            ensure!(
                offset >= 0 && out_ptr >= 0 && out_cap >= 0,
                "negative config_read argument"
            );
            let json_cfg = caller.data().plugin_config.as_ref().map(|c| c.json.clone());
            let Some(json_cfg) = json_cfg else {
                charge_fuel(&mut caller, 0, 0)?;
                return Ok(-1);
            };
            let off = offset as usize;
            if off == 0 && (out_cap as usize) < json_cfg.len() {
                return write_guest_buf(&mut caller, out_ptr, out_cap, &json_cfg);
            }
            let slice = if off >= json_cfg.len() {
                &[][..]
            } else {
                let end = off.saturating_add(out_cap as usize).min(json_cfg.len());
                &json_cfg[off..end]
            };
            charge_fuel(&mut caller, slice.len(), 0)?;
            if !slice.is_empty() {
                write_guest_fixed(&mut caller, out_ptr, slice)?;
            }
            Ok(slice.len() as i64)
        },
    )?;

    linker.func_wrap(
        MODULE,
        "decide_pass",
        |mut caller: Caller<'_, Host>| -> Result<i32> {
            charge_fuel(&mut caller, 0, 0)?;
            caller.data_mut().decide_v2(Decision::Pass)?;
            Ok(0)
        },
    )?;

    linker.func_wrap(
        MODULE,
        "decide_proxy",
        |mut caller: Caller<'_, Host>,
         backend_ptr: i32,
         backend_len: i32,
         reason_ptr: i32,
         reason_len: i32|
         -> Result<i32> {
            caller.data().request_phase()?;
            let backend = read_guest_str(&mut caller, backend_ptr, backend_len, 512)?;
            if reason_len > 0 {
                let reason = read_guest_str(&mut caller, reason_ptr, reason_len, 256)?;
                ensure!(
                    !reason.is_empty()
                        && reason
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')),
                    "invalid proxy decision reason"
                );
                let d = caller.data_mut();
                if d.outcome.trace_attrs.len() < MAX_TRACE_ATTRS {
                    d.outcome
                        .trace_attrs
                        .push(("rgnix.plugin.reason".into(), reason));
                }
            }
            charge_fuel(&mut caller, backend.len(), 0)?;
            caller
                .data_mut()
                .charge_limit(backend.len(), MAX_HOST_BYTES_V2)?;
            caller.data_mut().decide_v2(Decision::Proxy(backend))?;
            Ok(1)
        },
    )?;

    linker.func_wrap(
        MODULE,
        "decide_reply_begin",
        |mut caller: Caller<'_, Host>,
         status: i32,
         reason_ptr: i32,
         reason_len: i32|
         -> Result<i32> {
            caller.data().request_phase()?;
            let status = u16::try_from(status).context("invalid reply status")?;
            ensure!(
                (200..=599).contains(&status),
                "invalid reply status {status}"
            );
            let reason = if reason_len > 0 {
                let r = read_guest_str(&mut caller, reason_ptr, reason_len, 256)?;
                ensure!(!r.contains(['\r', '\n', '\0']), "invalid reply reason");
                Some(r)
            } else {
                None
            };
            charge_fuel(&mut caller, reason.as_ref().map_or(0, String::len), 0)?;
            let host = caller.data_mut();
            ensure!(
                !host.decision_set,
                "only one routing decision is allowed per request hook"
            );
            host.decision_set = true;
            host.reply_in_progress = Some(ReplySpec {
                status,
                headers: Vec::new(),
                body: Vec::new(),
                reason,
            });
            Ok(2)
        },
    )?;

    linker.func_wrap(
        MODULE,
        "decide_reply_header",
        |mut caller: Caller<'_, Host>,
         name_ptr: i32,
         name_len: i32,
         val_ptr: i32,
         val_len: i32,
         append: i32|
         -> Result<i32> {
            caller.data().request_phase()?;
            let name = read_guest_str(&mut caller, name_ptr, name_len, 256)?;
            let val = read_guest_str(&mut caller, val_ptr, val_len, 8192)?;
            let (key, val) = validate_header_edit_for(&name, Some(val), true)?;
            let val = val.unwrap();
            charge_fuel(&mut caller, key.len() + val.len(), 0)?;
            let host = caller.data_mut();
            host.charge_limit(key.len() + val.len() + 32, MAX_HOST_BYTES_V2)?;
            let reply = host
                .reply_in_progress
                .as_mut()
                .context("decide_reply_header requires decide_reply_begin")?;
            ensure!(reply.headers.len() < 64, "too many reply headers");
            reply.headers.push((key, val, append != 0));
            Ok(0)
        },
    )?;

    linker.func_wrap(
        MODULE,
        "decide_reply_body",
        |mut caller: Caller<'_, Host>, body_ptr: i32, body_len: i32| -> Result<i32> {
            caller.data().request_phase()?;
            let body = read_guest_bytes(&mut caller, body_ptr, body_len, 65536)?;
            charge_fuel(&mut caller, body.len(), 0)?;
            let host = caller.data_mut();
            host.charge_limit(body.len(), MAX_HOST_BYTES_V2)?;
            let reply = host
                .reply_in_progress
                .as_mut()
                .context("decide_reply_body requires decide_reply_begin")?;
            reply.body = body;
            Ok(0)
        },
    )?;

    linker.func_wrap(
        MODULE,
        "resp_status",
        |mut caller: Caller<'_, Host>| -> Result<i32> {
            charge_fuel(&mut caller, 0, 0)?;
            caller.data().response_phase()?;
            Ok(i32::from(caller.data().status))
        },
    )?;

    linker.func_wrap(
        MODULE,
        "phase_ctx_set",
        |mut caller: Caller<'_, Host>, ptr: i32, len: i32| -> Result<i32> {
            caller.data().request_phase()?;
            let bytes = read_guest_bytes(&mut caller, ptr, len, MAX_PHASE_CTX)?;
            charge_fuel(&mut caller, bytes.len(), 0)?;
            caller.data_mut().phase_ctx = if bytes.is_empty() {
                None
            } else {
                Some(bytes.into_boxed_slice())
            };
            Ok(0)
        },
    )?;

    linker.func_wrap(
        MODULE,
        "phase_ctx_get",
        |mut caller: Caller<'_, Host>, out_ptr: i32, out_cap: i32| -> Result<i64> {
            let bytes = caller.data().phase_ctx.as_deref().map(<[u8]>::to_vec);
            match bytes {
                Some(b) => write_guest_buf(&mut caller, out_ptr, out_cap, &b),
                None => {
                    charge_fuel(&mut caller, 0, 0)?;
                    Ok(-1)
                }
            }
        },
    )?;

    linker.func_wrap(
        MODULE,
        "host_regex_match",
        |mut caller: Caller<'_, Host>,
         text_ptr: i32,
         text_len: i32,
         pat_ptr: i32,
         pat_len: i32|
         -> Result<i32> {
            let mem = guest_memory(&mut caller)?;
            let work_bytes = {
                let text_bytes = guest_slice(mem, &caller, text_ptr, text_len, 65536)?;
                let pat_bytes = guest_slice(mem, &caller, pat_ptr, pat_len, 4096)?;
                text_bytes
                    .len()
                    .saturating_add(pat_bytes.len().saturating_mul(4))
            };
            charge_fuel(&mut caller, work_bytes, 500)?;
            let (compiled_fresh, matched) = {
                let text =
                    std::str::from_utf8(guest_slice(mem, &caller, text_ptr, text_len, 65536)?)
                        .context("guest string is not valid UTF-8")?;
                let pattern =
                    std::str::from_utf8(guest_slice(mem, &caller, pat_ptr, pat_len, 4096)?)
                        .context("guest string is not valid UTF-8")?;
                let (re, fresh) = crate::regex_util::cached_arc_with_status(pattern, false)?;
                (fresh, re.is_match(text))
            };
            if compiled_fresh {
                charge_fuel(&mut caller, 0, 10_000)?;
            }
            Ok(i32::from(matched))
        },
    )?;

    linker.func_wrap(
        MODULE,
        "host_hmac_sha256",
        |mut caller: Caller<'_, Host>,
         key_ptr: i32,
         key_len: i32,
         msg_ptr: i32,
         msg_len: i32,
         out32_ptr: i32|
         -> Result<i32> {
            let mem = guest_memory(&mut caller)?;
            let work_bytes = {
                let key = guest_slice(mem, &caller, key_ptr, key_len, 8192)?;
                let msg = guest_slice(mem, &caller, msg_ptr, msg_len, 65536)?;
                key.len().saturating_add(msg.len())
            };
            charge_fuel(&mut caller, work_bytes, 500)?;
            let mac = {
                let key = guest_slice(mem, &caller, key_ptr, key_len, 8192)?;
                let msg = guest_slice(mem, &caller, msg_ptr, msg_len, 65536)?;
                hmac_sha256_any_key(key, msg)
            };
            write_guest_fixed(&mut caller, out32_ptr, &mac)?;
            Ok(0)
        },
    )?;

    linker.func_wrap(
        MODULE,
        "host_sha256",
        |mut caller: Caller<'_, Host>, msg_ptr: i32, msg_len: i32, out32_ptr: i32| -> Result<i32> {
            let mem = guest_memory(&mut caller)?;
            let msg_len_usize = guest_slice(mem, &caller, msg_ptr, msg_len, 65536)?.len();
            charge_fuel(&mut caller, msg_len_usize, 200)?;
            let digest: [u8; 32] = {
                let msg = guest_slice(mem, &caller, msg_ptr, msg_len, 65536)?;
                Sha256::digest(msg).into()
            };
            write_guest_fixed(&mut caller, out32_ptr, &digest)?;
            Ok(0)
        },
    )?;

    linker.func_wrap(
        MODULE,
        "host_constant_time_eq",
        |mut caller: Caller<'_, Host>,
         a_ptr: i32,
         a_len: i32,
         b_ptr: i32,
         b_len: i32|
         -> Result<i32> {
            let mem = guest_memory(&mut caller)?;
            let total_len = {
                let a = guest_slice(mem, &caller, a_ptr, a_len, 8192)?;
                let b = guest_slice(mem, &caller, b_ptr, b_len, 8192)?;
                a.len().saturating_add(b.len())
            };
            charge_fuel(&mut caller, total_len, 0)?;
            let eq = {
                let a = guest_slice(mem, &caller, a_ptr, a_len, 8192)?;
                let b = guest_slice(mem, &caller, b_ptr, b_len, 8192)?;
                a.len() == b.len() && openssl::memcmp::eq(a, b)
            };
            Ok(i32::from(eq))
        },
    )?;

    linker.func_wrap(
        MODULE,
        "host_log",
        |mut caller: Caller<'_, Host>, level: i32, msg_ptr: i32, msg_len: i32| -> Result<i32> {
            charge_fuel(&mut caller, 0, 0)?;
            if caller.data().logs.len() >= MAX_PLUGIN_LOGS {
                let host = caller.data_mut();
                host.dropped_logs = host.dropped_logs.saturating_add(1);
                return Ok(-1);
            }
            let raw = read_guest_bytes(&mut caller, msg_ptr, msg_len, 4096)?;
            let host = caller.data_mut();
            let text = String::from_utf8_lossy(&raw);
            let sanitized: String = truncate_utf8(&text, MAX_PLUGIN_LOG_BYTES)
                .chars()
                .map(|c| if c.is_control() && c != ' ' { ' ' } else { c })
                .collect();
            let lvl = u8::try_from(level.clamp(0, 4)).unwrap_or(2);
            host.logs.push((lvl, sanitized));
            Ok(0)
        },
    )?;

    linker.func_wrap(
        MODULE,
        "host_trace_attr",
        |mut caller: Caller<'_, Host>,
         k_ptr: i32,
         k_len: i32,
         v_ptr: i32,
         v_len: i32|
         -> Result<i32> {
            let k = read_guest_str(&mut caller, k_ptr, k_len, 64)?;
            let v = read_guest_str(&mut caller, v_ptr, v_len, 256)?;
            charge_fuel(&mut caller, k.len() + v.len(), 0)?;
            let host = caller.data_mut();
            if host.outcome.trace_attrs.len() >= MAX_TRACE_ATTRS {
                return Ok(-1);
            }
            host.outcome.trace_attrs.push((k, v));
            Ok(0)
        },
    )?;

    linker.func_wrap(
        MODULE,
        "sec_info",
        |mut caller: Caller<'_, Host>| -> Result<i64> {
            charge_fuel(&mut caller, 0, 0)?;
            let def = &caller.data().request.defense;
            let encoded = u64::from(def.score) | (u64::from(def.trapped) << 32);
            Ok(encoded as i64)
        },
    )?;

    linker.func_wrap(
        MODULE,
        "sec_has_tag",
        |mut caller: Caller<'_, Host>, ptr: i32, len: i32| -> Result<i32> {
            let tag = read_guest_str(&mut caller, ptr, len, 64)?;
            charge_fuel(&mut caller, tag.len(), 0)?;
            Ok(i32::from(caller.data().request.defense.tags.contains(&tag)))
        },
    )?;

    linker.func_wrap(
        MODULE,
        "host_metric_inc",
        |mut caller: Caller<'_, Host>, name_ptr: i32, name_len: i32, delta: i64| -> Result<i32> {
            ensure!(delta >= 0, "metric delta must be non-negative");
            let name = read_guest_str(&mut caller, name_ptr, name_len, 64)?;
            charge_fuel(&mut caller, name.len(), 0)?;
            let host = caller.data_mut();
            ensure!(
                host.plugin_config
                    .as_ref()
                    .is_some_and(|c| c.allowed_metrics.contains(name.as_str())),
                "plugin metric {name} is not declared in static allowlist"
            );
            ensure!(
                host.outcome.metrics.len() < 32,
                "too many metric updates per hook"
            );
            host.outcome.metrics.push((name, delta as u64));
            Ok(0)
        },
    )?;

    Ok(linker)
}

#[cfg(test)]
pub fn make_legacy_response_map(headers: &http::HeaderMap) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (k, v) in headers {
        if let Ok(s) = v.to_str() {
            map.insert(k.as_str().to_owned(), s.to_owned());
        }
    }
    map
}

#[cfg(test)]
pub(crate) struct V2TestModule<'a> {
    pub imports: Vec<(
        &'a str,
        &'a str,
        &'a [wasm_encoder::ValType],
        &'a [wasm_encoder::ValType],
    )>,
    pub export_memory: bool,
    pub mem_max: Option<u64>,
    pub tables: Vec<(u64, Option<u64>, wasm_encoder::RefType)>,
    pub global_i32: Option<i32>,
    pub start_body: Option<Vec<wasm_encoder::Instruction<'static>>>,
    pub passive_elem_fn: Option<u32>,
    pub passive_data: Option<&'a [u8]>,
    pub active_data: Option<&'a [u8]>,
    pub body: Vec<wasm_encoder::Instruction<'static>>,
    pub resp_body: Option<Vec<wasm_encoder::Instruction<'static>>>,
}

#[cfg(test)]
impl Default for V2TestModule<'_> {
    fn default() -> Self {
        Self {
            imports: Vec::new(),
            export_memory: true,
            mem_max: Some(4),
            tables: Vec::new(),
            global_i32: None,
            start_body: None,
            passive_elem_fn: None,
            passive_data: None,
            active_data: None,
            body: Vec::new(),
            resp_body: None,
        }
    }
}

#[cfg(test)]
impl V2TestModule<'_> {
    pub fn build(self) -> Vec<u8> {
        use wasm_encoder::{
            CodeSection, ConstExpr, CustomSection, DataCountSection, DataSection, ElementSection,
            Elements, EntityType, ExportKind, ExportSection, Function, FunctionSection,
            GlobalSection, GlobalType, ImportSection, Instruction as I, MemorySection, MemoryType,
            Module as WasmModule, StartSection, TableSection, TableType, TypeSection, ValType,
        };
        let mut m = WasmModule::new();
        let mut types = TypeSection::new();
        for (_, _, params, results) in &self.imports {
            types
                .ty()
                .function(params.iter().copied(), results.iter().copied());
        }
        let req_ty = self.imports.len() as u32;
        types.ty().function([], [ValType::I32]);
        let start_ty = req_ty + 1;
        if self.start_body.is_some() {
            types.ty().function([], []);
        }
        m.section(&types);

        if !self.imports.is_empty() {
            let mut imps = ImportSection::new();
            for (i, (md, name, _, _)) in self.imports.iter().enumerate() {
                imps.import(md, name, EntityType::Function(i as u32));
            }
            m.section(&imps);
        }

        let mut funcs = FunctionSection::new();
        funcs.function(req_ty);
        if self.resp_body.is_some() {
            funcs.function(req_ty);
        }
        if self.start_body.is_some() {
            funcs.function(start_ty);
        }
        m.section(&funcs);

        if !self.tables.is_empty() {
            let mut tbls = TableSection::new();
            for &(minimum, maximum, element_type) in &self.tables {
                tbls.table(TableType {
                    element_type,
                    table64: false,
                    minimum,
                    maximum,
                    shared: false,
                });
            }
            m.section(&tbls);
        }

        let mut mem = MemorySection::new();
        mem.memory(MemoryType {
            minimum: 1,
            maximum: self.mem_max,
            memory64: false,
            shared: false,
            page_size_log2: None,
        });
        m.section(&mem);

        if let Some(init) = self.global_i32 {
            let mut globals = GlobalSection::new();
            globals.global(
                GlobalType {
                    val_type: ValType::I32,
                    mutable: true,
                    shared: false,
                },
                &ConstExpr::i32_const(init),
            );
            m.section(&globals);
        }

        let req_idx = self.imports.len() as u32;
        let mut exps = ExportSection::new();
        if self.export_memory {
            exps.export("memory", ExportKind::Memory, 0);
        }
        exps.export("on_request", ExportKind::Func, req_idx);
        if self.resp_body.is_some() {
            exps.export("on_response", ExportKind::Func, req_idx + 1);
        }
        m.section(&exps);

        if self.start_body.is_some() {
            let start_idx = req_idx + 1 + u32::from(self.resp_body.is_some());
            m.section(&StartSection {
                function_index: start_idx,
            });
        }
        if let Some(fn_idx) = self.passive_elem_fn {
            let mut elems = ElementSection::new();
            elems.passive(Elements::Functions([fn_idx].as_slice().into()));
            m.section(&elems);
        }
        if self.passive_data.is_some() {
            m.section(&DataCountSection { count: 1 });
        }

        let mut code = CodeSection::new();
        let encode_fn = |insns: &[I<'static>]| {
            let mut f = Function::new([]);
            for ins in insns {
                f.instruction(ins);
            }
            f.instruction(&I::End);
            f
        };
        code.function(&encode_fn(&self.body));
        if let Some(resp) = &self.resp_body {
            code.function(&encode_fn(resp));
        }
        if let Some(start) = &self.start_body {
            code.function(&encode_fn(start));
        }
        m.section(&code);

        if self.active_data.is_some() || self.passive_data.is_some() {
            let mut ds = DataSection::new();
            if let Some(d) = self.active_data {
                ds.active(0, &ConstExpr::i32_const(0), d.iter().copied());
            }
            if let Some(d) = self.passive_data {
                ds.passive(d.iter().copied());
            }
            m.section(&ds);
        }
        m.section(&CustomSection {
            name: "rgnix.abi".into(),
            data: b"2".as_slice().into(),
        });
        m.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::script::{Compiler, PluginAbi, PluginConfig, RequestData, RequestHeaders};
    use std::sync::Arc;
    use wasm_encoder::{Instruction as I, RefType, ValType};

    fn build_v2_module(
        imports: &[(&str, &str, Vec<ValType>, Vec<ValType>)],
        data: &[u8],
        tables: &[(u64, Option<u64>, RefType)],
        req_body: Vec<I<'static>>,
        resp_body: Option<Vec<I<'static>>>,
    ) -> Vec<u8> {
        V2TestModule {
            imports: imports
                .iter()
                .map(|(m, n, p, r)| (*m, *n, p.as_slice(), r.as_slice()))
                .collect(),
            tables: tables.to_vec(),
            active_data: (!data.is_empty()).then_some(data),
            body: req_body,
            resp_body,
            ..Default::default()
        }
        .build()
    }

    #[test]
    fn v2_table_and_abi_budgets_enforce_sandbox_boundaries() -> Result<()> {
        let compiler = Compiler::for_runtime(2)?;
        // 1 funcref table with <= 2048 elements succeeds in v2.
        let ok_table = build_v2_module(
            &[(MODULE, "decide_pass", vec![], vec![ValType::I32])],
            b"",
            &[(16, Some(2048), RefType::FUNCREF)],
            vec![I::Call(0)],
            None,
        );
        let script = compiler.from_bytes(&ok_table, true)?;
        assert_eq!(script.abi, PluginAbi::V2);
        assert!(matches!(
            script.request(RequestData::default())?.1.decision,
            Decision::Pass
        ));

        // 2 tables or > 2048 elements rejected.
        let two_tables = build_v2_module(
            &[],
            b"",
            &[
                (1, Some(1), RefType::FUNCREF),
                (1, Some(1), RefType::FUNCREF),
            ],
            vec![I::I32Const(0)],
            None,
        );
        assert!(compiler.from_bytes(&two_tables, true).is_err());

        let big_table = build_v2_module(
            &[],
            b"",
            &[(1, Some(2049), RefType::FUNCREF)],
            vec![I::I32Const(0)],
            None,
        );
        assert!(compiler.from_bytes(&big_table, true).is_err());

        // Mixing rgnix_v1 and rgnix_v2 imports must fail load-time validation.
        let mixed = build_v2_module(
            &[
                (MODULE, "decide_pass", vec![], vec![ValType::I32]),
                ("rgnix_v1", "route.pass", vec![], vec![ValType::I64]),
            ],
            b"",
            &[],
            vec![I::Call(0)],
            None,
        );
        assert!(compiler.from_bytes(&mixed, true).is_err());
        Ok(())
    }

    #[test]
    fn v2_config_lookup_structured_reply_multi_headers_crypto_and_phase_ctx() -> Result<()> {
        let compiler = Compiler::for_runtime(2)?;
        // Memory layout at offset 0:
        // 0..7: "vip-key"
        // 16..34: "x-served-by-cookie"
        // 48..54: "pool-a"
        // 64..74: "x-set-hdr\0" -> "cookie" (64..70)
        // 80..91: "canary_hits"
        // 96..101: "hello"
        let mut mem = vec![0u8; 512];
        mem[0..7].copy_from_slice(b"vip-key");
        mem[16..26].copy_from_slice(b"set-cookie");
        mem[32..38].copy_from_slice(b"pool-a");
        mem[48..59].copy_from_slice(b"canary_hits");
        mem[64..69].copy_from_slice(b"hello");
        mem[80..85].copy_from_slice(b"a=1; ");
        mem[96..100].copy_from_slice(b"ctx1");

        // Imports:
        // 0: config_lookup(key_ptr, key_len, out_ptr, out_cap) -> i64
        // 1: req_edit_header(k_p, k_l, v_p, v_l, mode) -> i32
        // 2: phase_ctx_set(ptr, len) -> i32
        // 3: host_metric_inc(name_ptr, name_len, delta) -> i32
        // 4: host_trace_attr(k_ptr, k_len, v_ptr, v_l) -> i32
        // 5: host_log(lvl, msg_ptr, msg_len) -> i32
        // 6: decide_proxy(b_ptr, b_len, r_ptr, r_len) -> i32
        // 7: phase_ctx_get(out_ptr, out_cap) -> i64
        // 8: resp_edit_header(k_p, k_l, v_p, v_l, mode) -> i32
        let imports = [
            (
                MODULE,
                "config_lookup",
                vec![ValType::I32, ValType::I32, ValType::I32, ValType::I32],
                vec![ValType::I64],
            ),
            (
                MODULE,
                "req_edit_header",
                vec![
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                ],
                vec![ValType::I32],
            ),
            (
                MODULE,
                "phase_ctx_set",
                vec![ValType::I32, ValType::I32],
                vec![ValType::I32],
            ),
            (
                MODULE,
                "host_metric_inc",
                vec![ValType::I32, ValType::I32, ValType::I64],
                vec![ValType::I32],
            ),
            (
                MODULE,
                "host_trace_attr",
                vec![ValType::I32, ValType::I32, ValType::I32, ValType::I32],
                vec![ValType::I32],
            ),
            (
                MODULE,
                "host_log",
                vec![ValType::I32, ValType::I32, ValType::I32],
                vec![ValType::I32],
            ),
            (
                MODULE,
                "decide_proxy",
                vec![ValType::I32, ValType::I32, ValType::I32, ValType::I32],
                vec![ValType::I32],
            ),
            (
                MODULE,
                "phase_ctx_get",
                vec![ValType::I32, ValType::I32],
                vec![ValType::I64],
            ),
            (
                MODULE,
                "resp_edit_header",
                vec![
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                ],
                vec![ValType::I32],
            ),
        ];

        // on_request:
        // - config_lookup("vip-key") into offset 256 (writes 6 bytes "canary" -> returns 6)
        // - append request header "set-cookie": "a=1; "
        // - phase_ctx_set("ctx1")
        // - host_metric_inc("canary_hits", 2)
        // - host_trace_attr("vip-key", "hello")
        // - host_log(2, "hello")
        // - decide_proxy(out_ptr=256, len=6, reason="pool-a")
        let req_ops = vec![
            I::I32Const(0),
            I::I32Const(7),
            I::I32Const(256),
            I::I32Const(64),
            I::Call(0),
            I::Drop,
            I::I32Const(16),
            I::I32Const(10),
            I::I32Const(80),
            I::I32Const(5),
            I::I32Const(1),
            I::Call(1),
            I::Drop,
            I::I32Const(96),
            I::I32Const(4),
            I::Call(2),
            I::Drop,
            I::I32Const(48),
            I::I32Const(11),
            I::I64Const(2),
            I::Call(3),
            I::Drop,
            I::I32Const(0),
            I::I32Const(7),
            I::I32Const(64),
            I::I32Const(5),
            I::Call(4),
            I::Drop,
            I::I32Const(2),
            I::I32Const(64),
            I::I32Const(5),
            I::Call(5),
            I::Drop,
            I::I32Const(256),
            I::I32Const(6),
            I::I32Const(32),
            I::I32Const(6),
            I::Call(6),
        ];
        // on_response:
        // - phase_ctx_get into 320 (4 bytes "ctx1")
        // - resp_edit_header("set-cookie", value_ptr=320, len=4, append=1)
        let resp_ops = vec![
            I::I32Const(320),
            I::I32Const(64),
            I::Call(7),
            I::Drop,
            I::I32Const(16),
            I::I32Const(10),
            I::I32Const(320),
            I::I32Const(4),
            I::I32Const(1),
            I::Call(8),
            I::Drop,
            I::I32Const(0),
        ];
        let wasm = build_v2_module(&imports, &mem, &[], req_ops, Some(resp_ops));
        let script = compiler.from_bytes(&wasm, true)?;

        let cfg = Arc::new(
            PluginConfig::from_json_bytes(br#"{"vip-key":"canary"}"#)?
                .with_policy(&["canary_hits".into()], None)?,
        );
        let req = Arc::new(RequestData {
            headers: RequestHeaders::from_multi(BTreeMap::from([(
                "cookie".into(),
                vec!["a=1".into(), "b=2".into()],
            )])),
            now_ms: 1_700_000_000_000,
            scheme: "https".into(),
            ..Default::default()
        });
        let (exec, outcome) = script.request_with_config(req, Some(cfg.clone()))?;
        drop(exec); // Release Store before on_response!
        assert!(matches!(outcome.decision, Decision::Proxy(ref b) if b == "canary"));
        assert_eq!(outcome.phase_ctx.as_deref(), Some(b"ctx1".as_slice()));
        assert_eq!(
            outcome.edits.headers,
            vec![HeaderOp::Append("set-cookie".into(), "a=1; ".into())]
        );
        assert_eq!(outcome.logs, vec![(2, "hello".into())]);
        assert_eq!(outcome.metrics, vec![("canary_hits".into(), 2)]);
        assert!(
            outcome
                .trace_attrs
                .contains(&("rgnix.plugin.reason".into(), "pool-a".into()))
        );

        // Decoupled two-phase on_response consumes phase_ctx without keeping on_request Store!
        let resp_out = script.response_stateless(
            200,
            &http::HeaderMap::new(),
            outcome.phase_ctx.as_deref(),
            Some(cfg),
        )?;
        assert_eq!(
            resp_out.edits,
            vec![HeaderOp::Append("set-cookie".into(), "ctx1".into())]
        );
        Ok(())
    }

    #[test]
    fn v2_reply_blocks_transport_headers_and_crypto_primitives_match_openssl() -> Result<()> {
        let compiler = Compiler::for_runtime(2)?;
        let mut mem = vec![0u8; 512];
        // key="secret" (0..6), msg="payload" (16..23)
        // header name="transfer-encoding" (32..49), val="chunked" (64..71)
        // header name="content-type" (80..92), val="application/json" (96..112)
        // body=b"{\"ok\":true}" (128..139)
        mem[0..6].copy_from_slice(b"secret");
        mem[16..23].copy_from_slice(b"payload");
        mem[32..49].copy_from_slice(b"transfer-encoding");
        mem[64..71].copy_from_slice(b"chunked");
        mem[80..92].copy_from_slice(b"content-type");
        mem[96..112].copy_from_slice(b"application/json");
        mem[128..139].copy_from_slice(br#"{"ok":true}"#);

        // Build valid reply + hmac + sha256 + constant_time_eq.
        let imports_ok = [
            (
                MODULE,
                "host_hmac_sha256",
                vec![
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                ],
                vec![ValType::I32],
            ),
            (
                MODULE,
                "host_constant_time_eq",
                vec![ValType::I32, ValType::I32, ValType::I32, ValType::I32],
                vec![ValType::I32],
            ),
            (
                MODULE,
                "decide_reply_begin",
                vec![ValType::I32, ValType::I32, ValType::I32],
                vec![ValType::I32],
            ),
            (
                MODULE,
                "decide_reply_header",
                vec![
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                ],
                vec![ValType::I32],
            ),
            (
                MODULE,
                "decide_reply_body",
                vec![ValType::I32, ValType::I32],
                vec![ValType::I32],
            ),
        ];
        // Compute hmac into offset 200 (32 bytes), decide_reply_begin(401), header("content-type", "application/json"), body=offset 200 (32 bytes)!
        let ops_ok = vec![
            I::I32Const(0),
            I::I32Const(6),
            I::I32Const(16),
            I::I32Const(7),
            I::I32Const(200),
            I::Call(0),
            I::Drop,
            I::I32Const(401),
            I::I32Const(0),
            I::I32Const(0),
            I::Call(2),
            I::Drop,
            I::I32Const(80),
            I::I32Const(12),
            I::I32Const(96),
            I::I32Const(16),
            I::I32Const(0),
            I::Call(3),
            I::Drop,
            I::I32Const(200),
            I::I32Const(32),
            I::Call(4),
            I::Drop,
            I::I32Const(2),
        ];
        let wasm_ok = build_v2_module(&imports_ok, &mem, &[], ops_ok, None);
        let script_ok = compiler.from_bytes(&wasm_ok, true)?;
        let (_, out) = script_ok.request(RequestData::default())?;
        let pkey = PKey::hmac(b"secret")?;
        let mut signer = Signer::new(MessageDigest::sha256(), &pkey)?;
        signer.update(b"payload")?;
        let expected_hmac = signer.sign_to_vec()?;
        assert!(matches!(
            out.decision,
            Decision::Reply { status: 401, ref headers, ref body, .. }
            if headers == &[("content-type".into(), "application/json".into(), false)]
                && body == &expected_hmac
        ));

        // Attempt to inject Transfer-Encoding in reply header must trap.
        let ops_bad = vec![
            I::I32Const(200),
            I::I32Const(0),
            I::I32Const(0),
            I::Call(2),
            I::Drop,
            I::I32Const(32),
            I::I32Const(17),
            I::I32Const(64),
            I::I32Const(7),
            I::I32Const(0),
            I::Call(3),
        ];
        let wasm_bad = build_v2_module(&imports_ok, &mem, &[], ops_bad, None);
        let script_bad = compiler.from_bytes(&wasm_bad, true)?;
        assert!(script_bad.request(RequestData::default()).is_err());
        Ok(())
    }

    #[test]
    fn worker_reuse_pool_resets_unexported_globals_memory_and_discards_traps_or_growth()
    -> Result<()> {
        use wasm_encoder::{BlockType, MemArg};

        let compiler = Compiler::for_runtime(2)?;
        // Module with an UNEXPORTED mutable i32 global (initialized to 7) and 1 page initial memory (mem[0]=7).
        // If query == "grow": calls memory.grow(5) (>256KiB) -> must discard Store on return.
        // If query == "trap": executes unreachable -> must discard Store cleanly.
        // Otherwise: checks mem[0]==7, global0==7, mem_size==1, then dirties mem[0]=99, global0=99, returns Pass.
        let addr0 = MemArg {
            offset: 0,
            align: 0,
            memory_index: 0,
        };
        let addr_qlen = MemArg {
            offset: 13 + 256,
            align: 0,
            memory_index: 0,
        };
        let wasm = V2TestModule {
            imports: vec![
                (MODULE, "decide_pass", &[], &[ValType::I32]),
                (
                    MODULE,
                    "req_meta",
                    &[ValType::I32, ValType::I32],
                    &[ValType::I64],
                ),
            ],
            mem_max: Some(16),
            global_i32: Some(7),
            active_data: Some(&[7u8]),
            body: vec![
                // Verify mem[0] == 7, global0 == 7, memory.size == 1 (else trap!).
                I::I32Const(0),
                I::I32Load8U(addr0),
                I::I32Const(7),
                I::I32Ne,
                I::If(BlockType::Empty),
                I::Unreachable,
                I::End,
                I::GlobalGet(0),
                I::I32Const(7),
                I::I32Ne,
                I::If(BlockType::Empty),
                I::Unreachable,
                I::End,
                I::MemorySize(0),
                I::I32Const(1),
                I::I32Ne,
                I::If(BlockType::Empty),
                I::Unreachable,
                I::End,
                // Read req_meta into offset 256 -> byte 13..15 is query len; query[0] == 't' or 'g'
                I::I32Const(256),
                I::I32Const(256),
                I::Call(1),
                I::Drop,
                // Dirty both linear memory and unexported mutable global!
                I::I32Const(0),
                I::I32Const(99),
                I::I32Store8(addr0),
                I::I32Const(99),
                I::GlobalSet(0),
                // Branch on first byte of query at offset 256+19 if query len > 0
                I::I32Const(0),
                I::I32Load16U(addr_qlen),
                I::If(BlockType::Empty),
                I::I32Const(256 + 19),
                I::I32Load8U(addr0),
                I::I32Const(i32::from(b't')),
                I::I32Eq,
                I::If(BlockType::Empty),
                I::Unreachable,
                I::End,
                I::I32Const(256 + 19),
                I::I32Load8U(addr0),
                I::I32Const(i32::from(b'g')),
                I::I32Eq,
                I::If(BlockType::Empty),
                I::I32Const(5),
                I::MemoryGrow(0),
                I::Drop,
                I::End,
                I::End,
                I::Call(0),
            ],
            ..Default::default()
        }
        .build();

        let script = compiler.from_bytes(&wasm, true)?;
        assert!(script.reuse_template.is_some());

        for i in 0..20 {
            let query = match i % 5 {
                3 => "grow",
                4 => "trap",
                _ => "",
            };
            let req = Arc::new(RequestData {
                query: query.into(),
                ..Default::default()
            });
            let res = script.eval_request_fast(req, None);
            if query == "trap" {
                assert!(res.is_err());
            } else {
                assert!(matches!(res?.decision, Decision::Pass));
            }
        }
        // After traps & memory.grow, the next request must still see clean state (7, 7, size 1).
        assert!(matches!(
            script.eval_request_fast(Arc::default(), None)?.decision,
            Decision::Pass
        ));
        Ok(())
    }

    #[test]
    fn hmac_sha256_any_key_matches_openssl_across_key_lengths() -> Result<()> {
        let msg = b"the quick brown fox jumps over the lazy dog";
        for key_len in [1usize, 6, 32, 64, 65, 128, 200] {
            let key: Vec<u8> = (0..key_len)
                .map(|i| (i as u8).wrapping_mul(31).wrapping_add(7))
                .collect();
            let got = hmac_sha256_any_key(&key, msg);
            let pkey = PKey::hmac(&key)?;
            let mut signer = Signer::new(MessageDigest::sha256(), &pkey)?;
            signer.update(msg)?;
            let expected = signer.sign_to_vec()?;
            assert_eq!(
                got.as_slice(),
                expected.as_slice(),
                "mismatch at key_len={key_len}"
            );
        }
        // RFC 2104 empty-key HMAC-SHA256("", "") == b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad
        let empty = hmac_sha256_any_key(b"", b"");
        let empty_hex: String = empty.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            empty_hex,
            "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad"
        );
        Ok(())
    }

    #[test]
    fn wasm_v2_decide_reply_header_enforces_protected_headers_capability() -> Result<()> {
        let compiler = Compiler::for_runtime(2)?;
        let imports = vec![
            (
                MODULE,
                "decide_reply_begin",
                vec![ValType::I32, ValType::I32, ValType::I32],
                vec![ValType::I32],
            ),
            (
                MODULE,
                "decide_reply_header",
                vec![
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                ],
                vec![ValType::I32],
            ),
        ];

        let run_with_reply_header =
            |hdr_name: &str, hdr_val: &str| -> Result<crate::script::RequestOutcome> {
                let mut mem = vec![0u8; 256];
                mem[0..hdr_name.len()].copy_from_slice(hdr_name.as_bytes());
                mem[128..128 + hdr_val.len()].copy_from_slice(hdr_val.as_bytes());
                let ops = vec![
                    I::I32Const(200),
                    I::I32Const(0),
                    I::I32Const(0),
                    I::Call(0),
                    I::Drop,
                    I::I32Const(0),
                    I::I32Const(hdr_name.len() as i32),
                    I::I32Const(128),
                    I::I32Const(hdr_val.len() as i32),
                    I::I32Const(0),
                    I::Call(1),
                    I::Drop,
                    I::I32Const(2),
                ];
                let wasm = build_v2_module(&imports, &mem, &[], ops, None);
                let script = compiler.from_bytes(&wasm, true)?;
                Ok(script.request(RequestData::default())?.1)
            };

        let caps = crate::model::ScriptCapabilities {
            allow_reply: true,
            protected_headers: vec!["Set-Cookie".into(), "x-internal-*".into()],
            ..Default::default()
        };

        // 1. Built-in x-rgnix-* header via decide_reply_header MUST be rejected.
        let rgnix_out = run_with_reply_header("x-rgnix-variant", "canary")?;
        let rgnix_err = caps
            .validate_request_outcome(&rgnix_out, |_| true)
            .expect_err("x-rgnix-* reply header must be rejected")
            .to_string();
        assert!(rgnix_err.contains("protected reply header"), "{rgnix_err}");

        // 2. Configured exact protectedHeaders entry (case-insensitive) MUST be rejected.
        let cookie_out = run_with_reply_header("set-cookie", "sid=hijacked")?;
        let cookie_err = caps
            .validate_request_outcome(&cookie_out, |_| true)
            .expect_err("Set-Cookie reply header must be rejected")
            .to_string();
        assert!(
            cookie_err.contains("protected reply header"),
            "{cookie_err}"
        );

        // 3. Configured prefix wildcard protectedHeaders entry MUST be rejected.
        let prefix_out = run_with_reply_header("X-Internal-Auth", "1")?;
        assert!(
            caps.validate_request_outcome(&prefix_out, |_| true)
                .is_err()
        );

        // 4. Ordinary non-protected reply header remains allowed.
        let ok_out = run_with_reply_header("x-custom-ok", "yes")?;
        caps.validate_request_outcome(&ok_out, |_| true)?;
        Ok(())
    }
}

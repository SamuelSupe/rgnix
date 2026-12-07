//! Idiomatic `#![no_std]` (with optional `alloc`) bindings for the `rgnix_v2` Wasm plugin ABI.

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "alloc")]
use alloc::{string::String, vec::Vec};

pub mod raw {
    #[link(wasm_import_module = "rgnix_v2")]
    extern "C" {
        pub fn req_meta(out_ptr: i32, out_cap: i32) -> i64;
        pub fn req_header_count(name_ptr: i32, name_len: i32) -> i64;
        pub fn req_header_get(
            name_ptr: i32,
            name_len: i32,
            idx: i32,
            out_ptr: i32,
            out_cap: i32,
        ) -> i64;
        pub fn req_arg_get(name_ptr: i32, name_len: i32, out_ptr: i32, out_cap: i32) -> i64;
        pub fn req_cookie_get(name_ptr: i32, name_len: i32, out_ptr: i32, out_cap: i32) -> i64;
        pub fn req_claim_get(name_ptr: i32, name_len: i32, out_ptr: i32, out_cap: i32) -> i64;
        pub fn req_body_info() -> i64;
        pub fn req_body_read(offset: i32, out_ptr: i32, out_cap: i32) -> i64;
        pub fn req_set_path(ptr: i32, len: i32) -> i32;
        pub fn req_set_query(ptr: i32, len: i32) -> i32;
        pub fn req_edit_header(
            name_ptr: i32,
            name_len: i32,
            val_ptr: i32,
            val_len: i32,
            mode: i32,
        ) -> i32;
        pub fn config_read(offset: i32, out_ptr: i32, out_cap: i32) -> i64;
        pub fn config_lookup(key_ptr: i32, key_len: i32, out_ptr: i32, out_cap: i32) -> i64;
        pub fn decide_pass() -> i32;
        pub fn decide_proxy(
            backend_ptr: i32,
            backend_len: i32,
            reason_ptr: i32,
            reason_len: i32,
        ) -> i32;
        pub fn decide_reply_begin(status: i32, reason_ptr: i32, reason_len: i32) -> i32;
        pub fn decide_reply_header(
            name_ptr: i32,
            name_len: i32,
            val_ptr: i32,
            val_len: i32,
            append: i32,
        ) -> i32;
        pub fn decide_reply_body(body_ptr: i32, body_len: i32) -> i32;
        pub fn resp_status() -> i32;
        pub fn resp_header_count(name_ptr: i32, name_len: i32) -> i64;
        pub fn resp_header_get(
            name_ptr: i32,
            name_len: i32,
            idx: i32,
            out_ptr: i32,
            out_cap: i32,
        ) -> i64;
        pub fn resp_edit_header(
            name_ptr: i32,
            name_len: i32,
            val_ptr: i32,
            val_len: i32,
            mode: i32,
        ) -> i32;
        pub fn phase_ctx_set(ptr: i32, len: i32) -> i32;
        pub fn phase_ctx_get(out_ptr: i32, out_cap: i32) -> i64;
        pub fn host_regex_match(
            text_ptr: i32,
            text_len: i32,
            pat_ptr: i32,
            pat_len: i32,
        ) -> i32;
        pub fn host_hmac_sha256(
            key_ptr: i32,
            key_len: i32,
            msg_ptr: i32,
            msg_len: i32,
            out32_ptr: i32,
        ) -> i32;
        pub fn host_sha256(msg_ptr: i32, msg_len: i32, out32_ptr: i32) -> i32;
        pub fn host_constant_time_eq(
            a_ptr: i32,
            a_len: i32,
            b_ptr: i32,
            b_len: i32,
        ) -> i32;
        pub fn host_log(level: i32, msg_ptr: i32, msg_len: i32) -> i32;
        pub fn host_trace_attr(k_ptr: i32, k_len: i32, v_ptr: i32, v_len: i32) -> i32;
        pub fn host_metric_inc(name_ptr: i32, name_len: i32, delta: i64) -> i32;
    }
}

#[inline]
fn decode_slice_ret<'a>(ret: i64, buf: &'a [u8]) -> Option<&'a [u8]> {
    if ret < 0 {
        return None;
    }
    let n = (ret as usize).min(buf.len());
    Some(&buf[..n])
}

#[cfg(feature = "alloc")]
#[inline]
fn read_alloc(mut call: impl FnMut(*mut u8, usize) -> i64) -> Option<Vec<u8>> {
    let mut stack = [0u8; 256];
    let ret = call(stack.as_mut_ptr(), stack.len());
    if ret == -1 {
        return None;
    }
    if ret >= 0 {
        let n = (ret as usize).min(stack.len());
        return Some(stack[..n].to_vec());
    }
    let needed = (-(ret + 2)) as usize;
    let mut buf = alloc::vec![0u8; needed];
    let ret2 = call(buf.as_mut_ptr(), buf.len());
    if ret2 < 0 {
        return None;
    }
    buf.truncate(ret2 as usize);
    Some(buf)
}

#[cfg(feature = "alloc")]
#[inline]
fn read_alloc_str(call: impl FnMut(*mut u8, usize) -> i64) -> Option<String> {
    read_alloc(call).and_then(|v| String::from_utf8(v).ok())
}

pub struct RequestMeta<'a> {
    pub now_ms: u64,
    pub is_https: bool,
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub host: &'a str,
    pub remote_addr: &'a str,
}

impl<'a> RequestMeta<'a> {
    pub fn read_into(buf: &'a mut [u8]) -> Option<Self> {
        let ret = unsafe { raw::req_meta(buf.as_mut_ptr() as i32, buf.len() as i32) };
        let frame = decode_slice_ret(ret, buf)?;
        if frame.len() < 19 {
            return None;
        }
        let now_ms = u64::from_le_bytes(frame[0..8].try_into().ok()?);
        let is_https = frame[8] != 0;
        let m_len = u16::from_le_bytes(frame[9..11].try_into().ok()?) as usize;
        let p_len = u16::from_le_bytes(frame[11..13].try_into().ok()?) as usize;
        let q_len = u16::from_le_bytes(frame[13..15].try_into().ok()?) as usize;
        let h_len = u16::from_le_bytes(frame[15..17].try_into().ok()?) as usize;
        let r_len = u16::from_le_bytes(frame[17..19].try_into().ok()?) as usize;
        let mut off = 19usize;
        let method = core::str::from_utf8(frame.get(off..off + m_len)?).ok()?;
        off += m_len;
        let path = core::str::from_utf8(frame.get(off..off + p_len)?).ok()?;
        off += p_len;
        let query = core::str::from_utf8(frame.get(off..off + q_len)?).ok()?;
        off += q_len;
        let host = core::str::from_utf8(frame.get(off..off + h_len)?).ok()?;
        off += h_len;
        let remote_addr = core::str::from_utf8(frame.get(off..off + r_len)?).ok()?;
        Some(Self {
            now_ms,
            is_https,
            method,
            path,
            query,
            host,
            remote_addr,
        })
    }

    pub fn remote_addr_hash(&self) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in self.remote_addr.as_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h
    }
}

pub struct Request;

impl Request {
    #[inline]
    pub fn header_into<'a>(name: &str, idx: usize, buf: &'a mut [u8]) -> Option<&'a str> {
        let ret = unsafe {
            raw::req_header_get(
                name.as_ptr() as i32,
                name.len() as i32,
                idx as i32,
                buf.as_mut_ptr() as i32,
                buf.len() as i32,
            )
        };
        decode_slice_ret(ret, buf).and_then(|s| core::str::from_utf8(s).ok())
    }

    #[inline]
    pub fn header_count(name: &str) -> usize {
        let n = unsafe { raw::req_header_count(name.as_ptr() as i32, name.len() as i32) };
        if n < 0 { 0 } else { n as usize }
    }

    #[cfg(feature = "alloc")]
    #[inline]
    pub fn header(name: &str) -> Option<String> {
        read_alloc_str(|p, c| unsafe {
            raw::req_header_get(
                name.as_ptr() as i32,
                name.len() as i32,
                0,
                p as i32,
                c as i32,
            )
        })
    }

    #[cfg(feature = "alloc")]
    pub fn headers_all(name: &str) -> Vec<String> {
        let count = Self::header_count(name);
        let mut out = Vec::with_capacity(count);
        for idx in 0..count {
            if let Some(val) = read_alloc_str(|p, c| unsafe {
                raw::req_header_get(
                    name.as_ptr() as i32,
                    name.len() as i32,
                    idx as i32,
                    p as i32,
                    c as i32,
                )
            }) {
                out.push(val);
            }
        }
        out
    }

    #[cfg(feature = "alloc")]
    #[inline]
    pub fn path() -> String {
        let mut buf = [0u8; 512];
        if let Some(meta) = RequestMeta::read_into(&mut buf) {
            return String::from(meta.path);
        }
        if let Some(vec) = read_alloc(|p, c| unsafe { raw::req_meta(p as i32, c as i32) }) {
            let mut slice = vec;
            if slice.len() >= 19 {
                let m_len = u16::from_le_bytes([slice[9], slice[10]]) as usize;
                let p_len = u16::from_le_bytes([slice[11], slice[12]]) as usize;
                let start = 19 + m_len;
                if let Some(bytes) = slice.get(start..start + p_len) {
                    if let Ok(s) = core::str::from_utf8(bytes) {
                        return String::from(s);
                    }
                }
            }
            let _ = &mut slice;
        }
        String::new()
    }

    #[inline]
    pub fn arg_into<'a>(name: &str, buf: &'a mut [u8]) -> Option<&'a str> {
        let ret = unsafe {
            raw::req_arg_get(
                name.as_ptr() as i32,
                name.len() as i32,
                buf.as_mut_ptr() as i32,
                buf.len() as i32,
            )
        };
        decode_slice_ret(ret, buf).and_then(|s| core::str::from_utf8(s).ok())
    }

    #[inline]
    pub fn cookie_into<'a>(name: &str, buf: &'a mut [u8]) -> Option<&'a str> {
        let ret = unsafe {
            raw::req_cookie_get(
                name.as_ptr() as i32,
                name.len() as i32,
                buf.as_mut_ptr() as i32,
                buf.len() as i32,
            )
        };
        decode_slice_ret(ret, buf).and_then(|s| core::str::from_utf8(s).ok())
    }

    #[inline]
    pub fn claim_into<'a>(name: &str, buf: &'a mut [u8]) -> Option<&'a str> {
        let ret = unsafe {
            raw::req_claim_get(
                name.as_ptr() as i32,
                name.len() as i32,
                buf.as_mut_ptr() as i32,
                buf.len() as i32,
            )
        };
        decode_slice_ret(ret, buf).and_then(|s| core::str::from_utf8(s).ok())
    }

    #[inline]
    pub fn body_info() -> Option<(usize, bool)> {
        let info = unsafe { raw::req_body_info() };
        if info < 0 {
            return None;
        }
        let u = info as u64;
        Some(((u & 0xffff_ffff) as usize, ((u >> 32) & 1) != 0))
    }

    #[inline]
    pub fn read_body_into<'a>(offset: usize, buf: &'a mut [u8]) -> &'a [u8] {
        let n = unsafe {
            raw::req_body_read(offset as i32, buf.as_mut_ptr() as i32, buf.len() as i32)
        };
        if n <= 0 {
            &[]
        } else {
            &buf[..(n as usize).min(buf.len())]
        }
    }

    #[inline]
    pub fn set_path(path: &str) {
        unsafe {
            raw::req_set_path(path.as_ptr() as i32, path.len() as i32);
        }
    }

    #[inline]
    pub fn set_query(query: &str) {
        unsafe {
            raw::req_set_query(query.as_ptr() as i32, query.len() as i32);
        }
    }

    #[inline]
    pub fn set_header(name: &str, value: &str) {
        unsafe {
            raw::req_edit_header(
                name.as_ptr() as i32,
                name.len() as i32,
                value.as_ptr() as i32,
                value.len() as i32,
                0,
            );
        }
    }

    #[inline]
    pub fn append_header(name: &str, value: &str) {
        unsafe {
            raw::req_edit_header(
                name.as_ptr() as i32,
                name.len() as i32,
                value.as_ptr() as i32,
                value.len() as i32,
                1,
            );
        }
    }

    #[inline]
    pub fn remove_header(name: &str) {
        unsafe {
            raw::req_edit_header(name.as_ptr() as i32, name.len() as i32, 0, 0, 2);
        }
    }

    #[inline]
    pub fn set_phase_ctx(ctx: &[u8]) {
        unsafe {
            raw::phase_ctx_set(ctx.as_ptr() as i32, ctx.len() as i32);
        }
    }
}

pub struct Response;

impl Response {
    #[inline]
    pub fn status() -> u16 {
        unsafe { raw::resp_status() as u16 }
    }

    #[inline]
    pub fn header_count(name: &str) -> usize {
        let n = unsafe { raw::resp_header_count(name.as_ptr() as i32, name.len() as i32) };
        if n < 0 { 0 } else { n as usize }
    }

    #[inline]
    pub fn header_into<'a>(name: &str, idx: usize, buf: &'a mut [u8]) -> Option<&'a str> {
        let ret = unsafe {
            raw::resp_header_get(
                name.as_ptr() as i32,
                name.len() as i32,
                idx as i32,
                buf.as_mut_ptr() as i32,
                buf.len() as i32,
            )
        };
        decode_slice_ret(ret, buf).and_then(|s| core::str::from_utf8(s).ok())
    }

    #[inline]
    pub fn set_header(name: &str, value: &str) {
        unsafe {
            raw::resp_edit_header(
                name.as_ptr() as i32,
                name.len() as i32,
                value.as_ptr() as i32,
                value.len() as i32,
                0,
            );
        }
    }

    #[inline]
    pub fn append_header(name: &str, value: &str) {
        unsafe {
            raw::resp_edit_header(
                name.as_ptr() as i32,
                name.len() as i32,
                value.as_ptr() as i32,
                value.len() as i32,
                1,
            );
        }
    }

    #[inline]
    pub fn remove_header(name: &str) {
        unsafe {
            raw::resp_edit_header(name.as_ptr() as i32, name.len() as i32, 0, 0, 2);
        }
    }

    #[inline]
    pub fn phase_ctx_into<'a>(buf: &'a mut [u8]) -> Option<&'a [u8]> {
        let ret = unsafe { raw::phase_ctx_get(buf.as_mut_ptr() as i32, buf.len() as i32) };
        decode_slice_ret(ret, buf)
    }

    #[cfg(feature = "alloc")]
    #[inline]
    pub fn phase_ctx() -> Option<Vec<u8>> {
        read_alloc(|p, c| unsafe { raw::phase_ctx_get(p as i32, c as i32) })
    }
}

pub struct Config;

impl Config {
    #[inline]
    pub fn lookup_into<'a>(key: &str, buf: &'a mut [u8]) -> Option<&'a str> {
        let ret = unsafe {
            raw::config_lookup(
                key.as_ptr() as i32,
                key.len() as i32,
                buf.as_mut_ptr() as i32,
                buf.len() as i32,
            )
        };
        decode_slice_ret(ret, buf).and_then(|s| core::str::from_utf8(s).ok())
    }

    #[cfg(feature = "alloc")]
    #[inline]
    pub fn lookup(key: &str) -> Option<String> {
        read_alloc_str(|p, c| unsafe {
            raw::config_lookup(key.as_ptr() as i32, key.len() as i32, p as i32, c as i32)
        })
    }

    #[cfg(feature = "alloc")]
    #[inline]
    pub fn raw() -> Option<Vec<u8>> {
        read_alloc(|p, c| unsafe { raw::config_read(0, p as i32, c as i32) })
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Decision(i32);

impl Decision {
    #[inline]
    pub fn pass() -> Self {
        Self(unsafe { raw::decide_pass() })
    }

    #[inline]
    pub fn proxy(backend: &str) -> ProxyBuilder<'_> {
        ProxyBuilder {
            backend,
            reason: "",
        }
    }

    #[inline]
    pub fn code(self) -> i32 {
        self.0
    }
}

pub struct ProxyBuilder<'a> {
    backend: &'a str,
    reason: &'a str,
}

impl<'a> ProxyBuilder<'a> {
    #[inline]
    pub fn reason(mut self, reason: &'a str) -> Self {
        self.reason = reason;
        self
    }

    #[inline]
    pub fn build(self) -> Decision {
        Decision(unsafe {
            raw::decide_proxy(
                self.backend.as_ptr() as i32,
                self.backend.len() as i32,
                self.reason.as_ptr() as i32,
                self.reason.len() as i32,
            )
        })
    }
}

impl From<ProxyBuilder<'_>> for Decision {
    #[inline]
    fn from(b: ProxyBuilder<'_>) -> Self {
        b.build()
    }
}

pub struct Reply {
    committed: bool,
}

impl Reply {
    #[inline]
    pub fn new(status: u16, body: &[u8]) -> Self {
        unsafe {
            raw::decide_reply_begin(i32::from(status), 0, 0);
            raw::decide_reply_body(body.as_ptr() as i32, body.len() as i32);
        }
        Self { committed: true }
    }

    #[inline]
    pub fn text(status: u16, body: &str) -> Self {
        Self::new(status, body.as_bytes())
    }

    #[inline]
    pub fn json(status: u16, body: &[u8]) -> Self {
        Self::new(status, body).header("content-type", "application/json")
    }

    #[inline]
    pub fn redirect(status: u16, location: &str) -> Self {
        Self::new(status, b"").header("location", location)
    }

    #[inline]
    pub fn header(self, name: &str, value: &str) -> Self {
        unsafe {
            raw::decide_reply_header(
                name.as_ptr() as i32,
                name.len() as i32,
                value.as_ptr() as i32,
                value.len() as i32,
                0,
            );
        }
        self
    }

    #[inline]
    pub fn append_header(self, name: &str, value: &str) -> Self {
        unsafe {
            raw::decide_reply_header(
                name.as_ptr() as i32,
                name.len() as i32,
                value.as_ptr() as i32,
                value.len() as i32,
                1,
            );
        }
        self
    }

    #[inline]
    pub fn reason(self, reason: &str) -> Self {
        if !reason.is_empty() {
            unsafe {
                raw::host_trace_attr(
                    b"rgnix.plugin.reason".as_ptr() as i32,
                    "rgnix.plugin.reason".len() as i32,
                    reason.as_ptr() as i32,
                    reason.len() as i32,
                );
            }
        }
        self
    }

    #[inline]
    pub fn finish(self) -> Decision {
        let _ = self.committed;
        Decision(2)
    }
}

impl From<Reply> for Decision {
    #[inline]
    fn from(r: Reply) -> Self {
        r.finish()
    }
}

pub mod crypto {
    use super::raw;

    #[inline]
    pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        unsafe {
            raw::host_hmac_sha256(
                key.as_ptr() as i32,
                key.len() as i32,
                msg.as_ptr() as i32,
                msg.len() as i32,
                out.as_mut_ptr() as i32,
            );
        }
        out
    }

    #[inline]
    pub fn sha256(msg: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        unsafe {
            raw::host_sha256(
                msg.as_ptr() as i32,
                msg.len() as i32,
                out.as_mut_ptr() as i32,
            );
        }
        out
    }

    #[inline]
    pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
        unsafe {
            raw::host_constant_time_eq(
                a.as_ptr() as i32,
                a.len() as i32,
                b.as_ptr() as i32,
                b.len() as i32,
            ) != 0
        }
    }

    pub fn constant_time_eq_hex(digest: &[u8; 32], hex: &[u8]) -> bool {
        if hex.len() != 64 {
            return false;
        }
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut encoded = [0u8; 64];
        for (i, &b) in digest.iter().enumerate() {
            encoded[i * 2] = HEX[(b >> 4) as usize];
            encoded[i * 2 + 1] = HEX[(b & 0xf) as usize];
        }
        let mut lower = [0u8; 64];
        for (i, &b) in hex.iter().enumerate() {
            lower[i] = b.to_ascii_lowercase();
        }
        constant_time_eq(&encoded, &lower)
    }

    #[inline]
    pub fn regex_match(text: &str, pattern: &str) -> bool {
        unsafe {
            raw::host_regex_match(
                text.as_ptr() as i32,
                text.len() as i32,
                pattern.as_ptr() as i32,
                pattern.len() as i32,
            ) != 0
        }
    }
}

pub mod log {
    use super::raw;

    #[inline]
    pub fn error(msg: &str) {
        unsafe { raw::host_log(0, msg.as_ptr() as i32, msg.len() as i32); }
    }
    #[inline]
    pub fn warn(msg: &str) {
        unsafe { raw::host_log(1, msg.as_ptr() as i32, msg.len() as i32); }
    }
    #[inline]
    pub fn info(msg: &str) {
        unsafe { raw::host_log(2, msg.as_ptr() as i32, msg.len() as i32); }
    }
    #[inline]
    pub fn debug(msg: &str) {
        unsafe { raw::host_log(3, msg.as_ptr() as i32, msg.len() as i32); }
    }
}

pub mod trace {
    use super::raw;

    #[inline]
    pub fn set_attr(key: &str, val: &str) {
        unsafe {
            raw::host_trace_attr(
                key.as_ptr() as i32,
                key.len() as i32,
                val.as_ptr() as i32,
                val.len() as i32,
            );
        }
    }
}

pub mod metric {
    use super::raw;

    #[inline]
    pub fn inc(name: &str, delta: i64) {
        unsafe {
            raw::host_metric_inc(name.as_ptr() as i32, name.len() as i32, delta);
        }
    }
}

/// Export `on_request` (and optionally `on_response`) targeting the `rgnix_v2` Wasm ABI.
#[macro_export]
macro_rules! export_v2 {
    (on_request: $req:path $(,)?) => {
        #[link_section = "rgnix.abi"]
        #[used]
        static _RGNIX_ABI_V2: [u8; 1] = [b'2'];

        #[no_mangle]
        pub extern "C" fn on_request() -> i32 {
            let decision: $crate::v2::Decision = $req();
            decision.code()
        }
    };
    (on_request: $req:path, on_response: $resp:path $(,)?) => {
        #[link_section = "rgnix.abi"]
        #[used]
        static _RGNIX_ABI_V2: [u8; 1] = [b'2'];

        #[no_mangle]
        pub extern "C" fn on_request() -> i32 {
            let decision: $crate::v2::Decision = $req();
            decision.code()
        }

        #[no_mangle]
        pub extern "C" fn on_response() -> i32 {
            $resp();
            0
        }
    };
}

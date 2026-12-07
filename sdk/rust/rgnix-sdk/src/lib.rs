//! Zero-dependency `#![no_std]` Rust SDK for the `rgnix_v1` WebAssembly plugin ABI.
//!
//! Compile plugins with:
//! `cargo build --target wasm32-unknown-unknown --release`
//!
//! Load directly in `rgnix` via `rgnix_script plugin.wasm;`, test offline with `rgnix test`,
//! or mount in Kubernetes via `RoutePolicy` / `rgnix.io/script`.

#![no_std]

pub mod v2;

#[cfg(all(feature = "alloc", target_arch = "wasm32"))]
mod bump_alloc {
    use core::alloc::{GlobalAlloc, Layout};
    use core::cell::UnsafeCell;
    use core::ptr::null_mut;

    const PAGE_SIZE: usize = 65536;

    struct BumpState {
        next: usize,
        end: usize,
    }

    pub struct WasmBump(UnsafeCell<BumpState>);

    // Wasmtime instances inside rgnix execute single-threaded per Store with non-shared memory.
    unsafe impl Sync for WasmBump {}

    impl WasmBump {
        const fn new() -> Self {
            Self(UnsafeCell::new(BumpState { next: 0, end: 0 }))
        }
    }

    unsafe impl GlobalAlloc for WasmBump {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let state = &mut *self.0.get();
            let align = layout.align().max(8);
            let size = layout.size();
            if size == 0 {
                return align as *mut u8;
            }
            if state.end == 0 {
                let pages = core::arch::wasm32::memory_size(0);
                state.next = pages * PAGE_SIZE;
                state.end = state.next;
            }
            let aligned = (state.next + align - 1) & !(align - 1);
            let new_next = match aligned.checked_add(size) {
                Some(n) => n,
                None => return null_mut(),
            };
            if new_next > state.end {
                let extra_bytes = new_next - state.end;
                let grow_pages = (extra_bytes + PAGE_SIZE - 1) / PAGE_SIZE;
                if core::arch::wasm32::memory_grow(0, grow_pages) == usize::MAX {
                    return null_mut();
                }
                state.end += grow_pages * PAGE_SIZE;
            }
            state.next = new_next;
            aligned as *mut u8
        }

        unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
    }

    #[global_allocator]
    static ALLOC: WasmBump = WasmBump::new();
}

#[cfg(all(feature = "panic-handler", target_arch = "wasm32"))]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    #[cfg(feature = "v2")]
    {
        let mut buf = [0u8; 256];
        let mut len = 0usize;
        let prefix = b"panic";
        buf[..prefix.len()].copy_from_slice(prefix);
        len += prefix.len();
        if let Some(loc) = info.location() {
            let file = loc.file().as_bytes();
            if len + 1 < buf.len() {
                buf[len] = b' ';
                len += 1;
                let take = file.len().min(buf.len() - len - 16);
                buf[len..len + take].copy_from_slice(&file[..take]);
                len += take;
                buf[len] = b':';
                len += 1;
                let mut line = loc.line();
                let mut digits = [0u8; 10];
                let mut d = 0usize;
                loop {
                    digits[d] = b'0' + (line % 10) as u8;
                    d += 1;
                    line /= 10;
                    if line == 0 {
                        break;
                    }
                }
                while d > 0 && len < buf.len() {
                    d -= 1;
                    buf[len] = digits[d];
                    len += 1;
                }
            }
        }
        unsafe {
            v2::raw::host_log(0, buf.as_ptr() as i32, len as i32);
        }
    }
    let _ = info;
    core::arch::wasm32::unreachable()
}

pub mod raw {
    #[link(wasm_import_module = "rgnix_v1")]
    extern "C" {
        #[link_name = "literal"]
        pub fn literal(ptr: i64, len: i64) -> i64;
        #[link_name = "req.method"]
        pub fn req_method() -> i64;
        #[link_name = "req.path"]
        pub fn req_path() -> i64;
        #[link_name = "req.query"]
        pub fn req_query() -> i64;
        #[link_name = "req.host"]
        pub fn req_host() -> i64;
        #[link_name = "req.remote_addr"]
        pub fn req_remote_addr() -> i64;
        #[link_name = "req.header"]
        pub fn req_header(name: i64) -> i64;
        #[link_name = "req.arg"]
        pub fn req_arg(name: i64) -> i64;
        #[link_name = "req.cookie"]
        pub fn req_cookie(name: i64) -> i64;
        #[link_name = "req.claim"]
        pub fn req_claim(name: i64) -> i64;
        #[link_name = "req.body"]
        pub fn req_body() -> i64;
        #[link_name = "req.body_len"]
        pub fn req_body_len() -> i64;
        #[link_name = "req.body_complete"]
        pub fn req_body_complete() -> i64;
        #[link_name = "req.body_truncated"]
        pub fn req_body_truncated() -> i64;
        #[link_name = "req.body_contains"]
        pub fn req_body_contains(pattern: i64) -> i64;
        #[link_name = "req.json_string"]
        pub fn req_json_string(pointer: i64) -> i64;
        #[link_name = "req.json_int"]
        pub fn req_json_int(pointer: i64, fallback: i64) -> i64;
        #[link_name = "req.json_bool"]
        pub fn req_json_bool(pointer: i64, fallback: i64) -> i64;
        #[link_name = "req.set_path"]
        pub fn req_set_path(path: i64) -> i64;
        #[link_name = "req.set_query"]
        pub fn req_set_query(query: i64) -> i64;
        #[link_name = "req.set_header"]
        pub fn req_set_header(name: i64, value: i64) -> i64;
        #[link_name = "req.remove_header"]
        pub fn req_remove_header(name: i64) -> i64;
        #[link_name = "resp.status"]
        pub fn resp_status() -> i64;
        #[link_name = "resp.header"]
        pub fn resp_header(name: i64) -> i64;
        #[link_name = "resp.set_header"]
        pub fn resp_set_header(name: i64, value: i64) -> i64;
        #[link_name = "resp.remove_header"]
        pub fn resp_remove_header(name: i64) -> i64;
        #[link_name = "route.pass"]
        pub fn route_pass() -> i64;
        #[link_name = "route.proxy"]
        pub fn route_proxy(backend: i64) -> i64;
        #[link_name = "resp.reply"]
        pub fn resp_reply(status: i64, body: i64) -> i64;
        #[link_name = "str.concat"]
        pub fn str_concat(a: i64, b: i64) -> i64;
        #[link_name = "str.eq"]
        pub fn str_eq(a: i64, b: i64) -> i64;
        #[link_name = "str.starts_with"]
        pub fn str_starts_with(a: i64, b: i64) -> i64;
        #[link_name = "str.ends_with"]
        pub fn str_ends_with(a: i64, b: i64) -> i64;
        #[link_name = "str.contains"]
        pub fn str_contains(a: i64, b: i64) -> i64;
        #[link_name = "str.len"]
        pub fn str_len(a: i64) -> i64;
        #[link_name = "str.lower"]
        pub fn str_lower(a: i64) -> i64;
        #[link_name = "str.trim"]
        pub fn str_trim(a: i64) -> i64;
        #[link_name = "str.int_to_str"]
        pub fn str_int_to_str(n: i64) -> i64;
        #[link_name = "str.hash"]
        pub fn str_hash(a: i64) -> i64;
        #[link_name = "str.regex_match"]
        pub fn str_regex_match(text: i64, pattern: i64) -> i64;
        #[link_name = "str.regex_replace"]
        pub fn str_regex_replace(text: i64, pattern: i64, replacement: i64) -> i64;
        #[link_name = "str.read"]
        pub fn str_read(handle: i64, ptr: i64, cap: i64) -> i64;
    }
}

/// An opaque host-managed UTF-8 string handle valid for the current request.
#[derive(Clone, Copy, Debug)]
pub struct Str(i64);

impl Str {
    #[inline]
    pub fn from_str(s: &str) -> Self {
        Self(unsafe { raw::literal(s.as_ptr() as usize as i64, s.len() as i64) })
    }

    #[inline]
    pub fn from_int(n: i64) -> Self {
        Self(unsafe { raw::str_int_to_str(n) })
    }

    #[inline]
    pub fn from_handle(handle: i64) -> Option<Self> {
        if handle == 0 { None } else { Some(Self(handle)) }
    }

    #[inline]
    pub fn handle(self) -> i64 {
        self.0
    }

    #[inline]
    pub fn len(self) -> usize {
        unsafe { raw::str_len(self.0) as usize }
    }

    #[inline]
    pub fn is_empty(self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn eq(self, other: Self) -> bool {
        unsafe { raw::str_eq(self.0, other.0) != 0 }
    }

    #[inline]
    pub fn eq_str(self, other: &str) -> bool {
        self.eq(Self::from_str(other))
    }

    #[inline]
    pub fn starts_with(self, prefix: &str) -> bool {
        unsafe { raw::str_starts_with(self.0, Self::from_str(prefix).0) != 0 }
    }

    #[inline]
    pub fn ends_with(self, suffix: &str) -> bool {
        unsafe { raw::str_ends_with(self.0, Self::from_str(suffix).0) != 0 }
    }

    #[inline]
    pub fn contains(self, needle: &str) -> bool {
        unsafe { raw::str_contains(self.0, Self::from_str(needle).0) != 0 }
    }

    #[inline]
    pub fn lower(self) -> Self {
        Self(unsafe { raw::str_lower(self.0) })
    }

    #[inline]
    pub fn trim(self) -> Self {
        Self(unsafe { raw::str_trim(self.0) })
    }

    #[inline]
    pub fn concat(self, other: Self) -> Self {
        Self(unsafe { raw::str_concat(self.0, other.0) })
    }

    #[inline]
    pub fn hash(self) -> i64 {
        unsafe { raw::str_hash(self.0) }
    }

    #[inline]
    pub fn regex_match(self, pattern: &str) -> bool {
        unsafe { raw::str_regex_match(self.0, Self::from_str(pattern).0) != 0 }
    }

    #[inline]
    pub fn regex_replace(self, pattern: &str, replacement: &str) -> Self {
        Self(unsafe {
            raw::str_regex_replace(
                self.0,
                Self::from_str(pattern).0,
                Self::from_str(replacement).0,
            )
        })
    }

    /// Copy up to `buf.len()` UTF-8 bytes of this host string into guest memory.
    #[inline]
    pub fn read_into<'a>(self, buf: &'a mut [u8]) -> &'a str {
        let n = unsafe { raw::str_read(self.0, buf.as_mut_ptr() as usize as i64, buf.len() as i64) }
            as usize;
        let len = n.min(buf.len());
        core::str::from_utf8(&buf[..len]).unwrap_or("")
    }
}

/// Request-phase accessors and mutators.
pub struct Request;

impl Request {
    #[inline]
    pub fn method() -> Str {
        Str(unsafe { raw::req_method() })
    }
    #[inline]
    pub fn path() -> Str {
        Str(unsafe { raw::req_path() })
    }
    #[inline]
    pub fn query() -> Str {
        Str(unsafe { raw::req_query() })
    }
    #[inline]
    pub fn host() -> Str {
        Str(unsafe { raw::req_host() })
    }
    #[inline]
    pub fn remote_addr() -> Str {
        Str(unsafe { raw::req_remote_addr() })
    }
    #[inline]
    pub fn header(name: &str) -> Option<Str> {
        Str::from_handle(unsafe { raw::req_header(Str::from_str(name).0) })
    }
    #[inline]
    pub fn arg(name: &str) -> Option<Str> {
        Str::from_handle(unsafe { raw::req_arg(Str::from_str(name).0) })
    }
    #[inline]
    pub fn cookie(name: &str) -> Option<Str> {
        Str::from_handle(unsafe { raw::req_cookie(Str::from_str(name).0) })
    }
    #[inline]
    pub fn claim(name: &str) -> Option<Str> {
        Str::from_handle(unsafe { raw::req_claim(Str::from_str(name).0) })
    }
    #[inline]
    pub fn body() -> Option<Str> {
        Str::from_handle(unsafe { raw::req_body() })
    }
    #[inline]
    pub fn body_len() -> usize {
        unsafe { raw::req_body_len() as usize }
    }
    #[inline]
    pub fn body_complete() -> bool {
        unsafe { raw::req_body_complete() != 0 }
    }
    #[inline]
    pub fn body_truncated() -> bool {
        unsafe { raw::req_body_truncated() != 0 }
    }
    #[inline]
    pub fn body_contains(pattern: &str) -> bool {
        unsafe { raw::req_body_contains(Str::from_str(pattern).0) != 0 }
    }
    #[inline]
    pub fn json_string(pointer: &str) -> Option<Str> {
        Str::from_handle(unsafe { raw::req_json_string(Str::from_str(pointer).0) })
    }
    #[inline]
    pub fn json_int(pointer: &str, fallback: i64) -> i64 {
        unsafe { raw::req_json_int(Str::from_str(pointer).0, fallback) }
    }
    #[inline]
    pub fn json_bool(pointer: &str, fallback: bool) -> bool {
        unsafe { raw::req_json_bool(Str::from_str(pointer).0, i64::from(fallback)) != 0 }
    }
    #[inline]
    pub fn set_path(path: &str) {
        Self::set_path_handle(Str::from_str(path));
    }
    #[inline]
    pub fn set_path_handle(path: Str) {
        unsafe {
            raw::req_set_path(path.0);
        }
    }
    #[inline]
    pub fn set_query(query: &str) {
        unsafe {
            raw::req_set_query(Str::from_str(query).0);
        }
    }
    #[inline]
    pub fn set_header(name: &str, value: &str) {
        Self::set_header_handle(name, Str::from_str(value));
    }
    #[inline]
    pub fn set_header_handle(name: &str, value: Str) {
        unsafe {
            raw::req_set_header(Str::from_str(name).0, value.0);
        }
    }
    #[inline]
    pub fn remove_header(name: &str) {
        unsafe {
            raw::req_remove_header(Str::from_str(name).0);
        }
    }
}

/// Response-phase accessors and mutators (`on_response` only).
pub struct Response;

impl Response {
    #[inline]
    pub fn status() -> u16 {
        unsafe { raw::resp_status() as u16 }
    }
    #[inline]
    pub fn header(name: &str) -> Option<Str> {
        Str::from_handle(unsafe { raw::resp_header(Str::from_str(name).0) })
    }
    #[inline]
    pub fn set_header(name: &str, value: &str) {
        Self::set_header_handle(name, Str::from_str(value));
    }
    #[inline]
    pub fn set_header_handle(name: &str, value: Str) {
        unsafe {
            raw::resp_set_header(Str::from_str(name).0, value.0);
        }
    }
    #[inline]
    pub fn remove_header(name: &str) {
        unsafe {
            raw::resp_remove_header(Str::from_str(name).0);
        }
    }
}

/// Final request-phase routing decision returned by `on_request`.
#[derive(Clone, Copy, Debug)]
pub struct Action(i64);

impl Action {
    #[inline]
    pub fn pass() -> Self {
        Self(unsafe { raw::route_pass() })
    }
    #[inline]
    pub fn proxy(backend: &str) -> Self {
        Self(unsafe { raw::route_proxy(Str::from_str(backend).0) })
    }
    #[inline]
    pub fn reply(status: u16, body: &str) -> Self {
        Self(unsafe { raw::resp_reply(i64::from(status), Str::from_str(body).0) })
    }
    #[inline]
    pub fn code(self) -> i64 {
        self.0
    }
}

/// Export `on_request` (and optionally `on_response`) with the exact `rgnix_v1` Wasm ABI.
#[macro_export]
macro_rules! export_plugin {
    (on_request: $req:path $(,)?) => {
        #[no_mangle]
        pub extern "C" fn on_request() -> i64 {
            let action: $crate::Action = $req();
            action.code()
        }
    };
    (on_request: $req:path, on_response: $resp:path $(,)?) => {
        #[no_mangle]
        pub extern "C" fn on_request() -> i64 {
            let action: $crate::Action = $req();
            action.code()
        }

        #[no_mangle]
        pub extern "C" fn on_response() -> i64 {
            $resp();
            0
        }
    };
}

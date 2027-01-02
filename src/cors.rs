//! Declarative CORS policy evaluation (standalone, Gateway API, RoutePolicy).
use anyhow::{Result, anyhow, bail, ensure};
use http::header::{
    ACCESS_CONTROL_ALLOW_CREDENTIALS as AC, ACCESS_CONTROL_ALLOW_HEADERS as AH,
    ACCESS_CONTROL_ALLOW_METHODS as AM, ACCESS_CONTROL_ALLOW_ORIGIN as AO,
    ACCESS_CONTROL_EXPOSE_HEADERS as AE, ACCESS_CONTROL_MAX_AGE as MA,
    ACCESS_CONTROL_REQUEST_HEADERS as RH, ACCESS_CONTROL_REQUEST_METHOD as RM, Entry::*, ORIGIN,
    VARY,
};
use http::{HeaderMap as Hm, HeaderName as Hn, HeaderValue as Hv, Method};
use serde::{Deserialize, Serialize};
use std::{cell::RefCell, net::Ipv6Addr};
const DEF_M: &str = "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS";
const TCHAR: u128 = 0x57ff_ffff_c7ff_fffe_03ff_6cfa_0000_0000;
const STD_M: &[&[u8]] = &[
    b"POST", b"GET", b"PUT", b"OPTIONS", b"DELETE", b"PATCH", b"HEAD", b"TRACE", b"CONNECT",
];
const PV: Hv =
    Hv::from_static("Origin, Access-Control-Request-Method, Access-Control-Request-Headers");
static STAR: Hv = Hv::from_static("*");
type Pair = (Hn, Hv);
type Meta = (u8, u16, u64, u64);
type Exact = Box<[(Box<str>, Hv)]>;
type Wild = Box<[(bool, Box<str>, usize)]>;
type ListOut = (Option<Hv>, u16, Vec<Box<str>>, bool);
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct CorsPolicy {
    pub allow_origins: Vec<String>,
    pub allow_methods: Vec<String>,
    pub allow_headers: Vec<String>,
    pub expose_headers: Vec<String>,
    pub allow_credentials: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_age: Option<u32>,
    #[serde(skip)]
    pub reflect_credentialed_wildcards: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreflightResponse {
    pub status: u16,
    pub headers: Vec<Pair>,
}
/// Precompiled zero-allocation CORS policy stored in `PreparedRoute`.
pub struct CompiledCors(Meta, Exact, Wild, Box<[Box<str>]>, [Option<Hv>; 4]);
thread_local! { static HVC: RefCell<Option<Hv>> = const { RefCell::new(None) }; }
macro_rules! emit {
    ($o:expr, $e:expr; $($k:expr => $v:expr),+) => {
        if $e { $(if let Some(v) = $v { $o.append($k, v); })+ }
        else { $(if let Some(v) = $v { $o.insert($k, v); })+ }
    };
}
macro_rules! fns {
    ($($(#[$a:meta])* $v:vis fn $f:ident$(<$l:lifetime>)?($($p:tt)*) $(-> $r:ty)? => $e:expr;)*) => {
        $($(#[$a])* $v fn $f$(<$l>)?($($p)*) $(-> $r)? { $e })*
    };
}
fns! {
    #[inline(always)] fn tchar(b: u8) -> bool => b < 128 && ((TCHAR >> b) & 1) != 0;
    #[inline(always)] fn mbit(b: &[u8]) -> u16 => if b == b"POST" { 1 } else { STD_M.iter().position(|m| m.eq_ignore_ascii_case(b)).map_or(0, |i| 1 << i) };
    #[inline] pub(crate) fn single_header<'a>(hdrs: &'a Hm, name: &Hn) -> Option<&'a Hv> => { let mut it = hdrs.get_all(name).iter(); it.next().filter(|_| it.next().is_none()) };
    fn to_vec(m: Hm) -> Vec<Pair> => m.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    #[cold] #[inline(never)] fn fill_hvc(slot: &mut Option<Hv>, a: &str) -> Option<Hv> => { *slot = Hv::from_str(a).ok(); slot.clone() };
    #[inline(always)] fn scheme(r: &str) -> Option<(bool, &str)> => {
        const M8: u64 = u64::from_ne_bytes([0x20, 0x20, 0x20, 0x20, 0x20, 0, 0, 0]);
        const HS: u64 = u64::from_ne_bytes(*b"https://");
        let b = r.as_bytes();
        if b.len() > 8 && (u64::from_ne_bytes(b[..8].try_into().unwrap()) | M8) == HS { Some((true, &r[8..])) }
        else { (b.len() > 7 && b[..7].eq_ignore_ascii_case(b"http://")).then_some((false, &r[7..])) }
    };
    #[inline] pub fn append_vary_dedup(headers: &mut Hm, tok: &'static str) => {
        let hv = Hv::from_static(tok);
        match headers.entry(VARY) {
            Vacant(e) => _ = e.insert(hv),
            Occupied(mut e) => if !e.iter().any(|v| v.to_str().is_ok_and(|s| s.split(',').any(|t| { let t = t.trim(); t == "*" || t.eq_ignore_ascii_case(tok) }))) { e.append(hv); }
        }
    };
    #[inline] pub(crate) fn is_dns_host(h: &str) -> bool => {
        let (b, mut n, mut d) = (h.as_bytes(), 0u8, false);
        for &c in b {
            match c {
                b'.' if n > 0 && !d => n = 0,
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' if n < 63 => (n, d) = (n + 1, false),
                b'-' if n > 0 && n < 63 => (n, d) = (n + 1, true),
                _ => return false,
            }
        }
        (1..=253).contains(&b.len()) && n > 0 && !d
    };
    #[cold] fn parse_o(raw: &str, wild: bool) -> Option<(bool, bool, String, usize)> => {
        let ok = (8..=512).contains(&raw.len()) && !raw.bytes().any(|c| c <= 0x20 || c >= 0x7f);
        let (hs, rest) = ok.then(|| scheme(raw))??;
        let wa = wild.then(|| rest.strip_prefix("*.")).flatten();
        let (w, a) = (wa.is_some(), wa.unwrap_or(rest));
        let (v6, h, p) = if !w && a.starts_with('[') {
            let e = a.find(']')?;
            (true, format!("[{}]", a[1..e].parse::<Ipv6Addr>().ok()?), &a[e + 1..])
        } else {
            let (h, p) = a.find(':').map_or((a, ""), |i| (&a[..i], &a[i..]));
            ((!w || h.contains('.')) && is_dns_host(h)).then_some(())?;
            (false, h.to_ascii_lowercase(), p)
        };
        let port = match p.strip_prefix(':') {
            None if p.is_empty() => None,
            Some(s) if (1..=5).contains(&s.len()) && !s.starts_with('0') => { let n: u16 = s.parse().ok()?; (n != if hs { 443 } else { 80 }).then_some(n) }
            _ => return None,
        };
        let pre = ["http://", "https://", "."][if w { 2 } else { usize::from(hs) }];
        Some((hs, if wild { w } else { v6 }, port.map_or_else(|| format!("{pre}{h}"), |n| format!("{pre}{h}:{n}")), h.len()))
    };
    fn clist(xs: &[String], max: usize, fl: u8) -> Result<ListOut> => {
        let (c, s, m, rw) = (fl & 1 != 0, fl & 2 != 0, fl & 4 != 0, fl & 8 != 0);
        if m && xs.is_empty() { return Ok((Some(Hv::from_static(DEF_M)), 0x7f, Vec::new(), false)); }
        ensure!(!s || xs.len() <= max, "cors list too large");
        let (mut star, mut reflect, mut bits, mut out, mut ex) = (false, false, 0u16, Vec::new(), Vec::new());
        for t in xs.iter().map(|x| x.trim()) {
            let ok = if t == "*" { !c || rw } else { !t.is_empty() && t.len() <= 32767 && t.bytes().all(tchar) };
            ensure!(!s || ok, "bad cors");
            if t == "*" && ok {
                bits |= 1 << 15;
                if c { reflect = true; } else { star = true; }
            }
            else if ok && !out.iter().any(|x: &String| x.eq_ignore_ascii_case(t)) {
                let v = if m { t.to_ascii_uppercase() } else { t.into() };
                if m { match mbit(v.as_bytes()) { 0 => ex.push(v.clone().into()), b => bits |= b } }
                out.push(v);
            }
        }
        let j = out.join(", ");
        let hv = if reflect { None } else if star { Some(STAR.clone()) } else if j == DEF_M { Some(Hv::from_static(DEF_M)) } else if !j.is_empty() { Hv::from_str(&j).ok() } else { None };
        Ok((hv, bits, ex, reflect))
    };
}
impl CorsPolicy {
    fns! {
        pub fn validate(&self) -> Result<()> => self.build(true).map(|_| ());
        pub fn compile(&self) -> Result<CompiledCors> => self.build(true);
        pub fn match_origin<'a>(&self, o: &'a str) -> Option<&'a str> => self.build(false).ok()?.match_origin(o);
        pub fn evaluate_preflight(&self, m: &Method, h: &Hm) -> Option<PreflightResponse> => { let mut o = Hm::with_capacity(6); self.build(false).ok()?.write_preflight(m, h, &mut o).then(|| PreflightResponse { status: 204, headers: to_vec(o) }) };
        pub fn response_headers(&self, o: Option<&str>) -> Vec<Pair> => { let mut m = Hm::with_capacity(4); if let Ok(c) = self.build(false) { c.apply_response_headers(o, &mut m); } to_vec(m) };
        fn build(&self, s: bool) -> Result<CompiledCors> => {
            let c = self.allow_credentials;
            let rw = c && self.reflect_credentialed_wildcards;
            let fl = u8::from(c) | (u8::from(s) << 1);
            let fl_mh = fl | (u8::from(rw) << 3);
            ensure!(!s || ((1..=64).contains(&self.allow_origins.len()) && self.max_age.is_none_or(|x| x <= 86_400)), "bad cors");
            let (mut any, mut ro, mut el, mut we, mut exact, mut wild) = (false, false, 0u64, 0u64, Vec::new(), Vec::new());
            for t in self.allow_origins.iter().map(|x| x.trim()) {
                match (t, parse_o(t, true)) {
                    ("*", _) => { ensure!(!s || !c || rw, "creds with `*`"); any = !c; ro = rw; }
                    (_, Some((h, true, tail, hl))) => { we |= 1u64 << (tail.as_bytes()[tail.len() - 1] & 63); wild.push((h, tail.into(), hl)); }
                    (_, Some((_, false, canon, _))) => if let Ok(hv) = Hv::from_str(&canon) { el |= 1u64 << canon.len().min(63); exact.push((canon.into(), hv)); }
                    _ => ensure!(!s, "invalid cors origin"),
                }
            }
            let ((mv, mb, ex, rm), (ah, _, _, rh), (eh, _, _, _)) = (clist(&self.allow_methods, 16, fl_mh | 4)?, clist(&self.allow_headers, 64, fl_mh)?, clist(&self.expose_headers, 64, fl)?);
            let ma = self.max_age.and_then(|n| if n == 3600 { Some(Hv::from_static("3600")) } else { Hv::from_str(&n.to_string()).ok() });
            let f = u8::from(any)
                | (u8::from(!(any && exact.is_empty() && wild.is_empty())) << 1)
                | (u8::from(c) << 2)
                | (u8::from(ro) << 3)
                | (u8::from(rm) << 4)
                | (u8::from(rh) << 5);
            Ok(CompiledCors((f, mb, el, we), exact.into(), wild.into(), ex.into(), [mv, ah, ma, eh]))
        };
        pub fn parse_directive(args: &[String]) -> Result<Option<Self>> => {
            if args == ["off"] { return Ok(None); }
            ensure!(!args.is_empty(), "rgnix_cors needs args");
            let csv = |s: &str| s.split(',').map(str::trim).filter(|x| !x.is_empty()).map(str::to_owned).collect::<Vec<_>>();
            let mut p = Self::default();
            for arg in args {
                let (k, v) = arg.split_once('=').ok_or_else(|| anyhow!("bad arg"))?;
                match k {
                    "allow_origins" | "origins" => p.allow_origins = csv(v),
                    "allow_methods" | "methods" => p.allow_methods = csv(v),
                    "allow_headers" | "headers" => p.allow_headers = csv(v),
                    "expose_headers" => p.expose_headers = csv(v),
                    "allow_credentials" | "credentials" => { ensure!(matches!(v, "on" | "true" | "off" | "false"), "bad creds"); p.allow_credentials = matches!(v, "on" | "true"); }
                    "max_age" => p.max_age = Some(v.parse()?),
                    _ => bail!("unknown rgnix_cors option `{k}`"),
                }
            }
            p.allow_methods.is_empty().then(|| p.allow_methods = csv(DEF_M));
            p.validate()?;
            Ok(Some(p))
        };
    }
}
impl CompiledCors {
    fns! {
        #[inline] pub fn match_origin<'a>(&self, o: &'a str) -> Option<&'a str> => self.match_inner(o).map(|(x, _)| x);
        #[inline] fn match_inner<'a>(&self, origin: &'a str) -> Option<(&'a str, Option<&Hv>)> => {
            let (rh, raw_rest) = scheme(origin)?;
            let (b, rb, mut owned, mut v6) = (origin.as_bytes(), raw_rest.as_bytes(), None, false);
            let l = rb[rb.len() - 1];
            if rb[0] == b'[' || (l == b'3' && rh && rb.ends_with(b":443")) || (l == b'0' && !rh && rb.ends_with(b":80")) {
                let (_, i6, c, _) = parse_o(origin, false)?;
                (v6, owned) = (i6, Some(c));
            }
            let key = owned.as_deref().unwrap_or(origin);
            let (kb, rest) = (key.as_bytes(), &key[7 + usize::from(rh)..]);
            let (rbs, eq) = (rest.as_bytes(), |x: &[u8], y: &[u8]| x == y || x.eq_ignore_ascii_case(y));
            if ((self.0.2 >> kb.len().min(63)) & 1) != 0 && let Some((_, hv)) = self.1.iter().find(|(x, _)| x.len() == kb.len() && eq(kb, x.as_bytes())) {
                return Some((origin, (hv.as_bytes() == b).then_some(hv)));
            }
            if !v6 && ((self.0.3 >> ((rbs[rbs.len() - 1] | 0x20) & 63)) & 1) != 0 && self.2.iter().any(|(h, t, sl)| {
                let n = rbs.len().wrapping_sub(t.len());
                rh == *h && n > 0 && n < rbs.len() && rbs[n] == b'.' && eq(&rbs[n..], t.as_bytes()) && n + 1 + *sl <= 253 && is_dns_host(&rest[..n])
            }) { return Some((origin, None)); }
            if (self.0.0 & 1 != 0) && (owned.is_some() || parse_o(origin, false).is_some()) {
                return Some(("*", Some(&STAR)));
            }
            ((self.0.0 & 8 != 0) && (owned.is_some() || parse_o(origin, false).is_some())).then_some((origin, None))
        };
        #[inline] pub fn write_preflight(&self, method: &Method, req: &Hm, out: &mut Hm) -> bool => {
            let Some((ohv, origin, rb)) = (*method == Method::OPTIONS && req.len() >= 2)
                .then(|| single_header(req, &ORIGIN).zip(single_header(req, &RM))).flatten()
                .and_then(|(o, r)| Some((o, o.to_str().ok()?, r.as_bytes().trim_ascii())))
            else { return false; };
            let empty = out.is_empty();
            out.append(VARY, PV);
            let (reflect_m, reflect_h) = ((self.0.0 & 16) != 0, (self.0.0 & 32) != 0);
            let hit_m = (self.0.1 & mbit(rb)) != 0 || ((self.0.1 & (1 << 15)) != 0 && rb.iter().all(|&c| tchar(c)))
                || self.3.iter().any(|x| x.as_bytes().eq_ignore_ascii_case(rb));
            let (mut segs, mut bytes, mut ok) = (0, 0, !rb.is_empty() && (self.4[0].is_some() || reflect_m) && hit_m && rb.is_ascii());
            let mut rh_buf = Vec::new();
            if ok && req.len() > 2 {
                for v in req.get_all(RH) {
                    bytes += v.as_bytes().len();
                    let mut chk = |p: &[u8]| {
                        segs += 1;
                        let h = p.trim_ascii();
                        let valid = segs <= 64 && (h.is_empty() || h.iter().all(|&c| tchar(c)));
                        if valid && reflect_h && !h.is_empty() {
                            if !rh_buf.is_empty() { rh_buf.extend_from_slice(b", "); }
                            rh_buf.extend_from_slice(h);
                        }
                        valid
                    };
                    ok &= bytes <= 4096 && v.as_bytes().split(|&c| c == b',').all(&mut chk);
                }
            }
            if ok && let Some((_, hv)) = self.match_inner(origin) {
                let ac = (self.0.0 & 4 != 0).then_some(Hv::from_static("true"));
                let am = if reflect_m { Hv::from_bytes(rb).ok() } else { self.4[0].clone() };
                let ah = if reflect_h { (!rh_buf.is_empty()).then(|| Hv::from_bytes(&rh_buf).ok()).flatten() } else { self.4[1].clone() };
                emit! { out, empty; AO => Some(hv.unwrap_or(ohv).clone()), AM => am, AC => ac, AH => ah, MA => self.4[2].clone(), AE => self.4[3].clone() }
            }
            true
        };
        #[inline] pub fn apply_response_headers(&self, origin: Option<&str>, out: &mut Hm) => {
            let empty = out.is_empty();
            if let Some((a, hv)) = origin.and_then(|o| self.match_inner(o))
                && let Some(v) = hv.cloned().or_else(|| HVC.with(|c| { let mut g = c.borrow_mut(); g.as_ref().filter(|h| h.as_bytes() == a.as_bytes()).cloned().or_else(|| fill_hvc(&mut g, a)) }))
            {
                let ac = (self.0.0 & 4 != 0).then_some(Hv::from_static("true"));
                emit! { out, empty; AO => Some(v), AC => ac, AE => self.4[3].clone() }
            }
            if self.0.0 & 2 != 0 { if empty { out.append(VARY, Hv::from_static("Origin")); } else { append_vary_dedup(out, "Origin"); } }
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::header::*;

    #[test]
    fn validates_credentials_and_wildcard_conflict() {
        let bad = CorsPolicy {
            allow_origins: vec!["*".into()],
            allow_credentials: true,
            ..Default::default()
        };
        assert!(bad.validate().is_err());
        assert_eq!(bad.match_origin("https://evil.test"), None);
        let good = CorsPolicy {
            allow_origins: vec!["https://*.example.com".into()],
            allow_methods: vec!["GET".into(), "POST".into()],
            allow_headers: vec!["Authorization".into(), "Content-Type".into()],
            expose_headers: vec!["X-Request-Id".into()],
            allow_credentials: true,
            max_age: Some(600),
            ..Default::default()
        };
        good.validate().unwrap();
        assert_eq!(
            good.match_origin("https://app.example.com"),
            Some("https://app.example.com")
        );
        assert_eq!(good.match_origin("http://app.example.com"), None);
        assert_eq!(good.match_origin("https://evil-example.com"), None);
    }

    #[test]
    fn preflight_and_actual_response_headers() {
        let policy = CorsPolicy::parse_directive(&[
            "allow_origins=https://app.example.com,https://*.corp.test".into(),
            "allow_methods=GET,POST".into(),
            "allow_headers=Authorization,X-Tenant".into(),
            "expose_headers=X-Trace-Id".into(),
            "allow_credentials=on".into(),
            "max_age=3600".into(),
        ])
        .unwrap()
        .unwrap();
        let mut req_headers = HeaderMap::new();
        req_headers.insert(ORIGIN, HeaderValue::from_static("https://api.corp.test"));
        req_headers.insert(
            ACCESS_CONTROL_REQUEST_METHOD,
            HeaderValue::from_static("POST"),
        );
        let preflight = policy
            .evaluate_preflight(&Method::OPTIONS, &req_headers)
            .expect("preflight");
        assert_eq!(preflight.status, 204);
        assert!(
            preflight
                .headers
                .iter()
                .any(|(k, v)| k == ACCESS_CONTROL_ALLOW_ORIGIN && v == "https://api.corp.test")
        );
        assert!(
            preflight
                .headers
                .iter()
                .any(|(k, v)| k == ACCESS_CONTROL_ALLOW_CREDENTIALS && v == "true")
        );
        assert!(
            preflight
                .headers
                .iter()
                .any(|(k, v)| k == ACCESS_CONTROL_MAX_AGE && v == "3600")
        );
        req_headers.insert(ORIGIN, HeaderValue::from_static("https://evil.test"));
        let denied = policy
            .evaluate_preflight(&Method::OPTIONS, &req_headers)
            .unwrap();
        assert!(
            !denied
                .headers
                .iter()
                .any(|(k, _)| k == ACCESS_CONTROL_ALLOW_ORIGIN)
        );
        let actual = policy.response_headers(Some("https://app.example.com"));
        assert!(
            actual
                .iter()
                .any(|(k, v)| k == ACCESS_CONTROL_ALLOW_ORIGIN && v == "https://app.example.com")
        );
        assert!(
            actual
                .iter()
                .any(|(k, v)| k == ACCESS_CONTROL_EXPOSE_HEADERS && v == "X-Trace-Id")
        );
        assert!(actual.iter().any(|(k, v)| k == VARY && v == "Origin"));
    }

    #[test]
    fn gateway_gep1767_credentialed_wildcards_reflect_without_star() {
        let policy = CorsPolicy {
            allow_origins: vec!["*".into()],
            allow_methods: vec!["*".into()],
            allow_headers: vec!["*".into()],
            expose_headers: vec![],
            allow_credentials: true,
            max_age: None,
            reflect_credentialed_wildcards: true,
        };
        policy.validate().unwrap();
        let compiled = policy.compile().unwrap();
        let mut req = HeaderMap::new();
        req.insert(ORIGIN, HeaderValue::from_static("https://other.foo.com"));
        req.insert(
            ACCESS_CONTROL_REQUEST_METHOD,
            HeaderValue::from_static("PUT"),
        );
        req.insert(
            ACCESS_CONTROL_REQUEST_HEADERS,
            HeaderValue::from_static("x-header-1, x-header-2"),
        );
        let mut out = HeaderMap::new();
        assert!(compiled.write_preflight(&Method::OPTIONS, &req, &mut out));
        assert_eq!(
            out.get(ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(),
            "https://other.foo.com"
        );
        assert_eq!(out.get(ACCESS_CONTROL_ALLOW_METHODS).unwrap(), "PUT");
        assert_eq!(
            out.get(ACCESS_CONTROL_ALLOW_HEADERS).unwrap(),
            "x-header-1, x-header-2"
        );
        assert_eq!(out.get(ACCESS_CONTROL_ALLOW_CREDENTIALS).unwrap(), "true");

        let mut actual = HeaderMap::new();
        compiled.apply_response_headers(Some("https://other.foo.com"), &mut actual);
        assert_eq!(
            actual.get(ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(),
            "https://other.foo.com"
        );
        assert_eq!(
            actual.get(ACCESS_CONTROL_ALLOW_CREDENTIALS).unwrap(),
            "true"
        );
        assert_eq!(actual.get(VARY).unwrap(), "Origin");

        // exposeHeaders: ["*"] + allowCredentials: true remains rejected even in GEP-1767 mode.
        let mut bad_expose = policy;
        bad_expose.expose_headers = vec!["*".into()];
        assert!(bad_expose.validate().is_err());
    }
}

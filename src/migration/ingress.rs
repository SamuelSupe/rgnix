use super::modsec::{self, build_security_policy_manifest as bsp};
use crate::{backend::Balance, config, controls::read_bounded, cors::CorsPolicy, gateway};
use crate::{gateway::route_policy as rp, identity, ingress::k8s::short_digest, ingress::policy};
use crate::{regex_util::BoundedRegex, tenancy, upstream};
use anyhow::{Context, Result, bail};
use http::header::{HeaderName, HeaderValue};
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::{borrow::Cow, fmt, path::Path, sync::Arc};

const MAX_W: u32 = 1_000_000;
const MAX_OBJS: usize = 4096;
const MAX_MAP: usize = 256;
const MAX_PATHS: usize = 512;
const GW: &str = "gateway.networking.k8s.io/v1";
const NGINX: &str = "nginx.ingress.kubernetes.io/";
const SKIP_K: &str = "kubernetes.io/ingress.class|kubectl.kubernetes.io/last-applied-configuration";
const SNIP_K: &str = "configuration-snippet|server-snippet|stream-snippet";
const IGNORED: &str = "helm.sh/|meta.helm.sh/|argocd.argoproj.io/|kubectl.kubernetes.io/|cert-manager.io/|external-dns.alpha.kubernetes.io/";
const PASS_K: &str = "script|request-body|request-body-timeout|client-max-body-size|proxy-connect-timeout|proxy-read-timeout|proxy-send-timeout|allow-cidrs|ssl-redirect";
const NOTE_W: &str = "session-cookie-hash|session-cookie-samesite|session-cookie-max-age|session-cookie-expires|session-cookie-path|affinity-mode|modsecurity-transaction-id";
const CANARY_K: &str = "canary|canary-weight|canary-weight-total|canary-by-header|canary-by-header-value|canary-by-header-pattern|canary-by-cookie";
const REV_K: &str = "rewrite-target|proxy-body-size|proxy-connect-timeout|proxy-read-timeout|proxy-send-timeout|whitelist-source-range|ssl-redirect|force-ssl-redirect|auth-url|limit-rps|limit-rpm|limit-connections|affinity|load-balance|upstream-hash-by|backend-protocol|proxy-ssl-name|proxy-ssl-secret|proxy-next-upstream|permanent-redirect|temporal-redirect";
const BAL: &str = "round_robin:round_robin|ewma:least_conn|least_conn:least_conn|ip_hash:ip_hash";
const COMP: &str = "auth-url|auth-response-headers|limit-rps|limit-rpm|limit-burst-multiplier|load-balance|upstream-hash-by|affinity|session-cookie-name|enable-cors|cors-allow-origin|cors-allow-methods|cors-allow-headers|cors-expose-headers|cors-allow-credentials|cors-max-age";
const SIMPLE: &str = "proxy-request-buffering:request.buffering::b|proxy-buffering:cache.buffering::b|proxy-next-upstream-timeout:request.timeout::d|proxy-next-upstream-tries:request.tries::t|proxy-next-upstream:request.nextUpstream::u|proxy-connect-timeout:timeouts.connect:proxy-connect-timeout:d|proxy-read-timeout:timeouts.read:proxy-read-timeout:d|proxy-send-timeout:timeouts.send:proxy-send-timeout:d|proxy-body-size:maxBodySize:client-max-body-size:s|proxy-ssl-name:upstream.serverName:upstream-server-name:n|proxy-ssl-secret:upstream.clientSecret:upstream-client-secret:c|ssl-redirect::ssl-redirect:r|force-ssl-redirect::ssl-redirect:r|whitelist-source-range:security.allowCidrs:allow-cidrs:w|limit-connections:concurrency.limit:limit-conn:l";

type S = String;
type St<'a> = &'a str;
type Vs = Vec<String>;
type Id = Arc<str>;
type SR<T, E> = std::result::Result<T, E>;
type Hdr = (S, Option<S>, Option<S>);
type Hdrs = Arc<[(S, S)]>;
type CKey<'a> = ([Option<St<'a>>; 4], bool, Option<u32>);
type PathKey<'a> = (&'a str, Cow<'a, str>, &'static str, &'a str);
type RpList = Vec<(&'static str, RpV)>;
type Canary = (Option<u32>, u32, Option<Hdr>, Option<S>, BeRef);

macro_rules! dto { ($(struct $n:ident { $($(#[$a:meta])* $f:ident : $t:ty),* })*) => { $(#[derive(Clone, Default, Deserialize)] #[serde(default, rename_all = "camelCase")] struct $n { $($(#[$a])* $f: $t),* })* }; }
macro_rules! jobj { ($($t:ident : $k:literal => $v:expr),* $(; $($ot:ident : $ok:literal => $ov:expr),*)?) => {{
    struct _J<$($t,)* $($($ot,)*)?>($($t,)* $($(Option<$ot>,)*)?);
    impl<$($t: Serialize,)* $($($ot: Serialize,)*)?> Serialize for _J<$($t,)* $($($ot,)*)?> {
        fn serialize<Ser: Serializer>(&self, s: Ser) -> SR<Ser::Ok, Ser::Error> { let mut m = s.serialize_map(None)?; #[allow(non_snake_case)] let _J($($t,)* $($($ot,)*)?) = self; $(m.serialize_entry($k, $t)?;)* $($(if let Some(x) = $ot { m.serialize_entry($ok, x)?; })*)? m.end() }
    }
    _J($($v,)* $($($ov,)*)?)
}}; }
macro_rules! de_col { ($fn:ident [$($g:tt)*] ($el:ty, $cap:expr) -> $ty:ty : $vf:ident ($m:ident : $tr:ident, $c:ident) $b:block) => {
    fn $fn<'de, D: Deserializer<'de> $($g)*>(d: D) -> SR<$ty, D::Error> {
        struct V<T>(usize, std::marker::PhantomData<fn() -> T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for V<T> { type Value = $ty; fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result { f.write_str("col") } fn visit_unit<E: de::Error>(self) -> SR<Self::Value, E> { Ok(vec![]) } fn $vf<A: $tr<'de>>(self, mut $m: A) -> SR<Self::Value, A::Error> { let $c = self.0; $b } }
        d.deserialize_any(V::<$el>($cap, std::marker::PhantomData))
    }
}; }
macro_rules! ser { ($($t:ty => |$x:ident, $s:ident| $e:expr;)*) => { $(impl Serialize for $t { fn serialize<Ser: Serializer>(&self, $s: Ser) -> SR<Ser::Ok, Ser::Error> { let $x = self; $e } })* }; }
macro_rules! ys {
    ($m:expr, $b:expr, $e:expr) => {{
        (*$m & (1 << $b) == 0).then_some(())?;
        *$m |= 1 << $b;
        $e
    }};
}
macro_rules! fns { ($($v:vis fn $f:ident$([$($g:tt)*])?($($p:tt)*) $(-> $r:ty)? => $e:expr;)*) => { $($v fn $f$(<$($g)*>)?($($p)*) $(-> $r)? { $e })* }; }

fns! {
    fn req(ok: bool, m: St) -> Result<()> => if ok { Ok(()) } else { bail!("{m}") };
    fn has(l: St, k: St) -> bool => l.split('|').any(|x| x == k);
    fn clean(s: St) -> bool => !s.chars().any(char::is_control);
    fn csv(s: St) -> Vs => s.split(',').map(str::trim).filter(|x| !x.is_empty()).map(Into::into).collect();
    fn yes(s: St) -> bool => { let t = s.trim(); t.eq_ignore_ascii_case("true") || t.eq_ignore_ascii_case("on") || t == "1" };
    fn bsz(raw: St) -> Result<St> => { let v = raw.trim(); req(clean(raw) && config::size(v)? <= 1 << 40, "body")?; Ok(v) };
    fn u32_in(raw: St, lo: u32, hi: u32, nm: St) -> Result<u32> => { let n: u32 = raw.trim().parse().context("int")?; req((lo..=hi).contains(&n), nm)?; Ok(n) };
    fn ck_ok(s: St) -> bool => !s.is_empty() && s.len() <= 64 && !s.bytes().any(|b| b <= 32 || b == 127 || b";=,\"\\".contains(&b)) && HeaderName::from_bytes(s.as_bytes()).is_ok();
    fn cidrs(raw: St) -> Result<Vs> => { let cs = csv(raw); req(clean(raw) && !cs.is_empty() && cs.iter().all(|x| identity::network(x).is_ok()), "cidr")?; Ok(cs) };
    fn norm_host(h: St<'_>) -> Cow<'_, str> => { let s = h.strip_suffix('.').unwrap_or(h); if s.bytes().any(|b| b.is_ascii_uppercase()) { s.to_ascii_lowercase().into() } else { s.into() } };
    fn eff_match['a](pt: St, p: &'a str, rx: bool) -> (&'static str, &'a str) => {
        let is_rx = rx && p.bytes().any(|b| b"()[]{}\\*+?$|^".contains(&b));
        match pt {
            "Exact" => ("Exact", p),
            "Prefix" | "ImplementationSpecific" if is_rx => ("RegularExpression", p),
            "Prefix" | "ImplementationSpecific" => { let t = p.trim_end_matches('/'); ("PathPrefix", if t.is_empty() { "/" } else { t }) }
            _ => ("", p),
        }
    };
    fn take_or[T: Default + Clone](x: &mut T, take: bool) -> T => if take { std::mem::take(x) } else { x.clone() };
    pub(crate) fn parse_auth_url(raw: St, ingress_ns: St) -> Result<S> => {
        let cluster_domain = crate::traffic::k8s_cluster_domain();
        parse_auth_url_with_domain(raw, ingress_ns, &cluster_domain)
    };
    pub(crate) fn parse_auth_url_with_domain(raw: St, ingress_ns: St, cluster_domain: St) -> Result<S> => {
        let s = raw.trim();
        req(!s.is_empty() && clean(raw) && !s.bytes().any(|b| b.is_ascii_whitespace()), "auth-url")?;
        let u = url::Url::parse(s).context("auth-url")?;
        req(matches!(u.scheme(), "http" | "https") && u.username().is_empty() && u.password().is_none() && u.query().is_none() && u.fragment().is_none(), "auth-url")?;
        let url::Host::Domain(d) = u.host().context("no host")? else { bail!("IP forbidden") };
        let ps: Vec<_> = d.strip_suffix('.').unwrap_or(d).split('.').collect();
        let domain_labels: Vec<&str> = cluster_domain.trim().trim_matches('.').split('.').filter(|x| !x.is_empty()).collect();
        let same = match ps.as_slice() {
            [_] => true,
            [_, ns] | [_, ns, "svc"] => *ns == ingress_ns,
            [_, ns, "svc", rest @ ..] if !domain_labels.is_empty() && rest == domain_labels.as_slice() => *ns == ingress_ns,
            _ => false,
        };
        req(same && tenancy::namespace_name(ps[0]), "cross-ns")?;
        let port = u.port_or_known_default().filter(|&p| p > 0).context("port")?;
        let p = if u.path().is_empty() { "/" } else { u.path() };
        req(p.starts_with('/') && p.len() <= 1024 && !p.contains(['?', '#', '\r', '\n', '\0']), "path")?;
        let out = format!("{}:{port}{p}", ps[0]);
        policy::auth_service(&out)?;
        Ok(out)
    };
    pub(crate) fn compute_canary_weights(entries: &[(u32, u32)]) -> Result<(u32, Vec<u32>, u32)> => {
        req(!entries.is_empty(), "empty canary weights")?;
        let gcd = |mut a: u64, mut b: u64| { while b != 0 { (a, b) = (b, a % b); } a };
        let (mut com, lim) = (1u64, u64::from(MAX_W));
        for &(w, t) in entries {
            req((1..=MAX_W).contains(&t) && w <= t, "bad weight")?;
            com = (com / gcd(com, u64::from(t))).checked_mul(u64::from(t)).filter(|&v| v <= lim).context("bad scale")?;
        }
        let (mut sws, mut sum) = (Vec::with_capacity(entries.len()), 0u64);
        for &(w, t) in entries {
            let sw = u64::from(w).checked_mul(com / u64::from(t)).context("overflow")?;
            sum = sum.checked_add(sw).filter(|&s| s <= com).context(">tot")?;
            sws.push(sw as u32);
        }
        Ok(((com - sum) as u32, sws, com as u32))
    };
}

de_col!(de_map[] (S, MAX_MAP) -> Vec<(S, S)> : visit_map(m: MapAccess, cap) {
    let mut v = Vec::with_capacity(m.size_hint().unwrap_or(0).min(cap));
    while let Some((k, x)) = m.next_entry::<S, Option<S>>()? {
        if v.len() >= cap || v.iter().any(|(e, _)| e == &k) { return Err(de::Error::custom("map")); }
        v.push((k, x.unwrap_or_default()));
    }
    Ok(v)
});
de_col!(de_seq[, T: Deserialize<'de>, const C: usize] (T, C) -> Vec<T> : visit_seq(s: SeqAccess, cap) {
    let mut v = Vec::with_capacity(s.size_hint().unwrap_or(0).min(cap));
    while let Some(x) = s.next_element()? {
        if v.len() >= cap { return Err(de::Error::custom("seq")); }
        v.push(x);
    }
    Ok(v)
});

dto! {
    struct K8sObj { api_version: S, kind: S, metadata: InMeta, spec: InSpec, #[serde(deserialize_with = "de_map")] data: Vec<(S, S)>, #[serde(deserialize_with = "de_seq::<_, K8sObj, MAX_OBJS>")] items: Vec<K8sObj> }
    struct InMeta { name: S, namespace: Option<S>, #[serde(deserialize_with = "de_map")] annotations: Vec<(S, S)> }
    struct InSpec { #[serde(deserialize_with = "de_seq::<_, InPort, MAX_MAP>")] ports: Vec<InPort>, #[serde(deserialize_with = "de_seq::<_, InRule, MAX_MAP>")] rules: Vec<InRule>, #[serde(deserialize_with = "de_seq::<_, InTls, MAX_MAP>")] tls: Vec<InTls>, default_backend: Option<InBe> }
    struct InPort { name: S, port: u64 }
    struct InRule { host: S, http: Option<InHttp> }
    struct InHttp { #[serde(deserialize_with = "de_seq::<_, InPath, MAX_PATHS>")] paths: Vec<InPath> }
    struct InPath { path: Option<S>, path_type: S, backend: InBe }
    struct InBe { service: Option<InSvc>, resource: Option<de::IgnoredAny> }
    struct InSvc { name: S, port: InSvcPort }
    struct InSvcPort { number: Option<u64>, name: Option<S> }
    struct InTls { secret_name: Option<S>, #[serde(deserialize_with = "de_seq::<_, S, MAX_MAP>")] hosts: Vs }
}
impl InPath {
    fns! { fn key['a](&'a self, ns: St<'a>, h: St<'a>, rx: bool) -> PathKey<'a> => { let (pt, np) = eff_match(&self.path_type, self.path.as_deref().unwrap_or("/"), rx); (ns, norm_host(h), pt, np) }; }
}
impl K8sObj {
    fns! {
        fn ns['a](&'a self, d: St<'a>) -> St<'a> => { let s = self.metadata.namespace.as_deref().unwrap_or(""); if s.is_empty() { d } else { s } };
        fn ann(&self, k: St) -> Option<St<'_>> => self.metadata.annotations.iter().find_map(|(x, v)| (x == k).then_some(v.as_str()));
        fn rx(&self) -> bool => self.ann("nginx.ingress.kubernetes.io/use-regex").is_some_and(yes);
        fn paths['a](&'a self, mut f: impl FnMut(St<'a>, &'a InPath)) => for r in &self.spec.rules { for p in r.http.iter().flat_map(|h| &h.paths) { f(&r.host, p); } };
    }
}

fns! {
    fn y_unq(raw: St) -> Option<St> => {
        let (s, b) = (raw.trim_ascii(), raw.trim_ascii().as_bytes());
        if b.is_empty() { return Some(""); }
        if matches!(b[0], b'\'' | b'"') { return (b.len() >= 2 && b[b.len() - 1] == b[0] && !b[1..b.len() - 1].contains(&b[0])).then(|| &s[1..s.len() - 1]); }
        let bad = s.starts_with(['|', '>', '#', '?', '@', '`', '%']) || matches!(s, "null" | "~" | "Null" | "NULL");
        (!(bad || s.contains(" #") || s.contains(": ") || s.ends_with(':'))).then_some(s)
    };
    fn fast_yaml(bytes: &[u8]) -> Option<Vec<K8sObj>> => {
        (!bytes.iter().any(|b| b"\t{}[]&*!\\".contains(b))).then_some(())?;
        let (mut objs, mut cur, mut st) = (Vec::new(), None::<K8sObj>, vec![(0usize, 0u8, 0u16)]);
        fn pm(o: &mut K8sObj) -> Option<&mut InPath> { o.spec.rules.last_mut()?.http.as_mut()?.paths.last_mut() }
        fn ps(o: &mut K8sObj) -> Option<&mut InSvc> { pm(o)?.backend.service.as_mut() }
        fn ip<T: Default>(x: &mut Option<T>, st: &mut Vec<(usize, u8, u16)>, i: usize, c: u8) { *x = Some(T::default()); st.push((i, c, 0)); }
        let mut fin = |c: &mut Option<K8sObj>| -> Option<()> { if let Some(o) = c.take() { (objs.len() < MAX_OBJS && o.kind != "List").then_some(())?; objs.extend((!o.kind.is_empty()).then_some(o)); } Some(()) };
        for raw in std::str::from_utf8(bytes).ok()?.lines() {
            let line = raw.trim_ascii_end();
            let ind = line.bytes().take_while(|&b| b == b' ').count();
            let s = &line[ind..];
            if s.is_empty() || s.starts_with('#') { continue; }
            if ind == 0 && matches!(s, "---" | "...") { fin(&mut cur)?; st.truncate(1); st[0].2 = 0; continue; }
            let o = cur.get_or_insert_with(K8sObj::default);
            let (is_d, body) = match s.strip_prefix("- ") { Some(r) => (true, r.trim_ascii_start()), None if s == "-" => (true, ""), None => (false, s) };
            let ei = ind + usize::from(is_d) * 2;
            while st.len() > 1 && { let t = *st.last().unwrap(); t.0 > ind || (is_d && t.0 == ind && !matches!(t.1, 5 | 7 | 10)) } { st.pop(); }
            if is_d {
                let c = st.last().unwrap().1;
                match c {
                    5 if o.spec.ports.len() < MAX_MAP => o.spec.ports.push(InPort::default()),
                    7 if o.spec.rules.len() < MAX_MAP => o.spec.rules.push(InRule::default()),
                    10 => { let h = o.spec.rules.last_mut()?.http.as_mut()?; (h.paths.len() < MAX_PATHS).then_some(())?; h.paths.push(InPath::default()); }
                    _ => return None,
                }
                st.push((ei, c + 1, 0));
                if body.is_empty() { continue; }
            }
            let bb = body.as_bytes();
            let c0 = (0..bb.len()).find(|&i| bb[i] == b':' && (i + 1 == bb.len() || bb[i + 1] == b' '))?;
            let (k, rv) = (y_unq(&body[..c0])?, body[c0 + 1..].trim_ascii());
            let (e, v) = (rv.is_empty(), if rv.is_empty() { "" } else { y_unq(rv)? });
            let (ci, ctx, ref mut mk) = *st.last_mut()?;
            (is_d || ind >= ci).then_some(())?;
            let ins = |m: &mut Vec<(S, S)>| (m.len() < MAX_MAP && !m.iter().any(|(x, _)| x == k)).then(|| m.push((k.into(), v.into())));
            match (ctx, k, e) {
                (0, "apiVersion", false) => ys!(mk, 0, o.api_version = v.into()),
                (0, "kind", false) => ys!(mk, 1, o.kind = v.into()),
                (0, "metadata", true) => ys!(mk, 2, st.push((ind + 1, 1, 0))),
                (0, "spec", true) => ys!(mk, 3, st.push((ind + 1, 4, 0))),
                (0, "data", true) => ys!(mk, 4, st.push((ind + 1, 3, 0))),
                (1, "name", false) => ys!(mk, 0, o.metadata.name = v.into()),
                (1, "namespace", false) => ys!(mk, 1, o.metadata.namespace = Some(v.into())),
                (1, "annotations", true) => ys!(mk, 2, st.push((ind + 1, 2, 0))),
                (2, _, false) => ins(&mut o.metadata.annotations)?,
                (3, _, false) => ins(&mut o.data)?,
                (4, "ports", true) => ys!(mk, 0, st.push((ind, 5, 0))),
                (4, "rules", true) => ys!(mk, 1, st.push((ind, 7, 0))),
                (6, "name", false) => ys!(mk, 0, o.spec.ports.last_mut()?.name = v.into()),
                (6, "port", false) => ys!(mk, 1, o.spec.ports.last_mut()?.port = v.parse().ok()?),
                (8, "host", false) => ys!(mk, 0, o.spec.rules.last_mut()?.host = v.into()),
                (8, "http", true) => ys!(mk, 1, ip(&mut o.spec.rules.last_mut()?.http, &mut st, ei + 1, 9)),
                (9, "paths", true) => ys!(mk, 0, st.push((ind, 10, 0))),
                (11, "path", false) => ys!(mk, 0, pm(o)?.path = Some(v.into())),
                (11, "pathType", false) => ys!(mk, 1, pm(o)?.path_type = v.into()),
                (11, "backend", true) => ys!(mk, 2, st.push((ei + 1, 12, 0))),
                (12, "service", true) => ys!(mk, 0, ip(&mut pm(o)?.backend.service, &mut st, ind + 1, 13)),
                (13, "name", false) => ys!(mk, 0, ps(o)?.name = v.into()),
                (13, "port", true) => ys!(mk, 1, st.push((ind + 1, 14, 0))),
                (14, "number", false) => ys!(mk, 0, ps(o)?.port.number = Some(v.parse().ok()?)),
                (14, "name", false) => ys!(mk, 1, ps(o)?.port.name = Some(v.into())),
                _ => return None,
            }
        }
        fin(&mut cur)?;
        Some(objs)
    };
    fn load_objects(bytes: &[u8]) -> Result<Vec<K8sObj>> => {
        let yaml = |b: &[u8]| -> Result<Vec<K8sObj>> {
            if let Some(v) = fast_yaml(b) { return Ok(v); }
            let mut v = Vec::new();
            for d in serde_yaml_ng::Deserializer::from_slice(b) { req(v.len() < MAX_OBJS, "input exceeds 4096 objects")?; v.extend(Option::<K8sObj>::deserialize(d)?); }
            Ok(v)
        };
        let t = bytes.trim_ascii_start();
        let raw = match t.first() { Some(b'[') => serde_json::from_slice(t)?, Some(b'{') => serde_json::from_slice::<K8sObj>(t).map(|o| vec![o]).or_else(|e| yaml(bytes).map_err(|_| e))?, _ => yaml(bytes)? };
        let (mut out, mut tot) = (Vec::with_capacity(raw.len()), 0usize);
        for o in raw {
            if o.kind == "List" { req(out.len() + o.items.len() <= MAX_OBJS, "4096 objects")?; out.extend(o.items); }
            else if !o.kind.is_empty() { req(out.len() < MAX_OBJS, "4096 objects")?; out.push(o); }
        }
        for r in out.iter().flat_map(|o| &o.spec.rules) { tot += r.http.as_ref().map_or(0, |h| h.paths.len()); req(tot <= 16_384, "path limit")?; }
        Ok(out)
    };
}

struct Finding(&'static str, Id, Cow<'static, str>);
#[derive(Clone)]
struct BeRef(S, u64, Option<u32>);
#[derive(Clone)]
enum Flt {
    Cors(Arc<CorsPolicy>),
    Hdr(bool, Arc<[(S, S)]>),
    Raw(Value),
}
#[derive(Clone)]
enum RpV {
    B(bool),
    U(u64),
    S(S),
    Ss(Vs),
    Ea(S, Vs),
    Rl(u32, u32),
    C(Arc<CorsPolicy>),
}
struct GwRule(
    &'static str,
    S,
    Vec<(&'static str, S, S)>,
    Vec<BeRef>,
    Vec<Flt>,
);
struct RpSpec(S, RpList);
enum Out {
    Rt(S, S, BTreeMap<S, S>, S, Vs, Vec<GwRule>),
    Rp(S, S, RpSpec),
    Raw(Value),
}

ser! {
    Finding => |x, s| jobj!(A: "severity" => x.0, B: "resource" => &x.1, C: "message" => &x.2).serialize(s);
    BeRef => |x, s| jobj!(A: "name" => &x.0, B: "port" => x.1; C: "weight" => x.2).serialize(s);
    Flt => |x, s| match x {
        Self::Cors(c) => jobj!(A: "type" => "CORS", B: "cors" => c).serialize(s),
        Self::Hdr(res, h) => {
            struct Hl<'a>(&'a [(S, S)]);
            impl Serialize for Hl<'_> { fn serialize<Ser: Serializer>(&self, s: Ser) -> SR<Ser::Ok, Ser::Error> { let mut q = s.serialize_seq(Some(self.0.len()))?; for (k, v) in self.0 { q.serialize_element(&jobj!(A: "name" => k, B: "value" => v))?; } q.end() } }
            if *res { jobj!(A: "type" => "ResponseHeaderModifier", B: "responseHeaderModifier" => jobj!(A: "set" => Hl(h))).serialize(s) }
            else { jobj!(A: "type" => "RequestHeaderModifier", B: "requestHeaderModifier" => jobj!(A: "set" => Hl(h))).serialize(s) }
        }
        Self::Raw(v) => v.serialize(s),
    };
    RpV => |x, s| match x {
        Self::B(v) => v.serialize(s), Self::U(v) => v.serialize(s), Self::S(v) => v.serialize(s), Self::Ss(v) => v.serialize(s), Self::C(c) => c.serialize(s),
        Self::Ea(sv, hs) => jobj!(A: "service" => sv; B: "responseHeaders" => (!hs.is_empty()).then_some(hs)).serialize(s),
        Self::Rl(r, b) => jobj!(A: "local" => jobj!(A: "requestsPerSecond" => r, B: "burst" => b, C: "key" => "ip")).serialize(s),
    };
    GwRule => |x, s| {
        struct Ghs<'a>(&'a [(&'static str, S, S)]);
        impl Serialize for Ghs<'_> { fn serialize<Ser: Serializer>(&self, s: Ser) -> SR<Ser::Ok, Ser::Error> { let mut q = s.serialize_seq(Some(self.0.len()))?; for (t, k, v) in self.0 { q.serialize_element(&jobj!(A: "type" => t, B: "name" => k, C: "value" => v))?; } q.end() } }
        let m = jobj!(A: "path" => jobj!(A: "type" => x.0, B: "value" => &x.1); B: "headers" => (!x.2.is_empty()).then_some(Ghs(&x.2)));
        jobj!(A: "matches" => [m], B: "backendRefs" => &x.3; C: "filters" => (!x.4.is_empty()).then_some(&x.4)).serialize(s)
    };
    RpSpec => |x, s| {
        struct Sec<'a>(&'a str, &'a [(&'static str, RpV)]);
        impl Serialize for Sec<'_> { fn serialize<Ser: Serializer>(&self, s: Ser) -> SR<Ser::Ok, Ser::Error> { let mut m = s.serialize_map(None)?; for (p, v) in self.1 { if let Some((sc, k)) = p.split_once('.') && sc == self.0 { m.serialize_entry(k, v)?; } } m.end() } }
        let mut m = s.serialize_map(None)?;
        m.serialize_entry("targetRefs", &[jobj!(A: "group" => gateway::GROUP, B: "kind" => "HTTPRoute", C: "name" => &x.0)])?;
        for (i, (p, v)) in x.1.iter().enumerate() {
            if let Some((sc, _)) = p.split_once('.') { if !x.1[..i].iter().any(|(q, _)| q.split_once('.').is_some_and(|(y, _)| y == sc)) { m.serialize_entry(sc, &Sec(sc, &x.1))?; } }
            else { m.serialize_entry(p, v)?; }
        }
        m.end()
    };
    Out => |x, s| match x {
        Self::Rt(nm, ns, an, gw, hs, rs) => jobj!(A: "apiVersion" => GW, B: "kind" => "HTTPRoute", C: "metadata" => jobj!(A: "name" => nm, B: "namespace" => ns; C: "annotations" => (!an.is_empty()).then_some(an)), D: "spec" => jobj!(A: "parentRefs" => [jobj!(A: "name" => gw)], B: "rules" => rs; C: "hostnames" => (!hs.is_empty()).then_some(hs))).serialize(s),
        Self::Rp(nm, ns, sp) => jobj!(A: "apiVersion" => format!("{}/{}", rp::POLICY_GROUP, rp::POLICY_VERSION), B: "kind" => rp::POLICY_KIND, C: "metadata" => jobj!(A: "name" => nm, B: "namespace" => ns), D: "spec" => sp).serialize(s),
        Self::Raw(v) => v.serialize(s),
    };
}

fns! {
    fn parse_redirect(v: St, perm: bool) -> Result<Flt> => {
        let u = url::Url::parse(v).context("redirect")?;
        req(matches!(u.scheme(), "http" | "https") && u.username().is_empty() && u.password().is_none(), "redirect")?;
        let mut r = json!({"scheme": u.scheme(), "hostname": u.host_str().context("no host")?, "statusCode": if perm { 301 } else { 302 }});
        if let Some(p) = u.port() { r["port"] = json!(p); }
        if !u.path().is_empty() && u.path() != "/" { r["path"] = json!({"type": "ReplaceFullPath", "replaceFullPath": u.path()}); }
        Ok(Flt::Raw(json!({"type": "RequestRedirect", "requestRedirect": r})))
    };
    fn parse_canary(ing: &K8sObj) -> Result<Canary> => {
        let mut a = [None::<St>; 7];
        for (k, v) in &ing.metadata.annotations { if let Some(i) = k.strip_prefix(NGINX).and_then(|n| CANARY_K.split('|').position(|x| x == n)) { a[i] = Some(v.as_str()); } }
        let (w, wt) = (a[1].map(|v| u32_in(v, 0, MAX_W, "weight")).transpose()?, a[2].map_or(Ok(100), |v| u32_in(v, 1, MAX_W, "total"))?);
        req(w.is_none_or(|x| x <= wt), "weight > total")?;
        let (val, pat) = (a[4], a[5]);
        let hdr = if let Some(h) = a[3] {
            HeaderName::from_bytes(h.trim().as_bytes()).context("hdr")?;
            req(val.is_none_or(|s| clean(s) && s.len() <= 1024), "val")?;
            if let Some(s) = pat { req(clean(s), "pat")?; BoundedRegex::compile(s, false)?; }
            Some((h.trim().into(), val.map(Into::into), pat.map(Into::into)))
        } else { req(val.is_none() && pat.is_none(), "canary header missing")?; None };
        let ck = a[6].map(str::trim);
        req(ck.is_none_or(ck_ok), "bad cookie")?;
        Ok((w, wt, hdr, ck.map(Into::into), BeRef(S::new(), 0, None)))
    };
}

#[derive(Default)]
struct Cfg {
    crd: bool,
    anns: BTreeMap<S, S>,
    rp: RpList,
    fl: Vec<Flt>,
    rewrite: Option<S>,
    redir: Option<Flt>,
    regex: bool,
    modsec: (bool, bool, Option<S>),
}
impl Cfg {
    fns! {
        fn set(&mut self, p: &'static str, v: RpV) => if let Some(e) = self.rp.iter_mut().find(|(k, _)| *k == p) { e.1 = v; } else { self.rp.push((p, v)); };
        fn put(&mut self, p: &'static str, ak: St, cv: RpV, av: Option<S>) => {
            if (self.crd || ak.is_empty()) && !p.is_empty() { self.set(p, cv); }
            else if !ak.is_empty() && let Some(s) = av.or(if let RpV::S(s) = cv { Some(s) } else { None }) { self.anns.insert(format!("rgnix.io/{ak}"), s); }
        };
    }
}

#[derive(Default)]
struct Migrator<'a> {
    svcs: HashMap<(St<'a>, St<'a>), HashMap<St<'a>, u64>>,
    cms: HashMap<(St<'a>, St<'a>), &'a [(S, S)]>,
    cm_ok: HashMap<(St<'a>, St<'a>), SR<Hdrs, &'static str>>,
    auth_ok: HashMap<(St<'a>, St<'a>), S>,
    cors_ok: HashMap<CKey<'a>, Arc<CorsPolicy>>,
    ovs: HashMap<PathKey<'a>, Vec<Canary>>,
    dns: St<'a>,
    gw: St<'a>,
    crd: bool,
    http_port: u16,
    https_port: u16,
    f: Vec<Finding>,
    ls: BTreeMap<S, BTreeMap<S, Value>>,
    sp_n: usize,
}
impl<'a> Migrator<'a> {
    fns! {
        fn n(&mut self, sev: &'static str, id: &Id, m: impl Into<Cow<'static, str>>) => self.f.push(Finding(sev, id.clone(), m.into()));
        fn ni(&mut self, c: bool, sev: &'static str, id: &Id, m: &'static str) => if c { self.n(sev, id, m); };
        fn be(&self, v: &InBe, ns: St) -> Result<BeRef> => {
            req(v.resource.is_none(), "resource backend")?;
            let svc = v.service.as_ref().filter(|s| !s.name.is_empty()).context("no svc")?;
            let port = match svc.port.number {
                Some(n) => n,
                None => *self.svcs.get(&(ns, svc.name.as_str())).and_then(|m| m.get(svc.port.name.as_deref()?)).context("Named port")?,
            };
            req((1..=65535).contains(&port), "bad Service port")?;
            Ok(BeRef(svc.name.clone(), port, None))
        };
        fn cm_hdr(&mut self, nk: St, r: St<'a>, ns: St<'a>, id: &Id, fl: &mut Vec<Flt>) -> Result<()> => {
            let (cns, nm) = r.split_once('/').map_or((ns, r.trim()), |(a, b)| (a.trim(), b.trim()));
            let Some(&data) = self.cms.get(&(cns, nm)) else { self.n("review", id, format!("{nk} `{r}` missing")); return Ok(()); };
            let hs = self.cm_ok.entry((cns, nm)).or_insert_with(|| {
                data.iter().map(|(k, s)| {
                    (HeaderName::from_bytes(k.as_bytes()).is_ok() && clean(s) && HeaderValue::from_str(s).is_ok()).then(|| (k.clone(), s.clone())).ok_or("bad hdr")
                }).collect::<SR<Vec<_>, _>>().map(Arc::from)
            });
            let set = hs.as_ref().map_err(|e| anyhow::anyhow!("{e}"))?.clone();
            fl.extend((!set.is_empty()).then_some(Flt::Hdr(nk == "custom-headers", set)));
            self.n("review", id, format!("Resolved {nk} `{r}`{}", ["", " (cross-ns)"][(cns != ns) as usize]));
            Ok(())
        };
        fn parse_anns(&mut self, ing: &'a K8sObj, ns: St<'a>, id: &Id) -> Result<Cfg> => {
            let mut c = Cfg { crd: self.crd, ..Default::default() };
            let (mut ng, mut solo) = ([None::<St<'a>>; 16], false);
            for (k, raw) in &ing.metadata.annotations {
                let v = raw.trim();
                if has(SKIP_K, k) { continue; }
                let nk = match (k.strip_prefix("rgnix.io/"), k.strip_prefix(NGINX)) {
                    (Some("client-max-body-size"), _) => { c.put("maxBodySize", "client-max-body-size", RpV::S(bsz(raw)?.into()), None); continue; }
                    (Some("allow-cidrs"), _) => { c.put("security.allowCidrs", "allow-cidrs", RpV::Ss(cidrs(raw)?), Some(raw.clone())); continue; }
                    (Some(rk), _) if has(PASS_K, rk) => { c.anns.insert(k.clone(), raw.clone()); continue; }
                    (_, Some(nk)) if has(SNIP_K, nk) => { self.n("blocker", id, format!("Security blocker: `{k}` executes arbitrary NGINX config; migrate to Gateway API filters, RoutePolicy, or RGL")); continue; }
                    (_, Some(nk)) => nk,
                    (Some(_), None) => bail!("unsupported rgnix annotation `{k}`"),
                    _ if IGNORED.split('|').any(|p| k.starts_with(p)) => { self.n("warning", id, format!("Ignored {k}")); continue; }
                    _ => { self.n("review", id, format!("Unrecognized non-NGINX annotation `{k}` omitted; review manually")); continue; }
                };
                req(nk == "modsecurity-snippet" || clean(raw), "ctrl")?;
                if let Some(i) = COMP.split('|').position(|x| x == nk) { ng[i] = Some(v); }
                else if let Some(sp) = SIMPLE.split('|').find(|e| e.split(':').next() == Some(nk)) {
                    let p: Vec<_> = sp.split(':').collect();
                    let (cv, av) = match p[3].as_bytes()[0] {
                        b'b' => (RpV::B(yes(v)), None),
                        b'd' => { req(!v.is_empty(), "dur")?; let n: S = if v.bytes().all(|b| b.is_ascii_digit()) { format!("{v}s") } else { v.into() }; config::duration(&n)?; (RpV::S(n), None) }
                        b's' => (RpV::S(bsz(raw)?.into()), None),
                        b'n' => { upstream::validate_server_name(v)?; (RpV::S(v.into()), None) }
                        b't' => { let t: usize = v.parse()?; config::validate_retry_tries(t)?; (RpV::U(t as u64), None) }
                        b'c' => { let (s, n) = v.split_once('/').map_or((ns, v), |(a, b)| (a.trim(), b.trim())); req(s == ns && tenancy::dns_subdomain_name(n), "secret")?; (RpV::S(n.into()), None) }
                        b'u' => { let cs: Vs = v.split_whitespace().map(Into::into).collect(); req(!cs.is_empty() && cs.iter().all(|x| config::validate_next_upstream(x).is_ok()), "next")?; (RpV::Ss(cs), None) }
                        b'w' => (RpV::Ss(cidrs(raw)?), Some(v.into())),
                        b'l' => { let n = u32_in(v, 1, MAX_W, nk)?; if c.crd { c.set("concurrency.key", RpV::S("ip".into())); } (RpV::U(u64::from(n)), Some(format!("{n} key=ip"))) }
                        _ => (RpV::S(match v.to_ascii_lowercase().as_str() { "true" | "on" | "1" => "true", "false" | "off" | "0" => "false", _ => bail!("bad bool") }.into()), None),
                    };
                    c.put(p[1], p[2], cv, av);
                } else {
                    match nk {
                        k if has(NOTE_W, k) => self.n("warning", id, format!("Noted {k}")),
                        k if has(CANARY_K, k) => solo = true,
                        "enable-modsecurity" => c.modsec.0 = yes(v),
                        "enable-owasp-core-rules" => c.modsec.1 = yes(v),
                        "modsecurity-snippet" => c.modsec.2 = Some(v.into()),
                        "use-regex" => c.regex = yes(v),
                        "auth-method" if !v.eq_ignore_ascii_case("GET") => self.n("review", id, format!("auth-method={v}")),
                        "auth-method" => {}
                        "auth-signin" => self.n("review", id, "auth-signin not built-in"),
                        "permanent-redirect" | "temporal-redirect" => c.redir = Some(parse_redirect(v, nk.starts_with('p'))?),
                        "custom-headers" | "proxy-set-headers" => self.cm_hdr(nk, v, ns, id, &mut c.fl)?,
                        "rewrite-target" => { req(v.starts_with('/') && !v.starts_with("//") && !v.contains(['$', '?', '#']), "rewrite")?; c.rewrite = Some(v.into()); }
                        "backend-protocol" => {
                            let up = v.to_ascii_uppercase();
                            req(has("HTTP|HTTPS|GRPC|GRPCS", &up), "proto")?;
                            if c.crd && up.starts_with("GRPC") { c.set("upstream.protocol", RpV::S("2".into())); }
                            c.anns.insert("rgnix.io/backend-protocol".into(), up);
                        }
                        _ => bail!("annotation {k} unsupported"),
                    }
                }
                if has(REV_K, nk) || (nk == "use-regex" && c.regex) { self.n("review", id, format!("Converted {k}")); }
            }
            self.ni(solo, "review", id, "Standalone canary");
            let (gc, num) = (|i: usize| ng[i].map_or_else(Vec::new, csv), |i: usize, lo, hi| ng[i].map(|v| u32_in(v, lo, hi, "int")).transpose());
            let ah = gc(1);
            for h in &ah { HeaderName::from_bytes(h.as_bytes())?; }
            if let Some(v) = ng[0] {
                use std::collections::hash_map::Entry as E;
                let svc = match self.auth_ok.entry((ns, v)) { E::Occupied(e) => e.get().clone(), E::Vacant(e) => e.insert(parse_auth_url(v, ns)?).clone() };
                if !c.crd && !ah.is_empty() { c.anns.insert("rgnix.io/auth-response-headers".into(), ah.join(",")); }
                c.put("security.externalAuth", "auth-service", RpV::Ea(svc.clone(), ah), Some(svc));
            }
            let (mult, rpm) = (num(4, 1, 1000)?, num(3, 1, 60_000_000)?.map(|n| n.div_ceil(60)));
            if let Some(r) = num(2, 1, MAX_W)?.or(rpm) {
                let b = mult.map_or(r, |m| r.saturating_mul(m).min(MAX_W));
                c.put("rateLimit", "limit-rate", RpV::Rl(r, b), Some(format!("{r} burst={b} key=ip")));
            }
            let ck = ng[8].unwrap_or("INGRESSCOOKIE");
            req(ck_ok(ck), "bad cookie")?;
            let mut bal = None;
            if let Some(v) = ng[5] {
                let l = v.to_ascii_lowercase();
                bal = Some(BAL.split('|').find_map(|p| p.split_once(':').filter(|(a, _)| *a == l)).context("bad lb")?.1.to_owned());
            }
            if let Some(v) = ng[6] {
                let m = match v {
                    "$remote_addr" | "$binary_remote_addr" => "ip_hash".into(),
                    _ if v.starts_with("$http_") => format!("hash header:{}", v[6..].replace('_', "-")),
                    _ if v.starts_with("$cookie_") => format!("hash cookie:{}", &v[8..]),
                    _ => bail!("bad hash"),
                };
                Balance::parse(&m)?;
                bal = Some(m);
            }
            if let Some(v) = ng[7] { req(v.eq_ignore_ascii_case("cookie"), "affinity")?; bal = Some(format!("sticky {ck}")); }
            if let Some(b) = bal { c.put("upstream.balance", "balance", RpV::S(b), None); }
            let max_age = num(15, 0, u32::MAX)?.map(|v| v.min(86_400));
            if ng[9].is_some_and(yes) {
                let ac_raw = ng[14].is_some_and(yes);
                let ck_key = ([ng[10], ng[11], ng[12], ng[13]], ac_raw, max_age);
                let cp = if let Some(cached) = self.cors_ok.get(&ck_key) { cached.clone() } else {
                    let (mut ao, mut ac) = (gc(10), ac_raw);
                    ao.extend(ao.is_empty().then(|| "*".into()));
                    let star = ao.iter().any(|o| o == "*");
                    if ac && star { (ac, ao) = (false, vec!["*".into()]); self.n("review", id, "Disabled allowCredentials with *"); }
                    let cp = CorsPolicy { allow_origins: ao, allow_methods: gc(11), allow_headers: gc(12), expose_headers: gc(13), allow_credentials: ac, max_age, ..Default::default() };
                    cp.validate().context("invalid CORS")?;
                    let cp = Arc::new(cp);
                    if !(ac_raw && star) { self.cors_ok.insert(ck_key, cp.clone()); }
                    cp
                };
                self.n("review", id, "Converted CORS");
                if c.crd { c.set("cors", RpV::C(cp)); } else { c.fl.push(Flt::Cors(cp)); }
            }
            Ok(c)
        };
        fn collect_tls(&mut self, ing: &K8sObj, ns: St) -> Result<()> => {
            let m = self.ls.entry(ns.into()).or_default();
            let http_port = if self.http_port == 0 { 80 } else { self.http_port };
            let https_port = if self.https_port == 0 { 443 } else { self.https_port };
            m.entry("http".into()).or_insert_with(|| json!({"name": "http", "protocol": "HTTP", "port": http_port, "allowedRoutes": {"namespaces": {"from": "Same"}}}));
            for tls in &ing.spec.tls {
                let sec = tls.secret_name.as_deref().filter(|s| !s.is_empty()).context("TLS secret")?;
                req(!tls.hosts.is_empty(), "TLS hosts")?;
                for host in &tls.hosts {
                    let nh = norm_host(host);
                    req(gateway::routes::valid_hostname(&nh), "invalid TLS hostname")?;
                    let ln = format!("tls-{}", short_digest(&nh));
                    let l = json!({"name": ln, "hostname": nh, "protocol": "HTTPS", "port": https_port, "tls": {"mode": "Terminate", "certificateRefs": [{"name": sec}]}, "allowedRoutes": {"namespaces": {"from": "Same"}}});
                    req(m.get(&ln).is_none_or(|p| *p == l), "TLS conflict")?; m.insert(ln, l);
                }
            }
            Ok(())
        };
        fn collect_canaries(&mut self, ings: &[&'a K8sObj]) -> HashSet<usize> => {
            let is_c = |o: &K8sObj| o.ann("nginx.ingress.kubernetes.io/canary").is_some_and(yes);
            let mut pkeys = HashSet::with_capacity(ings.len());
            for i in ings.iter().filter(|i| !is_c(i)) { let (ns, rx) = (i.ns(self.dns), i.rx()); i.paths(|h, p| _ = pkeys.insert(p.key(ns, h, rx))); }
            let mut merged = HashSet::new();
            for (idx, ing) in ings.iter().enumerate().filter(|(_, i)| is_c(i)) {
                let (n0, ns) = (&ing.metadata.name, ing.ns(self.dns));
                let id = Id::from(format!("{ns}/{}", if n0.is_empty() { "canary" } else { n0 }));
                let base = match parse_canary(ing) { Ok(b) => b, Err(e) => { merged.insert(idx); self.n("blocker", &id, format!("{e:#}")); continue; } };
                let (mut att, mut fail, rx) = (false, false, ing.rx());
                ing.paths(|h, p| {
                    let key = p.key(ns, h, rx);
                    if !pkeys.contains(&key) { return; }
                    match self.be(&p.backend, ns) {
                        Ok(be) => { let mut ov = base.clone(); ov.4 = be; self.ovs.entry(key).or_default().push(ov); att = true; }
                        Err(e) => { fail = true; self.n("blocker", &id, format!("{e:#}")); }
                    }
                });
                merged.extend((att || fail).then_some(idx));
                self.ni(att, "review", &id, "Merged canary");
            }
            merged
        };
        fn rules(&mut self, ps: &[InPath], h: St, c: &Cfg, ns: St, id: &Id) -> Result<Vec<GwRule>> => {
            let mut out = Vec::with_capacity(ps.len());
            for p in ps {
                let rp = p.path.as_deref().unwrap_or("/");
                let rx = c.regex && rp.bytes().any(|b| b"()[]{}\\*+?$|^".contains(&b));
                req(clean(rp) && !rp.is_empty() && (rx || (rp.starts_with('/') && !rp.contains(['?', '#']))), "invalid path")?;
                let pt = match p.path_type.as_str() {
                    "Exact" => "Exact",
                    "Prefix" | "ImplementationSpecific" if rx => { BoundedRegex::compile(rp, false)?; "RegularExpression" }
                    "Prefix" => "PathPrefix",
                    "ImplementationSpecific" => { self.n("review", id, "ImplementationSpecific -> PathPrefix"); "PathPrefix" }
                    _ => bail!("invalid pathType"),
                };
                let mut fl = c.fl.clone();
                if let Some(r) = &c.redir { fl.insert(0, r.clone()); }
                else if let Some(t) = &c.rewrite {
                    let po = if pt == "PathPrefix" { json!({"type": "ReplacePrefixMatch", "replacePrefixMatch": t}) } else { json!({"type": "ReplaceFullPath", "replaceFullPath": t}) };
                    fl.insert(0, Flt::Raw(json!({"type": "URLRewrite", "urlRewrite": {"path": po}})));
                }
                let (mut bes, mut we, mut wb) = (vec![self.be(&p.backend, ns)?], vec![], vec![]);
                let mut push = |hs, b, f| out.push(GwRule(pt, rp.into(), hs, b, f));
                for ov in self.ovs.get(&p.key(ns, h, c.regex)).into_iter().flatten() {
                    if let Some((hn, val, pat)) = &ov.2 {
                        let (ty, v) = pat.as_deref().map_or(("Exact", val.as_deref().unwrap_or("always")), |s| ("RegularExpression", s));
                        push(vec![(ty, hn.clone(), v.into())], vec![ov.4.clone()], fl.clone());
                    }
                    if let Some(ck) = &ov.3 {
                        push(vec![("RegularExpression", "cookie".into(), format!("(^|;\\s*){}=always(;|$)", regex::escape(ck)))], vec![ov.4.clone()], fl.clone());
                    }
                    if let Some(w) = ov.0 { we.push((w, ov.1)); wb.push(ov.4.clone()); }
                }
                if !we.is_empty() {
                    let (pw, sws, _) = compute_canary_weights(&we)?;
                    bes[0].2 = Some(pw);
                    for (mut b, sw) in wb.into_iter().zip(sws) { b.2 = Some(sw); bes.push(b); }
                }
                push(vec![], bes, fl);
            }
            Ok(out)
        };
        fn convert_one(&mut self, o: &'a K8sObj, ns: St<'a>, nm: St, id: &Id) -> Result<Vec<Out>> => {
            req(o.api_version == "networking.k8s.io/v1", "v1 only")?;
            let mut c = self.parse_anns(o, ns, id)?;
            self.collect_tls(o, ns)?;
            let dp = o.spec.default_backend.as_ref().map(|b| [InPath { path: Some("/".into()), path_type: "Prefix".into(), backend: b.clone() }]);
            let single = o.spec.rules.len() + usize::from(dp.is_some()) == 1;
            let (hsh, bs): (_, S) = (short_digest(id), nm.chars().take(40).collect());
            let base = match bs.trim_matches(['.', '-']) { "" => "route", s => s };
            let mut out = Vec::with_capacity(o.spec.rules.len() * 2 + 1);
            let mk = |r: &'a InRule| Ok::<_, anyhow::Error>((r.host.as_str(), r.http.as_ref().context("no paths")?.paths.as_slice()));
            for (ri, item) in o.spec.rules.iter().map(mk).chain(dp.as_ref().map(|p| Ok(("", p.as_slice())))).enumerate() {
                let (host, ps) = item?;
                let nh = norm_host(host);
                req(nh.is_empty() || gateway::routes::valid_hostname(&nh), "invalid host")?;
                if nh.starts_with("*.") {
                    self.n("review", id, format!("Wildcard host `{nh}` migrated to Gateway API (note: Gateway API matches multi-label subdomains)"));
                }
                let (rs, rn) = (self.rules(ps, host, &c, ns, id)?, format!("{base}-{}-{ri}", &hsh[..10]));
                let hs = (!nh.is_empty()).then(|| nh.into_owned()).into_iter().collect();
                out.push(Out::Rt(rn.clone(), ns.into(), take_or(&mut c.anns, single), self.gw.into(), hs, rs));
                if !c.rp.is_empty() { out.push(Out::Rp(format!("{rn}-policy"), ns.into(), RpSpec(rn.clone(), take_or(&mut c.rp, single)))); }
                let (en, ow, ref sn) = c.modsec;
                if en || ow || sn.is_some() {
                    let mut tr = sn.as_deref().map_or_else(Default::default, modsec::translate_modsec_text);
                    if tr.mode.is_empty() || (en && tr.mode == "off") { tr.mode = "observe".into(); }
                    for mf in &tr.findings { self.n(mf.severity, id, format!("modsecurity-snippet: {}", mf.message)); }
                    let wf = format!("{rn}-waf");
                    let sp = bsp(&tr, &wf, ns, "HTTPRoute", &rn, ow || en);
                    modsec::validate_security_policy_manifest(&sp)?;
                    out.push(Out::Raw(sp));
                    self.sp_n += 1;
                    self.n("review", id, format!("Generated SecurityPolicy `{wf}`"));
                }
            }
            Ok(out)
        };
    }
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn convert(p: &Path, o: Option<&Path>, c: St, g: St, d: St, crd: bool) -> Result<Value> {
    convert_with_ports(p, o, c, g, d, crd, 80, 443)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn convert_with_ports(
    p: &Path,
    o: Option<&Path>,
    c: St,
    g: St,
    d: St,
    crd: bool,
    http_port: u16,
    https_port: u16,
) -> Result<Value> {
    convert_with_options(p, o, c, g, d, crd, http_port, https_port, None)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn convert_with_options(
    p: &Path,
    o: Option<&Path>,
    c: St,
    g: St,
    d: St,
    crd: bool,
    http_port: u16,
    https_port: u16,
    controller_name: Option<&str>,
) -> Result<Value> {
    let controller = match controller_name.map(str::trim).filter(|s| !s.is_empty()) {
        Some(cn) => {
            gateway::validate_controller_name(cn)?;
            cn
        }
        None => gateway::CONTROLLER,
    };
    req(
        tenancy::dns_subdomain_name(c)
            && tenancy::dns_subdomain_name(g)
            && tenancy::namespace_name(d),
        "invalid ids",
    )?;
    req(
        http_port > 0 && https_port > 0,
        "invalid Gateway listener port",
    )?;
    let max_input = crate::runtime::env_parse_clamped(
        "RGNIX_MIGRATE_MAX_INPUT_BYTES",
        4 * 1024 * 1024usize,
        256 * 1024,
        64 * 1024 * 1024,
    );
    let objs = load_objects(&read_bounded(p, max_input)?)?;
    req(objs.len() <= MAX_OBJS, "input exceeds 4096 objects")?;
    let ings: Vec<&K8sObj> = objs.iter().filter(|x| x.kind == "Ingress").collect();
    req(!ings.is_empty(), "no Ingress resources")?;
    let mut m = Migrator {
        dns: d,
        gw: g,
        crd,
        http_port,
        https_port,
        ..Default::default()
    };
    for obj in objs.iter().filter(|x| !x.metadata.name.is_empty()) {
        let (ns, nm) = (obj.ns(d), obj.metadata.name.as_str());
        if obj.kind == "Service" {
            m.svcs.entry((ns, nm)).or_default().extend(
                obj.spec
                    .ports
                    .iter()
                    .filter(|x| !x.name.is_empty())
                    .map(|x| (x.name.as_str(), x.port)),
            );
        } else if obj.kind == "ConfigMap" {
            m.cms.insert((ns, nm), &obj.data);
        }
    }
    let mut items = Vec::with_capacity(ings.len() * 2 + 4);
    items.push(Out::Raw(json!({"apiVersion": GW, "kind": "GatewayClass", "metadata": {"name": c}, "spec": {"controllerName": controller}})));
    let merged = m.collect_canaries(&ings);
    let (mut defs, mut hostless, mut claims) = (
        HashMap::<St, usize>::new(),
        HashSet::new(),
        HashSet::with_capacity(ings.len()),
    );
    for (idx, ing) in ings.iter().enumerate() {
        if merged.contains(&idx) {
            continue;
        }
        let (n0, ns) = (&ing.metadata.name, ing.ns(d));
        let (nm, rx) = (if n0.is_empty() { "ingress" } else { n0 }, ing.rx());
        let id = Id::from(format!("{ns}/{nm}"));
        if ing.spec.default_backend.is_some() {
            *defs.entry(ns).or_default() += 1;
        }
        ing.paths(|h, p| {
            hostless.extend(h.is_empty().then_some(ns));
            m.ni(
                !claims.insert(p.key(ns, h, rx)),
                "blocker",
                &id,
                "Conflicting routes",
            );
        });
        match m.convert_one(ing, ns, nm, &id) {
            Ok(r) => items.extend(r),
            Err(e) => m.n("blocker", &id, format!("{e:#}")),
        }
    }
    for (ns, n) in defs {
        m.ni(
            n > 1 || hostless.contains(ns),
            "blocker",
            &Id::from(ns),
            "Overlapping defaultBackend",
        );
    }
    for (ns, lm) in m.ls {
        let ls: Vec<Value> = lm.into_values().collect();
        items.push(Out::Raw(json!({"apiVersion": GW, "kind": "Gateway", "metadata": {"name": g, "namespace": ns}, "spec": {"gatewayClassName": c, "listeners": ls}})));
    }
    let ok = !m.f.iter().any(|x| x.0 == "blocker");
    if ok && let Some(dst) = o {
        let doc = jobj!(A: "apiVersion" => "v1", B: "kind" => "List", C: "items" => &items);
        super::write_new(dst, serde_yaml_ng::to_string(&doc)?.as_bytes())?;
    }
    let out = ok.then_some(o).flatten();
    Ok(
        json!({"kind": "ingress-to-gateway", "compatible": ok, "ingresses": ings.len(), "resources": items.len(), "security_policies": m.sp_n, "findings": m.f, "output": out, "scope": "Candidate manifests only; existing Services, Secrets and ConfigMaps remain dependencies. Deploy one bound rgnix Gateway or rgnix operator for generated Gateways; verify traffic before cutover."}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ingress_migration_accepts_dotted_gateway_names_and_downgrades_metadata_annotations() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = dir.path().join("ingress.yaml");
        std::fs::write(
            &manifest,
            r#"
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web
  namespace: prod
  annotations:
    meta.helm.sh/release-name: web
    helm.sh/hook: post-install
    argocd.argoproj.io/tracking-id: app:networking.k8s.io/Ingress:prod/web
    cert-manager.io/cluster-issuer: letsencrypt-prod
    external-dns.alpha.kubernetes.io/hostname: app.example.com
    kubectl.kubernetes.io/restartedAt: "2026-01-01T00:00:00Z"
spec:
  rules:
    - host: app.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: web
                port:
                  number: 80
"#,
        )
        .unwrap();
        let report = convert(
            &manifest,
            None,
            "rgnix.io.class",
            "edge.prod.gw",
            "default",
            false,
        )
        .unwrap();
        assert_eq!(report["compatible"], true, "report: {report}");
        let findings = report["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 6);
        assert!(findings.iter().all(|f| f["severity"] == "warning"));

        let bad = dir.path().join("bad.yaml");
        std::fs::write(
            &bad,
            r#"
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: bad
  namespace: prod
  annotations:
    nginx.ingress.kubernetes.io/configuration-snippet: "more_set_headers X-A: 1;"
spec:
  rules:
    - host: bad.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: web
                port:
                  number: 80
"#,
        )
        .unwrap();
        let bad_report = convert(&bad, None, "rgnix", "edge", "default", false).unwrap();
        assert_eq!(bad_report["compatible"], false);
        assert!(
            bad_report["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["severity"] == "blocker")
        );
    }

    #[test]
    fn converts_high_frequency_ingress_nginx_annotations_and_merges_canary_and_modsec() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("full-ingress.yaml");
        let dst = dir.path().join("gateway-out.yaml");
        std::fs::write(
            &src,
            r#"
apiVersion: v1
kind: ConfigMap
metadata:
  name: resp-headers
  namespace: prod
data:
  X-Frame-Options: DENY
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: api
  namespace: prod
  annotations:
    nginx.ingress.kubernetes.io/auth-url: "http://auth-svc.prod.svc.cluster.local:8080/verify"
    nginx.ingress.kubernetes.io/auth-response-headers: "X-User,X-Tenant"
    nginx.ingress.kubernetes.io/limit-rps: "50"
    nginx.ingress.kubernetes.io/limit-burst-multiplier: "3"
    nginx.ingress.kubernetes.io/limit-connections: "20"
    nginx.ingress.kubernetes.io/enable-cors: "true"
    nginx.ingress.kubernetes.io/cors-allow-origin: "https://app.example.com"
    nginx.ingress.kubernetes.io/cors-allow-credentials: "true"
    nginx.ingress.kubernetes.io/cors-max-age: "600"
    nginx.ingress.kubernetes.io/affinity: "cookie"
    nginx.ingress.kubernetes.io/session-cookie-name: "API_STICKY"
    nginx.ingress.kubernetes.io/custom-headers: "prod/resp-headers"
    nginx.ingress.kubernetes.io/enable-modsecurity: "true"
    nginx.ingress.kubernetes.io/enable-owasp-core-rules: "true"
    nginx.ingress.kubernetes.io/modsecurity-snippet: |
      SecRuleEngine On
      SecRule REQUEST_URI "@rx /secret-admin" "id:2001,phase:1,deny,severity:'CRITICAL'"
spec:
  rules:
    - host: api.example.com
      http:
        paths:
          - path: /v1
            pathType: Prefix
            backend:
              service:
                name: api-v1
                port:
                  number: 8080
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: api-canary
  namespace: prod
  annotations:
    nginx.ingress.kubernetes.io/canary: "true"
    nginx.ingress.kubernetes.io/canary-weight: "20"
    nginx.ingress.kubernetes.io/canary-by-header: "X-Canary"
    nginx.ingress.kubernetes.io/canary-by-header-value: "yes"
spec:
  rules:
    - host: api.example.com
      http:
        paths:
          - path: /v1
            pathType: Prefix
            backend:
              service:
                name: api-v2
                port:
                  number: 8080
"#,
        )
        .unwrap();

        let report = convert(&src, Some(&dst), "rgnix", "edge", "default", true).unwrap();
        assert_eq!(report["compatible"], true, "report: {report}");
        assert_eq!(report["security_policies"], 1);

        let list: Value = serde_yaml_ng::from_str(&std::fs::read_to_string(&dst).unwrap()).unwrap();
        let items = list["items"].as_array().unwrap();
        let route = items.iter().find(|i| i["kind"] == "HTTPRoute").unwrap();
        let rules = route["spec"]["rules"].as_array().unwrap();
        assert_eq!(
            rules.len(),
            2,
            "expected header canary rule + weighted rule"
        );
        assert_eq!(rules[0]["matches"][0]["headers"][0]["name"], "X-Canary");
        assert_eq!(rules[0]["backendRefs"][0]["name"], "api-v2");
        assert_eq!(rules[1]["backendRefs"][0]["weight"], 80);
        assert_eq!(rules[1]["backendRefs"][1]["weight"], 20);
        assert!(
            rules[1]["filters"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["type"] == "ResponseHeaderModifier")
        );

        let rp = items.iter().find(|i| i["kind"] == "RoutePolicy").unwrap();
        assert_eq!(
            rp["spec"]["security"]["externalAuth"]["service"],
            "auth-svc:8080/verify"
        );
        assert_eq!(rp["spec"]["rateLimit"]["local"]["requestsPerSecond"], 50);
        assert_eq!(rp["spec"]["rateLimit"]["local"]["burst"], 150);
        assert_eq!(rp["spec"]["concurrency"]["limit"], 20);
        assert_eq!(rp["spec"]["upstream"]["balance"], "sticky API_STICKY");
        assert_eq!(rp["spec"]["cors"]["allowCredentials"], true);
        assert_eq!(rp["spec"]["cors"]["maxAge"], 600);

        let sp = items
            .iter()
            .find(|i| i["kind"] == "SecurityPolicy")
            .unwrap();
        assert_eq!(sp["apiVersion"], "rgnix.io/v1beta1");
        assert_eq!(sp["spec"]["mode"], "enforce");
        assert_eq!(sp["spec"]["waf"]["customRules"][0]["id"], "modsec-2001");
    }

    #[test]
    fn ingress_migration_supports_custom_listener_ports_and_custom_cluster_domain() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("custom.yaml");
        let dst = dir.path().join("out.yaml");
        std::fs::write(
            &src,
            r#"
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: custom-ports
  namespace: prod
spec:
  tls:
    - hosts: [app.example.com]
      secretName: app-tls
  rules:
    - host: app.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: web
                port:
                  number: 8080
"#,
        )
        .unwrap();
        let rep = convert_with_ports(
            &src,
            Some(&dst),
            "rgnix",
            "edge",
            "default",
            true,
            8080,
            8443,
        )
        .unwrap();
        assert_eq!(rep["compatible"], true);
        let list: Value = serde_yaml_ng::from_str(&std::fs::read_to_string(&dst).unwrap()).unwrap();
        let gw = list["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["kind"] == "Gateway")
            .unwrap();
        let ports: Vec<u64> = gw["spec"]["listeners"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["port"].as_u64().unwrap())
            .collect();
        assert!(
            ports.contains(&8080) && ports.contains(&8443),
            "ports: {ports:?}"
        );

        // Verify auth URL parsing recognizes arbitrary cluster domains (not just cluster.local).
        assert_eq!(
            parse_auth_url_with_domain(
                "http://auth-svc.prod.svc.corp.internal:8080/check",
                "prod",
                "corp.internal",
            )
            .unwrap(),
            "auth-svc:8080/check"
        );

        // Wildcard hosts + unknown third-party annotations migrate with review findings,
        // while unknown rgnix.io/* annotations still block.
        let wild = dir.path().join("wild.yaml");
        std::fs::write(
            &wild,
            r#"
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: wild
  namespace: prod
  annotations:
    company.io/owner: checkout-team
spec:
  tls:
    - hosts: ["*.app.example.com"]
      secretName: wild-tls
  rules:
    - host: "*.app.example.com"
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: web
                port:
                  number: 80
"#,
        )
        .unwrap();
        let wrep = convert(&wild, None, "rgnix", "edge", "default", true).unwrap();
        assert_eq!(wrep["compatible"], true, "wildcard report: {wrep}");
        assert!(wrep["findings"].as_array().unwrap().iter().any(|f| {
            f["severity"] == "review"
                && f["message"]
                    .as_str()
                    .unwrap_or("")
                    .contains("company.io/owner")
        }));
    }
}

//! Embedded Web Console (`/ui`) with hash-pinned CSP and RBAC-isolated bounded `/v1/topology`.

use super::auth::Principal;
use crate::model::{Action, Route, RuntimeSnapshot as Snap};
use crate::{proxy::l4::L4Mode, proxy::l4::L4Route as L4R, runtime::Shared, traffic::RateScope};
use serde::{Serialize, Serializer, ser::SerializeMap};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, hash_map::Entry};
use std::{net::SocketAddr, sync::OnceLock};

#[cfg(feature = "admin-ui")]
pub const UI_HTML: &str = include_str!("ui.html");
#[cfg(not(feature = "admin-ui"))]
pub const UI_HTML: &str = "";
pub const DEFAULT_TOPOLOGY_LIMIT: usize = 256;
pub const MAX_TOPOLOGY_LIMIT: usize = 500;

pub fn max_topology_limit() -> usize {
    crate::runtime::env_parse_clamped(
        "RGNIX_ADMIN_MAX_TOPOLOGY_LIMIT",
        MAX_TOPOLOGY_LIMIT,
        64,
        10_000,
    )
}
type OId<'a> = Option<Id<'a>>;
type Ss<'a> = HashSet<&'a str>;
type Out<'a> = (Vec<Node<'a>>, Vec<Edge<'a>>);
type Seen<'a> = HashMap<(&'a str, u16), u16>;
type Sets<'a> = (HashSet<u16>, Ss<'a>, Ss<'a>, Ss<'a>);

macro_rules! jobj { ($($t:ident : $k:literal => $v:expr),* $(; $($ot:ident : $ok:literal => $ov:expr),*)?) => {{
    struct _J<$($t,)* $($($ot,)*)?>($($t,)* $($(Option<$ot>,)*)?);
    impl<$($t: Serialize,)* $($($ot: Serialize,)*)?> Serialize for _J<$($t,)* $($($ot,)*)?> {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { let mut m = s.serialize_map(None)?; #[allow(non_snake_case)] let _J($($t,)* $($($ot,)*)?) = self; $(m.serialize_entry($k, $t)?;)* $($(if let Some(x) = $ot { m.serialize_entry($ok, x)?; })*)? m.end() }
    }
    _J($($v,)* $($($ov,)*)?)
}}; }
macro_rules! ser { ($($t:ty => |$x:ident, $s:ident| $e:expr;)*) => { $(impl Serialize for $t { fn serialize<S: Serializer>(&self, $s: S) -> Result<S::Ok, S::Error> { let $x = self; $e } })* }; }
macro_rules! fns { ($($v:vis fn $f:ident($($p:tt)*) $(-> $r:ty)? => $e:expr;)*) => { $($v fn $f($($p)*) $(-> $r)? { $e })* }; }

#[derive(Clone, Copy)]
struct Id<'a>(&'static str, &'a str, &'a str);
enum Node<'a> {
    Ls(&'a str, u8),
    Be(&'a str, bool, bool, usize, usize),
    L7(Id<'a>, &'a Route, Vec<&'a str>),
    L4(Id<'a>, &'a str, Option<&'a str>, &'a L4R),
}
struct Edge<'a>(Id<'a>, Id<'a>, &'static str, Option<u32>);
struct Ro<'a>(&'a str, Option<&'a str>, Value);
ser! {
    Id<'_> => |x, s| s.collect_str(&format_args!("{}{}{}", x.0, x.1, x.2));
    Ro<'_> => |x, s| jobj!(A: "route" => x.0, B: "namespace" => x.1, C: "state" => &x.2).serialize(s);
    Edge<'_> => |x, s| jobj!(A: "from" => x.0, B: "to" => x.1, C: "kind" => x.2; D: "weight" => x.3).serialize(s);
    Node<'_> => |x, s| match x {
        Self::Ls(a, f) => jobj!(A: "id" => Id("listener:", a, ""), B: "kind" => "listener", C: "label" => a, D: "tls" => f & 1 != 0, E: "http2" => f & 2 != 0).serialize(s),
        Self::Be(k, hp, t, h, tot) => jobj!(A: "id" => Id("backend:", "", k), B: "kind" => ["backend", "honeypot"][*hp as usize], C: "label" => k, D: "tls" => t, E: "healthy" => h, F: "total" => tot).serialize(s),
        Self::L4(id, lb, ns, r) => jobj!(A: "id" => id, B: "kind" => "route", C: "label" => lb, D: "route_id" => &r.id, E: "hosts" => &r.hostnames, F: "namespace" => ns).serialize(s),
        Self::L7(id, r, hs) => {
            let st = &r.settings;
            let ex = st.experiment.declarative.is_some() || st.experiment.experiment_id.is_some();
            let rl = st.traffic.rate.as_ref().map(|x| ["local", "gossip"][(x.scope == RateScope::Gossip) as usize]);
            let waf = st.defense.as_ref().map(|d| d.policy.mode.as_str());
            jobj!(A: "id" => id, B: "kind" => "route", C: "label" => r.matcher.path(), D: "route_id" => &r.id, E: "hosts" => hs, F: "namespace" => r.namespace.as_deref(), G: "cors" => st.cors.is_some(), H: "waf_mode" => waf, I: "rate_scope" => rl, J: "has_experiment" => ex, K: "has_script" => r.script.is_some()).serialize(s)
        }
    };
}

struct Gr<'a>(
    &'a Snap,
    (usize, usize, usize, bool),
    Out<'a>,
    Seen<'a>,
    Sets<'a>,
);
impl<'a> Gr<'a> {
    fns! {
        fn be(&mut self, f: OId<'a>, k: Option<&'a str>, kd: &'static str, w: Option<u32>) => {
            let Some(k) = k else { return };
            self.4.2.extend((!self.1.3).then_some(k));
            let Some(from) = f else { return };
            if self.4.1.insert(k) {
                let (h, t, tl) = self.0.backends.get(k).map_or((0, 0, false), |b| { let o = b.observation(); (o.eligible, o.endpoints, b.tls) });
                self.2.0.push(Node::Be(k, kd == "honeypot", tl, h, t));
            }
            self.2.1.push(Edge(from, Id("backend:", "", k), kd, w));
        };
        fn claim(&mut self, k: (&'a str, u16), a: &'a str, fl: u8, h: &'a [String]) -> Option<OId<'a>> => {
            let (n, l4, li, la) = (self.3.len(), k.1 >= 0x8000, k.1 & 0x7fff, &a[..a.len() - 1]);
            let first = match self.3.entry(k) {
                Entry::Occupied(e) => {
                    if let Some(Node::L7(_, _, rh)) = self.2.0.get_mut(*e.get() as usize) {
                        for x in h { rh.extend((!rh.contains(&x.as_str())).then_some(x.as_str())); }
                    }
                    return None;
                }
                Entry::Vacant(v) => {
                    if self.1.2 >= self.1.1 { v.insert(u16::MAX); return Some(None); }
                    let first = self.4.3.insert(k.0);
                    if n < self.1.0 { v.insert(u16::MAX); return Some(None); }
                    self.1.2 += 1;
                    self.2.0.extend(self.4.0.insert(li).then_some(Node::Ls(la, fl)));
                    v.insert(self.2.0.len() as u16);
                    first
                }
            };
            let rid = Id(["route:", "route:l4:"][(l4 && !first) as usize], if first { "" } else { a }, k.0);
            self.2.1.push(Edge(Id("listener:", la, ""), rid, "route", None));
            Some(Some(rid))
        };
    }
}

fns! {
    pub fn ui_response() -> http::Response<Vec<u8>> => {
        static CSP: OnceLock<String> = OnceLock::new();
        let csp: &str = CSP.get_or_init(|| ui_csp_header(UI_HTML));
        ui_response_with_csp(UI_HTML, csp)
    };
    pub fn ui_response_for_html(html: &str) -> http::Response<Vec<u8>> => {
        let csp = ui_csp_header(html);
        ui_response_with_csp(html, &csp)
    };
    fn ui_csp_header(html: &str) -> String => {
        let mut hashes: Vec<String> = Vec::new();
        let lower = html.to_ascii_lowercase();
        let mut cursor = 0usize;
        while let Some(rel_start) = lower[cursor..].find("<script") {
            let tag_start = cursor + rel_start;
            let after_name = tag_start + "<script".len();
            if let Some(&b) = lower.as_bytes().get(after_name)
                && !matches!(b, b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'/')
            {
                cursor = after_name;
                continue;
            }
            let Some(rel_gt) = lower[after_name..].find('>') else {
                break;
            };
            let tag_end = after_name + rel_gt;
            let attrs = &lower[after_name..tag_end];
            let content_start = tag_end + 1;
            let Some(rel_close) = lower[content_start..].find("</script>") else {
                break;
            };
            let content_end = content_start + rel_close;
            let has_src = attrs.split_whitespace().any(|tok| {
                let t = tok.trim_matches(['/', '\'', '"']);
                t == "src" || t.starts_with("src=")
            });
            if !has_src {
                let body = &html[content_start..content_end];
                let h = crate::crypto::base64_encode(&Sha256::digest(body.as_bytes()));
                hashes.push(format!("'sha256-{h}'"));
            }
            cursor = content_end + "</script>".len();
        }
        let script_src = if hashes.is_empty() {
            "'none'".to_owned()
        } else {
            hashes.join(" ")
        };
        format!("default-src 'none'; style-src 'unsafe-inline'; script-src {script_src}; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; object-src 'none'; frame-ancestors 'none'")
    };
    fn ui_response_with_csp(html: &str, csp: &str) -> http::Response<Vec<u8>> => {
        let hs = "Content-Type=text/html; charset=utf-8|Cache-Control=no-store|Referrer-Policy=no-referrer|X-Content-Type-Options=nosniff|X-Frame-Options=DENY";
        let mut b = http::Response::builder().status(200).header("Content-Security-Policy", csp);
        for (k, v) in hs.split('|').filter_map(|p| p.split_once('=')) { b = b.header(k, v); }
        b.body(html.as_bytes().to_vec()).unwrap()
    };
    pub fn topology_json(s: &Shared, sn: &Snap, p: &Principal) -> Vec<u8> => topology_json_paged(s, sn, p, 0, DEFAULT_TOPOLOGY_LIMIT);
    pub fn topology_payload(s: &Shared, sn: &Snap, p: &Principal) -> Value => topology_payload_paged(s, sn, p, 0, DEFAULT_TOPOLOGY_LIMIT);
    pub fn topology_payload_paged(s: &Shared, sn: &Snap, p: &Principal, o: usize, n: usize) -> Value => serde_json::from_slice(&topology_json_paged(s, sn, p, o, n)).unwrap();
    pub fn topology_json_paged(s: &Shared, sn: &Snap, p: &Principal, o: usize, n: usize) -> Vec<u8> => {
        let (principal, cap, global) = (p, n.clamp(1, max_topology_limit()), p.global());
        let (mut lf, mut addrs) = (HashMap::<SocketAddr, (u16, u8)>::new(), Vec::new());
        let mut reg = |a, fl| _ = lf.entry(a).or_insert_with(|| { addrs.push(format!("{a}:")); (addrs.len() as u16 - 1, fl) });
        for l in &sn.listeners { reg(l.address, u8::from(l.tls) | (u8::from(l.http2) << 1)); }
        for h in &sn.hosts { reg(h.listener, 0); }
        for (&a, c) in &sn.l4.listeners { reg(a, u8::from(c.mode == L4Mode::TlsPassthrough)); }
        let rc: usize = sn.hosts.iter().map(|h| h.routes.len()).sum();
        let mut g = Gr(sn, (o, cap, 0, global), (Vec::with_capacity(cap * 2), Vec::with_capacity(cap * 2)), HashMap::with_capacity(rc), Default::default());
        for l in sn.listeners.iter().filter(|_| global) {
            let (li, fl) = lf[&l.address];
            g.2.0.extend(g.4.0.insert(li).then_some(Node::Ls(addrs[li as usize].trim_end_matches(':'), fl)));
        }
        let mut ro = Vec::new();
        for host in &sn.hosts {
            let ((li, fl), h0, ac) = (lf[&host.listener], &host.names, addrs[lf[&host.listener].0 as usize].as_str());
            for r in host.routes.iter().filter(|r| principal.route(r)) {
                let Some(rid) = g.claim((&r.id, li), ac, fl, h0) else { continue };
                if let Some(id) = rid {
                    g.2.0.push(Node::L7(id, r, h0.iter().map(String::as_str).collect()));
                    ro.extend(r.rollout.as_ref().map(|x| Ro(&r.id, r.namespace.as_deref(), x.diagnostic())));
                } else if global { continue; }
                if let Action::Proxy { backend, .. } = &r.action { g.be(rid, Some(backend), "primary", Some(100)); }
                if let Some(gw) = &r.settings.gateway {
                    for (b, w) in &gw.backends { g.be(rid, b.as_deref(), "primary", Some(*w)); }
                    let mut sm = Ss::new();
                    for m in gw.mirrors.iter().chain(&gw.mirror) { g.be(rid, m.backend.as_deref().filter(|k| sm.insert(*k)), "shadow", None); }
                }
                if let Some(d) = &r.settings.defense {
                    g.be(rid, d.honeypot_backend_key.as_deref(), "honeypot", None);
                    g.be(rid, d.forensic_mirror_key.as_deref(), "forensic_mirror", None);
                }
            }
        }
        for (&addr, cfg) in &sn.l4.listeners {
            let (li, tls) = (lf[&addr].0, cfg.mode == L4Mode::TlsPassthrough);
            let (ac, lb) = (addrs[li as usize].as_str(), ["TCP", "TLS passthrough"][tls as usize]);
            for r in &cfg.routes {
                let rns = r.id.split_once('/').map(|(n, _)| n);
                if !global && !rns.is_some_and(|n| principal.allows(n)) { continue; }
                let Some(rid) = g.claim((&r.id, li | 0x8000), ac, u8::from(tls), &[]) else { continue };
                g.2.0.extend(rid.map(|id| Node::L4(id, lb, rns, r)));
                for (b, w) in r.backends.iter().filter(|_| rid.is_some() || !global) { g.be(rid, b.as_deref(), "primary", Some(*w)); }
            }
        }
        let (tot_b, tot_r) = ([g.4.2.len(), sn.backends.len()][global as usize], g.3.len());
        let def = principal.global().then(|| jobj!(A: "stats" => s.taint.stats(), B: "gossip_enabled" => s.taint_gossip.enabled, C: "gossip_peers" => s.taint_gossip.peers.len(), D: "forensic_events" => s.forensic_ring.len()));
        let acme = principal.global().then_some(sn.acme.as_ref()).flatten().map(|c| {
            let red = |mut u: url::Url| { let _ = (u.set_username(""), u.set_password(None), u.set_query(None), u.set_fragment(None)); String::from(u) };
            let dir = url::Url::parse(&c.directory).map_or_else(|_| "[redacted]".into(), red);
            let doms: Vec<&str> = c.domains.iter().take(256).map(String::as_str).collect();
            let iss: Vec<String> = s.acme.as_ref().map_or_default(|a| a.list_issued_domains().into_iter().take(256).collect());
            jobj!(A: "directory" => dir, B: "challenge" => &c.challenge, C: "domains" => doms, D: "issued" => iss)
        });
        let root = jobj!(A: "version" => sn.version, B: "sha256" => &sn.content_hash, C: "ready" => sn.ready, D: "file_mode" => s.file_mode, E: "truncated" => o.saturating_add(g.1.2) < tot_r, F: "pagination" => jobj!(A: "offset" => o, B: "limit" => cap, C: "emitted_routes" => g.1.2, D: "total_routes" => tot_r, E: "total_backends" => tot_b), G: "principal" => jobj!(A: "name" => &principal.name, B: "role" => &principal.role, C: "global" => global, D: "writer" => principal.writer(), E: "namespaces" => &principal.namespaces), H: "nodes" => &g.2.0, I: "edges" => &g.2.1, J: "rollouts" => &ro, K: "defense" => def, L: "acme" => acme);
        let mut buf = Vec::with_capacity(g.2.0.len() * 192 + g.2.1.len() * 96 + 512);
        serde_json::to_writer(&mut buf, &root).unwrap();
        buf
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ui_response_contains_embedded_console_and_exact_csp_script_hash() {
        let resp = ui_response();
        assert_eq!(resp.status(), 200);
        assert_eq!(
            resp.headers().get("content-type").unwrap(),
            "text/html; charset=utf-8"
        );
        assert_eq!(resp.headers().get("x-frame-options").unwrap(), "DENY");
        assert_eq!(
            resp.headers().get("referrer-policy").unwrap(),
            "no-referrer"
        );
        let csp = resp
            .headers()
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(UI_HTML.matches("<script>").count(), 1);
        assert_eq!(UI_HTML.matches("</script>").count(), 1);
        let script_body = UI_HTML
            .split_once("<script>")
            .and_then(|(_, r)| r.split_once("</script>"))
            .unwrap()
            .0;
        let expected_hash = crate::crypto::base64_encode(&Sha256::digest(script_body.as_bytes()));
        assert!(
            csp.contains(&format!("script-src 'sha256-{expected_hash}'"))
                && csp.contains("connect-src 'self'")
                && !csp.contains("script-src 'unsafe-inline'"),
            "CSP hash mismatch: {csp}"
        );
        let html = std::str::from_utf8(resp.body()).unwrap();
        let before_script = html.split_once("<script>").unwrap().0;
        for inline_ev in [
            "onclick=",
            "onload=",
            "onerror=",
            "onsubmit=",
            "javascript:",
        ] {
            assert!(!before_script.to_ascii_lowercase().contains(inline_ev));
        }
        assert!(
            html.contains("rgnix Console")
                && html.contains("/v1/topology")
                && html.contains("/v1/defense/taint")
                && html.contains("/v1/simulate")
                && !html.contains("innerHTML")
        );
    }

    #[test]
    fn ui_csp_hashes_multiple_inline_and_module_scripts_and_skips_external_src() {
        let s1 = "window.a = 1;";
        let s2 = "export const b = 2;";
        let html = format!(
            r#"<!doctype html><html><body><script src="/static/app.js"></script><script>{s1}</script><script type="module">{s2}</script></body></html>"#
        );
        let resp = ui_response_for_html(&html);
        let csp = resp
            .headers()
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap();
        let h1 = crate::crypto::base64_encode(&Sha256::digest(s1.as_bytes()));
        let h2 = crate::crypto::base64_encode(&Sha256::digest(s2.as_bytes()));
        assert!(
            csp.contains(&format!("script-src 'sha256-{h1}' 'sha256-{h2}'")),
            "expected both inline script hashes in CSP: {csp}"
        );
    }
}

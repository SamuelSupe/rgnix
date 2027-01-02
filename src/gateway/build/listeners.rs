use super::{cond_at, conditions_at, l4::ActiveL4Listener as L4L};
use crate::gateway::{GROUP, controller::*, references::*, routes::*, status::*};
use crate::{ingress::policy as ip, model::*, proxy::l4::L4Mode};
use kube::{ResourceExt, core::DynamicObject as Dyn};
use serde_json::{Value as Val, json};
use std::{collections::*, net::SocketAddr as Sa, sync::Arc};
type Obj = Arc<Dyn>;
type Act = (usize, usize, bool);
type In<'a> = (&'a Resources, &'a Options, &'a str);
type Pg<'a> = PreparedGateway<'a>;
type Tc<'a> = TlsCaches<'a>;
type Snap = RuntimeSnapshot;
type PVecs = (Vec<Val>, Vec<Act>, Vec<L4L>);
const UV: &str = "UnsupportedValue";
pub(super) struct PreparedGateway<'a>(pub &'a Obj, pub [bool; 4], pub &'a [Val], pub PVecs);
pub(super) fn emit_gateway_class_statuses(
    res: &Resources,
    opt: &Options,
    ts: &str,
    up: &mut Vec<Update>,
) {
    if !opt.manage_gateway_class_status {
        return;
    }
    let controller = opt.effective_controller_name();
    for c in objects(res, "GatewayClass") {
        if text(&c.data["spec"], "controllerName", "") == controller {
            let ok = crate::gateway::proxy_config::parse_gateway_class_parameters_ref(c).is_ok();
            let (r, m) = sel(ok, ("Accepted", "Ok"), ("InvalidParameters", "Bad"));
            let st = json!({"conditions": [cond_at(c, "Accepted", ok, r, m, ts)]});
            up.push(Update::new("GatewayClass", c, st));
        }
    }
}
fn gw_spec_ok(s: &Val, ls: &[Val]) -> bool {
    let vs = |o: &serde_json::Map<String, Val>| o.values().all(Val::is_string);
    let sm = |v: &Val| v.as_object().is_some_and(vs);
    let pr_ok = |pr: &Val| {
        pr.is_null()
            || (keys_only(pr, "group kind name")
                && pr["group"].as_str() == Some(crate::gateway::proxy_config::PROXY_CONFIG_GROUP)
                && pr["kind"].as_str() == Some(crate::gateway::proxy_config::PROXY_CONFIG_KIND)
                && pr["name"]
                    .as_str()
                    .is_some_and(crate::tenancy::dns_subdomain_name))
    };
    let inf = |v: &Val| {
        let ok = keys_only(v, "labels annotations parametersRef") && pr_ok(&v["parametersRef"]);
        ok && is_null_or(v.get("labels"), sm) && is_null_or(v.get("annotations"), sm)
    };
    let addrs_ok = |v: &Val| {
        v.as_array().is_some_and(|arr| {
            arr.len() <= 16
                && arr.iter().all(|entry| {
                    keys_only(entry, "type value")
                        && entry
                            .get("type")
                            .and_then(Val::as_str)
                            .is_none_or(|t| t == "IPAddress")
                        && entry
                            .get("value")
                            .and_then(Val::as_str)
                            .is_some_and(|ip| ip.parse::<std::net::IpAddr>().is_ok())
                })
        })
    };
    let k = keys_only(s, "gatewayClassName listeners infrastructure addresses tls");
    let t = is_null_or(s.get("tls"), |v| validate_gateway_tls_spec(v, ls));
    k && t && is_null_or(s.get("addresses"), addrs_ok) && is_null_or(s.get("infrastructure"), inf)
}
fn resolve_addr(s: &Snap, o: &Options, pr: &str, l4: L4Mode, p: u64) -> Option<Sa> {
    let ext = u16::try_from(p).ok().filter(|&p| p > 0)?;
    let l7 = (l4 == L4Mode::None && matches!(pr, "HTTP" | "HTTPS")).then(|| {
        let (t, w) = (pr == "HTTPS", sel(pr == "HTTPS", o.https_port, o.http_port));
        let bp = s.gateway_ports.get(&(t, ext)).copied();
        let hit = |l: &&Listener| l.tls == t && bp.map_or(ext == w, |b| l.address == b);
        s.listeners.iter().find(hit).map(|l| l.address)
    });
    l7.unwrap_or_else(|| s.l4_ports.get(&(l4, ext)).copied())
}
pub(super) fn prepare_gateway<'a>(i: In<'a>, s: &mut Snap, c: &mut Tc<'_>) -> Option<Pg<'a>> {
    let (r, o, ts) = i;
    let gw = find(r, "Gateway", &o.namespace, &o.name)?;
    let cn = text(&gw.data["spec"], "gatewayClassName", "");
    let cls = find(r, "GatewayClass", "", cn)?;
    (text(&cls.data["spec"], "controllerName", "") == o.effective_controller_name())
        .then_some(())?;
    let (spec, an) = (&gw.data["spec"], gw.annotations());
    let cok = crate::gateway::proxy_config::parse_gateway_class_parameters_ref(cls).is_ok();
    let ev = an.get("rgnix.io/experiments-disabled");
    let exp = ev.is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let req_sec = an
        .get("rgnix.io/require-security-policy")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let tpol = (!an.is_empty()).then(|| ip::parse_listener_tls_policy(&ip::annotations(an)));
    let tpol = tpol.transpose().map(Option::flatten);
    let ls = spec["listeners"].as_array().map_or(&[][..], Vec::as_slice);
    let gok = cok && tpol.is_ok() && gw_spec_ok(spec, ls);
    if let Ok(Some(pol)) = tpol {
        for l in &mut s.listeners {
            l.tls.then(|| l.tls_policy = pol.clone());
        }
    }
    let (mut sts, mut act, mut l4s) = (Vec::with_capacity(ls.len()), vec![], vec![]);
    let (mut seen, mut pmap) = (BTreeSet::new(), BTreeMap::<u64, &str>::new());
    for (idx, l) in ls.iter().enumerate() {
        let nm = text(l, "name", "");
        let (h, pr) = (text(l, "hostname", ""), text(l, "protocol", ""));
        let (p, (kinds, bad_k)) = (l["port"].as_u64().unwrap_or(0), listener_route_kinds(l));
        let pass = pr == "TLS" && text(&l["tls"], "mode", "Terminate") == "Passthrough";
        let l4 = sel(pr == "TCP", L4Mode::Tcp, L4Mode::None);
        let l4 = sel(pass, L4Mode::TlsPassthrough, l4);
        let addr = resolve_addr(s, o, pr, l4, p);
        let conf = p > 0 && *pmap.entry(p).or_insert(pr) != pr;
        let uniq = seen.insert((p, h));
        let keys = keys_only(l, "name hostname port protocol tls allowedRoutes");
        let u1 = (matches!(pr, "HTTP" | "TCP") && !l["tls"].is_null()) || (pr == "TLS" && !pass);
        let u = u1 || (pass && !keys_only(&l["tls"], "mode")) || (pr == "TCP" && !h.is_empty());
        let bad_p = !matches!(pr, "HTTP" | "HTTPS" | "TLS" | "TCP");
        let bad_l = !(gok && uniq && keys && (h.is_empty() || valid_hostname(h)));
        let rs = sel(bad_l, UV, "Accepted");
        let rs = sel(addr.is_none(), "PortUnavailable", rs);
        let rs = sel(conf, "ProtocolConflict", sel(u, UV, rs));
        let mut rs = sel(bad_p, "UnsupportedProtocol", rs);
        let (mut ok, mut rok, mut rr) = (rs == "Accepted", true, "ResolvedRefs");
        let mut ms = rs.to_owned();
        let cerr = (ok && pr == "HTTPS").then(|| certificate((r, gw, l), s, addr.unwrap(), c));
        if let Some(Err(e)) = cerr {
            (rok, ok, ms) = (false, false, format!("{e:#}"));
            let k = "RefNotPermitted InvalidFrontendValidation InvalidCACertificateKind InvalidCACertificateRef";
            let hit = k.split(' ').find(|t| ms.contains(t));
            rr = hit.unwrap_or("InvalidCertificateRef");
            let ca_fail = matches!(
                rr,
                "InvalidCACertificateRef"
                    | "InvalidCACertificateKind"
                    | "InvalidFrontendValidation"
            ) || (rr == "RefNotPermitted" && ms.contains("frontend CA"));
            rs = sel(ca_fail, "NoValidCACertificate", "Invalid");
        }
        (rok && bad_k).then(|| (rok, rr) = (false, "InvalidRouteKinds"));
        let mut cs = conditions_at(gw, ok, rs, &ms, rok, rr, ts);
        let prg = sel(ok, "Programmed", "Invalid");
        cs.push(cond_at(gw, "Programmed", ok, prg, &ms, ts));
        let mk = |k| json!({"group": GROUP, "kind": k});
        let sk: Vec<_> = kinds.into_iter().map(mk).collect();
        sts.push(json!({"name": nm, "supportedKinds": sk, "attachedRoutes": 0, "conditions": cs}));
        if let Some(address) = addr.filter(|_| uniq && !conf) {
            if l4 != L4Mode::None {
                l4s.push(L4L(idx, address, l4, ok));
            } else {
                let ls = &mut s.gateway.as_mut().unwrap().listeners;
                ls.push(ListenerRoutes {
                    address,
                    hostname: h.into(),
                    entries: vec![],
                });
                act.push((idx, ls.len() - 1, ok));
            }
        }
    }
    Some(PreparedGateway(
        gw,
        [cok, gok, exp, req_sec],
        ls,
        (sts, act, l4s),
    ))
}
pub(super) fn finalize_gateway_status(
    mut p: Pg<'_>,
    att: impl Fn(usize) -> usize,
    (rp, pe, ts): (bool, bool, &str),
    snap: &mut Snap,
    up: &mut Vec<Update>,
) {
    for (i, st) in p.3.0.iter_mut().enumerate() {
        st["attachedRoutes"] = json!(att(i));
    }
    let acc = p.3.1.iter().filter(|x| x.2).count() + p.3.2.iter().filter(|l| l.3).count();
    let ready = acc > 0;
    snap.ready = ready && (rp || pe);
    let gw_pr_ok = crate::gateway::proxy_config::parse_gateway_parameters_ref(
        p.0,
        p.0.namespace().as_deref().unwrap_or("default"),
    )
    .is_ok();
    let bp = !p.1[0] || !gw_pr_ok;
    let a0 = ("Accepted", "All listeners accepted");
    let a_b = ("ListenersNotValid", "Invalid listener");
    let a_u = (UV, "Unsupported Gateway config");
    let a_p = ("InvalidParameters", "parametersRef unsupported");
    let a1 = sel(acc != p.2.len() || !ready, a_b, a0);
    let (ar, am) = sel(bp, a_p, sel(!p.1[1], a_u, a1));
    let pw = ("Pending", "Waiting");
    let pi = ("Invalid", "No valid listener");
    let (pr, pm) = sel(snap.ready, ("Programmed", "Published"), sel(ready, pw, pi));
    let c1 = cond_at(p.0, "Accepted", ready, ar, am, ts);
    let c2 = cond_at(p.0, "Programmed", snap.ready, pr, pm, ts);
    let st = json!({"listeners": p.3.0, "conditions": [c1, c2]});
    up.push(Update::new("Gateway", p.0, st));
}

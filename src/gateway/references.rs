use super::{GROUP, controller::Resources as Res};
use crate::security::mtls::{Mode as MMode, Policy as MPol};
use crate::{certificates::FastMap, model::*, script::decode_base64 as b64};
use anyhow::{Context, Result, anyhow, bail, ensure};
use kube::{ResourceExt, core::DynamicObject as Dyn};
use openssl::x509::X509;
use serde_json::{Value as Val, json};
use std::{collections::*, hash::*, net::SocketAddr as Sa, sync::Arc};
const CA: &str = "InvalidCACertificateRef";
const CAK: &str = "InvalidCACertificateKind";
const FV: &str = "InvalidFrontendValidation";
type Obj = Arc<Dyn>;
type GwL<'a> = (&'a Res, &'a Dyn, &'a Val);
type Snap = RuntimeSnapshot;
type CertV = (Obj, Arc<Certificate>, Option<String>);
pub(super) type CertCache = FastMap<usize, CertV>;
pub(super) type MtlsCache = FastMap<u64, (Vec<Obj>, MPol)>;
type Cc = CertCache;
type Mc = MtlsCache;
type Tc<'a> = TlsCaches<'a>;
pub(super) struct TlsCaches<'a>(pub &'a Cc, pub &'a mut Cc, pub &'a Mc, pub &'a mut Mc);
pub(super) fn sel<T>(c: bool, a: T, b: T) -> T {
    if c { a } else { b }
}
pub(super) fn objects<'a>(r: &'a Res, k: &str) -> &'a [Obj] {
    r.objects(k)
}
pub(crate) fn find<'a>(r: &'a Res, k: &str, ns: &str, n: &str) -> Option<&'a Obj> {
    r.find(k, ns, n)
}
pub(super) fn text<'a>(v: &'a Val, n: &str, fb: &'a str) -> &'a str {
    v.get(n).and_then(Val::as_str).unwrap_or(fb)
}
pub(super) fn keys_only(v: &Val, ok: &str) -> bool {
    let f = |o: &serde_json::Map<String, Val>| o.keys().all(|k| ok.split(' ').any(|w| w == k));
    v.as_object().is_some_and(f)
}
pub(super) fn is_null_or(v: Option<&Val>, f: impl FnOnce(&Val) -> bool) -> bool {
    v.is_none_or(|v| v.is_null() || f(v))
}
fn opt_str<'a>(v: &'a Val, k: &str, def: &'a str) -> Result<&'a str> {
    let o = v.get(k).filter(|v| !v.is_null());
    o.map_or(Ok(def), |v| v.as_str().ok_or_else(|| anyhow!("`{k}`")))
}
pub(super) fn compare_objects(a: &Dyn, b: &Dyn) -> std::cmp::Ordering {
    let (ma, mb) = (&a.metadata, &b.metadata);
    let na = ma.name.as_deref().or(ma.generate_name.as_deref());
    let nb = mb.name.as_deref().or(mb.generate_name.as_deref());
    let (ta, tb) = (&ma.creation_timestamp, &mb.creation_timestamp);
    (ta.is_none(), ta, &ma.namespace, na).cmp(&(tb.is_none(), tb, &mb.namespace, nb))
}
pub(super) fn is_same_ns_route_target(t: &Val) -> bool {
    let ks = "namespace sectionName port";
    ks.split(' ').all(|k| t.get(k).is_none_or(Val::is_null))
}
pub(super) fn parse_parent_refs(r: &Dyn) -> Vec<super::spec::Reference> {
    serde::Deserialize::deserialize(&r.data["spec"]["parentRefs"]).unwrap_or_default()
}
pub(super) fn ancestor_status(o: &super::Options, c: Val) -> Val {
    json!({"ancestors": [{"ancestorRef": {"group": GROUP, "kind": "Gateway", "namespace": o.namespace, "name": o.name}, "controllerName": o.effective_controller_name(), "conditions": c}]})
}
pub(super) fn target_group(g: Option<&str>) -> &str {
    match g {
        None | Some("") => GROUP,
        Some(other) => other,
    }
}
pub(super) fn target_group_val(v: &Val) -> &str {
    target_group(v.get("group").and_then(Val::as_str))
}
pub(super) fn policy_target(c: &Dyn) -> Option<(String, String)> {
    let a = c.data["spec"]["targetRefs"].as_array()?;
    let t = a.first().filter(|_| a.len() == 1)?;
    let (k, n) = (t["kind"].as_str()?, t["name"].as_str()?);
    let ok = target_group_val(t) == GROUP && matches!(k, "Gateway" | "HTTPRoute" | "GRPCRoute");
    (ok && !n.is_empty() && is_same_ns_route_target(t)).then(|| (k.into(), n.into()))
}
pub(super) fn policy_in_scope(r: &Res, o: &super::Options, p: &Dyn) -> bool {
    policy_target(p).is_none_or(|(k, n)| {
        let ns = p.metadata.namespace.as_deref().unwrap_or("");
        let hit = |rt: &Obj| {
            let ps = parse_parent_refs(rt);
            ps.is_empty() || ps.iter().any(|pr| super::build::parent_targets(pr, ns, o))
        };
        let gw = k == "Gateway" && ns == o.namespace && n == o.name;
        gw || (k != "Gateway" && find(r, &k, ns, &n).is_none_or(hit))
    })
}
fn mkind(r: &Val, k: &str) -> bool {
    text(r, "group", GROUP) == GROUP && text(r, "kind", "") == k
}
pub(super) fn listener_route_kinds(l: &Val) -> (Vec<&'static str>, bool) {
    let pr = text(l, "protocol", "");
    let d: &[&str] = match (pr, text(&l["tls"], "mode", "Terminate")) {
        ("HTTP" | "HTTPS", _) => &["HTTPRoute", "GRPCRoute"],
        ("TLS", "Passthrough") => &["TLSRoute"],
        ("TCP", _) => &["TCPRoute"],
        _ => return (vec![], false),
    };
    let a = l["allowedRoutes"]["kinds"].as_array();
    let Some(rq) = a.filter(|k| !k.is_empty()) else {
        return (d.to_vec(), false);
    };
    let has = |k: &&str| rq.iter().any(|r| mkind(r, k));
    let ks = d.iter().copied().filter(has).collect();
    (ks, rq.iter().any(|r| !d.iter().any(|k| mkind(r, k))))
}
pub(crate) fn permitted(r: &Res, fn_: &str, fk: &str, tn: &str, tk: &str, n: &str) -> bool {
    permitted_from_group(r, GROUP, fn_, fk, tn, tk, n)
}
pub(crate) fn permitted_from_group(
    r: &Res,
    fg: &str,
    fs: &str,
    fk: &str,
    ts: &str,
    tk: &str,
    n: &str,
) -> bool {
    let mf = |v: &Val| {
        text(v, "group", "") == fg && text(v, "kind", "") == fk && text(v, "namespace", "") == fs
    };
    let nm = |v: &Val| v.as_str().is_some_and(|s| s.is_empty() || s == n);
    let mt = |v: &Val| {
        let g = is_null_or(v.get("group"), |x| x.as_str() == Some(""));
        g && text(v, "kind", "") == tk && is_null_or(v.get("name"), nm)
    };
    let has = |v: &Val, f: &dyn Fn(&Val) -> bool| v.as_array().is_some_and(|a| a.iter().any(f));
    let hit = |g: &Obj| has(&g.data["spec"]["from"], &mf) && has(&g.data["spec"]["to"], &mt);
    fs == ts || r.grants_in(ts).iter().any(hit)
}
pub(crate) fn allows(r: &Res, l: &Val, gn: &str, rn: &str, k: &str) -> bool {
    let a = &l["allowedRoutes"];
    let bad = |ks: &Vec<Val>| !ks.is_empty() && !ks.iter().any(|x| mkind(x, k));
    let f = a["namespaces"].get("from").filter(|v| !v.is_null());
    !a["kinds"].as_array().is_some_and(bad)
        && match f.map(Val::as_str) {
            None | Some(Some("Same")) => gn == rn,
            Some(Some("All")) => true,
            Some(Some("Selector")) => {
                let s = &a["namespaces"]["selector"];
                find(r, "Namespace", "", rn).is_some_and(|n| matches_selector(s, n.labels()))
            }
            _ => false,
        }
}
fn matches_selector(s: &Val, ls: &BTreeMap<String, String>) -> bool {
    let get = |k: &str| ls.get(k).map(String::as_str);
    let eq = |(k, w): (&String, &Val)| w.as_str().is_some_and(|e| get(k) == Some(e));
    let emp = |v: &Val| v.as_array().is_some_and(Vec::is_empty);
    let ex = |e: &Val| {
        let ok = match (e["key"].as_str(), e["operator"].as_str()) {
            (Some(k), Some(op @ ("In" | "NotIn"))) => e["values"].as_array().is_some_and(|a| {
                let hit = get(k).is_some_and(|v| a.iter().any(|w| w.as_str() == Some(v)));
                !a.is_empty() && a.iter().all(Val::is_string) && hit == (op == "In")
            }),
            (Some(k), Some(op @ ("Exists" | "DoesNotExist"))) => {
                is_null_or(e.get("values"), emp) && (get(k).is_some() == (op == "Exists"))
            }
            _ => false,
        };
        keys_only(e, "key operator values") && ok
    };
    let f_ml = |v: &Val| v.as_object().is_some_and(|m| m.iter().all(eq));
    let f_me = |v: &Val| v.as_array().is_some_and(|a| a.iter().all(ex));
    let ml = is_null_or(s.get("matchLabels"), f_ml);
    let me = is_null_or(s.get("matchExpressions"), f_me);
    keys_only(s, "matchLabels matchExpressions") && ml && me
}
pub(super) fn validate_gateway_tls_spec(t: &Val, ls: &[Val]) -> bool {
    let val = |v: &Val| keys_only(v, "validation") && v["validation"].is_object();
    let pp = |v: &Val| {
        let mut ps = BTreeSet::new();
        let mut ok = |it: &Val| -> Option<bool> {
            let p = u16::try_from(it["port"].as_u64()?).ok()?;
            let nh = |l: &Val| {
                l["port"].as_u64() == Some(u64::from(p)) && text(l, "protocol", "") != "HTTPS"
            };
            let k = p > 0 && keys_only(it, "port tls") && ps.insert(p);
            Some(k && val(&it["tls"]) && !ls.iter().any(nh))
        };
        let all = |a: &Vec<Val>| a.iter().all(|it| ok(it) == Some(true));
        v.as_array().is_some_and(all)
    };
    let fe = |v: &Val| {
        let ok = keys_only(v, "default perPort") && is_null_or(v.get("default"), val);
        ok && is_null_or(v.get("perPort"), pp)
    };
    t.is_null() || (keys_only(t, "frontend") && is_null_or(t.get("frontend"), fe))
}
pub(super) fn certificate((r, g, l): GwL<'_>, s: &mut Snap, a: Sa, c: &mut Tc<'_>) -> Result<()> {
    let host = text(l, "hostname", "");
    let out = (|| -> Result<(Arc<Certificate>, MPol)> {
        let (t, gn) = (&l["tls"], g.metadata.namespace.as_deref().unwrap_or(""));
        let ok = keys_only(t, "mode certificateRefs frontendValidation options");
        let m_ok = ok && opt_str(t, "mode", "Terminate")? == "Terminate";
        ensure!(m_ok, "bad TLS");
        let crs = t["certificateRefs"].as_array().context("certRefs")?;
        ensure!((1..=8).contains(&crs.len()), "1..=8 certRefs required");
        let mut chosen: Option<Arc<Certificate>> = None;
        let mut fallback: Option<Arc<Certificate>> = None;
        let mut last_err: Option<anyhow::Error> = None;
        for cr in crs {
            let sk =
                opt_str(cr, "group", "")?.is_empty() && opt_str(cr, "kind", "Secret")? == "Secret";
            let (ns, nm) = (opt_str(cr, "namespace", gn)?, opt_str(cr, "name", "")?);
            ensure!(sk, "Secret");
            let perm = permitted(r, gn, "Gateway", ns, "Secret", nm);
            ensure!(perm, "RefNotPermitted");
            let sec = find(r, "Secret", ns, nm).context("InvalidCertificateRef: missing")?;
            let key = Arc::as_ptr(sec) as usize;
            let hit = c.0.get(&key).filter(|(co, _, _)| Arc::ptr_eq(co, sec));
            let (cert, mut vh) = match hit {
                Some((_, cc, vh)) => (cc.clone(), vh.clone()),
                None => {
                    let stype = sec.data["type"].as_str();
                    let is_tls = stype.is_none()
                        || matches!(stype, Some("kubernetes.io/tls" | "Opaque" | ""));
                    ensure!(is_tls, "not tls");
                    let dec = |f| b64(sec.data["data"][f].as_str().context(f)?);
                    let p = Arc::new(Certificate::parse(&dec("tls.crt")?, &dec("tls.key")?)?);
                    (p, None)
                }
            };
            if let Err(e) = cert.valid_time() {
                last_err = Some(e);
                continue;
            }
            if !host.is_empty() && vh.as_deref() != Some(host) {
                match cert.validate_name(host) {
                    Ok(()) => vh = Some(host.into()),
                    Err(_) => {
                        c.1.insert(key, (sec.clone(), cert.clone(), vh));
                        if fallback.is_none() {
                            fallback = Some(cert);
                        }
                        continue;
                    }
                }
            }
            c.1.insert(key, (sec.clone(), cert.clone(), vh));
            if chosen.is_none() {
                chosen = Some(cert);
            }
        }
        let cert = match chosen.or(fallback) {
            Some(cert) => cert,
            None => return Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no valid certificate"))),
        };
        Ok((cert, resolve_frontend_mtls(r, g, gn, l, c)?))
    })();
    let (certificate, client_auth, ret) = match out {
        Ok((cert, ca)) => (Some(cert), ca, Ok(())),
        Err(e) => (None, MPol::default(), Err(e)),
    };
    s.certificates.push(TlsHost {
        listener: a,
        name: host.into(),
        ingress: false,
        default: host.is_empty(),
        certificate,
        client_auth,
    });
    ret
}
fn resolve_frontend_mtls(r: &Res, g: &Dyn, gn: &str, l: &Val, c: &mut Tc<'_>) -> Result<MPol> {
    let lp = l["port"].as_u64().unwrap_or(0);
    let fe = &g.data["spec"]["tls"]["frontend"];
    let mp = |p: &&Val| lp > 0 && p["port"].as_u64() == Some(lp);
    let pp = fe["perPort"].as_array().and_then(|a| a.iter().find(mp));
    let pv = pp.map_or(&Val::Null, |p| &p["tls"]["validation"]);
    let lfv = &l["tls"]["frontendValidation"];
    let fv = sel(!pv.is_null(), pv, &fe["default"]["validation"]);
    let fv = sel(!lfv.is_null(), lfv, fv);
    let (mut objs, mut h) = (vec![], c.2.hasher().build_hasher());
    let mut push = |k: &str, ns: &str, n: &str| -> Result<()> {
        ensure!(matches!(k, "ConfigMap" | "Secret"), "{CAK}");
        let perm = permitted(r, gn, "Gateway", ns, k, n);
        ensure!(perm, "RefNotPermitted: frontend CA");
        let o = find(r, k, ns, n).context(CA)?;
        h.write_usize(Arc::as_ptr(o) as usize);
        objs.push((k == "ConfigMap", o.clone()));
        Ok(())
    };
    let mode = match if !fv.is_null() {
        ensure!(keys_only(fv, "mode caCertificateRefs"), "{FV}");
        let a = fv["caCertificateRefs"].as_array();
        for rf in a.filter(|a| !a.is_empty() && a.len() <= 8).context(CA)? {
            let s = |k, d| opt_str(rf, k, d);
            let (k, n, ns) = (s("kind", "ConfigMap")?, s("name", "")?, s("namespace", gn)?);
            ensure!(
                s("group", "")?.is_empty() && matches!(k, "ConfigMap" | "Secret"),
                "{CAK}"
            );
            ensure!(
                keys_only(rf, "group kind name namespace") && !n.is_empty(),
                "{CA}"
            );
            push(k, ns, n)?;
        }
        (true, opt_str(fv, "mode", "AllowValidOnly").ok())
    } else {
        let (an, vk) = (g.annotations(), "rgnix.io/verify-client");
        let Some(ca) = an.get("rgnix.io/client-ca-secret") else {
            ensure!(!an.contains_key(vk), "{FV}");
            return Ok(MPol::default());
        };
        push("Secret", gn, ca)?;
        (false, Some(an.get(vk).map_or("on", String::as_str)))
    } {
        (true, Some("AllowValidOnly")) | (false, Some("on" | "required")) => MMode::Required,
        (true, Some("AllowInsecureFallback")) | (false, Some("optional")) => MMode::Optional,
        _ => bail!("{FV}"),
    };
    h.write_u8(mode.clone() as u8);
    let key = h.finish();
    let eq = |(co, cp): &&(Vec<Obj>, MPol)| {
        let z = co.iter().zip(&objs).all(|(a, (_, b))| Arc::ptr_eq(a, b));
        cp.mode == mode && co.len() == objs.len() && z
    };
    if let Some((co, cp)) = c.2.get(&key).filter(eq) {
        c.3.insert(key, (co.clone(), cp.clone()));
        return Ok(cp.clone());
    }
    let (mut bundle, mut total) = (String::new(), 0usize);
    let dec = |b| b64(b).ok().and_then(|r| String::from_utf8(r).ok());
    for (cm, o) in &objs {
        let d = o.data["data"]["ca.crt"].as_str();
        let bd = o.data["binaryData"]["ca.crt"].as_str();
        let pem = match (*cm, d, bd) {
            (true, Some(s), None) => Some(s.to_owned()),
            (true, None, Some(b)) | (false, Some(b), _) => dec(b),
            _ => None,
        }
        .context(CA)?;
        let cs = X509::stack_from_pem(pem.as_bytes()).map_err(|_| anyhow!("{CA}"))?;
        total += cs.len();
        let ok = bundle.len().saturating_add(pem.len()) <= 256 * 1024 && !cs.is_empty();
        ensure!(ok && total <= 64, "{CA}");
        bundle.push_str(&pem);
        bundle.push('\n');
    }
    let mut pol = MPol {
        mode,
        ..Default::default()
    };
    pol.set_ca(bundle)?;
    let list = objs.into_iter().map(|(_, o)| o).collect();
    c.3.insert(key, (list, pol.clone()));
    Ok(pol)
}

#[cfg(test)]
pub(crate) mod test_fixtures {
    use super::super::{CONTROLLER, GROUP, controller::Resources};
    use kube::core::DynamicObject;
    use serde_json::{Value, json};
    use std::sync::Arc;

    pub(crate) fn obj(value: Value) -> Arc<DynamicObject> {
        Arc::new(serde_json::from_value(value).unwrap())
    }
    pub(crate) fn dyn_spec(
        api_version: &str,
        kind: &str,
        ns: &str,
        name: &str,
        spec: Value,
    ) -> Arc<DynamicObject> {
        obj(
            json!({"apiVersion": api_version, "kind": kind, "metadata": {"name": name, "namespace": ns}, "spec": spec}),
        )
    }
    pub(crate) fn gateway_class(name: &str) -> Arc<DynamicObject> {
        obj(
            json!({"apiVersion": format!("{GROUP}/v1"), "kind": "GatewayClass", "metadata": {"name": name, "generation": 1}, "spec": {"controllerName": CONTROLLER}}),
        )
    }
    pub(crate) fn service(ns: &str, name: &str, port: u16) -> Arc<DynamicObject> {
        dyn_spec(
            "v1",
            "Service",
            ns,
            name,
            json!({"ports": [{"port": port, "targetPort": port}]}),
        )
    }
    pub(crate) fn endpoint_slice(ns: &str, svc: &str, addr: &str, port: u16) -> Arc<DynamicObject> {
        obj(
            json!({"apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice", "metadata": {"name": format!("{svc}-1"), "namespace": ns, "labels": {"kubernetes.io/service-name": svc}}, "addressType": "IPv4", "endpoints": [{"addresses": [addr], "conditions": {"ready": true}}], "ports": [{"port": port}]}),
        )
    }
    pub(crate) fn config_map(ns: &str, name: &str, data: Value) -> Arc<DynamicObject> {
        obj(
            json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": name, "namespace": ns, "uid": format!("cm-{ns}-{name}")}, "data": data}),
        )
    }
    pub(crate) fn basic_gateway_resources(ns: &str, svc: &str, addr: &str) -> Resources {
        let mut resources = Resources::new();
        resources.insert("GatewayClass".into(), vec![gateway_class("rgnix")]);
        resources.insert("Gateway".into(), vec![obj(json!({"apiVersion": format!("{GROUP}/v1"), "kind": "Gateway", "metadata": {"name": "edge", "namespace": "edge", "generation": 1}, "spec": {"gatewayClassName": "rgnix", "listeners": [{"name": "http", "protocol": "HTTP", "port": 80, "allowedRoutes": {"namespaces": {"from": "All"}}}]}}))]);
        resources.insert("Service".into(), vec![service(ns, svc, 80)]);
        resources.insert(
            "EndpointSlice".into(),
            vec![endpoint_slice(ns, svc, addr, 8080)],
        );
        resources
    }
}

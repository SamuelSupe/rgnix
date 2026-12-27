use crate::gateway::{controller::Resources as Res, references::*, spec, tls_policy};
use crate::model::{Backend, Settings};
use anyhow::{Result, ensure};
use k8s_openapi::api::networking::v1::{IngressServiceBackend as Isb, ServiceBackendPort as Sbp};
use std::{collections::BTreeMap, path::Path, sync::Arc, time::Duration};
type BIdx<'a> = crate::ingress::BackendResources<'a>;
type BeC = super::FastMap<(usize, u16), (Arc<kube::core::DynamicObject>, Arc<Backend>)>;
type RefRes<T> = std::result::Result<T, &'static str>;
pub(super) struct ResolvedRuleBackends {
    pub weights: Vec<(Option<String>, u32)>,
    pub bindings: BTreeMap<String, String>,
    pub mirror_backends: Vec<Option<String>>,
}
pub(super) struct BackendContext<'a> {
    pub resources: &'a Res,
    pub backend_index: &'a BIdx<'a>,
    pub tls_policies: &'a tls_policy::Policies,
    pub ns: &'a str,
    pub kind: &'a str,
    pub uid: &'a str,
    pub listener_valid: bool,
    pub failed_policy: bool,
    pub allow_zero_weight: bool,
    pub settings: &'a Settings,
    pub backend_options: &'a crate::backend::Options,
    pub backend_tls: bool,
}
fn check_ref<'a>(
    r: &Res,
    ns: &'a str,
    k: &str,
    be: &'a spec::BackendRef,
) -> RefRes<(&'a str, u16)> {
    let bns = be.namespace.as_deref().unwrap_or(ns);
    let g_ok = be.group.as_deref().unwrap_or("").is_empty();
    let k_ok = be.kind.as_deref().unwrap_or("Service") == "Service";
    if !(g_ok && k_ok) {
        return Err("InvalidKind");
    }
    if !permitted(r, ns, k, bns, "Service", &be.name) {
        return Err("RefNotPermitted");
    }
    let port = be.port.filter(|_| be.filters.is_empty());
    port.map(|p| (bns, p)).ok_or("UnsupportedValue")
}
fn raw_svc(idx: &BIdx<'_>, bns: &str, name: &str, port: u16) -> RefRes<Backend> {
    let sp = Sbp {
        name: None,
        number: Some(i32::from(port)),
    };
    let isb = Isb {
        name: name.into(),
        port: Some(sp),
    };
    let (bv, err) = idx.resolve(bns, &isb);
    err.is_none().then_some(bv).ok_or("BackendNotFound")
}
pub(super) fn resolve_service_ref_cached(
    r: &Res,
    idx: &BIdx<'_>,
    cache: &mut BeC,
    ns: &str,
    kind: &str,
    be: &spec::BackendRef,
) -> RefRes<(String, u16, Arc<Backend>)> {
    let (bns, port) = check_ref(r, ns, kind, be)?;
    let so = find(r, "Service", bns, &be.name);
    let hit = so.and_then(|s| {
        let k = (Arc::as_ptr(s) as usize, port);
        cache.get(&k).filter(|(co, _)| Arc::ptr_eq(co, s))
    });
    if let Some((_, cb)) = hit {
        return Ok((bns.into(), port, cb.clone()));
    }
    let arc = Arc::new(raw_svc(idx, bns, &be.name, port)?);
    if let Some(s) = so {
        cache.insert((Arc::as_ptr(s) as usize, port), (s.clone(), arc.clone()));
    }
    Ok((bns.into(), port, arc))
}
pub(super) fn resolve_service_ref(
    r: &Res,
    idx: &BIdx<'_>,
    ns: &str,
    kind: &str,
    be: &spec::BackendRef,
) -> RefRes<(String, u16, Backend)> {
    let (bns, port) = check_ref(r, ns, kind, be)?;
    Ok((bns.into(), port, raw_svc(idx, bns, &be.name, port)?))
}
pub(super) fn resolve_rule_backends(
    c: &BackendContext<'_>,
    rule: &spec::Rule,
    backends: &mut BTreeMap<String, Arc<Backend>>,
    resolved: &mut bool,
    reason: &mut &'static str,
) -> ResolvedRuleBackends {
    let mut weights = vec![];
    let mut bindings = BTreeMap::new();
    let mut mirror_backends = vec![];
    let b_it = rule.backend_refs.iter().map(|b| (b, false));
    let m_it = rule.mirrors().map(|m| (&m.backend_ref, true));
    for (be, mir) in b_it.chain(m_it).filter(|_| !c.failed_policy) {
        let wt = be.weight.unwrap_or(1);
        if wt == 0 && !c.allow_zero_weight && !mir {
            continue;
        }
        let mut fail = |err: &'static str| {
            (*resolved, *reason) = (false, err);
            if mir {
                mirror_backends.push(None);
            } else {
                weights.push((None, wt));
            }
        };
        let r = resolve_service_ref(c.resources, c.backend_index, c.ns, c.kind, be);
        let (bns, port, mut bv) = match r {
            Ok(v) => v,
            Err(e) => {
                fail(e);
                continue;
            }
        };
        let key = format!("gateway:{}:{bns}/{}:{port}", c.uid, be.name);
        (bv.tls, bv.options) = (c.backend_tls, c.backend_options.clone());
        bv.profile = c.settings.upstream.clone();
        bv.ca_pem = c.settings.upstream.ca_pem.clone();
        if let Some(n) = &c.settings.upstream.server_name {
            bv.hostname = n.clone();
        }
        let svc = c.backend_index.service(&bns, &be.name);
        let get = |k| {
            svc.and_then(|s| s.metadata.labels.as_ref()?.get(k))
                .cloned()
        };
        let variant = Some(get("rgnix.io/variant").unwrap_or_else(|| be.name.clone()));
        let version = get("app.kubernetes.io/version").or_else(|| get("version"));
        let commit = get("rgnix.io/git-sha");
        bv.tags = crate::backend::BackendTags {
            variant,
            version,
            commit,
        };
        let m_p = |p: &&k8s_openapi::api::core::v1::ServicePort| {
            Some(p.port) == be.port.map(i32::from)
                && p.protocol.as_deref().unwrap_or("TCP") == "TCP"
        };
        let ps = svc.and_then(|s| s.spec.as_ref()?.ports.as_ref());
        let sp = ps.and_then(|ps| ps.iter().find(m_p));
        let pn = sp.and_then(|p| p.name.as_deref());
        if c.tls_policies.apply(&bns, &be.name, pn, &mut bv).is_err() {
            fail("InvalidCACertificateRef");
            continue;
        }
        if let Some(ap) = sp.and_then(|p| p.app_protocol.as_deref()) {
            let lo = ap.to_ascii_lowercase();
            let h1 = matches!(lo.as_str(), "kubernetes.io/ws" | "http")
                || (bv.tls && matches!(lo.as_str(), "https" | "kubernetes.io/wss"));
            let h2 = matches!(lo.as_str(), "kubernetes.io/h2c" | "h2c" | "http2" | "grpc")
                || (bv.tls && lo == "grpcs");
            if h2 {
                bv.profile.protocol = crate::upstream::Protocol::Http2;
            } else if !h1 {
                fail("UnsupportedProtocol");
                continue;
            }
        }
        if !c.listener_valid {
            mir.then(|| mirror_backends.push(None));
            continue;
        }
        backends.entry(key.clone()).or_insert_with(|| Arc::new(bv));
        if mir {
            mirror_backends.push(Some(key));
            continue;
        }
        let p = be.port.unwrap();
        bindings.insert(format!("{bns}/{}:{p}", be.name), key.clone());
        (bns == c.ns).then(|| bindings.insert(format!("{}:{p}", be.name), key.clone()));
        weights.push((Some(key), wt));
    }
    ResolvedRuleBackends {
        weights,
        bindings,
        mirror_backends,
    }
}
pub(super) fn validate_gateway_retry(r: &spec::Retry) -> Result<()> {
    let ok_a = r.attempts.is_none_or(|a| (1..=16).contains(&a));
    ensure!(ok_a, "retry.attempts 1..=16");
    let ok_c = |&c: &u16| matches!(c, 403 | 404 | 429 | 500 | 502 | 503 | 504);
    ensure!(r.codes.iter().all(ok_c), "unsupported retry code");
    if let Some(b) = &r.backoff {
        let d = crate::gateway::timeouts::duration(b)?;
        ensure!(d <= Duration::from_secs(30), "retry.backoff > 30s");
    }
    Ok(())
}
pub(super) fn apply_gateway_retry(
    r: &spec::Retry,
    p: &mut crate::upstream::RequestPolicy,
    dir: Option<&Path>,
) {
    (p.configured, p.buffering) = (true, true);
    if let Some(d) = dir {
        p.temp_path = d.to_path_buf();
    }
    p.next.clear();
    p.next.extend(["error".into(), "timeout".into()]);
    let def = [502u16, 503, 504];
    let cs = sel(r.codes.is_empty(), &def[..], &r.codes);
    p.next.extend(cs.iter().map(|c| format!("http_{c}")));
    p.tries = r.attempts.map_or(2, |a| a as usize + 1);
    let bo = r.backoff.as_deref();
    if let Some(d) = bo.and_then(|b| crate::gateway::timeouts::duration(b).ok()) {
        p.backoff = d;
    }
}

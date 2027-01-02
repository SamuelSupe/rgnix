//! Gateway API `TLSRoute` (SNI passthrough) and `TCPRoute` control-plane reconciliation.
use super::{backends::resolve_service_ref_cached as res_svc, listeners::PreparedGateway as Pg, *};
use crate::gateway::{
    controller::*,
    references::*,
    routes,
    spec::{Reference, RouteSpec},
    status::*,
};
use crate::{model::RuntimeSnapshot as Snap, proxy::l4::*};
use kube::{ResourceExt, core::DynamicObject as Dyn};
use serde_json::{Value as Val, json};
use std::{collections::*, net::SocketAddr, sync::Arc};
type Doms = BTreeMap<usize, BTreeSet<(&'static str, String, String)>>;
type Obj = Arc<Dyn>;
type Ov = Vec<Obj>;
type L4L = ActiveL4Listener;
type BeM = BTreeMap<String, Arc<crate::model::Backend>>;
type BeC = FastMap<(usize, u16), (Obj, Arc<crate::model::Backend>)>;
type Br<'a> = crate::ingress::BackendResources<'a>;
type RtE = TypedEntries<RouteSpec>;
type SVal = (L4Routing, BeM, Doms, Vec<(usize, usize)>, Vec<Update>);
type RIn<'a> = (
    &'a Pg<'a>,
    &'a Resources,
    &'a Options,
    &'a crate::controls::State,
    &'a super::routes::Counts,
    &'a BTreeMap<String, String>,
);
type ROut<'a> = (Option<&'a mut Doms>, &'a mut Snap, &'a mut Vec<Update>);
pub(super) struct L4Ctx<'a> {
    pub res: &'a Resources,
    pub opt: &'a Options,
    pub pg: &'a Pg<'a>,
    pub bidx: &'a Br<'a>,
    pub controls: &'a crate::controls::State,
    pub seed_counts: &'a super::routes::Counts,
    pub seed_owners: &'a BTreeMap<String, String>,
    pub ts: &'a str,
}
const KS: &str = "TLSRoute TCPRoute Service EndpointSlice ReferenceGrant Namespace";
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct ActiveL4Listener(pub usize, pub SocketAddr, pub L4Mode, pub bool);
#[derive(Clone, Default)]
struct L4SteadyKey {
    gw: Option<Obj>,
    l4s: Vec<L4L>,
    ids: [String; 2],
    namespaces: Vec<String>,
    controls_digest: String,
    seed_counts: super::routes::Counts,
    seed_owners: BTreeMap<String, String>,
    snaps: Vec<Ov>,
}
#[derive(Clone, Default)]
pub(super) struct L4Steady(L4SteadyKey, pub(super) SVal, Ov, BeC);
fn apply_out(v: &SVal, (d, snap, up): ROut<'_>) {
    let mut m = v.1.clone();
    m.append(&mut snap.backends);
    snap.backends = m;
    if let Some(d) = d {
        for (&i, s) in &v.2 {
            d.entry(i).or_default().extend(s.iter().cloned());
        }
    }
    up.extend(v.4.iter().cloned());
}
fn eff_l4_hosts(c: &L4Ctx<'_>, ps: &[&Reference], ns: &str, s: &RouteSpec) -> Vec<String> {
    let emp = [String::new()];
    let rhs = sel(s.hostnames.is_empty(), &emp[..], &s.hostnames);
    let mut out = BTreeSet::new();
    for p in ps {
        for &al in &c.pg.3.2 {
            if al.2 != L4Mode::TlsPassthrough {
                continue;
            }
            let l = &c.pg.2[al.0];
            let sn = p
                .section_name
                .as_deref()
                .is_some_and(|s| s != text(l, "name", ""));
            let pt = p
                .port
                .is_some_and(|x| Some(u64::from(x)) != l["port"].as_u64());
            if sn || pt || !allows(c.res, l, &c.opt.namespace, ns, "TLSRoute") {
                continue;
            }
            let lh = text(l, "hostname", "");
            out.extend(rhs.iter().filter_map(|h| routes::intersect(lh, h)));
        }
    }
    out.into_iter().collect()
}
fn l4_quota_metrics(s: &RouteSpec, ns: &str, act: usize) -> (usize, BTreeSet<String>) {
    let bs = s
        .rules
        .iter()
        .flat_map(|r| r.backend_refs.iter())
        .map(|b| {
            format!(
                "{}/{}:{}",
                b.namespace.as_deref().unwrap_or(ns),
                b.name,
                b.port.unwrap_or(0)
            )
        })
        .collect();
    let r_m = s.rules.len().max(1);
    (r_m * s.hostnames.len().max(1) * act.max(1), bs)
}
fn within_l4_quota(
    q: Option<&crate::tenancy::Quota>,
    cnts: &super::routes::Counts,
    ns: &str,
    s: &RouteSpec,
    act: usize,
) -> bool {
    q.is_none_or(|q| {
        let c = cnts.get(ns);
        let (c0, c1, c2) = (c.map_or(0, |x| x.0), c.map_or(0, |x| x.1), c.map(|x| &x.2));
        let (ms, bs) = l4_quota_metrics(s, ns, act);
        let add = bs
            .iter()
            .filter(|b| c2.is_none_or(|set| !set.contains(*b)))
            .count();
        c0 < q.max_ingresses
            && c1 + ms <= q.max_routes
            && c2.map_or(0, BTreeSet::len) + add <= q.max_backends
    })
}
pub(super) fn try_reuse_steady(
    st: &L4Steady,
    (pg, res, opt, controls, seed_counts, seed_owners): RIn<'_>,
    o: ROut<'_>,
) -> bool {
    let k = &st.0;
    let o_ok = k.l4s == pg.3.2
        && k.ids[0] == opt.namespace
        && k.ids[1] == opt.name
        && k.namespaces == opt.namespaces
        && k.controls_digest == controls.digest
        && k.seed_counts == *seed_counts
        && k.seed_owners == *seed_owners;
    let mut it = k.snaps.iter().zip(KS.split(' '));
    let i_ok = k.snaps.len() == 6 && it.all(|(a, n)| ptr_eq_slice(a, objects(res, n)));
    let ok = k.gw.as_ref().is_some_and(|g| Arc::ptr_eq(g, pg.0)) && o_ok && i_ok;
    if ok {
        o.1.l4 = st.1.0.clone();
        apply_out(&st.1, o);
    }
    ok
}
pub(super) fn process_l4_routes(c: &L4Ctx<'_>, prev: &RtE, st: &mut L4Steady, o: ROut<'_>) -> RtE {
    let ((d, snap, up), sl) = (o, objects(c.res, "EndpointSlice"));
    let mut next_l4 = new_typed_entries(prev.len());
    if !ptr_eq_slice(&st.2, sl) {
        st.3.clear();
        st.2 = sl.to_vec();
    }
    let l4s = &c.pg.3.2;
    for &al in l4s.iter().filter(|a| a.3) {
        snap.l4.listeners.entry(al.1).or_default().mode = al.2;
    }
    let tenants = c.controls.tenant_policy.as_ref();
    let grants = tenants.and_then(|p| p.domains.as_ref());
    let mut owners = if tenants.is_some() {
        c.seed_owners.clone()
    } else {
        BTreeMap::new()
    };
    let mut counts = if tenants.is_some() {
        c.seed_counts.clone()
    } else {
        super::routes::Counts::new()
    };
    let mut items = vec![];
    for k in ["TLSRoute", "TCPRoute"] {
        for o in objects(c.res, k) {
            let ns = o.metadata.namespace.as_deref().unwrap_or("");
            c.opt.watches_namespace(ns).then(|| items.push((k, ns, o)));
        }
    }
    items.sort_by(|(ka, _, a), (kb, _, b)| compare_objects(a, b).then_with(|| ka.cmp(kb)));
    let (emp, mut bes, mut l4_d, mut l4_up) = ([String::new()], BeM::new(), Doms::new(), vec![]);
    for (k, ns, obj) in items {
        let parsed = parse_spec_cached(obj, prev, &mut next_l4);
        let fb = parsed.is_err().then(|| parse_parent_refs(obj));
        let d_p = fb.as_deref().unwrap_or(&[]);
        let ps = parsed.as_ref().map_or(d_p, |s| &s.parent_refs);
        let parents: Vec<_> = ps.iter().filter(|p| parent_targets(p, ns, c.opt)).collect();
        if parents.is_empty() {
            let own = |p: &Val| {
                p["controllerName"] == c.opt.effective_controller_name()
                    && owns_parent(&p["parentRef"], obj, c.opt)
            };
            let pa = obj.data["status"]["parents"].as_array();
            let has = pa.is_some_and(|a| a.iter().any(own));
            has.then(|| l4_up.push(Update::new(k, obj, json!({"parents": []}))));
            continue;
        }
        let nm = obj.name_any();
        let want = sel(k == "TLSRoute", L4Mode::TlsPassthrough, L4Mode::Tcp);
        let act_kind = l4s.iter().filter(|a| a.2 == want).count().max(1);
        let uid = obj.uid().unwrap_or_else(|| format!("{ns}/{nm}"));
        let quota = tenants.and_then(|p| p.quota(ns));
        let mut claimed_hosts: Option<BTreeSet<String>> = None;
        let spec: std::result::Result<&RouteSpec, String> = if tenants.is_some() && quota.is_none()
        {
            Err("namespace denied by administrator policy".into())
        } else {
            match &parsed {
                Err(e) => Err(format!("invalid L4 spec: {e}")),
                Ok(s) => {
                    let ov =
                        s.rules.len() > 64 || s.hostnames.len() > 16 || s.parent_refs.len() > 16;
                    let ov = ov || s.rules.iter().any(|r| r.backend_refs.len() > 16);
                    let bh =
                        k == "TLSRoute" && !s.hostnames.iter().all(|h| routes::valid_hostname(h));
                    let th = k == "TCPRoute" && !s.hostnames.is_empty();
                    let m = sel(bh, "invalid host", sel(th, "TCPRoute no host", ""));
                    let m = sel(ov, "L4 limits", m);
                    if !m.is_empty() {
                        Err(m.into())
                    } else if !within_l4_quota(quota, &counts, ns, s, act_kind) {
                        Err("namespace configuration quota exceeded".into())
                    } else if tenants.is_some() && k == "TLSRoute" {
                        let hs = eff_l4_hosts(c, &parents, ns, s);
                        if !hs.is_empty() {
                            match crate::tenancy::domains::check_gateway(ns, &hs, grants, &owners) {
                                Ok(names) => {
                                    claimed_hosts = Some(names);
                                    Ok(s.as_ref())
                                }
                                Err(e) => Err(format!("{e:#}")),
                            }
                        } else {
                            Ok(s.as_ref())
                        }
                    } else {
                        Ok(s.as_ref())
                    }
                }
            }
        };
        let (mut sts, mut prog) = (Vec::with_capacity(parents.len()), BTreeMap::new());
        for p in parents {
            let (mut acc, mut r_st, mut rs) = (false, (true, "ResolvedRefs"), "NoMatchingParent");
            let mut ms = String::from("No match");
            if let Err(e) = &spec {
                (rs, ms) = ("UnsupportedValue", e.clone());
            } else if let Ok(spec) = spec {
                for &al in l4s {
                    let l = &c.pg.2[al.0];
                    let sn = p
                        .section_name
                        .as_deref()
                        .is_none_or(|s| s == text(l, "name", ""));
                    let pt = p
                        .port
                        .is_none_or(|x| Some(u64::from(x)) == l["port"].as_u64());
                    if al.2 != want || !sn || !pt {
                        continue;
                    }
                    if !allows(c.res, l, &c.opt.namespace, ns, k) {
                        (!acc).then(|| (rs, ms) = ("NotAllowedByListeners", "Disallowed".into()));
                        continue;
                    }
                    let mut hs = vec![];
                    if k == "TLSRoute" {
                        let rhs = sel(spec.hostnames.is_empty(), &emp[..], &spec.hostnames);
                        let lh = text(l, "hostname", "");
                        hs.extend(rhs.iter().filter_map(|h| routes::intersect(lh, h)));
                        if hs.is_empty() {
                            let nh = "NoMatchingListenerHostname";
                            (!acc).then(|| (rs, ms) = (nh, "No host".into()));
                            continue;
                        }
                    }
                    (acc, rs, ms) = (true, "Accepted", "Accepted".into());
                    let dom = l4_d.entry(al.0).or_default();
                    dom.insert((k, ns.into(), nm.clone()));
                    let lst = *prog.entry(al.0).or_insert_with(|| {
                        let (mut rst, mut tcp) = ((true, "ResolvedRefs"), vec![]);
                        let mut ent = al.3.then(|| snap.l4.listeners.get_mut(&al.1)).flatten();
                        for (ri, rule) in spec.rules.iter().enumerate() {
                            let mut w = Vec::with_capacity(rule.backend_refs.len());
                            for be in &rule.backend_refs {
                                let wt = be.weight.unwrap_or(1);
                                match res_svc(c.res, c.bidx, &mut st.3, ns, k, be) {
                                    Ok((bns, pt, arc)) if al.3 => {
                                        let bn = &be.name;
                                        let key = format!("gateway:l4:{uid}:{bns}/{bn}:{pt}");
                                        bes.entry(key.clone()).or_insert(arc);
                                        w.push((Some(key), wt));
                                    }
                                    Ok(_) => {}
                                    Err(r) => {
                                        rst = (false, r);
                                        w.push((None, wt));
                                    }
                                }
                            }
                            if k == "TCPRoute" {
                                tcp.extend(w);
                            } else if let Some(e) = ent.as_mut() {
                                let id = format!("{ns}/{nm}:{k}:{ri}");
                                e.routes.push(L4Route::new(id, hs.to_vec(), w));
                            }
                        }
                        if let Some(e) = ent.filter(|_| !tcp.is_empty()) {
                            let id = format!("{ns}/{nm}:TCPRoute");
                            e.routes.push(L4Route::new(id, vec![], tcp));
                        }
                        rst
                    });
                    (!lst.0 && r_st.0).then(|| r_st = lst);
                }
                if !acc && rs == "NoMatchingParent" {
                    let matched_other = c.pg.2.iter().any(|l| {
                        let sn = p
                            .section_name
                            .as_deref()
                            .is_none_or(|s| s == text(l, "name", ""));
                        let pt = p
                            .port
                            .is_none_or(|x| Some(u64::from(x)) == l["port"].as_u64());
                        sn && pt
                    });
                    if matched_other {
                        (rs, ms) = ("NotAllowedByListeners", "Disallowed".into());
                    }
                }
            }
            let cs = conditions_at(obj, acc, rs, &ms, r_st.0, r_st.1, c.ts);
            sts.push(json!({"parentRef": p, "controllerName": c.opt.effective_controller_name(), "conditions": cs}));
        }
        if !prog.is_empty()
            && tenants.is_some()
            && let Ok(s) = spec
        {
            let (ms, bs) = l4_quota_metrics(s, ns, act_kind);
            let cnt = counts.entry(ns.to_owned()).or_default();
            (cnt.0, cnt.1) = (cnt.0 + 1, cnt.1 + ms);
            cnt.2.extend(bs);
            if grants.is_none()
                && let Some(claimed) = claimed_hosts
            {
                crate::tenancy::domains::commit_gateway(ns, claimed, &mut owners);
            }
        }
        l4_up.push(Update::new(k, obj, json!({"parents": sts})));
    }
    snap.l4.reindex();
    let cnts = l4_d.iter().map(|(&i, s)| (i, s.len())).collect();
    let snaps = KS.split(' ').map(|n| objects(c.res, n).to_vec()).collect();
    let ids = [c.opt.namespace.clone(), c.opt.name.clone()];
    st.0 = L4SteadyKey {
        gw: Some(c.pg.0.clone()),
        l4s: l4s.clone(),
        ids,
        namespaces: c.opt.namespaces.clone(),
        controls_digest: c.controls.digest.clone(),
        seed_counts: c.seed_counts.clone(),
        seed_owners: c.seed_owners.clone(),
        snaps,
    };
    st.1 = (snap.l4.clone(), bes, l4_d, cnts, l4_up);
    apply_out(&st.1, (d, snap, up));
    next_l4
}

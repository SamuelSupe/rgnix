//! Gateway API `TLSRoute` (SNI passthrough) and `TCPRoute` control-plane reconciliation.
use super::{backends::resolve_service_ref_cached as res_svc, listeners::PreparedGateway as Pg, *};
use crate::gateway::{
    CONTROLLER, controller::*, references::*, routes, spec::RouteSpec, status::*,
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
type SKey = (Option<Obj>, Vec<L4L>, [String; 2], Vec<String>, Vec<Ov>);
type SVal = (L4Routing, BeM, Doms, Vec<(usize, usize)>, Vec<Update>);
type RIn<'a> = (&'a Pg<'a>, &'a Resources, &'a Options);
type ROut<'a> = (Option<&'a mut Doms>, &'a mut Snap, &'a mut Vec<Update>);
pub(super) type L4Ctx<'a> = (&'a Resources, &'a Options, &'a Pg<'a>, &'a Br<'a>, &'a str);
const KS: &str = "TLSRoute TCPRoute Service EndpointSlice ReferenceGrant Namespace";
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct ActiveL4Listener(pub usize, pub SocketAddr, pub L4Mode, pub bool);
#[derive(Clone, Default)]
pub(super) struct L4Steady(SKey, pub(super) SVal, Ov, BeC);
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
pub(super) fn try_reuse_steady(st: &L4Steady, (pg, res, opt): RIn<'_>, o: ROut<'_>) -> bool {
    let k = &st.0;
    let o_ok =
        k.1 == pg.3.2 && k.2[0] == opt.namespace && k.2[1] == opt.name && k.3 == opt.namespaces;
    let mut it = k.4.iter().zip(KS.split(' '));
    let i_ok = k.4.len() == 6 && it.all(|(a, n)| ptr_eq_slice(a, objects(res, n)));
    let ok = k.0.as_ref().is_some_and(|g| Arc::ptr_eq(g, pg.0)) && o_ok && i_ok;
    if ok {
        o.1.l4 = st.1.0.clone();
        apply_out(&st.1, o);
    }
    ok
}
pub(super) fn process_l4_routes(c: &L4Ctx<'_>, prev: &RtE, st: &mut L4Steady, o: ROut<'_>) -> RtE {
    let ((d, snap, up), sl) = (o, objects(c.0, "EndpointSlice"));
    let mut next_l4 = new_typed_entries(prev.len());
    if !ptr_eq_slice(&st.2, sl) {
        st.3.clear();
        st.2 = sl.to_vec();
    }
    let l4s = &c.2.3.2;
    for &al in l4s.iter().filter(|a| a.3) {
        snap.l4.listeners.entry(al.1).or_default().mode = al.2;
    }
    let mut items = vec![];
    for k in ["TLSRoute", "TCPRoute"] {
        for o in objects(c.0, k) {
            let ns = o.metadata.namespace.as_deref().unwrap_or("");
            c.1.watches_namespace(ns).then(|| items.push((k, ns, o)));
        }
    }
    items.sort_by(|(ka, _, a), (kb, _, b)| compare_objects(a, b).then_with(|| ka.cmp(kb)));
    let (emp, mut bes, mut l4_d, mut l4_up) = ([String::new()], BeM::new(), Doms::new(), vec![]);
    for (k, ns, obj) in items {
        let parsed = parse_spec_cached(obj, prev, &mut next_l4);
        let fb = parsed.is_err().then(|| parse_parent_refs(obj));
        let d_p = fb.as_deref().unwrap_or(&[]);
        let ps = parsed.as_ref().map_or(d_p, |s| &s.parent_refs);
        let parents: Vec<_> = ps.iter().filter(|p| parent_targets(p, ns, c.1)).collect();
        if parents.is_empty() {
            let own = |p: &Val| {
                p["controllerName"] == CONTROLLER && owns_parent(&p["parentRef"], obj, c.1)
            };
            let pa = obj.data["status"]["parents"].as_array();
            let has = pa.is_some_and(|a| a.iter().any(own));
            has.then(|| l4_up.push(Update::new(k, obj, json!({"parents": []}))));
            continue;
        }
        let nm = obj.name_any();
        let want = sel(k == "TLSRoute", L4Mode::TlsPassthrough, L4Mode::Tcp);
        let uid = obj.uid().unwrap_or_else(|| format!("{ns}/{nm}"));
        let spec = match &parsed {
            Err(e) => Err(format!("invalid L4 spec: {e}")),
            Ok(s) => {
                let ov = s.rules.len() > 64 || s.hostnames.len() > 16 || s.parent_refs.len() > 16;
                let ov = ov || s.rules.iter().any(|r| r.backend_refs.len() > 16);
                let bh = k == "TLSRoute" && !s.hostnames.iter().all(|h| routes::valid_hostname(h));
                let th = k == "TCPRoute" && !s.hostnames.is_empty();
                let m = sel(bh, "invalid host", sel(th, "TCPRoute no host", ""));
                let m = sel(ov, "L4 limits", m);
                m.is_empty().then_some(s.as_ref()).ok_or_else(|| m.into())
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
                    let l = &c.2.2[al.0];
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
                    if !allows(c.0, l, &c.1.namespace, ns, k) {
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
                                match res_svc(c.0, c.3, &mut st.3, ns, k, be) {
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
            }
            let cs = conditions_at(obj, acc, rs, &ms, r_st.0, r_st.1, c.4);
            sts.push(json!({"parentRef": p, "controllerName": CONTROLLER, "conditions": cs}));
        }
        l4_up.push(Update::new(k, obj, json!({"parents": sts})));
    }
    snap.l4.reindex();
    let cnts = l4_d.iter().map(|(&i, s)| (i, s.len())).collect();
    let snaps = KS.split(' ').map(|n| objects(c.0, n).to_vec()).collect();
    let ids = [c.1.namespace.clone(), c.1.name.clone()];
    let (gw_o, ns_l) = (Some(c.2.0.clone()), c.1.namespaces.clone());
    st.0 = (gw_o, l4s.clone(), ids, ns_l, snaps);
    st.1 = (snap.l4.clone(), bes, l4_d, cnts, l4_up);
    apply_out(&st.1, (d, snap, up));
    next_l4
}

//! Independent Gateway API Policy Attachment CRD (`rgnix.io/v1beta1`, kind `SecurityPolicy`).

use super::{
    CONTROLLER, GROUP,
    controller::{Options, Resources},
    references::{find, objects, permitted_from_group},
    status::{Update, condition},
};
use crate::defense::{
    CompiledDefense, DefenseMode, DefensePolicy, TaintPolicy, WafPolicy,
    deception::{BackendObjectRef, DeceptionPolicy, MAX_DECOY_BODY_BYTES},
    forensic::ForensicPolicy,
};
use anyhow::{Context, Result, bail, ensure};
use k8s_openapi::api::networking::v1::{IngressServiceBackend, ServiceBackendPort};
use kube::{ResourceExt, core::DynamicObject};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{collections::BTreeMap, sync::Arc};

pub const SECURITY_POLICY_GROUP: &str = "rgnix.io";
pub const SECURITY_POLICY_VERSION: &str = "v1beta1";
pub const SECURITY_POLICY_API_VERSION: &str = "rgnix.io/v1beta1";
pub const SECURITY_POLICY_KIND: &str = "SecurityPolicy";
pub fn is_supported_api_version(v: &str) -> bool {
    v == SECURITY_POLICY_API_VERSION
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Spec {
    pub target_refs: Vec<super::spec::Reference>,
    pub mode: DefenseMode,
    pub locked: bool,
    pub allow_route_exclusions: bool,
    pub allow_route_taint_isolation: bool,
    pub bypass_cidrs: Vec<String>,
    pub taint: TaintPolicy,
    pub waf: WafPolicy,
    pub deception: DeceptionPolicy,
    pub forensic: ForensicPolicy,
}
impl Default for Spec {
    fn default() -> Self {
        Self::from_defense_policy(vec![], DefensePolicy::default())
    }
}
impl Spec {
    pub fn to_defense_policy(&self) -> DefensePolicy {
        DefensePolicy {
            mode: self.mode,
            locked: self.locked,
            allow_route_exclusions: self.allow_route_exclusions,
            allow_route_taint_isolation: self.allow_route_taint_isolation,
            bypass_cidrs: self.bypass_cidrs.clone(),
            taint: self.taint.clone(),
            waf: self.waf.clone(),
            deception: self.deception.clone(),
            forensic: self.forensic.clone(),
        }
    }
    pub fn from_defense_policy(target_refs: Vec<super::spec::Reference>, p: DefensePolicy) -> Self {
        Self {
            target_refs,
            mode: p.mode,
            locked: p.locked,
            allow_route_exclusions: p.allow_route_exclusions,
            allow_route_taint_isolation: p.allow_route_taint_isolation,
            bypass_cidrs: p.bypass_cidrs,
            taint: p.taint,
            waf: p.waf,
            deception: p.deception,
            forensic: p.forensic,
        }
    }
}

type RouteTarget = (String, String, String);
type Slot = std::result::Result<Validated, String>;

#[derive(Clone)]
pub(crate) struct Validated {
    pub namespace: String,
    pub policy: DefensePolicy,
    pub digest: String,
}
pub(crate) struct Policies {
    pub gateway: Option<Slot>,
    routes: BTreeMap<RouteTarget, Slot>,
}

fn prepare(spec: &Spec, res: &Resources, ns: &str) -> Result<DefensePolicy> {
    let mut p = spec.to_defense_policy();
    for d in &mut p.deception.decoys {
        if let Some(cmr) = &d.body_config_map_ref {
            let cm = find(res, "ConfigMap", ns, &cmr.name).context("decoy ConfigMap not found")?;
            let txt = cm.data["data"][&cmr.key]
                .as_str()
                .context("decoy ConfigMap missing key")?;
            ensure!(
                txt.len() <= MAX_DECOY_BODY_BYTES,
                "decoy ConfigMap body exceeds 64 KiB"
            );
            d.body = txt.to_owned();
        }
    }
    // Materialize owning namespace BEFORE Gateway+Route merge (BUG-1) and verify ReferenceGrant.
    let refs = [
        (&mut p.deception.honeypot_backend_ref, "honeypotBackendRef"),
        (&mut p.forensic.mirror_backend_ref, "mirrorBackendRef"),
    ];
    for (bref, lbl) in refs {
        if let Some(b) = bref {
            b.validate()?;
            let tns = b.namespace.get_or_insert_with(|| ns.to_owned()).clone();
            let grp = SECURITY_POLICY_GROUP;
            let knd = SECURITY_POLICY_KIND;
            let ok = permitted_from_group(res, grp, ns, knd, &tns, "Service", &b.name);
            ensure!(
                ok,
                "RefNotPermitted: {lbl} {tns}/{} requires ReferenceGrant",
                b.name
            );
        }
    }
    p.validate()?;
    Ok(p)
}

struct Sink<'a> {
    upd: &'a mut Vec<Update>,
    opt: &'a Options,
    rdy: usize,
}
impl Sink<'_> {
    fn emit(
        &mut self,
        obj: &Arc<DynamicObject>,
        ok: bool,
        rsn: &str,
        msg: &str,
        v: Option<&Validated>,
    ) {
        let (cr, cm) = if ok {
            ("Ready", "SecurityPolicy active")
        } else {
            (rsn, msg)
        };
        let anc = json!({ "group": GROUP, "kind": "Gateway", "name": self.opt.name, "namespace": self.opt.namespace });
        let conds = [
            condition(obj, "Accepted", ok, rsn, msg),
            condition(obj, "Converged", ok, cr, cm),
        ];
        let mut st = json!({ "readyReplicas": self.rdy, "ancestors": [{ "ancestorRef": anc, "controllerName": CONTROLLER, "conditions": conds }] });
        if let Some(v) = v {
            st["observedDefenseDigest"] = json!(v.digest);
            st["mode"] = json!(v.policy.mode.as_str());
            st["taintScope"] = json!(v.policy.taint.scope.as_str());
        }
        self.upd.push(Update::new(SECURITY_POLICY_KIND, obj, st));
    }
    fn finish(&mut self, obj: &Arc<DynamicObject>, ok_msg: &str, r: Result<Validated>) -> Slot {
        match r {
            Ok(v) => {
                self.emit(obj, true, "Accepted", ok_msg, Some(&v));
                Ok(v)
            }
            Err(e) => {
                let m = format!("{e:#}");
                let rsn = if m.contains("PolicyLocked") {
                    "PolicyLocked"
                } else if m.contains("RefNotPermitted") {
                    "RefNotPermitted"
                } else {
                    "Invalid"
                };
                self.emit(obj, false, rsn, &m, None);
                Err(m)
            }
        }
    }
}

impl Policies {
    pub(crate) fn build(res: &Resources, opt: &Options, rdy: usize, upd: &mut Vec<Update>) -> Self {
        let mut sink = Sink { upd, opt, rdy };
        let mut items: Vec<_> = objects(res, SECURITY_POLICY_KIND).iter().collect();
        items.sort_by_key(|o| {
            let ts = o.creation_timestamp();
            (ts.is_none(), ts, o.namespace(), o.name_any())
        });
        let (mut gw, mut routes, mut deferred) = (None, BTreeMap::new(), Vec::new());

        for obj in items {
            let ns = obj.namespace().unwrap_or_default();
            let spec: Spec = match serde_json::from_value(obj.data["spec"].clone()) {
                Ok(s) => s,
                Err(e) => {
                    sink.emit(obj, false, "Invalid", &format!("invalid spec: {e}"), None);
                    continue;
                }
            };
            let [t] = spec.target_refs.as_slice() else {
                sink.emit(
                    obj,
                    false,
                    "Invalid",
                    "requires exactly one targetRef",
                    None,
                );
                continue;
            };
            let grp = t.group.as_deref().unwrap_or(GROUP);
            let kind = t.kind.as_deref().unwrap_or("");
            let bad = grp != GROUP
                || !matches!(kind, "Gateway" | "HTTPRoute" | "GRPCRoute")
                || t.name.is_empty()
                || t.namespace.is_some()
                || t.section_name.is_some()
                || t.port.is_some();
            if bad {
                sink.emit(obj, false, "Invalid", "invalid targetRef", None);
                continue;
            }
            if kind == "Gateway" {
                if ns != opt.namespace || t.name != opt.name {
                    continue;
                }
                if gw.is_some() {
                    sink.emit(
                        obj,
                        false,
                        "Conflicted",
                        "older SecurityPolicy targets Gateway",
                        None,
                    );
                    continue;
                }
                let r = prepare(&spec, res, &ns).and_then(|p| {
                    Ok(Validated {
                        digest: p.digest()?,
                        namespace: ns,
                        policy: p,
                    })
                });
                gw = Some(sink.finish(obj, "Gateway SecurityPolicy accepted", r));
            } else {
                let ro = find(res, kind, &ns, &t.name);
                if let Some(ro) = ro {
                    let ps: Vec<super::spec::Reference> =
                        serde_json::from_value(ro.data["spec"]["parentRefs"].clone())
                            .unwrap_or_default();
                    if !ps.is_empty()
                        && !ps.iter().any(|p| super::build::parent_targets(p, &ns, opt))
                    {
                        continue;
                    }
                }
                let key = (ns.clone(), kind.to_owned(), t.name.clone());
                if routes.contains_key(&key) || deferred.iter().any(|(k, _, _)| k == &key) {
                    sink.emit(
                        obj,
                        false,
                        "Conflicted",
                        "older SecurityPolicy targets route",
                        None,
                    );
                } else if ro.is_none() {
                    let m = format!("{kind} {ns}/{} not found", t.name);
                    sink.emit(obj, false, "TargetNotFound", &m, None);
                } else {
                    deferred.push((key, obj.clone(), spec));
                }
            }
        }
        let gw_err = gw.as_ref().and_then(|r| r.as_ref().err()).cloned();
        let gw_ok = gw.as_ref().and_then(|r| r.as_ref().ok());
        for (key, obj, spec) in deferred {
            if let Some(m) = &gw_err {
                let msg = format!("Gateway SecurityPolicy invalid (fail-closed): {m}");
                sink.emit(&obj, false, "GatewayPolicyInvalid", &msg, None);
                routes.insert(key, Err(msg));
                continue;
            }
            let ns = key.0.clone();
            let r = prepare(&spec, res, &ns).and_then(|p| {
                let eff = match gw_ok {
                    Some(g) => DefensePolicy::merge_gateway_and_route(&g.policy, &p)?,
                    None => p,
                };
                Ok(Validated {
                    digest: eff.digest()?,
                    namespace: ns,
                    policy: eff,
                })
            });
            routes.insert(key, sink.finish(&obj, "Route SecurityPolicy accepted", r));
        }
        Self {
            gateway: gw,
            routes,
        }
    }

    pub(crate) fn resolve_for_route(
        &self,
        rns: &str,
        rkind: &str,
        rname: &str,
        allowed: &BTreeMap<String, String>,
        bidx: &crate::ingress::BackendResources<'_>,
        snap: &mut BTreeMap<String, Arc<crate::backend::Backend>>,
    ) -> Result<Option<Arc<CompiledDefense>>> {
        let key = (rns.to_owned(), rkind.to_owned(), rname.to_owned());
        let Some((owner_ns, p)) = (match (self.gateway.as_ref(), self.routes.get(&key)) {
            (_, Some(Err(m))) => bail!("SecurityPolicy invalid (fail-closed): {m}"),
            (Some(Err(m)), _) => bail!("Gateway SecurityPolicy invalid (fail-closed): {m}"),
            (_, Some(Ok(r))) => Some((r.namespace.as_str(), &r.policy)),
            (Some(Ok(g)), None) => Some((g.namespace.as_str(), &g.policy)),
            (None, None) => None,
        }) else {
            return Ok(None);
        };
        let mut res_b = |alias: Option<&str>, bref: Option<&BackendObjectRef>, lbl: &str| {
            if let Some(b) = bref {
                let ns = b.namespace.as_deref().unwrap_or(owner_ns);
                let port = Some(ServiceBackendPort {
                    name: None,
                    number: Some(i32::from(b.port)),
                });
                let svc = IngressServiceBackend {
                    name: b.name.clone(),
                    port,
                };
                let (mut bv, err) = bidx.resolve(ns, &svc);
                if let Some(e) = err {
                    bail!("{lbl} Service {ns}/{}:{} unresolved: {e}", b.name, b.port);
                }
                let k = format!("defense:{ns}/{}:{}", b.name, b.port);
                bv.tags.variant = Some(b.name.clone());
                snap.entry(k.clone()).or_insert_with(|| Arc::new(bv));
                return Ok(Some(k));
            }
            alias
                .map(|a| {
                    allowed
                        .get(a)
                        .cloned()
                        .ok_or_else(|| anyhow::anyhow!("{lbl} alias {a:?} not declared"))
                })
                .transpose()
        };
        let hp = res_b(
            p.deception.honeypot_backend.as_deref(),
            p.deception.honeypot_backend_ref.as_ref(),
            "honeypotBackend",
        )?;
        let fm = res_b(
            p.forensic.mirror_backend.as_deref(),
            p.forensic.mirror_backend_ref.as_ref(),
            "mirrorBackend",
        )?;
        Ok(Some(p.compile(hp, fm)?))
    }
}

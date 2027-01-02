//! Independent Gateway API Policy Attachment CRD (`rgnix.io/v1beta1`, kind `SecurityPolicy`).

use super::access_baseline::AccessBaselineSpec;
#[cfg(feature = "kubernetes")]
use super::access_baseline::CompiledAccessBaseline;
#[cfg(feature = "kubernetes")]
use super::{
    GROUP,
    controller::{Options, Resources},
    references::{find, objects, permitted_from_group},
    status::{Update, condition},
};
#[cfg(feature = "kubernetes")]
use crate::defense::{
    CompiledDefense, DefenseTemplate, DefenseTemplates,
    deception::{BackendObjectRef, MAX_DECOY_BODY_BYTES},
};
use crate::defense::{
    DefenseMode, DefensePolicy, FreshnessPolicy, TaintPolicy, WafPolicy,
    deception::DeceptionPolicy, forensic::ForensicPolicy,
};
use crate::model::MirrorPlatformPolicy;
#[cfg(feature = "kubernetes")]
use anyhow::{Context, Result, bail, ensure};
#[cfg(feature = "kubernetes")]
use k8s_openapi::api::networking::v1::{IngressServiceBackend, ServiceBackendPort};
#[cfg(feature = "kubernetes")]
use kube::{ResourceExt, core::DynamicObject};
use serde::{Deserialize, Serialize};
#[cfg(feature = "kubernetes")]
use serde_json::json;
#[cfg(feature = "kubernetes")]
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
    #[serde(default)]
    pub kya: crate::defense::kya::KyaPolicy,
    #[serde(default)]
    pub scanner_allowlist: crate::defense::kya::ScannerAllowlistPolicy,
    pub taint: TaintPolicy,
    pub waf: WafPolicy,
    pub deception: DeceptionPolicy,
    pub forensic: ForensicPolicy,
    pub freshness: FreshnessPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_baseline: Option<AccessBaselineSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mirror_baseline: Option<MirrorPlatformPolicy>,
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
            kya: self.kya.clone(),
            scanner_allowlist: self.scanner_allowlist.clone(),
            taint: self.taint.clone(),
            waf: self.waf.clone(),
            deception: self.deception.clone(),
            forensic: self.forensic.clone(),
            freshness: self.freshness.clone(),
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
            kya: p.kya,
            scanner_allowlist: p.scanner_allowlist,
            taint: p.taint,
            waf: p.waf,
            deception: p.deception,
            forensic: p.forensic,
            freshness: p.freshness,
            access_baseline: None,
            mirror_baseline: None,
        }
    }
}

#[cfg(feature = "kubernetes")]
type Slot = std::result::Result<Validated, String>;
#[cfg(feature = "kubernetes")]
type RouteMap = BTreeMap<String, BTreeMap<String, BTreeMap<String, Slot>>>;
#[cfg(feature = "kubernetes")]
type DeferredRoute = ((String, String, String), Arc<DynamicObject>, Arc<Spec>);

#[cfg(feature = "kubernetes")]
struct Validated {
    template: Arc<DefenseTemplate>,
    declared_digest: String,
    update_index: usize,
    honeypot: Option<ServiceBinding>,
    mirror: Option<ServiceBinding>,
    access_baseline: Option<Arc<CompiledAccessBaseline>>,
    mirror_baseline: Option<MirrorPlatformPolicy>,
}
#[cfg(feature = "kubernetes")]
pub(crate) struct Policies {
    gateway: Option<Slot>,
    routes: RouteMap,
}

#[cfg(feature = "kubernetes")]
type ServiceBinding = (String, Arc<crate::backend::Backend>);

#[cfg(feature = "kubernetes")]
fn service_binding(
    bidx: &crate::ingress::BackendResources<'_>,
    backend: Option<&BackendObjectRef>,
    label: &str,
) -> Result<Option<ServiceBinding>> {
    let Some(b) = backend else { return Ok(None) };
    let ns = b
        .namespace
        .as_deref()
        .context("missing backend namespace")?;
    let svc = IngressServiceBackend {
        name: b.name.clone(),
        port: Some(ServiceBackendPort {
            name: None,
            number: Some(i32::from(b.port)),
        }),
    };
    let (mut bv, err) = bidx.resolve(ns, &svc);
    if let Some(e) = err {
        bail!("{label} Service {ns}/{}:{} unresolved: {e}", b.name, b.port);
    }
    bv.tags.variant = Some(b.name.clone());
    Ok(Some((
        format!("defense:{ns}/{}:{}", b.name, b.port),
        Arc::new(bv),
    )))
}

#[cfg(feature = "kubernetes")]
fn prepare(
    spec: &Spec,
    res: &Resources,
    ns: &str,
    gateway: Option<&Validated>,
    bidx: &crate::ingress::BackendResources<'_>,
    templates: &mut DefenseTemplates,
    update_index: usize,
) -> Result<Validated> {
    let mut p = spec.to_defense_policy();
    let declared_digest = p.digest()?;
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
    for k in &mut p.kya.keys {
        if let Some(sref) = &mut k.secret_ref {
            sref.validate()?;
            let tns = sref.namespace.get_or_insert_with(|| ns.to_owned()).clone();
            if tns != ns {
                let ok = permitted_from_group(
                    res,
                    SECURITY_POLICY_GROUP,
                    ns,
                    SECURITY_POLICY_KIND,
                    &tns,
                    "Secret",
                    &sref.name,
                );
                ensure!(
                    ok,
                    "RefNotPermitted: kya.keys[].secretRef {tns}/{} requires ReferenceGrant",
                    sref.name
                );
            }
            let sec = bidx.secret(&tns, &sref.name).with_context(|| {
                format!("kya.keys[].secretRef Secret {tns}/{} not found", sref.name)
            })?;
            let bytes = sec
                .data
                .as_ref()
                .and_then(|d| d.get(&sref.key))
                .map(|b| b.0.as_slice())
                .with_context(|| {
                    format!(
                        "kya.keys[].secretRef Secret {tns}/{} missing key {:?}",
                        sref.name, sref.key
                    )
                })?;
            let raw = std::str::from_utf8(bytes)
                .context("kya.keys[].secretRef Secret value must be valid UTF-8")?
                .trim();
            ensure!(
                (16..=4096).contains(&raw.len()),
                "kya.keys[].secretRef Secret {tns}/{}:{} must be 16..=4096 bytes",
                sref.name,
                sref.key
            );
            k.secret = Some(raw.to_owned());
        }
    }
    let scanner_refs = p.scanner_allowlist.token_secret_refs.clone();
    for mut sref in scanner_refs {
        sref.validate()?;
        let tns = sref.namespace.get_or_insert_with(|| ns.to_owned()).clone();
        if tns != ns {
            let ok = permitted_from_group(
                res,
                SECURITY_POLICY_GROUP,
                ns,
                SECURITY_POLICY_KIND,
                &tns,
                "Secret",
                &sref.name,
            );
            ensure!(
                ok,
                "RefNotPermitted: scannerAllowlist.tokenSecretRefs {tns}/{} requires ReferenceGrant",
                sref.name
            );
        }
        let sec = bidx.secret(&tns, &sref.name).with_context(|| {
            format!(
                "scannerAllowlist.tokenSecretRefs Secret {tns}/{} not found",
                sref.name
            )
        })?;
        let bytes = sec
            .data
            .as_ref()
            .and_then(|d| d.get(&sref.key))
            .map(|b| b.0.as_slice())
            .with_context(|| {
                format!(
                    "scannerAllowlist.tokenSecretRefs Secret {tns}/{} missing key {:?}",
                    sref.name, sref.key
                )
            })?;
        let raw = std::str::from_utf8(bytes)
            .context("scannerAllowlist.tokenSecretRefs Secret value must be valid UTF-8")?
            .trim();
        ensure!(
            (16..=256).contains(&raw.len()) && raw.bytes().all(|b| b.is_ascii_graphic()),
            "scannerAllowlist.tokenSecretRefs Secret {tns}/{}:{} must be 16..=256 printable ASCII bytes",
            sref.name,
            sref.key
        );
        if !p.scanner_allowlist.tokens.iter().any(|t| t == raw) {
            p.scanner_allowlist.tokens.push(raw.to_owned());
        }
    }
    p.scanner_allowlist.token_secret_refs.clear();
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
    let is_gateway_target =
        spec.target_refs.first().and_then(|t| t.kind.as_deref()) == Some("Gateway");
    if !is_gateway_target {
        ensure!(
            spec.access_baseline.is_none(),
            "accessBaseline is only allowed on Gateway-targeted SecurityPolicy"
        );
        ensure!(
            spec.mirror_baseline.is_none(),
            "mirrorBaseline is only allowed on Gateway-targeted SecurityPolicy"
        );
    }
    if let Some(g) = gateway {
        p.validate()?;
        p = DefensePolicy::merge_gateway_and_route(&g.template.policy, &p)?;
    }
    let access_baseline = if is_gateway_target
        && let Some(ab) = spec.access_baseline.as_ref().filter(|b| b.is_active())
    {
        Some(Arc::new(CompiledAccessBaseline::compile(
            ab, ns, res, bidx,
        )?))
    } else {
        None
    };
    let mirror_baseline = if is_gateway_target && let Some(mb) = spec.mirror_baseline.as_ref() {
        mb.validate()?;
        Some(mb.clone())
    } else {
        None
    };
    let template = templates.template(&p)?;
    Ok(Validated {
        template,
        declared_digest,
        update_index,
        honeypot: service_binding(
            bidx,
            p.deception.honeypot_backend_ref.as_ref(),
            "honeypotBackendRef",
        )?,
        mirror: service_binding(
            bidx,
            p.forensic.mirror_backend_ref.as_ref(),
            "mirrorBackendRef",
        )?,
        access_baseline,
        mirror_baseline,
    })
}

#[cfg(feature = "kubernetes")]
fn policy_status(
    obj: &DynamicObject,
    anc: &serde_json::Value,
    controller_name: &str,
    rsn: &str,
    msg: &str,
    v: Option<&Validated>,
) -> serde_json::Value {
    let ok = v.is_some();
    let (cr, cm) = if ok {
        ("Ready", "SecurityPolicy active")
    } else {
        (rsn, msg)
    };
    let conds = [
        condition(obj, "Accepted", ok, rsn, msg),
        condition(obj, "Converged", ok, cr, cm),
    ];
    let mut st = json!({ "readyReplicas": 0, "ancestors": [{ "ancestorRef": anc, "controllerName": controller_name, "conditions": conds }] });
    if let Some(v) = v {
        st["observedDeclaredDigest"] = json!(v.declared_digest);
        st["observedDefenseDigest"] = json!(v.template.digest);
        st["mode"] = json!(v.template.policy.mode.as_str());
        st["taintScope"] = json!(v.template.policy.taint.scope.as_str());
        if let Some(ab) = &v.access_baseline {
            let (active, expired) = ab.exception_counts();
            st["accessBaselineEnforced"] = json!(true);
            st["activeExceptions"] = json!(active);
            st["expiredExceptions"] = json!(expired);
        }
        if v.mirror_baseline.is_some() {
            st["mirrorBaselineEnforced"] = json!(true);
        }
    }
    st
}

#[cfg(feature = "kubernetes")]
struct Sink<'a> {
    upd: &'a mut Vec<Update>,
    opt: &'a Options,
}
#[cfg(feature = "kubernetes")]
impl Sink<'_> {
    fn emit(&mut self, obj: &Arc<DynamicObject>, rsn: &str, msg: &str, v: Option<&Validated>) {
        let anc = json!({ "group": GROUP, "kind": "Gateway", "name": self.opt.name, "namespace": self.opt.namespace });
        let st = policy_status(obj, &anc, self.opt.effective_controller_name(), rsn, msg, v);
        self.upd.push(Update::new(SECURITY_POLICY_KIND, obj, st));
    }
    fn finish(&mut self, obj: &Arc<DynamicObject>, ok_msg: &str, r: Result<Validated>) -> Slot {
        match r {
            Ok(v) => {
                self.emit(obj, "Accepted", ok_msg, Some(&v));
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
                self.emit(obj, rsn, &m, None);
                Err(m)
            }
        }
    }
}

#[cfg(feature = "kubernetes")]
impl Policies {
    #[cfg(test)]
    pub(crate) fn build(
        res: &Resources,
        opt: &Options,
        bidx: &crate::ingress::BackendResources<'_>,
        upd: &mut Vec<Update>,
    ) -> Self {
        let empty = super::build::new_typed_entries(0);
        let mut scratch = super::build::new_typed_entries(0);
        Self::build_cached(res, opt, bidx, upd, &empty, &mut scratch)
    }

    pub(super) fn build_cached(
        res: &Resources,
        opt: &Options,
        bidx: &crate::ingress::BackendResources<'_>,
        upd: &mut Vec<Update>,
        prev_specs: &super::build::TypedEntries<Spec>,
        next_specs: &mut super::build::TypedEntries<Spec>,
    ) -> Self {
        let mut templates = DefenseTemplates::default();
        let mut sink = Sink { upd, opt };
        let mut items: Vec<_> = objects(res, SECURITY_POLICY_KIND).iter().collect();
        items.sort_by(|a, b| super::references::compare_objects(a, b));
        let (mut gw, mut routes, mut deferred): (Option<Slot>, RouteMap, Vec<_>) =
            (None, BTreeMap::new(), Vec::new());

        for obj in items {
            if !super::references::policy_in_scope(res, opt, obj) {
                super::status::detach_policy(SECURITY_POLICY_KIND, obj, opt, sink.upd);
                continue;
            }
            let ns = obj.namespace().unwrap_or_default();
            let claim_invalid_targets =
                |obj: &Arc<DynamicObject>,
                 ns: &str,
                 msg: &str,
                 gw: &mut Option<Slot>,
                 routes: &mut RouteMap,
                 deferred: &[DeferredRoute],
                 sink: &mut Sink<'_>| {
                    // Fail closed: even a syntactically invalid or multi-targetRef SecurityPolicy
                    // claims every same-namespace Gateway/Route target it references so traffic
                    // never silently falls open unprotected.
                    let mut conflicted = false;
                    let mut claimed = false;
                    let mut saw_route_target = false;
                    let mut found_target = false;
                    for target in obj.data["spec"]["targetRefs"]
                        .as_array()
                        .into_iter()
                        .flatten()
                    {
                        let grp = super::references::target_group_val(target);
                        let kind = target["kind"].as_str().unwrap_or("");
                        let name = target["name"].as_str().unwrap_or("");
                        let same_ns = target
                            .get("namespace")
                            .is_none_or(|v| v.is_null() || v.as_str() == Some(ns));
                        if grp != GROUP
                            || !matches!(kind, "Gateway" | "HTTPRoute" | "GRPCRoute")
                            || name.is_empty()
                            || !same_ns
                        {
                            continue;
                        }
                        if kind == "Gateway" {
                            if ns != opt.namespace || name != opt.name {
                                continue;
                            }
                            found_target = true;
                            if gw.is_some() {
                                conflicted = true;
                            } else {
                                *gw = Some(Err(msg.to_owned()));
                                claimed = true;
                            }
                        } else {
                            saw_route_target = true;
                            if find(res, kind, ns, name).is_none() {
                                continue;
                            }
                            found_target = true;
                            let key = (ns.to_owned(), kind.to_owned(), name.to_owned());
                            let exists = routes
                                .get(&key.0)
                                .and_then(|m| m.get(&key.1))
                                .is_some_and(|m| m.contains_key(&key.2));
                            if exists || deferred.iter().any(|(k, _, _)| k == &key) {
                                conflicted = true;
                            } else {
                                routes
                                    .entry(key.0)
                                    .or_default()
                                    .entry(key.1)
                                    .or_default()
                                    .insert(key.2, Err(msg.to_owned()));
                                claimed = true;
                            }
                        }
                    }
                    let reason = if conflicted && !claimed {
                        "Conflicted"
                    } else if saw_route_target && !found_target {
                        "TargetNotFound"
                    } else {
                        "Invalid"
                    };
                    sink.emit(obj, reason, msg, None);
                };
            let spec = match super::build::parse_spec_cached(obj, prev_specs, next_specs) {
                Ok(s) => s,
                Err(e) => {
                    let msg = format!("invalid spec: {e}");
                    claim_invalid_targets(
                        obj,
                        &ns,
                        &msg,
                        &mut gw,
                        &mut routes,
                        &deferred,
                        &mut sink,
                    );
                    continue;
                }
            };
            let [t] = spec.target_refs.as_slice() else {
                claim_invalid_targets(
                    obj,
                    &ns,
                    "requires exactly one targetRef",
                    &mut gw,
                    &mut routes,
                    &deferred,
                    &mut sink,
                );
                continue;
            };
            let grp = super::references::target_group(t.group.as_deref());
            let kind = t.kind.as_deref().unwrap_or("");
            let bad = grp != GROUP
                || !matches!(kind, "Gateway" | "HTTPRoute" | "GRPCRoute")
                || t.name.is_empty()
                || t.namespace.is_some()
                || t.section_name.is_some()
                || t.port.is_some();
            if bad {
                claim_invalid_targets(
                    obj,
                    &ns,
                    "invalid targetRef",
                    &mut gw,
                    &mut routes,
                    &deferred,
                    &mut sink,
                );
                continue;
            }
            if kind == "Gateway" {
                if ns != opt.namespace || t.name != opt.name {
                    continue;
                }
                if gw.is_some() {
                    sink.emit(
                        obj,
                        "Conflicted",
                        "older SecurityPolicy targets Gateway",
                        None,
                    );
                    continue;
                }
                let r = prepare(&spec, res, &ns, None, bidx, &mut templates, sink.upd.len());
                gw = Some(sink.finish(obj, "Gateway SecurityPolicy accepted", r));
            } else {
                let ro = find(res, kind, &ns, &t.name);
                let key = (ns.clone(), kind.to_owned(), t.name.clone());
                let exists = routes
                    .get(&key.0)
                    .and_then(|m| m.get(&key.1))
                    .is_some_and(|m| m.contains_key(&key.2));
                if exists || deferred.iter().any(|(k, _, _)| k == &key) {
                    sink.emit(
                        obj,
                        "Conflicted",
                        "older SecurityPolicy targets route",
                        None,
                    );
                } else if ro.is_none() {
                    let m = format!("{kind} {ns}/{} not found", t.name);
                    sink.emit(obj, "TargetNotFound", &m, None);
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
                sink.emit(&obj, "GatewayPolicyInvalid", &msg, None);
                routes
                    .entry(key.0)
                    .or_default()
                    .entry(key.1)
                    .or_default()
                    .insert(key.2, Err(msg));
                continue;
            }
            let r = prepare(
                &spec,
                res,
                &key.0,
                gw_ok,
                bidx,
                &mut templates,
                sink.upd.len(),
            );
            let slot = sink.finish(&obj, "Route SecurityPolicy accepted", r);
            routes
                .entry(key.0)
                .or_default()
                .entry(key.1)
                .or_default()
                .insert(key.2, slot);
        }
        Self {
            gateway: gw,
            routes,
        }
    }

    /// Returns true if a Route-level SecurityPolicy (valid or invalid) claims this route,
    /// or if the Gateway SecurityPolicy itself failed validation (fail-closed) or carries
    /// a non-weakenable Gateway access/mirror baseline.
    #[inline]
    pub(crate) fn targets_route(&self, namespace: &str, kind: &str, name: &str) -> bool {
        matches!(self.gateway, Some(Err(_)))
            || self.gateway_access_baseline().is_some()
            || self.gateway_mirror_baseline().is_some()
            || self
                .routes
                .get(namespace)
                .and_then(|m| m.get(kind))
                .is_some_and(|m| m.contains_key(name))
    }

    #[inline]
    pub(crate) fn has_valid_gateway_policy(&self) -> bool {
        matches!(self.gateway, Some(Ok(_)))
    }

    #[inline]
    pub(crate) fn gateway_access_baseline(&self) -> Option<&Arc<CompiledAccessBaseline>> {
        self.gateway
            .as_ref()
            .and_then(|slot| slot.as_ref().ok())
            .and_then(|v| v.access_baseline.as_ref())
    }

    #[inline]
    pub(crate) fn gateway_mirror_baseline(&self) -> Option<&MirrorPlatformPolicy> {
        self.gateway
            .as_ref()
            .and_then(|slot| slot.as_ref().ok())
            .and_then(|v| v.mirror_baseline.as_ref())
    }

    pub(crate) fn resolve_for_route(
        &self,
        rns: &str,
        rkind: &str,
        rname: &str,
        allowed: &BTreeMap<String, String>,
        updates: &mut [Update],
        snap: &mut BTreeMap<String, Arc<crate::backend::Backend>>,
    ) -> Result<Option<Arc<CompiledDefense>>> {
        if self.gateway.is_none() && self.routes.is_empty() {
            return Ok(None);
        }
        let route_slot = self
            .routes
            .get(rns)
            .and_then(|m| m.get(rkind))
            .and_then(|m| m.get(rname));
        let Some(v) = (match (self.gateway.as_ref(), route_slot) {
            (_, Some(Err(m))) => bail!("SecurityPolicy invalid (fail-closed): {m}"),
            (Some(Err(m)), _) => bail!("Gateway SecurityPolicy invalid (fail-closed): {m}"),
            (_, Some(Ok(r))) => Some(r),
            (Some(Ok(g)), None) => Some(g),
            (None, None) => None,
        }) else {
            return Ok(None);
        };
        let p = &v.template.policy;
        let gateway = self
            .gateway
            .as_ref()
            .and_then(|s| s.as_ref().ok())
            .filter(|g| g.update_index != v.update_index);
        let mut bind = |alias: Option<&str>,
                        service: &Option<ServiceBinding>,
                        label: &str,
                        parent_alias: Option<&str>| {
            if let Some((key, backend)) = service {
                snap.entry(key.clone()).or_insert_with(|| backend.clone());
                return Ok(Some(key.clone()));
            }
            let Some(alias) = alias else { return Ok(None) };
            if let Some(key) = allowed.get(alias) {
                return Ok(Some(key.clone()));
            }

            // Aliases only become resolvable at rule binding time. Also reject a
            // Gateway baseline if a route inherited the failing alias from it.
            let msg = format!("{rkind} {rns}/{rname}: {label} alias {alias:?} not declared");
            let parent = gateway.filter(|_| parent_alias == Some(alias));
            for failed in std::iter::once(v).chain(parent) {
                let u = &mut updates[failed.update_index];
                let controller_name = u.status["ancestors"][0]["controllerName"]
                    .as_str()
                    .unwrap_or(super::CONTROLLER)
                    .to_owned();
                u.status = policy_status(
                    &u.object,
                    &u.status["ancestors"][0]["ancestorRef"],
                    &controller_name,
                    "Invalid",
                    &msg,
                    None,
                );
            }
            bail!("{msg}")
        };
        let hp = bind(
            p.deception.honeypot_backend.as_deref(),
            &v.honeypot,
            "honeypotBackend",
            gateway.and_then(|g| g.template.policy.deception.honeypot_backend.as_deref()),
        )?;
        let fm = bind(
            p.forensic.mirror_backend.as_deref(),
            &v.mirror,
            "mirrorBackend",
            gateway.and_then(|g| g.template.policy.forensic.mirror_backend.as_deref()),
        )?;
        Ok(Some(v.template.bind(hp, fm)))
    }
}

use super::{backends::*, policies::*, scripts::resolve_script, *};
use crate::gateway::{
    controller::{Options, Resources},
    references::*,
    route_policy,
    routes::{self, Entry},
    security_policy,
    spec::{self, Reference, RouteSpec},
    status::{Update, condition, owns_parent},
    tls_policy,
};
use crate::{model::*, runtime::Shared};
use anyhow::{Context, Result, ensure};
use kube::{ResourceExt, core::DynamicObject as Dyn};
use serde_json::{Value, json};
use std::{borrow::Cow, collections::*, sync::Arc};
pub(super) type Counts = BTreeMap<String, (usize, usize, BTreeSet<String>)>;
type Compiled = Vec<Vec<(spec::Match, PathMatch, routes::Policy)>>;
type RouteSett = (
    Settings,
    crate::backend::Options,
    bool,
    Option<Arc<crate::script::PluginConfig>>,
);
type Plan = (
    Arc<RouteSpec>,
    Compiled,
    Option<Arc<crate::script::CompiledScript>>,
    RouteSett,
    Option<crate::rollout::Policy>,
);
pub(super) struct RouteBuildContext<'a> {
    pub resources: &'a Resources,
    pub options: &'a Options,
    pub shared: &'a Shared,
    pub listeners: &'a [Value],
    pub active: &'a [(usize, usize, bool)],
    pub experiments_disabled: bool,
    pub require_security_policy: bool,
    pub budget_replicas: usize,
    pub dependencies: &'a crate::ingress::Resources,
    pub backend_index: &'a crate::ingress::BackendResources<'a>,
    pub tls_policies: &'a tls_policy::Policies,
    pub route_policies: &'a route_policy::Policies,
    pub security_policies: &'a security_policy::Policies,
    pub controls: &'a crate::controls::State,
    pub prev_routes: &'a TypedEntries<RouteSpec>,
}
pub(super) struct RouteBuildOutputs {
    pub domains: BTreeMap<usize, BTreeSet<(&'static str, String, String)>>,
    pub live_scripts: BTreeSet<String>,
    pub active_namespaces: BTreeSet<String>,
    pub policy_observations: PolicyObservations,
    pub next_routes: TypedEntries<RouteSpec>,
    pub counts: Counts,
    pub domain_owners: BTreeMap<String, String>,
}
fn eff_hosts(
    c: &RouteBuildContext<'_>,
    ps: &[&Reference],
    ns: &str,
    k: &str,
    s: &RouteSpec,
) -> Vec<String> {
    let emp = [String::new()];
    let rhs = sel(s.hostnames.is_empty(), &emp[..], &s.hostnames);
    let mut out = BTreeSet::new();
    for p in ps {
        for &(li, _, _) in c.active {
            let l = &c.listeners[li];
            let sn = p
                .section_name
                .as_deref()
                .is_some_and(|s| s != text(l, "name", ""));
            let pt = p
                .port
                .is_some_and(|p| Some(u64::from(p)) != l["port"].as_u64());
            if sn || pt || !allows(c.resources, l, &c.options.namespace, ns, k) {
                continue;
            }
            let lh = text(l, "hostname", "");
            out.extend(rhs.iter().filter_map(|h| routes::intersect(lh, h)));
        }
    }
    out.into_iter().collect()
}
fn quota_metrics(s: &RouteSpec, ns: &str, act: usize) -> (usize, BTreeSet<String>) {
    let f = |b: &spec::BackendRef| {
        format!(
            "{}/{}:{}",
            b.namespace.as_deref().unwrap_or(ns),
            b.name,
            b.port.unwrap_or(0)
        )
    };
    let bs = s
        .rules
        .iter()
        .flat_map(|r| r.all_backends())
        .map(f)
        .collect();
    let r_m: usize = s.rules.iter().map(|r| r.matches.len().max(1)).sum();
    (r_m * s.hostnames.len().max(1) * act.max(1), bs)
}
fn within_quota(
    q: Option<&crate::tenancy::Quota>,
    cnts: &Counts,
    ns: &str,
    s: &RouteSpec,
    act: usize,
) -> bool {
    q.is_none_or(|q| {
        let c = cnts.get(ns);
        let (c0, c1, c2) = (c.map_or(0, |x| x.0), c.map_or(0, |x| x.1), c.map(|x| &x.2));
        let (ms, bs) = quota_metrics(s, ns, act);
        let add = bs
            .iter()
            .filter(|b| c2.is_none_or(|set| !set.contains(*b)))
            .count();
        c0 < q.max_ingresses
            && c1 + ms <= q.max_routes
            && c2.map_or(0, BTreeSet::len) + add <= q.max_backends
    })
}
fn load_plugin_cfg(
    res: &Resources,
    ns: &str,
    ps: &route_policy::ScriptSpec,
) -> Result<(Option<Arc<crate::script::PluginConfig>>, Option<Value>)> {
    let inline = ps.config.clone().unwrap_or_else(|| json!({}));
    let rval = if let Some(cr) = &ps.config_ref {
        let cm = find(res, "ConfigMap", ns, &cr.config_map_ref)
            .with_context(|| format!("script configRef ConfigMap {} missing", cr.config_map_ref))?;
        let raw = cm.data["data"][&cr.key].as_str().with_context(|| {
            format!(
                "script configRef key {} missing in {}",
                cr.key, cr.config_map_ref
            )
        })?;
        Some(
            serde_json::from_str::<Value>(raw)
                .context("script configRef value must be valid JSON")?,
        )
    } else {
        None
    };
    if ps.config.is_some() || rval.is_some() || !ps.metrics.is_empty() || ps.fuel.is_some() {
        let cfg = crate::script::PluginConfig::from_value(&inline, rval.as_ref())?
            .with_policy(&ps.metrics, ps.fuel)?;
        Ok((Some(Arc::new(cfg)), rval.or_else(|| ps.config.clone())))
    } else {
        Ok((None, None))
    }
}
fn compile_rules(
    spec: &RouteSpec,
    kind: &str,
    q: Option<&crate::tenancy::Quota>,
) -> Result<Compiled> {
    let mut out = Vec::with_capacity(spec.rules.len());
    for rule in &spec.rules {
        let ok_g = kind != "GRPCRoute" || (rule.timeouts.is_none() && rule.retry.is_none());
        ensure!(ok_g, "GRPCRoute timeouts/retry unsupported");
        if let Some(r) = &rule.retry {
            validate_gateway_retry(r)?;
        }
        let ok_m = rule.mirror().is_none() || q.is_none_or(|q| q.allow_mirroring);
        ensure!(ok_m, "administrator policy forbids mirroring");
        let ok_n = rule
            .name
            .as_deref()
            .is_none_or(crate::tenancy::dns_subdomain_name);
        ensure!(ok_n, "invalid rule name");
        let mut ms = Vec::with_capacity(rule.matches.len().max(1));
        for m in rule_matches(rule) {
            let path = m.path_match(kind == "GRPCRoute")?;
            let pfx = matches!(
                path,
                PathMatch::IngressPrefix(_) | PathMatch::GatewayPrefix(_)
            );
            ms.push((m, path, routes::filters(rule, 80, pfx)?));
        }
        out.push(ms);
    }
    Ok(out)
}
pub(super) fn process_routes(
    ctx: &RouteBuildContext<'_>,
    history: &mut History,
    snapshot: &mut RuntimeSnapshot,
    updates: &mut Vec<Update>,
) -> RouteBuildOutputs {
    let tenants = ctx.controls.tenant_policy.as_ref();
    let grants = tenants.and_then(|p| p.domains.as_ref());
    let mut mirror_policies: Vec<&MirrorPlatformPolicy> = Vec::new();
    if let Some(mp) = tenants.and_then(|p| p.mirror_policy.as_ref()) {
        mirror_policies.push(mp);
    }
    if let Some(mp) = ctx.security_policies.gateway_mirror_baseline() {
        mirror_policies.push(mp);
    }
    let mut domain_owners = BTreeMap::<String, String>::new();
    let (mut counts, mut domains, mut live_scripts) = (
        Counts::new(),
        BTreeMap::<usize, BTreeSet<(&'static str, String, String)>>::new(),
        BTreeSet::new(),
    );
    let mut policy_observations = PolicyObservations::new();
    let mut next_routes = new_typed_entries(ctx.prev_routes.len());
    let mut objs: Vec<_> = ["HTTPRoute", "GRPCRoute"]
        .into_iter()
        .flat_map(|k| objects(ctx.resources, k).iter().map(move |o| (k, o)))
        .collect();
    objs.sort_by(|(_, a), (_, b)| compare_objects(a, b));
    for (kind, object) in objs {
        let (ns, rname) = (object.namespace().unwrap_or_default(), object.name_any());
        let parsed = parse_spec_cached(object, ctx.prev_routes, &mut next_routes);
        let fb_ps;
        let ps = match &parsed {
            Ok(s) => s.parent_refs.as_slice(),
            Err(_) => {
                fb_ps = parse_parent_refs(object);
                &fb_ps
            }
        };
        let parents: Vec<_> = ps
            .iter()
            .filter(|p| parent_targets(p, &ns, ctx.options))
            .collect();
        if parents.is_empty() {
            let own = |p: &Value| {
                p["controllerName"] == ctx.options.effective_controller_name()
                    && owns_parent(&p["parentRef"], object, ctx.options)
            };
            if object.data["status"]["parents"]
                .as_array()
                .is_some_and(|a| a.iter().any(own))
            {
                updates.push(Update::new(kind, object, json!({"parents":[]})));
            }
            continue;
        }
        let uid = object.uid().unwrap_or_default();
        live_scripts.insert(uid.clone());
        let prev_script = history.scripts.get(&uid).cloned();
        let quota = tenants.and_then(|p| p.quota(&ns));
        let owner = format!("{ns}/{rname}");
        let ts_ord = canonical_timestamp_order(object.creation_timestamp());
        let (mut stale, mut rej_spec, mut evict) = (false, None, false);
        let mut claimed_hosts: Option<BTreeSet<String>> = None;
        let check_dom = |s: &RouteSpec| -> Result<Option<BTreeSet<String>>> {
            if tenants.is_some() {
                let hs = eff_hosts(ctx, &parents, &ns, kind, s);
                if !hs.is_empty() {
                    // In Shared profile without explicit `tenant_policy.domains`, Gateway API
                    // `allowedRoutes` governs cross-namespace L7 sharing (e.g. disjoint methods/paths),
                    // while `commit_gateway` still populates `domain_owners` so non-multiplexable
                    // L4 TLSRoutes cannot hijack L7-owned hostnames. Strict isolation uses explicit
                    // `domains` grants (mandatory under `profile: strict`).
                    let emp = BTreeMap::new();
                    let names = crate::tenancy::domains::check_gateway(&ns, &hs, grants, &emp)?;
                    return Ok(Some(names));
                }
            }
            Ok(None)
        };
        let prepared: Result<Plan> = (|| {
            ensure!(
                ctx.options.watches_namespace(&ns),
                "namespace is outside watch scope"
            );
            ensure!(
                tenants.is_none() || quota.is_some(),
                "namespace denied by administrator policy"
            );
            let spec = parsed
                .as_ref()
                .map(Arc::clone)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let lim = spec.rules.len() <= 64
                && spec.hostnames.len() <= 16
                && spec.parent_refs.len() <= 16;
            ensure!(
                lim && spec
                    .rules
                    .iter()
                    .all(|r| r.matches.len() <= 8 && r.backend_refs.len() <= 16),
                "route specification exceeds limits"
            );
            ensure!(
                spec.hostnames.iter().all(|h| routes::valid_hostname(h)),
                "invalid route hostname"
            );
            claimed_hosts = check_dom(&spec)?;
            let ps_spec = ctx.route_policies.script_spec(&ns, kind, &rname);
            let auth_an = |k: &String| {
                matches!(
                    k.as_str(),
                    "rgnix.io/auth-service"
                        | "rgnix.io/jwt-secret"
                        | "rgnix.io/jwt-jwks-configmap"
                        | "rgnix.io/jwt-jwks-url"
                )
            };
            let prot = ps_spec.is_some()
                || ctx.require_security_policy
                || !mirror_policies.is_empty()
                || ctx.route_policies.targets_route(&ns, kind, &rname)
                || ctx.security_policies.targets_route(&ns, kind, &rname)
                || object.annotations().keys().any(auth_an);
            if prot && within_quota(quota, &counts, &ns, &spec, ctx.active.len()) {
                let ok_r = spec.rules.iter().all(|r| {
                    rule_matches(r).all(|m| {
                        m.path_match(kind == "GRPCRoute").is_ok_and(|p| {
                            routes::filters(
                                r,
                                80,
                                matches!(
                                    p,
                                    PathMatch::IngressPrefix(_) | PathMatch::GatewayPrefix(_)
                                ),
                            )
                            .is_ok()
                        })
                    })
                });
                ok_r.then(|| rej_spec = Some(spec.clone()));
            }
            let (pcfg, raw_p) = match ps_spec {
                Some(ps) => load_plugin_cfg(ctx.resources, &ns, ps)?,
                None => (None, None),
            };
            let (spec, script, retained) = match resolve_script(
                ctx.resources,
                object,
                spec,
                ctx.shared,
                history,
                quota,
                (ctx.options, kind, ps_spec),
            ) {
                Ok(v) => v,
                Err(e) => {
                    let msg = format!("{e:#}");
                    if msg.contains("PluginRevoked:") || msg.contains("PluginProvenanceDenied:") {
                        evict = true;
                    }
                    return Err(e);
                }
            };
            stale = retained;
            if retained {
                match check_dom(&spec) {
                    Ok(names) => claimed_hosts = names,
                    Err(e) => {
                        evict = true;
                        return Err(e);
                    }
                }
            }
            ensure!(
                within_quota(quota, &counts, &ns, &spec, ctx.active.len()),
                "namespace configuration quota exceeded"
            );
            let acc_obj: Cow<'_, Dyn> = if retained && let Some(prev) = history.scripts.get(&uid) {
                let mut c = (**object).clone();
                c.metadata.annotations = Some(prev.annotations.clone());
                Cow::Owned(c)
            } else {
                Cow::Borrowed(object.as_ref())
            };
            let compiled = compile_rules(&spec, kind, quota)?;
            rej_spec = Some(spec.clone());
            let (mut settings, mut bopts, btls) = route_settings(
                &acc_obj,
                ctx.options,
                quota,
                kind == "GRPCRoute",
                ctx.dependencies,
                ctx.backend_index,
            )?;
            let mut traffic = acc_obj
                .annotations()
                .get("rgnix.io/traffic-policy")
                .map(|v| crate::rollout::Policy::parse(v))
                .transpose()?;
            ctx.route_policies.apply(
                (&ns, kind, &rname),
                &mut settings,
                &mut bopts,
                &mut traffic,
                (ctx.dependencies, ctx.backend_index),
                ctx.options,
            )?;
            if let Some(ext) = &mut settings.traffic.external_rate {
                if tenants.is_some() {
                    ext.validate_kubernetes_namespace(&ns)?;
                } else {
                    let from_policy = ctx.route_policies.has_external_rate(&ns, kind, &rname);
                    ext.validate_kubernetes_with_grant(&ns, |tns, svc| {
                        if from_policy {
                            permitted_from_group(
                                ctx.resources,
                                route_policy::POLICY_GROUP,
                                &ns,
                                route_policy::POLICY_KIND,
                                tns,
                                "Service",
                                svc,
                            )
                        } else {
                            permitted(ctx.resources, &ns, kind, tns, "Service", svc)
                        }
                    })?;
                }
                ext.validate_kubernetes_services(|tns, svc| {
                    ctx.backend_index.service(tns, svc).is_some_and(|s| {
                        s.spec.as_ref().and_then(|sp| sp.type_.as_deref()) == Some("ExternalName")
                    })
                })?;
                ext.normalize_kubernetes_endpoints()?;
            }
            crate::ingress::policy::bind_controller_storage(
                &mut settings,
                ctx.options.cache_zone.as_ref(),
                ctx.options.upload_temp_dir.as_deref(),
            )?;
            if let Some(q) = quota {
                q.constrain(&mut settings);
            }
            settings.experiment.experiments_disabled |= ctx.experiments_disabled;
            if settings.script_policy.fallback_backend.is_some() || raw_p.is_some() {
                let decl_bs = collect_declared_backends(&spec, &ns);
                if let Some(fb) = settings.script_policy.fallback_backend.as_deref() {
                    ensure!(
                        decl_bs.contains(fb),
                        "RoutePolicy script.fallbackBackend {fb:?} not declared"
                    );
                }
                if let Some(pv) = &raw_p
                    && let Some(d) = DeclarativeExperiment::from_params_value(pv)?
                {
                    d.validate_against(&settings.script_policy.capabilities, |b| {
                        decl_bs.contains(b)
                    })?;
                    ensure!(
                        !d.needs_body
                            || settings.body_policy.inspection != crate::body::Inspection::Off,
                        "declarative json_eq requires body inspection"
                    );
                    settings.experiment.declarative = Some(Arc::new(d));
                }
            }
            if !mirror_policies.is_empty() {
                let has_gw_mirror = spec.rules.iter().any(|r| r.mirror().is_some());
                let has_traffic_mirror = traffic.as_ref().is_some_and(|t| t.has_mirrors());
                let has_script_mirror = (script.is_some()
                    || settings.experiment.declarative.is_some())
                    && settings.script_policy.capabilities.allow_mirror;
                if has_gw_mirror || has_traffic_mirror || has_script_mirror {
                    let mut guard_opt = settings.experiment.mirror_guard.take();
                    let mut applied_any = false;
                    let mut gw_enforce = false;
                    for mp in &mirror_policies {
                        let applies_here = has_traffic_mirror
                            || has_script_mirror
                            || (has_gw_mirror && mp.enforce_on_gateway_api_mirrors);
                        if !applies_here {
                            continue;
                        }
                        if mp.enforce_on_gateway_api_mirrors {
                            gw_enforce = true;
                        }
                        guard_opt = Some(mp.apply_to_guard(guard_opt)?);
                        applied_any = true;
                    }
                    if applied_any && let Some(ref mut g) = guard_opt {
                        g.enforce_on_gateway_api_mirrors = gw_enforce;
                    }
                    settings.experiment.mirror_guard = guard_opt;

                    if has_gw_mirror {
                        for rule in &spec.rules {
                            for mir in rule.mirrors() {
                                let b = &mir.backend_ref;
                                let bns = b.namespace.as_deref().unwrap_or(&ns);
                                let target_key =
                                    format!("{bns}/{}:{}", b.name, b.port.unwrap_or(0));
                                for mp in &mirror_policies {
                                    if mp.enforce_on_gateway_api_mirrors {
                                        ensure!(
                                            mp.allows_target(&target_key),
                                            "PolicyLocked: RequestMirror target {target_key} is not allowed by platform mirror policy"
                                        );
                                    }
                                }
                            }
                        }
                    }
                    if let Some(t) = &traffic {
                        for m in t.all_mirrors() {
                            let target_key = format!("{ns}/{}", m.service);
                            for mp in &mirror_policies {
                                ensure!(
                                    mp.allows_target(&target_key),
                                    "PolicyLocked: traffic mirror target {target_key} is not allowed by platform mirror policy"
                                );
                            }
                        }
                    }
                    if let Some(decl) = &settings.experiment.declarative {
                        for dr in &decl.rules {
                            for m in &dr.mirrors {
                                let target_key = if m.contains('/') {
                                    m.clone()
                                } else {
                                    format!("{ns}/{m}")
                                };
                                for mp in &mirror_policies {
                                    ensure!(
                                        mp.allows_target(&target_key),
                                        "PolicyLocked: declarative mirror target {target_key} is not allowed by platform mirror policy"
                                    );
                                }
                            }
                        }
                    }
                }
            }
            if let Some(g) = settings.experiment.mirror_guard.as_mut() {
                g.scale_for_replicas(ctx.budget_replicas);
            }
            if let Some(cfg) = &pcfg {
                if let Some(es) = cfg.lookup("expires_at") {
                    let eu = ExperimentPolicy::validate_expires_at(
                        es,
                        settings.experiment.max_experiment_ttl_secs,
                    )
                    .context("invalid params.json expires_at")?;
                    settings.experiment.expires_at_unix = Some(
                        settings
                            .experiment
                            .expires_at_unix
                            .map_or(eu, |p| p.min(eu)),
                    );
                }
                if let Some(ws) = cfg.lookup("warmup_until") {
                    let wu = parse_rfc3339_unix(ws).context("invalid params.json warmup_until")?;
                    ensure!(
                        settings
                            .experiment
                            .expires_at_unix
                            .is_none_or(|eu| wu <= eu),
                        "warmup_until exceeds expires_at"
                    );
                    settings.experiment.warmup_until_unix = Some(wu);
                }
            }
            let dis_p = pcfg
                .as_ref()
                .is_some_and(|c| c.lookup("enabled") == Some("false"));
            let has_exp =
                script.is_some() || settings.experiment.declarative.is_some() || traffic.is_some();
            if settings.experiment.max_experiment_ttl_secs.is_some()
                && !settings.experiment.experiments_disabled
                && !dis_p
                && has_exp
            {
                ensure!(
                    settings.experiment.expires_at_unix.is_some(),
                    "maxExperimentTtl requires expires_at"
                );
            }
            if let Some(t) = &traffic {
                ensure!(
                    t.metric_gates
                        .iter()
                        .all(|n| ctx.shared.has_metric_gate(ctx.controls, n)),
                    "unconfigured metric gate"
                );
                ensure!(
                    !t.has_mirrors() || spec.rules.iter().all(|r| r.mirror().is_none()),
                    "RequestMirror and traffic-policy mirror conflict"
                );
                ensure!(
                    !t.has_mirrors() || quota.is_none_or(|q| q.allow_mirroring),
                    "administrator policy forbids mirroring"
                );
                let rule_has_target = |rule: &spec::Rule, al: &str| {
                    rule.backend_refs.iter().any(|b| {
                        let bns = b.namespace.as_deref().unwrap_or(&ns);
                        let is_svc = b.group.as_deref().unwrap_or("").is_empty()
                            && b.kind.as_deref().unwrap_or("Service") == "Service";
                        if !is_svc {
                            return false;
                        }
                        let port = b.port.unwrap_or(0);
                        let fq = format!("{bns}/{}:{port}", b.name);
                        let short = format!("{}:{port}", b.name);
                        if bns == ns {
                            al == short || al == fq
                        } else {
                            al == fq && permitted(ctx.resources, &ns, kind, bns, "Service", &b.name)
                        }
                    })
                };
                let matching_rules: Vec<&spec::Rule> = spec
                    .rules
                    .iter()
                    .filter(|r| t.services().all(|al| rule_has_target(r, al)))
                    .collect();
                ensure!(
                    !matching_rules.is_empty(),
                    "traffic policy targets must be Service backendRefs"
                );
                for rule in matching_rules {
                    ensure!(
                        !rule.filters.iter().any(|f| f.type_ == "RequestRedirect"),
                        "traffic policy cannot combine with RequestRedirect"
                    );
                }
            }
            Ok((
                spec,
                compiled,
                script,
                (settings, bopts, btls, pcfg),
                traffic,
            ))
        })();
        if prepared.is_err() {
            let ps_spec = ctx.route_policies.script_spec(&ns, kind, &rname);
            let keep = (!evict)
                .then_some(prev_script)
                .flatten()
                .filter(|p| p.source_still_valid(ctx.resources, &ns, object, ps_spec));
            if let Some(p) = keep {
                history.scripts.insert(uid.clone(), p);
            } else {
                history.scripts.remove(&uid);
            }
        }
        let rejected = prepared
            .is_err()
            .then(|| {
                let s = rej_spec.filter(|s| {
                    within_quota(quota, &counts, &ns, s, ctx.active.len()) && check_dom(s).is_ok()
                })?;
                let cr = s
                    .rules
                    .iter()
                    .map(|r| {
                        rule_matches(r)
                            .map(|m| {
                                let p = m.path_match(kind == "GRPCRoute").unwrap();
                                (m, p, routes::Policy::default())
                            })
                            .collect()
                    })
                    .collect();
                Some((
                    s,
                    cr,
                    None,
                    (
                        Settings::default(),
                        crate::backend::Options::default(),
                        false,
                        None,
                    ),
                    None,
                ))
            })
            .flatten();
        let failed_policy = rejected.is_some();
        let plan = prepared.as_ref().ok().or(rejected.as_ref());
        if let Some((spec, _, _, _, _)) = plan {
            let (ms, bs) = quota_metrics(spec, &ns, ctx.active.len());
            let c = counts.entry(ns.clone()).or_default();
            (c.0, c.1) = (c.0 + 1, c.1 + ms);
            c.2.extend(bs);
        }
        let (mut p_sts, mut prog_l) = (Vec::with_capacity(parents.len()), BTreeSet::new());
        let (mut pol_prog, mut any_fail, mut rb_reason) = (false, false, None::<String>);
        for parent in &parents {
            let (mut acc, mut res_ok, mut r_ref) = (false, true, "ResolvedRefs");
            let (mut rs, mut ms) = ("NoMatchingParent", String::from("No matching listener"));
            if let Some((spec, compiled, script, (settings, bopts, btls, pcfg), traffic)) = plan {
                for &(li, ri, valid) in ctx.active {
                    let l = &ctx.listeners[li];
                    let sn = parent
                        .section_name
                        .as_deref()
                        .is_some_and(|s| s != text(l, "name", ""));
                    let pt = parent
                        .port
                        .is_some_and(|p| Some(u64::from(p)) != l["port"].as_u64());
                    if sn || pt {
                        continue;
                    }
                    if !allows(ctx.resources, l, &ctx.options.namespace, &ns, kind) {
                        (!acc).then(|| {
                            (rs, ms) = (
                                "NotAllowedByListeners",
                                "Listener does not allow this route".into(),
                            )
                        });
                        continue;
                    }
                    let emp = [String::new()];
                    let rhs = sel(spec.hostnames.is_empty(), &emp[..], &spec.hostnames);
                    let hs: Vec<_> = rhs
                        .iter()
                        .filter_map(|h| routes::intersect(text(l, "hostname", ""), h))
                        .collect();
                    if hs.is_empty() {
                        (!acc).then(|| {
                            (rs, ms) = (
                                "NoMatchingListenerHostname",
                                "No hostname intersection".into(),
                            )
                        });
                        continue;
                    }
                    ms = if failed_policy {
                        let emsg = format!("{:#}", prepared.as_ref().err().unwrap());
                        let locked = emsg.starts_with("PolicyLocked:");
                        (acc, rs, res_ok, r_ref) = (
                            false,
                            sel(locked, "PolicyLocked", "UnsupportedValue"),
                            false,
                            sel(locked, "PolicyLocked", "InvalidPolicy"),
                        );
                        emsg
                    } else {
                        (acc, rs) = (true, "Accepted");
                        domains
                            .entry(li)
                            .or_default()
                            .insert((kind, ns.clone(), rname.clone()));
                        sel(stale, "Previous valid plugin retained", "Route accepted").into()
                    };
                    if !prog_l.insert(li) {
                        continue;
                    }
                    let bctx = BackendContext {
                        resources: ctx.resources,
                        backend_index: ctx.backend_index,
                        tls_policies: ctx.tls_policies,
                        ns: &ns,
                        kind,
                        uid: &uid,
                        listener_valid: valid,
                        failed_policy,
                        allow_zero_weight: traffic.is_some()
                            || script.is_some()
                            || settings.experiment.declarative.is_some(),
                        settings,
                        backend_options: bopts,
                        backend_tls: *btls,
                    };
                    let lport = l["port"].as_u64().unwrap() as u16;
                    for (r_idx, rule) in spec.rules.iter().enumerate() {
                        let rb = resolve_rule_backends(
                            &bctx,
                            rule,
                            &mut snapshot.backends,
                            &mut res_ok,
                            &mut r_ref,
                        );
                        let (mut wts, mut binds, mirs) =
                            (rb.weights, rb.bindings, rb.mirror_backends);
                        if !valid {
                            continue;
                        }
                        let rule_expects_rollout = traffic.as_ref().is_some_and(|pol| {
                            pol.services().all(|al| {
                                rule.backend_refs.iter().any(|b| {
                                    let bns = b.namespace.as_deref().unwrap_or(&ns);
                                    let is_svc = b.group.as_deref().unwrap_or("").is_empty()
                                        && b.kind.as_deref().unwrap_or("Service") == "Service";
                                    if !is_svc {
                                        return false;
                                    }
                                    let port = b.port.unwrap_or(0);
                                    let fq = format!("{bns}/{}:{port}", b.name);
                                    let short = format!("{}:{port}", b.name);
                                    if bns == ns {
                                        al == short || al == fq
                                    } else {
                                        al == fq
                                    }
                                })
                            })
                        });
                        let rollout = traffic.as_ref().and_then(|pol| {
                            pol.services()
                                .all(|s| binds.contains_key(s))
                                .then_some(())?;
                            let st = ctx.shared.rollouts.get_for(
                                kind,
                                &owner,
                                &uid,
                                pol.clone(),
                                binds.clone(),
                            );
                            let pg = object
                                .annotations()
                                .get(crate::ingress::release::PROGRESS)
                                .map(String::as_str);
                            st.sync_progress(pg).ok()?;
                            if object.annotations().get("rgnix.io/rolled-back-revision")
                                == Some(&pol.revision)
                            {
                                st.force_rollback();
                            }
                            Some(st)
                        });
                        let bad_tr = traffic.is_some() && rule_expects_rollout && rollout.is_none();
                        if bad_tr {
                            (res_ok, r_ref, wts, any_fail) =
                                (false, "BackendNotFound", vec![(None, 1)], true);
                            binds.clear();
                        }
                        let (mut def, mut bad_sec, mut locked_sec) = (None, false, false);
                        let mut rule_settings = settings.clone();
                        if !failed_policy && !bad_tr {
                            if ctx.require_security_policy
                                && !ctx.security_policies.has_valid_gateway_policy()
                            {
                                (bad_sec, locked_sec, any_fail, res_ok, r_ref, ms, wts) = (
                                    true,
                                    true,
                                    true,
                                    false,
                                    "PolicyLocked",
                                    "PolicyLocked: Gateway requires an active Gateway-level SecurityPolicy baseline".into(),
                                    vec![(None, 1)],
                                );
                                binds.clear();
                            } else {
                                match ctx.security_policies.resolve_for_route(
                                    &ns,
                                    kind,
                                    &rname,
                                    &binds,
                                    updates,
                                    &mut snapshot.backends,
                                ) {
                                    Ok(d) => def = d,
                                    Err(e) => {
                                        (bad_sec, any_fail, res_ok, r_ref, ms, wts) = (
                                            true,
                                            true,
                                            false,
                                            "InvalidSecurityPolicy",
                                            format!("{e:#}"),
                                            vec![(None, 1)],
                                        );
                                        binds.clear();
                                    }
                                }
                            }
                        }
                        if !failed_policy
                            && !bad_tr
                            && !bad_sec
                            && let Some(ab) = ctx.security_policies.gateway_access_baseline()
                            && let Err(e) = ab.enforce_route(
                                (&ns, kind, &rname),
                                &mut rule_settings,
                                &wts,
                                &mirs,
                                &snapshot.backends,
                            )
                        {
                            (bad_sec, locked_sec, any_fail, res_ok, r_ref, ms, wts) = (
                                true,
                                true,
                                true,
                                false,
                                "PolicyLocked",
                                format!("{e:#}"),
                                vec![(None, 1)],
                            );
                            binds.clear();
                        }
                        if locked_sec {
                            (acc, rs) = (false, "PolicyLocked");
                        }
                        let fc = failed_policy || bad_tr || bad_sec;
                        let eff_ro = if fc {
                            None
                        } else {
                            if rb_reason.is_none() {
                                rb_reason = rollout.as_ref().and_then(|r| r.rollback_reason());
                            }
                            rollout
                        };
                        for (mi, (matcher, path, cpol)) in compiled[r_idx].iter().enumerate() {
                            let mut pol = if fc {
                                Default::default()
                            } else {
                                let mut p = cpol.clone();
                                p.listener_port = lport;
                                p
                            };
                            pol.backends = wts.clone();
                            if !fc {
                                for (i, m) in pol.mirrors.iter_mut().enumerate() {
                                    m.backend = mirs.get(i).cloned().flatten();
                                }
                                pol.mirror = pol
                                    .mirrors
                                    .iter()
                                    .find(|m| m.backend.is_some())
                                    .or_else(|| pol.mirrors.first())
                                    .cloned();
                            }
                            if let Some(q) = quota {
                                let ceil = std::time::Duration::from_secs(q.max_timeout_seconds);
                                pol.timeouts.request = pol.timeouts.request.map(|v| v.min(ceil));
                                pol.timeouts.backend_request =
                                    pol.timeouts.backend_request.map(|v| v.min(ceil));
                            }
                            let mut rset = if fc {
                                Settings::default()
                            } else {
                                let mut s = rule_settings.clone();
                                s.defense = def.clone();
                                if s.cors.is_none()
                                    && let Some(c) = &pol.cors
                                {
                                    s.cors = Some(c.clone());
                                }
                                if let Some(rt) = &rule.retry {
                                    apply_gateway_retry(
                                        rt,
                                        &mut s.proxy_request,
                                        ctx.options.upload_temp_dir.as_deref(),
                                    );
                                }
                                s
                            };
                            rset.gateway = Some(pol);
                            let id = format!("{owner}:gateway:{kind}:{li}:{r_idx}:{mi}");
                            let route = Arc::new(Route {
                                metrics: Default::default(),
                                id: id.clone(),
                                namespace: Some(ns.clone()),
                                tenant: quota.map(|q| ctx.shared.tenants.tenant(&ns, q)),
                                rollout: eff_ro.clone(),
                                matcher: path.clone(),
                                action: Action::Unavailable,
                                settings: rset,
                                script: sel(fc, None, script.clone()),
                                plugin_config: sel(fc, None, pcfg.clone()),
                                allowed_backends: binds.clone(),
                            });
                            pol_prog |= !fc;
                            for host in &hs {
                                let routing = snapshot.gateway.as_mut().unwrap();
                                routing.listeners[ri].entries.push(Entry {
                                    hostname: host.clone(),
                                    matcher: matcher.clone(),
                                    grpc: kind == "GRPCRoute",
                                    order: (ts_ord.clone(), ns.clone(), rname.clone(), r_idx, mi),
                                    route_id: id.clone(),
                                    route: route.clone(),
                                });
                                snapshot.hosts.push(VirtualHost {
                                    listener: routing.listeners[ri].address,
                                    names: vec![host.clone()],
                                    default: host.is_empty(),
                                    ingress: false,
                                    routes: vec![route.clone()],
                                    rewrites: vec![],
                                });
                            }
                        }
                    }
                }
                if !acc && rs == "NoMatchingParent" {
                    let matched_other = ctx.listeners.iter().any(|l| {
                        let sn = parent
                            .section_name
                            .as_deref()
                            .is_none_or(|s| s == text(l, "name", ""));
                        let pt = parent
                            .port
                            .is_none_or(|p| Some(u64::from(p)) == l["port"].as_u64());
                        sn && pt
                    });
                    if matched_other {
                        (rs, ms) = (
                            "NotAllowedByListeners",
                            "Listener does not allow this route".into(),
                        );
                    }
                }
            } else if let Err(e) = &prepared {
                (rs, ms) = ("UnsupportedValue", format!("{e:#}"));
            }
            let mut cs = conditions(object, acc, rs, &ms, res_ok, r_ref);
            if stale {
                cs.push(condition(
                    object,
                    "rgnix.io/PluginReady",
                    false,
                    "CompilationFailed",
                    "Previous valid plugin retained",
                ));
            }
            if let Ok((_, _, _, (settings, _, _, _), _)) = &prepared
                && settings
                    .traffic
                    .rate
                    .as_ref()
                    .is_some_and(|r| r.scope == crate::traffic::RateScope::Gossip)
                && !ctx.shared.taint_gossip.enabled
            {
                cs.push(condition(
                    object,
                    "rgnix.io/RateLimitDegraded",
                    true,
                    "GossipDisabled",
                    "rate limit scope=gossip is degraded to local because gossip is not enabled on this replica",
                ));
            }
            p_sts.push(json!({
                "parentRef": parent,
                "controllerName": ctx.options.effective_controller_name(),
                "conditions": cs
            }));
        }
        if pol_prog
            && tenants.is_some()
            && grants.is_none()
            && let Some(claimed) = claimed_hosts
        {
            crate::tenancy::domains::commit_gateway(&ns, claimed, &mut domain_owners);
        }
        if pol_prog
            && !any_fail
            && !stale
            && let Ok((_, _, script, (settings, _, _, pcfg), _)) = &prepared
        {
            let decl = settings.experiment.declarative.as_ref();
            let sd = script
                .as_ref()
                .map(|s| s.digest.clone())
                .or_else(|| decl.map(|d| d.digest.clone()));
            let pd = decl.map(|d| d.digest.clone()).or_else(|| {
                pcfg.as_ref()
                    .map(|c| c.digest.iter().map(|b| format!("{b:02x}")).collect())
            });
            policy_observations.insert(
                (ns.clone(), kind.to_owned(), rname),
                PolicyObservation {
                    script_digest: sd,
                    params_digest: pd,
                    rollback_reason: rb_reason,
                },
            );
        }
        updates.push(Update::new(kind, object, json!({"parents": p_sts})));
    }
    let active_namespaces = counts.keys().cloned().collect();
    RouteBuildOutputs {
        domains,
        live_scripts,
        active_namespaces,
        policy_observations,
        next_routes,
        counts: if tenants.is_some() {
            counts
        } else {
            Counts::new()
        },
        domain_owners: if tenants.is_some() {
            domain_owners
        } else {
            BTreeMap::new()
        },
    }
}

use super::{
    History, TypedEntries,
    backends::{
        BackendContext, apply_gateway_retry, resolve_rule_backends, validate_gateway_retry,
    },
    canonical_timestamp_order, collect_declared_backends, conditions, parent_targets,
    parse_spec_cached,
    policies::{PolicyObservation, PolicyObservations, route_settings},
    rule_matches,
    scripts::resolve_script,
};
use crate::gateway::{
    CONTROLLER,
    controller::{Options, Resources},
    references::{allows, find, objects, parse_parent_refs, text},
    route_policy,
    routes::{self, Entry},
    security_policy,
    spec::{self, Reference, RouteSpec},
    status::{Update, condition},
    tls_policy,
};
use crate::{model::*, runtime::Shared};
use anyhow::{Context, Result, ensure};
use kube::{ResourceExt, core::DynamicObject};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

pub(super) struct RouteBuildContext<'a> {
    pub resources: &'a Resources,
    pub options: &'a Options,
    pub shared: &'a Shared,
    pub listeners: &'a [Value],
    pub active: &'a [(usize, usize, bool)],
    pub experiments_disabled: bool,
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
}

pub(super) fn process_routes(
    ctx: &RouteBuildContext<'_>,
    history: &mut History,
    snapshot: &mut RuntimeSnapshot,
    updates: &mut Vec<Update>,
) -> RouteBuildOutputs {
    let tenants = ctx.controls.tenant_policy.as_ref();
    let domain_grants = tenants.and_then(|p| p.domains.as_ref());
    let empty_domain_owners = BTreeMap::<String, String>::new();
    let mut counts = BTreeMap::<String, (usize, usize, BTreeSet<String>)>::new();
    let mut domains: BTreeMap<usize, BTreeSet<(&'static str, String, String)>> = BTreeMap::new();
    let mut live_scripts = BTreeSet::new();
    let mut policy_observations = PolicyObservations::new();
    let mut next_routes = super::new_typed_entries(ctx.prev_routes.len());

    let mut route_objects: Vec<_> = ["HTTPRoute", "GRPCRoute"]
        .into_iter()
        .flat_map(|kind| objects(ctx.resources, kind).iter().map(move |o| (kind, o)))
        .collect();
    // Timestamped cluster routes strictly sort ahead of untimestamped drafts (CE-20).
    route_objects.sort_by(|(_, a), (_, b)| crate::gateway::references::compare_objects(a, b));

    for (kind, object) in route_objects {
        let ns = object.namespace().unwrap_or_default();
        let route_name = object.name_any();
        let parsed = parse_spec_cached(object, ctx.prev_routes, &mut next_routes);
        let fallback_parents: Vec<Reference>;
        let parents: Vec<&Reference> = match &parsed {
            Ok(spec) => spec
                .parent_refs
                .iter()
                .filter(|p| parent_targets(p, &ns, ctx.options))
                .collect(),
            Err(_) => {
                fallback_parents = parse_parent_refs(object);
                fallback_parents
                    .iter()
                    .filter(|p| parent_targets(p, &ns, ctx.options))
                    .collect()
            }
        };
        if parents.is_empty() {
            if object.data["status"]["parents"]
                .as_array()
                .is_some_and(|parents| {
                    parents.iter().any(|p| {
                        p["controllerName"] == CONTROLLER
                            && crate::gateway::status::owns_parent(
                                &p["parentRef"],
                                object,
                                ctx.options,
                            )
                    })
                })
            {
                updates.push(Update::new(kind, object, json!({"parents":[]})));
            }
            continue;
        }
        let uid = object.uid().unwrap_or_default();
        live_scripts.insert(uid.clone());
        let previous_script = history.scripts.get(&uid).cloned();
        let quota = tenants.and_then(|p| p.quota(&ns));
        let owner_key = format!("{ns}/{route_name}");
        let timestamp_order = canonical_timestamp_order(object.creation_timestamp());

        let effective_hosts_for = |target: &RouteSpec| -> Vec<String> {
            let route_hosts = if target.hostnames.is_empty() {
                vec![String::new()]
            } else {
                target.hostnames.clone()
            };
            let mut effective_hosts = BTreeSet::new();
            for parent in &parents {
                for (listener_index, _, _) in ctx.active {
                    let listener = &ctx.listeners[*listener_index];
                    if parent
                        .section_name
                        .as_ref()
                        .is_some_and(|s| s != text(listener, "name", ""))
                        || parent
                            .port
                            .is_some_and(|p| Some(u64::from(p)) != listener["port"].as_u64())
                        || !allows(ctx.resources, listener, &ctx.options.namespace, &ns, kind)
                    {
                        continue;
                    }
                    for h in &route_hosts {
                        if let Some(host) = routes::intersect(text(listener, "hostname", ""), h) {
                            effective_hosts.insert(host);
                        }
                    }
                }
            }
            effective_hosts.into_iter().collect()
        };
        let quota_metrics_for = |target: &RouteSpec| -> (usize, BTreeSet<String>) {
            let backends: BTreeSet<_> = target
                .rules
                .iter()
                .flat_map(|r| r.all_backends())
                .map(|b| {
                    format!(
                        "{}/{}:{}",
                        b.namespace.as_deref().unwrap_or(&ns),
                        b.name,
                        b.port.unwrap_or(0)
                    )
                })
                .collect();
            let matches = target
                .rules
                .iter()
                .map(|r| r.matches.len().max(1))
                .sum::<usize>()
                * target.hostnames.len().max(1)
                * ctx.active.len().max(1);
            (matches, backends)
        };
        let within_quota = |target: &RouteSpec,
                            counts: &BTreeMap<String, (usize, usize, BTreeSet<String>)>|
         -> bool {
            quota.is_none_or(|q| {
                let count = counts.get(&ns);
                let c0 = count.map_or(0, |c| c.0);
                let c1 = count.map_or(0, |c| c.1);
                let c2 = count.map(|c| &c.2);
                let (matches, backends) = quota_metrics_for(target);
                let added_backends = backends
                    .iter()
                    .filter(|b| c2.is_none_or(|set| !set.contains(*b)))
                    .count();
                c0 < q.max_ingresses
                    && c1 + matches <= q.max_routes
                    && c2.map_or(0, BTreeSet::len) + added_backends <= q.max_backends
            })
        };

        let mut stale = false;
        let mut rejected_spec = None;
        let mut evict_retained_script = false;
        let prepared = (|| -> Result<_> {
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
            ensure!(
                spec.rules.len() <= 64
                    && spec.hostnames.len() <= 16
                    && spec.parent_refs.len() <= 16,
                "route specification exceeds limits"
            );
            ensure!(
                spec.rules
                    .iter()
                    .all(|r| r.matches.len() <= 8 && r.backend_refs.len() <= 16),
                "route rule matches or backendRefs exceed limits"
            );
            ensure!(
                spec.hostnames.iter().all(|h| routes::valid_hostname(h)),
                "invalid route hostname"
            );
            // Enforce explicit administrator domain grants on live spec (including multi-label
            // wildcards). Without explicit grants, Gateway `allowedRoutes` governs cross-namespace
            // attachment and multiple authorized namespaces may share a hostname on disjoint matches.
            if let Some(grants) = domain_grants {
                let hosts_vec = effective_hosts_for(&spec);
                if !hosts_vec.is_empty() {
                    crate::tenancy::domains::check_gateway(
                        &ns,
                        &hosts_vec,
                        Some(grants),
                        &empty_domain_owners,
                    )?;
                }
            }
            let policy_script = ctx.route_policies.script_spec(&ns, kind, &route_name);
            // Fail closed before `resolve_script()` whenever ANY RoutePolicy (valid OR invalid)
            // targets this route or the route carries explicit auth annotations, so broken
            // protected routes never drop out and fall through to broader unauthenticated routes.
            let has_policy_or_auth = policy_script.is_some()
                || ctx.route_policies.targets_route(&ns, kind, &route_name)
                || object.annotations().keys().any(|k| {
                    matches!(
                        k.as_str(),
                        "rgnix.io/auth-service"
                            | "rgnix.io/jwt-secret"
                            | "rgnix.io/jwt-jwks-configmap"
                            | "rgnix.io/jwt-jwks-url"
                    )
                });
            // Validate quota, path matchers, AND rule filters before arming fail-closed
            // `rejected_spec` so over-quota or malformed routes cannot inject entries or panic.
            if has_policy_or_auth && within_quota(&spec, &counts) {
                let initial_rules_valid = spec.rules.iter().all(|rule| {
                    rule_matches(rule).all(|m| {
                        m.path_match(kind == "GRPCRoute").is_ok_and(|path| {
                            routes::filters(
                                rule,
                                80,
                                matches!(
                                    path,
                                    PathMatch::IngressPrefix(_) | PathMatch::GatewayPrefix(_)
                                ),
                            )
                            .is_ok()
                        })
                    })
                });
                if initial_rules_valid {
                    rejected_spec = Some(spec.clone());
                }
            }
            let (plugin_config, raw_params_val) = if let Some(ps) = policy_script {
                let inline_val = ps.config.clone().unwrap_or_else(|| json!({}));
                let ref_val = if let Some(cfg_ref) = &ps.config_ref {
                    let cm = find(ctx.resources, "ConfigMap", &ns, &cfg_ref.config_map_ref)
                        .with_context(|| {
                            format!(
                                "script configRef ConfigMap {} missing",
                                cfg_ref.config_map_ref
                            )
                        })?;
                    let raw = cm.data["data"][&cfg_ref.key].as_str().with_context(|| {
                        format!(
                            "script configRef key {} missing in {}",
                            cfg_ref.key, cfg_ref.config_map_ref
                        )
                    })?;
                    Some(
                        serde_json::from_str::<serde_json::Value>(raw)
                            .context("script configRef value must be valid JSON")?,
                    )
                } else {
                    None
                };
                if ps.config.is_some()
                    || ref_val.is_some()
                    || !ps.metrics.is_empty()
                    || ps.fuel.is_some()
                {
                    let cfg =
                        crate::script::PluginConfig::from_value(&inline_val, ref_val.as_ref())?
                            .with_policy(&ps.metrics, ps.fuel)?;
                    let effective_val = ref_val.or_else(|| ps.config.clone());
                    (Some(Arc::new(cfg)), effective_val)
                } else {
                    (None, None)
                }
            } else {
                (None, None)
            };
            let (spec, script, retained) = resolve_script(
                ctx.resources,
                object,
                spec,
                ctx.shared,
                history,
                quota,
                (ctx.options, kind, policy_script),
            )?;
            stale = retained;
            // Re-validate explicit administrator domain grants on the EFFECTIVE spec (including any
            // retained checkpointed `previous.spec`) so a revoked domain grant cannot be hijacked
            // via script retention.
            if retained && let Some(grants) = domain_grants {
                let hosts_vec = effective_hosts_for(&spec);
                if !hosts_vec.is_empty()
                    && let Err(err) = crate::tenancy::domains::check_gateway(
                        &ns,
                        &hosts_vec,
                        Some(grants),
                        &empty_domain_owners,
                    )
                {
                    evict_retained_script = true;
                    return Err(err);
                }
            }
            ensure!(
                within_quota(&spec, &counts),
                "namespace configuration quota exceeded"
            );
            let accepted_object: std::borrow::Cow<'_, DynamicObject> =
                if retained && let Some(previous) = history.scripts.get(&uid) {
                    let mut cloned = (**object).clone();
                    cloned.metadata.annotations = Some(previous.annotations.clone());
                    std::borrow::Cow::Owned(cloned)
                } else {
                    std::borrow::Cow::Borrowed(object.as_ref())
                };
            let mut compiled_rules: Vec<Vec<(spec::Match, PathMatch, routes::Policy)>> =
                Vec::with_capacity(spec.rules.len());
            for rule in &spec.rules {
                ensure!(
                    kind != "GRPCRoute" || rule.timeouts.is_none(),
                    "GRPCRoute timeouts are not supported"
                );
                ensure!(
                    kind != "GRPCRoute" || rule.retry.is_none(),
                    "GRPCRoute retry is not supported"
                );
                if let Some(retry) = &rule.retry {
                    validate_gateway_retry(retry)?;
                }
                ensure!(
                    rule.mirror().is_none() || quota.is_none_or(|q| q.allow_mirroring),
                    "administrator policy forbids mirroring"
                );
                ensure!(
                    rule.name
                        .as_deref()
                        .is_none_or(crate::tenancy::dns_subdomain_name),
                    "invalid rule name"
                );
                let mut compiled_matches = Vec::with_capacity(rule.matches.len().max(1));
                for matcher in rule_matches(rule) {
                    let path = matcher.path_match(kind == "GRPCRoute")?;
                    let policy = routes::filters(
                        rule,
                        80,
                        matches!(
                            path,
                            PathMatch::IngressPrefix(_) | PathMatch::GatewayPrefix(_)
                        ),
                    )?;
                    compiled_matches.push((matcher, path, policy));
                }
                compiled_rules.push(compiled_matches);
            }
            // An unavailable auth dependency must not expose a broader unauthenticated route.
            rejected_spec = Some(spec.clone());
            let (mut settings, mut backend_opts, backend_tls) = route_settings(
                &accepted_object,
                ctx.options,
                quota,
                kind == "GRPCRoute",
                ctx.dependencies,
                ctx.backend_index,
            )?;
            let mut traffic = accepted_object
                .annotations()
                .get("rgnix.io/traffic-policy")
                .map(|v| crate::rollout::Policy::parse(v))
                .transpose()?;
            ctx.route_policies.apply(
                (&ns, kind, &route_name),
                &mut settings,
                &mut backend_opts,
                &mut traffic,
                (ctx.dependencies, ctx.backend_index),
                ctx.options,
            )?;
            if tenants.is_some()
                && let Some(ext) = &settings.traffic.external_rate
            {
                ext.validate_kubernetes_namespace(&ns)?;
            }
            crate::ingress::policy::bind_controller_storage(
                &mut settings,
                ctx.options.cache_zone.as_ref(),
                ctx.options.upload_temp_dir.as_deref(),
            )?;
            if let Some(quota) = quota {
                quota.constrain(&mut settings);
            }
            settings.experiment.experiments_disabled |= ctx.experiments_disabled;
            if let Some(guard) = settings.experiment.mirror_guard.as_mut() {
                guard.scale_for_replicas(ctx.budget_replicas);
            }
            if settings.script_policy.fallback_backend.is_some() || raw_params_val.is_some() {
                let declared_backends = collect_declared_backends(&spec, &ns);
                if let Some(fb) = settings.script_policy.fallback_backend.as_deref() {
                    ensure!(
                        declared_backends.contains(fb),
                        "RoutePolicy script.fallbackBackend {fb:?} is not a declared backendRef in this route"
                    );
                }
                if let Some(params_val) = &raw_params_val
                    && let Some(decl) =
                        crate::model::DeclarativeExperiment::from_params_value(params_val)?
                {
                    decl.validate_against(&settings.script_policy.capabilities, |b| {
                        declared_backends.contains(b)
                    })?;
                    if decl.needs_body {
                        ensure!(
                            settings.body_policy.inspection != crate::body::Inspection::Off,
                            "declarative params.json json_eq requires RoutePolicy body.mode=full or prefix"
                        );
                    }
                    settings.experiment.declarative = Some(Arc::new(decl));
                }
            }
            if let Some(cfg) = &plugin_config
                && let Some(exp_str) = cfg.lookup("expires_at")
            {
                let exp_unix = crate::model::ExperimentPolicy::validate_expires_at(
                    exp_str,
                    settings.experiment.max_experiment_ttl_secs,
                )
                .context("invalid params.json expires_at")?;
                settings.experiment.expires_at_unix = Some(
                    settings
                        .experiment
                        .expires_at_unix
                        .map_or(exp_unix, |p| p.min(exp_unix)),
                );
            }
            if let Some(cfg) = &plugin_config
                && let Some(warmup_str) = cfg.lookup("warmup_until")
            {
                let warmup_unix = crate::model::parse_rfc3339_unix(warmup_str)
                    .context("invalid params.json warmup_until")?;
                if let Some(exp_unix) = settings.experiment.expires_at_unix {
                    ensure!(
                        warmup_unix <= exp_unix,
                        "params.json warmup_until ({warmup_str}) must not exceed expires_at"
                    );
                }
                settings.experiment.warmup_until_unix = Some(warmup_unix);
            }
            let disabled_by_params = plugin_config
                .as_ref()
                .is_some_and(|c| c.lookup("enabled") == Some("false"));
            if settings.experiment.max_experiment_ttl_secs.is_some()
                && !settings.experiment.experiments_disabled
                && !disabled_by_params
                && (script.is_some()
                    || settings.experiment.declarative.is_some()
                    || traffic.is_some())
            {
                ensure!(
                    settings.experiment.expires_at_unix.is_some(),
                    "RoutePolicy maxExperimentTtl requires expires_at in params.json or traffic.expiresAt"
                );
            }
            let settings = (settings, backend_opts, backend_tls, plugin_config);
            if let Some(traffic) = &traffic {
                ensure!(
                    traffic.metric_gates.iter().all(|name| ctx
                        .controls
                        .metrics
                        .gates
                        .contains_key(name)),
                    "traffic policy references an unconfigured metric gate"
                );
                ensure!(
                    !traffic.has_mirrors() || spec.rules.iter().all(|r| r.mirror().is_none()),
                    "standard RequestMirror and traffic-policy mirror cannot be combined"
                );
                ensure!(
                    !traffic.has_mirrors() || quota.is_none_or(|q| q.allow_mirroring),
                    "administrator policy forbids mirroring"
                );
                for rule in &spec.rules {
                    ensure!(
                        traffic
                            .services()
                            .all(|alias| rule.backend_refs.iter().any(|b| b
                                .namespace
                                .as_deref()
                                .unwrap_or(&ns)
                                == ns
                                && b.group.as_deref().unwrap_or("").is_empty()
                                && b.kind.as_deref().unwrap_or("Service") == "Service"
                                && alias == format!("{}:{}", b.name, b.port.unwrap_or(0)))),
                        "traffic policy targets must be numeric-port Service backendRefs in every rule in this namespace"
                    );
                    ensure!(
                        !rule.filters.iter().any(|f| f.type_ == "RequestRedirect"),
                        "traffic policy cannot be combined with RequestRedirect"
                    );
                }
            }
            Ok((spec, compiled_rules, script, settings, traffic))
        })();

        if prepared.is_err() {
            let policy_script = ctx.route_policies.script_spec(&ns, kind, &route_name);
            let previous_script = (!evict_retained_script)
                .then_some(previous_script)
                .flatten()
                .filter(|previous| {
                    previous.source_still_valid(ctx.resources, &ns, object, policy_script)
                });
            if let Some(previous) = previous_script {
                history.scripts.insert(uid.clone(), previous);
            } else {
                history.scripts.remove(&uid);
            }
        }

        let rejected = if prepared.is_err() {
            rejected_spec
                .filter(|spec| {
                    within_quota(spec, &counts)
                        && domain_grants.is_none_or(|grants| {
                            let hosts_vec = effective_hosts_for(spec);
                            hosts_vec.is_empty()
                                || crate::tenancy::domains::check_gateway(
                                    &ns,
                                    &hosts_vec,
                                    Some(grants),
                                    &empty_domain_owners,
                                )
                                .is_ok()
                        })
                })
                .map(|spec| {
                    let compiled_rules: Vec<Vec<(spec::Match, PathMatch, routes::Policy)>> = spec
                        .rules
                        .iter()
                        .map(|rule| {
                            rule_matches(rule)
                                .map(|m| {
                                    let path = m.path_match(kind == "GRPCRoute").unwrap();
                                    (m, path, routes::Policy::default())
                                })
                                .collect()
                        })
                        .collect();
                    (
                        spec,
                        compiled_rules,
                        None,
                        (
                            Settings::default(),
                            crate::backend::Options::default(),
                            false,
                            None,
                        ),
                        None,
                    )
                })
        } else {
            None
        };
        let failed_policy = rejected.is_some();
        let plan = prepared.as_ref().ok().or(rejected.as_ref());
        // Charge namespace quotas ONLY when a route is actually programmed (either active or
        // fail-closed `rejected`), preventing unbounded fail-closed entry injection.
        if let Some((spec, _, _, _, _)) = plan {
            let (matches, backends) = quota_metrics_for(spec);
            let count = counts.entry(ns.clone()).or_default();
            count.0 += 1;
            count.1 += matches;
            count.2.extend(backends);
        }

        let mut parent_statuses = Vec::with_capacity(parents.len());
        let mut programmed_listeners: BTreeSet<usize> = BTreeSet::new();
        let mut policy_programmed = false;
        let mut any_rule_failed = false;
        let mut route_rollback_reason: Option<String> = None;

        for parent in parents {
            let mut accepted = false;
            let mut resolved = true;
            let mut ref_reason = "ResolvedRefs";
            let mut reason = "NoMatchingParent";
            let mut message = "No matching listener".to_owned();
            if let Some((
                spec,
                compiled_rules,
                script,
                (settings, backend_options, backend_tls, plugin_config),
                traffic,
            )) = plan
            {
                for (listener_index, route_index, valid) in ctx.active {
                    let listener = &ctx.listeners[*listener_index];
                    if parent
                        .section_name
                        .as_ref()
                        .is_some_and(|s| s != text(listener, "name", ""))
                        || parent
                            .port
                            .is_some_and(|p| Some(u64::from(p)) != listener["port"].as_u64())
                    {
                        continue;
                    }
                    if !allows(ctx.resources, listener, &ctx.options.namespace, &ns, kind) {
                        if !accepted {
                            reason = "NotAllowedByListeners";
                            message = "Listener does not allow this route".into();
                        }
                        continue;
                    }
                    let route_hosts = if spec.hostnames.is_empty() {
                        vec![String::new()]
                    } else {
                        spec.hostnames.clone()
                    };
                    let hosts: Vec<_> = route_hosts
                        .iter()
                        .filter_map(|h| routes::intersect(text(listener, "hostname", ""), h))
                        .collect();
                    if hosts.is_empty() {
                        if !accepted {
                            reason = "NoMatchingListenerHostname";
                            message = "Route and listener hostnames do not intersect".into();
                        }
                        continue;
                    }
                    accepted = !failed_policy;
                    reason = if failed_policy {
                        "UnsupportedValue"
                    } else {
                        "Accepted"
                    };
                    message = if stale {
                        "Previous valid plugin and route retained after compilation failure"
                    } else {
                        "Route accepted"
                    }
                    .into();
                    if failed_policy {
                        resolved = false;
                        ref_reason = "InvalidPolicy";
                        message = format!("{:#}", prepared.as_ref().err().unwrap());
                    } else {
                        domains.entry(*listener_index).or_default().insert((
                            kind,
                            ns.clone(),
                            route_name.clone(),
                        ));
                    }
                    // Duplicate or overlapping parentRefs targeting the same Gateway listener
                    // still receive accurate parent status, but must only program the listener once.
                    if !programmed_listeners.insert(*listener_index) {
                        continue;
                    }
                    let backend_ctx = BackendContext {
                        resources: ctx.resources,
                        backend_index: ctx.backend_index,
                        tls_policies: ctx.tls_policies,
                        ns: &ns,
                        kind,
                        uid: &uid,
                        listener_valid: *valid,
                        failed_policy,
                        allow_zero_weight: traffic.is_some()
                            || script.is_some()
                            || settings.experiment.declarative.is_some(),
                        settings,
                        backend_options,
                        backend_tls: *backend_tls,
                    };
                    for (rule_index, rule) in spec.rules.iter().enumerate() {
                        let resolved_rule = resolve_rule_backends(
                            &backend_ctx,
                            rule,
                            &mut snapshot.backends,
                            &mut resolved,
                            &mut ref_reason,
                        );
                        let mut weights = resolved_rule.weights;
                        let mut bindings = resolved_rule.bindings;
                        let mirror_backend = resolved_rule.mirror_backend;

                        // Attachment and reference status still apply when a listener cannot serve traffic.
                        if !valid {
                            continue;
                        }
                        let rollout = traffic.as_ref().and_then(|policy| {
                            if !policy.services().all(|s| bindings.contains_key(s)) {
                                return None;
                            }
                            let state = ctx.shared.rollouts.get_for(
                                kind,
                                &owner_key,
                                &uid,
                                policy.clone(),
                                bindings.clone(),
                            );
                            if state
                                .sync_progress(
                                    object
                                        .annotations()
                                        .get(crate::ingress::release::PROGRESS)
                                        .map(String::as_str),
                                )
                                .is_err()
                            {
                                return None;
                            }
                            if object.annotations().get("rgnix.io/rolled-back-revision")
                                == Some(&policy.revision)
                            {
                                state.force_rollback();
                            }
                            Some(state)
                        });
                        let invalid_traffic = traffic.is_some() && rollout.is_none();
                        if invalid_traffic {
                            resolved = false;
                            ref_reason = "BackendNotFound";
                            weights = vec![(None, 1)];
                            bindings.clear();
                            any_rule_failed = true;
                        }
                        let mut route_defense = None;
                        let mut invalid_security = false;
                        if !failed_policy && !invalid_traffic {
                            match ctx.security_policies.resolve_for_route(
                                &ns,
                                kind,
                                &route_name,
                                &bindings,
                                updates,
                                &mut snapshot.backends,
                            ) {
                                Ok(def) => route_defense = def,
                                Err(err) => {
                                    // Fail-closed: invalid SecurityPolicy blocks serving unprotected route
                                    // across backends, rollouts, redirects, mirrors, scripts, and declarative rules.
                                    invalid_security = true;
                                    any_rule_failed = true;
                                    resolved = false;
                                    ref_reason = "InvalidSecurityPolicy";
                                    message = format!("{err:#}");
                                    weights = vec![(None, 1)];
                                    bindings.clear();
                                }
                            }
                        }
                        let rule_fail_closed = failed_policy || invalid_traffic || invalid_security;
                        let effective_rollout = if rule_fail_closed {
                            None
                        } else {
                            if route_rollback_reason.is_none()
                                && let Some(reason) =
                                    rollout.as_ref().and_then(|r| r.rollback_reason())
                            {
                                route_rollback_reason = Some(reason);
                            }
                            rollout
                        };
                        let listener_port = listener["port"].as_u64().unwrap() as u16;
                        for (match_index, (matcher, path, compiled_policy)) in
                            compiled_rules[rule_index].iter().enumerate()
                        {
                            let mut policy = if rule_fail_closed {
                                Default::default()
                            } else {
                                let mut p = compiled_policy.clone();
                                p.listener_port = listener_port;
                                p
                            };
                            policy.backends = weights.clone();
                            if !rule_fail_closed && let Some(mirror) = &mut policy.mirror {
                                mirror.backend = mirror_backend.clone();
                            }
                            if let Some(quota) = quota {
                                let ceiling =
                                    std::time::Duration::from_secs(quota.max_timeout_seconds);
                                policy.timeouts.request =
                                    policy.timeouts.request.map(|v| v.min(ceiling));
                                policy.timeouts.backend_request =
                                    policy.timeouts.backend_request.map(|v| v.min(ceiling));
                            }
                            let mut route_settings = if rule_fail_closed {
                                Settings::default()
                            } else {
                                let mut s = settings.clone();
                                s.defense = route_defense.clone();
                                if let Some(retry) = &rule.retry {
                                    apply_gateway_retry(
                                        retry,
                                        &mut s.proxy_request,
                                        ctx.options.upload_temp_dir.as_deref(),
                                    );
                                }
                                s
                            };
                            route_settings.gateway = Some(policy);
                            let id = format!(
                                "{owner_key}:gateway:{kind}:{listener_index}:{rule_index}:{match_index}"
                            );
                            let route = Arc::new(Route {
                                metrics: Default::default(),
                                id: id.clone(),
                                namespace: Some(ns.clone()),
                                tenant: quota.map(|q| ctx.shared.tenants.tenant(&ns, q)),
                                rollout: effective_rollout.clone(),
                                matcher: path.clone(),
                                action: Action::Unavailable,
                                settings: route_settings,
                                script: if rule_fail_closed {
                                    None
                                } else {
                                    script.clone()
                                },
                                plugin_config: if rule_fail_closed {
                                    None
                                } else {
                                    plugin_config.clone()
                                },
                                allowed_backends: bindings.clone(),
                            });
                            policy_programmed |= !rule_fail_closed;
                            for host in &hosts {
                                let routing = snapshot.gateway.as_mut().unwrap();
                                routing.listeners[*route_index].entries.push(Entry {
                                    hostname: host.clone(),
                                    matcher: matcher.clone(),
                                    grpc: kind == "GRPCRoute",
                                    order: (
                                        timestamp_order.clone(),
                                        ns.clone(),
                                        route_name.clone(),
                                        rule_index,
                                        match_index,
                                    ),
                                    route_id: id.clone(),
                                    route: route.clone(),
                                });
                                snapshot.hosts.push(VirtualHost {
                                    listener: routing.listeners[*route_index].address,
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
            } else if let Err(error) = &prepared {
                reason = "UnsupportedValue";
                message = format!("{error:#}");
            }
            let mut route_conditions =
                conditions(object, accepted, reason, &message, resolved, ref_reason);
            if stale {
                route_conditions.push(condition(
                    object,
                    "rgnix.io/PluginReady",
                    false,
                    "CompilationFailed",
                    "Previous valid plugin retained; current references and endpoint withdrawals still apply",
                ));
            }
            parent_statuses.push(json!({"parentRef":parent,"controllerName":CONTROLLER,"conditions":route_conditions}));
        }

        if policy_programmed
            && !any_rule_failed
            && !stale
            && let Ok((_, _, script, (settings, _, _, plugin_config), _)) = &prepared
        {
            let script_digest = script.as_ref().map(|s| s.digest.clone()).or_else(|| {
                settings
                    .experiment
                    .declarative
                    .as_ref()
                    .map(|d| d.digest.clone())
            });
            let params_digest = settings
                .experiment
                .declarative
                .as_ref()
                .map(|d| d.digest.clone())
                .or_else(|| {
                    plugin_config.as_ref().map(|c| {
                        let mut hex = String::with_capacity(64);
                        for b in c.digest {
                            use std::fmt::Write;
                            let _ = write!(&mut hex, "{b:02x}");
                        }
                        hex
                    })
                });
            policy_observations.insert(
                (ns.clone(), kind.to_owned(), route_name),
                PolicyObservation {
                    script_digest,
                    params_digest,
                    rollback_reason: route_rollback_reason,
                },
            );
        }
        updates.push(Update::new(
            kind,
            object,
            json!({"parents": parent_statuses}),
        ));
    }

    RouteBuildOutputs {
        domains,
        live_scripts,
        active_namespaces: counts.into_keys().collect(),
        policy_observations,
        next_routes,
    }
}

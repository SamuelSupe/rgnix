use super::*;
use crate::headers::HeaderExt;

pub(crate) const STAINING_HEADERS: &[&str] = &[
    "x-rgnix-traffic-type",
    "x-rgnix-variant",
    "x-rgnix-service-version",
    "x-rgnix-exp-id",
    "x-rgnix-pair-id",
    "x-rgnix-warmup",
    "x-rgnix-mirror-readonly",
];

pub(super) fn strip_spoofed_staining_headers(headers: &mut http::HeaderMap) {
    if headers.len() <= 32 && !headers.keys().any(|k| k.as_str().starts_with("x-rgnix-")) {
        return;
    }
    for name in STAINING_HEADERS {
        headers.remove(*name);
    }
}

pub(super) fn apply_staining_headers(
    headers: &mut http::HeaderMap,
    staining: &StainingContext,
) -> Result<()> {
    strip_spoofed_staining_headers(headers);
    fn set(h: &mut http::HeaderMap, key: &'static str, val: &str) {
        if let Ok(hv) = http::HeaderValue::from_str(val) {
            h.insert(http::header::HeaderName::from_static(key), hv);
        }
    }
    if !staining.traffic_type.is_empty() {
        set(headers, "x-rgnix-traffic-type", staining.traffic_type);
    }
    for (k, v) in [
        ("x-rgnix-variant", staining.variant.as_deref()),
        ("x-rgnix-service-version", staining.version.as_deref()),
        ("x-rgnix-exp-id", staining.experiment_id.as_deref()),
        ("x-rgnix-pair-id", staining.pair_id.as_deref()),
        ("x-rgnix-warmup", staining.warmup.then_some("true")),
    ] {
        if let Some(v) = v {
            set(headers, k, v);
        }
    }
    let entries = staining.baggage_entries();
    let merged = crate::otlp::propagation::merge_baggage_all(
        headers
            .get_all("baggage")
            .iter()
            .filter_map(|v| v.to_str().ok()),
        &entries,
    );
    headers.remove("baggage");
    if let Some(m) = merged {
        set(headers, "baggage", &m);
    }
    Ok(())
}

fn classify_plugin_error(err: &anyhow::Error) -> &'static str {
    let msg = format!("{err:#}").to_ascii_lowercase();
    const PATS: &[(&[&str], &str)] = &[
        (&["nil string"], "nil_trap"),
        (&["fuel"], "fuel"),
        (&["epoch"], "epoch"),
        (&["bad_backend", "undeclared backend"], "bad_backend"),
        (&["capability:", "protected header"], "capability"),
        (&["budget", "limit"], "budget"),
    ];
    PATS.iter()
        .find_map(|(ks, l)| ks.iter().any(|k| msg.contains(k)).then_some(*l))
        .unwrap_or("other")
}

pub(crate) fn record_plugin_logs_and_metrics(
    tel: &crate::telemetry::Telemetry,
    route: &Route,
    logs: &[(u8, String)],
    dropped_logs: u64,
    metrics: &[(String, u64)],
) {
    if dropped_logs > 0 {
        tel.plugin_logs_dropped.inc_by(dropped_logs);
    }
    let ns = route.tenant.as_ref().map_or("default", |t| t.name.as_str());
    for (level, msg) in logs {
        if !tel.allow_plugin_log(ns) {
            tel.plugin_logs_dropped.inc();
            continue;
        }
        match *level {
            0 => log::error!(target: "rgnix::plugin", "[{}] {msg}", route.id),
            1 => log::warn!(target: "rgnix::plugin", "[{}] {msg}", route.id),
            2 => log::info!(target: "rgnix::plugin", "[{}] {msg}", route.id),
            _ => log::debug!(target: "rgnix::plugin", "[{}] {msg}", route.id),
        }
    }
    let allowed = route.plugin_config.as_ref().map(|c| &c.allowed_metrics);
    for (name, delta) in metrics {
        if *delta > 0 && allowed.is_some_and(|a| a.contains(name.as_str())) {
            let scoped = match &route.tenant {
                Some(t) => std::borrow::Cow::Owned(format!("{}:{name}", t.name)),
                None => std::borrow::Cow::Borrowed(name.as_str()),
            };
            tel.plugin_metrics
                .with_label_values(&[tel.label("plugin_metric", &scoped)])
                .inc_by(*delta);
        }
    }
}

#[inline]
fn backend_health_lookup<'a>(
    snap: Option<&'a crate::model::RuntimeSnapshot>,
    route: &'a Route,
) -> impl Fn(&str) -> bool + 'a {
    move |a: &str| {
        snap.and_then(|s| {
            route
                .allowed_backends
                .get(a)
                .and_then(|k| s.backends.get(k))
        })
        .is_some_and(|b| b.is_healthy_for_routing())
    }
}

#[inline]
fn apply_header_ops(headers: &mut impl HeaderExt, ops: &[script::HeaderOp]) -> Result<()> {
    for op in ops {
        match op {
            script::HeaderOp::Set(n, v) => headers.insert_header(n.clone(), v.as_str())?,
            script::HeaderOp::Append(n, v) => headers.append_header(n.clone(), v.as_str())?,
            script::HeaderOp::Remove(n) => {
                headers.remove_header(n);
            }
        }
    }
    Ok(())
}

#[inline]
fn append_route_response_headers(
    response: &mut crate::headers::ResponseHeader,
    route: &Arc<Route>,
    ctx: &Context,
    listener: std::net::SocketAddr,
    tls: bool,
    status: u16,
) -> Result<()> {
    if let Some(p) = &route.settings.gateway {
        p.response_headers.response(response)?;
    }
    let def_st = crate::proxy::ADD_HEADER_STATUSES.contains(&status);
    for h in &route.settings.response_headers {
        if h.always || def_st {
            let v = expand(&h.value, ctx, tls, "");
            if !v.is_empty() {
                response.append_header(h.name.clone(), v)?;
            }
        }
    }
    let compiled = ctx
        .snapshot
        .as_ref()
        .and_then(|s| s.hyper.as_ref())
        .and_then(|p| p.route_cors(listener, route));
    if let Some(c) = compiled {
        c.apply_response_headers(ctx.cors_origin.as_deref(), response.headers_mut());
    } else if let Some(cors) = &route.settings.cors {
        for (k, v) in cors.response_headers(ctx.cors_origin.as_deref()) {
            if k == http::header::VARY {
                crate::cors::append_vary_dedup(response.headers_mut(), "Origin");
            } else {
                response.headers_mut().insert(k, v);
            }
        }
    }
    if status == 204
        && ctx.request.method == "OPTIONS"
        && route.settings.cors.is_some()
        && ctx.cors_origin.is_none()
    {
        for t in [
            "Origin",
            "Access-Control-Request-Method",
            "Access-Control-Request-Headers",
        ] {
            crate::cors::append_vary_dedup(response.headers_mut(), t);
        }
    }
    Ok(())
}

#[inline]
fn resolve_experiment_tag(
    route: &Route,
    key: &str,
    exp_val: &Option<String>,
    rollout_val: impl FnOnce(&crate::rollout::State) -> Option<String>,
) -> Option<String> {
    route
        .plugin_config
        .as_ref()
        .and_then(|c| c.lookup(key).map(str::to_owned))
        .or_else(|| exp_val.clone())
        .or_else(|| route.rollout.as_deref().and_then(rollout_val))
}

#[inline]
fn release_plugin_state(ctx: &mut Context) {
    ctx.execution = None;
    ctx.plugin_permit.take();
    ctx.tenant_plugin.take();
}

pub(super) struct PluginReply {
    pub status: u16,
    pub headers: Vec<(String, String, bool)>,
    pub body: Vec<u8>,
}

pub(super) enum Dispatch {
    Proxy,
    Reply(u16, String, Option<String>),
    Static(Arc<Route>),
}

impl Proxy {
    pub(super) fn dispatch(&self, ctx: &mut Context) -> Result<Dispatch> {
        let route = ctx.route.as_ref().unwrap();
        let stopped = route.settings.experiment.experiments_disabled
            || route.settings.experiment.is_expired_now();
        let enforce = |r: &crate::rollout::State, chosen: String| {
            stopped
                .then(|| r.fallback_backend().map(str::to_owned))
                .flatten()
                .unwrap_or_else(|| r.enforce(chosen))
        };
        let select = |r: &crate::rollout::State| {
            stopped
                .then(|| r.fallback_backend().map(str::to_owned))
                .flatten()
                .unwrap_or_else(|| r.select(&ctx.request))
        };
        if let Some(backend) = ctx.backend.take() {
            ctx.backend = Some(if ctx.defense_exempt {
                backend
            } else {
                route
                    .rollout
                    .as_ref()
                    .map_or(backend.clone(), |r| enforce(r, backend))
            });
            return Ok(Dispatch::Proxy);
        }
        if let Some(policy) = &route.settings.gateway {
            if policy.redirect.is_some() {
                let (status, loc) = policy
                    .location(&ctx.original_uri, &ctx.request, &route.matcher, self.tls)
                    .ok_or_else(|| error(400, "Host header required for redirect"))?;
                return Ok(Dispatch::Reply(status, String::new(), Some(loc)));
            }
            ctx.backend = Some(
                route
                    .rollout
                    .as_ref()
                    .map_or_else(|| policy.select(), |r| Some(select(r)))
                    .ok_or_else(|| error(500, "Gateway backend reference is invalid or missing"))?,
            );
            return Ok(Dispatch::Proxy);
        }
        match &route.action {
            Action::Proxy { backend, uri } => {
                ctx.backend = Some(
                    route
                        .rollout
                        .as_ref()
                        .map_or_else(|| backend.clone(), |r| select(r)),
                );
                ctx.uri = uri.clone();
                Ok(Dispatch::Proxy)
            }
            Action::Return { status, text } => {
                let t = expand(text, ctx, self.tls, "");
                let redir = (300..400).contains(status) && !t.is_empty();
                Ok(if redir {
                    Dispatch::Reply(*status, String::new(), Some(t))
                } else {
                    Dispatch::Reply(*status, t, None)
                })
            }
            Action::Unavailable => Err(error(503, "backend unavailable")),
            Action::Static => Ok(Dispatch::Static(route.clone())),
        }
    }
    async fn acquire_traffic_phase(
        &self,
        route: &Route,
        ctx: &mut Context,
        pre_auth: bool,
        message: &str,
    ) -> Result<Option<crate::traffic::Permit>> {
        let phase = route.settings.traffic.phase(pre_auth);
        let chk_hdr = |key: &crate::traffic::Key| -> Result<()> {
            if let crate::traffic::Key::Header(n) = key
                && (ctx.request.headers.count_raw_all(n) > 1 || ctx.request.headers.has_non_utf8(n))
            {
                return Err(error(400, "duplicate or invalid rate-limit key header"));
            }
            Ok(())
        };
        for k in phase
            .external_rate
            .as_ref()
            .map(|e| &e.key)
            .into_iter()
            .chain(phase.rate.as_ref().map(|r| &r.key))
            .chain(phase.concurrency.as_ref().map(|c| &c.key))
        {
            chk_hdr(k)?;
        }
        let rej = |lbl: &str| {
            self.shared
                .telemetry
                .rejected
                .with_label_values(&[lbl])
                .inc()
        };
        let local_policy = if let Some(ext) = &phase.external_rate {
            let _tp = match &route.tenant {
                Some(t) => Some(t.acquire(crate::tenancy::Resource::Auth).map_err(|s| {
                    rej("tenant_auth");
                    error(s, "tenant external rate-limit concurrency limit exceeded")
                })?),
                None => None,
            };
            use crate::traffic::rls::Verdict::*;
            let traces = self.shared.telemetry.traces.as_ref();
            let v = self
                .shared
                .rls_client
                .check(
                    ext,
                    &route.id,
                    &ctx.request,
                    &ctx.request.claims,
                    ctx.trace.as_deref(),
                    traces,
                )
                .await;
            match v {
                Allowed { request_headers } => {
                    for (n, v) in request_headers {
                        ctx.request.headers.insert(n.clone(), v.clone());
                        ctx.edits.set_header(n, v);
                    }
                    phase.concurrency_only()
                }
                OverLimit { response_headers } => {
                    rej("rate");
                    return Err(
                        error(429, "external rate limit exceeded").with_headers(response_headers)
                    );
                }
                FailClosed => {
                    rej("rate");
                    return Err(error(503, "external rate-limit service unavailable"));
                }
                FallbackOpen => phase.concurrency_only(),
                FallbackLocal => {
                    if phase.rate.is_some() {
                        phase.local_only()
                    } else if let Some(fb) = &route.settings.traffic.rate {
                        chk_hdr(&fb.key)?;
                        crate::traffic::Policy {
                            rate: Some(fb.clone()),
                            concurrency: phase.concurrency.clone(),
                            external_rate: None,
                        }
                    } else {
                        rej("rate");
                        return Err(error(
                            503,
                            "external rate-limit service unavailable; no local fallback rate configured",
                        ));
                    }
                }
            }
        } else {
            phase.local_only()
        };
        let map_err = |st: u16| {
            rej(if st == 429 {
                "rate"
            } else {
                "route_concurrency"
            });
            error(st, message)
        };
        if local_policy
            .rate
            .as_ref()
            .is_some_and(|r| r.scope == crate::traffic::RateScope::Gossip)
        {
            let ns = route
                .namespace
                .as_deref()
                .or_else(|| route.tenant.as_ref().map(|t| t.name.as_str()));
            if let Some(tenant) = &route.tenant {
                let conc = local_policy
                    .concurrency
                    .is_some()
                    .then(|| local_policy.concurrency_only());
                let g = crate::traffic::Policy {
                    rate: local_policy.rate,
                    concurrency: None,
                    external_rate: None,
                };
                self.shared
                    .traffic
                    .acquire_scoped(ns, &route.id, &g, &ctx.request, &ctx.request.claims)
                    .map_err(map_err)?;
                return conc.map_or(Ok(None), |c| {
                    tenant
                        .traffic
                        .acquire(&route.id, &c, &ctx.request, &ctx.request.claims)
                        .map_err(map_err)
                });
            }
            return self
                .shared
                .traffic
                .acquire_scoped(
                    ns,
                    &route.id,
                    &local_policy,
                    &ctx.request,
                    &ctx.request.claims,
                )
                .map_err(map_err);
        }
        let lim = route
            .tenant
            .as_ref()
            .map_or(&self.shared.traffic, |t| &t.traffic);
        lim.acquire(&route.id, &local_policy, &ctx.request, &ctx.request.claims)
            .map_err(map_err)
    }
    fn acquire_tenant_resource(
        &self,
        route: &Route,
        resource: crate::tenancy::Resource,
        metric_label: &str,
        message: &'static str,
    ) -> Result<Option<crate::tenancy::Permit>> {
        let Some(tenant) = &route.tenant else {
            return Ok(None);
        };
        tenant.acquire(resource).map(Some).map_err(|s| {
            self.shared
                .telemetry
                .namespace_rejected(&tenant.name, metric_label);
            error(s, message)
        })
    }

    fn record_script_decision(&self, ctx: &mut Context, route: &Route, decision: &'static str) {
        let route_label = self.shared.telemetry.label("route", &route.id);
        ctx.staining.script_decision = Some(decision);
        self.shared
            .telemetry
            .plugin_evaluations
            .with_label_values(&[route_label, decision])
            .inc();
    }

    pub(super) async fn authorize_pre_auth(
        &self,
        client_certificate: Option<&crate::security::mtls::Peer>,
        ctx: &mut Context,
    ) -> Result<()> {
        let route = ctx.route.as_ref().unwrap().clone();
        if !route.settings.security.mtls.authorize(client_certificate) {
            return Err(error(
                403,
                "client certificate required or no longer trusted",
            ));
        }
        ctx.tenant_request = self.acquire_tenant_resource(
            &route,
            crate::tenancy::Resource::Request,
            "request",
            "namespace request quota exhausted",
        )?;
        if let Some(t) = &route.tenant {
            t.rate(&ctx.request).map_err(|s| {
                self.shared.telemetry.namespace_rejected(&t.name, "rate");
                error(s, "namespace rate quota exhausted")
            })?;
        }
        ctx.pre_auth_permit = self
            .acquire_traffic_phase(
                &route,
                ctx,
                true,
                "pre-authentication traffic budget exhausted",
            )
            .await?;
        Ok(())
    }

    pub(super) async fn authorize_post_auth(
        &self,
        headers: &http::HeaderMap,
        ctx: &mut Context,
    ) -> Result<()> {
        let route = ctx.route.as_ref().unwrap().clone();
        if let Some(jwt) = &route.settings.security.jwt {
            let mut it = headers.get_all("authorization").iter();
            let tok = it
                .next()
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
                .filter(|_| it.next().is_none())
                .ok_or_else(|| error(401, "bearer token required"))?;
            ctx.request.claims = jwt
                .verify_arc(tok)
                .map_err(|_| error(401, "invalid bearer token"))?
                .into();
        }
        if let Some(auth) = &route.settings.security.external {
            let _ab = self.acquire_tenant_resource(
                &route,
                crate::tenancy::Resource::Auth,
                "auth",
                "namespace authentication quota exhausted",
            )?;
            for n in &auth.response_headers {
                ctx.request.headers.remove(n);
                ctx.edits.remove_header(n.clone());
            }
            let path =
                crate::proxy::encode_path(ctx.edits.path.as_deref().unwrap_or(&ctx.request.path));
            let q = ctx.edits.query.as_deref().unwrap_or(&ctx.request.query);
            let uri = if q.is_empty() {
                path
            } else {
                format!("{path}?{q}")
            };
            let traces = self.shared.telemetry.traces.as_ref();
            let hdrs = auth
                .authorize(
                    &self.shared.auth_client,
                    &ctx.request,
                    &uri,
                    ctx.trace.as_deref(),
                    traces,
                )
                .await
                .map_err(|s| error(s, "external authorization rejected"))?;
            for (n, v) in hdrs {
                ctx.request.headers.insert(n.clone(), v.clone());
                ctx.edits.set_header(n, v);
            }
        }
        ctx.traffic_permit = self
            .acquire_traffic_phase(&route, ctx, false, "route traffic budget exhausted")
            .await?;
        Ok(())
    }
    pub(super) fn acquire_plugin(&self, ctx: &mut Context) -> Result<()> {
        let route = ctx.route.as_ref().unwrap();
        ctx.tenant_plugin = self.acquire_tenant_resource(
            route,
            crate::tenancy::Resource::Plugin,
            "plugin",
            "namespace plugin quota exhausted",
        )?;
        ctx.plugin_permit = Some(self.shared.plugins.clone().try_acquire_owned().map_err(
            |_| {
                self.shared
                    .telemetry
                    .rejected
                    .with_label_values(&["plugin"])
                    .inc();
                error(503, "plugin instance budget exhausted")
            },
        )?);
        Ok(())
    }
    pub(super) fn observe_inspection(
        &self,
        ctx: &Context,
        started: Instant,
        inspected: &Result<Option<crate::body::BodyView>>,
    ) {
        let mode = match ctx.route.as_ref().unwrap().settings.body_policy.inspection {
            crate::body::Inspection::Off => return,
            crate::body::Inspection::Full(_) => "full",
            crate::body::Inspection::Prefix(_) => "prefix",
        };
        let tt = &self.shared.telemetry.traffic;
        let result = match inspected {
            Ok(Some(v)) => {
                tt.inspection_bytes
                    .with_label_values(&[mode])
                    .inc_by(v.bytes.len() as u64);
                if v.complete { "complete" } else { "truncated" }
            }
            Err(e) if e.etype() == &crate::error::ErrorType::HTTPStatus(408) => "timeout",
            Err(e) if e.etype() == &crate::error::ErrorType::HTTPStatus(413) => "too_large",
            _ => "error",
        };
        tt.inspection
            .with_label_values(&[mode, result])
            .observe(started.elapsed().as_secs_f64());
    }
    pub(super) fn record_plugin_effects(
        &self,
        ctx: &mut Context,
        route: &Route,
        logs: &[(u8, String)],
        dropped_logs: u64,
        trace_attrs: &[(String, String)],
        metrics: &[(String, u64)],
    ) {
        record_plugin_logs_and_metrics(&self.shared.telemetry, route, logs, dropped_logs, metrics);
        if let Some(trace) = ctx.trace.as_mut() {
            for (k, v) in trace_attrs {
                trace.push_custom_attribute(k, v);
            }
        }
    }

    pub(super) fn request_plugin(
        &self,
        ctx: &mut Context,
        inspected: Option<crate::body::BodyView>,
    ) -> Result<Option<PluginReply>> {
        let route = ctx.route.as_ref().unwrap().clone();
        let plugin = route.script.as_ref().unwrap();
        self.shared.telemetry.plugin_calls.inc();
        // P23 + P31: Dispatch fast-plan-eligible RGL scripts natively on `serve_full` too
        // (including config.*, body/json, cohort.bucket, lock-free backend.healthy, mirrors).
        if plugin.abi == script::PluginAbi::V1
            && !plugin.has_response_hook
            && let Some(fast_plan) = plugin.fast_request.as_deref()
        {
            ctx.request.body = inspected;
            let outcome = {
                let health_lookup = backend_health_lookup(ctx.snapshot.as_deref(), &route);
                fast_plan.eval_request_with_config(
                    &ctx.request,
                    route.plugin_config.as_deref(),
                    Some(&health_lookup),
                )
            };
            ctx.request.body = None;
            release_plugin_state(ctx);
            return self.finish_request_plugin(ctx, &route, outcome);
        }
        let mut plugin_request = std::mem::take(&mut ctx.request);
        plugin_request.body = inspected;
        plugin_request.scheme = ctx.scheme.clone();
        if plugin_request.now_ms == 0 {
            plugin_request.now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        }
        let plugin_request = Arc::new(plugin_request);
        if plugin.abi == script::PluginAbi::V2 || !plugin.has_response_hook {
            let outcome = {
                let _timer = self.shared.telemetry.plugin_duration.start_timer();
                plugin.eval_request_fast(plugin_request.clone(), route.plugin_config.clone())
            };
            // Always release V2 / stateless V1 instance permits immediately after on_request;
            // V2 on_response re-acquires briefly with ctx.phase_ctx so slow upstreams hold 0 slots.
            release_plugin_state(ctx);
            ctx.request = Arc::unwrap_or_clone(plugin_request);
            ctx.request.body = None;
            return self.finish_request_plugin(ctx, &route, outcome);
        }
        let result = {
            let _timer = self.shared.telemetry.plugin_duration.start_timer();
            plugin.request_with_config(plugin_request.clone(), route.plugin_config.clone())
        };
        let result = result.map(|(execution, outcome)| {
            if plugin.has_response_hook {
                ctx.execution = Some(execution);
            } else {
                drop(execution);
                release_plugin_state(ctx);
            }
            outcome
        });
        // Request-only hooks release their instance before recovering the
        // input, avoiding a deep copy. Response hooks retain an immutable
        // view, and errors still restore the original metadata for logging.
        ctx.request = Arc::unwrap_or_clone(plugin_request);
        ctx.request.body = None;
        self.finish_request_plugin(ctx, &route, result)
    }

    pub(super) fn run_declarative_experiment(
        &self,
        ctx: &mut Context,
        inspected: Option<crate::body::BodyView>,
    ) -> Result<Option<PluginReply>> {
        let route = ctx.route.as_ref().unwrap().clone();
        let Some(decl) = route.settings.experiment.declarative.as_ref() else {
            return Ok(None);
        };
        ctx.request.body = inspected;
        let health_lookup = backend_health_lookup(ctx.snapshot.as_deref(), &route);
        let outcome = decl.evaluate(&ctx.request, health_lookup, rand::random::<u32>);
        ctx.request.body = None;
        ctx.staining.script_digest = Some(decl.digest.clone());
        self.finish_request_plugin(ctx, &route, Ok(outcome))
    }

    pub(super) fn should_bypass_script(&self, route: &Route) -> bool {
        if route.settings.experiment.experiments_disabled
            || route.settings.experiment.is_expired_now()
            || route
                .rollout
                .as_ref()
                .is_some_and(|r| r.is_expired() || r.rolled_back())
        {
            return true;
        }
        route.plugin_config.as_ref().is_some_and(|c| {
            c.lookup("enabled")
                .is_some_and(|v| v.eq_ignore_ascii_case("false"))
        })
    }

    fn apply_script_error_mode(
        &self,
        ctx: &mut Context,
        route: &Route,
        reason: &'static str,
        err: Box<crate::error::Error>,
        allow_fb: bool,
    ) -> Result<()> {
        let lbl = self.shared.telemetry.label("route", &route.id);
        let tel = &self.shared.telemetry;
        tel.plugin_error_reasons
            .with_label_values(&[lbl, reason])
            .inc();
        match route.settings.script_policy.on_error {
            crate::model::ScriptErrorMode::FailOpen => {
                release_plugin_state(ctx);
                self.record_script_decision(ctx, route, "fail_open");
                Ok(())
            }
            crate::model::ScriptErrorMode::Fallback => {
                release_plugin_state(ctx);
                let fb = route.settings.script_policy.fallback_backend.as_deref();
                if allow_fb && let Some(k) = fb.and_then(|n| route.allowed_backends.get(n)) {
                    ctx.backend = Some(k.clone());
                }
                self.record_script_decision(ctx, route, "fallback");
                Ok(())
            }
            crate::model::ScriptErrorMode::FailClosed => {
                tel.plugin_evaluations
                    .with_label_values(&[lbl, "error"])
                    .inc();
                Err(err)
            }
        }
    }

    pub(super) fn handle_plugin_budget_error(
        &self,
        ctx: &mut Context,
        route: &Route,
        err: Box<crate::error::Error>,
    ) -> Result<()> {
        self.apply_script_error_mode(ctx, route, "budget", err, true)
    }

    pub(super) fn finish_request_plugin(
        &self,
        ctx: &mut Context,
        route: &Route,
        result: anyhow::Result<script::RequestOutcome>,
    ) -> Result<Option<PluginReply>> {
        if let Some(plugin) = &route.script {
            ctx.staining.script_digest = Some(plugin.digest.clone());
        }
        let caps = &route.settings.script_policy.capabilities;
        let validated = result.and_then(|o| {
            let has = |n: &str| route.allowed_backends.contains_key(n);
            caps.validate_request_outcome(&o, has)?;
            Ok(o)
        });
        match validated {
            Ok(o) => {
                let (l, d, t, m) = (&o.logs, o.dropped_logs, &o.trace_attrs, &o.metrics);
                self.record_plugin_effects(ctx, route, l, d, t, m);
                let why = o
                    .trace_attrs
                    .iter()
                    .find(|(k, _)| k == "rgnix.plugin.reason");
                if let Some((_, r)) = why {
                    ctx.staining.script_reason = Some(r.clone());
                }
                ctx.phase_ctx = o.phase_ctx;
                if let Some(p) = o.edits.path {
                    ctx.edits.path = Some(p);
                }
                if let Some(q) = o.edits.query {
                    ctx.edits.query = Some(q);
                }
                ctx.edits.headers.extend(o.edits.headers);
                for name in o.mirrors {
                    if let Some(k) = route.allowed_backends.get(&name)
                        && !ctx.script_mirrors.contains(k)
                    {
                        ctx.script_mirrors.push(k.clone());
                    }
                }
                match o.decision {
                    script::Decision::Pass => self.record_script_decision(ctx, route, "pass"),
                    script::Decision::Proxy(name) => {
                        let k = route
                            .allowed_backends
                            .get(&name)
                            .ok_or_else(|| error(500, "undeclared backend"))?;
                        ctx.backend = Some(k.clone());
                        self.record_script_decision(ctx, route, "proxy");
                    }
                    script::Decision::Reply {
                        status,
                        headers,
                        body,
                        ..
                    } => {
                        self.record_script_decision(ctx, route, "reply");
                        return Ok(Some(PluginReply {
                            status,
                            headers,
                            body,
                        }));
                    }
                }
            }
            Err(e) => {
                let reason = classify_plugin_error(&e);
                self.shared.telemetry.plugin_errors.inc();
                log::error!("plugin {} ({reason}): {e:#}", route.id);
                let err = error(500, "plugin execution failed");
                self.apply_script_error_mode(ctx, route, reason, err, true)?;
            }
        }
        Ok(None)
    }
    pub(super) fn select_endpoint(
        &self,
        ctx: &mut Context,
    ) -> Result<Arc<crate::backend::Backend>> {
        self.select_endpoint_excluding(ctx, &[])
    }
    pub(super) fn select_endpoint_excluding(
        &self,
        ctx: &mut Context,
        excluded: &[SocketAddr],
    ) -> Result<Arc<crate::backend::Backend>> {
        let backend = ctx
            .snapshot
            .as_ref()
            .and_then(|s| ctx.backend.as_ref().and_then(|key| s.backends.get(key)))
            .ok_or_else(|| error(503, "backend unavailable"))?;
        let key = match &backend.options.balance {
            crate::backend::Balance::Hash(key) => key.value(&ctx.request, &ctx.request.claims),
            crate::backend::Balance::Sticky(name) => {
                let existing = ctx.request.headers.cookie(name).and_then(|v| {
                    (v.len() == 32 && v.bytes().all(|b| b.is_ascii_hexdigit()))
                        .then(|| v.to_owned())
                });
                existing.unwrap_or_else(|| {
                    let value = format!("{:032x}", rand::random::<u128>());
                    ctx.affinity_cookie = Some(format!(
                        "{name}={value}; Path=/; Max-Age=86400; HttpOnly; SameSite=Lax{}",
                        if ctx.scheme == "https" {
                            "; Secure"
                        } else {
                            ""
                        }
                    ));
                    value
                })
            }
            _ => String::new(),
        };
        let lease = if let Some(current) = ctx.upstream_lease.take() {
            match backend.replace_lease_excluding(current, &key, excluded) {
                Ok(lease) => lease,
                Err(previous) => {
                    ctx.upstream_lease = Some(previous);
                    return Err(error(503, "no ready endpoint or backend budget exhausted"));
                }
            }
        } else {
            backend
                .select_excluding(&key, excluded)
                .ok_or_else(|| error(503, "no ready endpoint or backend budget exhausted"))?
        };
        let address = lease.address;
        if let Some(trace) = &mut ctx.trace
            && trace.upstream.is_none()
        {
            trace.upstream = Some(trace.client(
                &ctx.request.method,
                ctx.backend.as_deref().unwrap_or("-"),
                "proxy",
            ));
        }
        ctx.upstream_lease = Some(lease);
        ctx.upstream_address = Some(address);
        let now = Instant::now();
        ctx.upstream_started.get_or_insert(now);
        ctx.upstream_attempt_started = Some(now);
        Ok(backend.clone())
    }
    pub(super) fn upstream_headers(
        &self,
        request: &mut RequestHeader,
        ctx: &mut Context,
    ) -> Result<()> {
        let snapshot = ctx.snapshot.as_ref().unwrap();
        let backend = &snapshot.backends[ctx.backend.as_ref().unwrap()];
        let route = ctx.route.as_ref().unwrap();
        let gateway_path = if ctx.edits.path.is_none() {
            route
                .settings
                .gateway
                .as_ref()
                .and_then(|p| p.rewrite.as_ref())
                .and_then(|r| r.path.as_ref())
                .map(|path| {
                    path.apply_encoded_uri(&ctx.original_uri, &ctx.request.path, &route.matcher)
                })
        } else {
            None
        };
        if ctx.edits.path.is_some()
            || gateway_path.is_some()
            || ctx.edits.query.is_some()
            || ctx.uri.is_some()
            || request.uri.scheme().is_some()
            || request.uri.authority().is_some()
        {
            let target = planning::outbound_uri_with_encoded(
                &ctx.original_uri,
                &ctx.request,
                &ctx.edits,
                gateway_path.as_deref(),
                &route.matcher,
                ctx.uri.as_deref(),
            );
            let target: http::Uri = target
                .parse()
                .map_err(|_| error(500, "invalid rewritten URI"))?;
            request.uri = target;
        }
        strip_hop_headers(&mut request.headers);
        if ctx.request.headers.get("te").is_some_and(|v| {
            v.split(',')
                .any(|v| v.trim().eq_ignore_ascii_case("trailers"))
        }) {
            request.insert_header("TE", "trailers")?;
        }
        if let Some(policy) = &route.settings.gateway {
            if let Some(host) = policy.rewrite.as_ref().and_then(|r| r.hostname.as_deref()) {
                request.insert_header("Host", host)?;
            } else if let Some(host) = ctx.request.headers.get("host") {
                request.insert_header("Host", host)?;
            } else if !ctx.request_authority.is_empty() {
                request.insert_header("Host", ctx.request_authority.as_str())?;
            } else {
                request.insert_header("Host", ctx.request.host.as_str())?;
            }
            policy.request_headers.request(request)?;
        } else {
            request.insert_header("Host", backend.host_header.as_str())?;
        }
        for (name, value) in &route.settings.request_headers {
            let value = expand(value, ctx, self.tls, &backend.host_header);
            if value.is_empty() {
                request.remove_header(name);
            } else {
                request.insert_header(name.clone(), value)?;
            }
        }
        apply_header_ops(request, &ctx.edits.headers)?;
        if let Some(gw) = route.settings.gateway.as_ref() {
            let has_experiment_context = ctx.defense_exempt
                || !ctx.staining.traffic_type.is_empty()
                || route.rollout.is_some()
                || route.script.is_some()
                || route.plugin_config.is_some()
                || route.settings.experiment.declarative.is_some()
                || route.settings.experiment.experiment_id.is_some()
                || route.settings.experiment.agent_task_id.is_some()
                || route.settings.experiment.warmup_until_unix.is_some()
                || backend.tags.variant.is_some()
                || backend.tags.version.is_some()
                || backend.tags.commit.is_some()
                || gw.backends.len() > 1
                || gw.mirror.is_some()
                || !gw.mirrors.is_empty();
            if has_experiment_context {
                let active_experiment = !self.should_bypass_script(route);
                let primary_backend = route
                    .rollout
                    .as_ref()
                    .and_then(|r| r.fallback_backend())
                    .or_else(|| {
                        gw.backends
                            .iter()
                            .filter_map(|(b, w)| b.as_deref().map(|k| (k, *w)))
                            .max_by_key(|(_, w)| *w)
                            .map(|(k, _)| k)
                    });
                let selected = ctx.backend.as_deref().unwrap_or("");
                let is_canary = !ctx.defense_exempt
                    && active_experiment
                    && primary_backend.is_some_and(|b| !b.is_empty() && b != selected);
                if !ctx.defense_exempt {
                    ctx.staining.traffic_type = if is_canary { "canary" } else { "primary" };
                }
                ctx.staining.variant = backend
                    .tags
                    .variant
                    .clone()
                    .or_else(|| Some(backend.hostname.clone()));
                ctx.staining.version = backend.tags.version.clone();
                ctx.staining.commit = backend.tags.commit.clone();
                if active_experiment {
                    let exp = &route.settings.experiment;
                    ctx.staining.warmup = exp.is_warming_up_now();
                    ctx.staining.experiment_id =
                        resolve_experiment_tag(route, "experiment_id", &exp.experiment_id, |r| {
                            r.policy.experiment_id.clone()
                        });
                    ctx.staining.agent_task_id =
                        resolve_experiment_tag(route, "agent_task_id", &exp.agent_task_id, |r| {
                            r.policy.agent_task_id.clone()
                        });
                }
                if is_canary
                    && (route.settings.experiment.force_trace_sample
                        || route
                            .rollout
                            .as_ref()
                            .is_some_and(|r| r.policy.force_trace_sample))
                {
                    let trace = ctx.trace.get_or_insert_with(|| {
                        Box::new(crate::otlp::trace::Trace::new_forced_sample())
                    });
                    if trace.upstream.is_none() {
                        trace.upstream = Some(trace.client(
                            &ctx.request.method,
                            ctx.backend.as_deref().unwrap_or("-"),
                            "proxy",
                        ));
                    }
                    trace.force_sample();
                }
                apply_staining_headers(&mut request.headers, &ctx.staining)?;
            }
        }
        for (k, v) in &ctx.defense_headers {
            request.insert_header(k.clone(), v.as_str())?;
        }
        if let Some(trace) = &ctx.trace
            && trace.should_inject()
            && let Some(span) = &trace.upstream
        {
            request.remove_header("tracestate");
            span.inject(&mut request.headers);
        }
        // Upgrade headers are transport state and cannot be manufactured by a script.
        if ctx
            .request
            .headers
            .get("upgrade")
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
        {
            request.insert_header("Upgrade", "websocket")?;
            request.insert_header("Connection", "upgrade")?;
        }
        Ok(())
    }
    /// Evaluates post-upstream response modifiers (`ResponseHeaderModifier`,
    /// `add_header`, and `on_response` plugin) onto a preview `HeaderMap` before
    /// cache publication, storing any plugin edits in `ctx.pending_response_edits`
    /// so `response_headers()` replays them once without re-running the plugin.
    pub(super) fn preview_cache_policy_headers(
        &self,
        status: u16,
        upstream_headers: &http::HeaderMap,
        ctx: &mut Context,
    ) -> Result<Option<http::HeaderMap>> {
        let Some(route) = ctx.route.clone() else {
            return Ok(None);
        };
        let has_plugin = ctx.execution.is_some()
            || route
                .script
                .as_ref()
                .is_some_and(|p| p.abi == script::PluginAbi::V2 && p.has_response_hook);
        let has_gw = route.settings.gateway.as_ref().is_some_and(|g| {
            let h = &g.response_headers;
            !h.set.is_empty() || !h.add.is_empty() || !h.remove.is_empty()
        });
        const CACHE_HDRS: &[&str] = &[
            "cache-control",
            "set-cookie",
            "vary",
            "expires",
            "x-accel-expires",
            "x-accel-buffering",
            "age",
            "content-type",
        ];
        let has_add = route
            .settings
            .response_headers
            .iter()
            .any(|h| CACHE_HDRS.iter().any(|c| h.name.eq_ignore_ascii_case(c)));
        let skip = !has_plugin
            && !has_gw
            && !has_add
            && ctx.affinity_cookie.is_none()
            && route.settings.cors.is_none();
        if skip {
            return Ok(None);
        }
        ctx.status = status;
        let (mut preview, _) = http::Response::new(()).into_parts();
        preview.status =
            http::StatusCode::from_u16(status).unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR);
        preview.headers = upstream_headers.clone();
        let (l, tls) = (self.listener, self.tls);
        append_route_response_headers(&mut preview, &route, ctx, l, tls, status)?;
        if has_plugin {
            let edits = self.run_response_plugin(&preview.headers, ctx)?;
            ctx.response_plugin_ran = true;
            apply_header_ops(&mut preview, &edits)?;
            ctx.pending_response_edits = Some(edits);
        }
        if let Some(c) = &ctx.affinity_cookie {
            preview.append_header("Set-Cookie", c.as_str())?;
        }
        Ok(Some(preview.headers))
    }

    fn run_response_plugin(
        &self,
        headers: &http::HeaderMap,
        ctx: &mut Context,
    ) -> Result<Vec<script::HeaderOp>> {
        let Some(route) = ctx.route.clone() else {
            return Ok(Vec::new());
        };
        if self.should_bypass_script(&route) {
            release_plugin_state(ctx);
            ctx.response_plugin_ran = true;
            return Ok(Vec::new());
        }
        let resp_outcome = if let Some(mut execution) = ctx.execution.take() {
            ctx.response_plugin_ran = true;
            self.shared.telemetry.plugin_calls.inc();
            let result = {
                let _timer = self.shared.telemetry.plugin_duration.start_timer();
                execution.response_headers(ctx.status, headers)
            };
            drop(execution);
            release_plugin_state(ctx);
            Some(result)
        } else if let Some(plugin) = &route.script
            && plugin.abi == script::PluginAbi::V2
            && plugin.has_response_hook
        {
            ctx.response_plugin_ran = true;
            if let Err(err) = self.acquire_plugin(ctx) {
                self.apply_script_error_mode(ctx, &route, "budget", err, false)?;
                return Ok(Vec::new());
            }
            self.shared.telemetry.plugin_calls.inc();
            let result = {
                let _timer = self.shared.telemetry.plugin_duration.start_timer();
                plugin.response_stateless(
                    ctx.status,
                    headers,
                    ctx.phase_ctx.as_deref(),
                    route.plugin_config.clone(),
                )
            };
            release_plugin_state(ctx);
            Some(result)
        } else {
            None
        };
        let Some(result) = resp_outcome else {
            return Ok(Vec::new());
        };
        let caps = &route.settings.script_policy.capabilities;
        let validated = result.and_then(|outcome| {
            for op in &outcome.edits {
                let bad = caps.is_header_protected(op.name());
                anyhow::ensure!(!bad, "capability: protected response header {}", op.name());
            }
            Ok(outcome)
        });
        match validated {
            Ok(o) => {
                let (l, d, t, m) = (&o.logs, o.dropped_logs, &o.trace_attrs, &o.metrics);
                self.record_plugin_effects(ctx, &route, l, d, t, m);
                Ok(o.edits)
            }
            Err(e) => {
                let reason = classify_plugin_error(&e);
                self.shared.telemetry.plugin_errors.inc();
                log::error!("response plugin {} ({reason}): {e:#}", route.id);
                let err = error(500, "response plugin failed");
                self.apply_script_error_mode(ctx, &route, reason, err, false)?;
                Ok(Vec::new())
            }
        }
    }

    pub(super) fn response_headers(
        &self,
        response: &mut crate::headers::ResponseHeader,
        ctx: &mut Context,
    ) -> Result<()> {
        if response.status.is_informational() && response.status.as_u16() != 101 {
            return Ok(());
        }
        ctx.status = response.status.as_u16();
        if let Some(route) = &ctx.route {
            let (l, tls, st) = (self.listener, self.tls, ctx.status);
            append_route_response_headers(response, route, ctx, l, tls, st)?;
        }
        let edits = if let Some(pending) = ctx.pending_response_edits.take() {
            pending
        } else if ctx.response_plugin_ran {
            Vec::new()
        } else {
            self.run_response_plugin(&response.headers, ctx)?
        };
        apply_header_ops(response, &edits)?;
        if let Some(cookie) = ctx.affinity_cookie.take() {
            response.append_header("Set-Cookie", cookie)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    fn test_route(id: &str, action: Action, settings: crate::model::Settings) -> Arc<Route> {
        Arc::new(Route {
            id: id.into(),
            metrics: Default::default(),
            namespace: None,
            tenant: None,
            rollout: None,
            matcher: crate::model::PathMatch::IngressPrefix("/api".into()),
            action,
            settings,
            script: None,
            plugin_config: None,
            allowed_backends: Default::default(),
        })
    }

    fn test_proxy(
        listen: SocketAddr,
        backends: Vec<(&str, &str, &str)>,
        route: Option<Arc<Route>>,
    ) -> Proxy {
        let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![crate::model::Listener {
            address: listen,
            tls: false,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: Vec::new(),
            tls_policy: Default::default(),
        }]);
        for (key, ep, host) in backends {
            snapshot.backends.insert(
                key.into(),
                Arc::new(crate::backend::Backend::new(
                    vec![crate::model::Endpoint {
                        address: ep.parse().unwrap(),
                        weight: 1,
                    }],
                    false,
                    host.into(),
                    host.into(),
                )),
            );
        }
        if let Some(route) = route {
            snapshot.hosts.push(crate::model::VirtualHost {
                listener: listen,
                names: vec!["api.test".into()],
                ingress: false,
                default: true,
                rewrites: vec![],
                routes: vec![route],
            });
            snapshot.reindex();
        }
        Proxy {
            shared: crate::runtime::Shared::for_test(snapshot),
            listener: listen,
            tls: false,
        }
    }

    #[test]
    fn gateway_honeypot_diversion_injects_staining_headers_on_single_backend_route() {
        let listen: SocketAddr = "127.0.0.1:18080".parse().unwrap();
        let gw = crate::gateway::Policy {
            backends: vec![(Some("gw:app".into()), 1)],
            listener_port: 80,
            ..Default::default()
        };
        let route = test_route(
            "gw-single",
            Action::Proxy {
                backend: "gw:app".into(),
                uri: None,
            },
            crate::model::Settings {
                gateway: Some(gw),
                ..Default::default()
            },
        );
        let proxy = test_proxy(
            listen,
            vec![
                ("gw:app", "127.0.0.1:19001", "app.svc"),
                ("gw:honeypot", "127.0.0.1:19002", "honeypot.svc"),
            ],
            Some(route.clone()),
        );
        let snap = proxy.shared.snapshot.load_full();
        let run = |path: &str, backend: &str, hp: bool| {
            let mut ctx = proxy.new_ctx();
            ctx.snapshot = Some(snap.clone());
            ctx.route = Some(route.clone());
            ctx.backend = Some(backend.into());
            if hp {
                ctx.defense_exempt = true;
                ctx.staining.traffic_type = "honeypot";
            }
            ctx.original_uri = path.into();
            ctx.request.path = path.into();
            ctx.request.host = "api.test".into();
            let (mut req, _) = http::Request::builder()
                .uri(path)
                .header(http::header::HOST, "api.test")
                .body(())
                .unwrap()
                .into_parts();
            proxy.upstream_headers(&mut req, &mut ctx).unwrap();
            (ctx, req)
        };

        // Case 1: Honeypot diversion on a 1-backend Gateway route must still emit staining headers.
        let (_, hp_req) = run("/api/login", "gw:honeypot", true);
        assert_eq!(
            hp_req
                .headers
                .get("x-rgnix-traffic-type")
                .and_then(|v| v.to_str().ok()),
            Some("honeypot")
        );
        assert_eq!(
            hp_req
                .headers
                .get("x-rgnix-variant")
                .and_then(|v| v.to_str().ok()),
            Some("honeypot.svc")
        );
        assert!(
            hp_req
                .headers
                .get("baggage")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|b| b.contains("rgnix.traffic_type=honeypot")),
            "missing honeypot baggage: {:?}",
            hp_req.headers.get("baggage")
        );

        // Case 2: Normal single-backend Gateway route with no experiment/defense context skips staining.
        let (plain_ctx, plain_req) = run("/api/items", "gw:app", false);
        assert!(plain_ctx.staining.variant.is_none());
        assert!(!plain_req.headers.contains_key("x-rgnix-variant"));
    }

    #[tokio::test]
    async fn authorize_jwt_reuses_cached_claims_arc_without_cloning() {
        let rsa = openssl::rsa::Rsa::generate(2048).unwrap();
        let priv_pem = rsa.private_key_to_pem().unwrap();
        let enc_key = jsonwebtoken::EncodingKey::from_rsa_pem(&priv_pem).unwrap();
        let b64 = |b: &[u8]| {
            openssl::base64::encode_block(b)
                .replace('+', "-")
                .replace('/', "_")
                .trim_end_matches('=')
                .to_owned()
        };
        let jwks = serde_json::json!({
            "keys": [{
                "kty": "RSA", "kid": "k1", "alg": "RS256",
                "n": b64(&rsa.n().to_vec()), "e": b64(&rsa.e().to_vec()),
            }]
        });
        let jwt = crate::security::jwt::Jwt::from_bytes(
            crate::security::jwt::Spec {
                source: "inline.json".into(),
                issuer: "https://iss.test".into(),
                audience: "api.test".into(),
                algorithm: "RS256".into(),
            },
            &serde_json::to_vec(&jwks).unwrap(),
        )
        .unwrap();
        let exp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
            + 300;
        let mut hdr = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
        hdr.kid = Some("k1".into());
        let token = jsonwebtoken::encode(
            &hdr,
            &serde_json::json!({
                "iss": "https://iss.test", "aud": "api.test",
                "sub": "user-42", "role": "admin", "exp": exp,
            }),
            &enc_key,
        )
        .unwrap();
        let cached = jwt.verify_arc(&token).unwrap();

        let route = test_route(
            "jwt-route",
            Action::Return {
                status: 200,
                text: "ok".into(),
            },
            crate::model::Settings {
                security: crate::security::Security {
                    jwt: Some(jwt),
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        let proxy = test_proxy("127.0.0.1:18081".parse().unwrap(), vec![], None);
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );

        let mut ctx = proxy.new_ctx();
        ctx.route = Some(route);
        proxy.authorize_pre_auth(None, &mut ctx).await.unwrap();
        proxy.authorize_post_auth(&headers, &mut ctx).await.unwrap();
        let ctx_arc = ctx.request.claims.as_arc().expect("claims arc populated");
        assert!(
            Arc::ptr_eq(&cached, ctx_arc),
            "JWT cache hit must share cached Arc without deep-cloning BTreeMap"
        );
        assert_eq!(
            ctx.request.claims.get("sub").map(String::as_str),
            Some("user-42")
        );
        assert_eq!(
            ctx.request.claims.get("role").map(String::as_str),
            Some("admin")
        );
    }
}

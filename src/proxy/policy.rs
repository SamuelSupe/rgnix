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
    let insert_str = |map: &mut http::HeaderMap, key: &'static str, val: &str| {
        if let Ok(hv) = http::HeaderValue::from_str(val) {
            map.insert(http::header::HeaderName::from_static(key), hv);
        }
    };
    if !staining.traffic_type.is_empty() {
        insert_str(headers, "x-rgnix-traffic-type", staining.traffic_type);
    }
    if let Some(v) = &staining.variant {
        insert_str(headers, "x-rgnix-variant", v);
    }
    if let Some(v) = &staining.version {
        insert_str(headers, "x-rgnix-service-version", v);
    }
    if let Some(v) = &staining.experiment_id {
        insert_str(headers, "x-rgnix-exp-id", v);
    }
    if let Some(v) = &staining.pair_id {
        insert_str(headers, "x-rgnix-pair-id", v);
    }
    if staining.warmup {
        insert_str(headers, "x-rgnix-warmup", "true");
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
    if let Some(merged) = merged
        && let Ok(hv) = http::HeaderValue::from_str(&merged)
    {
        headers.insert(http::header::HeaderName::from_static("baggage"), hv);
    }
    Ok(())
}

fn classify_plugin_error(err: &anyhow::Error) -> &'static str {
    let msg = format!("{err:#}").to_ascii_lowercase();
    if msg.contains("nil string") {
        "nil_trap"
    } else if msg.contains("fuel") {
        "fuel"
    } else if msg.contains("epoch") {
        "epoch"
    } else if msg.contains("bad_backend") || msg.contains("undeclared backend") {
        "bad_backend"
    } else if msg.contains("capability:") || msg.contains("protected header") {
        "capability"
    } else if msg.contains("budget") || msg.contains("limit") {
        "budget"
    } else {
        "other"
    }
}

pub(crate) fn record_plugin_logs_and_metrics(
    telemetry: &crate::telemetry::Telemetry,
    route: &Route,
    logs: &[(u8, String)],
    dropped_logs: u64,
    metrics: &[(String, u64)],
) {
    if dropped_logs > 0 {
        telemetry.plugin_logs_dropped.inc_by(dropped_logs);
    }
    let ns = route.tenant.as_ref().map_or("default", |t| t.name.as_str());
    for (level, msg) in logs {
        if !telemetry.allow_plugin_log(ns) {
            telemetry.plugin_logs_dropped.inc();
            continue;
        }
        match *level {
            0 => log::error!(target: "rgnix::plugin", "[{}] {msg}", route.id),
            1 => log::warn!(target: "rgnix::plugin", "[{}] {msg}", route.id),
            2 => log::info!(target: "rgnix::plugin", "[{}] {msg}", route.id),
            _ => log::debug!(target: "rgnix::plugin", "[{}] {msg}", route.id),
        }
    }
    for (name, delta) in metrics {
        if *delta > 0
            && route
                .plugin_config
                .as_ref()
                .is_some_and(|c| c.allowed_metrics.contains(name.as_str()))
        {
            let scoped = match &route.tenant {
                Some(tenant) => std::borrow::Cow::Owned(format!("{}:{name}", tenant.name)),
                None => std::borrow::Cow::Borrowed(name.as_str()),
            };
            let label = telemetry.label("plugin_metric", &scoped);
            telemetry
                .plugin_metrics
                .with_label_values(&[label])
                .inc_by(*delta);
        }
    }
}

#[inline]
fn backend_health_lookup<'a>(
    snap: Option<&'a crate::model::RuntimeSnapshot>,
    route: &'a Route,
) -> impl Fn(&str) -> bool + 'a {
    move |alias: &str| {
        snap.and_then(|s| {
            route
                .allowed_backends
                .get(alias)
                .and_then(|key| s.backends.get(key))
        })
        .is_some_and(|b| b.is_healthy_for_routing())
    }
}

#[inline]
fn apply_header_ops(headers: &mut impl HeaderExt, ops: &[script::HeaderOp]) -> Result<()> {
    for op in ops {
        match op {
            script::HeaderOp::Set(name, value) => {
                headers.insert_header(name.clone(), value.as_str())?
            }
            script::HeaderOp::Append(name, value) => {
                headers.append_header(name.clone(), value.as_str())?
            }
            script::HeaderOp::Remove(name) => {
                headers.remove_header(name);
            }
        }
    }
    Ok(())
}

#[inline]
fn append_route_response_headers(
    response: &mut crate::headers::ResponseHeader,
    route: &Route,
    ctx: &Context,
    tls: bool,
    status: u16,
) -> Result<()> {
    if let Some(policy) = &route.settings.gateway {
        policy.response_headers.response(response)?;
    }
    let default_status = crate::proxy::ADD_HEADER_STATUSES.contains(&status);
    for header in &route.settings.response_headers {
        if header.always || default_status {
            let value = expand(&header.value, ctx, tls, "");
            if !value.is_empty() {
                response.append_header(header.name.clone(), value)?;
            }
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
        let exp_stopped = route.settings.experiment.experiments_disabled
            || route.settings.experiment.is_expired_now();
        let enforce_rollout = |r: &crate::rollout::State, chosen: String| -> String {
            if exp_stopped {
                r.fallback_backend()
                    .map_or_else(|| r.enforce(chosen), str::to_owned)
            } else {
                r.enforce(chosen)
            }
        };
        let select_rollout = |r: &crate::rollout::State| -> String {
            if exp_stopped {
                r.fallback_backend()
                    .map_or_else(|| r.select(&ctx.request), str::to_owned)
            } else {
                r.select(&ctx.request)
            }
        };
        if let Some(backend) = ctx.backend.take() {
            ctx.backend = Some(if ctx.defense_exempt {
                backend
            } else {
                match &route.rollout {
                    Some(r) => enforce_rollout(r, backend),
                    None => backend,
                }
            });
            return Ok(Dispatch::Proxy);
        }
        if let Some(policy) = &route.settings.gateway {
            if policy.redirect.is_some() {
                let (status, location) = policy
                    .location(&ctx.original_uri, &ctx.request, &route.matcher, self.tls)
                    .ok_or_else(|| error(400, "Host header required for redirect"))?;
                return Ok(Dispatch::Reply(status, String::new(), Some(location)));
            }
            ctx.backend = Some(
                route
                    .rollout
                    .as_ref()
                    .map_or_else(|| policy.select(), |r| Some(select_rollout(r)))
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
                        .map_or_else(|| backend.clone(), |r| select_rollout(r)),
                );
                ctx.uri = uri.clone();
                Ok(Dispatch::Proxy)
            }
            Action::Return { status, text } => {
                let text = expand(text, ctx, self.tls, "");
                if (300..400).contains(status) && !text.is_empty() {
                    Ok(Dispatch::Reply(*status, String::new(), Some(text)))
                } else {
                    Ok(Dispatch::Reply(*status, text, None))
                }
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
        let validate_header_key = |key: &crate::traffic::Key| -> Result<()> {
            if let crate::traffic::Key::Header(name) = key
                && (ctx.request.headers.count_raw_all(name) > 1
                    || ctx.request.headers.has_non_utf8(name))
            {
                return Err(error(400, "duplicate or invalid rate-limit key header"));
            }
            Ok(())
        };
        for key in phase
            .external_rate
            .as_ref()
            .map(|e| &e.key)
            .into_iter()
            .chain(phase.rate.as_ref().map(|r| &r.key))
            .chain(phase.concurrency.as_ref().map(|c| &c.key))
        {
            validate_header_key(key)?;
        }
        let local_policy = if let Some(ext) = &phase.external_rate {
            let _tenant_rls_permit = if let Some(tenant) = &route.tenant {
                Some(
                    tenant
                        .acquire(crate::tenancy::Resource::Auth)
                        .map_err(|s| {
                            self.shared
                                .telemetry
                                .rejected
                                .with_label_values(&["tenant_auth"])
                                .inc();
                            error(s, "tenant external rate-limit concurrency limit exceeded")
                        })?,
                )
            } else {
                None
            };
            match self
                .shared
                .rls_client
                .check(
                    ext,
                    &route.id,
                    &ctx.request,
                    &ctx.request.claims,
                    ctx.trace.as_deref(),
                    self.shared.telemetry.traces.as_ref(),
                )
                .await
            {
                crate::traffic::rls::Verdict::Allowed { request_headers } => {
                    for (name, value) in request_headers {
                        ctx.request.headers.insert(name.clone(), value.clone());
                        ctx.edits.set_header(name, value);
                    }
                    phase.concurrency_only()
                }
                crate::traffic::rls::Verdict::OverLimit { response_headers } => {
                    self.shared
                        .telemetry
                        .rejected
                        .with_label_values(&["rate"])
                        .inc();
                    return Err(
                        error(429, "external rate limit exceeded").with_headers(response_headers)
                    );
                }
                crate::traffic::rls::Verdict::FailClosed => {
                    self.shared
                        .telemetry
                        .rejected
                        .with_label_values(&["rate"])
                        .inc();
                    return Err(error(503, "external rate-limit service unavailable"));
                }
                crate::traffic::rls::Verdict::FallbackOpen => phase.concurrency_only(),
                crate::traffic::rls::Verdict::FallbackLocal => {
                    if phase.rate.is_some() {
                        phase.local_only()
                    } else if let Some(fallback_rate) = &route.settings.traffic.rate {
                        validate_header_key(&fallback_rate.key)?;
                        crate::traffic::Policy {
                            rate: Some(fallback_rate.clone()),
                            concurrency: phase.concurrency.clone(),
                            external_rate: None,
                        }
                    } else {
                        self.shared
                            .telemetry
                            .rejected
                            .with_label_values(&["rate"])
                            .inc();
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
        let traffic = route
            .tenant
            .as_ref()
            .map_or(&self.shared.traffic, |t| &t.traffic);
        traffic
            .acquire(&route.id, &local_policy, &ctx.request, &ctx.request.claims)
            .map_err(|status| {
                self.shared
                    .telemetry
                    .rejected
                    .with_label_values(&[if status == 429 {
                        "rate"
                    } else {
                        "route_concurrency"
                    }])
                    .inc();
                error(status, message)
            })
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

    pub(super) async fn authorize(
        &self,
        headers: &http::HeaderMap,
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
        if let Some(tenant) = &route.tenant {
            tenant.rate(&ctx.request).map_err(|s| {
                self.shared
                    .telemetry
                    .namespace_rejected(&tenant.name, "rate");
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
        if let Some(jwt) = &route.settings.security.jwt {
            let mut tokens = headers.get_all("authorization").iter();
            let token = tokens
                .next()
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
                .filter(|_| tokens.next().is_none())
                .ok_or_else(|| error(401, "bearer token required"))?;
            ctx.request.claims = jwt
                .verify_arc(token)
                .map_err(|_| error(401, "invalid bearer token"))?
                .into();
        }
        if let Some(auth) = &route.settings.security.external {
            let _auth_budget = self.acquire_tenant_resource(
                &route,
                crate::tenancy::Resource::Auth,
                "auth",
                "namespace authentication quota exhausted",
            )?;
            for name in &auth.response_headers {
                ctx.request.headers.remove(name);
                ctx.edits.remove_header(name.clone());
            }
            // Pass the canonical post-normalization, post-rewrite URI to external auth so
            // auth decisions match the exact path routed and forwarded upstream.
            let effective_path = ctx.edits.path.as_deref().unwrap_or(&ctx.request.path);
            let effective_query = ctx.edits.query.as_deref().unwrap_or(&ctx.request.query);
            let effective_uri = if effective_query.is_empty() {
                crate::proxy::encode_path(effective_path)
            } else {
                format!(
                    "{}?{effective_query}",
                    crate::proxy::encode_path(effective_path)
                )
            };
            let headers = auth
                .authorize(
                    &self.shared.auth_client,
                    &ctx.request,
                    &effective_uri,
                    ctx.trace.as_deref(),
                    self.shared.telemetry.traces.as_ref(),
                )
                .await
                .map_err(|status| error(status, "external authorization rejected"))?;
            for (name, value) in headers {
                ctx.request.headers.insert(name.clone(), value.clone());
                ctx.edits.set_header(name, value);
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
        let route = ctx.route.as_ref().unwrap();
        if let Some(mode) = match route.settings.body_policy.inspection {
            crate::body::Inspection::Off => None,
            crate::body::Inspection::Full(_) => Some("full"),
            crate::body::Inspection::Prefix(_) => Some("prefix"),
        } {
            let result = match inspected {
                Ok(Some(view)) => {
                    self.shared
                        .telemetry
                        .traffic
                        .inspection_bytes
                        .with_label_values(&[mode])
                        .inc_by(view.bytes.len() as u64);
                    if view.complete {
                        "complete"
                    } else {
                        "truncated"
                    }
                }
                Err(e) if e.etype() == &crate::error::ErrorType::HTTPStatus(408) => "timeout",
                Err(e) if e.etype() == &crate::error::ErrorType::HTTPStatus(413) => "too_large",
                _ => "error",
            };
            self.shared
                .telemetry
                .traffic
                .inspection
                .with_label_values(&[mode, result])
                .observe(started.elapsed().as_secs_f64());
        }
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
        allow_fallback_backend: bool,
    ) -> Result<()> {
        let route_label = self.shared.telemetry.label("route", &route.id);
        self.shared
            .telemetry
            .plugin_error_reasons
            .with_label_values(&[route_label, reason])
            .inc();
        match route.settings.script_policy.on_error {
            crate::model::ScriptErrorMode::FailOpen => {
                release_plugin_state(ctx);
                self.record_script_decision(ctx, route, "fail_open");
                Ok(())
            }
            crate::model::ScriptErrorMode::Fallback => {
                release_plugin_state(ctx);
                if allow_fallback_backend
                    && let Some(fb) = route
                        .settings
                        .script_policy
                        .fallback_backend
                        .as_deref()
                        .and_then(|name| route.allowed_backends.get(name))
                {
                    ctx.backend = Some(fb.clone());
                }
                self.record_script_decision(ctx, route, "fallback");
                Ok(())
            }
            crate::model::ScriptErrorMode::FailClosed => {
                self.shared
                    .telemetry
                    .plugin_evaluations
                    .with_label_values(&[route_label, "error"])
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
        let validated: anyhow::Result<script::RequestOutcome> = result.and_then(|outcome| {
            route
                .settings
                .script_policy
                .capabilities
                .validate_request_outcome(&outcome, |name| {
                    route.allowed_backends.contains_key(name)
                })?;
            Ok(outcome)
        });
        match validated {
            Ok(outcome) => {
                self.record_plugin_effects(
                    ctx,
                    route,
                    &outcome.logs,
                    outcome.dropped_logs,
                    &outcome.trace_attrs,
                    &outcome.metrics,
                );
                if let Some((_, reason)) = outcome
                    .trace_attrs
                    .iter()
                    .find(|(k, _)| k == "rgnix.plugin.reason")
                {
                    ctx.staining.script_reason = Some(reason.clone());
                }
                ctx.phase_ctx = outcome.phase_ctx;
                if let Some(path) = outcome.edits.path {
                    ctx.edits.path = Some(path);
                }
                if let Some(query) = outcome.edits.query {
                    ctx.edits.query = Some(query);
                }
                ctx.edits.headers.extend(outcome.edits.headers);
                for name in outcome.mirrors {
                    if let Some(key) = route.allowed_backends.get(&name)
                        && !ctx.script_mirrors.contains(key)
                    {
                        ctx.script_mirrors.push(key.clone());
                    }
                }
                match outcome.decision {
                    script::Decision::Pass => self.record_script_decision(ctx, route, "pass"),
                    script::Decision::Proxy(name) => {
                        let Some(key) = route.allowed_backends.get(&name) else {
                            return Err(error(500, "plugin selected undeclared backend"));
                        };
                        ctx.backend = Some(key.clone());
                        self.record_script_decision(ctx, route, "proxy");
                    }
                    script::Decision::Reply {
                        status,
                        headers,
                        body,
                        reason: _,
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
                self.apply_script_error_mode(
                    ctx,
                    route,
                    reason,
                    error(500, "plugin execution failed"),
                    true,
                )?;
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
                || gw.mirror.is_some();
            if has_experiment_context {
                let active_experiment = !route.settings.experiment.experiments_disabled
                    && !route.settings.experiment.is_expired_now()
                    && !route
                        .rollout
                        .as_ref()
                        .is_some_and(|r| r.is_expired() || r.rolled_back())
                    && route.plugin_config.as_ref().is_none_or(|c| {
                        !c.lookup("enabled")
                            .is_some_and(|v| v.eq_ignore_ascii_case("false"))
                    });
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
                let selected_key = ctx.backend.as_deref().unwrap_or("");
                let is_canary = !ctx.defense_exempt
                    && active_experiment
                    && primary_backend.is_some_and(|base| !base.is_empty() && base != selected_key);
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
                    ctx.staining.warmup = route.settings.experiment.is_warming_up_now();
                    ctx.staining.experiment_id = resolve_experiment_tag(
                        route,
                        "experiment_id",
                        &route.settings.experiment.experiment_id,
                        |r| r.policy.experiment_id.clone(),
                    );
                    ctx.staining.agent_task_id = resolve_experiment_tag(
                        route,
                        "agent_task_id",
                        &route.settings.experiment.agent_task_id,
                        |r| r.policy.agent_task_id.clone(),
                    );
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
        let has_gateway_resp = route.settings.gateway.as_ref().is_some_and(|g| {
            !g.response_headers.set.is_empty()
                || !g.response_headers.add.is_empty()
                || !g.response_headers.remove.is_empty()
        });
        const CACHE_AFFECTING_HEADERS: &[&str] = &[
            "cache-control",
            "set-cookie",
            "vary",
            "expires",
            "x-accel-expires",
            "x-accel-buffering",
            "age",
            "content-type",
        ];
        let has_cache_affecting_add = route.settings.response_headers.iter().any(|h| {
            CACHE_AFFECTING_HEADERS
                .iter()
                .any(|c| h.name.eq_ignore_ascii_case(c))
        });
        let has_affinity = ctx.affinity_cookie.is_some();
        if !has_plugin && !has_gateway_resp && !has_cache_affecting_add && !has_affinity {
            return Ok(None);
        }
        ctx.status = status;
        let (mut preview, _) = http::Response::new(()).into_parts();
        preview.status =
            http::StatusCode::from_u16(status).unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR);
        preview.headers = upstream_headers.clone();
        append_route_response_headers(&mut preview, &route, ctx, self.tls, status)?;
        if has_plugin {
            let edits = self.run_response_plugin(&preview.headers, ctx)?;
            ctx.response_plugin_ran = true;
            apply_header_ops(&mut preview, &edits)?;
            ctx.pending_response_edits = Some(edits);
        }
        if let Some(cookie) = &ctx.affinity_cookie {
            preview.append_header("Set-Cookie", cookie.as_str())?;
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
                if caps.is_header_protected(op.name()) {
                    anyhow::bail!(
                        "capability: modifying protected response header {} forbidden",
                        op.name()
                    );
                }
            }
            Ok(outcome)
        });
        match validated {
            Ok(resp_outcome) => {
                self.record_plugin_effects(
                    ctx,
                    &route,
                    &resp_outcome.logs,
                    resp_outcome.dropped_logs,
                    &resp_outcome.trace_attrs,
                    &resp_outcome.metrics,
                );
                Ok(resp_outcome.edits)
            }
            Err(e) => {
                let reason = classify_plugin_error(&e);
                self.shared.telemetry.plugin_errors.inc();
                log::error!("response plugin {} ({reason}): {e:#}", route.id);
                self.apply_script_error_mode(
                    ctx,
                    &route,
                    reason,
                    error(500, "response plugin failed"),
                    false,
                )?;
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
            append_route_response_headers(response, route, ctx, self.tls, ctx.status)?;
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
        proxy.authorize(&headers, None, &mut ctx).await.unwrap();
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

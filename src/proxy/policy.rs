use super::*;
use crate::headers::HeaderExt;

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
        if let Some(backend) = ctx.backend.take() {
            ctx.backend = Some(
                route
                    .rollout
                    .as_ref()
                    .map_or_else(|| backend.clone(), |r| r.enforce(backend.clone())),
            );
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
                    .map_or_else(|| policy.select(), |r| Some(r.select(&ctx.request)))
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
                        .map_or_else(|| backend.clone(), |r| r.select(&ctx.request)),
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
                    &ctx.claims,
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
            .acquire(&route.id, &local_policy, &ctx.request, &ctx.claims)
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
        if let Some(tenant) = &route.tenant {
            ctx.tenant_request = Some(tenant.acquire(crate::tenancy::Resource::Request).map_err(
                |s| {
                    self.shared
                        .telemetry
                        .namespace_rejected(&tenant.name, "request");
                    error(s, "namespace request quota exhausted")
                },
            )?);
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
            ctx.claims = jwt
                .verify(token)
                .map_err(|_| error(401, "invalid bearer token"))?;
            ctx.request.claims = ctx.claims.clone();
        }
        if let Some(auth) = &route.settings.security.external {
            let _auth_budget = route
                .tenant
                .as_ref()
                .map(|t| t.acquire(crate::tenancy::Resource::Auth))
                .transpose()
                .map_err(|s| {
                    self.shared
                        .telemetry
                        .namespace_rejected(&route.tenant.as_ref().unwrap().name, "auth");
                    error(s, "namespace authentication quota exhausted")
                })?;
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
        ctx.tenant_plugin = route
            .tenant
            .as_ref()
            .map(|t| t.acquire(crate::tenancy::Resource::Plugin))
            .transpose()
            .map_err(|s| {
                self.shared
                    .telemetry
                    .namespace_rejected(&route.tenant.as_ref().unwrap().name, "plugin");
                error(s, "namespace plugin quota exhausted")
            })?;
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
        if dropped_logs > 0 {
            self.shared
                .telemetry
                .plugin_logs_dropped
                .inc_by(dropped_logs);
        }
        let ns = route.tenant.as_ref().map_or("default", |t| t.name.as_str());
        for (level, msg) in logs {
            if !self.shared.telemetry.allow_plugin_log(ns) {
                self.shared.telemetry.plugin_logs_dropped.inc();
                continue;
            }
            match *level {
                0 => log::error!(target: "rgnix::plugin", "[{}] {msg}", route.id),
                1 => log::warn!(target: "rgnix::plugin", "[{}] {msg}", route.id),
                2 => log::info!(target: "rgnix::plugin", "[{}] {msg}", route.id),
                _ => log::debug!(target: "rgnix::plugin", "[{}] {msg}", route.id),
            }
        }
        if let Some(trace) = ctx.trace.as_mut() {
            for (k, v) in trace_attrs {
                trace.push_custom_attribute(k, v);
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
                let label = self.shared.telemetry.label("plugin_metric", &scoped);
                self.shared
                    .telemetry
                    .plugin_metrics
                    .with_label_values(&[label])
                    .inc_by(*delta);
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
        // P23: Dispatch fast-plan-eligible RGL scripts natively on `serve_full` too
        // (~100 ns vs ~100 us Wasmtime instantiate), and pool stateless V1 scripts.
        if plugin.abi == script::PluginAbi::V1
            && !plugin.has_response_hook
            && route.plugin_config.is_none()
            && let Some(fast_plan) = plugin.fast_request.as_deref()
        {
            let outcome = {
                let _timer = self.shared.telemetry.plugin_duration.start_timer();
                fast_plan.eval_request_data(&ctx.request)
            };
            ctx.plugin_permit.take();
            ctx.tenant_plugin.take();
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
            ctx.plugin_permit.take();
            ctx.tenant_plugin.take();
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
                ctx.plugin_permit.take();
                ctx.tenant_plugin.take();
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

    fn finish_request_plugin(
        &self,
        ctx: &mut Context,
        route: &Route,
        result: anyhow::Result<script::RequestOutcome>,
    ) -> Result<Option<PluginReply>> {
        match result {
            Ok(outcome) => {
                self.record_plugin_effects(
                    ctx,
                    route,
                    &outcome.logs,
                    outcome.dropped_logs,
                    &outcome.trace_attrs,
                    &outcome.metrics,
                );
                ctx.phase_ctx = outcome.phase_ctx;
                if let Some(path) = outcome.edits.path {
                    ctx.edits.path = Some(path);
                }
                if let Some(query) = outcome.edits.query {
                    ctx.edits.query = Some(query);
                }
                ctx.edits.headers.extend(outcome.edits.headers);
                match outcome.decision {
                    script::Decision::Pass => {}
                    script::Decision::Proxy(name) => {
                        let Some(key) = route.allowed_backends.get(&name) else {
                            self.shared.telemetry.plugin_errors.inc();
                            return Err(error(500, "plugin selected an undeclared backend"));
                        };
                        ctx.backend = Some(key.clone());
                    }
                    script::Decision::Reply {
                        status,
                        headers,
                        body,
                        reason: _,
                    } => {
                        return Ok(Some(PluginReply {
                            status,
                            headers,
                            body,
                        }));
                    }
                }
            }
            Err(e) => {
                self.shared.telemetry.plugin_errors.inc();
                log::error!("plugin {}: {e:#}", route.id);
                return Err(error(500, "plugin execution failed"));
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
            crate::backend::Balance::Hash(key) => key.value(&ctx.request, &ctx.claims),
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
        ctx.upstream_label = ctx
            .backend
            .as_ref()
            .map(|b| self.shared.telemetry.label("backend", b).to_owned());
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
        for op in &ctx.edits.headers {
            match op {
                script::HeaderOp::Set(name, value) => {
                    request.insert_header(name.clone(), value.as_str())?;
                }
                script::HeaderOp::Append(name, value) => {
                    request.append_header(name.clone(), value.as_str())?;
                }
                script::HeaderOp::Remove(name) => {
                    request.remove_header(name);
                }
            }
        }
        if let Some(trace) = &ctx.trace
            && trace.enabled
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
        let has_cache_affecting_add = route.settings.response_headers.iter().any(|h| {
            let name = h.name.as_str();
            name.eq_ignore_ascii_case("cache-control")
                || name.eq_ignore_ascii_case("set-cookie")
                || name.eq_ignore_ascii_case("vary")
                || name.eq_ignore_ascii_case("expires")
                || name.eq_ignore_ascii_case("x-accel-expires")
                || name.eq_ignore_ascii_case("x-accel-buffering")
                || name.eq_ignore_ascii_case("age")
                || name.eq_ignore_ascii_case("content-type")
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
        if let Some(policy) = &route.settings.gateway {
            policy.response_headers.response(&mut preview)?;
        }
        for header in &route.settings.response_headers {
            if header.always || [200, 201, 204, 206, 301, 302, 303, 304, 307, 308].contains(&status)
            {
                let value = expand(&header.value, ctx, self.tls, "");
                if !value.is_empty() {
                    preview.append_header(header.name.clone(), value)?;
                }
            }
        }
        if has_plugin {
            let edits = self.run_response_plugin(&preview.headers, ctx)?;
            ctx.response_plugin_ran = true;
            for op in &edits {
                match op {
                    script::HeaderOp::Set(key, value) => {
                        preview.insert_header(key.clone(), value.as_str())?
                    }
                    script::HeaderOp::Append(key, value) => {
                        preview.append_header(key.clone(), value.as_str())?
                    }
                    script::HeaderOp::Remove(key) => {
                        preview.remove_header(key);
                    }
                }
            }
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
        let resp_outcome = if let Some(mut execution) = ctx.execution.take() {
            self.shared.telemetry.plugin_calls.inc();
            let result = {
                let _timer = self.shared.telemetry.plugin_duration.start_timer();
                execution.response_headers(ctx.status, headers)
            };
            drop(execution);
            ctx.plugin_permit.take();
            ctx.tenant_plugin.take();
            Some(result)
        } else if let Some(route) = ctx.route.clone()
            && let Some(plugin) = &route.script
            && plugin.abi == script::PluginAbi::V2
            && plugin.has_response_hook
        {
            self.acquire_plugin(ctx)?;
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
            ctx.plugin_permit.take();
            ctx.tenant_plugin.take();
            Some(result)
        } else {
            None
        };
        if let Some(result) = resp_outcome {
            let resp_outcome = result.map_err(|e| {
                self.shared.telemetry.plugin_errors.inc();
                log::error!("response plugin: {e:#}");
                error(500, "response plugin failed")
            })?;
            if let Some(route) = ctx.route.clone() {
                self.record_plugin_effects(
                    ctx,
                    &route,
                    &resp_outcome.logs,
                    resp_outcome.dropped_logs,
                    &resp_outcome.trace_attrs,
                    &resp_outcome.metrics,
                );
            }
            Ok(resp_outcome.edits)
        } else {
            Ok(Vec::new())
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
            if let Some(policy) = &route.settings.gateway {
                policy.response_headers.response(response)?;
            }
            for header in &route.settings.response_headers {
                if header.always
                    || [200, 201, 204, 206, 301, 302, 303, 304, 307, 308].contains(&ctx.status)
                {
                    let value = expand(&header.value, ctx, self.tls, "");
                    if !value.is_empty() {
                        response.append_header(header.name.clone(), value)?;
                    }
                }
            }
        }
        let edits = if let Some(pending) = ctx.pending_response_edits.take() {
            pending
        } else if ctx.response_plugin_ran {
            Vec::new()
        } else {
            self.run_response_plugin(&response.headers, ctx)?
        };
        for op in edits {
            match op {
                script::HeaderOp::Set(key, value) => response.insert_header(key, value)?,
                script::HeaderOp::Append(key, value) => response.append_header(key, value)?,
                script::HeaderOp::Remove(key) => {
                    response.remove_header(&key);
                }
            }
        }
        if let Some(cookie) = ctx.affinity_cookie.take() {
            response.append_header("Set-Cookie", cookie)?;
        }
        Ok(())
    }
}

use super::*;
use bytes::{Bytes, BytesMut};

struct MirrorTarget {
    backend: String,
    timeout: std::time::Duration,
    preserve_host: bool,
    new_trace_id: bool,
    is_defense: bool,
    trace: Option<crate::otlp::trace::ClientSpan>,
    staining: StainingContext,
}

pub(crate) struct MirrorRequest {
    route: Arc<Route>,
    snapshot: Arc<RuntimeSnapshot>,
    telemetry: Arc<crate::telemetry::Telemetry>,
    targets: Vec<MirrorTarget>,
    header: RequestHeader,
    body: BytesMut,
    limit: usize,
    strip_headers: Vec<String>,
    allow_headers: Vec<String>,
    replace_headers: Vec<(String, String)>,
    read_only_header: bool,
    _global: tokio::sync::OwnedSemaphorePermit,
    _tenant: Option<crate::tenancy::Permit>,
    _guard_permit: Option<crate::traffic::Permit>,
}

fn generate_pair_id() -> String {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);
    let rnd: u64 = rand::random();
    format!("{now_ms:016x}{rnd:016x}")
}

impl Proxy {
    pub(super) fn prepare_mirror_headers(
        &self,
        header: &mut RequestHeader,
        ctx: &mut Context,
        upgraded: bool,
        empty: bool,
    ) {
        let Some(route) = ctx.route.clone() else {
            return;
        };
        let exp_disabled = route.settings.experiment.experiments_disabled
            || route.settings.experiment.is_expired_now()
            || route
                .rollout
                .as_ref()
                .is_some_and(|r| r.is_expired() || r.rolled_back());
        let guard = route.settings.experiment.mirror_guard.as_ref();
        let guard_allows_exp = guard.is_none_or(|g| {
            g.allows_request(&ctx.request.method, &ctx.request.path, header.uri.path())
        });
        if !guard_allows_exp && ctx.defense_mirror.is_none() {
            self.shared
                .telemetry
                .mirror_results
                .with_label_values(&["skipped"])
                .inc();
            return;
        }
        let allow_self = guard.is_some_and(|g| g.allow_self_mirror);
        let primary_backend = ctx.backend.as_deref();
        let is_self_mirror = |candidate: &str| !allow_self && primary_backend == Some(candidate);
        let mut selected: Vec<(String, usize, std::time::Duration, bool, bool)> = Vec::new();
        let mut seen = std::collections::BTreeSet::new();

        if guard_allows_exp
            && let Some(policy) = route
                .settings
                .gateway
                .as_ref()
                .and_then(|p| p.mirror.as_ref())
            && let Some(backend) = &policy.backend
            && !is_self_mirror(backend)
        {
            use rand::Rng;
            if rand::thread_rng().gen_range(0..policy.denominator) < policy.numerator
                && seen.insert(backend.clone())
            {
                selected.push((
                    backend.clone(),
                    guard.map_or(64 * 1024, |g| g.max_body_bytes),
                    std::time::Duration::from_millis(guard.map_or(500, |g| g.timeout_ms)),
                    true,
                    false,
                ));
            }
        }
        if guard_allows_exp
            && !exp_disabled
            && let Some(rollout) = &route.rollout
        {
            use rand::Rng;
            for policy in rollout.policy.all_mirrors() {
                if selected.len() >= 4 {
                    break;
                }
                if let Some(backend) = rollout.backends.get(&policy.service)
                    && !is_self_mirror(backend)
                    && rand::thread_rng().gen_range(0..100) < policy.percent
                    && seen.insert(backend.clone())
                {
                    let limit = guard.map_or(policy.max_body_bytes, |g| {
                        policy.max_body_bytes.min(g.max_body_bytes)
                    });
                    let timeout_ms =
                        guard.map_or(policy.timeout_ms, |g| policy.timeout_ms.min(g.timeout_ms));
                    selected.push((
                        backend.clone(),
                        limit,
                        std::time::Duration::from_millis(timeout_ms),
                        false,
                        false,
                    ));
                }
            }
        }
        if guard_allows_exp && !exp_disabled && !ctx.script_mirrors.is_empty() {
            let script_cap = route
                .settings
                .script_policy
                .capabilities
                .max_mirrors_per_request
                .min(4);
            let limit = guard.map_or(256 * 1024, |g| g.max_body_bytes);
            let timeout = std::time::Duration::from_millis(guard.map_or(5000, |g| g.timeout_ms));
            let mut added_from_script = 0usize;
            for backend_key in &ctx.script_mirrors {
                if added_from_script >= script_cap || selected.len() >= 4 {
                    break;
                }
                if !is_self_mirror(backend_key) && seen.insert(backend_key.clone()) {
                    added_from_script += 1;
                    selected.push((backend_key.clone(), limit, timeout, false, false));
                }
            }
        }
        let has_exp_mirrors = !selected.is_empty();
        // Forensic mirroring from L1 defense runs independently of experiment kill switches & MirrorGuard method filters (R2-CRIT-2).
        if let Some(backend_key) = ctx.defense_mirror.as_deref()
            && selected.len() < 4
            && !is_self_mirror(backend_key)
            && seen.insert(backend_key.to_owned())
        {
            selected.push((
                backend_key.to_owned(),
                256 * 1024,
                std::time::Duration::from_millis(5000),
                false,
                true,
            ));
        }
        if selected.is_empty() {
            return;
        }

        let effective_limit = selected
            .iter()
            .map(|(_, limit, _, _, _)| *limit)
            .min()
            .unwrap_or(64 * 1024);

        let skip = upgraded
            || header.headers.contains_key("upgrade")
            || header.headers.contains_key("x-rgnix-mirror")
            || ctx.request.headers.get("x-rgnix-mirror").is_some()
            || ctx
                .request
                .headers
                .get("content-type")
                .is_some_and(|v| crate::headers::has_grpc_prefix(v.as_bytes()))
            || header
                .headers
                .get("content-length")
                .and_then(|v| v.to_str().ok()?.parse::<usize>().ok())
                .is_some_and(|n| n > effective_limit);
        if skip {
            self.shared
                .telemetry
                .mirror_results
                .with_label_values(&["skipped"])
                .inc();
            return;
        }

        // Acquire global/tenant semaphores before consuming a MirrorGuard QPS token.
        let global = self.shared.mirrors.clone().try_acquire_owned();
        let tenant = route
            .tenant
            .as_ref()
            .map(|t| t.acquire(crate::tenancy::Resource::Mirror))
            .transpose();
        if global.is_err() || tenant.is_err() {
            if let Some(namespace) = &route.tenant
                && tenant.is_err()
            {
                self.shared
                    .telemetry
                    .namespace_rejected(&namespace.name, "mirror");
            }
            self.shared
                .telemetry
                .mirror_results
                .with_label_values(&["budget_dropped"])
                .inc();
            return;
        }

        let guard_permit = if has_exp_mirrors
            && let Some(guard) = guard
            && (guard.max_qps.is_some() || guard.max_concurrency.is_some())
        {
            let policy = crate::traffic::Policy {
                rate: guard.max_qps.map(|qps| crate::traffic::Rate {
                    per_second: qps,
                    burst: qps,
                    key: crate::traffic::Key::Route,
                }),
                concurrency: guard
                    .max_concurrency
                    .map(|limit| crate::traffic::Concurrency {
                        limit: limit as u32,
                        key: crate::traffic::Key::Route,
                    }),
                external_rate: None,
            };
            match self.shared.traffic.acquire(
                &format!("mirror:{}", route.id),
                &policy,
                &ctx.request,
                &ctx.request.claims,
            ) {
                Ok(permit) => permit,
                Err(_) => {
                    self.shared
                        .telemetry
                        .mirror_results
                        .with_label_values(&["budget_dropped"])
                        .inc();
                    return;
                }
            }
        } else {
            None
        };

        let pair_id = generate_pair_id();
        let force_sample = route.settings.experiment.force_trace_sample
            || route
                .rollout
                .as_ref()
                .is_some_and(|r| r.policy.force_trace_sample);
        let new_trace_id = guard.is_some_and(|g| g.new_trace_id);

        ctx.staining.pair_id = Some(pair_id.clone());
        if route.settings.gateway.is_some() {
            let _ = super::policy::apply_staining_headers(&mut header.headers, &ctx.staining);
        } else if let Ok(hv) = http::HeaderValue::from_str(&pair_id) {
            header
                .headers
                .insert(http::header::HeaderName::from_static("x-rgnix-pair-id"), hv);
        }
        if force_sample {
            let trace = ctx
                .trace
                .get_or_insert_with(|| Box::new(crate::otlp::trace::Trace::new_forced_sample()));
            if trace.upstream.is_none() {
                trace.upstream = Some(trace.client(
                    &ctx.request.method,
                    ctx.backend.as_deref().unwrap_or("-"),
                    "proxy",
                ));
            }
            trace.force_sample();
            if trace.should_inject()
                && let Some(span) = &trace.upstream
            {
                header.headers.remove("tracestate");
                span.inject(&mut header.headers);
            }
        }

        let warmup = ctx.staining.warmup || route.settings.experiment.is_warming_up_now();
        let snapshot = ctx.snapshot.as_ref().unwrap().clone();
        let targets: Vec<MirrorTarget> = selected
            .into_iter()
            .map(
                |(backend_key, _limit, timeout, preserve_host, is_defense)| {
                    let backend = snapshot.backends.get(&backend_key);
                    let traffic_type = if is_defense {
                        "forensic_mirror"
                    } else {
                        "shadow"
                    };
                    let staining = StainingContext {
                        traffic_type,
                        variant: backend
                            .and_then(|b| b.tags.variant.clone())
                            .or_else(|| backend.map(|b| b.hostname.clone()))
                            .or_else(|| Some(backend_key.clone())),
                        version: backend.and_then(|b| b.tags.version.clone()),
                        commit: backend.and_then(|b| b.tags.commit.clone()),
                        experiment_id: ctx.staining.experiment_id.clone(),
                        agent_task_id: ctx.staining.agent_task_id.clone(),
                        pair_id: Some(pair_id.clone()),
                        warmup,
                        script_digest: ctx.staining.script_digest.clone(),
                        script_decision: ctx.staining.script_decision,
                        script_reason: ctx.staining.script_reason.clone(),
                    };
                    let mut extra = vec![
                        ("rgnix.traffic_type", traffic_type),
                        ("rgnix.pair_id", pair_id.as_str()),
                    ];
                    if warmup {
                        extra.push(("rgnix.warmup", "true"));
                    }
                    if let Some(v) = staining.variant.as_deref() {
                        extra.push(("rgnix.variant", v));
                    }
                    if let Some(v) = staining.version.as_deref() {
                        extra.push(("rgnix.service.version", v));
                    }
                    if let Some(v) = staining.experiment_id.as_deref() {
                        extra.push(("rgnix.exp.id", v));
                    }
                    let trace = ctx.trace.as_ref().map(|t| {
                        t.client_with_options(
                            ctx.request.method.as_str(),
                            &backend_key,
                            "mirror",
                            new_trace_id && !is_defense,
                            force_sample,
                            &extra,
                        )
                    });
                    MirrorTarget {
                        backend: backend_key,
                        timeout,
                        preserve_host,
                        new_trace_id: new_trace_id && !is_defense,
                        is_defense,
                        trace,
                        staining,
                    }
                },
            )
            .collect();

        let strip_headers = guard.map(|g| g.strip_headers.clone()).unwrap_or_default();
        let allow_headers = guard.map(|g| g.allow_headers.clone()).unwrap_or_default();
        let replace_headers = guard.map(|g| g.replace_headers.clone()).unwrap_or_default();
        let read_only_header = guard.is_some();
        ctx.mirror = Some(Box::new(MirrorRequest {
            route,
            snapshot,
            telemetry: self.shared.telemetry.clone(),
            targets,
            header: header.clone(),
            body: BytesMut::new(),
            limit: effective_limit,
            strip_headers,
            allow_headers,
            replace_headers,
            read_only_header,
            _global: global.unwrap(),
            _tenant: tenant.unwrap(),
            _guard_permit: guard_permit,
        }));
        if empty {
            self.send_mirror(ctx);
        }
    }
    fn send_mirror(&self, ctx: &mut Context) {
        if let Some(mirror) = ctx.mirror.take() {
            mirror.send();
        }
    }
}

pub(super) fn feed(mirror: &mut Option<Box<MirrorRequest>>, body: Option<&Bytes>, end: bool) {
    let Some(active) = mirror else {
        return;
    };
    if let Some(bytes) = body {
        if active.body.len() + bytes.len() > active.limit {
            active
                .telemetry
                .mirror_results
                .with_label_values(&["skipped"])
                .inc();
            *mirror = None;
            return;
        }
        active.body.extend_from_slice(bytes);
    }
    if end && let Some(mirror) = mirror.take() {
        mirror.send();
    }
}

impl MirrorRequest {
    fn send(self: Box<Self>) {
        let MirrorRequest {
            route,
            snapshot,
            telemetry,
            targets,
            header,
            body,
            strip_headers,
            allow_headers,
            replace_headers,
            read_only_header,
            _global,
            _tenant,
            _guard_permit,
            ..
        } = *self;
        let shared_body = body.freeze();
        let header = Arc::new(header);
        let strip_headers = Arc::new(strip_headers);
        let allow_headers = Arc::new(allow_headers);
        let replace_headers = Arc::new(replace_headers);
        tokio::spawn(async move {
            let mut handles = Vec::with_capacity(targets.len());
            for target in targets {
                let (route, snapshot, telemetry, header, body, strip, allow, replace) = (
                    route.clone(),
                    snapshot.clone(),
                    telemetry.clone(),
                    header.clone(),
                    shared_body.clone(),
                    strip_headers.clone(),
                    allow_headers.clone(),
                    replace_headers.clone(),
                );
                handles.push(tokio::spawn(async move {
                    send_single_target(
                        route,
                        snapshot,
                        telemetry,
                        target,
                        header,
                        body,
                        strip,
                        allow,
                        replace,
                        read_only_header,
                    )
                    .await;
                }));
            }
            for h in handles {
                let _ = h.await;
            }
            drop((_global, _tenant, _guard_permit));
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_single_target(
    route: Arc<Route>,
    snapshot: Arc<RuntimeSnapshot>,
    telemetry: Arc<crate::telemetry::Telemetry>,
    mut target: MirrorTarget,
    header: Arc<RequestHeader>,
    shared_body: Bytes,
    strip_headers: Arc<Vec<String>>,
    allow_headers: Arc<Vec<String>>,
    replace_headers: Arc<Vec<(String, String)>>,
    read_only_header: bool,
) {
    let result = async {
        let backend = snapshot
            .backends
            .get(&target.backend)
            .ok_or_else(|| anyhow::anyhow!("mirror backend withdrawn"))?;
        let transport = if route.settings.gateway.is_some() {
            &backend.profile
        } else {
            &route.settings.upstream
        };
        let lease = backend
            .select("")
            .ok_or_else(|| anyhow::anyhow!("mirror unavailable"))?;
        let uri = header.uri.path_and_query().map_or("/", |p| p.as_str());
        anyhow::ensure!(
            uri.starts_with('/'),
            "mirror URI must be origin-form starting with '/'"
        );
        let mut headers = header.headers.clone();
        let host_header = match (target.preserve_host, headers.get("host")) {
            (true, Some(host)) => host.clone(),
            _ => http::HeaderValue::from_str(&backend.host_header)?,
        };
        for name in [
            "host",
            "content-length",
            "transfer-encoding",
            "connection",
            "upgrade",
            "expect",
            "trailer",
            "te",
        ] {
            headers.remove(name);
        }
        if target.new_trace_id {
            headers.remove("traceparent");
            headers.remove("tracestate");
        }
        if !target.is_defense {
            if !allow_headers.is_empty() {
                let mut filtered = http::HeaderMap::new();
                for (name, val) in &headers {
                    if allow_headers
                        .iter()
                        .any(|allowed| name.as_str().eq_ignore_ascii_case(allowed))
                    {
                        filtered.append(name.clone(), val.clone());
                    }
                }
                headers = filtered;
            }
            // Always enforce explicit strip_headers even when allow_headers is set so security
            // deny-list rules can never be silently shadowed.
            for name in strip_headers.iter() {
                headers.remove(name.as_str());
            }
            for (name, val) in replace_headers.iter() {
                if let (Ok(hn), Ok(hv)) = (
                    http::header::HeaderName::from_bytes(name.as_bytes()),
                    http::HeaderValue::from_str(val),
                ) {
                    headers.insert(hn, hv);
                }
            }
        }
        let _ = super::policy::apply_staining_headers(&mut headers, &target.staining);
        if read_only_header && !target.is_defense {
            headers.insert(
                http::header::HeaderName::from_static("x-rgnix-mirror-readonly"),
                http::HeaderValue::from_static("true"),
            );
        }
        if target.is_defense {
            headers.insert(
                http::header::HeaderName::from_static("x-rgnix-defense-mirror"),
                http::HeaderValue::from_static("true"),
            );
        }
        if let Some(span) = &target.trace {
            span.inject(&mut headers);
        }
        headers.insert(
            http::header::HeaderName::from_static("x-rgnix-mirror"),
            http::HeaderValue::from_static("true"),
        );
        if !backend.tls && transport.protocol == crate::upstream::Protocol::Http2 {
            // Preserve the logical `:authority` over h2c while still dialing `lease.address`.
            let authority: http::uri::Authority = host_header
                .to_str()
                .map_err(|_| anyhow::anyhow!("invalid h2c mirror Host header"))?
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid h2c mirror authority"))?;
            let endpoint_uri: http::Uri = format!("http://{}{uri}", lease.address).parse()?;
            let mut req = http::Request::builder()
                .method(header.method.clone())
                .uri(endpoint_uri)
                .body(http_body_util::Full::new(shared_body))?;
            *req.headers_mut() = headers;
            req.extensions_mut()
                .insert(hyper_util::client::legacy::RequestAuthority(authority));
            let client = backend.h2c_mirror_client(transport, target.timeout)?;
            let response = tokio::time::timeout(target.timeout, client.request(req)).await??;
            if let Some(span) = &mut target.trace {
                span.status = Some(response.status().as_u16());
            }
            drop(response);
            return anyhow::Ok(());
        }
        let (url, sni) = if backend.tls {
            let name = transport
                .server_name
                .as_deref()
                .unwrap_or(&backend.hostname);
            let host = match name.parse::<std::net::IpAddr>() {
                Ok(ip) => {
                    anyhow::ensure!(
                        ip == lease.address.ip(),
                        "mirror TLS server_name IP mismatches target endpoint"
                    );
                    match ip {
                        std::net::IpAddr::V6(v6) => format!("[{v6}]"),
                        std::net::IpAddr::V4(v4) => v4.to_string(),
                    }
                }
                Err(_) => {
                    crate::upstream::validate_server_name(name)?;
                    name.to_owned()
                }
            };
            let formatted = format!("https://{host}:{}{uri}", lease.address.port());
            let parsed = url::Url::parse(&formatted)?;
            anyhow::ensure!(
                parsed.username().is_empty() && parsed.password().is_none(),
                "mirror URL must not contain userinfo"
            );
            (formatted, Some(name))
        } else {
            (format!("http://{}{uri}", lease.address), None)
        };
        let client = backend.mirror_client(transport, sni, lease.address)?;
        let mut req = client
            .request(header.method.clone(), url)
            .timeout(target.timeout)
            .headers(headers);
        if transport.protocol != crate::upstream::Protocol::Http2 {
            req = req.header("Host", host_header);
        }
        if !shared_body.is_empty() {
            req = req.body(shared_body);
        }
        let response = req.send().await?;
        if let Some(span) = &mut target.trace {
            span.status = Some(response.status().as_u16());
        }
        drop(response);
        anyhow::Ok(())
    }
    .await;
    if let (Some(span), Some(exporter)) = (&target.trace, &telemetry.traces) {
        span.export(exporter, result.is_err().then_some("mirror_request"), None);
    }
    telemetry
        .mirror_results
        .with_label_values(&[if result.is_ok() { "sent" } else { "error" }])
        .inc();
}

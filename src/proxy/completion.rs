use super::*;
use std::time::SystemTime;

pub(super) struct Completion<'a> {
    pub version: http::Version,
    pub status: u16,
    pub request_bytes: usize,
    pub response_bytes: usize,
    pub error: Option<&'a crate::error::Error>,
}

pub(super) struct UpstreamCompletion<'a> {
    pub failed: bool,
    pub lease: &'a crate::backend::Lease,
    pub label: &'a str,
    pub duration_metric: Option<&'a crate::telemetry::sharded::Histogram>,
    pub started: Instant,
}

impl Proxy {
    #[inline]
    pub(super) fn record_completion_at(
        &self,
        worker: usize,
        started: Instant,
        upstream: Option<UpstreamCompletion<'_>>,
        completion: &Completion<'_>,
    ) -> std::time::Duration {
        Self::record_completion_shared(&self.shared, worker, started, upstream, completion)
    }

    #[inline]
    pub(super) fn record_completion_shared(
        shared: &crate::runtime::Shared,
        worker: usize,
        started: Instant,
        upstream: Option<UpstreamCompletion<'_>>,
        completion: &Completion<'_>,
    ) -> std::time::Duration {
        let finished = Instant::now();
        let duration = finished.saturating_duration_since(started);
        let status = completion.status;
        let request_bytes = completion.request_bytes;
        let response_bytes = completion.response_bytes;
        let e = completion.error;
        let traffic = &shared.telemetry.traffic;
        if request_bytes > 0 {
            traffic
                .request_bytes
                .inc_by_at(worker, request_bytes as u64);
        }
        if response_bytes > 0 {
            traffic
                .response_bytes
                .inc_by_at(worker, response_bytes as u64);
        }
        if let Some(error) = e {
            traffic.failure(error);
        }
        if let Some(upstream) = &upstream {
            let upstream_duration = if upstream.started == started {
                duration
            } else {
                finished.saturating_duration_since(upstream.started)
            };
            match upstream.duration_metric {
                Some(metric) => metric.observe_duration_at(worker, upstream_duration),
                None => traffic
                    .upstream_duration
                    .observe_with_label_values(&[upstream.label], upstream_duration.as_secs_f64()),
            }
        }
        if let Some(upstream) = &upstream
            && (upstream.failed
                || e.is_none()
                || e.is_some_and(|error| error.esource() == &crate::error::ErrorSource::Upstream))
            && upstream.lease.record_result(
                e.is_some() || upstream.failed,
                shared.upstream_max_fails,
                shared.upstream_fail_timeout,
            )
        {
            shared.telemetry.upstream_ejections.inc();
            log::warn!(
                "temporarily excluding upstream {} after repeated transport failures",
                upstream.lease.address
            );
        }
        shared.telemetry.request_completed_at(worker, status);
        shared
            .telemetry
            .duration
            .observe_duration_at(worker, duration);
        duration
    }

    pub(super) fn complete(&self, ctx: &mut Context, completion: Completion<'_>) {
        let Completion {
            version,
            status,
            request_bytes,
            response_bytes,
            error: e,
        } = completion;
        let cache_error = ctx.cache_error.take();
        let e = e.or(cache_error.as_deref());
        let worker = crate::telemetry::sharded::worker_slot();
        let backend_metrics = ctx
            .backend
            .as_deref()
            .zip(ctx.route.as_ref())
            .zip(ctx.snapshot.as_ref())
            .and_then(|((backend_name, route), snap)| {
                snap.hyper.as_ref()?.backend_metrics(
                    self.listener,
                    route,
                    backend_name,
                    &self.shared.telemetry,
                )
            });
        let duration = self.record_completion_at(
            worker,
            ctx.started,
            (!ctx.defense_exempt)
                .then(|| {
                    ctx.upstream_lease.as_ref().and_then(|lease| {
                        let backend_name = ctx.backend.as_deref()?;
                        let duration_metric = backend_metrics.map(|m| &m.duration);
                        let label = if duration_metric.is_some() {
                            backend_name
                        } else {
                            self.shared.telemetry.label("backend", backend_name)
                        };
                        Some(UpstreamCompletion {
                            failed: ctx.upstream_attempt_failed,
                            lease,
                            label,
                            duration_metric,
                            started: ctx.upstream_attempt_started.or(ctx.upstream_started)?,
                        })
                    })
                })
                .flatten(),
            &Completion {
                version,
                status,
                request_bytes,
                response_bytes,
                error: e,
            },
        );
        let route_id = ctx.route.as_ref().map_or("_unmatched", |r| r.id.as_str());
        let upstream_failed =
            e.is_some_and(|e| e.esource() == &crate::error::ErrorSource::Upstream);
        let backend_failed = upstream_failed
            || e.is_some_and(|e| {
                e.esource() == &crate::error::ErrorSource::Internal
                    && match e.etype() {
                        crate::error::ErrorType::HTTPStatus(502 | 503) => true,
                        crate::error::ErrorType::HTTPStatus(504) => ctx.upstream_started.is_some(),
                        _ => false,
                    }
            });
        let grpc = ctx
            .request
            .headers
            .get("content-type")
            .is_some_and(|v| crate::headers::has_grpc_prefix(v.as_bytes()));
        let grpc_status = grpc.then(|| {
            ctx.grpc_status.unwrap_or(match status {
                401 => 16,
                403 => 7,
                429 | 502..=504 => 14,
                _ => 2,
            })
        });
        if !ctx.defense_exempt
            && let Some(rollout) = ctx.route.as_ref().and_then(|r| r.rollout.as_ref())
            && ctx.cache_status != Some("HIT")
            && let Some(backend) = &ctx.backend
            && (e.is_none() || backend_failed)
            && rollout.completed_in_window(
                backend,
                backend_failed
                    || ctx.cache_origin_failed
                    || status >= 500
                    || grpc_status.is_some_and(|s| s != 0),
                duration,
                ctx.rollout_stage,
                ctx.rollout_epoch,
            )
        {
            self.shared.telemetry.rollbacks.inc();
            self.shared.compiler.changed.notify_one();
            log::warn!(
                "traffic revision {} rolled back for {}",
                rollout.policy.revision,
                rollout.owner
            );
        }
        let request_failed = backend_failed
            || ctx.cache_origin_failed
            || status >= 500
            || grpc_status.is_some_and(|s| s != 0);
        self.shared.telemetry.route_completed_duration_at(
            worker,
            ctx.route.as_deref(),
            status,
            duration,
            grpc_status,
        );
        if ctx.cache_status != Some("HIT")
            && let Some(backend_name) = ctx.backend.as_deref()
        {
            if let Some(metrics) = backend_metrics {
                metrics.completed_at(worker, request_failed);
            } else {
                let backend_label = self.shared.telemetry.label("backend", backend_name);
                self.shared
                    .telemetry
                    .backend_requests
                    .inc_with_label_values(&[
                        backend_label,
                        if request_failed { "error" } else { "ok" },
                    ]);
            }
        }
        if !ctx.defense_exempt
            && matches!(status, 401 | 403 | 404)
            && let Some(route) = ctx.route.as_ref()
            && let Some(defense) = route.settings.defense.as_ref().filter(|d| d.is_active())
            && defense.policy.mode == crate::defense::DefenseMode::Enforce
            && defense.policy.taint.enabled
            && defense.policy.taint.response_feedback.enabled
        {
            let ip_opt = crate::defense::taint::parse_ip_fast(&ctx.request.remote_addr);
            if !ip_opt.is_some_and(|ip| defense.is_bypass_ip(ip)) {
                let rf = &defense.policy.taint.response_feedback;
                let scope = defense.policy.taint.scope;
                let rh = if scope == crate::defense::taint::TaintScope::Route {
                    crate::defense::taint::route_hash(&route.id)
                } else {
                    0
                };
                let (disc, cookie_only) = if defense.has_composite_taint_key {
                    crate::defense::extract_taint_discriminator(defense, &ctx.request)
                } else {
                    (0, false)
                };
                let now = Instant::now();
                if let Some(trigger) = self.shared.response_feedback.observe_composite(
                    scope,
                    rh,
                    ip_opt,
                    disc,
                    cookie_only,
                    status,
                    std::time::Duration::from_secs(rf.window_secs),
                    rf.not_found_threshold,
                    rf.auth_fail_threshold,
                    now,
                ) {
                    let t = &defense.policy.taint;
                    let upd = self.shared.taint.record_composite(
                        ip_opt,
                        disc,
                        cookie_only,
                        rh,
                        scope,
                        rf.taint_points,
                        crate::defense::taint::TaintLevel::Suspicious,
                        t.trap_score,
                        t.ban_score,
                        defense.taint_ttl,
                        trigger.reason(),
                        now,
                    );
                    let rlbl = self.shared.telemetry.label("route", &route.id);
                    self.shared
                        .telemetry
                        .defense_response_feedback
                        .with_label_values(&[rlbl, trigger.reason()])
                        .inc();
                    let ts = self.shared.taint.stats();
                    self.shared
                        .telemetry
                        .defense_taint_entries
                        .with_label_values(&["gateway"])
                        .set(ts.gateway_entries as i64);
                    self.shared
                        .telemetry
                        .defense_taint_entries
                        .with_label_values(&["route"])
                        .set(ts.route_entries as i64);
                    if upd.should_emit_xdp_ban
                        && t.xdp_ban.enabled
                        && scope == crate::defense::taint::TaintScope::Gateway
                        && let Some(ip) = ip_opt
                        && !defense.is_no_xdp_ban_ip(ip)
                    {
                        let reason = format!("defense:{}", trigger.reason());
                        self.shared
                            .ban_client
                            .ban_ip(ip, defense.xdp_ban_ttl.as_secs(), &reason);
                        self.shared
                            .telemetry
                            .defense_xdp_bans
                            .with_label_values(&[trigger.reason()])
                            .inc();
                    }
                }
            }
        }
        if let Some(variant) = ctx.staining.variant.as_deref() {
            let route_label = self.shared.telemetry.label("route", route_id);
            let variant_label = self.shared.telemetry.label("variant", variant);
            let traffic_type = if ctx.staining.traffic_type.is_empty() {
                "primary"
            } else {
                ctx.staining.traffic_type
            };
            let status_class = match status {
                100..=199 => "1xx",
                200..=299 => "2xx",
                300..=399 => "3xx",
                400..=499 => "4xx",
                500..=599 => "5xx",
                _ => "other",
            };
            self.shared
                .telemetry
                .experiment_requests
                .with_label_values(&[route_label, variant_label, traffic_type, status_class])
                .inc();
        }
        if let Some(trace) = &mut ctx.trace {
            ctx.staining.for_each_otlp_attr(|k, v| {
                trace.set_experiment_attribute(k, v);
            });
        }
        if let (Some(trace), Some(exporter)) = (&ctx.trace, &self.shared.telemetry.traces) {
            trace.export(
                exporter,
                (route_id, ctx.route.as_ref().map(|r| r.matcher.path())),
                &ctx.request.method,
                (status, grpc_status),
                e,
            );
        }
        if let Some(e) = e {
            if e.esource() == &crate::error::ErrorSource::Upstream {
                self.shared.telemetry.upstream_errors.inc();
            }
            log::warn!(
                "request failed route={} backend={} upstream={:?} version={} trace_id={} span_id={}: {e}",
                ctx.route.as_ref().map_or("-", |r| r.id.as_str()),
                ctx.backend.as_deref().unwrap_or("-"),
                ctx.upstream_address,
                ctx.snapshot.as_ref().map_or(0, |s| s.version),
                ctx.trace
                    .as_ref()
                    .map_or_else(|| "-".into(), |t| crate::otlp::trace::hex(&t.trace_id)),
                ctx.trace
                    .as_ref()
                    .map_or_else(|| "-".into(), |t| crate::otlp::trace::hex(&t.span_id))
            );
        }
        let access_log_path: Option<&std::path::Path> = ctx
            .route
            .as_ref()
            .map(|r| r.settings.access_log.as_deref())
            .unwrap_or_else(|| {
                ctx.snapshot
                    .as_ref()
                    .and_then(|s| s.default_access_log.as_deref())
            });
        if let Some(path) = access_log_path {
            if let Some(exporter) = &self.shared.telemetry.otlp {
                let staining_attrs = ctx.staining.otlp_attrs();
                exporter.access(crate::otlp::AccessRecord {
                    trace: ctx.trace.as_deref(),
                    experiment_attrs: &staining_attrs,
                    method: &ctx.request.method,
                    path: ctx.original_uri.split('?').next().unwrap_or("/"),
                    host: &ctx.request.host,
                    client: if ctx
                        .route
                        .as_ref()
                        .is_none_or(|r| r.settings.log_policy.client)
                    {
                        &ctx.request.remote_addr
                    } else {
                        ""
                    },
                    protocol_version: match version {
                        http::Version::HTTP_09 => "0.9",
                        http::Version::HTTP_10 => "1.0",
                        http::Version::HTTP_11 => "1.1",
                        http::Version::HTTP_2 => "2",
                        http::Version::HTTP_3 => "3",
                        _ => "unknown",
                    },
                    tls: self.tls,
                    status,
                    response_bytes,
                    duration,
                    route: ctx.route.as_ref().map_or("-", |r| r.id.as_str()),
                    backend: ctx.backend.as_deref(),
                    upstream: ctx.upstream_address,
                    config_hash: ctx
                        .snapshot
                        .as_ref()
                        .map_or("-", |s| s.content_hash.as_str()),
                    config_version: ctx.snapshot.as_ref().map_or(0, |s| s.version),
                    error_source: e.map(|e| match e.esource() {
                        crate::error::ErrorSource::Upstream => "upstream",
                        crate::error::ErrorSource::Downstream => "downstream",
                        _ => "internal",
                    }),
                });
            }
            let default_policy;
            let policy = match &ctx.route {
                Some(r) => &r.settings.log_policy,
                None => {
                    default_policy = crate::logging::access::Policy::default();
                    &default_policy
                }
            };
            let protocol = match version {
                http::Version::HTTP_09 => "HTTP/0.9",
                http::Version::HTTP_10 => "HTTP/1.0",
                http::Version::HTTP_11 => "HTTP/1.1",
                http::Version::HTTP_2 => "HTTP/2.0",
                http::Version::HTTP_3 => "HTTP/3.0",
                _ => "HTTP/1.1",
            };
            let mut upstream_buf = StackFmt::<64>::new();
            let upstream_str = match ctx.upstream_address {
                Some(addr) => {
                    let _ = std::fmt::Write::write_fmt(&mut upstream_buf, format_args!("{addr}"));
                    upstream_buf.as_str()
                }
                None => "-",
            };
            let trace_id = ctx.trace.as_ref().map_or_else(
                || std::borrow::Cow::Borrowed("-"),
                |t| std::borrow::Cow::Owned(crate::otlp::trace::hex(&t.trace_id)),
            );
            let span_id = ctx.trace.as_ref().map_or_else(
                || std::borrow::Cow::Borrowed("-"),
                |t| std::borrow::Cow::Owned(crate::otlp::trace::hex(&t.span_id)),
            );
            let parent_span_id = ctx
                .trace
                .as_ref()
                .filter(|t| t.enabled && t.parent != [0; 8])
                .map_or_else(
                    || std::borrow::Cow::Borrowed("-"),
                    |t| std::borrow::Cow::Owned(crate::otlp::trace::hex(&t.parent)),
                );
            let upstream_span_id = ctx
                .trace
                .as_ref()
                .filter(|t| t.enabled)
                .and_then(|t| t.upstream.as_ref())
                .map_or_else(
                    || std::borrow::Cow::Borrowed("-"),
                    |s| std::borrow::Cow::Owned(s.id()),
                );
            let trace_sampled = ctx.trace.as_ref().is_some_and(|t| t.sampled);
            let line = with_cached_access_timestamp(|timestamp| {
                if !policy.json {
                    policy.render_combined(
                        timestamp,
                        &ctx.request.remote_addr,
                        &ctx.request.method,
                        &ctx.original_uri,
                        protocol,
                        status,
                        response_bytes,
                        ctx.request.headers.get("referer").unwrap_or("-"),
                        ctx.request.headers.get("user-agent").unwrap_or("-"),
                        route_id,
                        ctx.backend.as_deref().unwrap_or("-"),
                        upstream_str,
                        ctx.snapshot
                            .as_ref()
                            .map_or("-", |s| s.content_hash.as_str()),
                        &trace_id,
                        &span_id,
                        &parent_span_id,
                        &upstream_span_id,
                        trace_sampled,
                    )
                } else {
                    render_access_json(
                        policy,
                        AccessJsonFields {
                            timestamp,
                            client: &ctx.request.remote_addr,
                            method: &ctx.request.method,
                            uri: &ctx.original_uri,
                            protocol,
                            status,
                            bytes: response_bytes,
                            referer: ctx.request.headers.get("referer").unwrap_or("-"),
                            user_agent: ctx.request.headers.get("user-agent").unwrap_or("-"),
                            route: route_id,
                            backend: ctx.backend.as_deref().unwrap_or("-"),
                            upstream: upstream_str,
                            config: ctx
                                .snapshot
                                .as_ref()
                                .map_or("-", |s| s.content_hash.as_str()),
                            trace_id: trace_id.as_ref(),
                            span_id: span_id.as_ref(),
                            parent_span_id: parent_span_id.as_ref(),
                            upstream_span_id: upstream_span_id.as_ref(),
                            trace_sampled,
                            grpc_status,
                            ssl_protocol: ctx.tls_protocol.unwrap_or("-"),
                            ssl_cipher: ctx.tls_cipher.unwrap_or("-"),
                            ssl_curve: ctx.tls_group.unwrap_or("-"),
                            traffic_type: if ctx.staining.traffic_type.is_empty() {
                                "-"
                            } else {
                                ctx.staining.traffic_type
                            },
                            variant: ctx.staining.variant.as_deref().unwrap_or("-"),
                            service_version: ctx.staining.version.as_deref().unwrap_or("-"),
                            exp_id: ctx.staining.experiment_id.as_deref().unwrap_or("-"),
                            pair_id: ctx.staining.pair_id.as_deref().unwrap_or("-"),
                            script_decision: ctx.staining.script_decision.unwrap_or("-"),
                            script_reason: ctx.staining.script_reason.as_deref().unwrap_or("-"),
                        },
                    )
                }
            });
            self.shared.telemetry.access(path.to_path_buf(), line);
        }
    }
}

struct StackFmt<const N: usize> {
    buf: [u8; N],
    len: usize,
}
impl<const N: usize> StackFmt<N> {
    #[inline]
    fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }
    #[inline]
    fn as_str(&self) -> &str {
        // Safety: only valid UTF-8 written via fmt::Write::write_str.
        unsafe { std::str::from_utf8_unchecked(&self.buf[..self.len]) }
    }
}
impl<const N: usize> std::fmt::Write for StackFmt<N> {
    #[inline]
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let bytes = s.as_bytes();
        if self.len + bytes.len() > N {
            return Err(std::fmt::Error);
        }
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }
}

struct AccessJsonFields<'a> {
    timestamp: &'a str,
    client: &'a str,
    method: &'a str,
    uri: &'a str,
    protocol: &'a str,
    status: u16,
    bytes: usize,
    referer: &'a str,
    user_agent: &'a str,
    route: &'a str,
    backend: &'a str,
    upstream: &'a str,
    config: &'a str,
    trace_id: &'a str,
    span_id: &'a str,
    parent_span_id: &'a str,
    upstream_span_id: &'a str,
    trace_sampled: bool,
    grpc_status: Option<u16>,
    ssl_protocol: &'a str,
    ssl_cipher: &'a str,
    ssl_curve: &'a str,
    traffic_type: &'a str,
    variant: &'a str,
    service_version: &'a str,
    exp_id: &'a str,
    pair_id: &'a str,
    script_decision: &'a str,
    script_reason: &'a str,
}

#[inline]
fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    let bytes = s.as_bytes();
    let mut start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if b < 0x20 || b == b'"' || b == b'\\' {
            if start < i {
                out.push_str(&s[start..i]);
            }
            match b {
                b'"' => out.push_str("\\\""),
                b'\\' => out.push_str("\\\\"),
                0x08 => out.push_str("\\b"),
                0x0c => out.push_str("\\f"),
                b'\n' => out.push_str("\\n"),
                b'\r' => out.push_str("\\r"),
                b'\t' => out.push_str("\\t"),
                _ => {
                    const HEX: &[u8; 16] = b"0123456789abcdef";
                    out.push_str("\\u00");
                    out.push(HEX[(b >> 4) as usize] as char);
                    out.push(HEX[(b & 0x0f) as usize] as char);
                }
            }
            start = i + 1;
        }
    }
    if start < bytes.len() {
        out.push_str(&s[start..]);
    }
    out.push('"');
}

/// Streams access log JSON directly into one pre-sized `String`, matching
/// `Policy::render(serde_json::json!({...}))` byte-for-byte without allocating
/// an intermediate `serde_json::Value` DOM.
fn render_access_json(policy: &crate::logging::access::Policy, f: AccessJsonFields<'_>) -> String {
    use std::fmt::Write as _;
    let client = if policy.client { f.client } else { "-" };
    let uri_redacted;
    let uri = if f.uri.contains('?') {
        uri_redacted = policy.uri(f.uri);
        uri_redacted.as_str()
    } else {
        f.uri
    };
    let referer_redacted;
    let referer = if !policy.referer {
        "-"
    } else if f.referer.contains('?') {
        referer_redacted = policy.uri(f.referer);
        referer_redacted.as_str()
    } else {
        f.referer
    };
    let mut out = String::with_capacity(512);
    out.push('{');
    if policy.fields.is_empty() {
        out.push_str("\"backend\":");
        push_json_str(&mut out, f.backend);
        out.push_str(",\"bytes\":");
        let _ = write!(&mut out, "{}", f.bytes);
        out.push_str(",\"client\":");
        push_json_str(&mut out, client);
        out.push_str(",\"config\":");
        push_json_str(&mut out, f.config);
        out.push_str(",\"exp_id\":");
        push_json_str(&mut out, f.exp_id);
        out.push_str(",\"grpc_status\":");
        match f.grpc_status {
            Some(code) => {
                let _ = write!(&mut out, "{code}");
            }
            None => out.push_str("null"),
        }
        out.push_str(",\"method\":");
        push_json_str(&mut out, f.method);
        out.push_str(",\"pair_id\":");
        push_json_str(&mut out, f.pair_id);
        out.push_str(",\"parent_span_id\":");
        push_json_str(&mut out, f.parent_span_id);
        out.push_str(",\"protocol\":");
        push_json_str(&mut out, f.protocol);
        out.push_str(",\"referer\":");
        push_json_str(&mut out, referer);
        out.push_str(",\"route\":");
        push_json_str(&mut out, f.route);
        out.push_str(",\"script_decision\":");
        push_json_str(&mut out, f.script_decision);
        out.push_str(",\"script_reason\":");
        push_json_str(&mut out, f.script_reason);
        out.push_str(",\"service_version\":");
        push_json_str(&mut out, f.service_version);
        out.push_str(",\"span_id\":");
        push_json_str(&mut out, f.span_id);
        out.push_str(",\"ssl_cipher\":");
        push_json_str(&mut out, f.ssl_cipher);
        out.push_str(",\"ssl_curve\":");
        push_json_str(&mut out, f.ssl_curve);
        out.push_str(",\"ssl_protocol\":");
        push_json_str(&mut out, f.ssl_protocol);
        out.push_str(",\"status\":");
        let _ = write!(&mut out, "{}", f.status);
        out.push_str(",\"timestamp\":");
        push_json_str(&mut out, f.timestamp);
        out.push_str(",\"trace_id\":");
        push_json_str(&mut out, f.trace_id);
        out.push_str(",\"trace_sampled\":");
        out.push_str(if f.trace_sampled { "true" } else { "false" });
        out.push_str(",\"traffic_type\":");
        push_json_str(&mut out, f.traffic_type);
        out.push_str(",\"upstream\":");
        push_json_str(&mut out, f.upstream);
        out.push_str(",\"upstream_span_id\":");
        push_json_str(&mut out, f.upstream_span_id);
        out.push_str(",\"uri\":");
        push_json_str(&mut out, uri);
        out.push_str(",\"user_agent\":");
        push_json_str(&mut out, f.user_agent);
        out.push_str(",\"variant\":");
        push_json_str(&mut out, f.variant);
        out.push('}');
        return out;
    }
    fn push_field_str(
        out: &mut String,
        first: &mut bool,
        policy: &crate::logging::access::Policy,
        key: &str,
        val: &str,
    ) {
        if policy.fields.iter().any(|allowed| allowed == key) {
            if !*first {
                out.push(',');
            }
            *first = false;
            out.push('"');
            out.push_str(key);
            out.push_str("\":");
            push_json_str(out, val);
        }
    }
    let mut first = true;
    push_field_str(&mut out, &mut first, policy, "backend", f.backend);
    if policy.fields.iter().any(|allowed| allowed == "bytes") {
        if !first {
            out.push(',');
        }
        first = false;
        let _ = write!(&mut out, "\"bytes\":{}", f.bytes);
    }
    push_field_str(&mut out, &mut first, policy, "client", client);
    push_field_str(&mut out, &mut first, policy, "config", f.config);
    push_field_str(&mut out, &mut first, policy, "exp_id", f.exp_id);
    if policy.fields.iter().any(|allowed| allowed == "grpc_status") {
        if !first {
            out.push(',');
        }
        first = false;
        out.push_str("\"grpc_status\":");
        match f.grpc_status {
            Some(code) => {
                let _ = write!(&mut out, "{code}");
            }
            None => out.push_str("null"),
        }
    }
    push_field_str(&mut out, &mut first, policy, "method", f.method);
    push_field_str(&mut out, &mut first, policy, "pair_id", f.pair_id);
    push_field_str(
        &mut out,
        &mut first,
        policy,
        "parent_span_id",
        f.parent_span_id,
    );
    push_field_str(&mut out, &mut first, policy, "protocol", f.protocol);
    push_field_str(&mut out, &mut first, policy, "referer", referer);
    push_field_str(&mut out, &mut first, policy, "route", f.route);
    push_field_str(
        &mut out,
        &mut first,
        policy,
        "script_decision",
        f.script_decision,
    );
    push_field_str(
        &mut out,
        &mut first,
        policy,
        "script_reason",
        f.script_reason,
    );
    push_field_str(
        &mut out,
        &mut first,
        policy,
        "service_version",
        f.service_version,
    );
    push_field_str(&mut out, &mut first, policy, "span_id", f.span_id);
    push_field_str(&mut out, &mut first, policy, "ssl_cipher", f.ssl_cipher);
    push_field_str(&mut out, &mut first, policy, "ssl_curve", f.ssl_curve);
    push_field_str(&mut out, &mut first, policy, "ssl_protocol", f.ssl_protocol);
    if policy.fields.iter().any(|allowed| allowed == "status") {
        if !first {
            out.push(',');
        }
        first = false;
        let _ = write!(&mut out, "\"status\":{}", f.status);
    }
    push_field_str(&mut out, &mut first, policy, "timestamp", f.timestamp);
    push_field_str(&mut out, &mut first, policy, "trace_id", f.trace_id);
    if policy
        .fields
        .iter()
        .any(|allowed| allowed == "trace_sampled")
    {
        if !first {
            out.push(',');
        }
        first = false;
        out.push_str(if f.trace_sampled {
            "\"trace_sampled\":true"
        } else {
            "\"trace_sampled\":false"
        });
    }
    push_field_str(&mut out, &mut first, policy, "traffic_type", f.traffic_type);
    push_field_str(&mut out, &mut first, policy, "upstream", f.upstream);
    push_field_str(
        &mut out,
        &mut first,
        policy,
        "upstream_span_id",
        f.upstream_span_id,
    );
    push_field_str(&mut out, &mut first, policy, "uri", uri);
    push_field_str(&mut out, &mut first, policy, "user_agent", f.user_agent);
    push_field_str(&mut out, &mut first, policy, "variant", f.variant);
    out.push('}');
    out
}

pub(in crate::proxy) struct PlainAccessInfo {
    pub peer: std::net::IpAddr,
    pub method: http::Method,
    pub uri: Box<str>,
    pub referer: Option<Box<str>>,
    pub user_agent: Option<Box<str>>,
    pub tls_protocol: Option<&'static str>,
    pub tls_cipher: Option<&'static str>,
    pub tls_group: Option<&'static str>,
}

#[allow(clippy::too_many_arguments)]
pub(in crate::proxy) fn log_plain_access(
    telemetry: &crate::telemetry::Telemetry,
    path: &std::path::Path,
    policy: &crate::logging::access::Policy,
    info: &PlainAccessInfo,
    route_id: &str,
    backend: &str,
    upstream: Option<std::net::SocketAddr>,
    config_hash: &str,
    status: u16,
    response_bytes: usize,
) {
    let mut client_buf = StackFmt::<48>::new();
    let client = if policy.client {
        let _ = std::fmt::Write::write_fmt(&mut client_buf, format_args!("{}", info.peer));
        client_buf.as_str()
    } else {
        "-"
    };
    let mut upstream_buf = StackFmt::<64>::new();
    let upstream_str = match upstream {
        Some(addr) => {
            let _ = std::fmt::Write::write_fmt(&mut upstream_buf, format_args!("{addr}"));
            upstream_buf.as_str()
        }
        None => "-",
    };
    let referer = info.referer.as_deref().unwrap_or("-");
    let user_agent = info.user_agent.as_deref().unwrap_or("-");
    let line = with_cached_access_timestamp(|timestamp| {
        if !policy.json {
            policy.render_combined(
                timestamp,
                client,
                info.method.as_str(),
                &info.uri,
                "HTTP/1.1",
                status,
                response_bytes,
                referer,
                user_agent,
                route_id,
                backend,
                upstream_str,
                config_hash,
                "-",
                "-",
                "-",
                "-",
                false,
            )
        } else {
            render_access_json(
                policy,
                AccessJsonFields {
                    timestamp,
                    client,
                    method: info.method.as_str(),
                    uri: &info.uri,
                    protocol: "HTTP/1.1",
                    status,
                    bytes: response_bytes,
                    referer,
                    user_agent,
                    route: route_id,
                    backend,
                    upstream: upstream_str,
                    config: config_hash,
                    trace_id: "-",
                    span_id: "-",
                    parent_span_id: "-",
                    upstream_span_id: "-",
                    trace_sampled: false,
                    grpc_status: None,
                    ssl_protocol: info.tls_protocol.unwrap_or("-"),
                    ssl_cipher: info.tls_cipher.unwrap_or("-"),
                    ssl_curve: info.tls_group.unwrap_or("-"),
                    traffic_type: "-",
                    variant: "-",
                    service_version: "-",
                    exp_id: "-",
                    pair_id: "-",
                    script_decision: "-",
                    script_reason: "-",
                },
            )
        }
    });
    telemetry.access(path.to_path_buf(), line);
}

fn with_cached_access_timestamp<R>(f: impl FnOnce(&str) -> R) -> R {
    use std::cell::RefCell;
    thread_local! {
        static CACHE: RefCell<(u64, String)> = const { RefCell::new((0, String::new())) };
    }
    let secs = SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    CACHE.with(|cache| {
        let mut cell = cache.borrow_mut();
        if cell.0 != secs || cell.1.is_empty() {
            cell.0 = secs;
            cell.1 = chrono::DateTime::<chrono::Utc>::from_timestamp(secs as i64, 0)
                .unwrap_or_default()
                .format("%d/%b/%Y:%H:%M:%S +0000")
                .to_string();
        }
        f(&cell.1)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_access_json_matches_serde_value_render_exactly() {
        let mut policies = vec![
            crate::logging::access::Policy {
                json: true,
                ..Default::default()
            },
            crate::logging::access::Policy {
                json: true,
                client: false,
                referer: false,
                ..Default::default()
            },
            crate::logging::access::Policy {
                json: true,
                fields: vec![
                    "timestamp".into(),
                    "status".into(),
                    "bytes".into(),
                    "uri".into(),
                    "grpc_status".into(),
                    "trace_sampled".into(),
                ],
                ..Default::default()
            },
        ];
        policies.push(crate::logging::access::Policy {
            json: true,
            query: false,
            ..Default::default()
        });
        for policy in &policies {
            for (grpc_status, trace_sampled) in [(None, false), (Some(14), true)] {
                let fields = AccessJsonFields {
                    timestamp: "25/Dec/2026:12:00:00 +0000",
                    client: "192.0.2.10",
                    method: "POST",
                    uri: "/api/v1/items?token=secret123&q=a\"b\\c\n\x07",
                    protocol: "HTTP/1.1",
                    status: 201,
                    bytes: 4096,
                    referer: "https://ref.test/page?api_key=topsecret&x=1",
                    user_agent: "curl/8.0 \"test\" \t\r\n",
                    route: "r-api",
                    backend: "up-1",
                    upstream: "10.0.0.1:8080",
                    config: "abc123",
                    trace_id: "0123456789abcdef0123456789abcdef",
                    span_id: "0123456789abcdef",
                    parent_span_id: "-",
                    upstream_span_id: "fedcba9876543210",
                    trace_sampled,
                    grpc_status,
                    ssl_protocol: "TLSv1.3",
                    ssl_cipher: "TLS_AES_256_GCM_SHA384",
                    ssl_curve: "X25519",
                    traffic_type: "canary",
                    variant: "v2",
                    service_version: "2.1.0",
                    exp_id: "exp-42",
                    pair_id: "pair-99",
                    script_decision: "pass",
                    script_reason: "ok",
                };
                let direct = render_access_json(policy, fields);
                let reference = policy.render(serde_json::json!({
                    "timestamp": "25/Dec/2026:12:00:00 +0000",
                    "client": "192.0.2.10",
                    "method": "POST",
                    "uri": "/api/v1/items?token=secret123&q=a\"b\\c\n\x07",
                    "protocol": "HTTP/1.1",
                    "status": 201,
                    "bytes": 4096,
                    "referer": "https://ref.test/page?api_key=topsecret&x=1",
                    "user_agent": "curl/8.0 \"test\" \t\r\n",
                    "route": "r-api",
                    "backend": "up-1",
                    "upstream": "10.0.0.1:8080",
                    "config": "abc123",
                    "trace_id": "0123456789abcdef0123456789abcdef",
                    "span_id": "0123456789abcdef",
                    "parent_span_id": "-",
                    "upstream_span_id": "fedcba9876543210",
                    "trace_sampled": trace_sampled,
                    "grpc_status": grpc_status,
                    "ssl_protocol": "TLSv1.3",
                    "ssl_cipher": "TLS_AES_256_GCM_SHA384",
                    "ssl_curve": "X25519",
                    "traffic_type": "canary",
                    "variant": "v2",
                    "service_version": "2.1.0",
                    "exp_id": "exp-42",
                    "pair_id": "pair-99",
                    "script_decision": "pass",
                    "script_reason": "ok",
                }));
                assert_eq!(direct, reference);
            }
        }
    }

    #[test]
    #[ignore]
    fn bench_access_log_json_direct() {
        let policy = crate::logging::access::Policy {
            json: true,
            ..Default::default()
        };
        let iters = 100_000usize;
        let t0 = Instant::now();
        let mut bytes_direct = 0usize;
        for _ in 0..iters {
            let s = render_access_json(
                &policy,
                AccessJsonFields {
                    timestamp: "25/Dec/2026:12:00:00 +0000",
                    client: "127.0.0.1",
                    method: "GET",
                    uri: "/api/v1/items",
                    protocol: "HTTP/1.1",
                    status: 200,
                    bytes: 1024,
                    referer: "-",
                    user_agent: "wrk/4.2.0",
                    route: "r-api",
                    backend: "up-1",
                    upstream: "127.0.0.1:8081",
                    config: "deadbeef",
                    trace_id: "-",
                    span_id: "-",
                    parent_span_id: "-",
                    upstream_span_id: "-",
                    trace_sampled: false,
                    grpc_status: None,
                    ssl_protocol: "-",
                    ssl_cipher: "-",
                    ssl_curve: "-",
                    traffic_type: "-",
                    variant: "-",
                    service_version: "-",
                    exp_id: "-",
                    pair_id: "-",
                    script_decision: "-",
                    script_reason: "-",
                },
            );
            bytes_direct += s.len();
        }
        let d_direct = t0.elapsed();

        let t1 = Instant::now();
        let mut bytes_dom = 0usize;
        for _ in 0..iters {
            let s = policy.render(serde_json::json!({
                "timestamp": "25/Dec/2026:12:00:00 +0000",
                "client": "127.0.0.1",
                "method": "GET",
                "uri": "/api/v1/items",
                "protocol": "HTTP/1.1",
                "status": 200,
                "bytes": 1024,
                "referer": "-",
                "user_agent": "wrk/4.2.0",
                "route": "r-api",
                "backend": "up-1",
                "upstream": "127.0.0.1:8081",
                "config": "deadbeef",
                "trace_id": "-",
                "span_id": "-",
                "parent_span_id": "-",
                "upstream_span_id": "-",
                "trace_sampled": false,
                "grpc_status": Option::<u16>::None,
                "ssl_protocol": "-",
                "ssl_cipher": "-",
                "ssl_curve": "-",
                "traffic_type": "-",
                "variant": "-",
                "service_version": "-",
                "exp_id": "-",
                "pair_id": "-",
                "script_decision": "-",
                "script_reason": "-",
            }));
            bytes_dom += s.len();
        }
        let d_dom = t1.elapsed();
        assert_eq!(bytes_direct, bytes_dom);
        println!(
            "BENCH access_log_json: direct={:.3} ms ({:.3} us/op) vs serde_dom={:.3} ms ({:.3} us/op) ({:.2}x speedup)",
            d_direct.as_secs_f64() * 1e3,
            d_direct.as_secs_f64() * 1e6 / iters as f64,
            d_dom.as_secs_f64() * 1e3,
            d_dom.as_secs_f64() * 1e6 / iters as f64,
            d_dom.as_secs_f64() / d_direct.as_secs_f64()
        );
    }
}

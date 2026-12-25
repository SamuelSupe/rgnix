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
    pub(super) fn record_completion(
        &self,
        started: Instant,
        upstream: Option<UpstreamCompletion<'_>>,
        completion: &Completion<'_>,
    ) -> std::time::Duration {
        self.record_completion_at(
            crate::telemetry::sharded::worker_slot(),
            started,
            upstream,
            completion,
        )
    }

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
        let duration = self.record_completion(
            ctx.started,
            (!ctx.defense_exempt)
                .then(|| {
                    ctx.upstream_lease.as_ref().and_then(|lease| {
                        Some(UpstreamCompletion {
                            failed: ctx.upstream_attempt_failed,
                            lease,
                            label: ctx.upstream_label.as_deref()?,
                            duration_metric: None,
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
        self.shared.telemetry.completed(
            ctx.route.as_deref(),
            ctx.backend
                .as_deref()
                .filter(|_| ctx.cache_status != Some("HIT")),
            status,
            duration.as_secs_f64(),
            backend_failed
                || ctx.cache_origin_failed
                || status >= 500
                || grpc_status.is_some_and(|s| s != 0),
            grpc_status,
        );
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
            for (k, v) in ctx.staining.otlp_attrs() {
                trace.set_experiment_attribute(&k, &v);
            }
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
        let staining_attrs = ctx.staining.otlp_attrs();
        if let Some(path) = ctx
            .route
            .as_ref()
            .map(|r| r.settings.access_log.clone())
            .unwrap_or_else(|| {
                ctx.snapshot
                    .as_ref()
                    .and_then(|s| s.default_access_log.clone())
            })
        {
            if let Some(exporter) = &self.shared.telemetry.otlp {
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
            let timestamp = cached_access_timestamp();
            let protocol = match version {
                http::Version::HTTP_09 => "HTTP/0.9",
                http::Version::HTTP_10 => "HTTP/1.0",
                http::Version::HTTP_11 => "HTTP/1.1",
                http::Version::HTTP_2 => "HTTP/2.0",
                http::Version::HTTP_3 => "HTTP/3.0",
                _ => "HTTP/1.1",
            };
            let upstream_str = ctx.upstream_address.map_or_else(
                || std::borrow::Cow::Borrowed("-"),
                |a| std::borrow::Cow::Owned(a.to_string()),
            );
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
            let line = if !policy.json {
                policy.render_combined(
                    &timestamp,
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
                    &upstream_str,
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
                policy.render(serde_json::json!({
                    "timestamp": timestamp,
                    "client": ctx.request.remote_addr,
                    "method": ctx.request.method,
                    "uri": ctx.original_uri,
                    "protocol": protocol,
                    "status": status,
                    "bytes": response_bytes,
                    "referer": ctx.request.headers.get("referer").unwrap_or("-"),
                    "user_agent": ctx.request.headers.get("user-agent").unwrap_or("-"),
                    "route": route_id,
                    "backend": ctx.backend.as_deref().unwrap_or("-"),
                    "upstream": upstream_str.as_ref(),
                    "config": ctx.snapshot.as_ref().map_or("-", |s| s.content_hash.as_str()),
                    "trace_id": trace_id.as_ref(),
                    "span_id": span_id.as_ref(),
                    "parent_span_id": parent_span_id.as_ref(),
                    "upstream_span_id": upstream_span_id.as_ref(),
                    "trace_sampled": trace_sampled,
                    "grpc_status": grpc_status,
                    "ssl_protocol": ctx.tls_protocol.unwrap_or("-"),
                    "ssl_cipher": ctx.tls_cipher.unwrap_or("-"),
                    "ssl_curve": ctx.tls_group.unwrap_or("-"),
                    "traffic_type": if ctx.staining.traffic_type.is_empty() { "-" } else { ctx.staining.traffic_type },
                    "variant": ctx.staining.variant.as_deref().unwrap_or("-"),
                    "service_version": ctx.staining.version.as_deref().unwrap_or("-"),
                    "exp_id": ctx.staining.experiment_id.as_deref().unwrap_or("-"),
                    "pair_id": ctx.staining.pair_id.as_deref().unwrap_or("-"),
                    "script_decision": ctx.staining.script_decision.unwrap_or("-"),
                    "script_reason": ctx.staining.script_reason.as_deref().unwrap_or("-"),
                }))
            };
            self.shared.telemetry.access(path, line);
        }
    }
}

fn cached_access_timestamp() -> String {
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
        cell.1.clone()
    })
}

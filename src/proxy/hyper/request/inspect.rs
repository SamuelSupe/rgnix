use crate::proxy::hyper::{
    Listener,
    body::{Payload, RequestBody, RequestGuard},
    responses::{self, reply},
};
use http::header;
use hyper::{Request, Response};
use std::time::{Duration, Instant};

pub(super) enum DefenseStep {
    Continue,
    DivertHoneypot,
    Respond(Box<Response<Payload>>),
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(super) async fn run_defense_no_body(
    listener: &Listener,
    guard: &mut RequestGuard,
    snapshot: &crate::model::RuntimeSnapshot,
    route: &crate::model::Route,
    defense: &crate::defense::CompiledDefense,
) -> crate::error::Result<DefenseStep> {
    run_defense_inner(listener, None, guard, snapshot, route, defense, false, None).await
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(super) async fn run_defense(
    listener: &Listener,
    request: &mut Request<RequestBody>,
    guard: &mut RequestGuard,
    snapshot: &crate::model::RuntimeSnapshot,
    route: &crate::model::Route,
    defense: &crate::defense::CompiledDefense,
    allow_body: bool,
    shared_body: &mut Option<Option<crate::body::BodyView>>,
) -> crate::error::Result<DefenseStep> {
    run_defense_inner(
        listener,
        Some(request),
        guard,
        snapshot,
        route,
        defense,
        allow_body,
        Some(shared_body),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_defense_inner(
    listener: &Listener,
    request: Option<&mut Request<RequestBody>>,
    guard: &mut RequestGuard,
    snapshot: &crate::model::RuntimeSnapshot,
    route: &crate::model::Route,
    defense: &crate::defense::CompiledDefense,
    allow_body: bool,
    shared_body: Option<&mut Option<Option<crate::body::BodyView>>>,
) -> crate::error::Result<DefenseStep> {
    use crate::defense::{
        DefenseAction as DA, DefenseMode as DM, StaleAction, deception::*, taint::TaintLevel,
    };
    if defense.policy.freshness.on_stale == StaleAction::FailClosed {
        let now_unix = crate::defense::gossip::now_unix_secs() as i64;
        let stale_secs = listener
            .shared
            .telemetry
            .controller
            .security_stale_seconds(now_unix);
        if stale_secs >= defense.policy.freshness.max_stale_seconds {
            listener
                .shared
                .telemetry
                .controller
                .stale_policy_rejections
                .inc();
            return Ok(DefenseStep::Respond(Box::new(reply(
                503,
                "security policy freshness contract exceeded (fail-closed)\n".to_owned(),
                None,
            ))));
        }
    }
    if defense.policy.mode == DM::Off {
        return Ok(DefenseStep::Continue);
    }
    let ctx = &mut guard.ctx;
    let defense_policy = defense.inspection_for(&ctx.request);
    if allow_body
        && defense_policy != crate::body::Inspection::Off
        && let (Some(request), Some(shared_body)) = (request, shared_body)
    {
        let needs_body = route
            .settings
            .experiment
            .declarative
            .as_ref()
            .map_or(route.script.is_some(), |decl| decl.needs_body);
        let plugin_policy = if needs_body && !guard.proxy.should_bypass_script(route) {
            route.settings.body_policy.inspection
        } else {
            crate::body::Inspection::Off
        };
        let inspection = crate::defense::merge_body_inspection(plugin_policy, defense_policy);
        let t0 = Instant::now();
        let res = request
            .body_mut()
            .inspect_shared(crate::body::BodyPolicy {
                inspection,
                timeout: route.settings.body_policy.timeout,
            })
            .await
            .map(|read| {
                ctx.request.body = read.view(defense_policy);
                read.view(plugin_policy)
            });
        guard.proxy.observe_inspection(ctx, t0, &res);
        request.headers_mut().remove(header::EXPECT);
        *shared_body = Some(res?);
    }

    let t0 = Instant::now();
    let mut v = crate::defense::evaluate_with_runtime(
        defense,
        &route.id,
        &ctx.request,
        Some(&ctx.original_uri),
        &listener.shared.taint,
        crate::defense::inspect::DefenseEvalRuntime {
            shadow_writes: Some(&listener.shared.shadow_writes),
            kya_nonces: Some(&listener.shared.kya_nonces),
        },
        t0,
    );

    let (tel, rlbl) = (
        &listener.shared.telemetry,
        listener.shared.telemetry.label("route", &route.id),
    );
    let albl = match (v.mode, v.action) {
        (DM::Observe, DA::Block) => "would_block",
        (DM::Observe, DA::Honeypot) => "would_honeypot",
        (DM::Observe, DA::Decoy) => "would_decoy",
        (DM::Observe, DA::Tarpit) => "would_tarpit",
        _ => v.effective_action.as_str(),
    };
    tel.defense_eval_duration
        .observe(t0.elapsed().as_secs_f64());
    tel.defense_evaluations
        .with_label_values(&[rlbl, v.mode.as_str(), albl])
        .inc();
    for h in &v.hits {
        tel.defense_rule_hits
            .with_label_values(&[rlbl, &h.ruleset, h.severity.as_str()])
            .inc();
    }
    if let Some(sc) = v.taint_evicted {
        tel.defense_taint_evictions
            .with_label_values(&[sc.as_str()])
            .inc();
    }
    if v.request_score > 0 || v.decoy_name.is_some() {
        let ts = listener.shared.taint.stats();
        tel.defense_taint_entries
            .with_label_values(&["gateway"])
            .set(ts.gateway_entries as i64);
        tel.defense_taint_entries
            .with_label_values(&["route"])
            .set(ts.route_entries as i64);
    }
    if v.should_emit_xdp_ban
        && let Some(ip) = crate::defense::taint::parse_ip_fast(&ctx.request.remote_addr)
    {
        let rsn = v.xdp_ban_reason.as_deref().unwrap_or("defense:ban");
        listener.shared.ban_client.ban_ip_with_v6_prefix(
            ip,
            defense.xdp_ban_ttl.as_secs(),
            rsn,
            crate::defense::taint::taint_ipv6_prefix(),
        );
        tel.defense_xdp_bans
            .with_label_values(&[rsn.split(':').nth(1).unwrap_or("defense")])
            .inc();
    }
    if v.forensic_triggered {
        let event = crate::defense::forensic::build_forensic_event(
            &route.id,
            &ctx.request,
            &v,
            &defense.policy.forensic,
        );
        listener.shared.forensic_ring.push(event);
        #[cfg(feature = "otlp")]
        if defense.policy.forensic.otlp_enabled {
            if defense
                .forensic_limiter
                .allow(defense.policy.forensic.max_events_per_second)
            {
                if let Some(exp) = &tel.otlp {
                    let rec = crate::defense::forensic::build_forensic_log(
                        &route.id,
                        &ctx.request,
                        &v,
                        &defense.policy.forensic,
                        ctx.trace.as_deref(),
                    );
                    exp.raw_log(rec);
                }
            } else {
                tel.defense_forensic_dropped.inc();
            }
        }
    }
    ctx.request.body = None;

    ctx.request.defense = crate::defense::DefenseContext {
        score: v.effective_score,
        trapped: v.was_trapped || v.taint_level >= TaintLevel::Trapped,
        tags: v.tags,
        action: v.effective_action,
    };
    let mut act = v.effective_action;
    if act == DA::Honeypot
        && !defense
            .honeypot_backend_key
            .as_deref()
            .and_then(|k| snapshot.backends.get(k))
            .is_some_and(|b| b.is_healthy_for_routing())
    {
        let fb = match defense.policy.deception.on_honeypot_unavailable {
            HoneypotFallback::Block => (DA::Block, "block"),
            HoneypotFallback::Decoy => (DA::Decoy, "decoy"),
            HoneypotFallback::Tarpit => (DA::Tarpit, "tarpit"),
        };
        act = fb.0;
        tel.defense_honeypot_fallback
            .with_label_values(&[fb.1])
            .inc();
    }
    let reply_decoy = |d: DecoyReply| {
        responses::reply_structured(crate::proxy::policy::PluginReply {
            status: d.status,
            headers: d.headers,
            body: d.body,
        })
    };
    match act {
        DA::Block => {
            (ctx.defense_exempt, ctx.staining.traffic_type) = (true, "waf_blocked");
            Ok(DefenseStep::Respond(Box::new(reply(
                403,
                "Forbidden".into(),
                None,
            ))))
        }
        DA::Decoy => {
            (ctx.defense_exempt, ctx.staining.traffic_type) = (true, "decoy");
            let delay_ms = v.decoy_delay_ms;
            if delay_ms > 0
                && let Ok(_permit) = listener.shared.deception_delays.try_acquire()
            {
                tokio::time::sleep(Duration::from_millis(u64::from(delay_ms))).await;
            }
            let d = v.take_decoy_reply().unwrap_or_else(|| DecoyReply {
                status: 200,
                headers: vec![],
                body: b"OK\n".to_vec(),
            });
            Ok(DefenseStep::Respond(Box::new(reply_decoy(d))))
        }
        DA::Tarpit => {
            (ctx.defense_exempt, ctx.staining.traffic_type) = (true, "decoy");
            let tp = &defense.policy.deception.tarpit;
            let ip = crate::defense::taint::parse_ip_fast(&ctx.request.remote_addr)
                .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
            let Some(permit) = listener.shared.tarpits.try_acquire(ip, tp.max_per_ip) else {
                tel.defense_tarpit_overflow.inc();
                return Ok(DefenseStep::Respond(Box::new(reply(
                    403,
                    "Forbidden".into(),
                    None,
                ))));
            };
            let delay = tp.initial_delay();
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            let d = v.take_decoy_reply().unwrap_or_else(|| DecoyReply {
                status: 200,
                headers: vec![(
                    "content-type".into(),
                    "application/json; charset=utf-8".into(),
                    false,
                )],
                body: br#"{"status":"processing","retry":true}"#.to_vec(),
            });
            let rem = tp.max_duration_ms.saturating_sub(delay.as_millis() as u64);
            if tp.drip_interval_ms > 0 && rem > 0 && !d.body.is_empty() {
                return Ok(DefenseStep::Respond(Box::new(responses::reply_tarpit(
                    d.status,
                    d.headers,
                    d.body,
                    Duration::from_millis(tp.drip_interval_ms),
                    Duration::from_millis(rem),
                    permit,
                ))));
            }
            drop(permit);
            Ok(DefenseStep::Respond(Box::new(reply_decoy(d))))
        }
        DA::Honeypot => {
            // Never open raw TCP CONNECT or WebSocket tunnels to a honeypot backend (R2-CRIT-1).
            if !allow_body {
                (ctx.defense_exempt, ctx.staining.traffic_type) = (true, "waf_blocked");
                return Ok(DefenseStep::Respond(Box::new(reply(
                    403,
                    "Forbidden".into(),
                    None,
                ))));
            }
            if let Some(hp) = &defense.honeypot_backend_key {
                (ctx.defense_exempt, ctx.staining.traffic_type, ctx.backend) =
                    (true, "honeypot", Some(hp.clone()));
                ctx.defense_headers = vec![
                    ("x-rgnix-defense-action".into(), "honeypot".into()),
                    (
                        "x-rgnix-defense-score".into(),
                        v.effective_score.to_string(),
                    ),
                    ("x-rgnix-defense-tags".into(), v.tags_csv()),
                    (
                        "x-rgnix-defense-trapped".into(),
                        if v.was_trapped { "true" } else { "false" }.into(),
                    ),
                ];
                return Ok(DefenseStep::DivertHoneypot);
            }
            Ok(DefenseStep::Continue)
        }
        DA::ForensicMirror | DA::Observe => {
            ctx.defense_mirror = defense.forensic_mirror_key.clone();
            Ok(DefenseStep::Continue)
        }
        DA::Allow => Ok(DefenseStep::Continue),
    }
}

pub(super) async fn inspect_request_body(
    request: &mut Request<RequestBody>,
    guard: &RequestGuard,
    settings: &crate::model::Settings,
    shared: &mut Option<Option<crate::body::BodyView>>,
) -> crate::error::Result<Option<crate::body::BodyView>> {
    if let Some(pre) = shared.take() {
        return Ok(pre);
    }
    let started = Instant::now();
    let res = request.body_mut().inspect(settings.body_policy).await;
    guard.proxy.observe_inspection(&guard.ctx, started, &res);
    if settings.body_policy.inspection != crate::body::Inspection::Off {
        request.headers_mut().remove(header::EXPECT);
    }
    res
}

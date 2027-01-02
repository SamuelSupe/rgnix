use super::*;
use crate::traffic::Limiter;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthFixture {
    pub status: u16,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitFixture {
    pub code: String,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Simulation {
    pub listener: Option<SocketAddr>,
    #[serde(default = "default_method")]
    pub method: String,
    #[serde(default)]
    pub host: String,
    pub path: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default = "default_client")]
    pub client: String,
    #[serde(default)]
    pub body: String,
    pub client_certificate: Option<String>,
    pub external_auth: Option<AuthFixture>,
    pub external_rate_limit: Option<RateLimitFixture>,
    #[serde(default = "one")]
    pub repeat: usize,
    #[serde(default)]
    pub hold_permits: bool,
}
impl Simulation {
    pub(crate) fn routing_request(&self) -> Result<RequestData> {
        let (path, query) = self.path.split_once('?').unwrap_or((&self.path, ""));
        http::Method::from_bytes(self.method.as_bytes())?;
        let mut headers = BTreeMap::new();
        for (name, value) in &self.headers {
            let name = http::header::HeaderName::from_bytes(name.as_bytes())?;
            http::HeaderValue::from_str(value)?;
            headers.insert(name.as_str().into(), value.clone());
        }
        if !headers.contains_key("host") && !self.host.is_empty() {
            http::HeaderValue::from_str(&self.host)?;
            headers.insert("host".into(), self.host.clone());
        }
        Ok(RequestData {
            method: self.method.clone(),
            host: self.host.clone(),
            path: crate::proxy::normalized_path(path)?,
            query: query.into(),
            headers: headers.into(),
            remote_addr: self.client.clone(),
            ..Default::default()
        })
    }
}
fn default_method() -> String {
    "GET".into()
}
fn default_client() -> String {
    "127.0.0.1".into()
}
fn one() -> usize {
    1
}
pub async fn simulate(
    snapshot: &RuntimeSnapshot,
    input: Simulation,
    live_auth: bool,
) -> Result<Value> {
    ensure!(
        input.path.len() <= crate::proxy::max_uri_bytes()
            && input.body.len() <= crate::body::max_inspect_bytes()
            && (1..=1000).contains(&input.repeat),
        "simulation input exceeds URI/body/repeat limits"
    );
    let listener = input
        .listener
        .or_else(|| snapshot.listeners.first().map(|l| l.address))
        .ok_or_else(|| anyhow::anyhow!("missing listener"))?;
    let mut request = input.routing_request()?;
    let path = request.path.clone();
    let peer = input.client.parse()?;
    let mut rewrite_edits = crate::script::Edits::default();
    let route = match snapshot.resolve_with_rewrites(listener, &mut request, &mut rewrite_edits)? {
        crate::model::ResolvedRoute::NotFound => {
            return Ok(json!({"status":404,"matched":false}));
        }
        crate::model::ResolvedRoute::Redirect {
            status, location, ..
        } => {
            return Ok(json!({
                "matched": true,
                "status": status,
                "outbound": {"kind": "redirect", "location": location}
            }));
        }
        crate::model::ResolvedRoute::Matched(route) => route,
    };
    let headers = request.headers.http_headers();
    let client = route.settings.identity.resolve(peer, &headers, None);
    request.remote_addr = client.to_string();
    let certificate = input
        .client_certificate
        .as_ref()
        .map(|pem| -> Result<crate::security::mtls::Peer> {
            let mut certs = openssl::x509::X509::stack_from_pem(pem.as_bytes())?;
            ensure!(!certs.is_empty(), "empty client certificate");
            let leaf = certs.remove(0);
            let mut chain = openssl::stack::Stack::new()?;
            for cert in certs {
                chain.push(cert)?;
            }
            Ok(crate::security::mtls::Peer::new(leaf, chain))
        })
        .transpose()?;
    let limiter = Arc::new(Limiter::default());
    let taint_table = crate::defense::taint::TaintTable::new(128);
    let mut permits = Vec::new();
    let mut results = Vec::new();
    let auth_client = if live_auth && route.settings.security.external.is_some() {
        Some(
            crate::upstream::Transport::default()
                .client_builder()?
                .build()?,
        )
    } else {
        None
    };
    let tls = snapshot
        .listeners
        .iter()
        .any(|l| l.address == listener && l.tls);
    let scheme = route
        .settings
        .identity
        .scheme(peer, &headers, tls)
        .to_owned();
    for sample in 0..input.repeat {
        let mut run = request.clone();
        if scheme != "https"
            && route.settings.identity.allows(client)
            && let Some(port) = route.settings.https_redirect_port
        {
            match crate::proxy::https_redirect_checked(&input.host, &input.path, port) {
                Some(location) => {
                    results.push(json!({"admitted":true,"status":308,"outbound":{"kind":"redirect","location":location}}));
                }
                None => {
                    results.push(json!({"admitted":false,"status":400}));
                }
            }
            continue;
        }
        let mut held = Vec::new();
        let admitted: std::result::Result<(), (u16, Option<&'static str>)> = async {
            if !route.settings.identity.allows(client)
                || !route.settings.security.mtls.authorize(certificate.as_ref())
            {
                return Err((403, None));
            }
            if route.settings.max_body > 0 && input.body.len() as u64 > route.settings.max_body {
                return Err((413, None));
            }
            if let Some(quota) = route.tenant.as_ref().map(|t| t.quota.load_full()) {
                if input.hold_permits
                    && results
                        .iter()
                        .filter(|v: &&Value| v["admitted"] == true)
                        .count()
                        >= quota.max_inflight
                {
                    return Err((503, None));
                }
                limiter
                    .acquire(
                        "_namespace",
                        &crate::traffic::Policy {
                            rate: Some(crate::traffic::Rate {
                                per_second: quota.requests_per_second,
                                burst: quota.burst,
                                key: crate::traffic::Key::Route,
                                scope: crate::traffic::RateScope::Local,
                            }),
                            concurrency: None,
                            external_rate: None,
                        },
                        &run,
                        &run.claims,
                    )
                    .map_err(|s| (s, None))?;
            }
            held.extend(
                limiter
                    .acquire(
                        &route.id,
                        &route.settings.traffic.phase(true),
                        &run,
                        &run.claims,
                    )
                    .map_err(|s| (s, None))?,
            );
            if let Some(jwt) = &route.settings.security.jwt {
                let token = run
                    .headers
                    .get("authorization")
                    .and_then(|s| s.strip_prefix("Bearer "))
                    .ok_or((401, None))?;
                run.claims = jwt.verify_arc(token).map_err(|_| (401, None))?.into();
            }
            if let Some(auth) = &route.settings.security.external {
                for name in &auth.response_headers {
                    run.headers.remove(name);
                }
                let identity = if let Some(client) = &auth_client {
                    auth.authorize(client, &run, &input.path, None, None)
                        .await
                        .map_err(|s| (s, None))?
                } else if let Some(fixture) = &input.external_auth {
                    match fixture.status {
                        200..=299 => {}
                        401 | 403 => return Err((fixture.status, None)),
                        _ => return Err((503, None)),
                    }
                    fixture
                        .headers
                        .iter()
                        .filter(|(k, _)| auth.response_headers.contains(&k.to_ascii_lowercase()))
                        .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
                        .collect()
                } else {
                    return Err((
                        424,
                        Some("external_auth fixture required; use CLI --live-auth for a real auth call"),
                    ));
                };
                run.headers.extend(identity);
            }
            if let Some(ext) = &route.settings.traffic.external_rate {
                if let Some(fixture) = &input.external_rate_limit {
                    match fixture.code.as_str() {
                        "ok" => {}
                        "over_limit" => return Err((429, None)),
                        "error" => match ext.failure {
                            crate::traffic::FailureMode::Closed => return Err((503, None)),
                            crate::traffic::FailureMode::Open
                            | crate::traffic::FailureMode::Local => {}
                        },
                        _ => return Err((400, None)),
                    }
                } else {
                    return Err((424, Some("external_rate_limit fixture required")));
                }
            }
            held.extend(
                limiter
                    .acquire(
                        &route.id,
                        &route.settings.traffic.phase(false),
                        &run,
                        &run.claims,
                    )
                    .map_err(|s| (s, None))?,
            );
            Ok(())
        }
        .await;
        let mut result = json!({"route":route.id,"action":route.action,"normalized_path":path,"mode":"isolated admission and RGL simulation; upstream I/O is not executed","external_auth":if live_auth {"live"} else {"fixture"}});
        if let Err((status, detail)) = admitted {
            result["status"] = json!(status);
            result["admitted"] = json!(false);
            if let Some(message) = detail {
                result["error"] = json!(message);
            }
        } else {
            result["admitted"] = json!(true);
            let def = route.settings.defense.as_ref().filter(|d| d.is_active());
            let defense_policy =
                def.map_or(crate::body::Inspection::Off, |d| d.inspection_for(&run));
            let plugin_policy = if route
                .settings
                .experiment
                .declarative
                .as_ref()
                .map_or(route.script.is_some(), |decl| decl.needs_body)
            {
                route.settings.body_policy.inspection
            } else {
                crate::body::Inspection::Off
            };
            let shared_body =
                match crate::defense::merge_body_inspection(plugin_policy, defense_policy) {
                    crate::body::Inspection::Off => None,
                    crate::body::Inspection::Full(limit) => {
                        if input.body.len() > limit {
                            results.push(json!({"status":413,"admitted":false}));
                            continue;
                        }
                        Some(crate::body::BodyView {
                            bytes: input.body.clone().into(),
                            complete: true,
                        })
                    }
                    crate::body::Inspection::Prefix(limit) => Some(crate::body::BodyView {
                        bytes: bytes::Bytes::copy_from_slice(
                            &input.body.as_bytes()[..input.body.len().min(limit)],
                        ),
                        complete: input.body.len() <= limit,
                    }),
                };
            let mut edits = rewrite_edits.clone();
            let mut backend = None;
            let mut forwarded = true;
            let mut defense_diverted = false;
            if let Some(d) = def {
                run.body = defense_policy.view(shared_body.as_ref());
                use crate::defense::{
                    DefenseAction as DA, DefenseContext, deception::HoneypotFallback,
                    taint::TaintLevel,
                };
                let v = crate::defense::evaluate(
                    d,
                    &route.id,
                    &run,
                    Some(&input.path),
                    &taint_table,
                    std::time::Instant::now(),
                );
                let mut eff_action = v.effective_action;
                let mut honeypot_fallback: Option<&'static str> = None;
                if eff_action == DA::Honeypot
                    && !d
                        .honeypot_backend_key
                        .as_deref()
                        .and_then(|k| snapshot.backends.get(k))
                        .is_some_and(|b| b.is_healthy_for_routing())
                {
                    let (fb_act, fb_lbl) = match d.policy.deception.on_honeypot_unavailable {
                        HoneypotFallback::Block => (DA::Block, "block"),
                        HoneypotFallback::Decoy => (DA::Decoy, "decoy"),
                        HoneypotFallback::Tarpit => (DA::Tarpit, "tarpit"),
                    };
                    eff_action = fb_act;
                    honeypot_fallback = Some(fb_lbl);
                }
                let tags = v.tags.to_vec();
                run.defense = DefenseContext {
                    score: v.effective_score,
                    trapped: v.was_trapped || v.taint_level >= TaintLevel::Trapped,
                    tags: v.tags,
                    action: eff_action,
                };
                let forensic_mirror = matches!(eff_action, DA::ForensicMirror | DA::Observe)
                    .then(|| d.forensic_mirror_key.clone())
                    .flatten();
                result["defense"] = json!({
                    "mode": v.mode, "action": v.action, "effective_action": eff_action,
                    "request_score": v.request_score, "taint_boost": v.taint_boost, "effective_score": v.effective_score,
                    "taint_scope": v.taint_scope, "taint_level": v.taint_level, "was_trapped": v.was_trapped,
                    "xdp_ban": v.should_emit_xdp_ban, "decoy": v.decoy_name, "hits": v.hits,
                    "tags": tags, "forensic_mirror": forensic_mirror, "honeypot_fallback": honeypot_fallback,
                });
                match eff_action {
                    DA::Block => {
                        (forwarded, defense_diverted) = (false, true);
                        result["status"] = json!(403);
                        result["outbound"] = json!({"kind": "defense_block", "status": 403});
                    }
                    DA::Decoy | DA::Tarpit => {
                        (forwarded, defense_diverted) = (false, true);
                        let st = v.decoy_reply.as_ref().map_or(200, |r| r.status);
                        let k = if eff_action == DA::Tarpit {
                            "defense_tarpit"
                        } else {
                            "defense_decoy"
                        };
                        result["status"] = json!(st);
                        result["outbound"] =
                            json!({"kind": k, "status": st, "decoy": v.decoy_name});
                    }
                    DA::Honeypot => {
                        defense_diverted = true;
                        backend = d.honeypot_backend_key.clone();
                    }
                    _ => {}
                }
            }
            let mut plugin_mirrors: Vec<String> = Vec::new();
            let apply_plugin_err = |err: anyhow::Error,
                                    result: &mut Value,
                                    backend: &mut Option<String>,
                                    forwarded: &mut bool| {
                use crate::model::ScriptErrorMode;
                let sp = &route.settings.script_policy;
                match sp.on_error {
                    ScriptErrorMode::FailOpen => {
                        result["plugin"] =
                            json!({"error": err.to_string(), "on_error": "failOpen"});
                    }
                    ScriptErrorMode::Fallback => {
                        if let Some(fb) = sp
                            .fallback_backend
                            .as_deref()
                            .and_then(|alias| route.allowed_backends.get(alias))
                        {
                            *backend = Some(fb.clone());
                            result["plugin"] = json!({
                                "error": err.to_string(),
                                "on_error": "fallback",
                                "fallback_backend": sp.fallback_backend
                            });
                        } else {
                            *forwarded = false;
                            result["status"] = json!(500);
                            result["error"] = json!(err.to_string());
                        }
                    }
                    ScriptErrorMode::FailClosed => {
                        *forwarded = false;
                        result["status"] = json!(500);
                        result["error"] = json!(err.to_string());
                    }
                }
            };
            if !defense_diverted
                && (route.settings.experiment.declarative.is_some() || route.script.is_some())
            {
                if route.experiment_bypassed() {
                    result["plugin"] = json!({"bypassed": true});
                } else {
                    run.body = plugin_policy.view(shared_body.as_ref());
                    for (alias, key) in &route.allowed_backends {
                        let healthy = snapshot
                            .backends
                            .get(key)
                            .is_some_and(|b| b.is_healthy_for_routing());
                        run.backend_health.insert(alias.clone(), healthy);
                    }
                    let eval_res: Result<crate::script::RequestOutcome> = if let Some(decl) =
                        &route.settings.experiment.declarative
                    {
                        let mut roll_state = (sample as u32).wrapping_mul(2654435761);
                        let out = decl.evaluate(
                            &run,
                            |alias| run.backend_health.get(alias).copied().unwrap_or(false),
                            || {
                                roll_state = roll_state.wrapping_add(1013904223);
                                roll_state % 10_000
                            },
                        );
                        Ok(out)
                    } else if let Some(script) = &route.script {
                        script
                            .request_with_config(Arc::new(run.clone()), route.plugin_config.clone())
                            .map(|(_, out)| out)
                    } else {
                        unreachable!()
                    };
                    match eval_res.and_then(|outcome| {
                        route
                            .settings
                            .script_policy
                            .capabilities
                            .validate_request_outcome(&outcome, |b| {
                                route.allowed_backends.contains_key(b)
                            })?;
                        Ok(outcome)
                    }) {
                        Ok(outcome) => {
                            let decision = match outcome.decision {
                                Decision::Pass => json!({"pass":true}),
                                Decision::Proxy(name) => {
                                    backend = route.allowed_backends.get(&name).cloned();
                                    json!({"backend":name})
                                }
                                Decision::Reply {
                                    status,
                                    headers,
                                    body,
                                    reason,
                                } => {
                                    forwarded = false;
                                    let body_str = String::from_utf8_lossy(&body).into_owned();
                                    result["outbound"] = json!({"kind":"return","status":status,"headers":headers,"body":body_str,"reason":reason});
                                    json!({"status":status,"headers":headers,"body":body_str,"reason":reason})
                                }
                            };
                            plugin_mirrors = outcome.mirrors.clone();
                            result["plugin"] = json!({
                                "declarative": route.settings.experiment.declarative.is_some(),
                                "decision": decision,
                                "mirrors": outcome.mirrors,
                                "fuel_used": outcome.fuel_used,
                                "path": outcome.edits.path,
                                "query": outcome.edits.query,
                                "headers": outcome.edits.headers
                            });
                            if let Some(path) = outcome.edits.path {
                                edits.path = Some(path);
                            }
                            if let Some(query) = outcome.edits.query {
                                edits.query = Some(query);
                            }
                            edits.headers.extend(outcome.edits.headers);
                        }
                        Err(e) => {
                            apply_plugin_err(e, &mut result, &mut backend, &mut forwarded);
                        }
                    }
                }
            }
            if forwarded {
                result["outbound"] = super::outbound::Preview {
                    snapshot,
                    listener,
                    route: &route,
                    request: &run,
                    edits: &edits,
                    backend,
                    plugin_mirrors: &plugin_mirrors,
                    original_uri: &input.path,
                    original_peer: &input.client,
                    scheme: &scheme,
                    body_len: input.body.len(),
                    sample: sample as u64,
                }
                .finish()?;
            }
            if input.hold_permits {
                permits.extend(held);
            }
        }
        results.push(result);
        request.claims.clear();
    }
    let mut output = if input.repeat == 1 {
        results.remove(0)
    } else {
        json!({"results":results,"repeat":input.repeat,"hold_permits":input.hold_permits})
    };
    output["rate_limit_scope"] = json!("isolated_simulation");
    Ok(output)
}

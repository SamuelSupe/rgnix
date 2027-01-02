use super::*;
use crate::otlp::trace::ClientSpan as Span;
use crate::telemetry::{Telemetry as Tel, experiments::Outcome};
use crate::traffic as tr;
use bytes::{Bytes, BytesMut};
use http::header::{HeaderName, HeaderValue};
use std::{sync::OnceLock, time::Duration};

pub(crate) const MIRROR_LOOP_HEADER: &str = "x-rgnix-mirror-hop";
pub(crate) const MAX_MIRROR_TIMEOUT_MS: u64 = 60_000;

pub(crate) fn max_mirror_body_bytes() -> usize {
    static MAX: OnceLock<usize> = OnceLock::new();
    *MAX.get_or_init(|| {
        crate::runtime::env_parse_clamped(
            "RGNIX_MIRROR_MAX_BODY_BYTES",
            1024 * 1024,
            64 * 1024,
            16 * 1024 * 1024,
        )
    })
}

pub(crate) fn default_gw_mirror_body_bytes() -> usize {
    static LIMIT: OnceLock<usize> = OnceLock::new();
    *LIMIT.get_or_init(|| {
        crate::runtime::env_parse_clamped(
            "RGNIX_MIRROR_DEFAULT_BODY_BYTES",
            64 * 1024,
            1024,
            16 * 1024 * 1024,
        )
    })
}

fn default_gw_mirror_timeout_ms() -> u64 {
    static MS: OnceLock<u64> = OnceLock::new();
    *MS.get_or_init(|| {
        crate::runtime::env_parse_clamped("RGNIX_MIRROR_DEFAULT_TIMEOUT_MS", 500u64, 10, 60_000)
    })
}

fn default_forensic_mirror_body_bytes() -> usize {
    static LIMIT: OnceLock<usize> = OnceLock::new();
    *LIMIT.get_or_init(|| {
        crate::runtime::env_parse_clamped(
            "RGNIX_FORENSIC_MIRROR_MAX_BODY_BYTES",
            256 * 1024,
            1024,
            16 * 1024 * 1024,
        )
    })
}

fn default_forensic_mirror_timeout_ms() -> u64 {
    static MS: OnceLock<u64> = OnceLock::new();
    *MS.get_or_init(|| {
        crate::runtime::env_parse_clamped("RGNIX_FORENSIC_MIRROR_TIMEOUT_MS", 5000u64, 50, 60_000)
    })
}

fn mirror_loop_token() -> &'static str {
    static TOKEN: OnceLock<String> = OnceLock::new();
    TOKEN.get_or_init(|| format!("{:032x}", rand::random::<u128>()))
}

#[inline]
fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(crate) fn is_process_mirror_loop(headers: &http::HeaderMap) -> bool {
    let expected = mirror_loop_token().as_bytes();
    headers
        .get_all(MIRROR_LOOP_HEADER)
        .iter()
        .any(|v| ct_eq_bytes(v.as_bytes(), expected))
}
type Sel = (String, usize, Duration, bool, bool);
type Sem = tokio::sync::OwnedSemaphorePermit;
type Permits = (Sem, Option<crate::tenancy::Permit>, Option<tr::Permit>);
type Snap = Arc<RuntimeSnapshot>;
struct Target(
    String,
    usize,
    Duration,
    [bool; 3],
    Option<Span>,
    StainingContext,
);
struct Cfg(
    Arc<Route>,
    Snap,
    Arc<Tel>,
    RequestHeader,
    Option<MirrorGuard>,
);
pub(crate) struct MirrorRequest {
    cfg: Arc<Cfg>,
    targets: Vec<Target>,
    body: BytesMut,
    limit: usize,
    _permits: Permits,
}
#[inline]
pub(crate) fn should_sample_mirror(num: u32, denom: u32, draw: u32) -> bool {
    denom > 0 && num > 0 && (num >= denom || (draw % denom) < num)
}
fn inc(t: &Tel, l: &str) {
    t.mirror_results.with_label_values(&[l]).inc();
}
fn variant<'a>(be: Option<&'a Arc<crate::backend::Backend>>, key: &'a str) -> &'a str {
    be.map_or(key, |b| b.tags.variant.as_deref().unwrap_or(&b.hostname))
}

impl Target {
    fn dropped(&self, cfg: &Cfg, reason: &'static str) {
        if !self.3[2] {
            cfg.2.experiments.dropped(
                &cfg.0.id,
                self.5.variant.as_deref().unwrap_or(&self.0),
                self.5.experiment_id.as_deref(),
                self.5.warmup,
                reason,
            );
        }
    }
}

fn pair_id() -> String {
    let d = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let ms = d.map_or(0, |d| d.as_millis() as u64);
    format!("{ms:016x}{:016x}", rand::random::<u64>())
}
fn build_target(t: Sel, snap: &RuntimeSnapshot, ctx: &Context, pid: &str, f: [bool; 3]) -> Target {
    let ([warmup, new_tid, force], (be_key, lim, to, host, def)) = (f, t);
    let be = snap.backends.get(&be_key);
    let tt = if def { "forensic_mirror" } else { "shadow" };
    let mut st = ctx.staining.clone();
    (st.traffic_type, st.pair_id, st.warmup) = (tt, Some(pid.into()), warmup);
    st.variant = Some(variant(be, &be_key).to_owned());
    st.version = be.and_then(|b| b.tags.version.clone());
    st.commit = be.and_then(|b| b.tags.commit.clone());
    let mut ex = vec![("rgnix.traffic_type", tt), ("rgnix.pair_id", pid)];
    warmup.then(|| ex.push(("rgnix.warmup", "true")));
    let kvs = [
        ("rgnix.variant", st.variant.as_deref()),
        ("rgnix.service.version", st.version.as_deref()),
        ("rgnix.exp.id", st.experiment_id.as_deref()),
    ];
    ex.extend(kvs.into_iter().filter_map(|(k, v)| v.map(|v| (k, v))));
    let nt = new_tid && !def;
    let mk = |t: &crate::otlp::trace::Trace| {
        t.client_with_options(&ctx.request.method, &be_key, "mirror", nt, force, &ex)
    };
    let sp = ctx.trace.as_deref().map(mk);
    Target(be_key, lim, to, [host, nt, def], sp, st)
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
        let exp = &route.settings.experiment;
        let ro_off = route
            .rollout
            .as_ref()
            .is_some_and(|r| r.is_expired() || r.rolled_back());
        let exp_off = exp.experiments_disabled || exp.is_expired_now() || ro_off;
        let guard = exp.mirror_guard.as_ref();
        let gw_guard = guard.filter(|g| g.enforce_on_gateway_api_mirrors);
        let req = &ctx.request;
        let allow_exp =
            guard.is_none_or(|g| g.allows_request(&req.method, &req.path, header.uri.path()));
        let allow_gw =
            gw_guard.is_none_or(|g| g.allows_request(&req.method, &req.path, header.uri.path()));
        let metrics = &self.shared.telemetry.experiments;
        let report = metrics.enabled() && ctx.staining.experiment_id.is_some();
        let dropped = |key: &str, forensic: bool, reason: &'static str| {
            if report && !forensic {
                let be = ctx.snapshot.as_ref().and_then(|s| s.backends.get(key));
                metrics.dropped(
                    &route.id,
                    variant(be, key),
                    ctx.staining.experiment_id.as_deref(),
                    ctx.staining.warmup,
                    reason,
                );
            }
        };
        if !allow_exp && !allow_gw && ctx.defense_mirror.is_none() {
            inc(&self.shared.telemetry, "skipped");
            if !report {
                return;
            }
        }
        let allow_self = guard.is_some_and(|g| g.allow_self_mirror);
        let primary = ctx.backend.as_deref();
        let mut sel = Vec::<Sel>::new();
        let mut rng = rand::thread_rng();
        let mut push = |be: &str, lim: usize, ms: u64, host: bool, def: bool| -> bool {
            // Count policy drops only for candidates selected by their sampler.
            let allowed = if host { allow_gw } else { allow_exp };
            if !def && !allowed {
                dropped(be, def, "policy");
                return false;
            }
            let eff_g = if def {
                None
            } else if host {
                gw_guard
            } else {
                guard
            };
            if let Some(g) = eff_g
                && !crate::model::mirror_target_allowed(
                    be,
                    &g.allowed_target_namespaces,
                    &g.allowed_target_services,
                )
            {
                inc(&self.shared.telemetry, "skipped");
                dropped(be, def, "policy");
                return false;
            }
            if !allow_self && primary == Some(be) {
                dropped(be, def, "loop");
                return false;
            }
            // At most four user targets plus a forensic sink. Reuse this small
            // list to deduplicate without copying every key into a second set.
            if sel.iter().any(|t| t.0 == be) {
                return false;
            }
            if !def && sel.len() >= 4 {
                dropped(be, false, "policy");
                return false;
            }
            sel.push((
                be.to_owned(),
                lim,
                Duration::from_millis(ms.max(1)),
                host,
                def,
            ));
            true
        };
        if (allow_gw || report)
            && let Some(gw) = route.settings.gateway.as_ref()
        {
            let ms = if gw.mirrors.is_empty() {
                gw.mirror.as_slice()
            } else {
                &gw.mirrors
            };
            let lim = gw_guard.map_or_else(default_gw_mirror_body_bytes, |g| g.max_body_bytes);
            let to = gw_guard.map_or_else(default_gw_mirror_timeout_ms, |g| g.timeout_ms);
            for p in ms {
                let need = p.denominator > 0 && p.numerator < p.denominator;
                let d = if need {
                    rand::Rng::gen_range(&mut rng, 0..p.denominator)
                } else {
                    0
                };
                if let Some(be) = &p.backend
                    && should_sample_mirror(p.numerator, p.denominator, d)
                {
                    push(be, lim, to, true, false);
                }
            }
        }
        if (allow_exp || report)
            && !exp_off
            && let Some(ro) = &route.rollout
        {
            for p in ro.policy.all_mirrors() {
                if let Some(be) = ro.backends.get(&p.service)
                    && rand::Rng::gen_range(&mut rng, 0..100) < p.percent
                {
                    let lim =
                        guard.map_or(p.max_body_bytes, |g| p.max_body_bytes.min(g.max_body_bytes));
                    let to = guard.map_or(p.timeout_ms, |g| p.timeout_ms.min(g.timeout_ms));
                    push(be, lim, to, false, false);
                }
            }
        }
        if (allow_exp || report) && !exp_off && !ctx.script_mirrors.is_empty() {
            let cap = route
                .settings
                .script_policy
                .capabilities
                .max_mirrors_per_request
                .min(4);
            let lim = guard.map_or_else(default_forensic_mirror_body_bytes, |g| g.max_body_bytes);
            let to = guard.map_or_else(default_forensic_mirror_timeout_ms, |g| g.timeout_ms);
            let mut n = 0usize;
            for be in &ctx.script_mirrors {
                if n >= cap {
                    dropped(be, false, "policy");
                } else if push(be, lim, to, false, false) {
                    n += 1;
                }
            }
        }
        if let Some(be) = ctx.defense_mirror.as_deref() {
            push(
                be,
                default_forensic_mirror_body_bytes(),
                default_forensic_mirror_timeout_ms(),
                false,
                true,
            );
        }
        if sel.is_empty() {
            return;
        }
        let cl_s = header
            .headers
            .get("content-length")
            .and_then(|v| v.to_str().ok());
        if let Some(cl) = cl_s.and_then(|s| s.trim().parse::<u64>().ok()) {
            sel.retain(|t| {
                let omit = !t.4
                    && guard
                        .filter(|g| !t.3 || g.enforce_on_gateway_api_mirrors)
                        .is_some_and(|g| g.omit_body);
                let keep = omit || cl <= t.1 as u64;
                if !keep {
                    dropped(&t.0, t.4, "body_limit");
                }
                keep
            });
            if sel.is_empty() {
                return inc(&self.shared.telemetry, "skipped");
            }
        }
        let has_exp = sel.iter().any(|t| !t.4);
        let limit = sel
            .iter()
            .map(|t| t.1)
            .max()
            .unwrap_or_else(default_gw_mirror_body_bytes)
            .min(max_mirror_body_bytes());
        let ct = ctx.request.headers.get("content-type");
        let grpc = ct.is_some_and(|v| crate::headers::has_grpc_prefix(v.as_bytes()));
        let looped = ctx.mirror_loop_detected
            || header.headers.contains_key("x-rgnix-mirror")
            || ctx.request.headers.get("x-rgnix-mirror").is_some();
        if upgraded || header.headers.contains_key("upgrade") || looped {
            for t in &sel {
                dropped(&t.0, t.4, if looped { "loop" } else { "protocol" });
            }
            return inc(&self.shared.telemetry, "skipped");
        }
        if grpc {
            static ALLOW_UNARY_GRPC: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
            let allow_grpc = *ALLOW_UNARY_GRPC.get_or_init(|| {
                std::env::var("RGNIX_MIRROR_ALLOW_UNARY_GRPC")
                    .ok()
                    .is_some_and(|v| {
                        matches!(
                            v.trim().to_ascii_lowercase().as_str(),
                            "1" | "true" | "yes" | "on"
                        )
                    })
            });
            if !allow_grpc {
                // Untrusted `Content-Type: application/grpc` must never suppress Active Defense
                // forensic mirroring; only skip non-forensic shadow/rollout targets by default.
                sel.retain(|t| {
                    dropped(&t.0, t.4, "protocol");
                    t.4
                });
                if sel.is_empty() {
                    return inc(&self.shared.telemetry, "skipped");
                }
            }
        }
        let global = self.shared.mirrors.clone().try_acquire_owned();
        let acq = |t: &Arc<crate::tenancy::Tenant>| t.acquire(crate::tenancy::Resource::Mirror);
        let tenant = route.tenant.as_ref().map(acq).transpose();
        if global.is_err() || tenant.is_err() {
            if let Some(ns) = &route.tenant
                && tenant.is_err()
            {
                self.shared.telemetry.namespace_rejected(&ns.name, "mirror");
            }
            for t in &sel {
                dropped(&t.0, t.4, "budget");
            }
            return inc(&self.shared.telemetry, "budget_dropped");
        }
        let mut gp = None;
        if has_exp
            && let Some(g) = guard
            && (g.max_qps.is_some() || g.max_concurrency.is_some())
        {
            let mk_r = |q| tr::Rate {
                per_second: q,
                burst: q,
                key: tr::Key::Route,
                scope: tr::RateScope::Local,
            };
            let mk_c = |l| tr::Concurrency {
                limit: l as u32,
                key: tr::Key::Route,
            };
            let pol = tr::Policy {
                rate: g.max_qps.map(mk_r),
                concurrency: g.max_concurrency.map(mk_c),
                external_rate: None,
            };
            let rk = format!("mirror:{}", route.id);
            match self
                .shared
                .traffic
                .acquire(&rk, &pol, &ctx.request, &ctx.request.claims)
            {
                Ok(p) => gp = p,
                Err(_) => {
                    inc(&self.shared.telemetry, "budget_dropped");
                    sel.retain(|t| {
                        dropped(&t.0, t.4, "budget");
                        t.4
                    });
                    if sel.is_empty() {
                        return;
                    }
                }
            }
        }
        let (pid, new_tid) = (pair_id(), guard.is_some_and(|g| g.new_trace_id));
        let r_f = route
            .rollout
            .as_ref()
            .is_some_and(|r| r.policy.force_trace_sample);
        let force = exp.force_trace_sample || r_f;
        ctx.staining.pair_id = Some(pid.clone());
        if route.settings.gateway.is_some() {
            let _ = super::policy::apply_staining_headers(&mut header.headers, &ctx.staining);
        } else if let Ok(hv) = HeaderValue::from_str(&pid) {
            header
                .headers
                .insert(HeaderName::from_static("x-rgnix-pair-id"), hv);
        }
        if force {
            let tr = ctx
                .trace
                .get_or_insert_with(|| Box::new(crate::otlp::trace::Trace::new_forced_sample()));
            if tr.upstream.is_none() {
                let be = ctx.backend.as_deref().unwrap_or("-");
                tr.upstream = Some(tr.client(&ctx.request.method, be, "proxy"));
            }
            tr.force_sample();
            if tr.should_inject()
                && let Some(sp) = &tr.upstream
            {
                header.headers.remove("tracestate");
                sp.inject(&mut header.headers);
            }
        }
        let f = [
            ctx.staining.warmup || exp.is_warming_up_now(),
            new_tid,
            force,
        ];
        let snap = ctx.snapshot.as_ref().unwrap().clone();
        let targets = sel
            .into_iter()
            .map(|t| build_target(t, &snap, ctx, &pid, f))
            .collect();
        let g_o = guard.cloned();
        let cfg = Cfg(
            route,
            snap,
            self.shared.telemetry.clone(),
            header.clone(),
            g_o,
        );
        ctx.mirror = Some(Box::new(MirrorRequest {
            cfg: Arc::new(cfg),
            targets,
            body: BytesMut::new(),
            limit,
            _permits: (global.unwrap(), tenant.unwrap(), gp),
        }));
        if empty && let Some(m) = ctx.mirror.take() {
            m.send();
        }
    }
}
pub(super) fn feed(mirror: &mut Option<Box<MirrorRequest>>, body: Option<&Bytes>, end: bool) {
    let Some(a) = mirror else { return };
    let omit_all = a.targets.iter().all(|t| {
        !t.3[2]
            && a.cfg
                .4
                .as_ref()
                .filter(|g| !t.3[0] || g.enforce_on_gateway_api_mirrors)
                .is_some_and(|g| g.omit_body)
    });
    if !omit_all && let Some(b) = body {
        if a.body.len().saturating_add(b.len()) > a.limit {
            inc(&a.cfg.2, "skipped");
            a.discard("body_limit");
            *mirror = None;
            return;
        }
        a.body.extend_from_slice(b);
    }
    if end && let Some(m) = mirror.take() {
        m.send();
    }
}
impl Drop for MirrorRequest {
    fn drop(&mut self) {
        // A cancelled upload never reaches send(). Only still-pending targets count.
        self.discard("cancelled");
    }
}
impl MirrorRequest {
    fn discard(&mut self, reason: &'static str) {
        for t in self.targets.drain(..) {
            t.dropped(&self.cfg, reason);
        }
    }

    fn send(mut self: Box<Self>) {
        tokio::spawn(async move {
            let body = std::mem::take(&mut self.body).freeze();
            let hs: Vec<_> = std::mem::take(&mut self.targets)
                .into_iter()
                .map(|t| tokio::spawn(send_one(self.cfg.clone(), body.clone(), t)))
                .collect();
            for h in hs {
                let _ = h.await;
            }
            drop(self);
        });
    }
}
pub(crate) fn prepare_mirror_outbound_headers(
    src: &RequestHeader,
    [preserve_host, new_tid, forensic]: [bool; 3],
    be_host: &str,
    guard: Option<&MirrorGuard>,
    staining: &StainingContext,
    span: Option<&Span>,
) -> anyhow::Result<(http::HeaderMap, HeaderValue)> {
    let mut hs = src.headers.clone();
    let mut host = if preserve_host && let Some(h) = hs.get("host").cloned() {
        h
    } else if preserve_host && let Some(a) = src.uri.authority() {
        HeaderValue::from_str(a.as_str())?
    } else {
        HeaderValue::from_str(be_host)?
    };
    crate::proxy::strip_hop_headers(&mut hs);
    for n in ["host", "content-length", "expect"] {
        hs.remove(n);
    }
    if new_tid {
        hs.remove("traceparent");
        hs.remove("tracestate");
    }
    if !forensic && let Some(g) = guard {
        if !g.allow_headers.is_empty() {
            let mut f = http::HeaderMap::new();
            for (n, v) in &hs {
                if g.allow_headers
                    .iter()
                    .any(|a| n.as_str().eq_ignore_ascii_case(a))
                {
                    f.append(n.clone(), v.clone());
                }
            }
            hs = f;
        }
        for n in &g.strip_headers {
            hs.remove(n.as_str());
        }
        for n in &g.mandatory_strip_headers {
            hs.remove(n.as_str());
        }
        for (n, v) in &g.replace_headers {
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(n.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                if hn == http::header::HOST {
                    host = hv;
                } else {
                    hs.insert(hn, hv);
                }
            }
        }
    }
    let _ = super::policy::apply_staining_headers(&mut hs, staining);
    if let Some(sp) = span {
        sp.inject(&mut hs);
    }
    let mut set =
        |k: &'static str| hs.insert(HeaderName::from_static(k), HeaderValue::from_static("true"));
    (guard.is_some() && !forensic).then(|| set("x-rgnix-mirror-readonly"));
    forensic.then(|| set("x-rgnix-defense-mirror"));
    set("x-rgnix-mirror");
    if !forensic
        && let Some(cls) = guard.and_then(|g| g.data_classification.as_deref())
        && let Ok(hv) = HeaderValue::from_str(cls)
    {
        hs.insert(HeaderName::from_static("x-rgnix-mirror-classification"), hv);
    }
    if let Ok(hv) = HeaderValue::from_str(mirror_loop_token()) {
        hs.insert(HeaderName::from_static(MIRROR_LOOP_HEADER), hv);
    }
    Ok((hs, host))
}
async fn send_one(ctx: Arc<Cfg>, body: Bytes, mut t: Target) {
    let eff_guard = ctx
        .4
        .as_ref()
        .filter(|g| !t.3[2] && (!t.3[0] || g.enforce_on_gateway_api_mirrors));
    let body = if eff_guard.is_some_and(|g| g.omit_body) {
        Bytes::new()
    } else {
        if body.len() > t.1 {
            t.dropped(&ctx, "body_limit");
            return inc(&ctx.2, "skipped");
        }
        if let Some(g) = eff_guard.filter(|g| !g.redact_json_pointers.is_empty()) {
            match crate::model::redact_mirror_json_body(&body, &g.redact_json_pointers) {
                Some(redacted) => Bytes::from(redacted),
                None => {
                    t.dropped(&ctx, "redaction");
                    return inc(&ctx.2, "skipped");
                }
            }
        } else {
            body
        }
    };
    let observation = if t.3[2] {
        None
    } else {
        ctx.2.experiments.start(
            &ctx.0.id,
            t.5.variant.as_deref().unwrap_or(&t.0),
            "shadow",
            t.5.experiment_id.as_deref(),
            t.5.warmup,
        )
    };
    let mut body_bytes = 0;
    let res = async {
        let be = ctx
            .1
            .backends
            .get(&t.0)
            .ok_or_else(|| anyhow::anyhow!("withdrawn"))?;
        let tr = if ctx.0.settings.gateway.is_some() {
            &be.profile
        } else {
            &ctx.0.settings.upstream
        };
        let lease = be
            .select("")
            .ok_or_else(|| anyhow::anyhow!("mirror unavailable"))?;
        let raw_uri = ctx.3.uri.path_and_query().map_or("/", |p| p.as_str());
        anyhow::ensure!(raw_uri.starts_with('/'), "mirror URI must start with '/'");
        let uri_owned;
        let uri = if let Some(g) = eff_guard.filter(|g| !g.redact_query_keys.is_empty()) {
            uri_owned = crate::model::redact_mirror_uri(raw_uri, &g.redact_query_keys);
            uri_owned.as_str()
        } else {
            raw_uri
        };
        let (hs, host) = prepare_mirror_outbound_headers(
            &ctx.3,
            t.3,
            &be.host_header,
            eff_guard,
            &t.5,
            t.4.as_ref(),
        )?;
        let code = if tr.protocol == crate::upstream::Protocol::Http2 {
            let h_s = host.to_str().map_err(|_| anyhow::anyhow!("bad h2 host"))?;
            let auth: http::uri::Authority = h_s.parse()?;
            let sc = if be.tls { "https" } else { "http" };
            let u: http::Uri = format!("{sc}://{}{uri}", lease.address).parse()?;
            let len = body.len();
            let mut req = http::Request::builder()
                .method(ctx.3.method.clone())
                .uri(u)
                .body(http_body_util::Full::new(body))?;
            *req.headers_mut() = hs;
            req.extensions_mut()
                .insert(hyper_util::client::legacy::RequestAuthority(auth));
            let cli = be.h2c_mirror_client(tr, t.2)?;
            body_bytes = len as u64;
            tokio::time::timeout(t.2, cli.request(req))
                .await??
                .status()
                .as_u16()
        } else {
            let sni = be
                .tls
                .then(|| tr.server_name.as_deref().unwrap_or(&be.hostname));
            let url = crate::upstream::endpoint_url(be.tls, sni.unwrap_or(""), lease.address, uri)?;
            let cli = be.mirror_client(tr, sni, lease.address)?;
            let mut req = cli
                .request(ctx.3.method.clone(), url)
                .timeout(t.2)
                .headers(hs)
                .header("Host", host);
            if !body.is_empty() {
                body_bytes = body.len() as u64;
                req = req.body(body);
            }
            tokio::time::timeout(t.2, req.send())
                .await??
                .status()
                .as_u16()
        };
        anyhow::Ok(code)
    }
    .await;
    if let Some(obs) = observation {
        let status = match &res {
            Ok(code) => Outcome::Http(*code),
            Err(err)
                if err.chain().any(|e| {
                    e.is::<tokio::time::error::Elapsed>()
                        || e.downcast_ref::<crate::http_client::Error>()
                            .is_some_and(crate::http_client::Error::is_timeout)
                        || e.downcast_ref::<std::io::Error>()
                            .is_some_and(|e| e.kind() == std::io::ErrorKind::TimedOut)
                }) =>
            {
                Outcome::Timeout
            }
            Err(_) => Outcome::Error,
        };
        obs.finish(status, body_bytes);
    }
    if let (Ok(code), Some(sp)) = (&res, &mut t.4) {
        sp.status = Some(*code);
    }
    if let (Some(sp), Some(exp)) = (&t.4, &ctx.2.traces) {
        sp.export(exp, res.is_err().then_some("mirror_request"), None);
    }
    inc(&ctx.2, if res.is_ok() { "sent" } else { "error" });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prop_tests::{Rng, cases, forall};

    fn mirror_drops(tel: &Tel, reason: &str) -> u64 {
        tel.registry
            .gather()
            .iter()
            .filter(|f| f.name() == "rgnix_experiment_mirror_dropped_total")
            .flat_map(|f| f.get_metric())
            .filter(|m| {
                m.get_label()
                    .iter()
                    .any(|l| l.name() == "reason" && l.value() == reason)
            })
            .map(|m| m.counter.as_ref().unwrap().value() as u64)
            .sum()
    }

    #[test]
    fn prop_v22_mirror_fraction_sampling_and_forensic_isolation() {
        forall(
            "v22_mirror_fraction_sampling",
            cases(256),
            |rng: &mut Rng| {
                let denom = if rng.chance(1, 8) {
                    0
                } else {
                    rng.range_u64(1, 100) as u32
                };
                let num = if denom == 0 {
                    rng.range_u64(0, 10) as u32
                } else {
                    rng.range_u64(0, u64::from(denom) + 2) as u32
                };
                (num, denom)
            },
            |&(num, denom)| {
                if denom == 0 || num == 0 {
                    if should_sample_mirror(num, denom, 0) {
                        return Err("zero num/denom must never sample".into());
                    }
                    return Ok(());
                }
                let mut hits = 0u32;
                for draw in 0..denom {
                    if should_sample_mirror(num, denom, draw) {
                        hits += 1;
                    }
                }
                let expected = num.min(denom);
                if hits != expected {
                    return Err(format!(
                        "fraction {num}/{denom}: got {hits} hits, expected {expected}"
                    ));
                }
                Ok(())
            },
        );

        let snap = Arc::new(RuntimeSnapshot::empty(vec![Listener::for_test(
            "127.0.0.1:8080",
            false,
        )]));
        let mut route = Route::for_test("app.test", PathMatch::GatewayPrefix("/".into()));
        route.settings.experiment.experiment_id = Some("upload".into());
        route.settings.experiment.mirror_guard = Some(MirrorGuard {
            max_body_bytes: 1024,
            ..MirrorGuard::default()
        });
        route.settings.gateway = Some(crate::gateway::Policy {
            mirrors: (0..5)
                .map(|i| crate::gateway::routes::MirrorPolicy {
                    backend: Some(format!("shadow-{i}")),
                    numerator: 1,
                    denominator: 1,
                })
                .collect(),
            ..crate::gateway::Policy::default()
        });
        let route = Arc::new(route);
        let tel = Tel::with_experiment_metrics_for_test();
        let shared = Shared::for_test_with_telemetry((*snap).clone(), 8, tel.clone());
        let mut published = (*snap).clone();
        published.hosts.push(VirtualHost {
            listener: "127.0.0.1:8080".parse().unwrap(),
            names: vec!["app.test".into()],
            default: true,
            ingress: false,
            routes: vec![route.clone()],
            rewrites: vec![],
        });
        tel.experiments.publish(&published);
        let proxy = Proxy {
            shared: shared.clone(),
            listener: "127.0.0.1:8080".parse().unwrap(),
            tls: false,
        };
        let make_hdr = |cl: &'static str| {
            let mut h = http::Request::builder()
                .method("POST")
                .uri("/submit")
                .body(())
                .unwrap()
                .into_parts()
                .0;
            h.headers
                .insert(http::header::CONTENT_LENGTH, HeaderValue::from_static(cl));
            h
        };
        let make_ctx = || {
            let mut ctx = proxy.new_ctx();
            ctx.snapshot = Some(snap.clone());
            ctx.route = Some(route.clone());
            ctx.staining.experiment_id = route.settings.experiment.experiment_id.clone();
            ctx.request.method = "POST".into();
            ctx.request.path = "/submit".into();
            ctx.defense_mirror = Some("forensic-sink".into());
            ctx
        };
        let mut hdr = make_hdr("4096");
        let mut ctx = make_ctx();
        proxy.prepare_mirror_headers(&mut hdr, &mut ctx, false, false);
        let mirror = ctx
            .mirror
            .as_ref()
            .expect("forensic mirror must survive when 4 user mirrors exceed 1 KiB guard limit");
        assert_eq!(mirror.targets.len(), 1);
        assert_eq!(mirror.targets[0].0, "forensic-sink");
        assert!(mirror.targets[0].3[2]);
        assert_eq!(mirror.targets[0].1, 256 * 1024);
        assert_eq!(mirror_drops(&tel, "body_limit"), 4);
        drop(ctx);
        assert_eq!(mirror_drops(&tel, "cancelled"), 0);

        let mut hdr2 = make_hdr("512");
        let mut ctx2 = make_ctx();
        proxy.prepare_mirror_headers(&mut hdr2, &mut ctx2, false, false);
        let mirror2 = ctx2.mirror.as_ref().expect("mirrors prepared");
        assert_eq!(
            mirror2.targets.len(),
            5,
            "4 user mirrors + 1 forensic mirror"
        );
        assert_eq!(mirror2.targets.iter().filter(|t| !t.3[2]).count(), 4);
        assert_eq!(mirror2.targets.iter().filter(|t| t.3[2]).count(), 1);
        assert!(
            mirror2
                .targets
                .iter()
                .filter(|t| !t.3[2])
                .all(|t| t.1 == 1024)
        );
        assert_eq!(
            mirror2.targets.iter().find(|t| t.3[2]).unwrap().1,
            256 * 1024
        );
        assert_eq!(mirror2.limit, 256 * 1024);
        drop(ctx2);
        assert_eq!(mirror_drops(&tel, "cancelled"), 4);
        assert_eq!(mirror_drops(&tel, "body_limit"), 4);

        let mut qps_route = Route::for_test("qps.test", PathMatch::GatewayPrefix("/".into()));
        qps_route.settings.experiment.mirror_guard = Some(MirrorGuard {
            max_qps: Some(1),
            ..MirrorGuard::default()
        });
        qps_route.settings.gateway = Some(crate::gateway::Policy {
            mirrors: vec![crate::gateway::routes::MirrorPolicy {
                backend: Some("shadow-qps".into()),
                numerator: 1,
                denominator: 1,
            }],
            ..crate::gateway::Policy::default()
        });
        let qps_route = Arc::new(qps_route);
        let mk_qps_ctx = || {
            let mut ctx = proxy.new_ctx();
            ctx.snapshot = Some(snap.clone());
            ctx.route = Some(qps_route.clone());
            ctx.request.method = "POST".into();
            ctx.request.path = "/attack".into();
            ctx.defense_mirror = Some("forensic-sink".into());
            ctx
        };
        let mut h_ok = make_hdr("128");
        let mut c_ok = mk_qps_ctx();
        proxy.prepare_mirror_headers(&mut h_ok, &mut c_ok, false, false);
        assert_eq!(
            c_ok.mirror.as_ref().unwrap().targets.len(),
            2,
            "first request gets both user + forensic mirror"
        );
        let mut h_flood = make_hdr("128");
        let mut c_flood = mk_qps_ctx();
        proxy.prepare_mirror_headers(&mut h_flood, &mut c_flood, false, false);
        let flood_m = c_flood
            .mirror
            .as_ref()
            .expect("forensic mirror MUST survive MirrorGuard QPS exhaustion");
        assert_eq!(flood_m.targets.len(), 1);
        assert_eq!(flood_m.targets[0].0, "forensic-sink");
        assert!(flood_m.targets[0].3[2]);
    }

    #[test]
    fn prop_r2_mirror_outbound_headers_hop_by_hop_h2_authority_and_chunked_limit() {
        // 1. Hop-by-hop + Connection-nominated header stripping + Host / H2 :authority handling
        let mut h1 = http::Request::builder()
            .method("POST")
            .uri("/v1/orders")
            .header("host", "gw.example.test")
            .header("connection", "keep-alive, x-custom-hop")
            .header("keep-alive", "timeout=5")
            .header("proxy-connection", "keep-alive")
            .header("proxy-authenticate", "Basic")
            .header("te", "trailers")
            .header("trailer", "x-checksum")
            .header("transfer-encoding", "chunked")
            .header("upgrade", "h2c")
            .header("x-custom-hop", "secret-hop-val")
            .header("expect", "100-continue")
            .header("content-length", "42")
            .header("x-app", "keep-me")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        let st = StainingContext::default();
        let (hs, host) = prepare_mirror_outbound_headers(
            &h1,
            [true, false, false],
            "backend.svc:8080",
            None,
            &st,
            None,
        )
        .unwrap();
        assert_eq!(host, "gw.example.test");
        assert_eq!(hs.get("x-app").unwrap(), "keep-me");
        assert_eq!(hs.get("x-rgnix-mirror").unwrap(), "true");
        for stripped in [
            "host",
            "connection",
            "keep-alive",
            "proxy-connection",
            "proxy-authenticate",
            "te",
            "trailer",
            "transfer-encoding",
            "upgrade",
            "x-custom-hop",
            "expect",
            "content-length",
        ] {
            assert!(
                !hs.contains_key(stripped),
                "hop-by-hop/prohibited header {stripped} must be stripped"
            );
        }

        // 2. HTTP/2 incoming request without Host header falls back to URI :authority
        h1.headers.remove("host");
        h1.uri = "https://h2-gw.example.test/v2/items".parse().unwrap();
        let (_, h2_host) = prepare_mirror_outbound_headers(
            &h1,
            [true, false, false],
            "backend.svc:8443",
            None,
            &st,
            None,
        )
        .unwrap();
        assert_eq!(h2_host, "h2-gw.example.test");
        let (_, be_host) = prepare_mirror_outbound_headers(
            &h1,
            [false, false, false],
            "backend.svc:8443",
            None,
            &st,
            None,
        )
        .unwrap();
        assert_eq!(be_host, "backend.svc:8443");

        // 3. MirrorGuard replace_headers overriding Host updates host cleanly without duplicating Host
        let mut guard = MirrorGuard::default();
        guard
            .replace_headers
            .push(("Host".into(), "override.example.test".into()));
        let (hs_ov, host_ov) = prepare_mirror_outbound_headers(
            &h1,
            [true, false, false],
            "backend.svc:8443",
            Some(&guard),
            &st,
            None,
        )
        .unwrap();
        assert_eq!(host_ov, "override.example.test");
        assert!(!hs_ov.contains_key("host"));

        // 4. Huge chunked body feed() safely drops mirror on overflow without panic
        let snap = Arc::new(RuntimeSnapshot::empty(vec![Listener::for_test(
            "127.0.0.1:8080",
            false,
        )]));
        let mut route = Route::for_test("chunk.test", PathMatch::GatewayPrefix("/".into()));
        route.settings.experiment.mirror_guard = Some(MirrorGuard {
            max_body_bytes: 16,
            ..MirrorGuard::default()
        });
        route.settings.gateway = Some(crate::gateway::Policy {
            mirrors: vec![crate::gateway::routes::MirrorPolicy {
                backend: Some("shadow".into()),
                numerator: 1,
                denominator: 1,
            }],
            ..crate::gateway::Policy::default()
        });
        let shared = Shared::for_test((*snap).clone());
        let proxy = Proxy {
            shared: shared.clone(),
            listener: "127.0.0.1:8080".parse().unwrap(),
            tls: false,
        };
        let mut hdr = http::Request::builder()
            .method("POST")
            .uri("/upload")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        let mut ctx = proxy.new_ctx();
        ctx.snapshot = Some(snap);
        ctx.route = Some(Arc::new(route));
        ctx.request.method = "POST".into();
        ctx.request.path = "/upload".into();
        proxy.prepare_mirror_headers(&mut hdr, &mut ctx, false, false);
        assert!(ctx.mirror.is_some());
        feed(
            &mut ctx.mirror,
            Some(&Bytes::from_static(b"0123456789")),
            false,
        );
        assert!(ctx.mirror.is_some());
        feed(
            &mut ctx.mirror,
            Some(&Bytes::from_static(b"0123456789")),
            false,
        );
        assert!(
            ctx.mirror.is_none(),
            "chunked body exceeding limit must cleanly drop mirror"
        );
    }

    #[tokio::test]
    async fn test_r2_tarpit_mirror_never_blocks_primary_and_releases_permit() {
        let tarpit = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tarpit_addr = tarpit.local_addr().unwrap();
        let _server = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = tarpit.accept().await {
                held.push(s);
            }
        });
        let mut snap = RuntimeSnapshot::empty(vec![Listener::for_test("127.0.0.1:8080", false)]);
        snap.backends.insert(
            "slow-shadow".into(),
            Arc::new(crate::backend::Backend::new(
                vec![crate::model::Endpoint {
                    address: tarpit_addr,
                    weight: 1,
                }],
                false,
                "slow.test".into(),
                "slow.test".into(),
            )),
        );
        let snap = Arc::new(snap);
        let shared = Shared::for_test((*snap).clone());
        let before_permits = shared.mirrors.available_permits();
        let mut route = Route::for_test("app.test", PathMatch::GatewayPrefix("/".into()));
        route.settings.experiment.mirror_guard = Some(MirrorGuard {
            timeout_ms: 80,
            ..MirrorGuard::default()
        });
        route.settings.gateway = Some(crate::gateway::Policy {
            mirrors: vec![crate::gateway::routes::MirrorPolicy {
                backend: Some("slow-shadow".into()),
                numerator: 1,
                denominator: 1,
            }],
            ..crate::gateway::Policy::default()
        });
        let proxy = Proxy {
            shared: shared.clone(),
            listener: "127.0.0.1:8080".parse().unwrap(),
            tls: false,
        };
        let mut hdr = http::Request::builder()
            .method("GET")
            .uri("/fast-primary")
            .header("host", "app.test")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        let mut ctx = proxy.new_ctx();
        ctx.snapshot = Some(snap);
        ctx.route = Some(Arc::new(route));
        ctx.request.method = "GET".into();
        ctx.request.path = "/fast-primary".into();

        let t0 = std::time::Instant::now();
        proxy.prepare_mirror_headers(&mut hdr, &mut ctx, false, true);
        assert!(
            t0.elapsed() < Duration::from_millis(50),
            "stalled mirror must NEVER block primary request path"
        );
        // Wait for mirror timeout (80ms) to fire and release semaphore permit
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while shared.mirrors.available_permits() < before_permits
            && std::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            shared.mirrors.available_permits(),
            before_permits,
            "stalled mirror timeout must release global mirror permit"
        );
    }

    #[test]
    fn forensic_mirror_survives_forged_grpc_content_type_and_validates_loop_token() {
        let snap = Arc::new(RuntimeSnapshot::empty(vec![Listener::for_test(
            "127.0.0.1:8080",
            false,
        )]));
        let mut route = Route::for_test("def.test", PathMatch::GatewayPrefix("/".into()));
        route.settings.gateway = Some(crate::gateway::Policy {
            mirrors: vec![crate::gateway::routes::MirrorPolicy {
                backend: Some("shadow".into()),
                numerator: 1,
                denominator: 1,
            }],
            ..crate::gateway::Policy::default()
        });
        let shared = Shared::for_test((*snap).clone());
        let proxy = Proxy {
            shared,
            listener: "127.0.0.1:8080".parse().unwrap(),
            tls: false,
        };
        let mut hdr = http::Request::builder()
            .method("POST")
            .uri("/login")
            .header("content-type", "application/grpc")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        let mut ctx = proxy.new_ctx();
        ctx.snapshot = Some(snap);
        ctx.route = Some(Arc::new(route));
        ctx.request.method = "POST".into();
        ctx.request.path = "/login".into();
        ctx.request.headers = crate::script::RequestHeaders::from_http(&hdr.headers);
        ctx.defense_mirror = Some("forensic-sink".into());

        // Untrusted `Content-Type: application/grpc` skips shadow mirror but MUST keep forensic mirror.
        proxy.prepare_mirror_headers(&mut hdr, &mut ctx, false, false);
        let mirror = ctx
            .mirror
            .as_ref()
            .expect("forensic mirror must survive forged application/grpc Content-Type");
        assert_eq!(mirror.targets.len(), 1);
        assert_eq!(mirror.targets[0].0, "forensic-sink");
        assert!(mirror.targets[0].3[2]);

        // Process-keyed loop token emitted on outbound mirrors is recognized, forged token is not.
        let (outbound_hs, _) = prepare_mirror_outbound_headers(
            &hdr,
            [false, false, true],
            "forensic.svc:8080",
            None,
            &StainingContext::default(),
            None,
        )
        .unwrap();
        assert!(is_process_mirror_loop(&outbound_hs));
        let mut forged = http::HeaderMap::new();
        forged.insert(
            HeaderName::from_static(MIRROR_LOOP_HEADER),
            HeaderValue::from_static("00000000000000000000000000000000"),
        );
        assert!(!is_process_mirror_loop(&forged));
    }

    #[tokio::test]
    async fn test_issue14_mirror_confidentiality_redaction_and_target_boundary_against_mock_backend()
     {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Local non-mutating mock HTTP shadow backend capturing raw inbound mirror requests.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = listener.local_addr().unwrap();
        let captured = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
        let captured_srv = captured.clone();
        let _srv = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let cap = captured_srv.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let mut expected_total = None;
                    while let Ok(n) = sock.read(&mut tmp).await {
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if expected_total.is_none()
                            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                        {
                            let head = String::from_utf8_lossy(&buf[..pos]);
                            let cl = head
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    k.eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse::<usize>().ok())
                                        .flatten()
                                })
                                .unwrap_or(0);
                            expected_total = Some(pos + 4 + cl);
                        }
                        if expected_total.is_some_and(|tot| buf.len() >= tot) {
                            break;
                        }
                    }
                    cap.lock()
                        .await
                        .push(String::from_utf8_lossy(&buf).into_owned());
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                });
            }
        });

        let mut snap = RuntimeSnapshot::empty(vec![Listener::for_test("127.0.0.1:8080", false)]);
        for key in [
            "gateway:uid1:shadow/query-v2:8080",
            "gateway:uid1:prod/payments:8080",
        ] {
            snap.backends.insert(
                key.into(),
                Arc::new(crate::backend::Backend::new(
                    vec![crate::model::Endpoint {
                        address: mock_addr,
                        weight: 1,
                    }],
                    false,
                    "shadow.test".into(),
                    "shadow.test".into(),
                )),
            );
        }
        let snap = Arc::new(snap);
        let shared = Shared::for_test((*snap).clone());
        let proxy = Proxy {
            shared: shared.clone(),
            listener: "127.0.0.1:8080".parse().unwrap(),
            tls: false,
        };

        let platform_policy = crate::model::MirrorPlatformPolicy {
            data_classification: Some("sanitized-shadow".into()),
            allowed_target_namespaces: vec!["shadow".into()],
            allowed_target_services: vec!["shadow/query-*".into()],
            require_header_allowlist: true,
            default_allow_headers: vec!["content-type".into(), "x-request-id".into()],
            mandatory_strip_headers: vec!["authorization".into(), "cookie".into()],
            redact_query_keys: vec!["token".into(), "api_key".into()],
            omit_body: false,
            redact_json_pointers: vec!["/password".into(), "/user/ssn".into()],
            require_replacement_identity: false,
            max_body_bytes: Some(8192),
            max_timeout_ms: Some(1500),
            enforce_on_gateway_api_mirrors: true,
        };
        // Even if tenant tries to put `authorization` inside allow_headers, platform
        // `mandatory_strip_headers` MUST still strip it unconditionally.
        let tenant_guard = MirrorGuard {
            allow_headers: vec![
                "authorization".into(),
                "content-type".into(),
                "x-request-id".into(),
            ],
            ..MirrorGuard::default()
        };
        let eff_guard = platform_policy.apply_to_guard(Some(tenant_guard)).unwrap();

        let mut route = Route::for_test("app.test", PathMatch::GatewayPrefix("/".into()));
        route.settings.experiment.mirror_guard = Some(eff_guard.clone());
        route.settings.gateway = Some(crate::gateway::Policy {
            mirrors: vec![
                crate::gateway::routes::MirrorPolicy {
                    backend: Some("gateway:uid1:shadow/query-v2:8080".into()),
                    numerator: 1,
                    denominator: 1,
                },
                crate::gateway::routes::MirrorPolicy {
                    backend: Some("gateway:uid1:prod/payments:8080".into()),
                    numerator: 1,
                    denominator: 1,
                },
            ],
            ..crate::gateway::Policy::default()
        });
        let route = Arc::new(route);

        // 1. Valid JSON request: sensitive headers stripped, query keys redacted, JSON fields redacted,
        // non-allowlisted target (`prod/payments`) blocked so only 1 shadow request arrives.
        let payload = br#"{"query":"select 1","password":"secret","user":{"ssn":"123-45-6789"}}"#;
        let mut hdr = http::Request::builder()
            .method("POST")
            .uri("/api/v1/search?token=tok-1&q=hello&api_key=k9")
            .header("host", "app.test")
            .header("authorization", "Bearer prod-user-jwt")
            .header("cookie", "sid=supersecret")
            .header("content-type", "application/json")
            .header("x-request-id", "req-42")
            .header("content-length", payload.len().to_string())
            .body(())
            .unwrap()
            .into_parts()
            .0;
        let mut ctx = proxy.new_ctx();
        ctx.snapshot = Some(snap.clone());
        ctx.route = Some(route.clone());
        ctx.request.method = "POST".into();
        ctx.request.path = "/api/v1/search".into();
        proxy.prepare_mirror_headers(&mut hdr, &mut ctx, false, false);
        assert_eq!(
            ctx.mirror.as_ref().unwrap().targets.len(),
            1,
            "disallowed target prod/payments must be blocked at runtime"
        );
        feed(&mut ctx.mirror, Some(&Bytes::from_static(payload)), true);

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while captured.lock().await.is_empty() && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let first = captured.lock().await[0].clone();
        let (head, body_str) = first.split_once("\r\n\r\n").unwrap();
        let head_lower = head.to_ascii_lowercase();
        assert!(
            head.starts_with(
                "POST /api/v1/search?token=%5BREDACTED%5D&q=hello&api_key=%5BREDACTED%5D HTTP/1.1"
            ),
            "query credentials must be redacted: {head}"
        );
        assert!(
            !head_lower.contains("\r\nauthorization:") && !head_lower.contains("\r\ncookie:"),
            "mandatory_strip_headers must override tenant allowHeaders: {head}"
        );
        assert!(head_lower.contains("x-request-id: req-42"), "{head}");
        assert!(
            head_lower.contains("x-rgnix-mirror-classification: sanitized-shadow"),
            "{head}"
        );
        assert!(
            head_lower.contains("x-rgnix-mirror-readonly: true"),
            "{head}"
        );
        let parsed: serde_json::Value = serde_json::from_str(body_str).unwrap();
        assert_eq!(parsed["query"], "select 1");
        assert_eq!(parsed["password"], "[REDACTED]");
        assert_eq!(parsed["user"]["ssn"], "[REDACTED]");

        // 2. Non-JSON body when `redact_json_pointers` is set MUST fail closed (skipped, never forwarded).
        let mut hdr_bad = http::Request::builder()
            .method("POST")
            .uri("/api/v1/search")
            .header("host", "app.test")
            .header("content-type", "text/plain")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        let mut ctx_bad = proxy.new_ctx();
        ctx_bad.snapshot = Some(snap.clone());
        ctx_bad.route = Some(route.clone());
        ctx_bad.request.method = "POST".into();
        ctx_bad.request.path = "/api/v1/search".into();
        proxy.prepare_mirror_headers(&mut hdr_bad, &mut ctx_bad, false, false);
        feed(
            &mut ctx_bad.mirror,
            Some(&Bytes::from_static(b"raw-unparsed-secret")),
            true,
        );
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(
            captured.lock().await.len(),
            1,
            "non-JSON body with redact_json_pointers must fail closed and not forward"
        );

        // 3. `omit_body: true` sends an empty body even when payload exceeds `max_body_bytes`.
        let mut omit_guard = eff_guard;
        omit_guard.omit_body = true;
        omit_guard.max_body_bytes = 8;
        let mut omit_route = (*route).clone();
        omit_route.settings.experiment.mirror_guard = Some(omit_guard);
        let mut hdr_omit = http::Request::builder()
            .method("POST")
            .uri("/api/v1/search?q=omit")
            .header("host", "app.test")
            .header("content-length", "32")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        let mut ctx_omit = proxy.new_ctx();
        ctx_omit.snapshot = Some(snap);
        ctx_omit.route = Some(Arc::new(omit_route));
        ctx_omit.request.method = "POST".into();
        ctx_omit.request.path = "/api/v1/search".into();
        proxy.prepare_mirror_headers(&mut hdr_omit, &mut ctx_omit, false, false);
        feed(
            &mut ctx_omit.mirror,
            Some(&Bytes::from_static(b"01234567890123456789012345678901")),
            true,
        );
        let deadline2 = std::time::Instant::now() + Duration::from_secs(2);
        while captured.lock().await.len() < 2 && std::time::Instant::now() < deadline2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let second = captured.lock().await[1].clone();
        let (_, body2) = second.split_once("\r\n\r\n").unwrap();
        assert!(
            body2.is_empty(),
            "omit_body: true must forward empty body, got {body2:?}"
        );
    }

    #[test]
    fn mirror_max_body_bytes_allows_up_to_1_mib_without_silent_256k_clamp() {
        assert_eq!(max_mirror_body_bytes(), 1024 * 1024);
        assert_eq!(default_gw_mirror_body_bytes(), 64 * 1024);
        assert_eq!(default_gw_mirror_timeout_ms(), 500);
        assert_eq!(default_forensic_mirror_body_bytes(), 256 * 1024);
        assert_eq!(default_forensic_mirror_timeout_ms(), 5000);
    }
}

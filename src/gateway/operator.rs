//! Multi-Gateway Auto-Provisioning Operator (`rgnix operator`).
use super::{CONTROLLER, references::*, status::condition};
use crate::runtime::ShutdownWatch;
use anyhow::{Context, Result, ensure};
use futures::StreamExt;
use k8s_openapi::api::{apps::v1::Deployment, core::v1::Service};
use kube::runtime::{
    WatchStreamExt,
    watcher::{self, Event},
};
use kube::{Api, Client, ResourceExt, api::*, core::DynamicObject as Dyn};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::{borrow::Cow, collections::*, sync::*, time::Duration};
const FM: &str = "rgnix-operator";
const A0: &str = "0.0.0.0:";
const GN: &str = "gateway.networking.k8s.io/gateway-name";
type Opts = OperatorOptions;
macro_rules! j {
    ({ $($k:literal : $v:tt),* $(,)? }) => {{ let mut m = Map::new(); $(m.insert(String::from($k), j!($v));)* Value::Object(m) }};
    ([ $($v:tt),* $(,)? ]) => { Value::Array(vec![$(j!($v)),*]) };
    (@ $a:expr; $($v:tt),* $(,)?) => {{ $($a.push(j!($v));)* }};
    (@m $m:expr; $($k:expr => $v:tt),* $(,)?) => {{ $($m.insert(String::from($k), j!($v));)* }};
    (@f $a:expr, $k:literal, $it:expr) => {{ for v in $it { $a.push($k.into()); $a.push(Value::from(v)); } }};
    ($v:expr) => { Value::from($v) };
}
#[derive(Clone, Debug)]
pub struct OperatorOptions {
    pub watch_namespaces: Vec<String>,
    pub data_plane_image: String,
    pub service_account: String,
    pub replicas: i32,
    pub service_type: String,
    pub admin_port: u16,
    pub extra_args: Vec<String>,
}
impl Default for OperatorOptions {
    fn default() -> Self {
        let img = format!("ghcr.io/samuelsupe/rgnix:{}", env!("CARGO_PKG_VERSION"));
        Self {
            watch_namespaces: vec![],
            data_plane_image: img,
            service_account: "rgnix-dataplane".into(),
            replicas: 2,
            service_type: "LoadBalancer".into(),
            admin_port: 9090,
            extra_args: vec![],
        }
    }
}
impl OperatorOptions {
    pub fn validate(&self) -> Result<()> {
        let ok = |s: &str, lo: u8| !s.bytes().any(|b| b < lo || b == 0x7f);
        let own = "--gateway --publish-service --http-listen --https-listen --http-port --https-port --admin --gateway-extra-ports --watch-namespace --report-replicas";
        let eq = |a: &str, f: &str| a == f || a.strip_prefix(f).is_some_and(|r| r.starts_with('='));
        let bad = |a: &String| !ok(a, b' ') || own.split_whitespace().any(|f| eq(a, f));
        let st = ["LoadBalancer", "ClusterIP", "NodePort"].contains(&self.service_type.as_str());
        let a = !self.data_plane_image.is_empty() && ok(&self.data_plane_image, b'!');
        let b = crate::tenancy::dns_subdomain_name(&self.service_account) && self.admin_port > 0;
        let x = !self.extra_args.iter().any(bad);
        ensure!(a && b && st && x, "bad");
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListenerPortPlan {
    pub protocol: String,
    pub external_port: u16,
    pub container_port: u16,
    pub port_name: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayPortPlan {
    pub http_port: u16,
    pub https_port: u16,
    pub http_container_port: u16,
    pub https_container_port: u16,
    pub extra_port_flags: Vec<String>,
    pub ports: Vec<ListenerPortPlan>,
}
fn nsf(w: &Dyn) -> &str {
    w.metadata.namespace.as_deref().unwrap_or("default")
}
fn gcn(w: &Dyn) -> &str {
    text(&w.data["spec"], "gatewayClassName", "")
}
fn dec(mut n: u16, b: &mut [u8; 5]) -> &str {
    let mut i = 5;
    while i == 5 || n > 0 {
        i -= 1;
        (b[i], n) = (b'0' + (n % 10) as u8, n / 10);
    }
    std::str::from_utf8(&b[i..]).unwrap()
}
pub fn compute_listener_bindings(gw: &Dyn) -> GatewayPortPlan {
    compute_listener_bindings_with_admin(gw, 9090)
}
pub fn compute_listener_bindings_with_admin(gw: &Dyn, admin: u16) -> GatewayPortPlan {
    let ups = ["HTTP", "HTTPS", "TCP", "TLS"];
    let los = ["http", "https", "tcp", "tls"];
    let mut bp = Vec::<(u16, usize)>::with_capacity(8);
    let ls = gw.data["spec"]["listeners"].as_array();
    for l in ls.into_iter().flatten() {
        let p = u16::try_from(l["port"].as_u64().unwrap_or(0)).unwrap_or(0);
        let pr = text(l, "protocol", "");
        let ok_t = text(&l["tls"], "mode", "Terminate") == "Passthrough";
        let i = ups.iter().position(|u| pr.eq_ignore_ascii_case(u));
        if let Some(i) = i.filter(|&i| p > 0 && (i != 3 || ok_t) && !bp.iter().any(|x| x.0 == p)) {
            bp.push((p, i));
        }
    }
    let pick = |w: usize, p: u16, ex: u16| {
        let h = bp.iter().find(|x| x.0 == p && x.1 == w);
        let h = h.or_else(|| bp.iter().find(|x| x.1 == w));
        let bad = |q: u16| q == ex || bp.iter().any(|x| x.0 == q);
        let st = sel(bad(p), 18080, p);
        h.map_or_else(|| (st..=u16::MAX).find(|&q| !bad(q)).unwrap_or(p), |x| x.0)
    };
    let (hp, hc) = (pick(0, 80, 0), sel(admin == 8080, 8081, 8080));
    let (sp, sc) = (pick(1, 443, hp), sel(admin == 8443, 8444, 8443));
    bp.is_empty().then(|| bp.push((hp, 0)));
    let (mut nx, mut ex, mut ports) = (Some(18000u16), vec![], Vec::with_capacity(bp.len()));
    let (mut b1, mut b2) = ([0; 5], [0; 5]);
    let mut nxt = || {
        let p = nx.and_then(|n| sel(n == admin, n.checked_add(1), Some(n)))?;
        nx = p.checked_add(1);
        Some(p)
    };
    for (ext, i) in bp {
        let pri = (i == 0 && ext == hp) || (i == 1 && ext == sp);
        let cp_o = pri.then_some(sel(i == 0, hc, sc)).or_else(&mut nxt);
        let Some(cp) = cp_o else { break };
        let (e, c) = (dec(ext, &mut b1), dec(cp, &mut b2));
        (!pri).then(|| ex.push([los[i], ":", e, "=", A0, c].concat()));
        ports.push(ListenerPortPlan {
            protocol: ups[i].into(),
            external_port: ext,
            container_port: cp,
            port_name: [los[i], "-", e].concat(),
        });
    }
    GatewayPortPlan {
        http_port: hp,
        https_port: sp,
        http_container_port: hc,
        https_container_port: sc,
        extra_port_flags: ex,
        ports,
    }
}
fn k8s_token(raw: &str, lbl: bool) -> Cow<'_, str> {
    if !lbl && raw.len() <= 54 && crate::tenancy::namespace_name(raw) {
        return Cow::Owned(["rgnix-gw-", raw].concat());
    }
    let ok = |c: char| c.is_ascii_alphanumeric() || (lbl && matches!(c, '-' | '_' | '.'));
    let (b, n) = (raw.as_bytes(), raw.len());
    let ea = n > 0 && b[0].is_ascii_alphanumeric() && b[n - 1].is_ascii_alphanumeric();
    if lbl && n <= 63 && ea && raw.chars().all(ok) {
        return Cow::Borrowed(raw);
    }
    let d = Sha256::digest(b);
    let h = u32::from_be_bytes([d[0], d[1], d[2], d[3]]);
    let ch = |c: char| sel(c.is_ascii_alphanumeric(), c.to_ascii_lowercase(), '-');
    let f = |c: char| if lbl { ok(c).then_some(c) } else { Some(ch(c)) };
    let s: String = raw.chars().filter_map(f).take(sel(lbl, 54, 45)).collect();
    let t = s.trim_matches(|c: char| !c.is_ascii_alphanumeric());
    let (p, sep) = (sel(lbl, "", "rgnix-gw-"), sel(t.is_empty(), "", "-"));
    Cow::Owned(format!("{p}{t}{sep}{h:08x}"))
}
pub fn managed_resource_name(gw: &str) -> String {
    k8s_token(gw, false).into_owned()
}
fn static_subs() -> &'static [Value; 6] {
    static SUBS: OnceLock<[Value; 6]> = OnceLock::new();
    SUBS.get_or_init(|| {
        let env = |n: &str, f: &str| j!({"name": n, "valueFrom": {"fieldRef": {"fieldPath": f}}});
        let prb = |p: &str, i: u8, d: u8| j!({"httpGet": {"path": p, "port": 9090u16}, "initialDelaySeconds": i, "periodSeconds": d});
        [
            j!([(env("POD_NAME", "metadata.name")), (env("POD_IP", "status.podIP"))]),
            j!({"limits": {"memory": "512Mi"}, "requests": {"cpu": "100m", "memory": "128Mi"}}),
            j!({"allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}, "readOnlyRootFilesystem": true}),
            j!({"runAsNonRoot": true, "seccompProfile": {"type": "RuntimeDefault"}}),
            prb("/healthz", 5, 10),
            prb("/readyz", 2, 5),
        ]
    })
}
fn render(g: &Dyn, o: &Opts, dep: bool, svc: bool) -> (Value, Value) {
    let (ns, gw) = (nsf(g), g.metadata.name.as_deref().unwrap_or(""));
    let (res, lbl) = (k8s_token(gw, false), k8s_token(gw, true));
    let plan = compute_listener_bindings_with_admin(g, o.admin_port);
    let inf = &g.data["spec"]["infrastructure"];
    let smap = |k: &str, f: bool| -> Map<String, Value> {
        let pfx =
            |s: &str| s.starts_with("gateway.networking.k8s.io/") || s.starts_with("rgnix.io/");
        let keep = |(k, v): (&String, &Value)| {
            (!(f && pfx(k))).then(|| v.as_str().map(|s| (k.clone(), s.into())))?
        };
        inf[k]
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(keep)
            .collect()
    };
    let (mut lm, anns) = (smap("labels", true), smap("annotations", false));
    j!(@m lm; "app.kubernetes.io/managed-by" => FM, "app.kubernetes.io/name" => "rgnix", GN => (lbl.as_ref()), "rgnix.io/gateway-name" => (lbl.as_ref()));
    let uid = g.metadata.uid.as_deref().filter(|u| !u.is_empty());
    let own = uid.map(|u| j!([{"apiVersion": "gateway.networking.k8s.io/v1", "blockOwnerDeletion": true, "controller": true, "kind": "Gateway", "name": gw, "uid": u}]));
    let mut tm = Map::from_iter([("labels".into(), Value::Object(lm))]);
    (!anns.is_empty()).then(|| tm.insert("annotations".into(), Value::Object(anns)));
    let tpl_m = dep.then(|| Value::Object(tm.clone()));
    j!(@m tm; "name" => (res.as_ref()), "namespace" => ns);
    tm.extend(own.map(|ow| ("ownerReferences".into(), ow)));
    let mut top = Some(Value::Object(tm));
    let sm = j!({"app.kubernetes.io/name": "rgnix", "gateway.networking.k8s.io/gateway-name": (lbl.as_ref())});
    let (mut sv_s, mut dv, mut sv, mut b) = (Some(sm), Value::Null, Value::Null, [0; 5]);
    let n = plan.ports.len();
    let mut cp = Vec::with_capacity(sel(dep, n + 1, 0));
    let mut sp_v = Vec::with_capacity(sel(svc, n, 0));
    for p in plan.ports {
        let (c, e, n) = (p.container_port, p.external_port, p.port_name);
        dep.then(|| j!(@ cp; {"containerPort": c, "name": (n.as_str()), "protocol": "TCP"}));
        svc.then(|| j!(@ sp_v; {"name": n, "port": e, "protocol": "TCP", "targetPort": c}));
    }
    let get = |x: &mut Option<Value>| if svc { x.clone() } else { x.take() }.unwrap();
    if dep {
        let (ap, [env, res_v, csc, psc, l90, r90]) = (o.admin_port, static_subs());
        let (ef, ws) = (plan.extra_port_flags, &o.watch_namespaces);
        let cap = 16 + (ef.len() + ws.len()) * 2 + o.extra_args.len();
        let mut args = Vec::<Value>::with_capacity(cap);
        j!(@ args; "gateway", "--gateway", ([ns, "/", gw].concat()), "--publish-service", ([ns, "/", &res].concat()), "--http-listen", ([A0, dec(plan.http_container_port, &mut b)].concat()), "--https-listen", ([A0, dec(plan.https_container_port, &mut b)].concat()), "--http-port", (dec(plan.http_port, &mut b)), "--https-port", (dec(plan.https_port, &mut b)), "--admin", ([A0, dec(ap, &mut b)].concat()));
        j!(@f args, "--watch-namespace", ws.iter().map(String::as_str));
        args.push("--report-replicas".into());
        j!(@f args, "--gateway-extra-ports", ef);
        args.extend(o.extra_args.iter().map(|a| a.as_str().into()));
        j!(@ cp; {"containerPort": ap, "name": "admin", "protocol": "TCP"});
        let prb = |p: &str, i: u8, d: u8, d90: &Value| {
            let c = (ap != 9090).then(|| j!({"httpGet": {"path": p, "port": ap}, "initialDelaySeconds": i, "periodSeconds": d}));
            c.unwrap_or_else(|| d90.clone())
        };
        let (lp, rp) = (prb("/healthz", 5, 10, l90), prb("/readyz", 2, 5, r90));
        let cont = j!({"args": (Value::Array(args)), "env": (env.clone()), "image": (o.data_plane_image.as_str()), "livenessProbe": lp, "name": "rgnix", "ports": (Value::Array(cp)), "readinessProbe": rp, "resources": (res_v.clone()), "securityContext": (csc.clone())});
        let pspec = j!({"containers": [cont], "securityContext": (psc.clone()), "serviceAccountName": (o.service_account.as_str())});
        let (dm, ms) = (get(&mut top), get(&mut sv_s));
        dv = j!({"apiVersion": "apps/v1", "kind": "Deployment", "metadata": dm, "spec": {"replicas": (o.replicas.clamp(1, 100)), "selector": {"matchLabels": ms}, "template": {"metadata": (tpl_m.unwrap()), "spec": pspec}}});
    }
    svc.then(|| sv = j!({"apiVersion": "v1", "kind": "Service", "metadata": (top.unwrap()), "spec": {"ports": (Value::Array(sp_v)), "selector": (sv_s.unwrap()), "type": (o.service_type.as_str())}}));
    (dv, sv)
}
pub fn desired_manifests(gw: &Dyn, opts: &Opts) -> (Value, Value) {
    render(gw, opts, true, true)
}
pub fn desired_deployment(gw: &Dyn, opts: &Opts) -> Value {
    render(gw, opts, true, false).0
}
pub fn desired_service(gw: &Dyn, opts: &Opts) -> Value {
    render(gw, opts, false, true).1
}
pub(crate) fn gateway_status_addresses(svc: &Service) -> Vec<Value> {
    let lb = svc.status.as_ref().and_then(|s| s.load_balancer.as_ref());
    let ing = lb.and_then(|b| b.ingress.as_deref()).unwrap_or(&[]);
    let f = |i: &k8s_openapi::api::core::v1::LoadBalancerIngress| {
        let p = i.ip.as_deref().map(|v| ("IPAddress", v));
        let (t, v) = p.or_else(|| i.hostname.as_deref().map(|v| ("Hostname", v)))?;
        Some(j!({"type": t, "value": v}))
    };
    let mut a: Vec<_> = ing.iter().filter_map(f).collect();
    let ip = svc.spec.as_ref().and_then(|s| s.cluster_ip.as_deref());
    let ok = |c: &&str| a.is_empty() && !c.is_empty() && *c != "None";
    a.extend(ip.filter(ok).map(|v| j!({"type": "IPAddress", "value": v})));
    a
}
pub(crate) fn status_addresses_patch(gw: &Dyn, svc: &Service) -> Option<Value> {
    let a = gateway_status_addresses(svc);
    let cur = gw.data["status"]["addresses"].as_array();
    let diff = cur.map_or(&[][..], Vec::as_slice) != a;
    diff.then(|| j!({"status": {"addresses": (Value::Array(a))}}))
}
pub(crate) fn gateway_class_status_patch(gc: &Dyn, ok: bool) -> Option<Value> {
    let sv = sel(ok, "True", "False");
    let g = gc.metadata.generation.unwrap_or(1);
    let bad = ("InvalidParameters", "parametersRef unsupported");
    let (r, m) = sel(ok, ("Accepted", "Accepted"), bad);
    let ca = gc.data["status"]["conditions"].as_array();
    let cs = ca.map_or(&[][..], Vec::as_slice);
    let prev = cs.iter().find(|c| c["type"] == "Accepted");
    let same = |c: &Value| c["status"] == sv && c["reason"] == r && c["observedGeneration"] == g;
    (!prev.is_some_and(same)).then_some(())?;
    let mut nc = condition(gc, "Accepted", ok, r, m);
    let lt = prev.filter(|c| c["status"] == sv);
    if let Some(t) = lt.and_then(|c| c["lastTransitionTime"].as_str()) {
        nc["lastTransitionTime"] = t.into();
    }
    let keep = |c: &&Value| c["type"] != "Accepted";
    let mut out: Vec<_> = cs.iter().filter(keep).cloned().collect();
    out.push(nc);
    Some(j!({"status": {"conditions": (Value::Array(out))}}))
}
async fn reconcile_one(c: &Client, gw: &Dyn, o: &Opts, spp: &PatchParams) -> Result<()> {
    let (ns, name) = (nsf(gw), gw.name_any());
    let (res, (dep, svc_v)) = (managed_resource_name(&name), desired_manifests(gw, o));
    let pp = PatchParams::apply(FM).force();
    let da = Api::<Deployment>::namespaced(c.clone(), ns);
    da.patch(&res, &pp, &Patch::Apply(&dep)).await?;
    let sa = Api::<Service>::namespaced(c.clone(), ns);
    let svc = sa.patch(&res, &pp, &Patch::Apply(&svc_v)).await?;
    if let Some(p) = status_addresses_patch(gw, &svc) {
        let g = super::controller::resource("Gateway");
        let gwa = Api::<Dyn>::namespaced_with(c.clone(), ns, &g);
        if let Err(e) = gwa.patch_status(&name, spp, &Patch::Merge(&p)).await {
            log::warn!("operator Gateway status {ns}/{name}: {e:#}");
        }
    }
    Ok(())
}
async fn serve_health_on(lis: tokio::net::TcpListener, mut shutdown: ShutdownWatch) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            res = lis.accept() => if let Ok((mut s, _)) = res {
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf)).await.ok().and_then(Result::ok).unwrap_or(0);
                    let line = std::str::from_utf8(&buf[..n]).unwrap_or("").lines().next().unwrap_or("");
                    let ok = matches!(line.split_whitespace().nth(1), Some("/healthz" | "/readyz"));
                    let resp: &[u8] = if ok { b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n" } else { b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n" };
                    let _ = s.write_all(resp).await;
                });
            }
        }
    }
}
async fn serve_health(port: u16, shutdown: ShutdownWatch) {
    let Ok(lis) = tokio::net::TcpListener::bind(("0.0.0.0", port)).await else {
        log::warn!("operator health listener failed to bind 0.0.0.0:{port}");
        return;
    };
    serve_health_on(lis, shutdown).await;
}
pub async fn run(opts: Opts, mut shutdown: ShutdownWatch) -> Result<()> {
    opts.validate()?;
    crate::tls_policy::init_crypto_provider();
    let client = Client::try_default().await.context("init k8s client")?;
    let health = tokio::spawn(serve_health(opts.admin_port, shutdown.clone()));
    let gcr = super::controller::resource("GatewayClass");
    let gwr = super::controller::resource("Gateway");
    let gc_api = Api::<Dyn>::all_with(client.clone(), &gcr);
    let mut gc_s =
        Box::pin(watcher::watcher(gc_api.clone(), watcher::Config::default()).default_backoff());
    let mut gw_s = futures::stream::select_all(if opts.watch_namespaces.is_empty() {
        vec![Box::pin(
            watcher::watcher(
                Api::<Dyn>::all_with(client.clone(), &gwr),
                watcher::Config::default(),
            )
            .default_backoff()
            .map(|e| (None::<String>, e)),
        )
            as std::pin::Pin<
                Box<
                    dyn futures::Stream<
                            Item = (
                                Option<String>,
                                Result<Event<Dyn>, kube::runtime::watcher::Error>,
                            ),
                        > + Send,
                >,
            >]
    } else {
        opts.watch_namespaces
            .iter()
            .map(|ns| {
                let tag = ns.clone();
                Box::pin(
                    watcher::watcher(
                        Api::<Dyn>::namespaced_with(client.clone(), ns, &gwr),
                        watcher::Config::default(),
                    )
                    .default_backoff()
                    .map(move |e| (Some(tag.clone()), e)),
                )
                    as std::pin::Pin<
                        Box<
                            dyn futures::Stream<
                                    Item = (
                                        Option<String>,
                                        Result<Event<Dyn>, kube::runtime::watcher::Error>,
                                    ),
                                > + Send,
                        >,
                    >
            })
            .collect()
    });
    let (mut cls, mut ik) = (
        BTreeSet::<String>::new(),
        BTreeMap::<Option<String>, BTreeSet<(String, String)>>::new(),
    );
    let (mut gws, mut seen) = (BTreeMap::new(), BTreeMap::new());
    let mut tick = tokio::time::interval(Duration::from_secs(30));
    let spp = PatchParams::apply(FM);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            Some(res) = gc_s.next() => match res {
                Err(e) => log::warn!("operator GatewayClass watch error: {e:#}"),
                Ok(ev) => match ev {
                    Event::Apply(gc) | Event::InitApply(gc) if text(&gc.data["spec"], "controllerName", "") == CONTROLLER => {
                        let (n, ok) = (gc.name_any(), gc.data["spec"].get("parametersRef").is_none_or(Value::is_null));
                        let added = if ok { cls.insert(n.clone()) } else { cls.remove(&n); false };
                        if let Some(p) = gateway_class_status_patch(&gc, ok)
                            && let Err(e) = gc_api.patch_status(&n, &spp, &Patch::Merge(&p)).await
                        {
                            log::warn!("operator GatewayClass status {n}: {e:#}");
                        }
                        if added {
                            for gw in gws.values().filter(|w: &&Arc<Dyn>| gcn(w) == n) {
                                if let Err(e) = reconcile_one(&client, gw, &opts, &spp).await { log::warn!("operator reconcile {}/{}: {e:#}", nsf(gw), gw.name_any()); }
                            }
                        }
                    }
                    Event::Delete(gc) => _ = cls.remove(&gc.name_any()),
                    _ => {}
                },
            },
            Some((scope, res)) = gw_s.next() => match res {
                Err(e) => log::warn!("operator Gateway watch error (scope={scope:?}): {e:#}"),
                Ok(ev) => match ev {
                    Event::Init => { ik.entry(scope).or_default().clear(); }
                    Event::InitDone => {
                        let keep = ik.remove(&scope).unwrap_or_default();
                        gws.retain(|k: &(String, String), _| scope.as_deref().is_some_and(|s| k.0 != s) || keep.contains(k));
                        seen.retain(|k, _| gws.contains_key(k));
                    }
                    Event::Delete(gw) => { let k = (nsf(&gw).into(), gw.name_any()); gws.remove(&k); seen.remove(&k); }
                    Event::InitApply(gw) | Event::Apply(gw) => {
                        let n = nsf(&gw).to_owned();
                        let (k, gw) = ((n, gw.name_any()), Arc::new(gw));
                        ik.entry(scope).or_default().insert(k.clone()); gws.insert(k.clone(), gw.clone());
                        if !cls.contains(gcn(&gw)) { seen.remove(&k); continue; }
                        let gk = (gw.uid().unwrap_or_default(), gw.metadata.generation.unwrap_or(0));
                        if seen.get(&k) != Some(&gk) {
                            match reconcile_one(&client, &gw, &opts, &spp).await {
                                Ok(()) => _ = seen.insert(k, gk),
                                Err(e) => log::warn!("operator reconcile {}/{}: {e:#}", k.0, k.1),
                            }
                        }
                    }
                },
            },
            _ = tick.tick() => for gw in gws.values().filter(|w| cls.contains(gcn(w))) {
                if let Err(e) = reconcile_one(&client, gw, &opts, &spp).await { log::warn!("operator periodic reconcile {}/{}: {e:#}", nsf(gw), gw.name_any()); }
            },
        }
    }
    let _ = health.await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use kube::core::DynamicObject;
    use serde_json::json;

    #[test]
    fn provisions_multi_port_l7_and_l4_deployment_and_propagates_infrastructure_metadata() {
        let gw: DynamicObject = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {
                "name": "multi-gw",
                "namespace": "edge",
                "uid": "11111111-2222-3333-4444-555555555555"
            },
            "spec": {
                "gatewayClassName": "rgnix",
                "infrastructure": {
                    "labels": { "env": "prod", "team": "platform" },
                    "annotations": { "service.beta.kubernetes.io/aws-load-balancer-type": "nlb" }
                },
                "listeners": [
                    { "name": "http", "protocol": "HTTP", "port": 80 },
                    { "name": "http-alt", "protocol": "HTTP", "port": 8080 },
                    { "name": "https", "protocol": "HTTPS", "port": 443 },
                    { "name": "tls-pass", "protocol": "TLS", "port": 8443, "tls": { "mode": "Passthrough" } },
                    { "name": "tcp-db", "protocol": "TCP", "port": 5432 }
                ]
            }
        }))
        .unwrap();

        let opts = OperatorOptions::default();
        assert_eq!(opts.service_account, "rgnix-dataplane");
        let (deploy, svc) = desired_manifests(&gw, &opts);

        assert_eq!(
            deploy["spec"]["template"]["spec"]["serviceAccountName"],
            "rgnix-dataplane"
        );
        assert_eq!(deploy["metadata"]["name"], "rgnix-gw-multi-gw");
        assert_eq!(deploy["metadata"]["labels"]["env"], "prod");
        assert_eq!(deploy["metadata"]["labels"]["team"], "platform");
        assert_eq!(
            deploy["metadata"]["annotations"]["service.beta.kubernetes.io/aws-load-balancer-type"],
            "nlb"
        );
        assert_eq!(
            deploy["spec"]["template"]["metadata"]["labels"]["env"],
            "prod"
        );
        assert_eq!(
            deploy["metadata"]["ownerReferences"][0]["uid"],
            "11111111-2222-3333-4444-555555555555"
        );

        let args: Vec<&str> = deploy["spec"]["template"]["spec"]["containers"][0]["args"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(args.contains(&"http:8080=0.0.0.0:18000"));
        assert!(args.iter().any(|a| a.starts_with("tls:8443=0.0.0.0:")));
        assert!(args.iter().any(|a| a.starts_with("tcp:5432=0.0.0.0:")));

        assert_eq!(svc["metadata"]["labels"]["env"], "prod");
        assert_eq!(
            svc["metadata"]["annotations"]["service.beta.kubernetes.io/aws-load-balancer-type"],
            "nlb"
        );
        let svc_ports = svc["spec"]["ports"].as_array().unwrap();
        assert_eq!(svc_ports.len(), 5);
    }

    #[tokio::test]
    async fn test_e2e_regression_operator_health_probe_endpoints() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let lis = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lis.local_addr().unwrap();
        let (tx, rx) = tokio::sync::watch::channel(false);
        let h = tokio::spawn(serve_health_on(lis, rx));
        for (path, want) in [
            ("/healthz", "200 OK"),
            ("/readyz", "200 OK"),
            ("/metrics", "404 Not Found"),
        ] {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let mut out = Vec::new();
            s.read_to_end(&mut out).await.unwrap();
            let txt = String::from_utf8_lossy(&out);
            assert!(txt.contains(want), "path={path} got={txt:?}");
        }
        let _ = tx.send(true);
        h.await.unwrap();
    }
}

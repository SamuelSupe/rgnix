//! Multi-Gateway Auto-Provisioning Operator (`rgnix operator`).
use super::{
    CONTROLLER,
    proxy_config::{
        PROXY_CONFIG_KIND, ProxyConfigSpec, parse_gateway_class_parameters_ref,
        parse_gateway_parameters_ref,
    },
    references::*,
    status::condition,
};
use crate::ingress::k8s::{LeaseOutcome, claim_lease_raw};
use crate::runtime::ShutdownWatch;
use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use futures::StreamExt;
use k8s_openapi::api::{
    apps::v1::Deployment, autoscaling::v2::HorizontalPodAutoscaler, core::v1::Service,
    policy::v1::PodDisruptionBudget,
};
use kube::runtime::{
    WatchStreamExt,
    watcher::{self, Event},
};
use kube::{Api, Client, ResourceExt, api::*, core::DynamicObject as Dyn};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    collections::*,
    pin::Pin,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{task::JoinSet, time::Instant};

const FM: &str = "rgnix-operator";
const GN: &str = "gateway.networking.k8s.io/gateway-name";
const DEFAULT_LEASE_NAME: &str = "rgnix-operator-leader";
const DEFAULT_LEASE_DURATION_SECS: i32 = 30;
const DEFAULT_LEASE_RENEW_SECS: u64 = 10;
const DEFAULT_LEASE_TIMEOUT_SECS: u64 = 5;
const DEFAULT_RESYNC_SECS: u64 = 30;
const DEFAULT_MAX_QUEUE_KEYS: usize = 4096;
const DEFAULT_MAX_CONCURRENT_RECONCILES: usize = 4;
const DEFAULT_HEARTBEAT_STALL_SECS: i64 = 60;
const DEFAULT_CRD_REPROBE_SECS: u64 = 30;

fn operator_lease_duration_secs() -> i32 {
    crate::runtime::env_parse_opt_clamped("RGNIX_OPERATOR_LEASE_DURATION_SECS", 5i32, 300)
        .or_else(|| crate::runtime::env_parse_opt_clamped("RGNIX_LEASE_DURATION_SECS", 5i32, 300))
        .unwrap_or(DEFAULT_LEASE_DURATION_SECS)
}

fn operator_lease_renew() -> Duration {
    Duration::from_secs(
        crate::runtime::env_parse_opt_clamped("RGNIX_OPERATOR_LEASE_RENEW_SECS", 1u64, 120)
            .or_else(|| crate::runtime::env_parse_opt_clamped("RGNIX_LEASE_RENEW_SECS", 1u64, 120))
            .unwrap_or(DEFAULT_LEASE_RENEW_SECS),
    )
}

fn operator_lease_timeout() -> Duration {
    Duration::from_secs(
        crate::runtime::env_parse_opt_clamped("RGNIX_OPERATOR_LEASE_TIMEOUT_SECS", 1u64, 60)
            .or_else(|| {
                crate::runtime::env_parse_opt_clamped("RGNIX_K8S_API_TIMEOUT_SECS", 1u64, 60)
            })
            .unwrap_or(DEFAULT_LEASE_TIMEOUT_SECS),
    )
}

fn operator_resync_interval() -> Duration {
    Duration::from_secs(crate::runtime::env_parse_clamped(
        "RGNIX_OPERATOR_RESYNC_SECS",
        DEFAULT_RESYNC_SECS,
        5,
        3600,
    ))
}

fn operator_max_queue_keys() -> usize {
    crate::runtime::env_parse_clamped(
        "RGNIX_OPERATOR_MAX_QUEUE_KEYS",
        DEFAULT_MAX_QUEUE_KEYS,
        64,
        65_536,
    )
}

fn operator_max_concurrent_reconciles() -> usize {
    crate::runtime::env_parse_clamped(
        "RGNIX_OPERATOR_MAX_CONCURRENT_RECONCILES",
        DEFAULT_MAX_CONCURRENT_RECONCILES,
        1,
        64,
    )
}

fn operator_heartbeat_stall_secs() -> i64 {
    crate::runtime::env_parse_clamped(
        "RGNIX_OPERATOR_HEARTBEAT_STALL_SECS",
        DEFAULT_HEARTBEAT_STALL_SECS,
        10,
        600,
    )
}

fn operator_crd_reprobe_interval() -> Duration {
    Duration::from_secs(crate::runtime::env_parse_clamped(
        "RGNIX_OPERATOR_CRD_REPROBE_SECS",
        DEFAULT_CRD_REPROBE_SECS,
        5,
        600,
    ))
}

fn format_listen_addr(host: &str, port: u16) -> String {
    let trimmed = host.trim();
    let bare = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if bare.contains(':') {
        format!("[{bare}]:{port}")
    } else {
        format!("{bare}:{port}")
    }
}

type Opts = OperatorOptions;
type GwKey = (String, String);

macro_rules! j {
    ({ $($k:literal : $v:tt),* $(,)? }) => {{ #[allow(unused_mut)] let mut m = Map::new(); $(m.insert(String::from($k), j!($v));)* Value::Object(m) }};
    ([ $($v:tt),* $(,)? ]) => { Value::Array(vec![$(j!($v)),*]) };
    (@ $a:expr; $($v:tt),* $(,)?) => {{ $($a.push(j!($v));)* }};
    (@m $m:expr; $($k:expr => $v:tt),* $(,)?) => {{ $($m.insert(String::from($k), j!($v));)* }};
    (@f $a:expr, $k:literal, $it:expr) => {{ for v in $it { $a.push($k.into()); $a.push(Value::from(v)); } }};
    ($v:expr) => { Value::from($v) };
}

fn now_unix_secs() -> i64 {
    crate::controls::now_unix_secs()
}

/// Optional post-render hook invoked by `rgnix operator` before applying generated
/// Deployment, Service, PodDisruptionBudget, and HorizontalPodAutoscaler manifests.
///
/// Downstream distributions can inject sidecars, initContainers, mesh annotations,
/// cloud-specific Service fields, or custom labels without forking `operator.rs`.
pub trait ManifestMutator: Send + Sync {
    fn mutate(&self, gateway: &Dyn, resources: &mut DesiredGatewayResources) -> Result<()>;
}

#[derive(Clone, Debug)]
pub struct OperatorOptions {
    pub watch_namespaces: Vec<String>,
    pub data_plane_image: String,
    pub data_plane_image_pull_policy: Option<String>,
    pub data_plane_image_pull_secrets: Vec<String>,
    pub data_plane_listen_host: String,
    pub service_account: String,
    pub replicas: i32,
    pub service_type: String,
    pub admin_port: u16,
    pub admin_listen: Option<std::net::SocketAddr>,
    pub extra_args: Vec<String>,
    pub report_replicas: bool,
    pub lease_namespace: Option<String>,
    pub lease_name: String,
    pub identity: Option<String>,
    pub isolate_data_plane_namespace: bool,
    pub secret_label_selector: Option<String>,
    /// Optional explicit Secret names forwarded to provisioned data-plane Pods as
    /// `--allowed-secret-name=<NAME>` so `rbac.allowedSecretNames` Roles work without
    /// collection Secret `LIST`/`WATCH`.
    pub allowed_secret_names: Vec<String>,
    /// Optional binary name executed in `preStop` `drain-wait` hooks (defaults to `"rgnix"`).
    pub data_plane_binary_name: Option<String>,
    /// Optional GatewayClass `spec.controllerName` override (defaults to `rgnix.io/gateway-controller`).
    pub controller_name: Option<String>,
    /// Optional Server-Side Apply fieldManager & `managed-by` label override (defaults to `rgnix-operator`).
    pub field_manager: Option<String>,
    /// Optional XDP/eBPF ban Unix socket path forwarded to provisioned data-plane Pods (`--ebpf-ban-socket`)
    /// together with a `hostPath` (`DirectoryOrCreate`) mount of its parent directory.
    pub data_plane_ebpf_ban_socket: Option<String>,
}

impl Default for OperatorOptions {
    fn default() -> Self {
        let img = format!("ghcr.io/samuelsupe/rgnix:{}", env!("CARGO_PKG_VERSION"));
        Self {
            watch_namespaces: vec![],
            data_plane_image: img,
            data_plane_image_pull_policy: None,
            data_plane_image_pull_secrets: vec![],
            data_plane_listen_host: "0.0.0.0".into(),
            service_account: "rgnix-dataplane".into(),
            replicas: 2,
            service_type: "LoadBalancer".into(),
            admin_port: 9090,
            admin_listen: None,
            extra_args: vec![],
            report_replicas: true,
            lease_namespace: None,
            lease_name: DEFAULT_LEASE_NAME.into(),
            identity: None,
            isolate_data_plane_namespace: false,
            secret_label_selector: None,
            allowed_secret_names: vec![],
            data_plane_binary_name: None,
            controller_name: None,
            field_manager: None,
            data_plane_ebpf_ban_socket: None,
        }
    }
}

impl OperatorOptions {
    pub fn effective_controller_name(&self) -> &str {
        self.controller_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(CONTROLLER)
    }

    pub fn effective_field_manager(&self) -> &str {
        self.field_manager
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(FM)
    }

    pub fn effective_data_plane_binary_name(&self) -> &str {
        self.data_plane_binary_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("rgnix")
    }

    pub fn resolved_admin_listen(&self) -> std::net::SocketAddr {
        self.admin_listen.unwrap_or_else(|| {
            std::net::SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, self.admin_port))
        })
    }

    pub fn validate(&self) -> Result<()> {
        let ok = |s: &str, lo: u8| !s.bytes().any(|b| b < lo || b == 0x7f);
        let bad = |a: &String| super::proxy_config::is_disallowed_operator_extra_arg(a);
        let st = ["LoadBalancer", "ClusterIP", "NodePort"].contains(&self.service_type.as_str());
        let a = !self.data_plane_image.is_empty() && ok(&self.data_plane_image, b'!');
        let pp_ok = self
            .data_plane_image_pull_policy
            .as_deref()
            .is_none_or(|p| matches!(p, "Always" | "IfNotPresent" | "Never"));
        let ps_ok = self.data_plane_image_pull_secrets.len() <= 32
            && self
                .data_plane_image_pull_secrets
                .iter()
                .all(|s| crate::tenancy::dns_subdomain_name(s));
        let lh_ok = super::proxy_config::validate_listen_host(&self.data_plane_listen_host).is_ok();
        let b = crate::tenancy::dns_subdomain_name(&self.service_account) && self.admin_port > 0;
        let ln = crate::tenancy::dns_subdomain_name(&self.lease_name);
        let lns = self
            .lease_namespace
            .as_deref()
            .is_none_or(crate::tenancy::namespace_name);
        let id_ok = self
            .identity
            .as_deref()
            .is_none_or(|id| !id.is_empty() && id.len() <= 253 && ok(id, b'!'));
        let cn_ok = self
            .controller_name
            .as_deref()
            .is_none_or(|cn| super::validate_controller_name(cn).is_ok());
        let fm_ok = self.field_manager.as_deref().is_none_or(|fm| {
            !fm.is_empty() && fm.len() <= 63 && crate::tenancy::dns_subdomain_name(fm)
        });
        ensure!(cn_ok, "invalid operator controller_name");
        ensure!(fm_ok, "invalid operator field_manager");
        let sel_ok = self
            .secret_label_selector
            .as_deref()
            .is_none_or(|s| crate::gateway::controller::validate_secret_label_selector(s).is_ok());
        let ban_ok = self.data_plane_ebpf_ban_socket.as_deref().is_none_or(|p| {
            p.starts_with('/')
                && !p.ends_with('/')
                && p.len() <= 256
                && p.rfind('/').is_some_and(|idx| idx > 0)
                && !p.split('/').any(|seg| seg == ".." || seg == ".")
                && !p.bytes().any(|b| b < 0x20 || b == 0x7f)
        });
        ensure!(ban_ok, "invalid operator data_plane_ebpf_ban_socket");
        let x = !self.extra_args.iter().any(bad);
        ensure!(
            a && pp_ok && ps_ok && lh_ok && b && st && ln && lns && id_ok && sel_ok && x,
            "bad"
        );
        Ok(())
    }

    pub(crate) fn resolved_lease_namespace(&self) -> String {
        if let Some(ns) = self.lease_namespace.as_deref().filter(|s| !s.is_empty()) {
            return ns.to_owned();
        }
        if let Ok(ns) = std::env::var("POD_NAMESPACE") {
            let trimmed = ns.trim();
            if crate::tenancy::namespace_name(trimmed) {
                return trimmed.to_owned();
            }
        }
        if let Ok(raw) =
            std::fs::read_to_string("/var/run/secrets/kubernetes.io/serviceaccount/namespace")
        {
            let trimmed = raw.trim();
            if crate::tenancy::namespace_name(trimmed) {
                return trimmed.to_owned();
            }
        }
        "default".into()
    }

    pub(crate) fn resolved_identity(&self) -> String {
        if let Some(id) = self.identity.as_deref().filter(|s| !s.is_empty()) {
            return id.to_owned();
        }
        if let Ok(pod) = std::env::var("POD_NAME") {
            let trimmed = pod.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
        format!("rgnix-operator-{}", std::process::id())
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

/// Complete set of child Kubernetes manifests provisioned for a single Gateway.
#[derive(Clone, Debug, PartialEq)]
pub struct DesiredGatewayResources {
    pub deployment: Value,
    pub service: Value,
    pub pdb: Option<Value>,
    pub hpa: Option<Value>,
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

fn has_any_supported_listener(gw: &Dyn) -> bool {
    gw.data["spec"]["listeners"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|l| {
            let p = u16::try_from(l["port"].as_u64().unwrap_or(0)).unwrap_or(0);
            let pr = text(l, "protocol", "");
            let pass = pr == "TLS" && text(&l["tls"], "mode", "Terminate") == "Passthrough";
            p > 0 && (matches!(pr, "HTTP" | "HTTPS" | "TCP") || pass)
        })
}

fn gateway_rejection_status_patch(
    gw: &Dyn,
    acc_reason: &str,
    acc_msg: &str,
    prog_reason: &str,
    prog_msg: &str,
    listeners: Option<Vec<Value>>,
) -> Value {
    let cs = gw.data["status"]["conditions"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    let make_cond = |ty: &str, reason: &str, msg: &str| {
        let mut c = condition(gw, ty, false, reason, msg);
        if let Some(prev) = cs
            .iter()
            .find(|p| p["type"] == ty && p["status"] == "False")
            && let Some(t) = prev["lastTransitionTime"].as_str()
        {
            c["lastTransitionTime"] = t.into();
        }
        c
    };
    let conds = vec![
        make_cond("Accepted", acc_reason, acc_msg),
        make_cond("Programmed", prog_reason, prog_msg),
    ];
    let mut status = Map::from_iter([("conditions".into(), Value::Array(conds))]);
    if let Some(ls) = listeners {
        status.insert("listeners".into(), Value::Array(ls));
    }
    j!({"status": (Value::Object(status))})
}

fn unsupported_listeners_status(gw: &Dyn) -> Vec<Value> {
    let ls = gw.data["spec"]["listeners"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    ls.iter()
        .map(|l| {
            let name = text(l, "name", "");
            let pr = text(l, "protocol", "");
            let bad_p = !matches!(pr, "HTTP" | "HTTPS" | "TLS" | "TCP");
            let reason = sel(bad_p, "UnsupportedProtocol", "UnsupportedValue");
            let conds = vec![
                condition(gw, "Accepted", false, reason, reason),
                condition(
                    gw,
                    "ResolvedRefs",
                    true,
                    "ResolvedRefs",
                    "References resolved",
                ),
                condition(gw, "Programmed", false, "Invalid", reason),
            ];
            j!({
                "name": name,
                "supportedKinds": [],
                "attachedRoutes": 0,
                "conditions": (Value::Array(conds))
            })
        })
        .collect()
}

pub fn compute_listener_bindings(gw: &Dyn) -> GatewayPortPlan {
    compute_listener_bindings_with_admin(gw, 9090)
}

pub fn compute_listener_bindings_with_admin(gw: &Dyn, admin: u16) -> GatewayPortPlan {
    compute_listener_bindings_with_options(gw, admin, "0.0.0.0", None, None, None)
}

pub fn compute_listener_bindings_with_options(
    gw: &Dyn,
    admin: u16,
    listen_host: &str,
    http_container_port: Option<u16>,
    https_container_port: Option<u16>,
    extra_port_base: Option<u16>,
) -> GatewayPortPlan {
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
    let (hp, hc) = (
        pick(0, 80, 0),
        http_container_port
            .filter(|&p| p > 0 && p != admin)
            .unwrap_or_else(|| (8080..=u16::MAX).find(|&p| p != admin).unwrap_or(8080)),
    );
    let (sp, sc) = (
        pick(1, 443, hp),
        https_container_port
            .filter(|&p| p > 0 && p != admin && p != hc)
            .unwrap_or_else(|| {
                (8443..=u16::MAX)
                    .find(|&p| p != admin && p != hc)
                    .unwrap_or(8443)
            }),
    );
    bp.is_empty().then(|| bp.push((hp, 0)));
    let (mut nx, mut ex, mut ports) = (
        Some(extra_port_base.unwrap_or(18000)),
        vec![],
        Vec::with_capacity(bp.len()),
    );
    let mut b1 = [0; 5];
    let mut nxt = || {
        let mut p = nx?;
        while p == admin || p == hc || p == sc {
            p = p.checked_add(1)?;
        }
        nx = p.checked_add(1);
        Some(p)
    };
    for (ext, i) in bp {
        let pri = (i == 0 && ext == hp) || (i == 1 && ext == sp);
        let cp_o = pri.then_some(sel(i == 0, hc, sc)).or_else(&mut nxt);
        let Some(cp) = cp_o else { break };
        let e = dec(ext, &mut b1);
        if !pri {
            ex.push(format!(
                "{}:{e}={}",
                los[i],
                format_listen_addr(listen_host, cp)
            ));
        }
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

fn static_subs() -> &'static [Value; 5] {
    static SUBS: OnceLock<[Value; 5]> = OnceLock::new();
    SUBS.get_or_init(|| {
        let prb = |p: &str, i: u8, d: u8| j!({"httpGet": {"path": p, "port": 9090u16}, "initialDelaySeconds": i, "periodSeconds": d});
        [
            j!({"limits": {"memory": "512Mi"}, "requests": {"cpu": "100m", "memory": "128Mi"}}),
            j!({"allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}, "readOnlyRootFilesystem": true}),
            j!({"runAsNonRoot": true, "seccompProfile": {"type": "RuntimeDefault"}}),
            prb("/healthz", 5, 10),
            prb("/readyz/synced", 2, 5),
        ]
    })
}

fn build_pod_env(extra_env: &[Value]) -> Value {
    let field_ref = |n: &str, f: &str| j!({"name": n, "valueFrom": {"fieldRef": {"fieldPath": f}}});
    let mut pod_env = vec![
        field_ref("POD_NAME", "metadata.name"),
        field_ref("POD_NAMESPACE", "metadata.namespace"),
        field_ref("POD_IP", "status.podIP"),
    ];
    for name in crate::telemetry::experiments::ENV
        .iter()
        .copied()
        .chain(["RGNIX_K8S_CLUSTER_DOMAIN", "KUBERNETES_CLUSTER_DOMAIN"])
    {
        if let Ok(value) = std::env::var(name)
            && !value.is_empty()
        {
            pod_env.push(j!({"name": name, "value": value}));
        }
    }
    for entry in extra_env {
        if let Some(name) = entry.get("name").and_then(Value::as_str)
            && let Some(slot) = pod_env
                .iter_mut()
                .find(|v| v.get("name").and_then(Value::as_str) == Some(name))
        {
            *slot = entry.clone();
            continue;
        }
        pod_env.push(entry.clone());
    }
    Value::Array(pod_env)
}

fn udp_port_name(tcp_name: &str, external_port: u16) -> String {
    let candidate = format!("{tcp_name}-udp");
    if candidate.len() <= 15 {
        candidate
    } else {
        format!("q-{external_port}")
    }
}

pub fn desired_bundle(g: &Dyn, o: &Opts, cfg: Option<&ProxyConfigSpec>) -> DesiredGatewayResources {
    let (ns, gw) = (nsf(g), g.metadata.name.as_deref().unwrap_or(""));
    let (res, lbl) = (k8s_token(gw, false), k8s_token(gw, true));
    let rt_cfg = cfg.and_then(|c| c.runtime.as_ref());
    let listen_host = rt_cfg
        .and_then(|r| r.listen_host.as_deref())
        .unwrap_or(o.data_plane_listen_host.as_str());
    let plan = compute_listener_bindings_with_options(
        g,
        o.admin_port,
        listen_host,
        rt_cfg.and_then(|r| r.http_container_port),
        rt_cfg.and_then(|r| r.https_container_port),
        rt_cfg.and_then(|r| r.extra_port_base),
    );
    let has_http3_flag = o.extra_args.iter().any(|a| a == "--hyper-http3")
        || rt_cfg.is_some_and(|r| r.extra_args.iter().any(|a| a == "--hyper-http3"));
    let http3_enabled = rt_cfg.and_then(|r| r.http3).unwrap_or(has_http3_flag);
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
    let (mut lm, infra_anns) = (smap("labels", true), smap("annotations", false));
    let fm = o.effective_field_manager();
    j!(@m lm; "app.kubernetes.io/managed-by" => fm, "app.kubernetes.io/name" => "rgnix", GN => (lbl.as_ref()), "rgnix.io/gateway-name" => (lbl.as_ref()));
    let uid = g.metadata.uid.as_deref().filter(|u| !u.is_empty());
    let own = uid.map(|u| j!([{"apiVersion": "gateway.networking.k8s.io/v1", "blockOwnerDeletion": true, "controller": true, "kind": "Gateway", "name": gw, "uid": u}]));

    let mut pod_anns = Map::new();
    if let Some(c) = cfg {
        for (k, v) in &c.pod_annotations {
            pod_anns.insert(k.clone(), Value::from(v.as_str()));
        }
    }
    for (k, v) in &infra_anns {
        pod_anns.insert(k.clone(), v.clone());
    }
    let mut tpl_meta = Map::from_iter([("labels".into(), Value::Object(lm.clone()))]);
    if !pod_anns.is_empty() {
        tpl_meta.insert("annotations".into(), Value::Object(pod_anns));
    }

    let make_top_meta = |extra_anns: &BTreeMap<String, String>| -> Value {
        let mut anns = Map::new();
        for (k, v) in extra_anns {
            anns.insert(k.clone(), Value::from(v.as_str()));
        }
        for (k, v) in &infra_anns {
            anns.insert(k.clone(), v.clone());
        }
        let mut tm = Map::from_iter([
            ("labels".into(), Value::Object(lm.clone())),
            ("name".into(), Value::from(res.as_ref())),
            ("namespace".into(), Value::from(ns)),
        ]);
        if !anns.is_empty() {
            tm.insert("annotations".into(), Value::Object(anns));
        }
        if let Some(ow) = &own {
            tm.insert("ownerReferences".into(), ow.clone());
        }
        Value::Object(tm)
    };
    let empty_anns = BTreeMap::new();
    let dep_meta = make_top_meta(&empty_anns);
    let svc_meta = make_top_meta(
        cfg.and_then(|c| c.service.as_ref())
            .map_or(&empty_anns, |s| &s.annotations),
    );
    let sm = j!({"app.kubernetes.io/name": "rgnix", "gateway.networking.k8s.io/gateway-name": (lbl.as_ref())});

    let n = plan.ports.len();
    let mut cp = Vec::with_capacity(n * 2 + 1);
    let mut sp_v = Vec::with_capacity(n * 2);
    for p in plan.ports {
        let (c, e, pname, proto) = (p.container_port, p.external_port, p.port_name, p.protocol);
        j!(@ cp; {"containerPort": c, "name": (pname.as_str()), "protocol": "TCP"});
        j!(@ sp_v; {"name": (pname.as_str()), "port": e, "protocol": "TCP", "targetPort": c});
        if http3_enabled && proto == "HTTPS" {
            let uname = udp_port_name(&pname, e);
            j!(@ cp; {"containerPort": c, "name": (uname.as_str()), "protocol": "UDP"});
            j!(@ sp_v; {"name": uname, "port": e, "protocol": "UDP", "targetPort": c});
        }
    }

    let (ap, [default_res, csc, default_psc, l90, r90]) = (o.admin_port, static_subs());
    let (ef, ws) = (plan.extra_port_flags, &o.watch_namespaces);
    let mut b = [0; 5];
    let mut args = Vec::<Value>::new();
    j!(@ args;
        "gateway",
        "--gateway", ([ns, "/", gw].concat()),
        "--publish-service", ([ns, "/", &res].concat()),
        "--http-listen", (format_listen_addr(listen_host, plan.http_container_port)),
        "--https-listen", (format_listen_addr(listen_host, plan.https_container_port)),
        "--http-port", (dec(plan.http_port, &mut b)),
        "--https-port", (dec(plan.https_port, &mut b)),
        "--admin", (format_listen_addr(listen_host, ap))
    );
    if o.isolate_data_plane_namespace {
        args.push("--watch-namespace".into());
        args.push(ns.into());
    } else {
        j!(@f args, "--watch-namespace", ws.iter().map(String::as_str));
    }
    let report_replicas = rt_cfg
        .and_then(|r| r.report_replicas)
        .unwrap_or(o.report_replicas);
    if report_replicas {
        args.push("--report-replicas".into());
    }
    j!(@f args, "--gateway-extra-ports", ef);

    let shutdown_cfg = cfg.and_then(|c| c.shutdown.as_ref()).filter(|s| s.enabled);
    if let Some(sh) = shutdown_cfg {
        args.push(format!("--drain-file={}", sh.effective_drain_file()).into());
        args.push(format!("--shutdown-grace-seconds={}", sh.grace_seconds).into());
        args.push(format!("--shutdown-timeout-seconds={}", sh.timeout_seconds).into());
    }
    if let Some(sel) = o.secret_label_selector.as_deref().filter(|s| !s.is_empty()) {
        args.push("--secret-label-selector".into());
        args.push(sel.into());
    }
    for secret_name in &o.allowed_secret_names {
        args.push(format!("--allowed-secret-name={secret_name}").into());
    }
    args.push("--no-gateway-class-status".into());
    if let Some(rt) = rt_cfg {
        if let Some(t) = rt.threads {
            args.push(format!("--threads={t}").into());
        }
        if let Some(mi) = rt.max_inflight {
            args.push(format!("--max-inflight={mi}").into());
        }
        if let Some(mp) = rt.max_plugin_instances {
            args.push(format!("--max-plugin-instances={mp}").into());
        }
    }
    if http3_enabled && !has_http3_flag {
        args.push("--hyper-http3".into());
    }
    if o.effective_controller_name() != CONTROLLER {
        args.push(format!("--controller-name={}", o.effective_controller_name()).into());
    }
    if let Some(custom_fm) = o.field_manager.as_deref().filter(|s| !s.is_empty()) {
        args.push(format!("--field-manager={custom_fm}").into());
    }
    let ban_sock = o
        .data_plane_ebpf_ban_socket
        .as_deref()
        .filter(|s| !s.is_empty());
    if let Some(sock) = ban_sock {
        args.push(format!("--ebpf-ban-socket={sock}").into());
    }
    args.extend(o.extra_args.iter().map(|a| a.as_str().into()));
    if let Some(rt) = rt_cfg {
        args.extend(rt.extra_args.iter().map(|a| a.as_str().into()));
    }

    j!(@ cp; {"containerPort": ap, "name": "admin", "protocol": "TCP"});
    let prb = |p: &str, i: u8, d: u8, d90: &Value| {
        let c = (ap != 9090).then(|| j!({"httpGet": {"path": p, "port": ap}, "initialDelaySeconds": i, "periodSeconds": d}));
        c.unwrap_or_else(|| d90.clone())
    };
    let (mut lp, mut rp) = (
        prb("/healthz", 5, 10, l90),
        prb("/readyz/synced", 2, 5, r90),
    );
    let mut sp_probe: Option<Value> = None;
    if let Some(probes) = cfg
        .and_then(|c| c.probes.as_ref())
        .and_then(Value::as_object)
    {
        if let Some(v) = probes
            .get("livenessProbe")
            .or_else(|| probes.get("liveness"))
            .filter(|v| v.is_object())
        {
            lp = v.clone();
        }
        if let Some(v) = probes
            .get("readinessProbe")
            .or_else(|| probes.get("readiness"))
            .filter(|v| v.is_object())
        {
            rp = v.clone();
        }
        if let Some(v) = probes
            .get("startupProbe")
            .or_else(|| probes.get("startup"))
            .filter(|v| v.is_object())
        {
            sp_probe = Some(v.clone());
        }
    }

    let image = cfg
        .and_then(|c| c.image.as_deref())
        .unwrap_or(o.data_plane_image.as_str());
    let image_pull_policy = cfg
        .and_then(|c| c.image_pull_policy.as_deref())
        .or(o.data_plane_image_pull_policy.as_deref());
    let image_pull_secrets: &[String] = cfg
        .filter(|c| !c.image_pull_secrets.is_empty())
        .map(|c| c.image_pull_secrets.as_slice())
        .unwrap_or(o.data_plane_image_pull_secrets.as_slice());
    let sa_name = cfg
        .and_then(|c| c.service_account_name.as_deref())
        .unwrap_or(o.service_account.as_str());
    let resources_val = cfg
        .and_then(|c| c.resources.clone())
        .unwrap_or_else(|| default_res.clone());
    let mut psc_val = cfg
        .and_then(|c| c.pod_security_context.clone())
        .unwrap_or_else(|| default_psc.clone());
    if let Some(map) = psc_val.as_object_mut() {
        map.retain(|_, v| !v.is_null());
    }
    let env = build_pod_env(cfg.map_or(&[], |c| c.env.as_slice()));

    let mut cont = Map::new();
    cont.insert("args".into(), Value::Array(args));
    cont.insert("env".into(), env);
    cont.insert("image".into(), Value::from(image));
    if let Some(pp) = image_pull_policy {
        cont.insert("imagePullPolicy".into(), Value::from(pp));
    }
    cont.insert("livenessProbe".into(), lp);
    cont.insert("name".into(), "rgnix".into());
    cont.insert("ports".into(), Value::Array(cp));
    cont.insert("readinessProbe".into(), rp);
    if let Some(stp) = sp_probe {
        cont.insert("startupProbe".into(), stp);
    }
    cont.insert("resources".into(), resources_val);
    cont.insert("securityContext".into(), csc.clone());

    let mut volume_mounts: Vec<Value> = cfg.map_or_else(Vec::new, |c| c.volume_mounts.clone());
    let mut volumes: Vec<Value> = cfg.map_or_else(Vec::new, |c| c.volumes.clone());
    if let Some(sh) = shutdown_cfg {
        let drain_file = sh.effective_drain_file();
        let drain_dir = sh.drain_mount_dir();
        let bin = o.effective_data_plane_binary_name();
        cont.insert(
            "lifecycle".into(),
            j!({"preStop": {"exec": {"command": [bin, "drain-wait", "--file", drain_file, "--sleep", (sh.pre_stop_seconds.to_string())]}}} ),
        );
        if !volume_mounts
            .iter()
            .any(|v| v.get("name").and_then(Value::as_str) == Some("drain"))
        {
            volume_mounts.push(j!({"mountPath": drain_dir, "name": "drain"}));
        }
        if !volumes
            .iter()
            .any(|v| v.get("name").and_then(Value::as_str) == Some("drain"))
        {
            volumes.push(j!({"emptyDir": {}, "name": "drain"}));
        }
    }
    if let Some(sock) = ban_sock
        && let Some(idx) = sock.rfind('/')
        && idx > 0
    {
        let ban_dir = &sock[..idx];
        if !volume_mounts
            .iter()
            .any(|v| v.get("name").and_then(Value::as_str) == Some("ebpf-ban-socket"))
        {
            volume_mounts.push(j!({"mountPath": ban_dir, "name": "ebpf-ban-socket"}));
        }
        if !volumes
            .iter()
            .any(|v| v.get("name").and_then(Value::as_str) == Some("ebpf-ban-socket"))
        {
            volumes.push(
                j!({"hostPath": {"path": ban_dir, "type": "DirectoryOrCreate"}, "name": "ebpf-ban-socket"}),
            );
        }
    }
    if !volume_mounts.is_empty() {
        cont.insert("volumeMounts".into(), Value::Array(volume_mounts));
    }

    let mut pspec = Map::new();
    pspec.insert("containers".into(), Value::Array(vec![Value::Object(cont)]));
    if !image_pull_secrets.is_empty() {
        pspec.insert(
            "imagePullSecrets".into(),
            Value::Array(
                image_pull_secrets
                    .iter()
                    .map(|name| j!({"name": (name.as_str())}))
                    .collect(),
            ),
        );
    }
    pspec.insert("securityContext".into(), psc_val);
    pspec.insert("serviceAccountName".into(), Value::from(sa_name));
    if let Some(sh) = shutdown_cfg {
        pspec.insert(
            "terminationGracePeriodSeconds".into(),
            Value::from(sh.termination_grace_period_seconds),
        );
    }
    if !volumes.is_empty() {
        pspec.insert("volumes".into(), Value::Array(volumes));
    }
    if let Some(c) = cfg {
        if let Some(pc) = &c.priority_class_name {
            pspec.insert("priorityClassName".into(), Value::from(pc.as_str()));
        }
        if !c.node_selector.is_empty() {
            let mut ns_map = Map::new();
            for (k, v) in &c.node_selector {
                ns_map.insert(k.clone(), Value::from(v.as_str()));
            }
            pspec.insert("nodeSelector".into(), Value::Object(ns_map));
        }
        if !c.tolerations.is_empty() {
            pspec.insert("tolerations".into(), Value::Array(c.tolerations.clone()));
        }
        if let Some(aff) = &c.affinity {
            pspec.insert("affinity".into(), aff.clone());
        }
        if !c.topology_spread_constraints.is_empty() {
            pspec.insert(
                "topologySpreadConstraints".into(),
                Value::Array(c.topology_spread_constraints.clone()),
            );
        }
    }

    // When HPA (managed or external) owns scaling, OMIT spec.replicas from the SSA Deployment
    // manifest so periodic operator reconciliation never overwrites live autoscaled replicas.
    let static_replicas = if !cfg.is_some_and(ProxyConfigSpec::omits_deployment_replicas) {
        Some(
            cfg.and_then(|c| c.replicas)
                .unwrap_or(o.replicas)
                .clamp(0, 1000),
        )
    } else {
        None
    };
    let mut dep_spec = Map::new();
    if let Some(replicas) = static_replicas {
        dep_spec.insert("replicas".into(), Value::from(replicas));
    }
    if let Some(mrs) = cfg.and_then(|c| c.min_ready_seconds) {
        dep_spec.insert("minReadySeconds".into(), Value::from(mrs));
    }
    if let Some(st) = cfg.and_then(|c| c.strategy.clone()) {
        dep_spec.insert("strategy".into(), st);
    } else {
        dep_spec.insert(
            "strategy".into(),
            j!({"type": "RollingUpdate", "rollingUpdate": {"maxUnavailable": 0, "maxSurge": 1}}),
        );
    }
    dep_spec.insert("selector".into(), j!({"matchLabels": (sm.clone())}));
    dep_spec.insert(
        "template".into(),
        j!({"metadata": (Value::Object(tpl_meta)), "spec": (Value::Object(pspec))}),
    );
    let deployment = j!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": dep_meta,
        "spec": (Value::Object(dep_spec))
    });

    let svc_cfg = cfg.and_then(|c| c.service.as_ref());
    let svc_type = svc_cfg
        .and_then(|s| s.service_type.as_deref())
        .unwrap_or(o.service_type.as_str());
    let mut svc_spec = Map::new();
    svc_spec.insert("ports".into(), Value::Array(sp_v));
    svc_spec.insert("selector".into(), sm.clone());
    svc_spec.insert("type".into(), Value::from(svc_type));
    if let Some(sc) = svc_cfg {
        if let Some(etp) = &sc.external_traffic_policy
            && matches!(svc_type, "LoadBalancer" | "NodePort")
        {
            svc_spec.insert("externalTrafficPolicy".into(), Value::from(etp.as_str()));
        }
        if let Some(itp) = &sc.internal_traffic_policy {
            svc_spec.insert("internalTrafficPolicy".into(), Value::from(itp.as_str()));
        }
        if let Some(sa) = &sc.session_affinity {
            svc_spec.insert("sessionAffinity".into(), Value::from(sa.as_str()));
        }
        if let Some(hcnp) = sc.health_check_node_port
            && svc_type == "LoadBalancer"
            && sc.external_traffic_policy.as_deref() == Some("Local")
        {
            svc_spec.insert("healthCheckNodePort".into(), Value::from(hcnp));
        }
        if svc_type == "LoadBalancer" {
            if let Some(lbc) = &sc.load_balancer_class {
                svc_spec.insert("loadBalancerClass".into(), Value::from(lbc.as_str()));
            }
            if let Some(alnp) = sc.allocate_load_balancer_node_ports {
                svc_spec.insert("allocateLoadBalancerNodePorts".into(), Value::from(alnp));
            }
            if !sc.load_balancer_source_ranges.is_empty() {
                svc_spec.insert(
                    "loadBalancerSourceRanges".into(),
                    Value::Array(
                        sc.load_balancer_source_ranges
                            .iter()
                            .map(|s| Value::from(s.as_str()))
                            .collect(),
                    ),
                );
            }
        }
        if !sc.external_ips.is_empty() {
            svc_spec.insert(
                "externalIPs".into(),
                Value::Array(
                    sc.external_ips
                        .iter()
                        .map(|s| Value::from(s.as_str()))
                        .collect(),
                ),
            );
        }
        if let Some(ipf) = &sc.ip_family_policy {
            svc_spec.insert("ipFamilyPolicy".into(), Value::from(ipf.as_str()));
        }
        if !sc.ip_families.is_empty() {
            svc_spec.insert(
                "ipFamilies".into(),
                Value::Array(
                    sc.ip_families
                        .iter()
                        .map(|s| Value::from(s.as_str()))
                        .collect(),
                ),
            );
        }
    }
    // Propagate requested static Gateway.spec.addresses (IPAddress) onto Service.spec.
    let requested_ips: Vec<&str> = g.data["spec"]["addresses"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|a| {
            a.get("type")
                .and_then(Value::as_str)
                .is_none_or(|t| t == "IPAddress")
        })
        .filter_map(|a| a.get("value").and_then(Value::as_str))
        .filter(|ip| ip.parse::<std::net::IpAddr>().is_ok())
        .collect();
    if !requested_ips.is_empty() {
        if svc_type == "LoadBalancer" && requested_ips.len() == 1 {
            svc_spec
                .entry("loadBalancerIP")
                .or_insert_with(|| Value::from(requested_ips[0]));
        } else {
            svc_spec.entry("externalIPs").or_insert_with(|| {
                Value::Array(requested_ips.into_iter().map(Value::from).collect())
            });
        }
    }
    let service = j!({
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": svc_meta,
        "spec": (Value::Object(svc_spec))
    });

    let pdb = cfg
        .and_then(|c| c.pdb.as_ref())
        .filter(|p| p.enabled)
        .filter(|p| {
            // Suppress drain-deadlocking PDB when static replicas <= 1 and minAvailable >= replicas.
            let Some(reps) = static_replicas else {
                return true;
            };
            if reps > 1 {
                return true;
            }
            match (&p.min_available, &p.max_unavailable) {
                (Some(super::proxy_config::IntOrString::Int(n)), _) => *n < reps,
                (None, None) => 1 < reps,
                _ => true,
            }
        })
        .map(|p| {
            let mut pspec = Map::new();
            pspec.insert("selector".into(), j!({"matchLabels": (sm.clone())}));
            if let Some(ma) = &p.min_available {
                pspec.insert("minAvailable".into(), ma.to_json());
            } else if let Some(mu) = &p.max_unavailable {
                pspec.insert("maxUnavailable".into(), mu.to_json());
            } else {
                pspec.insert("minAvailable".into(), Value::from(1));
            }
            j!({
                "apiVersion": "policy/v1",
                "kind": "PodDisruptionBudget",
                "metadata": (make_top_meta(&empty_anns)),
                "spec": (Value::Object(pspec))
            })
        });

    let hpa = cfg
        .and_then(|c| c.autoscaling.as_ref())
        .filter(|a| a.enabled && !a.external_managed)
        .and_then(|a| {
            let max_r = a.max_replicas?;
            let min_r = a.min_replicas.unwrap_or(2);
            let mut metrics = Vec::new();
            if let Some(cpu) = a.target_cpu_utilization_percentage {
                metrics.push(j!({
                    "type": "Resource",
                    "resource": {
                        "name": "cpu",
                        "target": { "type": "Utilization", "averageUtilization": cpu }
                    }
                }));
            }
            if let Some(mem) = a.target_memory_utilization_percentage {
                metrics.push(j!({
                    "type": "Resource",
                    "resource": {
                        "name": "memory",
                        "target": { "type": "Utilization", "averageUtilization": mem }
                    }
                }));
            }
            Some(j!({
                "apiVersion": "autoscaling/v2",
                "kind": "HorizontalPodAutoscaler",
                "metadata": (make_top_meta(&empty_anns)),
                "spec": {
                    "scaleTargetRef": {
                        "apiVersion": "apps/v1",
                        "kind": "Deployment",
                        "name": (res.as_ref())
                    },
                    "minReplicas": min_r,
                    "maxReplicas": max_r,
                    "metrics": (Value::Array(metrics))
                }
            }))
        });

    DesiredGatewayResources {
        deployment,
        service,
        pdb,
        hpa,
    }
}

pub fn desired_manifests(gw: &Dyn, opts: &Opts) -> (Value, Value) {
    let b = desired_bundle(gw, opts, None);
    (b.deployment, b.service)
}

pub fn desired_manifests_with_config(
    gw: &Dyn,
    opts: &Opts,
    cfg: Option<&ProxyConfigSpec>,
) -> (Value, Value) {
    let b = desired_bundle(gw, opts, cfg);
    (b.deployment, b.service)
}

pub fn desired_deployment(gw: &Dyn, opts: &Opts) -> Value {
    desired_bundle(gw, opts, None).deployment
}

pub fn desired_service(gw: &Dyn, opts: &Opts) -> Value {
    desired_bundle(gw, opts, None).service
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
    if a.is_empty()
        && let Some(spec) = svc.spec.as_ref()
    {
        if let Some(ext) = spec.external_ips.as_deref() {
            for ip in ext.iter().filter(|c| !c.is_empty() && *c != "None") {
                a.push(j!({"type": "IPAddress", "value": (ip.as_str())}));
            }
        }
        if a.is_empty() {
            if let Some(cips) = spec.cluster_ips.as_deref() {
                for ip in cips.iter().filter(|c| !c.is_empty() && *c != "None") {
                    a.push(j!({"type": "IPAddress", "value": (ip.as_str())}));
                }
            }
            if a.is_empty()
                && let Some(ip) = spec
                    .cluster_ip
                    .as_deref()
                    .filter(|c| !c.is_empty() && *c != "None")
            {
                a.push(j!({"type": "IPAddress", "value": ip}));
            }
        }
    }
    a
}

pub(crate) fn status_addresses_patch(gw: &Dyn, svc: &Service) -> Option<Value> {
    let a = gateway_status_addresses(svc);
    let cur = gw.data["status"]["addresses"].as_array();
    let diff = cur.map_or(&[][..], Vec::as_slice) != a;
    diff.then(|| j!({"status": {"addresses": (Value::Array(a))}}))
}

#[cfg(test)]
pub(crate) fn gateway_class_status_patch(gc: &Dyn, ok: bool) -> Option<Value> {
    let msg = sel(ok, "Accepted", "parametersRef unsupported");
    gateway_class_status_patch_with_message(gc, ok, msg)
}

pub(crate) fn gateway_class_status_patch_with_message(
    gc: &Dyn,
    ok: bool,
    message: &str,
) -> Option<Value> {
    let sv = sel(ok, "True", "False");
    let g = gc.metadata.generation.unwrap_or(1);
    let r = sel(ok, "Accepted", "InvalidParameters");
    let ca = gc.data["status"]["conditions"].as_array();
    let cs = ca.map_or(&[][..], Vec::as_slice);
    let prev = cs.iter().find(|c| c["type"] == "Accepted");
    let same = |c: &Value| {
        c["status"] == sv
            && c["reason"] == r
            && c["observedGeneration"] == g
            && (ok || c["message"] == message)
    };
    (!prev.is_some_and(same)).then_some(())?;
    let mut nc = condition(gc, "Accepted", ok, r, message);
    let lt = prev.filter(|c| c["status"] == sv);
    if let Some(t) = lt.and_then(|c| c["lastTransitionTime"].as_str()) {
        nc["lastTransitionTime"] = t.into();
    }
    let keep = |c: &&Value| c["type"] != "Accepted";
    let mut out: Vec<_> = cs.iter().filter(keep).cloned().collect();
    out.push(nc);
    Some(j!({"status": {"conditions": (Value::Array(out))}}))
}

struct GpcEntry {
    for_class: std::result::Result<ProxyConfigSpec, String>,
    for_gateway: std::result::Result<ProxyConfigSpec, String>,
}

type GpcMap = BTreeMap<GwKey, GpcEntry>;

fn parse_gpc_entry(obj: &Dyn) -> GpcEntry {
    GpcEntry {
        for_class: ProxyConfigSpec::from_dynamic_for_class(obj).map_err(|e| format!("{e:#}")),
        for_gateway: ProxyConfigSpec::from_dynamic(obj).map_err(|e| format!("{e:#}")),
    }
}

fn resolve_gateway_class_config(
    gc: &Dyn,
    gpc_map: &GpcMap,
) -> std::result::Result<Option<ProxyConfigSpec>, String> {
    let Some(pref) = parse_gateway_class_parameters_ref(gc).map_err(|e| format!("{e:#}"))? else {
        return Ok(None);
    };
    let key = (pref.namespace.clone(), pref.name.clone());
    match gpc_map.get(&key) {
        Some(GpcEntry {
            for_class: Ok(spec),
            ..
        }) => Ok(Some(spec.clone())),
        Some(GpcEntry {
            for_class: Err(e), ..
        }) => Err(format!(
            "invalid GatewayProxyConfig {}/{}: {e}",
            pref.namespace, pref.name
        )),
        None => Err(format!(
            "GatewayProxyConfig {}/{} not found",
            pref.namespace, pref.name
        )),
    }
}

fn resolve_effective_gateway_config(
    gw: &Dyn,
    class_cfg: Option<&ProxyConfigSpec>,
    gpc_map: &GpcMap,
) -> Result<Option<ProxyConfigSpec>> {
    let gw_ns = nsf(gw);
    let Some(pref) = parse_gateway_parameters_ref(gw, gw_ns)? else {
        return Ok(class_cfg.cloned());
    };
    let key = (pref.namespace.clone(), pref.name.clone());
    let gw_cfg = match gpc_map.get(&key) {
        Some(GpcEntry {
            for_gateway: Ok(spec),
            ..
        }) => spec,
        Some(GpcEntry {
            for_gateway: Err(e),
            ..
        }) => anyhow::bail!(
            "invalid GatewayProxyConfig {}/{}: {e}",
            pref.namespace,
            pref.name
        ),
        None => anyhow::bail!(
            "GatewayProxyConfig {}/{} not found",
            pref.namespace,
            pref.name
        ),
    };
    gw_cfg.validate_gateway_override()?;
    let merged = match class_cfg {
        Some(base) => base.merge(gw_cfg),
        None => gw_cfg.clone(),
    };
    Ok(Some(merged))
}

/// Shared runtime health and leadership state exposed via `/healthz`, `/readyz`, `/status`, and `/metrics`.
pub struct OperatorHealth {
    gc_synced: AtomicBool,
    gc_watch_healthy: AtomicBool,
    gw_expected_scopes: usize,
    gw_synced_scopes: Mutex<BTreeSet<Option<String>>>,
    gw_unhealthy_scopes: Mutex<BTreeSet<Option<String>>>,
    is_leader: AtomicBool,
    leader_until_unix: AtomicI64,
    last_loop_heartbeat_unix: AtomicI64,
    reconcile_success_total: AtomicU64,
    reconcile_errors_total: AtomicU64,
    consecutive_reconcile_errors: AtomicU64,
    queue_depth: AtomicUsize,
    lease_acquired_total: AtomicU64,
    lease_contended_total: AtomicU64,
    lease_error_total: AtomicU64,
}

impl OperatorHealth {
    pub fn new(gw_expected_scopes: usize) -> Self {
        Self {
            gc_synced: AtomicBool::new(false),
            gc_watch_healthy: AtomicBool::new(false),
            gw_expected_scopes: gw_expected_scopes.max(1),
            gw_synced_scopes: Mutex::new(BTreeSet::new()),
            gw_unhealthy_scopes: Mutex::new(BTreeSet::new()),
            is_leader: AtomicBool::new(false),
            leader_until_unix: AtomicI64::new(0),
            last_loop_heartbeat_unix: AtomicI64::new(now_unix_secs()),
            reconcile_success_total: AtomicU64::new(0),
            reconcile_errors_total: AtomicU64::new(0),
            consecutive_reconcile_errors: AtomicU64::new(0),
            queue_depth: AtomicUsize::new(0),
            lease_acquired_total: AtomicU64::new(0),
            lease_contended_total: AtomicU64::new(0),
            lease_error_total: AtomicU64::new(0),
        }
    }

    pub fn touch_heartbeat(&self) {
        self.last_loop_heartbeat_unix
            .store(now_unix_secs(), Ordering::Release);
    }

    pub fn set_gc_watch_healthy(&self, healthy: bool) {
        self.gc_watch_healthy.store(healthy, Ordering::Release);
    }

    pub fn set_gc_synced(&self, synced: bool) {
        self.gc_synced.store(synced, Ordering::Release);
    }

    pub fn set_gw_scope_synced(&self, scope: Option<String>, synced: bool) {
        let mut guard = self
            .gw_synced_scopes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if synced {
            guard.insert(scope);
        } else {
            guard.remove(&scope);
        }
    }

    pub fn set_gw_scope_healthy(&self, scope: Option<String>, healthy: bool) {
        let mut guard = self
            .gw_unhealthy_scopes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if healthy {
            guard.remove(&scope);
        } else {
            guard.insert(scope);
        }
    }

    pub fn set_leader(&self, leader: bool, until_unix: i64) {
        self.leader_until_unix.store(until_unix, Ordering::Release);
        self.is_leader.store(leader, Ordering::Release);
    }

    pub fn is_leader(&self) -> bool {
        self.is_leader.load(Ordering::Acquire)
            && now_unix_secs() < self.leader_until_unix.load(Ordering::Acquire)
    }

    pub fn is_live(&self) -> bool {
        let hb = self.last_loop_heartbeat_unix.load(Ordering::Acquire);
        now_unix_secs().saturating_sub(hb) <= operator_heartbeat_stall_secs()
    }

    pub fn is_synced(&self) -> bool {
        if !self.gc_synced.load(Ordering::Acquire) {
            return false;
        }
        let synced_count = self
            .gw_synced_scopes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len();
        synced_count >= self.gw_expected_scopes
    }

    pub fn is_watch_healthy(&self) -> bool {
        if !self.gc_watch_healthy.load(Ordering::Acquire) {
            return false;
        }
        self.gw_unhealthy_scopes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
    }

    /// Readiness reflects initial watch synchronization and watch health, kept distinct from leadership
    /// so standby replicas remain Ready during rolling upgrades while only the leader reconciles writes.
    pub fn is_ready(&self) -> bool {
        self.is_live() && self.is_synced() && self.is_watch_healthy()
    }

    pub fn record_reconcile_result(&self, ok: bool) {
        if ok {
            self.reconcile_success_total.fetch_add(1, Ordering::Relaxed);
            self.consecutive_reconcile_errors
                .store(0, Ordering::Release);
        } else {
            self.reconcile_errors_total.fetch_add(1, Ordering::Relaxed);
            self.consecutive_reconcile_errors
                .fetch_add(1, Ordering::AcqRel);
        }
    }

    pub fn set_queue_depth(&self, depth: usize) {
        self.queue_depth.store(depth, Ordering::Release);
    }

    pub fn status_json(&self) -> Value {
        let gw_synced = self
            .gw_synced_scopes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len();
        serde_json::json!({
            "live": self.is_live(),
            "ready": self.is_ready(),
            "leader": self.is_leader(),
            "gc_synced": self.gc_synced.load(Ordering::Acquire),
            "gw_synced_scopes": gw_synced,
            "gw_expected_scopes": self.gw_expected_scopes,
            "watch_healthy": self.is_watch_healthy(),
            "queue_depth": self.queue_depth.load(Ordering::Acquire),
            "reconcile_success_total": self.reconcile_success_total.load(Ordering::Relaxed),
            "reconcile_errors_total": self.reconcile_errors_total.load(Ordering::Relaxed),
            "consecutive_reconcile_errors": self.consecutive_reconcile_errors.load(Ordering::Acquire),
        })
    }

    pub fn metrics_text(&self) -> String {
        format!(
            concat!(
                "# HELP rgnix_operator_live Operator control loop liveness\n",
                "# TYPE rgnix_operator_live gauge\n",
                "rgnix_operator_live {}\n",
                "# HELP rgnix_operator_ready Operator initial watch sync and watch health\n",
                "# TYPE rgnix_operator_ready gauge\n",
                "rgnix_operator_ready {}\n",
                "# HELP rgnix_operator_leader Operator holds active reconciliation lease\n",
                "# TYPE rgnix_operator_leader gauge\n",
                "rgnix_operator_leader {}\n",
                "# HELP rgnix_operator_watch_healthy Operator GatewayClass and Gateway watches are healthy\n",
                "# TYPE rgnix_operator_watch_healthy gauge\n",
                "rgnix_operator_watch_healthy {}\n",
                "# HELP rgnix_operator_queue_depth Pending Gateway keys in reconciliation queue\n",
                "# TYPE rgnix_operator_queue_depth gauge\n",
                "rgnix_operator_queue_depth {}\n",
                "# HELP rgnix_operator_reconcile_success_total Successful Gateway reconciliations\n",
                "# TYPE rgnix_operator_reconcile_success_total counter\n",
                "rgnix_operator_reconcile_success_total {}\n",
                "# HELP rgnix_operator_reconcile_errors_total Failed Gateway reconciliations\n",
                "# TYPE rgnix_operator_reconcile_errors_total counter\n",
                "rgnix_operator_reconcile_errors_total {}\n",
                "# HELP rgnix_operator_consecutive_reconcile_errors Consecutive reconciliation errors\n",
                "# TYPE rgnix_operator_consecutive_reconcile_errors gauge\n",
                "rgnix_operator_consecutive_reconcile_errors {}\n",
                "# HELP rgnix_operator_lease_attempts_total Operator leader Lease renewal outcomes\n",
                "# TYPE rgnix_operator_lease_attempts_total counter\n",
                "rgnix_operator_lease_attempts_total{{result=\"acquired\"}} {}\n",
                "rgnix_operator_lease_attempts_total{{result=\"contended\"}} {}\n",
                "rgnix_operator_lease_attempts_total{{result=\"error\"}} {}\n",
            ),
            u8::from(self.is_live()),
            u8::from(self.is_ready()),
            u8::from(self.is_leader()),
            u8::from(self.is_watch_healthy()),
            self.queue_depth.load(Ordering::Acquire),
            self.reconcile_success_total.load(Ordering::Relaxed),
            self.reconcile_errors_total.load(Ordering::Relaxed),
            self.consecutive_reconcile_errors.load(Ordering::Acquire),
            self.lease_acquired_total.load(Ordering::Relaxed),
            self.lease_contended_total.load(Ordering::Relaxed),
            self.lease_error_total.load(Ordering::Relaxed),
        )
    }
}

struct QueueEntry {
    dirty: bool,
    in_flight: bool,
    failures: u32,
    next_attempt: Instant,
}

/// Keyed, bounded reconciliation queue with per-Gateway exponential backoff and single-flight deduplication.
struct ReconcileQueue {
    entries: BTreeMap<GwKey, QueueEntry>,
    max_keys: usize,
    base_backoff: Duration,
    max_backoff: Duration,
}

impl ReconcileQueue {
    fn new(max_keys: usize, base_backoff: Duration, max_backoff: Duration) -> Self {
        Self {
            entries: BTreeMap::new(),
            max_keys: max_keys.max(1),
            base_backoff,
            max_backoff: max_backoff.max(base_backoff),
        }
    }

    fn enqueue(&mut self, key: GwKey, now: Instant, reset_backoff: bool) -> bool {
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.dirty = true;
            if reset_backoff {
                entry.failures = 0;
                entry.next_attempt = now;
            } else if entry.next_attempt > now && entry.failures == 0 {
                entry.next_attempt = now;
            }
            return true;
        }
        if self.entries.len() >= self.max_keys {
            return false;
        }
        self.entries.insert(
            key,
            QueueEntry {
                dirty: true,
                in_flight: false,
                failures: 0,
                next_attempt: now,
            },
        );
        true
    }

    fn remove(&mut self, key: &GwKey) {
        self.entries.remove(key);
    }

    fn retain<F>(&mut self, mut keep: F)
    where
        F: FnMut(&GwKey) -> bool,
    {
        self.entries.retain(|k, _| keep(k));
    }

    fn pop_ready(&mut self, now: Instant, max_take: usize) -> Vec<GwKey> {
        let mut ready = Vec::new();
        for (key, entry) in &mut self.entries {
            if ready.len() >= max_take {
                break;
            }
            if entry.dirty && !entry.in_flight && entry.next_attempt <= now {
                entry.dirty = false;
                entry.in_flight = true;
                ready.push(key.clone());
            }
        }
        ready
    }

    fn complete(&mut self, key: &GwKey, ok: bool, now: Instant) {
        let remove = if let Some(entry) = self.entries.get_mut(key) {
            entry.in_flight = false;
            if ok {
                entry.failures = 0;
                if entry.dirty {
                    entry.next_attempt = now;
                    false
                } else {
                    true
                }
            } else {
                entry.failures = entry.failures.saturating_add(1);
                entry.dirty = true;
                let shift = (entry.failures - 1).min(10);
                let delay = self
                    .base_backoff
                    .saturating_mul(1u32.checked_shl(shift).unwrap_or(u32::MAX))
                    .min(self.max_backoff);
                entry.next_attempt = now + delay;
                false
            }
        } else {
            false
        };
        if remove {
            self.entries.remove(key);
        }
    }

    fn next_wakeup(&self) -> Option<Instant> {
        self.entries
            .values()
            .filter(|e| e.dirty && !e.in_flight)
            .map(|e| e.next_attempt)
            .min()
    }

    fn pending_len(&self) -> usize {
        self.entries
            .values()
            .filter(|e| e.dirty || e.in_flight)
            .count()
    }
}

#[async_trait]
trait OperatorBackend: Send + Sync + 'static {
    async fn claim_lease(&self, ns: &str, name: &str, id: &str) -> LeaseOutcome;
    async fn patch_gateway_class_status(&self, name: &str, patch: &Value) -> Result<()>;
    async fn reconcile_gateway(
        &self,
        gw: &Dyn,
        opts: &Opts,
        cfg: Option<&ProxyConfigSpec>,
    ) -> Result<()>;
    async fn reject_gateway(&self, gw: &Dyn, opts: &Opts, patch: &Value) -> Result<()>;
}

struct KubeOperatorBackend {
    client: Client,
    gc_api: Api<Dyn>,
    spp: PatchParams,
    mutator: Option<Arc<dyn ManifestMutator>>,
    audit_sink: Option<Arc<dyn crate::audit::AuditSink>>,
}

impl KubeOperatorBackend {
    fn new(
        client: Client,
        field_manager: &str,
        mutator: Option<Arc<dyn ManifestMutator>>,
        audit_sink: Option<Arc<dyn crate::audit::AuditSink>>,
    ) -> Self {
        let gcr = super::controller::resource("GatewayClass");
        let gc_api = Api::<Dyn>::all_with(client.clone(), &gcr);
        Self {
            client,
            gc_api,
            spp: PatchParams::apply(field_manager),
            mutator,
            audit_sink,
        }
    }
}

#[async_trait]
impl OperatorBackend for KubeOperatorBackend {
    async fn claim_lease(&self, ns: &str, name: &str, id: &str) -> LeaseOutcome {
        claim_lease_raw(
            &self.client,
            ns,
            name,
            id,
            operator_lease_duration_secs(),
            operator_lease_timeout(),
        )
        .await
    }

    async fn patch_gateway_class_status(&self, name: &str, patch: &Value) -> Result<()> {
        self.gc_api
            .patch_status(name, &self.spp, &Patch::Merge(patch))
            .await?;
        Ok(())
    }

    async fn reconcile_gateway(
        &self,
        gw: &Dyn,
        opts: &Opts,
        cfg: Option<&ProxyConfigSpec>,
    ) -> Result<()> {
        let target = format!("{}/{}", nsf(gw), gw.name_any());
        let res = reconcile_one(
            &self.client,
            gw,
            opts,
            cfg,
            &self.spp,
            self.mutator.as_deref(),
        )
        .await;
        if let Some(sink) = &self.audit_sink {
            let op = format!("operator/reconcile:{target}");
            let (status, detail) = match &res {
                Ok(()) => ("committed", None),
                Err(e) => ("rejected", Some(format!("{e:#}"))),
            };
            let rec = crate::audit::AuditRecord::new(
                opts.effective_field_manager(),
                &op,
                gw.metadata.generation.unwrap_or(0).max(0) as u64,
                status,
                false,
            )
            .with_detail(detail.as_deref());
            let _ = sink.record_event(&rec);
        }
        res
    }

    async fn reject_gateway(&self, gw: &Dyn, opts: &Opts, patch: &Value) -> Result<()> {
        let (ns, name) = (nsf(gw), gw.name_any());
        let fm = opts.effective_field_manager();
        let res = managed_resource_name(&name);
        cleanup_managed_gateway_children(&self.client, ns, &res, fm).await?;
        let g = super::controller::resource("Gateway");
        let gwa = Api::<Dyn>::namespaced_with(self.client.clone(), ns, &g);
        gwa.patch_status(&name, &self.spp, &Patch::Merge(patch))
            .await?;
        Ok(())
    }
}

async fn delete_if_managed<K>(c: &Client, ns: &str, res: &str, fm: &str) -> Result<()>
where
    K: kube::Resource<Scope = kube::core::NamespaceResourceScope>
        + Clone
        + serde::de::DeserializeOwned
        + std::fmt::Debug,
    K::DynamicType: Default,
{
    let api = Api::<K>::namespaced(c.clone(), ns);
    if let Ok(Some(existing)) = api.get_opt(res).await
        && existing
            .labels()
            .get("app.kubernetes.io/managed-by")
            .map(String::as_str)
            == Some(fm)
    {
        match api.delete(res, &DeleteParams::default()).await {
            Ok(_) => {}
            Err(kube::Error::Api(err)) if err.code == 404 => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

async fn cleanup_managed_gateway_children(c: &Client, ns: &str, res: &str, fm: &str) -> Result<()> {
    delete_if_managed::<HorizontalPodAutoscaler>(c, ns, res, fm).await?;
    delete_if_managed::<PodDisruptionBudget>(c, ns, res, fm).await?;
    delete_if_managed::<Service>(c, ns, res, fm).await?;
    delete_if_managed::<Deployment>(c, ns, res, fm).await?;
    Ok(())
}

async fn reconcile_one(
    c: &Client,
    gw: &Dyn,
    o: &Opts,
    cfg: Option<&ProxyConfigSpec>,
    spp: &PatchParams,
    mutator: Option<&dyn ManifestMutator>,
) -> Result<()> {
    let (ns, name) = (nsf(gw), gw.name_any());
    let fm = o.effective_field_manager();
    let res = managed_resource_name(&name);
    let mut desired = desired_bundle(gw, o, cfg);
    if let Some(m) = mutator {
        m.mutate(gw, &mut desired)?;
    }
    let pp = PatchParams::apply(fm).force();
    let da = Api::<Deployment>::namespaced(c.clone(), ns);
    da.patch(&res, &pp, &Patch::Apply(&desired.deployment))
        .await?;
    let sa = Api::<Service>::namespaced(c.clone(), ns);
    let svc = sa.patch(&res, &pp, &Patch::Apply(&desired.service)).await?;
    let pa = Api::<PodDisruptionBudget>::namespaced(c.clone(), ns);
    if let Some(pdb_v) = &desired.pdb {
        pa.patch(&res, &pp, &Patch::Apply(pdb_v)).await?;
    } else if let Ok(Some(existing)) = pa.get_opt(&res).await
        && existing
            .labels()
            .get("app.kubernetes.io/managed-by")
            .map(String::as_str)
            == Some(fm)
    {
        match pa.delete(&res, &DeleteParams::default()).await {
            Ok(_) => {}
            Err(kube::Error::Api(err)) if err.code == 404 => {}
            Err(e) => return Err(e.into()),
        }
    }
    let ha = Api::<HorizontalPodAutoscaler>::namespaced(c.clone(), ns);
    let ext_hpa = cfg
        .and_then(|c| c.autoscaling.as_ref())
        .is_some_and(|a| a.external_managed);
    if let Some(hpa_v) = &desired.hpa {
        ha.patch(&res, &pp, &Patch::Apply(hpa_v)).await?;
    } else if !ext_hpa
        && let Ok(Some(existing)) = ha.get_opt(&res).await
        && existing
            .labels()
            .get("app.kubernetes.io/managed-by")
            .map(String::as_str)
            == Some(fm)
    {
        match ha.delete(&res, &DeleteParams::default()).await {
            Ok(_) => {}
            Err(kube::Error::Api(err)) if err.code == 404 => {}
            Err(e) => return Err(e.into()),
        }
    }
    if let Some(p) = status_addresses_patch(gw, &svc) {
        let g = super::controller::resource("Gateway");
        let gwa = Api::<Dyn>::namespaced_with(c.clone(), ns, &g);
        if let Err(e) = gwa.patch_status(&name, spp, &Patch::Merge(&p)).await {
            log::warn!("operator Gateway status {ns}/{name}: {e:#}");
        }
    }
    Ok(())
}

fn parse_operator_http_headers(raw: &str) -> http::HeaderMap {
    let mut map = http::HeaderMap::new();
    for line in raw.lines().skip(1) {
        let line = line.trim_end_matches('\r');
        if let Some((k, v)) = line.split_once(':')
            && let (Ok(name), Ok(val)) = (
                http::header::HeaderName::from_bytes(k.trim().as_bytes()),
                http::header::HeaderValue::from_str(v.trim()),
            )
        {
            map.append(name, val);
        }
    }
    map
}

async fn handle_operator_health_conn<S>(
    mut s: S,
    health: Arc<OperatorHealth>,
    auth_verifier: Option<&dyn crate::diagnostics::auth::AuthVerifier>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    const MAX_HEADER_BYTES: usize = 32 * 1024;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut raw = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let mut too_large = false;
    while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
        let Ok(Ok(n)) = tokio::time::timeout_at(deadline, s.read(&mut chunk)).await else {
            break;
        };
        if n == 0 {
            break;
        }
        if raw.len().saturating_add(n) > MAX_HEADER_BYTES {
            too_large = true;
            break;
        }
        raw.extend_from_slice(&chunk[..n]);
    }
    if raw.is_empty() && !too_large {
        return;
    }
    let head = std::str::from_utf8(&raw).unwrap_or("");
    let line = head.lines().next().unwrap_or("");
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let raw_target = parts.next().unwrap_or("");
    let is_head = method.eq_ignore_ascii_case("HEAD");
    let path = raw_target.split_once('?').map_or(raw_target, |(p, _)| p);
    let (status, content_type, body): (&str, &str, Vec<u8>) = if too_large {
        (
            "431 Request Header Fields Too Large",
            "text/plain; charset=utf-8",
            b"request headers exceed 32 KiB\n".to_vec(),
        )
    } else if !matches!(path, "/healthz" | "/readyz")
        && let Some(verifier) = auth_verifier
    {
        let headers = parse_operator_http_headers(head);
        match verifier.verify(&headers) {
            crate::diagnostics::auth::AuthDecision::Authenticated(_) => match path {
                "/status" => {
                    let body = serde_json::to_vec(&health.status_json()).unwrap_or_default();
                    ("200 OK", "application/json", body)
                }
                "/metrics" => (
                    "200 OK",
                    "text/plain; version=0.0.4; charset=utf-8",
                    health.metrics_text().into_bytes(),
                ),
                _ => ("404 Not Found", "text/plain; charset=utf-8", Vec::new()),
            },
            crate::diagnostics::auth::AuthDecision::Deny { .. }
            | crate::diagnostics::auth::AuthDecision::Abstain => (
                "401 Unauthorized",
                "text/plain; charset=utf-8",
                b"authentication required\n".to_vec(),
            ),
        }
    } else {
        match path {
            "/healthz" => {
                if health.is_live() {
                    ("200 OK", "text/plain; charset=utf-8", b"ok\n".to_vec())
                } else {
                    (
                        "503 Service Unavailable",
                        "text/plain; charset=utf-8",
                        b"stalled\n".to_vec(),
                    )
                }
            }
            "/readyz" => {
                if health.is_ready() {
                    ("200 OK", "text/plain; charset=utf-8", b"ok\n".to_vec())
                } else {
                    (
                        "503 Service Unavailable",
                        "text/plain; charset=utf-8",
                        b"not ready\n".to_vec(),
                    )
                }
            }
            "/status" => {
                let body = serde_json::to_vec(&health.status_json()).unwrap_or_default();
                ("200 OK", "application/json", body)
            }
            "/metrics" => (
                "200 OK",
                "text/plain; version=0.0.4; charset=utf-8",
                health.metrics_text().into_bytes(),
            ),
            _ => ("404 Not Found", "text/plain; charset=utf-8", Vec::new()),
        }
    };
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        s.write_all(header.as_bytes()).await?;
        if !is_head && !body.is_empty() {
            s.write_all(&body).await?;
        }
        Ok::<_, std::io::Error>(())
    })
    .await;
}

#[cfg_attr(not(test), allow(dead_code))]
async fn serve_health_on(
    lis: tokio::net::TcpListener,
    health: Arc<OperatorHealth>,
    shutdown: ShutdownWatch,
) {
    serve_health_on_with_extensions(lis, health, None, None, shutdown).await;
}

async fn serve_health_on_with_extensions(
    lis: tokio::net::TcpListener,
    health: Arc<OperatorHealth>,
    auth_verifier: Option<Arc<dyn crate::diagnostics::auth::AuthVerifier>>,
    tls_source: Option<Arc<dyn crate::admission::tls::CertificateSource>>,
    mut shutdown: ShutdownWatch,
) {
    let sem = Arc::new(tokio::sync::Semaphore::new(64));
    let tls_acceptor = match tls_source {
        Some(src) => {
            let reg = prometheus::Registry::new();
            match crate::runtime::http::ControlTlsAcceptor::from_source(src, &reg, "operator_admin")
            {
                Ok(acceptor) => {
                    let reloader = acceptor.reloader();
                    let shut = shutdown.clone();
                    tokio::spawn(async move {
                        use crate::runtime::BackgroundService;
                        reloader.start(shut).await;
                    });
                    Some(Arc::new(acceptor))
                }
                Err(e) => {
                    log::error!("operator admin TLS initialization failed: {e:#}");
                    return;
                }
            }
        }
        None => None,
    };
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            res = lis.accept() => if let Ok((s, _)) = res {
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    drop(s);
                    continue;
                };
                let health = health.clone();
                let auth_verifier = auth_verifier.clone();
                let tls_acceptor = tls_acceptor.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Some(acceptor) = tls_acceptor {
                        let Ok(tls_stream) = acceptor
                            .accept(s, crate::proxy::hyper::tls_handshake_timeout())
                            .await
                        else {
                            return;
                        };
                        handle_operator_health_conn(tls_stream, health, auth_verifier.as_deref()).await;
                    } else {
                        handle_operator_health_conn(s, health, auth_verifier.as_deref()).await;
                    }
                });
            }
        }
    }
}

async fn serve_health(
    addr: std::net::SocketAddr,
    health: Arc<OperatorHealth>,
    auth_verifier: Option<Arc<dyn crate::diagnostics::auth::AuthVerifier>>,
    tls_source: Option<Arc<dyn crate::admission::tls::CertificateSource>>,
    shutdown: ShutdownWatch,
) {
    let Ok(lis) = tokio::net::TcpListener::bind(addr).await else {
        log::warn!("operator health listener failed to bind {addr}");
        return;
    };
    serve_health_on_with_extensions(lis, health, auth_verifier, tls_source, shutdown).await;
}

#[derive(Clone, Copy)]
struct CoordinatorTiming {
    lease_renew: Duration,
    resync: Duration,
    base_backoff: Duration,
    max_backoff: Duration,
    max_concurrent: usize,
}

impl Default for CoordinatorTiming {
    fn default() -> Self {
        let base_ms = crate::runtime::env_parse_clamped(
            "RGNIX_OPERATOR_BACKOFF_BASE_MS",
            1000u64,
            100,
            30_000,
        );
        let max_ms = crate::runtime::env_parse_clamped(
            "RGNIX_OPERATOR_BACKOFF_MAX_MS",
            30_000u64,
            base_ms,
            600_000,
        );
        Self {
            lease_renew: operator_lease_renew(),
            resync: operator_resync_interval(),
            base_backoff: Duration::from_millis(base_ms),
            max_backoff: Duration::from_millis(max_ms),
            max_concurrent: operator_max_concurrent_reconciles(),
        }
    }
}

type GcStream = Pin<Box<dyn futures::Stream<Item = Result<Event<Dyn>, watcher::Error>> + Send>>;
type GwEvent = (Option<String>, Result<Event<Dyn>, watcher::Error>);
type GwStream = Pin<Box<dyn futures::Stream<Item = GwEvent> + Send>>;

async fn refresh_operator_leadership(
    backend: &Arc<dyn OperatorBackend>,
    lease_ns: &str,
    lease_name: &str,
    identity: &str,
    health: &OperatorHealth,
) -> bool {
    let was_leader = health.is_leader();
    match backend.claim_lease(lease_ns, lease_name, identity).await {
        LeaseOutcome::Acquired(until) => {
            health.lease_acquired_total.fetch_add(1, Ordering::Relaxed);
            health.set_leader(true, until);
            if !was_leader {
                log::info!("operator acquired leader lease {lease_ns}/{lease_name} as {identity}");
            }
            true
        }
        LeaseOutcome::Contended => {
            health.lease_contended_total.fetch_add(1, Ordering::Relaxed);
            health.set_leader(false, 0);
            if was_leader {
                log::warn!("operator lost leader lease {lease_ns}/{lease_name}");
            }
            false
        }
        LeaseOutcome::Error(e) => {
            health.lease_error_total.fetch_add(1, Ordering::Relaxed);
            health.set_leader(false, 0);
            log::warn!("operator lease renewal error ({lease_ns}/{lease_name}): {e:#}");
            false
        }
        LeaseOutcome::Timeout => {
            health.lease_error_total.fetch_add(1, Ordering::Relaxed);
            health.set_leader(false, 0);
            log::warn!("operator lease renewal timed out ({lease_ns}/{lease_name})");
            false
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_coordinator(
    opts: Opts,
    backend: Arc<dyn OperatorBackend>,
    mut gc_s: GcStream,
    mut gw_s: GwStream,
    mut gpc_s: GwStream,
    health: Arc<OperatorHealth>,
    timing: CoordinatorTiming,
    mut shutdown: ShutdownWatch,
) {
    let lease_ns = opts.resolved_lease_namespace();
    let lease_name = opts.lease_name.clone();
    let identity = opts.resolved_identity();
    let opts = Arc::new(opts);

    let mut gc_objects = BTreeMap::<String, Arc<Dyn>>::new();
    let mut cls = BTreeMap::<String, Option<ProxyConfigSpec>>::new();
    let mut gpc_map: GpcMap = BTreeMap::new();
    let mut gpc_ik = BTreeMap::<Option<String>, BTreeSet<GwKey>>::new();
    let mut ik = BTreeMap::<Option<String>, BTreeSet<GwKey>>::new();
    let mut gws = BTreeMap::<GwKey, Arc<Dyn>>::new();
    let mut seen = BTreeMap::<GwKey, (String, i64)>::new();
    let mut queue = ReconcileQueue::new(
        operator_max_queue_keys(),
        timing.base_backoff,
        timing.max_backoff,
    );
    let mut workers: JoinSet<(GwKey, (String, i64), Result<()>)> = JoinSet::new();

    let mut lease_tick = tokio::time::interval(timing.lease_renew);
    lease_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut resync_tick = tokio::time::interval_at(Instant::now() + timing.resync, timing.resync);
    resync_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut was_leader = false;

    loop {
        health.touch_heartbeat();
        let now = Instant::now();
        if health.is_leader() {
            let slots = timing.max_concurrent.saturating_sub(workers.len());
            if slots > 0 {
                for key in queue.pop_ready(now, slots) {
                    let Some(gw) = gws.get(&key).cloned() else {
                        queue.remove(&key);
                        continue;
                    };
                    let Some(class_cfg) = cls.get(gcn(&gw)) else {
                        queue.remove(&key);
                        seen.remove(&key);
                        continue;
                    };
                    let gk = (
                        gw.uid().unwrap_or_default(),
                        gw.metadata.generation.unwrap_or(0),
                    );
                    let resolved_cfg =
                        resolve_effective_gateway_config(&gw, class_cfg.as_ref(), &gpc_map);
                    let backend = backend.clone();
                    let opts = opts.clone();
                    let health_w = health.clone();
                    workers.spawn(async move {
                        if !health_w.is_leader() {
                            return (
                                key,
                                gk,
                                Err(anyhow::anyhow!("leadership lost before write")),
                            );
                        }
                        let res = match resolved_cfg {
                            Ok(eff) if has_any_supported_listener(&gw) => {
                                backend.reconcile_gateway(&gw, &opts, eff.as_ref()).await
                            }
                            Ok(_) => {
                                let patch = gateway_rejection_status_patch(
                                    &gw,
                                    "ListenersNotValid",
                                    "Invalid listener",
                                    "Invalid",
                                    "No valid listener",
                                    Some(unsupported_listeners_status(&gw)),
                                );
                                backend.reject_gateway(&gw, &opts, &patch).await
                            }
                            Err(e) => {
                                let msg = format!("{e:#}");
                                let patch = gateway_rejection_status_patch(
                                    &gw,
                                    "InvalidParameters",
                                    &msg,
                                    "InvalidParameters",
                                    &msg,
                                    None,
                                );
                                backend.reject_gateway(&gw, &opts, &patch).await
                            }
                        };
                        (key, gk, res)
                    });
                }
            }
        }
        health.set_queue_depth(queue.pending_len());

        let next_wakeup = if health.is_leader() {
            queue.next_wakeup()
        } else {
            None
        };
        let wakeup_sleep = async move {
            match next_wakeup {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            _ = shutdown.changed() => break,
            _ = lease_tick.tick() => {
                let is_leader = refresh_operator_leadership(
                    &backend,
                    &lease_ns,
                    &lease_name,
                    &identity,
                    &health,
                )
                .await;
                if is_leader && !was_leader {
                    for (name, gc) in &gc_objects {
                        let res = resolve_gateway_class_config(gc, &gpc_map);
                        let (ok, msg) = match &res {
                            Ok(_) => (true, "Accepted".to_owned()),
                            Err(m) => (false, m.clone()),
                        };
                        if let Some(p) = gateway_class_status_patch_with_message(gc, ok, &msg)
                            && let Err(e) = backend.patch_gateway_class_status(name, &p).await
                        {
                            log::warn!("operator GatewayClass status {name}: {e:#}");
                        }
                    }
                    let now = Instant::now();
                    for (k, gw) in &gws {
                        if cls.contains_key(gcn(gw)) {
                            queue.enqueue(k.clone(), now, true);
                        }
                    }
                } else if !is_leader && was_leader {
                    workers.abort_all();
                    while workers.join_next().await.is_some() {}
                    for entry in queue.entries.values_mut() {
                        entry.in_flight = false;
                        entry.dirty = true;
                    }
                }
                was_leader = is_leader;
            }
            Some(joined) = workers.join_next(), if !workers.is_empty() => {
                if let Ok((key, gk, res)) = joined {
                    let now = Instant::now();
                    match res {
                        Ok(()) => {
                            health.record_reconcile_result(true);
                            seen.insert(key.clone(), gk);
                            queue.complete(&key, true, now);
                        }
                        Err(e) => {
                            if health.is_leader() {
                                health.record_reconcile_result(false);
                                log::warn!("operator reconcile {}/{}: {e:#}", key.0, key.1);
                            }
                            queue.complete(&key, false, now);
                        }
                    }
                }
            }
            _ = wakeup_sleep => {}
            Some(res) = gc_s.next() => match res {
                Err(e) => {
                    health.set_gc_watch_healthy(false);
                    log::warn!("operator GatewayClass watch error: {e:#}");
                }
                Ok(ev) => {
                    health.set_gc_watch_healthy(true);
                    match ev {
                        Event::Init => {
                            health.set_gc_synced(false);
                        }
                        Event::InitDone => {
                            health.set_gc_synced(true);
                        }
                        Event::Apply(gc) | Event::InitApply(gc)
                            if text(&gc.data["spec"], "controllerName", "")
                                == opts.effective_controller_name() =>
                        {
                            let n = gc.name_any();
                            let gc = Arc::new(gc);
                            gc_objects.insert(n.clone(), gc.clone());
                            let resolved = resolve_gateway_class_config(&gc, &gpc_map);
                            let (ok, msg, changed) = match resolved {
                                Ok(cfg) => {
                                    let prev = cls.insert(n.clone(), cfg.clone());
                                    (true, "Accepted".to_owned(), prev != Some(cfg))
                                }
                                Err(e) => {
                                    cls.remove(&n);
                                    (false, e, false)
                                }
                            };
                            if health.is_leader()
                                && let Some(p) = gateway_class_status_patch_with_message(&gc, ok, &msg)
                                && let Err(e) = backend.patch_gateway_class_status(&n, &p).await
                            {
                                log::warn!("operator GatewayClass status {n}: {e:#}");
                            }
                            if changed {
                                let now = Instant::now();
                                for (k, gw) in &gws {
                                    if gcn(gw) == n {
                                        seen.remove(k);
                                        queue.enqueue(k.clone(), now, true);
                                    }
                                }
                            }
                        }
                        Event::Delete(gc) => {
                            let n = gc.name_any();
                            gc_objects.remove(&n);
                            cls.remove(&n);
                        }
                        _ => {}
                    }
                }
            },
            Some((scope, res)) = gpc_s.next() => match res {
                Err(e) => log::warn!("operator GatewayProxyConfig watch error (scope={scope:?}): {e:#}"),
                Ok(ev) => {
                    let mut dirty = false;
                    match ev {
                        Event::Init => {
                            gpc_ik.entry(scope).or_default().clear();
                        }
                        Event::InitDone => {
                            let keep = gpc_ik.remove(&scope).unwrap_or_default();
                            gpc_map.retain(|k, _| scope.as_deref().is_some_and(|s| k.0 != s) || keep.contains(k));
                            dirty = true;
                        }
                        Event::Delete(obj) => {
                            let k = (nsf(&obj).into(), obj.name_any());
                            gpc_map.remove(&k);
                            dirty = true;
                        }
                        Event::InitApply(obj) => {
                            let k = (nsf(&obj).into(), obj.name_any());
                            gpc_ik.entry(scope).or_default().insert(k.clone());
                            gpc_map.insert(k, parse_gpc_entry(&obj));
                            dirty = true;
                        }
                        Event::Apply(obj) => {
                            let k = (nsf(&obj).into(), obj.name_any());
                            gpc_map.insert(k, parse_gpc_entry(&obj));
                            dirty = true;
                        }
                    }
                    if dirty {
                        for (name, gc) in &gc_objects {
                            let resolved = resolve_gateway_class_config(gc, &gpc_map);
                            let (ok, msg) = match resolved {
                                Ok(cfg) => {
                                    cls.insert(name.clone(), cfg);
                                    (true, "Accepted".to_owned())
                                }
                                Err(e) => {
                                    cls.remove(name);
                                    (false, e)
                                }
                            };
                            if health.is_leader()
                                && let Some(p) = gateway_class_status_patch_with_message(gc, ok, &msg)
                                && let Err(e) = backend.patch_gateway_class_status(name, &p).await
                            {
                                log::warn!("operator GatewayClass status {name}: {e:#}");
                            }
                        }
                        let now = Instant::now();
                        for (k, gw) in &gws {
                            if cls.contains_key(gcn(gw)) {
                                seen.remove(k);
                                queue.enqueue(k.clone(), now, true);
                            }
                        }
                    }
                }
            },
            Some((scope, res)) = gw_s.next() => match res {
                Err(e) => {
                    health.set_gw_scope_healthy(scope.clone(), false);
                    log::warn!("operator Gateway watch error (scope={scope:?}): {e:#}");
                }
                Ok(ev) => {
                    health.set_gw_scope_healthy(scope.clone(), true);
                    match ev {
                        Event::Init => {
                            health.set_gw_scope_synced(scope.clone(), false);
                            ik.entry(scope).or_default().clear();
                        }
                        Event::InitDone => {
                            let keep = ik.remove(&scope).unwrap_or_default();
                            gws.retain(|k: &GwKey, _| scope.as_deref().is_some_and(|s| k.0 != s) || keep.contains(k));
                            seen.retain(|k, _| gws.contains_key(k));
                            queue.retain(|k| gws.contains_key(k));
                            health.set_gw_scope_synced(scope, true);
                        }
                        Event::Delete(gw) => {
                            let k = (nsf(&gw).into(), gw.name_any());
                            gws.remove(&k);
                            seen.remove(&k);
                            queue.remove(&k);
                        }
                        Event::InitApply(gw) => {
                            let n = nsf(&gw).to_owned();
                            let (k, gw) = ((n, gw.name_any()), Arc::new(gw));
                            ik.entry(scope).or_default().insert(k.clone());
                            gws.insert(k.clone(), gw.clone());
                            if !cls.contains_key(gcn(&gw)) {
                                seen.remove(&k);
                                queue.remove(&k);
                                continue;
                            }
                            let gk = (gw.uid().unwrap_or_default(), gw.metadata.generation.unwrap_or(0));
                            if seen.get(&k) != Some(&gk) {
                                queue.enqueue(k, Instant::now(), true);
                            }
                        }
                        Event::Apply(gw) => {
                            let n = nsf(&gw).to_owned();
                            let (k, gw) = ((n, gw.name_any()), Arc::new(gw));
                            gws.insert(k.clone(), gw.clone());
                            if !cls.contains_key(gcn(&gw)) {
                                seen.remove(&k);
                                queue.remove(&k);
                                continue;
                            }
                            let gk = (gw.uid().unwrap_or_default(), gw.metadata.generation.unwrap_or(0));
                            if seen.get(&k) != Some(&gk) {
                                queue.enqueue(k, Instant::now(), true);
                            }
                        }
                    }
                }
            },
            _ = resync_tick.tick() => {
                if health.is_leader() {
                    let now = Instant::now();
                    for (k, gw) in &gws {
                        if cls.contains_key(gcn(gw)) {
                            queue.enqueue(k.clone(), now, false);
                        }
                    }
                }
            }
        }
    }
    workers.abort_all();
    while workers.join_next().await.is_some() {}
    health.set_leader(false, 0);
}

fn build_gpc_watcher_stream(client: &Client, opts: &Opts, lease_ns: String) -> GwStream {
    let gpcr = super::controller::resource(PROXY_CONFIG_KIND);
    if opts.watch_namespaces.is_empty() {
        Box::pin(
            watcher::watcher(
                Api::<Dyn>::all_with(client.clone(), &gpcr),
                watcher::Config::default(),
            )
            .default_backoff()
            .map(|e| (None::<String>, e)),
        )
    } else {
        let mut scopes: BTreeSet<String> = opts.watch_namespaces.iter().cloned().collect();
        scopes.insert(lease_ns);
        Box::pin(futures::stream::select_all(
            scopes
                .into_iter()
                .map(|ns| {
                    let tag = ns.clone();
                    Box::pin(
                        watcher::watcher(
                            Api::<Dyn>::namespaced_with(client.clone(), &ns, &gpcr),
                            watcher::Config::default(),
                        )
                        .default_backoff()
                        .map(move |e| (Some(tag.clone()), e)),
                    ) as GwStream
                })
                .collect::<Vec<_>>(),
        ))
    }
}

async fn build_gpc_stream(client: &Client, opts: &Opts, mut shutdown: ShutdownWatch) -> GwStream {
    let gpcr = super::controller::resource(PROXY_CONFIG_KIND);
    let lease_ns = opts.resolved_lease_namespace();
    let probe_api: Api<Dyn> = Api::namespaced_with(client.clone(), &lease_ns, &gpcr);
    let probe_timeout = operator_lease_timeout();
    let probe_res = tokio::time::timeout(
        probe_timeout,
        probe_api.list(&ListParams::default().limit(1)),
    )
    .await;
    if matches!(probe_res, Ok(Ok(_))) {
        return build_gpc_watcher_stream(client, opts, lease_ns);
    }
    let reprobe = operator_crd_reprobe_interval();
    match &probe_res {
        Ok(Err(kube::Error::Api(err))) if err.code == 403 => {
            log::error!(
                "RBAC 403 Forbidden listing GatewayProxyConfig in namespace {lease_ns}: {} (re-probing every {}s)",
                err.message,
                reprobe.as_secs()
            );
        }
        Ok(Err(kube::Error::Api(err))) if err.code == 404 => {
            log::info!(
                "GatewayProxyConfig CRD not installed (404); continuing with operator defaults and re-probing every {}s",
                reprobe.as_secs()
            );
        }
        Ok(Err(err)) => {
            log::warn!(
                "GatewayProxyConfig initial probe error ({err:#}); re-probing every {}s",
                reprobe.as_secs()
            );
        }
        Err(_) => {
            log::warn!(
                "GatewayProxyConfig initial probe timed out; re-probing every {}s",
                reprobe.as_secs()
            );
        }
        Ok(Ok(_)) => unreachable!(),
    }
    let (tx, rx) = tokio::sync::mpsc::channel::<GwEvent>(256);
    let client = client.clone();
    let opts = opts.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(reprobe);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        interval.tick().await;
        loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = tx.closed() => return,
                _ = interval.tick() => {
                    let ready = matches!(
                        tokio::time::timeout(
                            probe_timeout,
                            probe_api.list(&ListParams::default().limit(1)),
                        )
                        .await,
                        Ok(Ok(_))
                    );
                    if ready {
                        log::info!("GatewayProxyConfig CRD became available; starting live watch");
                        break;
                    }
                }
            }
        }
        let mut stream = build_gpc_watcher_stream(&client, &opts, lease_ns);
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                item = stream.next() => match item {
                    Some(ev) => {
                        if tx.send(ev).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
        }
    });
    Box::pin(futures::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    }))
}

pub async fn run(opts: Opts, shutdown: ShutdownWatch) -> Result<()> {
    run_with_extensions(opts, crate::ext::RuntimeExtensions::default(), shutdown).await
}

pub async fn run_with_extensions(
    opts: Opts,
    extensions: crate::ext::RuntimeExtensions,
    shutdown: ShutdownWatch,
) -> Result<()> {
    opts.validate()?;
    crate::tls_policy::init_crypto_provider();
    let client = Client::try_default().await.context("init k8s client")?;
    let expected_gw_scopes = opts.watch_namespaces.len().max(1);
    let health = Arc::new(OperatorHealth::new(expected_gw_scopes));
    let health_task = tokio::spawn(serve_health(
        opts.resolved_admin_listen(),
        health.clone(),
        extensions.auth_verifier.clone(),
        extensions.admin_tls_source.clone(),
        shutdown.clone(),
    ));
    let bg_handles: Vec<_> = extensions
        .background_services
        .into_iter()
        .map(|(_name, svc)| {
            let shut = shutdown.clone();
            tokio::spawn(async move {
                svc.start_with_context(crate::runtime::BackgroundContext {
                    shutdown: shut,
                    shared: None,
                })
                .await;
            })
        })
        .collect();
    let gcr = super::controller::resource("GatewayClass");
    let gwr = super::controller::resource("Gateway");
    let gc_api = Api::<Dyn>::all_with(client.clone(), &gcr);
    let gc_s: GcStream =
        Box::pin(watcher::watcher(gc_api, watcher::Config::default()).default_backoff());
    let gw_s: GwStream = Box::pin(futures::stream::select_all(
        if opts.watch_namespaces.is_empty() {
            vec![Box::pin(
                watcher::watcher(
                    Api::<Dyn>::all_with(client.clone(), &gwr),
                    watcher::Config::default(),
                )
                .default_backoff()
                .map(|e| (None::<String>, e)),
            ) as GwStream]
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
                    ) as GwStream
                })
                .collect()
        },
    ));
    let gpc_s = build_gpc_stream(&client, &opts, shutdown.clone()).await;
    let backend: Arc<dyn OperatorBackend> = Arc::new(KubeOperatorBackend::new(
        client,
        opts.effective_field_manager(),
        extensions.operator_mutator.clone(),
        extensions.audit_sink.clone(),
    ));
    run_coordinator(
        opts,
        backend,
        gc_s,
        gw_s,
        gpc_s,
        health,
        CoordinatorTiming::default(),
        shutdown,
    )
    .await;
    let _ = health_task.await;
    for handle in bg_handles {
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway::proxy_config::*;
    use kube::core::DynamicObject;
    use serde_json::json;
    use tokio::sync::mpsc;

    type WriteRecord = (String, String, i64, String, DesiredGatewayResources);
    type WriteLog = Arc<Mutex<Vec<WriteRecord>>>;

    fn sample_gc(name: &str) -> DynamicObject {
        serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GatewayClass",
            "metadata": { "name": name, "generation": 1 },
            "spec": { "controllerName": CONTROLLER }
        }))
        .unwrap()
    }

    fn sample_gc_with_ref(name: &str, cfg_ns: &str, cfg_name: &str) -> DynamicObject {
        serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GatewayClass",
            "metadata": { "name": name, "generation": 1 },
            "spec": {
                "controllerName": CONTROLLER,
                "parametersRef": {
                    "group": PROXY_CONFIG_GROUP,
                    "kind": PROXY_CONFIG_KIND,
                    "namespace": cfg_ns,
                    "name": cfg_name
                }
            }
        }))
        .unwrap()
    }

    fn sample_gw(ns: &str, name: &str, generation: i64) -> DynamicObject {
        serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {
                "name": name,
                "namespace": ns,
                "uid": format!("uid-{ns}-{name}"),
                "generation": generation
            },
            "spec": {
                "gatewayClassName": "rgnix",
                "listeners": [{ "name": "http", "protocol": "HTTP", "port": 80 }]
            }
        }))
        .unwrap()
    }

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

        let iso_opts = OperatorOptions {
            watch_namespaces: vec!["edge".into(), "other-team".into()],
            isolate_data_plane_namespace: true,
            ..Default::default()
        };
        let iso_deploy = desired_deployment(&gw, &iso_opts);
        let iso_args: Vec<&str> = iso_deploy["spec"]["template"]["spec"]["containers"][0]["args"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        let watch_vals: Vec<&str> = iso_args
            .windows(2)
            .filter(|w| w[0] == "--watch-namespace")
            .map(|w| w[1])
            .collect();
        assert_eq!(watch_vals, vec!["edge"]);
    }

    #[test]
    fn proxy_config_reaches_generated_children_and_relinquishes_replicas_for_hpa() {
        let class_cfg = ProxyConfigSpec {
            replicas: Some(3),
            resources: Some(json!({
                "requests": { "cpu": "500m", "memory": "256Mi" },
                "limits": { "cpu": "2", "memory": "1Gi" }
            })),
            node_selector: BTreeMap::from([("node-pool".into(), "edge".into())]),
            topology_spread_constraints: vec![json!({
                "maxSkew": 1,
                "topologyKey": "topology.kubernetes.io/zone",
                "whenUnsatisfiable": "DoNotSchedule"
            })],
            pdb: Some(PdbSpec {
                enabled: true,
                min_available: Some(IntOrString::String("50%".into())),
                max_unavailable: None,
            }),
            shutdown: Some(ShutdownSpec {
                enabled: true,
                pre_stop_seconds: 12,
                grace_seconds: 5,
                timeout_seconds: 30,
                termination_grace_period_seconds: 65,
                drain_file: None,
            }),
            service: Some(ServiceConfigSpec {
                service_type: Some("LoadBalancer".into()),
                external_traffic_policy: Some("Local".into()),
                load_balancer_class: Some("service.k8s.aws/nlb".into()),
                annotations: BTreeMap::from([("custom.io/tier".into(), "class".into())]),
                ..Default::default()
            }),
            runtime: Some(RuntimeConfigSpec {
                threads: Some(4),
                max_inflight: Some(4096),
                max_plugin_instances: Some(64),
                extra_args: vec!["--require-pqc".into()],
                ..Default::default()
            }),
            ..Default::default()
        };
        class_cfg.validate().unwrap();

        let gw_override = ProxyConfigSpec {
            autoscaling: Some(AutoscalingSpec {
                enabled: true,
                external_managed: false,
                min_replicas: Some(2),
                max_replicas: Some(12),
                target_cpu_utilization_percentage: Some(70),
                target_memory_utilization_percentage: Some(80),
            }),
            service: Some(ServiceConfigSpec {
                annotations: BTreeMap::from([("custom.io/tier".into(), "gateway".into())]),
                ..Default::default()
            }),
            ..Default::default()
        };
        gw_override.validate().unwrap();
        let effective = class_cfg.merge(&gw_override);
        effective.validate().unwrap();

        let gw = sample_gw("prod", "checkout", 1);
        let bundle = desired_bundle(&gw, &OperatorOptions::default(), Some(&effective));

        // HPA owns replicas: Deployment.spec.replicas MUST be omitted so SSA never fights HPA.
        assert!(
            bundle.deployment["spec"].get("replicas").is_none(),
            "Deployment.spec.replicas must be omitted when autoscaling is enabled"
        );
        let pod_spec = &bundle.deployment["spec"]["template"]["spec"];
        let cont = &pod_spec["containers"][0];
        assert_eq!(cont["resources"]["limits"]["memory"], "1Gi");
        assert_eq!(pod_spec["nodeSelector"]["node-pool"], "edge");
        assert_eq!(
            pod_spec["topologySpreadConstraints"][0]["topologyKey"],
            "topology.kubernetes.io/zone"
        );
        assert_eq!(pod_spec["terminationGracePeriodSeconds"], 65);
        assert_eq!(pod_spec["volumes"][0]["name"], "drain");
        let args: Vec<&str> = cont["args"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(args.contains(&"--drain-file=/var/run/rgnix/drain"));
        assert!(args.contains(&"--shutdown-grace-seconds=5"));
        assert!(args.contains(&"--shutdown-timeout-seconds=30"));
        assert_eq!(
            cont["lifecycle"]["preStop"]["exec"]["command"],
            json!([
                "rgnix",
                "drain-wait",
                "--file",
                "/var/run/rgnix/drain",
                "--sleep",
                "12"
            ])
        );

        // Custom drainFile must propagate to args, shell-free preStop, and volumeMounts.
        let mut custom_cfg = effective.clone();
        custom_cfg.shutdown.as_mut().unwrap().drain_file = Some("/run/custom-drain/marker".into());
        custom_cfg.validate().unwrap();
        let custom_bundle = desired_bundle(&gw, &OperatorOptions::default(), Some(&custom_cfg));
        let custom_cont = &custom_bundle.deployment["spec"]["template"]["spec"]["containers"][0];
        let custom_args: Vec<&str> = custom_cont["args"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(custom_args.contains(&"--drain-file=/run/custom-drain/marker"));
        assert_eq!(
            custom_cont["lifecycle"]["preStop"]["exec"]["command"],
            json!([
                "rgnix",
                "drain-wait",
                "--file",
                "/run/custom-drain/marker",
                "--sleep",
                "12"
            ])
        );
        assert_eq!(
            custom_cont["volumeMounts"][0]["mountPath"],
            "/run/custom-drain"
        );
        assert!(args.contains(&"--threads=4"));
        assert!(args.contains(&"--max-inflight=4096"));
        assert!(args.contains(&"--max-plugin-instances=64"));
        assert!(args.contains(&"--require-pqc"));

        // Service inherits class LB settings and gateway annotation override.
        assert_eq!(bundle.service["spec"]["externalTrafficPolicy"], "Local");
        assert_eq!(
            bundle.service["spec"]["loadBalancerClass"],
            "service.k8s.aws/nlb"
        );
        assert_eq!(
            bundle.service["metadata"]["annotations"]["custom.io/tier"],
            "gateway"
        );

        // PDB and HPA generated with Gateway ownerReferences.
        let pdb = bundle.pdb.expect("PDB must be generated");
        assert_eq!(pdb["kind"], "PodDisruptionBudget");
        assert_eq!(pdb["spec"]["minAvailable"], "50%");
        assert_eq!(pdb["metadata"]["ownerReferences"][0]["name"], "checkout");

        let hpa = bundle.hpa.expect("HPA must be generated");
        assert_eq!(hpa["kind"], "HorizontalPodAutoscaler");
        assert_eq!(hpa["spec"]["minReplicas"], 2);
        assert_eq!(hpa["spec"]["maxReplicas"], 12);
        assert_eq!(hpa["spec"]["scaleTargetRef"]["name"], "rgnix-gw-checkout");
        assert_eq!(hpa["spec"]["metrics"].as_array().unwrap().len(), 2);

        // External HPA mode omits BOTH Deployment.spec.replicas AND managed HPA.
        let ext_cfg = ProxyConfigSpec {
            autoscaling: Some(AutoscalingSpec {
                enabled: false,
                external_managed: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        let ext_bundle = desired_bundle(&gw, &OperatorOptions::default(), Some(&ext_cfg));
        assert!(ext_bundle.deployment["spec"].get("replicas").is_none());
        assert!(ext_bundle.hpa.is_none());
    }

    async fn http_get(addr: std::net::SocketAddr, path: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        String::from_utf8_lossy(&out).into_owned()
    }

    #[tokio::test]
    async fn test_e2e_regression_operator_health_probe_endpoints() {
        let lis = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lis.local_addr().unwrap();
        let health = Arc::new(OperatorHealth::new(1));
        let (tx, rx) = tokio::sync::watch::channel(false);
        let h = tokio::spawn(serve_health_on(lis, health.clone(), rx));

        assert!(http_get(addr, "/healthz").await.contains("200 OK"));
        assert!(
            http_get(addr, "/readyz")
                .await
                .contains("503 Service Unavailable")
        );

        health.set_gc_watch_healthy(true);
        health.set_gc_synced(true);
        health.set_gw_scope_healthy(None, true);
        health.set_gw_scope_synced(None, true);
        assert!(http_get(addr, "/readyz").await.contains("200 OK"));
        assert!(!health.is_leader());

        health.record_reconcile_result(false);
        assert!(http_get(addr, "/healthz").await.contains("200 OK"));
        let status = http_get(addr, "/status").await;
        assert!(status.contains("200 OK") && status.contains("\"reconcile_errors_total\":1"));
        let metrics = http_get(addr, "/metrics").await;
        assert!(
            metrics.contains("200 OK")
                && metrics.contains("rgnix_operator_reconcile_errors_total 1")
                && metrics.contains("rgnix_operator_ready 1")
                && metrics.contains("rgnix_operator_leader 0")
        );

        health.set_gw_scope_healthy(None, false);
        assert!(
            http_get(addr, "/readyz")
                .await
                .contains("503 Service Unavailable")
        );
        health.set_gw_scope_healthy(None, true);
        assert!(http_get(addr, "/readyz").await.contains("200 OK"));

        assert!(http_get(addr, "/unknown").await.contains("404 Not Found"));
        let _ = tx.send(true);
        h.await.unwrap();
    }

    struct SharedMockLease {
        holder: Mutex<Option<(String, Instant)>>,
        ttl: Duration,
    }

    impl SharedMockLease {
        fn new(ttl: Duration) -> Self {
            Self {
                holder: Mutex::new(None),
                ttl,
            }
        }
        fn claim(&self, id: &str) -> LeaseOutcome {
            let mut g = self.holder.lock().unwrap();
            let now = Instant::now();
            if let Some((cur, exp)) = g.as_ref()
                && cur != id
                && *exp > now
            {
                return LeaseOutcome::Contended;
            }
            *g = Some((id.to_owned(), now + self.ttl));
            LeaseOutcome::Acquired(now_unix_secs() + 30)
        }
        fn release(&self, id: &str) {
            let mut g = self.holder.lock().unwrap();
            if g.as_ref().is_some_and(|(cur, _)| cur == id) {
                *g = None;
            }
        }
    }

    struct MockBackend {
        lease: Arc<SharedMockLease>,
        writes: WriteLog,
        fail_counts: Arc<Mutex<BTreeMap<GwKey, usize>>>,
        slow_keys: Arc<Mutex<BTreeMap<GwKey, Duration>>>,
    }

    #[async_trait]
    impl OperatorBackend for MockBackend {
        async fn claim_lease(&self, _ns: &str, _name: &str, id: &str) -> LeaseOutcome {
            self.lease.claim(id)
        }
        async fn patch_gateway_class_status(&self, _name: &str, _patch: &Value) -> Result<()> {
            Ok(())
        }
        async fn reconcile_gateway(
            &self,
            gw: &Dyn,
            opts: &Opts,
            cfg: Option<&ProxyConfigSpec>,
        ) -> Result<()> {
            let key = (nsf(gw).to_owned(), gw.name_any());
            let delay = self.slow_keys.lock().unwrap().get(&key).copied();
            if let Some(d) = delay {
                tokio::time::sleep(d).await;
            }
            let fail = {
                let mut map = self.fail_counts.lock().unwrap();
                if let Some(rem) = map.get_mut(&key)
                    && *rem > 0
                {
                    *rem -= 1;
                    true
                } else {
                    false
                }
            };
            if fail {
                anyhow::bail!("simulated temporary API error for {}/{}", key.0, key.1);
            }
            let bundle = desired_bundle(gw, opts, cfg);
            self.writes.lock().unwrap().push((
                opts.resolved_identity(),
                format!("{}/{}", key.0, key.1),
                gw.metadata.generation.unwrap_or(0),
                opts.data_plane_image.clone(),
                bundle,
            ));
            Ok(())
        }
        async fn reject_gateway(&self, _gw: &Dyn, _opts: &Opts, _patch: &Value) -> Result<()> {
            Ok(())
        }
    }

    fn channel_gc_stream(
        rx: mpsc::UnboundedReceiver<Result<Event<Dyn>, watcher::Error>>,
    ) -> GcStream {
        Box::pin(futures::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        }))
    }

    fn channel_gw_stream(rx: mpsc::UnboundedReceiver<GwEvent>) -> GwStream {
        Box::pin(futures::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        }))
    }

    #[tokio::test]
    async fn multi_replica_upgrade_leader_fencing_and_handoff() {
        let lease = Arc::new(SharedMockLease::new(Duration::from_secs(5)));
        let writes: WriteLog = Arc::new(Mutex::new(Vec::new()));
        let backend = Arc::new(MockBackend {
            lease: lease.clone(),
            writes: writes.clone(),
            fail_counts: Arc::new(Mutex::new(BTreeMap::new())),
            slow_keys: Arc::new(Mutex::new(BTreeMap::new())),
        });
        let timing = CoordinatorTiming {
            lease_renew: Duration::from_millis(25),
            resync: Duration::from_secs(60),
            base_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(50),
            max_concurrent: 4,
        };

        let (gc_tx_a, gc_rx_a) = mpsc::unbounded_channel();
        let (gw_tx_a, gw_rx_a) = mpsc::unbounded_channel();
        let (_gpc_tx_a, gpc_rx_a) = mpsc::unbounded_channel();
        let health_a = Arc::new(OperatorHealth::new(1));
        let (shut_tx_a, shut_rx_a) = tokio::sync::watch::channel(false);
        let opts_a = OperatorOptions {
            identity: Some("op-old-a".into()),
            data_plane_image: "ghcr.io/samuelsupe/rgnix:2.2.1".into(),
            ..Default::default()
        };
        let task_a = tokio::spawn(run_coordinator(
            opts_a,
            backend.clone(),
            channel_gc_stream(gc_rx_a),
            channel_gw_stream(gw_rx_a),
            channel_gw_stream(gpc_rx_a),
            health_a.clone(),
            timing,
            shut_rx_a,
        ));

        gc_tx_a.send(Ok(Event::Init)).unwrap();
        gc_tx_a
            .send(Ok(Event::InitApply(sample_gc("rgnix"))))
            .unwrap();
        gc_tx_a.send(Ok(Event::InitDone)).unwrap();
        gw_tx_a.send((None, Ok(Event::Init))).unwrap();
        gw_tx_a
            .send((None, Ok(Event::InitApply(sample_gw("edge", "gw-1", 1)))))
            .unwrap();
        gw_tx_a.send((None, Ok(Event::InitDone))).unwrap();

        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let done = health_a.is_ready()
                    && health_a.is_leader()
                    && !writes.lock().unwrap().is_empty();
                if done {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("replica A should become leader and write v2.2.1 manifest");

        let (gc_tx_b, gc_rx_b) = mpsc::unbounded_channel();
        let (gw_tx_b, gw_rx_b) = mpsc::unbounded_channel();
        let (_gpc_tx_b, gpc_rx_b) = mpsc::unbounded_channel();
        let health_b = Arc::new(OperatorHealth::new(1));
        let (shut_tx_b, shut_rx_b) = tokio::sync::watch::channel(false);
        let opts_b = OperatorOptions {
            identity: Some("op-new-b".into()),
            data_plane_image: "ghcr.io/samuelsupe/rgnix:2.3.0".into(),
            ..Default::default()
        };
        let task_b = tokio::spawn(run_coordinator(
            opts_b,
            backend.clone(),
            channel_gc_stream(gc_rx_b),
            channel_gw_stream(gw_rx_b),
            channel_gw_stream(gpc_rx_b),
            health_b.clone(),
            timing,
            shut_rx_b,
        ));
        gc_tx_b.send(Ok(Event::Init)).unwrap();
        gc_tx_b
            .send(Ok(Event::InitApply(sample_gc("rgnix"))))
            .unwrap();
        gc_tx_b.send(Ok(Event::InitDone)).unwrap();
        gw_tx_b.send((None, Ok(Event::Init))).unwrap();
        gw_tx_b
            .send((None, Ok(Event::InitApply(sample_gw("edge", "gw-1", 1)))))
            .unwrap();
        gw_tx_b.send((None, Ok(Event::InitDone))).unwrap();

        tokio::time::timeout(Duration::from_secs(2), async {
            while !health_b.is_ready() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("standby replica B should report Ready after initial sync");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!health_b.is_leader());
        {
            let log = writes.lock().unwrap();
            assert!(
                log.iter()
                    .all(|(id, _, _, img, _)| id == "op-old-a" && img.ends_with("2.2.1")),
                "no competing writes from standby B allowed while A is leader"
            );
        }

        let _ = shut_tx_a.send(true);
        task_a.await.unwrap();
        lease.release("op-old-a");

        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let done = health_b.is_leader()
                    && writes
                        .lock()
                        .unwrap()
                        .iter()
                        .any(|(id, _, _, img, _)| id == "op-new-b" && img.ends_with("2.3.0"));
                if done {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("replica B should acquire lease and reconcile v2.3.0 after A exits");

        let _ = shut_tx_b.send(true);
        task_b.await.unwrap();
    }

    #[tokio::test]
    async fn keyed_queue_backoff_recovers_transient_error_without_blocking_other_gateways() {
        let lease = Arc::new(SharedMockLease::new(Duration::from_secs(5)));
        let writes: WriteLog = Arc::new(Mutex::new(Vec::new()));
        let fail_counts = Arc::new(Mutex::new(BTreeMap::from([(
            ("edge".into(), "gw-flaky".into()),
            2usize,
        )])));
        let slow_keys = Arc::new(Mutex::new(BTreeMap::from([(
            ("edge".into(), "gw-flaky".into()),
            Duration::from_millis(60),
        )])));
        let backend = Arc::new(MockBackend {
            lease,
            writes: writes.clone(),
            fail_counts,
            slow_keys,
        });
        let timing = CoordinatorTiming {
            lease_renew: Duration::from_millis(25),
            resync: Duration::from_secs(60),
            base_backoff: Duration::from_millis(15),
            max_backoff: Duration::from_millis(60),
            max_concurrent: 4,
        };
        let (gc_tx, gc_rx) = mpsc::unbounded_channel();
        let (gw_tx, gw_rx) = mpsc::unbounded_channel();
        let (_gpc_tx, gpc_rx) = mpsc::unbounded_channel();
        let health = Arc::new(OperatorHealth::new(1));
        let (shut_tx, shut_rx) = tokio::sync::watch::channel(false);
        let opts = OperatorOptions {
            identity: Some("op-1".into()),
            ..Default::default()
        };
        let task = tokio::spawn(run_coordinator(
            opts,
            backend,
            channel_gc_stream(gc_rx),
            channel_gw_stream(gw_rx),
            channel_gw_stream(gpc_rx),
            health.clone(),
            timing,
            shut_rx,
        ));

        gc_tx.send(Ok(Event::Init)).unwrap();
        gc_tx
            .send(Ok(Event::InitApply(sample_gc("rgnix"))))
            .unwrap();
        gc_tx.send(Ok(Event::InitDone)).unwrap();
        gw_tx.send((None, Ok(Event::Init))).unwrap();
        gw_tx
            .send((None, Ok(Event::InitApply(sample_gw("edge", "gw-flaky", 1)))))
            .unwrap();
        gw_tx
            .send((None, Ok(Event::InitApply(sample_gw("edge", "gw-fast", 1)))))
            .unwrap();
        gw_tx.send((None, Ok(Event::InitDone))).unwrap();

        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let both = {
                    let log = writes.lock().unwrap();
                    let fast_ok = log
                        .iter()
                        .any(|(_, k, g, _, _)| k == "edge/gw-fast" && *g == 1);
                    let flaky_ok = log
                        .iter()
                        .any(|(_, k, g, _, _)| k == "edge/gw-flaky" && *g == 1);
                    fast_ok && flaky_ok
                };
                if both {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("both fast and flaky gateways should converge after backoff recovery");

        {
            let log = writes.lock().unwrap();
            assert_eq!(log[0].1, "edge/gw-fast");
        }
        assert!(health.is_live());
        assert_eq!(health.reconcile_errors_total.load(Ordering::Relaxed), 2);
        assert_eq!(
            health.consecutive_reconcile_errors.load(Ordering::Acquire),
            0
        );

        gw_tx
            .send((None, Ok(Event::Apply(sample_gw("edge", "gw-fast", 2)))))
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let done = writes
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|(_, k, g, _, _)| k == "edge/gw-fast" && *g == 2);
                if done {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("generation 2 must be reconciled");
        let count_after_g2 = writes
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, k, g, _, _)| k == "edge/gw-fast" && *g == 2)
            .count();
        gw_tx
            .send((None, Ok(Event::Apply(sample_gw("edge", "gw-fast", 2)))))
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let count_after_dup = writes
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, k, g, _, _)| k == "edge/gw-fast" && *g == 2)
            .count();
        assert_eq!(count_after_g2, count_after_dup);

        let _ = shut_tx.send(true);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn hpa_remains_in_control_across_periodic_reconciliation_with_gateway_class_parameters_ref()
     {
        let lease = Arc::new(SharedMockLease::new(Duration::from_secs(5)));
        let writes: WriteLog = Arc::new(Mutex::new(Vec::new()));
        let backend = Arc::new(MockBackend {
            lease,
            writes: writes.clone(),
            fail_counts: Arc::new(Mutex::new(BTreeMap::new())),
            slow_keys: Arc::new(Mutex::new(BTreeMap::new())),
        });
        let timing = CoordinatorTiming {
            lease_renew: Duration::from_millis(20),
            resync: Duration::from_millis(40),
            base_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(50),
            max_concurrent: 4,
        };
        let (gc_tx, gc_rx) = mpsc::unbounded_channel();
        let (gw_tx, gw_rx) = mpsc::unbounded_channel();
        let (gpc_tx, gpc_rx) = mpsc::unbounded_channel();
        let health = Arc::new(OperatorHealth::new(1));
        let (shut_tx, shut_rx) = tokio::sync::watch::channel(false);
        let opts = OperatorOptions {
            identity: Some("op-hpa".into()),
            ..Default::default()
        };
        let task = tokio::spawn(run_coordinator(
            opts,
            backend,
            channel_gc_stream(gc_rx),
            channel_gw_stream(gw_rx),
            channel_gw_stream(gpc_rx),
            health,
            timing,
            shut_rx,
        ));

        let gpc_obj: DynamicObject = serde_json::from_value(json!({
            "apiVersion": "rgnix.io/v1beta1",
            "kind": "GatewayProxyConfig",
            "metadata": { "name": "prod-defaults", "namespace": "rgnix-system" },
            "spec": {
                "autoscaling": {
                    "enabled": true,
                    "minReplicas": 2,
                    "maxReplicas": 8,
                    "targetCpuUtilizationPercentage": 65
                },
                "pdb": { "enabled": true, "minAvailable": 1 }
            }
        }))
        .unwrap();

        gpc_tx.send((None, Ok(Event::Init))).unwrap();
        gpc_tx.send((None, Ok(Event::InitApply(gpc_obj)))).unwrap();
        gpc_tx.send((None, Ok(Event::InitDone))).unwrap();
        gc_tx.send(Ok(Event::Init)).unwrap();
        gc_tx
            .send(Ok(Event::InitApply(sample_gc_with_ref(
                "rgnix",
                "rgnix-system",
                "prod-defaults",
            ))))
            .unwrap();
        gc_tx.send(Ok(Event::InitDone)).unwrap();
        gw_tx.send((None, Ok(Event::Init))).unwrap();
        gw_tx
            .send((None, Ok(Event::InitApply(sample_gw("edge", "gw-hpa", 1)))))
            .unwrap();
        gw_tx.send((None, Ok(Event::InitDone))).unwrap();

        // Wait for at least 3 reconciliations (initial + 2 periodic resyncs).
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let count = writes.lock().unwrap().len();
                if count >= 3 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("periodic resyncs should fire");

        {
            let log = writes.lock().unwrap();
            assert!(log.len() >= 3);
            for (_, _, _, _, bundle) in log.iter() {
                assert!(
                    bundle.deployment["spec"].get("replicas").is_none(),
                    "periodic SSA apply must keep spec.replicas omitted so HPA stays in control"
                );
                assert!(bundle.hpa.is_some());
                assert!(bundle.pdb.is_some());
            }
        }

        let _ = shut_tx.send(true);
        task.await.unwrap();
    }

    #[test]
    fn operator_propagates_secret_label_selector_once_to_data_plane_args() {
        let gw = sample_gw("edge", "gw-sel", 1);
        let opts_with = OperatorOptions {
            secret_label_selector: Some("rgnix.io/managed=true".into()),
            ..Default::default()
        };
        let bundle = desired_bundle(&gw, &opts_with, None);
        let args: Vec<&str> =
            bundle.deployment["spec"]["template"]["spec"]["containers"][0]["args"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(Value::as_str)
                .collect();
        assert_eq!(
            args.iter()
                .filter(|&&a| a == "--secret-label-selector")
                .count(),
            1,
            "expected exactly one --secret-label-selector flag in {args:?}"
        );
        let idx = args
            .iter()
            .position(|&a| a == "--secret-label-selector")
            .unwrap();
        assert_eq!(args.get(idx + 1).copied(), Some("rgnix.io/managed=true"));

        let opts_without = OperatorOptions::default();
        let bundle_none = desired_bundle(&gw, &opts_without, None);
        let args_none: Vec<&str> = bundle_none.deployment["spec"]["template"]["spec"]["containers"]
            [0]["args"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(!args_none.contains(&"--secret-label-selector"));
    }

    #[test]
    fn operator_supports_ipv6_http3_pull_secrets_custom_env_volumes_probes_and_strategy() {
        let gw: DynamicObject = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": { "name": "edge-v6", "namespace": "prod", "uid": "uid-v6" },
            "spec": {
                "gatewayClassName": "rgnix",
                "listeners": [
                    { "name": "http", "protocol": "HTTP", "port": 80 },
                    { "name": "https", "protocol": "HTTPS", "port": 443 }
                ]
            }
        }))
        .unwrap();

        let cfg = ProxyConfigSpec {
            replicas: Some(150),
            image_pull_policy: Some("Always".into()),
            image_pull_secrets: vec!["corp-reg".into()],
            env: vec![json!({"name": "RGNIX_MAX_URI_BYTES", "value": "32768"})],
            volumes: vec![json!({"name": "custom-ca", "configMap": {"name": "corp-ca"}})],
            volume_mounts: vec![
                json!({"name": "custom-ca", "mountPath": "/etc/ssl/corp", "readOnly": true}),
            ],
            strategy: Some(
                json!({"type": "RollingUpdate", "rollingUpdate": {"maxUnavailable": 1, "maxSurge": 2}}),
            ),
            min_ready_seconds: Some(10),
            probes: Some(json!({
                "startupProbe": {"httpGet": {"path": "/healthz", "port": 9090}, "failureThreshold": 30}
            })),
            runtime: Some(RuntimeConfigSpec {
                listen_host: Some("::".into()),
                http_container_port: Some(18080),
                https_container_port: Some(18443),
                http3: Some(true),
                report_replicas: Some(false),
                ..Default::default()
            }),
            ..Default::default()
        };
        cfg.validate().unwrap();

        let opts = OperatorOptions::default();
        let bundle = desired_bundle(&gw, &opts, Some(&cfg));
        assert_eq!(bundle.deployment["spec"]["replicas"], 150);
        assert_eq!(bundle.deployment["spec"]["minReadySeconds"], 10);
        assert_eq!(
            bundle.deployment["spec"]["strategy"]["rollingUpdate"]["maxSurge"],
            2
        );
        let pod_spec = &bundle.deployment["spec"]["template"]["spec"];
        assert_eq!(pod_spec["imagePullSecrets"], json!([{"name": "corp-reg"}]));
        assert_eq!(pod_spec["volumes"][0]["name"], "custom-ca");
        let cont = &pod_spec["containers"][0];
        assert_eq!(cont["imagePullPolicy"], "Always");
        assert_eq!(cont["startupProbe"]["failureThreshold"], 30);
        assert_eq!(cont["volumeMounts"][0]["mountPath"], "/etc/ssl/corp");

        let env_names: Vec<&str> = cont["env"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e["name"].as_str())
            .collect();
        assert!(env_names.contains(&"POD_NAMESPACE"));
        assert!(env_names.contains(&"RGNIX_MAX_URI_BYTES"));

        let args: Vec<&str> = cont["args"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(args.contains(&"[::]:18080"));
        assert!(args.contains(&"[::]:18443"));
        assert!(args.contains(&"[::]:9090"));
        assert!(args.contains(&"--hyper-http3"));
        assert!(!args.contains(&"--report-replicas"));

        // Both container ports and Service ports must expose UDP for HTTPS listener when http3=true.
        let cports = cont["ports"].as_array().unwrap();
        assert!(
            cports
                .iter()
                .any(|p| p["containerPort"] == 18443 && p["protocol"] == "UDP")
        );
        let sports = bundle.service["spec"]["ports"].as_array().unwrap();
        assert!(
            sports
                .iter()
                .any(|p| p["port"] == 443 && p["protocol"] == "UDP" && p["targetPort"] == 18443)
        );
    }

    #[test]
    fn proxy_config_rejects_unsafe_workload_fields_and_gateway_overrides() {
        // 1. Unsafe volumes, mounts, probes, env, podSecurityContext, and extraArgs are rejected.
        for bad in [
            ProxyConfigSpec {
                volumes: vec![json!({"name": "host", "hostPath": {"path": "/etc"}})],
                ..Default::default()
            },
            ProxyConfigSpec {
                volumes: vec![json!({"name": "sec", "secret": {"secretName": "tls"}})],
                ..Default::default()
            },
            ProxyConfigSpec {
                volumes: vec![json!({"name": "drain", "emptyDir": {}})],
                ..Default::default()
            },
            ProxyConfigSpec {
                volumes: vec![
                    json!({"name": "proj", "projected": {"sources": [{"secret": {"name": "x"}}]}}),
                ],
                ..Default::default()
            },
            ProxyConfigSpec {
                volume_mounts: vec![json!({"name": "drain", "mountPath": "/tmp/x"})],
                ..Default::default()
            },
            ProxyConfigSpec {
                volume_mounts: vec![json!({"name": "ca", "mountPath": "/etc/rgnix/admin"})],
                ..Default::default()
            },
            ProxyConfigSpec {
                probes: Some(json!({"livenessProbe": {"exec": {"command": ["/bin/sh"]}}})),
                ..Default::default()
            },
            ProxyConfigSpec {
                env: vec![json!({"name": "POD_NAME", "value": "spoofed"})],
                ..Default::default()
            },
            ProxyConfigSpec {
                env: vec![json!({"name": "LD_PRELOAD", "value": "/tmp/evil.so"})],
                ..Default::default()
            },
            ProxyConfigSpec {
                env: vec![json!({"name": "RGNIX_RLS_ALLOW_CIDRS", "value": "0.0.0.0/0"})],
                ..Default::default()
            },
            ProxyConfigSpec {
                env: vec![
                    json!({"name": "API_KEY", "valueFrom": {"secretKeyRef": {"name": "s", "key": "k"}}}),
                ],
                ..Default::default()
            },
            ProxyConfigSpec {
                pod_security_context: Some(json!({"runAsNonRoot": false})),
                ..Default::default()
            },
            ProxyConfigSpec {
                pod_security_context: Some(json!({"runAsUser": 0})),
                ..Default::default()
            },
            ProxyConfigSpec {
                pod_security_context: Some(json!({"seccompProfile": {"type": "Unconfined"}})),
                ..Default::default()
            },
            ProxyConfigSpec {
                runtime: Some(RuntimeConfigSpec {
                    extra_args: vec!["--admin-token-file=/etc/passwd".into()],
                    ..Default::default()
                }),
                ..Default::default()
            },
            ProxyConfigSpec {
                runtime: Some(RuntimeConfigSpec {
                    extra_args: vec!["--trusted-proxy=0.0.0.0/0".into()],
                    ..Default::default()
                }),
                ..Default::default()
            },
            ProxyConfigSpec {
                runtime: Some(RuntimeConfigSpec {
                    extra_args: vec!["--defense-gossip-bind=0.0.0.0:9443".into()],
                    ..Default::default()
                }),
                ..Default::default()
            },
            ProxyConfigSpec {
                runtime: Some(RuntimeConfigSpec {
                    extra_args: vec!["--admin-audit-file=/tmp/audit.log".into()],
                    ..Default::default()
                }),
                ..Default::default()
            },
            ProxyConfigSpec {
                runtime: Some(RuntimeConfigSpec {
                    extra_args: vec!["--history-secret-mode=inline".into()],
                    ..Default::default()
                }),
                ..Default::default()
            },
            ProxyConfigSpec {
                env: vec![json!({"name": "RGNIX_EBPF_BAN_SOCKET", "value": "/tmp/ban.sock"})],
                ..Default::default()
            },
            ProxyConfigSpec {
                env: vec![json!({"name": "RGNIX_OCI_TRUSTED_REALMS", "value": "evil.example"})],
                ..Default::default()
            },
            ProxyConfigSpec {
                env: vec![json!({"name": "RGNIX_WAF_MAX_CUSTOM_RULES", "value": "1"})],
                ..Default::default()
            },
            ProxyConfigSpec {
                env: vec![json!({"name": "RGNIX_WASM_MAX_FUEL", "value": "100000000"})],
                ..Default::default()
            },
            ProxyConfigSpec {
                env: vec![json!({"name": "RGNIX_CONTROL_WATCH_INTERVAL_MS", "value": "60000"})],
                ..Default::default()
            },
            ProxyConfigSpec {
                env: vec![json!({"name": "RGNIX_GOSSIP_MAX_CLOCK_SKEW_SECS", "value": "3600"})],
                ..Default::default()
            },
            ProxyConfigSpec {
                env: vec![json!({"name": "RGNIX_REQUIRE_PQC", "value": "false"})],
                ..Default::default()
            },
        ] {
            assert!(
                bad.validate().is_err(),
                "expected GatewayProxyConfig validation failure for {bad:?}"
            );
        }

        // 2. Per-Gateway parametersRef override rejects privileged workload fields.
        let gw: DynamicObject = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": { "name": "tenant-gw", "namespace": "team-a", "uid": "uid-ta" },
            "spec": {
                "gatewayClassName": "rgnix",
                "infrastructure": {
                    "parametersRef": {
                        "group": PROXY_CONFIG_GROUP,
                        "kind": PROXY_CONFIG_KIND,
                        "name": "gw-override"
                    }
                },
                "listeners": [{ "name": "http", "protocol": "HTTP", "port": 80 }]
            }
        }))
        .unwrap();
        for priv_ov in [
            ProxyConfigSpec {
                image: Some("evil.registry/backdoor:latest".into()),
                ..Default::default()
            },
            ProxyConfigSpec {
                service_account_name: Some("cluster-admin-sa".into()),
                ..Default::default()
            },
            ProxyConfigSpec {
                env: vec![json!({"name": "RGNIX_MAX_URI_BYTES", "value": "8192"})],
                ..Default::default()
            },
            ProxyConfigSpec {
                runtime: Some(RuntimeConfigSpec {
                    extra_args: vec!["--hyper-http3".into()],
                    ..Default::default()
                }),
                ..Default::default()
            },
        ] {
            priv_ov.validate().unwrap();
            let gpc_map = BTreeMap::from([(
                ("team-a".into(), "gw-override".into()),
                GpcEntry {
                    for_class: Ok(priv_ov.clone()),
                    for_gateway: Ok(priv_ov),
                },
            )]);
            assert!(
                resolve_effective_gateway_config(&gw, None, &gpc_map).is_err(),
                "per-Gateway parametersRef must reject privileged override"
            );
        }

        // 3. Merge deduplicates env/volumes/volumeMounts by name.
        let base = ProxyConfigSpec {
            env: vec![json!({"name": "RGNIX_MAX_URI_BYTES", "value": "8192"})],
            volumes: vec![json!({"name": "ca", "configMap": {"name": "ca-v1"}})],
            volume_mounts: vec![json!({"name": "ca", "mountPath": "/etc/ssl/ca-v1"})],
            ..Default::default()
        };
        let ov = ProxyConfigSpec {
            env: vec![json!({"name": "RGNIX_MAX_URI_BYTES", "value": "16384"})],
            volumes: vec![json!({"name": "ca", "configMap": {"name": "ca-v2"}})],
            volume_mounts: vec![json!({"name": "ca", "mountPath": "/etc/ssl/ca-v2"})],
            ..Default::default()
        };
        let merged = base.merge(&ov);
        assert_eq!(merged.env.len(), 1);
        assert_eq!(merged.env[0]["value"], "16384");
        assert_eq!(merged.volumes.len(), 1);
        assert_eq!(merged.volumes[0]["configMap"]["name"], "ca-v2");
        assert_eq!(merged.volume_mounts.len(), 1);
        assert_eq!(merged.volume_mounts[0]["mountPath"], "/etc/ssl/ca-v2");

        // 4. Default HTTPS container port must not collide with admin=8443 and hc=8444.
        let plan =
            compute_listener_bindings_with_options(&gw, 8443, "0.0.0.0", Some(8444), None, None);
        assert_ne!(plan.https_container_port, 8443);
        assert_ne!(plan.https_container_port, plan.http_container_port);
    }

    #[test]
    fn operator_supports_custom_controller_name_and_field_manager_and_rejects_extra_arg_override() {
        let opts = OperatorOptions {
            controller_name: Some("acme.io/gateway-controller".into()),
            field_manager: Some("acme-operator".into()),
            ..Default::default()
        };
        opts.validate().unwrap();
        assert_eq!(
            opts.effective_controller_name(),
            "acme.io/gateway-controller"
        );
        assert_eq!(opts.effective_field_manager(), "acme-operator");

        let gw: DynamicObject = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": { "name": "edge", "namespace": "edge", "uid": "uid-custom-ctrl" },
            "spec": {
                "gatewayClassName": "acme",
                "listeners": [{ "name": "http", "protocol": "HTTP", "port": 80 }]
            }
        }))
        .unwrap();
        let bundle = desired_bundle(&gw, &opts, None);
        assert_eq!(
            bundle.deployment["metadata"]["labels"]["app.kubernetes.io/managed-by"],
            "acme-operator"
        );
        let args: Vec<&str> =
            bundle.deployment["spec"]["template"]["spec"]["containers"][0]["args"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(Value::as_str)
                .collect();
        assert!(args.contains(&"--controller-name=acme.io/gateway-controller"));

        // Shared guardrail rejects --controller-name in both Operator extra_args and GatewayProxyConfig.
        let bad_op = OperatorOptions {
            extra_args: vec!["--controller-name=evil.io/gw".into()],
            ..Default::default()
        };
        assert!(bad_op.validate().is_err());
        let bad_cfg = ProxyConfigSpec {
            runtime: Some(RuntimeConfigSpec {
                extra_args: vec!["--controller-name=evil.io/gw".into()],
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(bad_cfg.validate().is_err());
    }

    #[test]
    fn operator_propagates_named_secrets_binary_name_gateway_addresses_and_class_secret_volumes() {
        let opts = OperatorOptions {
            allowed_secret_names: vec!["tls-edge".into(), "jwt-jwks".into()],
            data_plane_binary_name: Some("acme-gw".into()),
            ..Default::default()
        };
        opts.validate().unwrap();
        let gw: DynamicObject = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": { "name": "edge", "namespace": "edge", "uid": "uid-addr" },
            "spec": {
                "gatewayClassName": "rgnix",
                "addresses": [{ "type": "IPAddress", "value": "203.0.113.10" }],
                "listeners": [{ "name": "http", "protocol": "HTTP", "port": 80 }]
            }
        }))
        .unwrap();
        let cfg = ProxyConfigSpec {
            shutdown: Some(ShutdownSpec {
                enabled: true,
                ..Default::default()
            }),
            service: Some(crate::gateway::proxy_config::ServiceConfigSpec {
                internal_traffic_policy: Some("Local".into()),
                session_affinity: Some("ClientIP".into()),
                load_balancer_source_ranges: vec!["198.51.100.0/24".into()],
                ..Default::default()
            }),
            ..Default::default()
        };
        cfg.validate().unwrap();
        let bundle = desired_bundle(&gw, &opts, Some(&cfg));
        let args: Vec<&str> =
            bundle.deployment["spec"]["template"]["spec"]["containers"][0]["args"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(Value::as_str)
                .collect();
        assert!(args.contains(&"--no-gateway-class-status"));
        assert!(args.contains(&"--allowed-secret-name=tls-edge"));
        assert!(args.contains(&"--allowed-secret-name=jwt-jwks"));
        assert_eq!(
            bundle.deployment["spec"]["template"]["spec"]["containers"][0]["lifecycle"]["preStop"]
                ["exec"]["command"][0],
            "acme-gw"
        );
        assert_eq!(bundle.service["spec"]["loadBalancerIP"], "203.0.113.10");
        assert_eq!(bundle.service["spec"]["internalTrafficPolicy"], "Local");
        assert_eq!(bundle.service["spec"]["sessionAffinity"], "ClientIP");
        assert_eq!(
            bundle.service["spec"]["loadBalancerSourceRanges"][0],
            "198.51.100.0/24"
        );

        // Admin-owned GatewayClass parametersRef allows Secret volumes & SSL_CERT_FILE,
        // while tenant per-Gateway parametersRef continues to reject both.
        let class_gpc_dyn: DynamicObject = serde_json::from_value(json!({
            "apiVersion": "rgnix.io/v1beta1",
            "kind": "GatewayProxyConfig",
            "metadata": { "name": "corp-defaults", "namespace": "rgnix-system" },
            "spec": {
                "env": [{ "name": "SSL_CERT_FILE", "value": "/etc/ssl/corp/ca.pem" }],
                "volumes": [{ "name": "corp-ca", "secret": { "secretName": "corp-ca-secret" } }],
                "volumeMounts": [{ "name": "corp-ca", "mountPath": "/etc/ssl/corp", "readOnly": true }]
            }
        }))
        .unwrap();
        assert!(ProxyConfigSpec::from_dynamic_for_class(&class_gpc_dyn).is_ok());
        assert!(ProxyConfigSpec::from_dynamic(&class_gpc_dyn).is_err());
    }

    #[test]
    fn operator_audit_regressions_ban_socket_field_manager_pdb_and_null_psc() {
        let opts = OperatorOptions {
            field_manager: Some("custom-op".into()),
            data_plane_ebpf_ban_socket: Some("/run/rgnix-xdp/ban.sock".into()),
            replicas: 1,
            ..Default::default()
        };
        opts.validate().unwrap();
        let gw: DynamicObject = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": { "name": "edge", "namespace": "prod", "uid": "uid-audit-1" },
            "spec": {
                "gatewayClassName": "rgnix",
                "listeners": [{ "name": "http", "protocol": "HTTP", "port": 80 }]
            }
        }))
        .unwrap();
        let cfg = ProxyConfigSpec {
            replicas: Some(1),
            pdb: Some(crate::gateway::proxy_config::PdbSpec::default()),
            pod_security_context: Some(json!({
                "runAsNonRoot": true,
                "runAsUser": null,
                "runAsGroup": null,
                "fsGroup": null,
                "seccompProfile": { "type": "RuntimeDefault" }
            })),
            ..Default::default()
        };
        cfg.validate().unwrap();
        let bundle = desired_bundle(&gw, &opts, Some(&cfg));
        let container = &bundle.deployment["spec"]["template"]["spec"]["containers"][0];
        let args: Vec<&str> = container["args"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(args.contains(&"--field-manager=custom-op"));
        assert!(args.contains(&"--ebpf-ban-socket=/run/rgnix-xdp/ban.sock"));
        assert!(
            container["volumeMounts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["name"] == "ebpf-ban-socket" && m["mountPath"] == "/run/rgnix-xdp")
        );
        assert!(
            bundle.deployment["spec"]["template"]["spec"]["volumes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v["name"] == "ebpf-ban-socket"
                    && v["hostPath"]["path"] == "/run/rgnix-xdp"
                    && v["hostPath"]["type"] == "DirectoryOrCreate")
        );
        // Null keys stripped from podSecurityContext (OpenShift restricted SCC compatibility).
        let psc = bundle.deployment["spec"]["template"]["spec"]["securityContext"]
            .as_object()
            .unwrap();
        assert!(!psc.contains_key("runAsUser"));
        assert!(!psc.contains_key("runAsGroup"));
        assert!(!psc.contains_key("fsGroup"));
        // Single-replica static Deployment suppresses drain-deadlocking PDB (minAvailable: 1).
        assert!(
            bundle.pdb.is_none(),
            "static 1-replica Deployment with minAvailable=1 must suppress deadlocking PDB"
        );
        // Multi-replica Deployment emits PDB normally.
        let mut cfg2 = cfg;
        cfg2.replicas = Some(2);
        let bundle2 = desired_bundle(&gw, &opts, Some(&cfg2));
        assert!(bundle2.pdb.is_some());
    }

    #[test]
    fn operator_rejects_unsupported_listeners_and_uses_synced_readiness_probe() {
        let bad_gw: DynamicObject = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "only-invalid", "namespace": "edge", "generation": 3},
            "spec": {
                "gatewayClassName": "rgnix",
                "listeners": [{"name": "invalid", "port": 1111, "protocol": "INVALID"}]
            }
        }))
        .unwrap();
        assert!(!has_any_supported_listener(&bad_gw));
        let ls = unsupported_listeners_status(&bad_gw);
        assert_eq!(ls.len(), 1);
        assert_eq!(ls[0]["conditions"][0]["reason"], "UnsupportedProtocol");
        assert_eq!(ls[0]["conditions"][0]["observedGeneration"], 3);
        let patch = gateway_rejection_status_patch(
            &bad_gw,
            "ListenersNotValid",
            "Invalid listener",
            "Invalid",
            "No valid listener",
            Some(ls),
        );
        assert_eq!(
            patch["status"]["conditions"][0]["reason"],
            "ListenersNotValid"
        );
        assert_eq!(patch["status"]["conditions"][0]["observedGeneration"], 3);

        let good_gw = sample_gw("edge", "ok", 1);
        assert!(has_any_supported_listener(&good_gw));
        let bundle = desired_bundle(&good_gw, &OperatorOptions::default(), None);
        assert_eq!(
            bundle.deployment["spec"]["template"]["spec"]["containers"][0]["readinessProbe"]["httpGet"]
                ["path"],
            "/readyz/synced"
        );
    }
}

//! Declarative per-GatewayClass and per-Gateway data-plane infrastructure configuration
//! (`rgnix.io/v1beta1`, kind `GatewayProxyConfig`).

use anyhow::{Context, Result, bail, ensure};
use kube::core::DynamicObject;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub const PROXY_CONFIG_GROUP: &str = "rgnix.io";
pub const PROXY_CONFIG_VERSION: &str = "v1beta1";
pub const PROXY_CONFIG_KIND: &str = "GatewayProxyConfig";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParametersRef {
    pub namespace: String,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum IntOrString {
    Int(i32),
    String(String),
}

impl IntOrString {
    pub fn validate(&self, label: &str) -> Result<()> {
        match self {
            Self::Int(v) => ensure!(*v >= 0 && *v <= 1000, "{label} integer must be 0..=1000"),
            Self::String(s) => {
                let pct = s
                    .strip_suffix('%')
                    .and_then(|n| n.parse::<u32>().ok())
                    .filter(|&n| n <= 100);
                ensure!(
                    pct.is_some(),
                    "{label} string must be a percentage like \"50%\""
                );
            }
        }
        Ok(())
    }

    pub fn to_json(&self) -> Value {
        match self {
            Self::Int(v) => Value::from(*v),
            Self::String(s) => Value::from(s.as_str()),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct AutoscalingSpec {
    pub enabled: bool,
    pub external_managed: bool,
    pub min_replicas: Option<i32>,
    pub max_replicas: Option<i32>,
    pub target_cpu_utilization_percentage: Option<i32>,
    pub target_memory_utilization_percentage: Option<i32>,
}

impl AutoscalingSpec {
    pub fn validate(&self) -> Result<()> {
        if !self.enabled && !self.external_managed {
            return Ok(());
        }
        if self.enabled && !self.external_managed {
            let min = self.min_replicas.unwrap_or(2);
            let max = self
                .max_replicas
                .context("autoscaling.maxReplicas is required when autoscaling.enabled is true")?;
            ensure!(
                (1..=100).contains(&min),
                "autoscaling.minReplicas must be 1..=100"
            );
            ensure!(
                (1..=1000).contains(&max) && max >= min,
                "autoscaling.maxReplicas must be >= minReplicas and <= 1000"
            );
            let has_metric = self.target_cpu_utilization_percentage.is_some()
                || self.target_memory_utilization_percentage.is_some();
            ensure!(
                has_metric,
                "autoscaling requires targetCpuUtilizationPercentage or targetMemoryUtilizationPercentage"
            );
            if let Some(cpu) = self.target_cpu_utilization_percentage {
                ensure!(
                    (1..=100).contains(&cpu),
                    "targetCpuUtilizationPercentage must be 1..=100"
                );
            }
            if let Some(mem) = self.target_memory_utilization_percentage {
                ensure!(
                    (1..=100).contains(&mem),
                    "targetMemoryUtilizationPercentage must be 1..=100"
                );
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct PdbSpec {
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub min_available: Option<IntOrString>,
    pub max_unavailable: Option<IntOrString>,
}

fn default_true() -> bool {
    true
}

impl Default for PdbSpec {
    fn default() -> Self {
        Self {
            enabled: true,
            min_available: Some(IntOrString::Int(1)),
            max_unavailable: None,
        }
    }
}

impl PdbSpec {
    pub fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        ensure!(
            !(self.min_available.is_some() && self.max_unavailable.is_some()),
            "pdb.minAvailable and pdb.maxUnavailable are mutually exclusive"
        );
        if let Some(v) = &self.min_available {
            v.validate("pdb.minAvailable")?;
        }
        if let Some(v) = &self.max_unavailable {
            v.validate("pdb.maxUnavailable")?;
        }
        Ok(())
    }
}

pub const DEFAULT_DRAIN_FILE: &str = "/var/run/rgnix/drain";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct ShutdownSpec {
    pub enabled: bool,
    #[serde(default = "default_pre_stop")]
    pub pre_stop_seconds: u32,
    #[serde(default = "default_grace")]
    pub grace_seconds: u32,
    #[serde(default = "default_timeout")]
    pub timeout_seconds: u32,
    #[serde(default = "default_term_grace")]
    pub termination_grace_period_seconds: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drain_file: Option<String>,
}

fn default_pre_stop() -> u32 {
    10
}
fn default_grace() -> u32 {
    5
}
fn default_timeout() -> u32 {
    25
}
fn default_term_grace() -> u32 {
    60
}

impl Default for ShutdownSpec {
    fn default() -> Self {
        Self {
            enabled: false,
            pre_stop_seconds: default_pre_stop(),
            grace_seconds: default_grace(),
            timeout_seconds: default_timeout(),
            termination_grace_period_seconds: default_term_grace(),
            drain_file: None,
        }
    }
}

impl ShutdownSpec {
    pub fn effective_drain_file(&self) -> &str {
        self.drain_file
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_DRAIN_FILE)
    }

    pub fn drain_mount_dir(&self) -> &str {
        let p = self.effective_drain_file();
        match p.rfind('/') {
            Some(0) | None => "/var/run/rgnix",
            Some(idx) => &p[..idx],
        }
    }

    pub fn validate(&self) -> Result<()> {
        if let Some(path) = &self.drain_file {
            ensure!(
                path.starts_with('/')
                    && !path.ends_with('/')
                    && path.len() <= 256
                    && !path.split('/').any(|seg| seg == ".." || seg == ".")
                    && !path.bytes().any(|b| b < 0x20 || b == 0x7f),
                "shutdown.drainFile must be a clean absolute file path"
            );
            ensure!(
                path.rfind('/').is_some_and(|idx| idx > 0),
                "shutdown.drainFile must reside inside a subdirectory (not root `/`)"
            );
        }
        if !self.enabled {
            return Ok(());
        }
        ensure!(
            self.pre_stop_seconds <= 300
                && self.grace_seconds <= 3600
                && (1..=86400).contains(&self.timeout_seconds),
            "invalid shutdown timers"
        );
        let total = u64::from(self.pre_stop_seconds)
            + u64::from(self.grace_seconds)
            + u64::from(self.timeout_seconds);
        ensure!(
            u64::from(self.termination_grace_period_seconds) > total,
            "shutdown.terminationGracePeriodSeconds must exceed preStopSeconds + graceSeconds + timeoutSeconds"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct ServiceConfigSpec {
    #[serde(rename = "type")]
    pub service_type: Option<String>,
    pub annotations: BTreeMap<String, String>,
    pub load_balancer_class: Option<String>,
    pub allocate_load_balancer_node_ports: Option<bool>,
    pub external_traffic_policy: Option<String>,
    pub internal_traffic_policy: Option<String>,
    pub session_affinity: Option<String>,
    pub health_check_node_port: Option<u16>,
    pub load_balancer_source_ranges: Vec<String>,
    #[serde(rename = "externalIPs")]
    pub external_ips: Vec<String>,
    pub ip_family_policy: Option<String>,
    pub ip_families: Vec<String>,
}

impl ServiceConfigSpec {
    pub fn validate(&self) -> Result<()> {
        if let Some(st) = &self.service_type {
            ensure!(
                matches!(st.as_str(), "LoadBalancer" | "ClusterIP" | "NodePort"),
                "service.type must be LoadBalancer, ClusterIP, or NodePort"
            );
        }
        if let Some(etp) = &self.external_traffic_policy {
            ensure!(
                matches!(etp.as_str(), "Cluster" | "Local"),
                "service.externalTrafficPolicy must be Cluster or Local"
            );
        }
        if let Some(itp) = &self.internal_traffic_policy {
            ensure!(
                matches!(itp.as_str(), "Cluster" | "Local"),
                "service.internalTrafficPolicy must be Cluster or Local"
            );
        }
        if let Some(sa) = &self.session_affinity {
            ensure!(
                matches!(sa.as_str(), "None" | "ClientIP"),
                "service.sessionAffinity must be None or ClientIP"
            );
        }
        if let Some(port) = self.health_check_node_port {
            ensure!(port > 0, "service.healthCheckNodePort must be 1..=65535");
        }
        ensure!(
            self.load_balancer_source_ranges.len() <= 64,
            "service.loadBalancerSourceRanges supports at most 64 CIDRs"
        );
        for cidr in &self.load_balancer_source_ranges {
            cidr.parse::<ipnet::IpNet>().with_context(|| {
                format!("invalid service.loadBalancerSourceRanges CIDR {cidr:?}")
            })?;
        }
        ensure!(
            self.external_ips.len() <= 16,
            "service.externalIPs supports at most 16 IP addresses"
        );
        for ip in &self.external_ips {
            ip.parse::<std::net::IpAddr>()
                .with_context(|| format!("invalid service.externalIPs address {ip:?}"))?;
        }
        if let Some(pol) = &self.ip_family_policy {
            ensure!(
                matches!(
                    pol.as_str(),
                    "SingleStack" | "PreferDualStack" | "RequireDualStack"
                ),
                "invalid service.ipFamilyPolicy"
            );
        }
        ensure!(
            self.ip_families.len() <= 2
                && self
                    .ip_families
                    .iter()
                    .all(|f| matches!(f.as_str(), "IPv4" | "IPv6")),
            "service.ipFamilies must contain at most 2 IPv4/IPv6 entries"
        );
        Ok(())
    }

    pub fn merge(&self, ov: &Self) -> Self {
        let mut annotations = self.annotations.clone();
        annotations.extend(ov.annotations.clone());
        Self {
            service_type: ov
                .service_type
                .clone()
                .or_else(|| self.service_type.clone()),
            annotations,
            load_balancer_class: ov
                .load_balancer_class
                .clone()
                .or_else(|| self.load_balancer_class.clone()),
            allocate_load_balancer_node_ports: ov
                .allocate_load_balancer_node_ports
                .or(self.allocate_load_balancer_node_ports),
            external_traffic_policy: ov
                .external_traffic_policy
                .clone()
                .or_else(|| self.external_traffic_policy.clone()),
            internal_traffic_policy: ov
                .internal_traffic_policy
                .clone()
                .or_else(|| self.internal_traffic_policy.clone()),
            session_affinity: ov
                .session_affinity
                .clone()
                .or_else(|| self.session_affinity.clone()),
            health_check_node_port: ov.health_check_node_port.or(self.health_check_node_port),
            load_balancer_source_ranges: if ov.load_balancer_source_ranges.is_empty() {
                self.load_balancer_source_ranges.clone()
            } else {
                ov.load_balancer_source_ranges.clone()
            },
            external_ips: if ov.external_ips.is_empty() {
                self.external_ips.clone()
            } else {
                ov.external_ips.clone()
            },
            ip_family_policy: ov
                .ip_family_policy
                .clone()
                .or_else(|| self.ip_family_policy.clone()),
            ip_families: if ov.ip_families.is_empty() {
                self.ip_families.clone()
            } else {
                ov.ip_families.clone()
            },
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct RuntimeConfigSpec {
    pub threads: Option<u32>,
    pub max_inflight: Option<u32>,
    pub max_plugin_instances: Option<u32>,
    pub extra_args: Vec<String>,
    pub listen_host: Option<String>,
    pub http_container_port: Option<u16>,
    pub https_container_port: Option<u16>,
    pub extra_port_base: Option<u16>,
    pub http3: Option<bool>,
    pub report_replicas: Option<bool>,
}

pub(crate) fn validate_listen_host(host: &str) -> Result<()> {
    let trimmed = host.trim();
    ensure!(!trimmed.is_empty(), "listenHost must not be empty");
    let bare = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    bare.parse::<std::net::IpAddr>().with_context(|| {
        format!("listenHost must be an IP address (e.g. 0.0.0.0 or ::): {host:?}")
    })?;
    Ok(())
}

impl RuntimeConfigSpec {
    pub fn validate(&self) -> Result<()> {
        if let Some(t) = self.threads {
            ensure!((1..=128).contains(&t), "runtime.threads must be 1..=128");
        }
        if let Some(mi) = self.max_inflight {
            ensure!(
                (1..=1_000_000).contains(&mi),
                "runtime.maxInflight must be 1..=1000000"
            );
        }
        if let Some(mp) = self.max_plugin_instances {
            ensure!(
                (1..=1024).contains(&mp),
                "runtime.maxPluginInstances must be 1..=1024"
            );
        }
        if let Some(h) = &self.listen_host {
            validate_listen_host(h)?;
        }
        if let Some(p) = self.http_container_port {
            ensure!(p > 0, "runtime.httpContainerPort must be 1..=65535");
        }
        if let Some(p) = self.https_container_port {
            ensure!(p > 0, "runtime.httpsContainerPort must be 1..=65535");
        }
        if let Some(p) = self.extra_port_base {
            ensure!(p >= 1024, "runtime.extraPortBase must be 1024..=65535");
        }
        ensure!(
            self.extra_args.len() <= 64,
            "runtime.extraArgs allows at most 64 entries"
        );
        validate_data_plane_extra_args(&self.extra_args)?;
        Ok(())
    }

    pub fn merge(&self, ov: &Self) -> Self {
        let mut extra_args = self.extra_args.clone();
        extra_args.extend(ov.extra_args.clone());
        Self {
            threads: ov.threads.or(self.threads),
            max_inflight: ov.max_inflight.or(self.max_inflight),
            max_plugin_instances: ov.max_plugin_instances.or(self.max_plugin_instances),
            extra_args,
            listen_host: ov.listen_host.clone().or_else(|| self.listen_host.clone()),
            http_container_port: ov.http_container_port.or(self.http_container_port),
            https_container_port: ov.https_container_port.or(self.https_container_port),
            extra_port_base: ov.extra_port_base.or(self.extra_port_base),
            http3: ov.http3.or(self.http3),
            report_replicas: ov.report_replicas.or(self.report_replicas),
        }
    }
}

/// CLI flags owned directly by the Operator when rendering data-plane Deployments.
pub(crate) const OPERATOR_OWNED_DATA_PLANE_FLAGS: &[&str] = &[
    "--gateway",
    "--publish-service",
    "--http-listen",
    "--https-listen",
    "--http-port",
    "--https-port",
    "--admin",
    "--gateway-extra-ports",
    "--watch-namespace",
    "--report-replicas",
    "--controller-name",
    "--no-gateway-class-status",
    "--field-manager",
    "--identity",
];

/// Additional workload/security CLI flags forbidden inside `GatewayProxyConfig.runtime.extraArgs`.
pub(crate) const PROXY_CONFIG_FORBIDDEN_DATA_PLANE_FLAGS: &[&str] = &[
    "--drain-file",
    "--shutdown-grace-seconds",
    "--shutdown-timeout-seconds",
    "--threads",
    "--max-inflight",
    "--max-plugin-instances",
    "--max-mirrors",
    "--max-tarpit-concurrent",
    "--taint-table-capacity",
    "--forensic-ring-capacity",
    "--rate-limit-table-capacity",
    "--hyper-max-connections",
    "--hyper-max-connections-per-ip",
    "--hyper-max-connections-per-listener",
    "--hyper-max-handshakes",
    "--hyper-max-handshakes-per-ip",
    "--admin-token-file",
    "--admin-read-token-file",
    "--admin-users-file",
    "--admin-audit-file",
    "--admin-tls-cert",
    "--admin-tls-key",
    "--admin-auth-max-stale-seconds",
    "--admin-ui",
    "--tenant-policy-file",
    "--plugin-trust-policy-file",
    "--rollout-metrics-file",
    "--secret-label-selector",
    "--allowed-secret-name",
    "--allowed-artifact-registry",
    "--allowed-artifact-host",
    "--artifact-ca-file",
    "--ebpf-ban-socket",
    "--defense-gossip-secret-file",
    "--defense-gossip-bind",
    "--defense-gossip-port",
    "--defense-gossip-peers",
    "--defense-gossip-listen",
    "--defense-gossip-allow-cidr",
    "--history-dir",
    "--history-key-file",
    "--history-secret-mode",
    "--history-max-secret-revisions",
    "--history-migrate-from",
    "--admission-listen",
    "--admission-tls-cert",
    "--admission-tls-key",
    "--admission-client-ca",
    "--admission-controller-user",
    "--trusted-proxy",
    "--real-ip-header",
    "--real-ip-recursive",
    "--proxy-protocol",
    "--plugin-cache-dir",
    "--plugin-cache-max-bytes",
    "--cache-dir",
    "--cache-max-size",
    "--cache-keys-size",
    "--cache-inactive-secs",
    "--upload-temp-dir",
    "--max-upload-temp-bytes",
];

pub(crate) fn matches_flag(arg: &str, flag: &str) -> bool {
    arg == flag || arg.strip_prefix(flag).is_some_and(|r| r.starts_with('='))
}

pub(crate) fn is_disallowed_operator_extra_arg(arg: &str) -> bool {
    arg.bytes().any(|b| b < b' ' || b == 0x7f)
        || OPERATOR_OWNED_DATA_PLANE_FLAGS
            .iter()
            .any(|f| matches_flag(arg, f))
}

pub(crate) fn validate_data_plane_extra_args(args: &[String]) -> Result<()> {
    for a in args {
        let disallowed = is_disallowed_operator_extra_arg(a)
            || PROXY_CONFIG_FORBIDDEN_DATA_PLANE_FLAGS
                .iter()
                .any(|f| matches_flag(a, f));
        ensure!(
            !disallowed,
            "disallowed or invalid data-plane extraArg {a:?}"
        );
    }
    Ok(())
}

fn validate_pod_security_context(psc: &Value) -> Result<()> {
    let map = psc
        .as_object()
        .context("podSecurityContext must be an object")?;
    if let Some(v) = map.get("runAsNonRoot") {
        ensure!(
            v.as_bool() == Some(true),
            "podSecurityContext.runAsNonRoot cannot be false"
        );
    }
    if let Some(v) = map.get("runAsUser")
        && !v.is_null()
    {
        ensure!(
            v.as_i64().is_some_and(|u| u > 0),
            "podSecurityContext.runAsUser must be > 0 (non-root) or null"
        );
    }
    if let Some(v) = map.get("runAsGroup")
        && !v.is_null()
    {
        ensure!(
            v.as_i64().is_some_and(|g| g > 0),
            "podSecurityContext.runAsGroup must be > 0 (non-root) or null"
        );
    }
    if let Some(v) = map.get("fsGroup")
        && !v.is_null()
    {
        ensure!(
            v.as_i64().is_some_and(|g| g > 0),
            "podSecurityContext.fsGroup must be > 0 (non-root) or null"
        );
    }
    if let Some(sp) = map.get("seccompProfile") {
        let sp_map = sp
            .as_object()
            .context("podSecurityContext.seccompProfile must be an object")?;
        if let Some(ty) = sp_map.get("type").and_then(Value::as_str) {
            ensure!(
                ty != "Unconfined",
                "podSecurityContext.seccompProfile.type cannot be Unconfined"
            );
        }
    }
    ensure!(
        !map.contains_key("sysctls"),
        "podSecurityContext.sysctls is forbidden in GatewayProxyConfig"
    );
    Ok(())
}

fn is_forbidden_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    if upper.starts_with("RGNIX_") {
        return !crate::runtime::tunables::is_tenant_allowed_rgnix_env(&upper);
    }
    matches!(
        upper.as_str(),
        "POD_NAME"
            | "POD_NAMESPACE"
            | "POD_IP"
            | "SSL_CERT_FILE"
            | "SSL_CERT_DIR"
            | "OPENSSL_CONF"
            | "OPENSSL_MODULES"
            | "HTTP_PROXY"
            | "HTTPS_PROXY"
            | "ALL_PROXY"
            | "NO_PROXY"
            | "KUBERNETES_CLUSTER_DOMAIN"
            | "KUBERNETES_SERVICE_HOST"
            | "KUBERNETES_SERVICE_PORT"
    ) || upper.starts_with("POD_")
        || upper.starts_with("LD_")
        || upper.starts_with("DYLD_")
}

fn validate_env_entry_scoped(entry: &Value, allow_class_admin: bool) -> Result<()> {
    let map = entry.as_object().context("env entry must be an object")?;
    let name = map
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 256 && !s.bytes().any(|b| b < b'!' || b == 0x7f))
        .context("env entry requires a valid name")?;
    let upper = name.to_ascii_uppercase();
    let class_admin_ok = allow_class_admin
        && matches!(
            upper.as_str(),
            "SSL_CERT_FILE"
                | "SSL_CERT_DIR"
                | "HTTP_PROXY"
                | "HTTPS_PROXY"
                | "NO_PROXY"
                | "KUBERNETES_CLUSTER_DOMAIN"
                | "RGNIX_K8S_CLUSTER_DOMAIN"
        );
    ensure!(
        class_admin_ok || !is_forbidden_env_name(name),
        "env variable {name:?} is reserved or forbidden in GatewayProxyConfig"
    );
    if !allow_class_admin && let Some(vf) = map.get("valueFrom") {
        let vf_map = vf.as_object().context("env.valueFrom must be an object")?;
        ensure!(
            !vf_map.contains_key("secretKeyRef"),
            "env.valueFrom.secretKeyRef is forbidden in GatewayProxyConfig"
        );
    }
    Ok(())
}

fn validate_volume_entry_scoped(entry: &Value, allow_class_admin: bool) -> Result<()> {
    let map = entry
        .as_object()
        .context("volume entry must be an object")?;
    let name = map
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| crate::tenancy::dns_subdomain_name(s))
        .context("volume entry requires a valid name")?;
    ensure!(name != "drain", "volume name \"drain\" is reserved");
    let mut source_count = 0usize;
    for (k, v) in map {
        if k == "name" {
            continue;
        }
        source_count += 1;
        match k.as_str() {
            "configMap" | "emptyDir" | "downwardAPI" => {
                ensure!(v.is_object(), "volume.{k} must be an object");
            }
            "secret" if allow_class_admin => {
                ensure!(v.is_object(), "volume.secret must be an object");
            }
            "projected" => {
                let pm = v
                    .as_object()
                    .context("volume.projected must be an object")?;
                if let Some(sources) = pm.get("sources") {
                    let arr = sources
                        .as_array()
                        .context("volume.projected.sources must be an array")?;
                    for src in arr {
                        let sm = src
                            .as_object()
                            .context("volume.projected.sources entry must be an object")?;
                        for sk in sm.keys() {
                            ensure!(
                                matches!(sk.as_str(), "configMap" | "downwardAPI")
                                    || (allow_class_admin && sk == "secret"),
                                "volume.projected source {sk:?} is forbidden in GatewayProxyConfig"
                            );
                        }
                    }
                }
            }
            other => bail!("volume source {other:?} is forbidden in GatewayProxyConfig"),
        }
    }
    ensure!(
        source_count == 1,
        "volume {name:?} must specify exactly one allowed volume source"
    );
    Ok(())
}

fn validate_volume_mount_entry(entry: &Value) -> Result<()> {
    let map = entry
        .as_object()
        .context("volumeMount entry must be an object")?;
    let name = map
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| crate::tenancy::dns_subdomain_name(s))
        .context("volumeMount entry requires a valid name")?;
    ensure!(name != "drain", "volumeMount name \"drain\" is reserved");
    let mp = map
        .get("mountPath")
        .and_then(Value::as_str)
        .filter(|p| {
            p.starts_with('/')
                && p.len() > 1
                && p.len() <= 256
                && !p.split('/').any(|seg| seg == ".." || seg == ".")
                && !p.bytes().any(|b| b < 0x20 || b == 0x7f)
        })
        .context("volumeMount requires a clean absolute mountPath")?;
    let norm = mp.trim_end_matches('/');
    let forbidden_exact = [
        "/bin",
        "/sbin",
        "/usr",
        "/lib",
        "/lib64",
        "/proc",
        "/sys",
        "/dev",
        "/etc/rgnix",
        "/var/run/secrets",
    ];
    let forbidden_prefix = ["/etc/rgnix/", "/var/run/secrets/", "/proc/", "/sys/"];
    ensure!(
        !forbidden_exact.contains(&norm) && !forbidden_prefix.iter().any(|p| norm.starts_with(p)),
        "volumeMount mountPath {mp:?} targets a protected path"
    );
    Ok(())
}

fn validate_probes(probes: &Value) -> Result<()> {
    let map = probes.as_object().context("probes must be an object")?;
    for (k, v) in map {
        ensure!(
            matches!(
                k.as_str(),
                "livenessProbe"
                    | "liveness"
                    | "readinessProbe"
                    | "readiness"
                    | "startupProbe"
                    | "startup"
            ),
            "unsupported probe key {k:?}"
        );
        let pm = v
            .as_object()
            .with_context(|| format!("probes.{k} must be an object"))?;
        ensure!(
            !pm.contains_key("exec"),
            "probes.{k}.exec is forbidden in GatewayProxyConfig"
        );
    }
    Ok(())
}

fn merge_named_objects(base: &[Value], ov: &[Value]) -> Vec<Value> {
    let mut out = base.to_vec();
    for item in ov {
        if let Some(name) = item.get("name").and_then(Value::as_str)
            && let Some(slot) = out
                .iter_mut()
                .find(|v| v.get("name").and_then(Value::as_str) == Some(name))
        {
            *slot = item.clone();
            continue;
        }
        out.push(item.clone());
    }
    out
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct ProxyConfigSpec {
    pub replicas: Option<i32>,
    pub image: Option<String>,
    pub image_pull_policy: Option<String>,
    pub image_pull_secrets: Vec<String>,
    pub service_account_name: Option<String>,
    pub priority_class_name: Option<String>,
    pub pod_annotations: BTreeMap<String, String>,
    pub resources: Option<Value>,
    pub pod_security_context: Option<Value>,
    pub env: Vec<Value>,
    pub volumes: Vec<Value>,
    pub volume_mounts: Vec<Value>,
    pub strategy: Option<Value>,
    pub min_ready_seconds: Option<i32>,
    pub probes: Option<Value>,
    pub node_selector: BTreeMap<String, String>,
    pub tolerations: Vec<Value>,
    pub affinity: Option<Value>,
    pub topology_spread_constraints: Vec<Value>,
    pub autoscaling: Option<AutoscalingSpec>,
    pub pdb: Option<PdbSpec>,
    pub shutdown: Option<ShutdownSpec>,
    pub service: Option<ServiceConfigSpec>,
    pub runtime: Option<RuntimeConfigSpec>,
}

impl ProxyConfigSpec {
    pub fn from_dynamic(obj: &DynamicObject) -> Result<Self> {
        let spec_val = obj
            .data
            .get("spec")
            .cloned()
            .unwrap_or_else(|| Value::Object(serde_json::Map::new()));
        let spec: Self =
            serde_json::from_value(spec_val).context("invalid GatewayProxyConfig spec")?;
        spec.validate()?;
        Ok(spec)
    }

    /// Parses and validates a cluster-admin `GatewayClass.spec.parametersRef`
    /// `GatewayProxyConfig`, permitting Secret volumes, `secretKeyRef` env entries,
    /// and trusted TLS/proxy/DNS environment overrides that remain forbidden on
    /// namespace-scoped tenant `Gateway` overrides.
    pub fn from_dynamic_for_class(obj: &DynamicObject) -> Result<Self> {
        let spec_val = obj
            .data
            .get("spec")
            .cloned()
            .unwrap_or_else(|| Value::Object(serde_json::Map::new()));
        let spec: Self =
            serde_json::from_value(spec_val).context("invalid GatewayProxyConfig spec")?;
        spec.validate_scoped(true)?;
        Ok(spec)
    }

    pub fn validate(&self) -> Result<()> {
        self.validate_scoped(false)
    }

    fn validate_scoped(&self, allow_class_admin: bool) -> Result<()> {
        if let Some(r) = self.replicas {
            ensure!((0..=1000).contains(&r), "replicas must be 0..=1000");
        }
        if let Some(img) = &self.image {
            ensure!(
                !img.is_empty() && !img.bytes().any(|b| b < b'!' || b == 0x7f),
                "invalid data-plane image"
            );
        }
        if let Some(pp) = &self.image_pull_policy {
            ensure!(
                matches!(pp.as_str(), "Always" | "IfNotPresent" | "Never"),
                "imagePullPolicy must be Always, IfNotPresent, or Never"
            );
        }
        ensure!(
            self.image_pull_secrets.len() <= 32
                && self
                    .image_pull_secrets
                    .iter()
                    .all(|s| crate::tenancy::dns_subdomain_name(s)),
            "invalid imagePullSecrets"
        );
        if let Some(sa) = &self.service_account_name {
            ensure!(
                crate::tenancy::dns_subdomain_name(sa),
                "invalid serviceAccountName"
            );
        }
        if let Some(pc) = &self.priority_class_name {
            ensure!(
                crate::tenancy::dns_subdomain_name(pc),
                "invalid priorityClassName"
            );
        }
        if let Some(res) = &self.resources {
            ensure!(res.is_object(), "resources must be an object");
        }
        if let Some(psc) = &self.pod_security_context {
            validate_pod_security_context(psc)?;
        }
        ensure!(
            self.env.len() <= 128,
            "env must contain at most 128 EnvVar objects"
        );
        for e in &self.env {
            validate_env_entry_scoped(e, allow_class_admin)?;
        }
        ensure!(
            self.volumes.len() <= 64,
            "volumes must contain at most 64 Volume objects"
        );
        for v in &self.volumes {
            validate_volume_entry_scoped(v, allow_class_admin)?;
        }
        ensure!(
            self.volume_mounts.len() <= 64,
            "volumeMounts must contain at most 64 VolumeMount objects"
        );
        for vm in &self.volume_mounts {
            validate_volume_mount_entry(vm)?;
        }
        if let Some(st) = &self.strategy {
            ensure!(st.is_object(), "strategy must be an object");
        }
        if let Some(mrs) = self.min_ready_seconds {
            ensure!(
                (0..=3600).contains(&mrs),
                "minReadySeconds must be 0..=3600"
            );
        }
        if let Some(pr) = &self.probes {
            validate_probes(pr)?;
        }
        if let Some(aff) = &self.affinity {
            ensure!(aff.is_object(), "affinity must be an object");
        }
        ensure!(
            self.tolerations.len() <= 32 && self.topology_spread_constraints.len() <= 16,
            "too many tolerations or topologySpreadConstraints"
        );
        if let Some(a) = &self.autoscaling {
            a.validate()?;
        }
        if let Some(p) = &self.pdb {
            p.validate()?;
        }
        if let Some(s) = &self.shutdown {
            s.validate()?;
        }
        if let Some(svc) = &self.service {
            svc.validate()?;
        }
        if let Some(rt) = &self.runtime {
            rt.validate()?;
        }
        Ok(())
    }

    /// Rejects privileged workload fields on namespace-scoped per-Gateway
    /// `Gateway.spec.infrastructure.parametersRef` overrides so tenant Gateways
    /// cannot replace container images, ServiceAccounts, env, volumes, probes,
    /// podSecurityContext, priorityClassName, or arbitrary runtime CLI extraArgs.
    pub fn validate_gateway_override(&self) -> Result<()> {
        ensure!(
            self.image.is_none(),
            "Gateway parametersRef override cannot set image (set on GatewayClass parametersRef)"
        );
        ensure!(
            self.image_pull_policy.is_none() && self.image_pull_secrets.is_empty(),
            "Gateway parametersRef override cannot set imagePullPolicy or imagePullSecrets"
        );
        ensure!(
            self.service_account_name.is_none(),
            "Gateway parametersRef override cannot set serviceAccountName"
        );
        ensure!(
            self.priority_class_name.is_none(),
            "Gateway parametersRef override cannot set priorityClassName"
        );
        ensure!(
            self.pod_security_context.is_none(),
            "Gateway parametersRef override cannot set podSecurityContext"
        );
        ensure!(
            self.env.is_empty() && self.volumes.is_empty() && self.volume_mounts.is_empty(),
            "Gateway parametersRef override cannot set env, volumes, or volumeMounts"
        );
        ensure!(
            self.probes.is_none(),
            "Gateway parametersRef override cannot set probes"
        );
        ensure!(
            self.runtime
                .as_ref()
                .is_none_or(|rt| rt.extra_args.is_empty()),
            "Gateway parametersRef override cannot set runtime.extraArgs"
        );
        Ok(())
    }

    /// True when HPA (operator-managed or externally managed) owns Deployment `spec.replicas`.
    pub fn omits_deployment_replicas(&self) -> bool {
        self.autoscaling
            .as_ref()
            .is_some_and(|a| a.enabled || a.external_managed)
    }

    pub fn merge(&self, ov: &Self) -> Self {
        let mut pod_annotations = self.pod_annotations.clone();
        pod_annotations.extend(ov.pod_annotations.clone());
        let mut node_selector = self.node_selector.clone();
        node_selector.extend(ov.node_selector.clone());
        let env = merge_named_objects(&self.env, &ov.env);
        let volumes = merge_named_objects(&self.volumes, &ov.volumes);
        let volume_mounts = merge_named_objects(&self.volume_mounts, &ov.volume_mounts);
        Self {
            replicas: ov.replicas.or(self.replicas),
            image: ov.image.clone().or_else(|| self.image.clone()),
            image_pull_policy: ov
                .image_pull_policy
                .clone()
                .or_else(|| self.image_pull_policy.clone()),
            image_pull_secrets: if ov.image_pull_secrets.is_empty() {
                self.image_pull_secrets.clone()
            } else {
                ov.image_pull_secrets.clone()
            },
            service_account_name: ov
                .service_account_name
                .clone()
                .or_else(|| self.service_account_name.clone()),
            priority_class_name: ov
                .priority_class_name
                .clone()
                .or_else(|| self.priority_class_name.clone()),
            pod_annotations,
            resources: ov.resources.clone().or_else(|| self.resources.clone()),
            pod_security_context: ov
                .pod_security_context
                .clone()
                .or_else(|| self.pod_security_context.clone()),
            env,
            volumes,
            volume_mounts,
            strategy: ov.strategy.clone().or_else(|| self.strategy.clone()),
            min_ready_seconds: ov.min_ready_seconds.or(self.min_ready_seconds),
            probes: ov.probes.clone().or_else(|| self.probes.clone()),
            node_selector,
            tolerations: if ov.tolerations.is_empty() {
                self.tolerations.clone()
            } else {
                ov.tolerations.clone()
            },
            affinity: ov.affinity.clone().or_else(|| self.affinity.clone()),
            topology_spread_constraints: if ov.topology_spread_constraints.is_empty() {
                self.topology_spread_constraints.clone()
            } else {
                ov.topology_spread_constraints.clone()
            },
            autoscaling: ov.autoscaling.clone().or_else(|| self.autoscaling.clone()),
            pdb: ov.pdb.clone().or_else(|| self.pdb.clone()),
            shutdown: ov.shutdown.clone().or_else(|| self.shutdown.clone()),
            service: match (&self.service, &ov.service) {
                (Some(a), Some(b)) => Some(a.merge(b)),
                (Some(a), None) => Some(a.clone()),
                (None, Some(b)) => Some(b.clone()),
                (None, None) => None,
            },
            runtime: match (&self.runtime, &ov.runtime) {
                (Some(a), Some(b)) => Some(a.merge(b)),
                (Some(a), None) => Some(a.clone()),
                (None, Some(b)) => Some(b.clone()),
                (None, None) => None,
            },
        }
    }
}

/// Parses `GatewayClass.spec.parametersRef` (requires explicit `namespace` for namespaced CRD).
pub fn parse_gateway_class_parameters_ref(gc: &DynamicObject) -> Result<Option<ParametersRef>> {
    let Some(pr) = gc.data["spec"]
        .get("parametersRef")
        .filter(|v| !v.is_null())
    else {
        return Ok(None);
    };
    let group = pr["group"].as_str().unwrap_or("");
    let kind = pr["kind"].as_str().unwrap_or("");
    let name = pr["name"].as_str().unwrap_or("");
    let ns = pr["namespace"].as_str().unwrap_or("");
    if group != PROXY_CONFIG_GROUP || kind != PROXY_CONFIG_KIND {
        bail!(
            "unsupported parametersRef {group}/{kind}; expected {PROXY_CONFIG_GROUP}/{PROXY_CONFIG_KIND}"
        );
    }
    ensure!(
        crate::tenancy::dns_subdomain_name(name) && crate::tenancy::namespace_name(ns),
        "parametersRef requires valid namespace and name"
    );
    Ok(Some(ParametersRef {
        namespace: ns.to_owned(),
        name: name.to_owned(),
    }))
}

/// Parses `Gateway.spec.infrastructure.parametersRef` (scoped to the Gateway's own namespace).
pub fn parse_gateway_parameters_ref(
    gw: &DynamicObject,
    gw_ns: &str,
) -> Result<Option<ParametersRef>> {
    let Some(pr) = gw.data["spec"]["infrastructure"]
        .get("parametersRef")
        .filter(|v| !v.is_null())
    else {
        return Ok(None);
    };
    let group = pr["group"].as_str().unwrap_or("");
    let kind = pr["kind"].as_str().unwrap_or("");
    let name = pr["name"].as_str().unwrap_or("");
    if group != PROXY_CONFIG_GROUP || kind != PROXY_CONFIG_KIND {
        bail!(
            "unsupported infrastructure.parametersRef {group}/{kind}; expected {PROXY_CONFIG_GROUP}/{PROXY_CONFIG_KIND}"
        );
    }
    ensure!(
        crate::tenancy::dns_subdomain_name(name),
        "infrastructure.parametersRef requires valid name"
    );
    Ok(Some(ParametersRef {
        namespace: gw_ns.to_owned(),
        name: name.to_owned(),
    }))
}

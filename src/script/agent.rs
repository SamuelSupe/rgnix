//! Agent-oriented CLI & MCP primitives for Kubernetes Gateway RGL traffic scheduling:
//! 1. `inspect_route` (`rgnix rgl inspect` / MCP `rgnix_inspect_route`)
//! 2. `verify_rgl` (`rgnix rgl verify` / MCP `rgnix_verify_rgl`)
//! 3. `rgnix_wait_ready` (wraps `crate::fleet::WaitOptions`)
//! 4. `run_mcp` (`rgnix mcp`: zero-dependency JSON-RPC 2.0 MCP server over stdio)

use super::{
    CompileDiagnostic, CompileOptions, CompiledScript, Compiler, Decision, FUEL, PluginConfig,
    RequestData, RequestHeaders, compile_with_options, extract_diagnostic,
    fast::FastRequestPlan,
    tools::{self, SuiteReport, TestRequest, TestSuite},
};
use crate::model::ScriptCapabilities;
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
};

fn shared_compiler() -> Result<&'static Compiler> {
    static COMPILER: OnceLock<Compiler> = OnceLock::new();
    if let Some(c) = COMPILER.get() {
        return Ok(c);
    }
    let created = Compiler::new()?;
    let _ = COMPILER.set(created);
    Ok(COMPILER.get().expect("initialized verify compiler"))
}

// ---------------------------------------------------------------------------
// 1. Route Contract Inspection
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BackendContract {
    pub alias: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    #[serde(default = "default_true")]
    pub healthy: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BuiltinContract {
    pub name: String,
    pub signature: String,
    pub nullable: bool,
    pub doc: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RouteContract {
    pub route: String,
    pub namespace: String,
    #[serde(default)]
    pub allowed_backends: Vec<BackendContract>,
    #[serde(default)]
    pub strict_null_check: bool,
    #[serde(default = "default_on_error")]
    pub on_error: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_backend: Option<String>,
    #[serde(default)]
    pub capabilities: ScriptCapabilities,
    #[serde(default = "default_fuel")]
    pub fuel_limit: u64,
    #[serde(default = "default_body_mode")]
    pub body_mode: String,
    #[serde(default)]
    pub body_max_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_experiment_ttl_secs: Option<u64>,
    #[serde(default)]
    pub rgl_builtins: Vec<BuiltinContract>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_script: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_params: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_script_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_params_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_replicas: Option<usize>,
    #[serde(default)]
    pub rollback_active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_reason: Option<String>,
    #[serde(default = "default_true")]
    pub declarative_params_supported: bool,
}

impl Default for RouteContract {
    fn default() -> Self {
        Self {
            route: String::new(),
            namespace: String::new(),
            allowed_backends: Vec::new(),
            strict_null_check: false,
            on_error: default_on_error(),
            fallback_backend: None,
            capabilities: ScriptCapabilities::default(),
            fuel_limit: default_fuel(),
            body_mode: default_body_mode(),
            body_max_bytes: 0,
            max_experiment_ttl_secs: None,
            rgl_builtins: Vec::new(),
            current_script: None,
            current_params: None,
            observed_script_digest: None,
            observed_params_digest: None,
            ready_replicas: None,
            rollback_active: false,
            rollback_reason: None,
            declarative_params_supported: true,
        }
    }
}

fn default_true() -> bool {
    true
}
fn default_on_error() -> String {
    "failClosed".into()
}
fn default_fuel() -> u64 {
    FUEL
}
fn default_body_mode() -> String {
    "off".into()
}

pub fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    crate::controls::read_bounded(path, limit)
}

pub fn http_rgl_builtins() -> Vec<BuiltinContract> {
    super::codegen::BUILTINS
        .iter()
        .filter(|b| !matches!(b.name, "literal" | "constant" | "str.read"))
        .map(|b| {
            let doc = tools::find_api_doc(b.name);
            BuiltinContract {
                name: b.name.to_owned(),
                signature: doc.map_or_else(|| format!("{}()", b.name), |(s, _)| s.to_owned()),
                nullable: b.nullable_in_strict,
                doc: doc.map_or_default(|(_, d)| d.to_owned()),
            }
        })
        .collect()
}

const MAX_YAML_DOCS: usize = 256;

fn agent_max_admin_response_bytes() -> usize {
    crate::runtime::env_parse_clamped(
        "RGNIX_ADMIN_MAX_RESPONSE_BYTES",
        crate::diagnostics::DEFAULT_ADMIN_MAX_RESPONSE_BYTES,
        256 * 1024,
        128 * 1024 * 1024,
    )
}

pub fn parse_k8s_yaml_docs(raw: &str) -> Result<Vec<Value>> {
    crate::defense::cli::parse_yaml_docs(raw, MAX_YAML_DOCS)
}

pub fn inspect_route_from_manifest(
    manifest_path: &Path,
    route_filter: Option<&str>,
) -> Result<RouteContract> {
    let bytes = read_bounded(manifest_path, 4 * 1024 * 1024)?;
    inspect_route_from_yaml(
        std::str::from_utf8(&bytes).context("manifest must be valid UTF-8")?,
        route_filter,
    )
}

pub fn inspect_route_from_yaml(raw: &str, route_filter: Option<&str>) -> Result<RouteContract> {
    let mut routes = Vec::new();
    let mut policies = Vec::new();
    let mut services: BTreeMap<(String, String), Value> = BTreeMap::new();
    let mut configmaps: BTreeMap<(String, String), Value> = BTreeMap::new();
    for doc in parse_k8s_yaml_docs(raw)? {
        let kind = doc["kind"].as_str().unwrap_or("");
        let ns = doc["metadata"]["namespace"]
            .as_str()
            .unwrap_or("default")
            .to_owned();
        let name = doc["metadata"]["name"].as_str().unwrap_or("").to_owned();
        match kind {
            "HTTPRoute" | "GRPCRoute" => routes.push((kind.to_owned(), ns, name, doc)),
            "RoutePolicy" => policies.push((ns, doc)),
            "Service" => {
                services.insert((ns, name), doc);
            }
            "ConfigMap" => {
                configmaps.insert((ns, name), doc);
            }
            _ => {}
        }
    }
    let (route_kind, route_ns, route_name, route_obj) = routes
        .into_iter()
        .find(|(_, ns, name, _)| {
            route_filter.is_none_or(|f| f == name || f == format!("{ns}/{name}"))
        })
        .context("matching HTTPRoute/GRPCRoute not found in manifest")?;

    let mut allowed_map: BTreeMap<String, BackendContract> = BTreeMap::new();
    for rule in route_obj["spec"]["rules"].as_array().into_iter().flatten() {
        for br in rule["backendRefs"].as_array().into_iter().flatten() {
            let (b_name, Some(port)) = (br["name"].as_str().unwrap_or(""), br["port"].as_u64())
            else {
                continue;
            };
            let b_ns = br["namespace"].as_str().unwrap_or(&route_ns);
            let labels = services
                .get(&(b_ns.to_owned(), b_name.to_owned()))
                .and_then(|s| s["metadata"]["labels"].as_object());
            let lbl = |k: &str| labels.and_then(|l| l.get(k)?.as_str()).map(str::to_owned);
            let alias = if b_ns == route_ns {
                format!("{b_name}:{port}")
            } else {
                format!("{b_ns}/{b_name}:{port}")
            };
            allowed_map.entry(alias.clone()).or_insert(BackendContract {
                alias,
                backend_key: Some(format!("{b_ns}/{b_name}:{port}")),
                variant: lbl("rgnix.io/variant").or_else(|| Some(b_name.to_owned())),
                version: lbl("app.kubernetes.io/version").or_else(|| lbl("version")),
                commit: lbl("rgnix.io/git-sha"),
                healthy: true,
            });
        }
    }

    let mut contract = RouteContract {
        route: format!("{route_ns}/{route_name}"),
        namespace: route_ns.clone(),
        allowed_backends: allowed_map.into_values().collect(),
        strict_null_check: false,
        on_error: default_on_error(),
        fallback_backend: None,
        capabilities: ScriptCapabilities::default(),
        fuel_limit: FUEL,
        body_mode: default_body_mode(),
        body_max_bytes: 0,
        max_experiment_ttl_secs: None,
        rgl_builtins: http_rgl_builtins(),
        current_script: None,
        current_params: None,
        observed_script_digest: None,
        observed_params_digest: None,
        ready_replicas: None,
        rollback_active: false,
        rollback_reason: None,
        declarative_params_supported: true,
    };

    // Canonical Gateway API RoutePolicy tie-breaker matching `gateway::route_policy::Policies::build`:
    // oldest creationTimestamp wins, then namespace, then name.
    let mut matching_policies: Vec<&Value> = policies
        .iter()
        .filter(|(ns, obj)| {
            ns == &route_ns
                && obj["spec"]["targetRefs"].as_array().is_some_and(|refs| {
                    refs.iter().any(|t| {
                        t["kind"].as_str() == Some(route_kind.as_str())
                            && t["name"].as_str() == Some(route_name.as_str())
                    })
                })
        })
        .map(|(_, obj)| obj)
        .collect();
    matching_policies.sort_by(|a, b| {
        let ts_a = a["metadata"]["creationTimestamp"].as_str();
        let ts_b = b["metadata"]["creationTimestamp"].as_str();
        (ts_a.is_none(), ts_a, a["metadata"]["name"].as_str()).cmp(&(
            ts_b.is_none(),
            ts_b,
            b["metadata"]["name"].as_str(),
        ))
    });

    if let Some(policy_obj) = matching_policies.first().copied() {
        if let Some(status) = policy_obj.get("status") {
            contract.observed_script_digest =
                status["observedScriptDigest"].as_str().map(str::to_owned);
            contract.observed_params_digest =
                status["observedParamsDigest"].as_str().map(str::to_owned);
            contract.ready_replicas = status["readyReplicas"].as_u64().map(|n| n as usize);
            contract.rollback_active = status["rollbackActive"].as_bool().unwrap_or(false);
            contract.rollback_reason = status["rollbackReason"].as_str().map(str::to_owned);
        }
        let spec: crate::gateway::route_policy::Spec =
            serde_json::from_value(policy_obj["spec"].clone()).context("parse RoutePolicy spec")?;
        if let Some(body) = &spec.body {
            contract.body_mode = body.mode.clone();
            contract.body_max_bytes = body
                .max_size
                .as_deref()
                .and_then(|s| crate::config::size(s).ok())
                .unwrap_or(0) as usize;
        }
        contract.max_experiment_ttl_secs = spec
            .traffic
            .as_ref()
            .and_then(|t| t.max_experiment_ttl.as_deref())
            .and_then(|s| crate::config::duration(s).ok())
            .map(|d| d.as_secs());
        if let Some(script) = &spec.script {
            contract.strict_null_check = script.strict_null_check;
            if let Some(mode) = &script.on_error {
                contract.on_error = mode.clone();
            }
            contract.fallback_backend = script.fallback_backend.clone();
            if let Some(fuel) = script.fuel {
                contract.fuel_limit = fuel;
            }
            if let Some(caps) = &script.capabilities {
                contract.capabilities = caps.clone();
            }
            if let (Some(cm_name), Some(key)) = (&script.config_map_ref, &script.key)
                && let Some(cm) = configmaps.get(&(route_ns.clone(), cm_name.clone()))
            {
                contract.current_script = cm["data"][key].as_str().map(str::to_owned);
            }
            if let Some(cfg_ref) = &script.config_ref
                && let Some(cm) =
                    configmaps.get(&(route_ns.clone(), cfg_ref.config_map_ref.clone()))
                && let Some(raw_json) = cm["data"][&cfg_ref.key].as_str()
            {
                contract.current_params = serde_json::from_str(raw_json).ok();
            } else if let Some(inline) = &script.config {
                contract.current_params = Some(inline.clone());
            }
        }
    }
    Ok(contract)
}

pub fn inspect_route_from_admin(
    admin_url: &str,
    token_file: Option<&Path>,
    ca_file: Option<&Path>,
    route_filter: &str,
) -> Result<RouteContract> {
    let (hosts, backends) = crate::defense::cli::with_admin_http(
        admin_url,
        token_file,
        ca_file,
        std::time::Duration::from_secs(crate::runtime::env_parse_clamped(
            "RGNIX_ADMIN_CLIENT_TIMEOUT_SECS",
            15u64,
            1,
            300,
        )),
        |client, base, token| {
            let get_json = |path: &str| -> Result<Value> {
                let (status, val) = crate::defense::cli::send_admin_json(
                    client,
                    crate::http_client::Method::GET,
                    &format!("{base}{path}"),
                    token,
                    None,
                    agent_max_admin_response_bytes(),
                )?;
                ensure!(status.is_success(), "admin API returned {status}: {val}");
                Ok(val)
            };
            Ok((get_json("/v1/routes")?, get_json("/v1/backends")?))
        },
    )?;
    let all_routes: Vec<&Value> = hosts
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|h| h["routes"].as_array().into_iter().flatten())
        .collect();
    let match_route = |pred: fn(&str, &str) -> bool| {
        all_routes
            .iter()
            .copied()
            .find(|r| pred(r["id"].as_str().unwrap_or(""), route_filter))
    };
    let route_val = match_route(|id, f| id == f)
        .or_else(|| match_route(|id, f| id.starts_with(&format!("{f}:"))))
        .or_else(|| {
            match_route(|id, f| {
                id.split(':')
                    .next()
                    .and_then(|base| base.split_once('/').map(|(_, name)| name))
                    == Some(f)
            })
        })
        .with_context(|| format!("route {route_filter:?} not found on {admin_url}"))?;

    let route_id = route_val["id"].as_str().unwrap_or(route_filter).to_owned();
    let ns = route_id
        .split_once('/')
        .map_or("default", |(ns, _)| ns)
        .to_owned();
    let allowed_backends = route_val["allowed_backends"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(alias, key_val)| {
            let key = key_val.as_str().unwrap_or("");
            let b_diag = backends.get(key);
            let tags = b_diag.and_then(|b| b.get("tags"));
            let healthy = b_diag
                .and_then(|b| b["endpoints"].as_array())
                .is_some_and(|eps| {
                    eps.iter().any(|e| {
                        e["weight"].as_u64().unwrap_or(0) > 0
                            && e["ejected"] != true
                            && e["active_health"] != false
                    })
                });
            BackendContract {
                alias: alias.clone(),
                backend_key: Some(key.to_owned()),
                variant: tags.and_then(|t| t["variant"].as_str()).map(str::to_owned),
                version: tags.and_then(|t| t["version"].as_str()).map(str::to_owned),
                commit: tags.and_then(|t| t["commit"].as_str()).map(str::to_owned),
                healthy,
            }
        })
        .collect();

    let sp = &route_val["settings"]["script_policy"];
    let fuel_limit = route_val["fuel_limit"].as_u64().unwrap_or(FUEL);
    let (body_mode, body_max_bytes) = match &route_val["settings"]["body_policy"]["inspection"] {
        Value::String(s) => (s.to_ascii_lowercase(), 0usize),
        Value::Object(map) => {
            if let Some(n) = map.get("Full").and_then(Value::as_u64) {
                ("full".to_owned(), n as usize)
            } else if let Some(n) = map.get("Prefix").and_then(Value::as_u64) {
                ("prefix".to_owned(), n as usize)
            } else {
                ("off".to_owned(), 0usize)
            }
        }
        _ => ("off".to_owned(), 0usize),
    };
    Ok(RouteContract {
        route: route_id,
        namespace: ns,
        allowed_backends,
        strict_null_check: sp["strictNullCheck"]
            .as_bool()
            .or_else(|| sp["strict_null_check"].as_bool())
            .unwrap_or(false),
        on_error: sp["onError"]
            .as_str()
            .or_else(|| sp["on_error"].as_str())
            .unwrap_or("failClosed")
            .to_owned(),
        fallback_backend: sp["fallbackBackend"]
            .as_str()
            .or_else(|| sp["fallback_backend"].as_str())
            .map(str::to_owned),
        capabilities: serde_json::from_value(sp["capabilities"].clone()).unwrap_or_default(),
        fuel_limit,
        body_mode,
        body_max_bytes,
        max_experiment_ttl_secs: route_val["settings"]["experiment"]["maxExperimentTtlSecs"]
            .as_u64()
            .or_else(|| route_val["settings"]["experiment"]["max_experiment_ttl_secs"].as_u64()),
        rgl_builtins: http_rgl_builtins(),
        current_script: None,
        current_params: None,
        observed_script_digest: None,
        observed_params_digest: None,
        ready_replicas: None,
        rollback_active: false,
        rollback_reason: None,
        declarative_params_supported: true,
    })
}

/// Pure deterministic check of a `RoutePolicy.status` object for single-channel K8s convergence.
pub fn check_policy_status_converged(
    status: &Value,
    expected_sha256: &str,
    min_replicas: usize,
) -> Result<bool> {
    check_policy_generation(status, expected_sha256, min_replicas, None)
}

fn check_policy_generation(
    status: &Value,
    expected_sha256: &str,
    min_replicas: usize,
    generation: Option<i64>,
) -> Result<bool> {
    check_policy_generation_for_controller(
        status,
        expected_sha256,
        min_replicas,
        generation,
        crate::gateway::CONTROLLER,
    )
}

fn check_policy_generation_for_controller(
    status: &Value,
    expected_sha256: &str,
    min_replicas: usize,
    generation: Option<i64>,
    controller_name: &str,
) -> Result<bool> {
    ensure!(
        !expected_sha256.is_empty()
            && expected_sha256.len() <= 128
            && !expected_sha256.chars().any(char::is_whitespace),
        "expected_sha256 must be a non-empty digest token"
    );
    let mut conditions = Vec::new();
    for ancestor in status["ancestors"].as_array().into_iter().flatten() {
        if ancestor["controllerName"]
            .as_str()
            .is_some_and(|n| n != controller_name)
        {
            continue;
        }
        let current = ancestor["conditions"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        if let Some(generation) = generation {
            let Some(accepted) = current
                .iter()
                .find(|c| c["type"] == "Accepted" && c["observedGeneration"] == generation)
            else {
                return Ok(false);
            };
            if accepted["status"] != "False"
                && (accepted["status"] != "True"
                    || !current.iter().any(|c| {
                        c["type"] == "rgnix.io/Converged" && c["observedGeneration"] == generation
                    }))
            {
                return Ok(false);
            }
        }
        conditions.extend(
            current
                .iter()
                .filter(|c| generation.is_none_or(|g| c["observedGeneration"] == g)),
        );
    }
    if conditions.is_empty() && generation.is_some() {
        return Ok(false);
    }
    if status["rollbackActive"].as_bool() == Some(true) {
        let reason = status["rollbackReason"]
            .as_str()
            .unwrap_or("automatic rollback active");
        bail!("RoutePolicy auto-rollback triggered: {reason}");
    }
    if let Some(rejected) = conditions
        .iter()
        .find(|c| c["type"].as_str() == Some("Accepted") && c["status"].as_str() == Some("False"))
    {
        let reason = rejected["reason"].as_str().unwrap_or("Rejected");
        let msg = rejected["message"]
            .as_str()
            .unwrap_or("RoutePolicy rejected");
        bail!("RoutePolicy not accepted ({reason}): {msg}");
    }
    let ready = status["readyReplicas"].as_u64().unwrap_or(0) as usize;
    let required = min_replicas.max(1);
    if ready < required {
        return Ok(false);
    }
    let script_match = status["observedScriptDigest"]
        .as_str()
        .is_some_and(|d| d == expected_sha256);
    let params_match = status["observedParamsDigest"]
        .as_str()
        .is_some_and(|d| d == expected_sha256);
    let mut confirmed = false;
    for condition in conditions
        .iter()
        .filter(|c| c["type"] == "rgnix.io/Converged")
    {
        if condition["status"] != "True" {
            return Ok(false);
        }
        let digest = condition["message"].as_str().and_then(|message| {
            message
                .split_whitespace()
                .find_map(|token| token.strip_prefix("digest="))
        });
        // Older Merge Patch writers could leave both digests behind on removal.
        if digest == Some("none")
            || digest.is_some_and(|d| {
                d != expected_sha256 && !(params_match && status["observedScriptDigest"] == d)
            })
        {
            return Ok(false);
        }
        confirmed |= digest == Some(expected_sha256) || script_match || params_match;
    }
    Ok(confirmed || (generation.is_none() && (script_match || params_match)))
}

#[test]
fn route_policy_wait_rejects_previous_generation_and_removed_script() {
    let mut status = json!({
        "readyReplicas": 1, "observedScriptDigest":"script", "observedParamsDigest":"params",
        "ancestors":[{"controllerName":crate::gateway::CONTROLLER, "conditions":[
            {"type":"Accepted","status":"True","observedGeneration":1},
            {"type":"rgnix.io/Converged","status":"True","observedGeneration":1,
                "message":"digest=script replicas=1"}
        ]}]
    });
    for expected in ["script", "params"] {
        assert!(check_policy_generation(&status, expected, 1, Some(1)).unwrap());
        assert!(!check_policy_generation(&status, expected, 1, Some(2)).unwrap());
    }
    let conditions = &mut status["ancestors"][0]["conditions"];
    conditions[0]["observedGeneration"] = json!(2);
    conditions[1]["observedGeneration"] = json!(2);
    conditions[1]["message"] = json!("digest=none replicas=1");
    for expected in ["script", "params", "none"] {
        assert!(!check_policy_generation(&status, expected, 1, Some(2)).unwrap());
    }
}

/// Inspects a route contract directly through the Kubernetes API (single-channel RBAC,
/// requiring zero network access to `rgnix-admin`).
pub fn inspect_route_from_k8s(namespace: &str, route_name: &str) -> Result<RouteContract> {
    ensure!(
        crate::tenancy::namespace_name(namespace),
        "invalid Kubernetes namespace {namespace:?}"
    );
    ensure!(
        !route_name.is_empty()
            && route_name.len() <= 253
            && !route_name.chars().any(char::is_control),
        "invalid Kubernetes route name {route_name:?}"
    );
    let namespace = namespace.to_owned();
    let route_name = route_name.to_owned();
    crate::defense::cli::run_k8s_blocking(async move {
        use kube::{Api, Client, api::ListParams, core::DynamicObject};
        let call_timeout = std::time::Duration::from_secs(crate::runtime::env_parse_clamped(
            "RGNIX_K8S_CALL_TIMEOUT_SECS",
            15u64,
            1,
            300,
        ));
        let client = tokio::time::timeout(call_timeout, Client::try_default())
            .await
            .context("timed out connecting to Kubernetes API")?
            .context("connect to Kubernetes API")?;
        let mut docs: Vec<Value> = Vec::new();
        let mut found_route: Option<(String, Value)> = None;
        for kind in ["HTTPRoute", "GRPCRoute"] {
            let ar = crate::gateway::controller::resource_with_policy_version(
                kind,
                crate::gateway::route_policy::POLICY_VERSION,
            );
            let api: Api<DynamicObject> = Api::namespaced_with(client.clone(), &namespace, &ar);
            if let Ok(Ok(obj)) = tokio::time::timeout(call_timeout, api.get(&route_name)).await {
                let val = serde_json::to_value(&obj)?;
                found_route = Some((kind.to_owned(), val.clone()));
                docs.push(val);
                break;
            }
        }
        let (route_kind, route_val) = found_route
            .with_context(|| format!("HTTPRoute/GRPCRoute {namespace}/{route_name} not found"))?;
        let mut svc_refs: BTreeSet<(String, String)> = BTreeSet::new();
        for rule in route_val["spec"]["rules"].as_array().into_iter().flatten() {
            for br in rule["backendRefs"].as_array().into_iter().flatten() {
                if let Some(name) = br["name"].as_str() {
                    let b_ns = br["namespace"].as_str().unwrap_or(&namespace).to_owned();
                    svc_refs.insert((b_ns, name.to_owned()));
                }
            }
        }
        for (b_ns, svc_name) in svc_refs {
            let ar = crate::gateway::controller::resource_with_policy_version(
                "Service",
                crate::gateway::route_policy::POLICY_VERSION,
            );
            let api: Api<DynamicObject> = Api::namespaced_with(client.clone(), &b_ns, &ar);
            if let Ok(Ok(svc)) = tokio::time::timeout(call_timeout, api.get(&svc_name)).await {
                docs.push(serde_json::to_value(&svc)?);
            }
        }
        let mut cm_names: BTreeSet<String> = BTreeSet::new();
        for ver in [
            crate::gateway::route_policy::POLICY_VERSION,
            crate::gateway::route_policy::LEGACY_POLICY_VERSION,
        ] {
            let ar = crate::gateway::controller::resource_with_policy_version(
                crate::gateway::route_policy::POLICY_KIND,
                ver,
            );
            let api: Api<DynamicObject> = Api::namespaced_with(client.clone(), &namespace, &ar);
            if let Ok(Ok(list)) =
                tokio::time::timeout(call_timeout, api.list(&ListParams::default())).await
            {
                for obj in list.items {
                    let val = serde_json::to_value(&obj)?;
                    // Least-privilege RBAC: only inspect RoutePolicies targeting this route
                    // and only fetch ConfigMaps referenced by matching policies.
                    let targets_route = val["spec"]["targetRefs"].as_array().is_some_and(|refs| {
                        refs.iter().any(|t| {
                            t["kind"].as_str() == Some(route_kind.as_str())
                                && t["name"].as_str() == Some(route_name.as_str())
                        })
                    });
                    if !targets_route {
                        continue;
                    }
                    if let Some(cm) = val["spec"]["script"]["configMapRef"].as_str() {
                        cm_names.insert(cm.to_owned());
                    }
                    if let Some(cm) = val["spec"]["script"]["configRef"]["configMapRef"].as_str() {
                        cm_names.insert(cm.to_owned());
                    }
                    docs.push(val);
                }
                break;
            }
        }
        let cm_ar = crate::gateway::controller::resource_with_policy_version(
            "ConfigMap",
            crate::gateway::route_policy::POLICY_VERSION,
        );
        let cm_api: Api<DynamicObject> = Api::namespaced_with(client.clone(), &namespace, &cm_ar);
        for cm_name in cm_names {
            if let Ok(Ok(cm)) = tokio::time::timeout(call_timeout, cm_api.get(&cm_name)).await {
                docs.push(serde_json::to_value(&cm)?);
            }
        }
        let mut yaml = String::new();
        for doc in docs {
            yaml.push_str("---\n");
            yaml.push_str(&serde_yaml_ng::to_string(&doc)?);
        }
        inspect_route_from_yaml(&yaml, Some(&format!("{namespace}/{route_name}")))
    })
}

/// Waits for Gateway convergence purely via `RoutePolicy.status` over Kubernetes API
/// (no `rgnix-admin` network connectivity required).
pub fn wait_ready_from_k8s(
    namespace: &str,
    route_policy: &str,
    expected_sha256: &str,
    min_replicas: usize,
    timeout_seconds: u64,
) -> Result<Value> {
    wait_ready_from_k8s_for_controller(
        namespace,
        route_policy,
        expected_sha256,
        min_replicas,
        timeout_seconds,
        crate::gateway::CONTROLLER,
    )
}

pub fn wait_ready_from_k8s_for_controller(
    namespace: &str,
    route_policy: &str,
    expected_sha256: &str,
    min_replicas: usize,
    timeout_seconds: u64,
    controller_name: &str,
) -> Result<Value> {
    ensure!(
        crate::tenancy::namespace_name(namespace),
        "invalid Kubernetes namespace {namespace:?}"
    );
    ensure!(
        !route_policy.is_empty()
            && route_policy.len() <= 253
            && !route_policy.chars().any(char::is_control),
        "invalid RoutePolicy name {route_policy:?}"
    );
    ensure!(
        !expected_sha256.is_empty()
            && expected_sha256.len() <= 128
            && !expected_sha256.chars().any(char::is_whitespace),
        "expected_sha256 must be a non-empty digest token"
    );
    ensure!(
        (1..=3600).contains(&timeout_seconds),
        "timeout_seconds must be within 1..=3600"
    );
    let namespace = namespace.to_owned();
    let route_policy = route_policy.to_owned();
    let expected_sha256 = expected_sha256.to_owned();
    let controller_name = controller_name.to_owned();
    let call_timeout = std::time::Duration::from_secs(crate::runtime::env_parse_clamped(
        "RGNIX_K8S_CALL_TIMEOUT_SECS",
        15u64,
        1,
        300,
    ));
    crate::defense::cli::run_k8s_blocking(async move {
        use kube::{Api, Client, core::DynamicObject};
        let deadline = std::time::Instant::now()
            .checked_add(std::time::Duration::from_secs(timeout_seconds))
            .context("wait timeout overflow")?;
        let remaining = || {
            deadline
                .saturating_duration_since(std::time::Instant::now())
                .min(call_timeout)
        };
        let client = tokio::time::timeout(
            remaining().max(std::time::Duration::from_secs(1)),
            Client::try_default(),
        )
        .await
        .context("timed out connecting to Kubernetes API")?
        .context("connect to Kubernetes API")?;
        let mut last_status = Value::Null;
        loop {
            for ver in [
                crate::gateway::route_policy::POLICY_VERSION,
                crate::gateway::route_policy::LEGACY_POLICY_VERSION,
            ] {
                let rem = remaining();
                if rem.is_zero() {
                    break;
                }
                let ar = crate::gateway::controller::resource_with_policy_version(
                    crate::gateway::route_policy::POLICY_KIND,
                    ver,
                );
                let api: Api<DynamicObject> = Api::namespaced_with(client.clone(), &namespace, &ar);
                if let Ok(Ok(obj)) = tokio::time::timeout(rem, api.get(&route_policy)).await {
                    let val = serde_json::to_value(&obj)?;
                    last_status = val["status"].clone();
                    if check_policy_generation_for_controller(
                        &last_status,
                        &expected_sha256,
                        min_replicas,
                        obj.metadata.generation,
                        &controller_name,
                    )? {
                        return Ok(json!({
                            "converged": true,
                            "mode": "k8s_status",
                            "route_policy": format!("{namespace}/{route_policy}"),
                            "expected_sha256": expected_sha256,
                            "ready_replicas": last_status["readyReplicas"],
                            "observed_script_digest": last_status["observedScriptDigest"],
                            "observed_params_digest": last_status["observedParamsDigest"],
                        }));
                    }
                    break;
                }
            }
            if std::time::Instant::now() >= deadline {
                bail!(
                    "timed out after {timeout_seconds}s waiting for RoutePolicy {namespace}/{route_policy} to converge on {expected_sha256}; last status: {last_status}"
                );
            }
            let sleep_for = deadline
                .saturating_duration_since(std::time::Instant::now())
                .min(std::time::Duration::from_secs(1));
            tokio::time::sleep(sleep_for).await;
        }
    })
}

// ---------------------------------------------------------------------------
// 2. Unified RGL Verification Gate
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct VerifyInput {
    pub source: String,
    pub params: Option<Value>,
    pub contract: Option<RouteContract>,
    pub strict: bool,
    pub tests: Option<Value>,
    pub fuzz_cases: usize,
    pub max_fuel_pct: f64,
    pub before_source: Option<String>,
    pub before_params: Option<Value>,
    pub corpus: Option<Vec<TestRequest>>,
    pub validate_admin_url: Option<String>,
    pub validate_token_file: Option<PathBuf>,
    pub validate_ca_file: Option<PathBuf>,
    pub validate_manifest_yaml: Option<String>,
}

impl Default for VerifyInput {
    fn default() -> Self {
        Self {
            source: String::new(),
            params: None,
            contract: None,
            strict: true,
            tests: None,
            fuzz_cases: 0,
            max_fuel_pct: 50.0,
            before_source: None,
            before_params: None,
            corpus: None,
            validate_admin_url: None,
            validate_token_file: None,
            validate_ca_file: None,
            validate_manifest_yaml: None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FuzzReport {
    pub cases: usize,
    pub traps: usize,
    pub capability_violations: usize,
    pub fuel_min: u64,
    pub fuel_p99: u64,
    pub fuel_max: u64,
    pub fuel_budget: u64,
    pub fuel_budget_pct: f64,
    pub decision_counts: BTreeMap<String, usize>,
    pub mirror_counts: BTreeMap<String, usize>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CorpusDiffReport {
    pub total: usize,
    pub unchanged: usize,
    pub changed: usize,
    pub errors: usize,
    pub transitions: BTreeMap<String, usize>,
    pub before_decisions: BTreeMap<String, usize>,
    pub after_decisions: BTreeMap<String, usize>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VerifyReport {
    pub ok: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<CompileDiagnostic>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wasm_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unit_tests: Option<SuiteReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fuzz: Option<FuzzReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff: Option<CorpusDiffReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gateway_preflight: Option<Value>,
}

const MAX_INLINE_CORPUS_ITEMS: usize = 10_000;

pub fn parse_corpus_bytes(bytes: &[u8]) -> Result<Vec<TestRequest>> {
    let trimmed = std::str::from_utf8(bytes)
        .context("corpus must be UTF-8")?
        .trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let items: Vec<TestRequest> = if trimmed.starts_with('[') {
        serde_json::from_str(trimmed).context("parse corpus JSON array")?
    } else {
        trimmed
            .lines()
            .enumerate()
            .filter(|(_, l)| !l.trim().is_empty())
            .map(|(i, l)| {
                serde_json::from_str(l.trim())
                    .with_context(|| format!("parse corpus JSONL line {}", i + 1))
            })
            .collect::<Result<_>>()?
    };
    ensure!(
        items.len() <= MAX_INLINE_CORPUS_ITEMS,
        "corpus exceeds {MAX_INLINE_CORPUS_ITEMS} requests"
    );
    Ok(items)
}

fn diag(code: &str, msg: impl Into<String>, hint: Option<&str>) -> CompileDiagnostic {
    CompileDiagnostic {
        error_code: code.into(),
        line: 0,
        col: 0,
        message: msg.into(),
        hint: hint.map(str::to_owned),
    }
}

pub fn verify_rgl(input: VerifyInput) -> Result<VerifyReport> {
    if let Some(corpus) = &input.corpus {
        ensure!(
            corpus.len() <= MAX_INLINE_CORPUS_ITEMS,
            "corpus exceeds {MAX_INLINE_CORPUS_ITEMS} requests"
        );
    }
    let mut diagnostics = Vec::new();
    let allowed_set: Option<BTreeSet<String>> = input.contract.as_ref().and_then(|c| {
        (!c.allowed_backends.is_empty())
            .then(|| c.allowed_backends.iter().map(|b| b.alias.clone()).collect())
    });
    let capabilities = input.contract.as_ref().map(|c| c.capabilities.clone());
    let strict_null_check =
        input.strict || input.contract.as_ref().is_some_and(|c| c.strict_null_check);
    let fuel_budget = input.contract.as_ref().map_or(FUEL, |c| {
        if c.fuel_limit == 0 {
            FUEL
        } else {
            c.fuel_limit
        }
    });

    if !(input.max_fuel_pct.is_finite() && (0.0..=100.0).contains(&input.max_fuel_pct)) {
        diagnostics.push(diag(
            "RGL_INVALID_PARAMS",
            "max_fuel_pct must be a finite number in 0..=100",
            None,
        ));
    }
    if let Some(c) = &input.contract
        && c.on_error == "fallback"
        && let Some(allowed) = &allowed_set
        && c.fallback_backend
            .as_deref()
            .is_none_or(|fb| !allowed.contains(fb))
    {
        diagnostics.push(diag(
            "RGL_UNKNOWN_BACKEND",
            format!(
                "contract onError=fallback references undeclared fallback_backend {:?}",
                c.fallback_backend
            ),
            None,
        ));
    }

    // 1. Validate params.json & TTL bounds against maxExperimentTtl.
    let mut plugin_config: Option<Arc<PluginConfig>> = None;
    let max_ttl = input
        .contract
        .as_ref()
        .and_then(|c| c.max_experiment_ttl_secs);
    if let Some(params_val) = &input.params {
        match PluginConfig::from_value(params_val, None)
            .and_then(|cfg| cfg.with_policy(&[], Some(fuel_budget)))
        {
            Ok(cfg) => {
                let disabled = cfg.lookup("enabled") == Some("false");
                let mut exp_unix_opt = None;
                if let Some(exp_str) = cfg.lookup("expires_at") {
                    match crate::model::ExperimentPolicy::validate_expires_at(exp_str, max_ttl) {
                        Ok(ts) => exp_unix_opt = Some(ts),
                        Err(e) => {
                            let code =
                                match e.downcast_ref::<crate::model::ExperimentValidationError>() {
                                    Some(crate::model::ExperimentValidationError::TtlExceeded(
                                        _,
                                    )) => "RGL_TTL_EXCEEDED",
                                    _ => "RGL_INVALID_PARAMS",
                                };
                            diagnostics.push(diag(code, e.to_string(), None));
                        }
                    }
                } else if let Some(ttl) = max_ttl
                    && !disabled
                {
                    diagnostics.push(diag(
                        "RGL_TTL_REQUIRED",
                        format!(
                            "RoutePolicy maxExperimentTtl ({ttl}s) requires params.json expires_at"
                        ),
                        Some(&format!(
                            "Add RFC3339 expires_at within {ttl}s or set enabled=false"
                        )),
                    ));
                }
                if let Some(warmup_str) = cfg.lookup("warmup_until") {
                    match crate::model::parse_rfc3339_unix(warmup_str) {
                        Ok(w_ts) => {
                            if let Some(e_ts) = exp_unix_opt
                                && w_ts > e_ts
                            {
                                diagnostics.push(diag(
                                    "RGL_INVALID_PARAMS",
                                    format!(
                                        "params.json warmup_until ({warmup_str}) exceeds expires_at"
                                    ),
                                    None,
                                ));
                            }
                        }
                        Err(e) => diagnostics.push(diag(
                            "RGL_INVALID_PARAMS",
                            format!("invalid warmup_until: {e:#}"),
                            None,
                        )),
                    }
                }
                plugin_config = Some(Arc::new(cfg));
            }
            Err(e) => diagnostics.push(diag(
                "RGL_INVALID_PARAMS",
                format!("invalid params.json: {e:#}"),
                None,
            )),
        }
    } else {
        if let Some(ttl) = max_ttl {
            diagnostics.push(diag(
                "RGL_TTL_REQUIRED",
                format!("RoutePolicy maxExperimentTtl ({ttl}s) requires params.json expires_at"),
                Some(&format!(
                    "Provide params with RFC3339 expires_at within {ttl}s"
                )),
            ));
        }
        if fuel_budget != FUEL {
            plugin_config = Some(Arc::new(
                PluginConfig::default().with_policy(&[], Some(fuel_budget))?,
            ));
        }
    }

    // 1b. Always validate declarative `rules` inside params.json (even when RGL source is also
    // provided) so offline verify matches gateway/build admission identically.
    let mut parsed_declarative: Option<crate::model::DeclarativeExperiment> = None;
    if let Some(params_val) = &input.params {
        match crate::model::DeclarativeExperiment::from_params_value(params_val) {
            Ok(Some(decl)) => {
                let default_caps = ScriptCapabilities::default();
                let caps = capabilities.as_ref().unwrap_or(&default_caps);
                if let Err(e) = decl
                    .validate_against(caps, |b| allowed_set.as_ref().is_none_or(|s| s.contains(b)))
                {
                    let code = match e.downcast_ref::<crate::model::ExperimentValidationError>() {
                        Some(crate::model::ExperimentValidationError::UnknownBackend(_)) => {
                            "RGL_UNKNOWN_BACKEND"
                        }
                        _ => "RGL_CAPABILITY_FORBIDDEN",
                    };
                    diagnostics.push(diag(code, format!("{e:#}"), None));
                }
                if decl.needs_body
                    && input
                        .contract
                        .as_ref()
                        .is_some_and(|c| c.body_mode.eq_ignore_ascii_case("off"))
                {
                    diagnostics.push(diag(
                        "RGL_INVALID_PARAMS",
                        "declarative params.json json_eq requires RoutePolicy body.mode=full or prefix",
                        Some("Enable body.mode: full in RoutePolicy or remove json_eq"),
                    ));
                }
                parsed_declarative = Some(decl);
            }
            Ok(None) => {}
            Err(e) => diagnostics.push(diag("RGL_INVALID_PARAMS", format!("{e:#}"), None)),
        }
    }

    // 2a. P2 Scriptless Declarative mode: verify declarative `params.json` rules directly without RGL.
    if input.source.trim().is_empty() {
        let Some(decl) = parsed_declarative else {
            if diagnostics.is_empty() {
                diagnostics.push(diag(
                    "RGL_INVALID_PARAMS",
                    "empty RGL source requires declarative `rules` array in params.json",
                    None,
                ));
            }
            return Ok(VerifyReport {
                ok: false,
                diagnostics,
                wasm_bytes: None,
                sha256: None,
                unit_tests: None,
                fuzz: None,
                diff: None,
                gateway_preflight: None,
            });
        };
        let unit_tests = input
            .tests
            .map(|v| {
                let suite: TestSuite =
                    serde_json::from_value(v).context("parse unit test suite JSON")?;
                tools::run_tests_declarative("<declarative>", &decl, suite)
            })
            .transpose()?;
        let fuzz = (input.fuzz_cases > 0).then(|| {
            run_declarative_fuzz_suite(
                &decl,
                input.contract.as_ref(),
                allowed_set.as_ref(),
                capabilities.as_ref(),
                fuel_budget,
                input.fuzz_cases.min(100_000),
            )
        });
        let diff = if let (Some(before_params), Some(corpus)) =
            (&input.before_params, &input.corpus)
        {
            let before_decl = crate::model::DeclarativeExperiment::from_params_value(before_params)
                .context("parse before_params declarative rules")?;
            Some(run_declarative_corpus_diff(
                before_decl.as_ref(),
                &decl,
                corpus,
                allowed_set.as_ref(),
            ))
        } else {
            None
        };
        let gateway_preflight = if let (Some(url), Some(yaml)) =
            (&input.validate_admin_url, &input.validate_manifest_yaml)
        {
            Some(run_gateway_preflight(
                url,
                input.validate_token_file.as_deref(),
                input.validate_ca_file.as_deref(),
                yaml,
            )?)
        } else {
            None
        };
        let ok = diagnostics.is_empty()
            && unit_tests.as_ref().is_none_or(|t| t.failed == 0)
            && fuzz
                .as_ref()
                .is_none_or(|f| f.traps == 0 && f.capability_violations == 0)
            && diff.as_ref().is_none_or(|d| d.errors == 0)
            && gateway_preflight
                .as_ref()
                .is_none_or(|v| v["valid"] == true);
        return Ok(VerifyReport {
            ok,
            diagnostics,
            wasm_bytes: Some(0),
            sha256: Some(decl.digest),
            unit_tests,
            fuzz,
            diff,
            gateway_preflight,
        });
    }

    // 2. Compile RGL with strict null safety + contract guards.
    let opts = CompileOptions {
        strict_null_check,
        allowed_backends: allowed_set.clone(),
        capabilities: capabilities.clone(),
    };
    let wasm = match compile_with_options(&input.source, &opts) {
        Ok(bytes) => bytes,
        Err(err) => {
            diagnostics.push(extract_diagnostic(&err));
            return Ok(VerifyReport {
                ok: false,
                diagnostics,
                wasm_bytes: None,
                sha256: None,
                unit_tests: None,
                fuzz: None,
                diff: None,
                gateway_preflight: None,
            });
        }
    };
    let wasm_sha = format!("{:x}", Sha256::digest(&wasm));
    let after_fast = FastRequestPlan::compile(&input.source);
    let needs_wasmtime = input.tests.is_some() || input.fuzz_cases > 0 || after_fast.is_none();
    let compiled = if needs_wasmtime {
        match shared_compiler()?.from_bytes(&wasm, true) {
            Ok(s) => Some(s),
            Err(err) => {
                diagnostics.push(extract_diagnostic(&err));
                return Ok(VerifyReport {
                    ok: false,
                    diagnostics,
                    wasm_bytes: Some(wasm.len()),
                    sha256: Some(wasm_sha),
                    unit_tests: None,
                    fuzz: None,
                    diff: None,
                    gateway_preflight: None,
                });
            }
        }
    } else {
        if let Err(err) = super::budget::validate(&wasm, super::PluginAbi::V1) {
            diagnostics.push(extract_diagnostic(&err));
            return Ok(VerifyReport {
                ok: false,
                diagnostics,
                wasm_bytes: Some(wasm.len()),
                sha256: Some(wasm_sha),
                unit_tests: None,
                fuzz: None,
                diff: None,
                gateway_preflight: None,
            });
        }
        None
    };
    let after_fast = compiled
        .as_ref()
        .is_none_or(|c| !c.has_response_hook)
        .then_some(after_fast)
        .flatten();

    // 3. Optional unit tests.
    let unit_tests = input
        .tests
        .map(|v| {
            let suite: TestSuite =
                serde_json::from_value(v).context("parse unit test suite JSON")?;
            tools::run_tests_compiled(
                "<verify>",
                compiled.as_deref().context("compiled script required")?,
                suite,
                plugin_config.clone(),
            )
        })
        .transpose()?;

    // 4. Deterministic adversarial Fuzz (runs Wasmtime for exact fuel + also fuzzes on_response).
    let fuzz = (input.fuzz_cases > 0).then(|| {
        run_fuzz_suite(
            compiled.as_deref().expect("compiled for fuzz"),
            &input.source,
            input.contract.as_ref(),
            plugin_config.clone(),
            allowed_set.as_ref(),
            capabilities.as_ref(),
            fuel_budget,
            input.fuzz_cases.min(100_000),
        )
    });

    // 5. Optional before/after corpus diff (uses native FastRequestPlan when eligible).
    let diff = if let (Some(before_src), Some(corpus)) = (&input.before_source, &input.corpus) {
        let before_cfg = input
            .before_params
            .as_ref()
            .map(|v| PluginConfig::from_value(v, None))
            .transpose()?
            .map(Arc::new)
            .or_else(|| plugin_config.clone());
        let before_fast = FastRequestPlan::compile(before_src);
        let before_compiled = if before_fast.is_some() {
            compile_with_options(before_src, &CompileOptions::default())
                .context("compile --before RGL script")?;
            None
        } else {
            let bw = compile_with_options(before_src, &CompileOptions::default())
                .context("compile --before RGL script")?;
            Some(shared_compiler()?.from_bytes(&bw, true)?)
        };
        Some(run_corpus_diff(
            (before_fast.as_deref(), before_compiled.as_deref()),
            before_cfg,
            (after_fast.as_deref(), compiled.as_deref()),
            plugin_config.clone(),
            corpus,
            allowed_set.as_ref(),
        ))
    } else {
        None
    };

    // 6. Optional remote `/v1/validate-gateway` preflight.
    let gateway_preflight = if let (Some(url), Some(yaml)) =
        (&input.validate_admin_url, &input.validate_manifest_yaml)
    {
        Some(run_gateway_preflight(
            url,
            input.validate_token_file.as_deref(),
            input.validate_ca_file.as_deref(),
            yaml,
        )?)
    } else {
        None
    };

    let ok = diagnostics.is_empty()
        && unit_tests.as_ref().is_none_or(|u| u.failed == 0)
        && fuzz.as_ref().is_none_or(|f| {
            f.traps == 0 && f.capability_violations == 0 && f.fuel_budget_pct <= input.max_fuel_pct
        })
        && diff.as_ref().is_none_or(|d| d.errors == 0)
        && gateway_preflight
            .as_ref()
            .is_none_or(|v| v["valid"] == true);

    Ok(VerifyReport {
        ok,
        diagnostics,
        wasm_bytes: Some(wasm.len()),
        sha256: Some(compiled.map_or(wasm_sha, |c| c.digest.clone())),
        unit_tests,
        fuzz,
        diff,
        gateway_preflight,
    })
}

fn check_runtime_capabilities(
    outcome: &super::RequestOutcome,
    allowed_backends: Option<&BTreeSet<String>>,
    capabilities: Option<&ScriptCapabilities>,
) -> Option<String> {
    let default_caps = ScriptCapabilities::default();
    let caps = capabilities.unwrap_or(&default_caps);
    caps.validate_request_outcome(outcome, |b| allowed_backends.is_none_or(|s| s.contains(b)))
        .err()
        .map(|e| e.to_string())
}

fn decision_signature(outcome: &super::RequestOutcome) -> String {
    let base = match &outcome.decision {
        Decision::Pass => "pass".to_owned(),
        Decision::Proxy(b) => format!("proxy({b})"),
        Decision::Reply { status, .. } => format!("reply({status})"),
    };
    if outcome.mirrors.is_empty() {
        base
    } else {
        let mut m = outcome.mirrors.clone();
        m.sort();
        format!("{base}+mirror({})", m.join(","))
    }
}

#[derive(Default)]
struct FuzzCorpusHints {
    host: String,
    paths: Vec<String>,
    header_pairs: Vec<(String, String)>,
    query_pairs: Vec<(String, String)>,
    cookie_pairs: Vec<(String, String)>,
    claim_pairs: Vec<(String, String)>,
    defense_tags: Vec<String>,
    uses_defense: bool,
    bodies: Vec<Option<crate::body::BodyView>>,
    matched_json_body_idx: Option<usize>,
}

#[inline]
fn fuzz_mix(seed: u64) -> u64 {
    let mut z = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn insert_json_pointer(root: &mut Value, pointer: &str, val: Value) {
    let segs: Vec<String> = pointer
        .strip_prefix('/')
        .unwrap_or(pointer)
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| s.replace("~1", "/").replace("~0", "~"))
        .collect();
    if segs.is_empty() {
        return;
    }
    let mut cur = root;
    for seg in &segs[..segs.len() - 1] {
        if !cur.is_object() {
            *cur = Value::Object(serde_json::Map::new());
        }
        let obj = cur.as_object_mut().unwrap();
        cur = obj
            .entry(seg.clone())
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
    }
    if !cur.is_object() {
        *cur = Value::Object(serde_json::Map::new());
    }
    if let Some(obj) = cur.as_object_mut() {
        obj.insert(segs.last().unwrap().clone(), val);
    }
}

#[derive(Default)]
struct AstFuzzExtractor {
    paths: Vec<String>,
    headers: Vec<(String, Option<String>)>,
    queries: Vec<(String, Option<String>)>,
    cookies: Vec<(String, Option<String>)>,
    claims: Vec<(String, Option<String>)>,
    json_ptrs: Vec<(String, String, Option<String>)>,
    defense_tags: Vec<String>,
    uses_defense: bool,
    /// Tracks local variable bindings to calls such as `local p = req.path()` or `local h = req.header("x-tier")`.
    var_origin: BTreeMap<String, (String, Option<String>)>,
}

impl AstFuzzExtractor {
    fn push_path(&mut self, p: &str) {
        if p.starts_with('/') && !self.paths.iter().any(|x| x == p) {
            self.paths.push(p.to_owned());
        }
    }

    fn push_pair(target: &mut Vec<(String, Option<String>)>, key: String, val: Option<String>) {
        if key.is_empty() {
            return;
        }
        if let Some(existing) = target.iter_mut().find(|(k, _)| k == &key) {
            if existing.1.is_none() && val.is_some() {
                existing.1 = val;
            }
        } else {
            target.push((key, val));
        }
    }

    fn expr_origin(&self, expr: &super::syntax::Expr) -> Option<(String, Option<String>)> {
        use super::syntax::Expr;
        match expr {
            Expr::Call(name, args) => {
                let first_str = args.first().and_then(|a| match a {
                    Expr::Str(s) => Some(s.clone()),
                    _ => None,
                });
                Some((name.clone(), first_str))
            }
            Expr::Var(v) => self.var_origin.get(v).cloned(),
            _ => None,
        }
    }

    fn record_origin_cmp(&mut self, origin: &(String, Option<String>), cmp_lit: Option<&str>) {
        let (fn_name, arg0) = origin;
        match fn_name.as_str() {
            "req.path" => {
                if let Some(v) = cmp_lit {
                    self.push_path(v);
                }
            }
            "req.header" | "req.header_or" => {
                if let Some(k) = arg0 {
                    Self::push_pair(
                        &mut self.headers,
                        k.to_ascii_lowercase(),
                        cmp_lit.map(str::to_owned),
                    );
                }
            }
            "req.arg" | "req.arg_or" => {
                if let Some(k) = arg0 {
                    Self::push_pair(&mut self.queries, k.clone(), cmp_lit.map(str::to_owned));
                }
            }
            "req.cookie" => {
                if let Some(k) = arg0 {
                    Self::push_pair(&mut self.cookies, k.clone(), cmp_lit.map(str::to_owned));
                }
            }
            "req.claim" => {
                if let Some(k) = arg0 {
                    Self::push_pair(&mut self.claims, k.clone(), cmp_lit.map(str::to_owned));
                }
            }
            "req.json_string" | "req.json_string_or" | "req.json_bool" | "req.json_int"
            | "req.json_has" => {
                if let Some(ptr) = arg0
                    && ptr.starts_with('/')
                {
                    if let Some(slot) = self
                        .json_ptrs
                        .iter_mut()
                        .find(|(f, p, _)| f == fn_name && p == ptr)
                    {
                        if slot.2.is_none() && cmp_lit.is_some() {
                            slot.2 = cmp_lit.map(str::to_owned);
                        }
                    } else {
                        self.json_ptrs.push((
                            fn_name.clone(),
                            ptr.clone(),
                            cmp_lit.map(str::to_owned),
                        ));
                    }
                }
            }
            _ => {}
        }
    }

    fn visit_expr(&mut self, expr: &super::syntax::Expr) {
        use super::syntax::Expr;
        match expr {
            Expr::Call(name, args) => {
                match name.as_str() {
                    "req.header" | "req.header_or" => {
                        if let Some(Expr::Str(k)) = args.first() {
                            Self::push_pair(&mut self.headers, k.to_ascii_lowercase(), None);
                        }
                    }
                    "req.arg" | "req.arg_or" => {
                        if let Some(Expr::Str(k)) = args.first() {
                            Self::push_pair(&mut self.queries, k.clone(), None);
                        }
                    }
                    "req.cookie" => {
                        if let Some(Expr::Str(k)) = args.first() {
                            Self::push_pair(&mut self.cookies, k.clone(), None);
                        }
                    }
                    "req.claim" => {
                        if let Some(Expr::Str(k)) = args.first() {
                            Self::push_pair(&mut self.claims, k.clone(), None);
                        }
                    }
                    "req.json_string" | "req.json_string_or" | "req.json_bool" | "req.json_int"
                    | "req.json_has" => {
                        if let Some(Expr::Str(ptr)) = args.first()
                            && ptr.starts_with('/')
                            && !self.json_ptrs.iter().any(|(f, p, _)| f == name && p == ptr)
                        {
                            self.json_ptrs.push((name.clone(), ptr.clone(), None));
                        }
                    }
                    "sec.has_tag" => {
                        self.uses_defense = true;
                        if let Some(Expr::Str(tag)) = args.first()
                            && !tag.is_empty()
                            && !self.defense_tags.contains(tag)
                        {
                            self.defense_tags.push(tag.clone());
                        }
                    }
                    "sec.waf_score" | "sec.is_trapped" => {
                        self.uses_defense = true;
                    }
                    "str.eq" | "str.starts_with" | "str.ends_with" | "str.contains"
                        if args.len() == 2 =>
                    {
                        if let (Some(origin), Expr::Str(lit)) =
                            (self.expr_origin(&args[0]), &args[1])
                        {
                            if origin.0 == "req.path" {
                                if lit.starts_with('/') {
                                    self.push_path(lit);
                                    self.push_path(&format!(
                                        "{}/sample",
                                        lit.trim_end_matches('/')
                                    ));
                                } else if name == "str.ends_with" {
                                    self.push_path(&format!(
                                        "/sample/{}",
                                        lit.trim_start_matches('/')
                                    ));
                                } else if name == "str.contains" {
                                    self.push_path(&format!("/{}/sample", lit.trim_matches('/')));
                                }
                            } else {
                                self.record_origin_cmp(&origin, Some(lit));
                            }
                        } else if let (Expr::Str(lit), Some(origin)) =
                            (&args[0], self.expr_origin(&args[1]))
                            && name == "str.eq"
                        {
                            self.record_origin_cmp(&origin, Some(lit));
                        }
                    }
                    _ => {}
                }
                for a in args {
                    self.visit_expr(a);
                }
            }
            Expr::Binary(op, lhs, rhs) => {
                if matches!(op.as_str(), "==" | "~=") {
                    if let (Some(origin), Expr::Str(lit)) = (self.expr_origin(lhs), rhs.as_ref()) {
                        self.record_origin_cmp(&origin, Some(lit));
                    } else if let (Expr::Str(lit), Some(origin)) =
                        (lhs.as_ref(), self.expr_origin(rhs))
                    {
                        self.record_origin_cmp(&origin, Some(lit));
                    }
                }
                self.visit_expr(lhs);
                self.visit_expr(rhs);
            }
            Expr::Unary(_, inner) => self.visit_expr(inner),
            _ => {}
        }
    }

    fn visit_stmts(&mut self, stmts: &[super::syntax::Stmt]) {
        use super::syntax::Stmt;
        for stmt in stmts {
            match stmt {
                Stmt::Local(name, expr) | Stmt::Assign(name, expr) => {
                    if let Some(origin) = self.expr_origin(expr) {
                        self.var_origin.insert(name.clone(), origin);
                    }
                    self.visit_expr(expr);
                }
                Stmt::Call(expr) => self.visit_expr(expr),
                Stmt::Return(Some(expr)) => self.visit_expr(expr),
                Stmt::Return(None) => {}
                Stmt::If(branches, else_body) => {
                    for (cond, body) in branches {
                        self.visit_expr(cond);
                        self.visit_stmts(body);
                    }
                    self.visit_stmts(else_body);
                }
                Stmt::While(cond, body) => {
                    self.visit_expr(cond);
                    self.visit_stmts(body);
                }
            }
        }
    }
}

fn derive_fuzz_host(contract: Option<&RouteContract>) -> String {
    if let Some(c) = contract {
        let ns = c.namespace.trim();
        let route = c
            .route
            .split('/')
            .next_back()
            .unwrap_or(c.route.as_str())
            .trim();
        if !route.is_empty() && !ns.is_empty() {
            return format!("{route}.{ns}.svc");
        }
        if !route.is_empty() {
            return format!("{route}.default.svc");
        }
    }
    "app.default.svc".into()
}

fn build_rgl_fuzz_hints(source: &str, contract: Option<&RouteContract>) -> FuzzCorpusHints {
    let mut paths = vec![
        "/".to_owned(),
        "/api/v1/items".to_owned(),
        "/api/v1/items/123".to_owned(),
        "/healthz".to_owned(),
        format!("/api/v1/items/{}", "a".repeat(1024)),
    ];
    let mut header_pairs = vec![
        ("x-request-id".to_owned(), "req-1".to_owned()),
        ("x-tenant-id".to_owned(), "tenant-1".to_owned()),
        ("x-canary".to_owned(), "1".to_owned()),
    ];
    let mut query_pairs = Vec::new();
    let mut cookie_pairs = Vec::new();
    let mut claim_pairs = Vec::new();
    let mut defense_tags = Vec::new();
    let mut uses_defense = false;
    let mut json_obj = serde_json::Map::new();
    let mut json_alt = serde_json::Map::new();

    if let Ok(funcs) = super::syntax::parse(source) {
        let mut ext = AstFuzzExtractor::default();
        for f in &funcs {
            ext.visit_stmts(&f.body);
        }
        for p in ext.paths {
            if !paths.contains(&p) {
                paths.push(p);
            }
        }
        for (h, cmp) in ext.headers {
            if !header_pairs.iter().any(|(k, _)| k == &h) {
                header_pairs.push((h, cmp.unwrap_or_else(|| "sample-val".into())));
            }
        }
        for (q, cmp) in ext.queries {
            query_pairs.push((q, cmp.unwrap_or_else(|| "sample".into())));
        }
        for (c, cmp) in ext.cookies {
            cookie_pairs.push((c, cmp.unwrap_or_else(|| "sample".into())));
        }
        for (cl, cmp) in ext.claims {
            claim_pairs.push((cl, cmp.unwrap_or_else(|| "sample".into())));
        }
        defense_tags = ext.defense_tags;
        uses_defense = ext.uses_defense;
        for (fn_name, ptr, cmp) in ext.json_ptrs {
            let mut root = Value::Object(json_obj.clone());
            let matched = if fn_name == "req.json_bool" {
                Value::Bool(true)
            } else if fn_name == "req.json_int" {
                Value::from(100)
            } else {
                Value::String(cmp.unwrap_or_else(|| "sample".into()))
            };
            insert_json_pointer(&mut root, &ptr, matched);
            if let Value::Object(m) = root {
                json_obj = m;
            }
            let mut alt = Value::Object(json_alt.clone());
            insert_json_pointer(&mut alt, &ptr, Value::String("other".into()));
            if let Value::Object(m) = alt {
                json_alt = m;
            }
        }
    }

    let mut bodies = vec![
        None,
        Some(crate::body::BodyView {
            bytes: bytes::Bytes::from_static(b""),
            complete: true,
        }),
        Some(crate::body::BodyView {
            bytes: bytes::Bytes::from_static(b"{}"),
            complete: true,
        }),
        Some(crate::body::BodyView {
            bytes: bytes::Bytes::from_static(br#"{"action":"read","limit":100}"#),
            complete: true,
        }),
        Some(crate::body::BodyView {
            bytes: bytes::Bytes::from_static(br#"{"action":"write","count":5}"#),
            complete: true,
        }),
        Some(crate::body::BodyView {
            bytes: bytes::Bytes::from_static(b"{not-valid-json"),
            complete: true,
        }),
        Some(crate::body::BodyView {
            bytes: bytes::Bytes::from_static(&[0xff, 0xfe, 0x00, 0x80, b'a']),
            complete: true,
        }),
    ];
    let mut matched_json_body_idx = None;
    if !json_obj.is_empty() {
        let matched_bytes = serde_json::to_vec(&Value::Object(json_obj)).unwrap_or_default();
        let truncated = matched_bytes[..matched_bytes.len().saturating_sub(2)].to_vec();
        matched_json_body_idx = Some(bodies.len());
        bodies.push(Some(crate::body::BodyView {
            bytes: bytes::Bytes::from(matched_bytes),
            complete: true,
        }));
        bodies.push(Some(crate::body::BodyView {
            bytes: bytes::Bytes::from(truncated),
            complete: false,
        }));
        bodies.push(Some(crate::body::BodyView {
            bytes: bytes::Bytes::from(
                serde_json::to_vec(&Value::Object(json_alt)).unwrap_or_default(),
            ),
            complete: true,
        }));
    }
    FuzzCorpusHints {
        host: derive_fuzz_host(contract),
        paths,
        header_pairs,
        query_pairs,
        cookie_pairs,
        claim_pairs,
        defense_tags,
        uses_defense,
        bodies,
        matched_json_body_idx,
    }
}

fn build_declarative_fuzz_hints(
    decl: &crate::model::DeclarativeExperiment,
    contract: Option<&RouteContract>,
) -> FuzzCorpusHints {
    let mut paths = vec![
        "/".to_owned(),
        "/api/v1/items".to_owned(),
        "/healthz".to_owned(),
    ];
    let mut header_pairs = vec![("x-tenant-id".to_owned(), "tenant-1".to_owned())];
    let mut bodies = vec![
        None,
        Some(crate::body::BodyView {
            bytes: bytes::Bytes::from_static(b"{}"),
            complete: true,
        }),
        Some(crate::body::BodyView {
            bytes: bytes::Bytes::from_static(br#"{"action":"read"}"#),
            complete: true,
        }),
        Some(crate::body::BodyView {
            bytes: bytes::Bytes::from_static(b"{invalid"),
            complete: true,
        }),
    ];
    for rule in &decl.rules {
        if let Some(p) = &rule.matcher.path_prefix
            && !paths.contains(p)
        {
            paths.push(p.clone());
            paths.push(format!("{}/sub", p.trim_end_matches('/')));
        }
        if let Some(ch) = &rule.cohort_header {
            let k = ch.to_ascii_lowercase();
            if !header_pairs.iter().any(|(hk, _)| hk == &k) {
                header_pairs.push((k, "cohort-1".into()));
            }
        }
        for (hk, hv) in &rule.matcher.headers {
            header_pairs.push((hk.to_ascii_lowercase(), hv.clone()));
        }
        if !rule.matcher.json_eq.is_empty() {
            let mut matched = Value::Object(serde_json::Map::new());
            let mut mismatched = Value::Object(serde_json::Map::new());
            for (ptr, val) in &rule.matcher.json_eq {
                insert_json_pointer(&mut matched, ptr, Value::String(val.clone()));
                insert_json_pointer(&mut mismatched, ptr, Value::String(format!("not-{val}")));
            }
            if let Ok(raw) = serde_json::to_vec(&matched) {
                let trunc = raw[..raw.len().saturating_sub(2)].to_vec();
                bodies.push(Some(crate::body::BodyView {
                    bytes: bytes::Bytes::from(raw),
                    complete: true,
                }));
                bodies.push(Some(crate::body::BodyView {
                    bytes: bytes::Bytes::from(trunc),
                    complete: false,
                }));
            }
            if let Ok(raw) = serde_json::to_vec(&mismatched) {
                bodies.push(Some(crate::body::BodyView {
                    bytes: bytes::Bytes::from(raw),
                    complete: true,
                }));
            }
        }
    }
    FuzzCorpusHints {
        host: derive_fuzz_host(contract),
        paths,
        header_pairs,
        bodies,
        ..Default::default()
    }
}

#[allow(clippy::too_many_arguments)]
fn run_fuzz_suite(
    script: &CompiledScript,
    source: &str,
    contract: Option<&RouteContract>,
    config: Option<Arc<PluginConfig>>,
    allowed_backends: Option<&BTreeSet<String>>,
    capabilities: Option<&ScriptCapabilities>,
    fuel_budget: u64,
    cases: usize,
) -> FuzzReport {
    let hints = build_rgl_fuzz_hints(source, contract);
    let long_q = format!("q={}", "x".repeat(512));
    let methods = ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS"];
    let mut queries = vec![
        String::new(),
        "limit=10&tenant=vip".to_owned(),
        "empty=&x=1+2&dup=a&dup=b".to_owned(),
        long_q,
    ];
    if !hints.query_pairs.is_empty() {
        let joined = hints
            .query_pairs
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("&");
        queries.push(joined);
    }
    let backend_names: Vec<String> = allowed_backends
        .map(|s| s.iter().cloned().collect())
        .unwrap_or_default();
    let (mut fuels, mut traps, mut cap_violations) = (Vec::with_capacity(cases), 0usize, 0usize);
    let (mut decision_counts, mut mirror_counts, mut failures) =
        (BTreeMap::new(), BTreeMap::new(), Vec::new());

    for i in 0..cases {
        let mut rng = fuzz_mix((i as u64).wrapping_add(1));
        let mut next = || {
            rng = fuzz_mix(rng);
            rng as usize
        };
        let mut headers = BTreeMap::new();
        if i < 2 {
            for (hk, hv) in &hints.header_pairs {
                headers.insert(hk.clone(), vec![hv.clone()]);
            }
            if !hints.cookie_pairs.is_empty() {
                let cstr = hints
                    .cookie_pairs
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join("; ");
                headers.insert("cookie".into(), vec![cstr]);
            }
        } else {
            for (hk, hv) in &hints.header_pairs {
                if !next().is_multiple_of(3) {
                    let val = if next().is_multiple_of(2) {
                        hv.clone()
                    } else {
                        format!("{hv}-{i}")
                    };
                    headers.insert(hk.clone(), vec![val]);
                }
            }
        }
        if i >= 2 && next().is_multiple_of(5) {
            let mut parts = vec![format!("sid=user-{i}"), "theme=dark".into()];
            for (ck, cv) in &hints.cookie_pairs {
                parts.push(format!("{ck}={cv}"));
            }
            headers.insert("cookie".into(), vec![parts.join("; ")]);
        }
        if i >= 2 && next().is_multiple_of(7) {
            headers.insert("authorization".into(), vec!["Bearer tok-123".into()]);
        }
        let backend_health = backend_names
            .iter()
            .enumerate()
            .map(|(bi, name)| {
                let ok = if i < 2 {
                    true
                } else {
                    match next() % 4 {
                        0 => true,
                        1 => bi % 2 == 0,
                        2 => false,
                        _ => bi == 0,
                    }
                };
                (name.clone(), ok)
            })
            .collect();
        let method = match i {
            0 => "GET",
            1 => "POST",
            _ => methods[next() % methods.len()],
        };
        let path = if i < 2 {
            hints
                .paths
                .last()
                .cloned()
                .unwrap_or_else(|| "/".to_owned())
        } else {
            hints.paths[next() % hints.paths.len()].clone()
        };
        let body = if i < 2
            && let Some(idx) = hints.matched_json_body_idx
        {
            hints.bodies[idx].clone()
        } else {
            hints.bodies[next() % hints.bodies.len()].clone()
        };
        let claims = if i < 2 && !hints.claim_pairs.is_empty() {
            let mut m = BTreeMap::new();
            for (k, v) in &hints.claim_pairs {
                m.insert(k.clone(), v.clone());
            }
            m.into()
        } else if next().is_multiple_of(6) {
            let mut m = BTreeMap::from([("sub".into(), format!("u-{i}"))]);
            for (k, v) in &hints.claim_pairs {
                m.insert(k.clone(), v.clone());
            }
            m.into()
        } else {
            Default::default()
        };
        let defense = if hints.uses_defense || next().is_multiple_of(8) {
            let score = match i % 4 {
                0 => 0,
                1 => 15,
                2 => 40,
                _ => 80,
            };
            let trapped = score >= 40;
            let mut tags = crate::defense::TagMask::default();
            if score > 0 {
                for t in &hints.defense_tags {
                    tags.insert(t);
                }
                if hints.defense_tags.is_empty() {
                    tags.insert("sqli");
                }
            }
            crate::defense::DefenseContext {
                score,
                trapped,
                tags,
                action: if trapped {
                    crate::defense::DefenseAction::Honeypot
                } else {
                    crate::defense::DefenseAction::Allow
                },
            }
        } else {
            Default::default()
        };
        let query = if i < 2 && !hints.query_pairs.is_empty() {
            queries.last().cloned().unwrap_or_default()
        } else {
            queries[next() % queries.len()].clone()
        };
        let req = Arc::new(RequestData {
            claims,
            method: method.to_owned(),
            path,
            query,
            host: hints.host.clone(),
            remote_addr: format!("10.0.{}.{}", (i / 255) % 255, (i % 254) + 1),
            scheme: if next().is_multiple_of(2) {
                "https"
            } else {
                "http"
            }
            .into(),
            now_ms: (crate::controls::now_unix_secs() as u64)
                .saturating_mul(1000)
                .saturating_add((i as u64) * 1000),
            headers: RequestHeaders::from_multi(headers),
            body,
            backend_health,
            defense,
        });
        let eval_res = if script.has_response_hook {
            script
                .request_with_config(req, config.clone())
                .map(|(exec, out)| (Some(exec), out))
        } else {
            script
                .eval_request_fast(req, config.clone())
                .map(|out| (None, out))
        };
        match eval_res {
            Ok((exec_opt, outcome)) => {
                fuels.push(outcome.fuel_used);
                if let Some(v) =
                    check_runtime_capabilities(&outcome, allowed_backends, capabilities)
                {
                    cap_violations += 1;
                    if failures.len() < 10 {
                        failures.push(format!("fuzz[{i}]: {v}"));
                    }
                }
                if let Some(mut exec) = exec_opt {
                    let resp_hdrs = if i % 2 == 0 {
                        BTreeMap::from([("content-type".into(), "application/json".into())])
                    } else {
                        BTreeMap::new()
                    };
                    let status = [200u16, 404, 500, 503][i % 4];
                    match exec.response(status, resp_hdrs) {
                        Ok(ro) => {
                            if let Some(caps) = capabilities {
                                for op in &ro.edits {
                                    if caps.is_header_protected(op.name()) {
                                        cap_violations += 1;
                                        if failures.len() < 10 {
                                            failures.push(format!(
                                                "fuzz[{i}]: on_response modified protected header {}",
                                                op.name()
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            traps += 1;
                            if failures.len() < 10 {
                                failures.push(format!("fuzz[{i}]: on_response trap: {e:#}"));
                            }
                        }
                    }
                }
                *decision_counts
                    .entry(decision_signature(&outcome))
                    .or_default() += 1;
                for m in &outcome.mirrors {
                    *mirror_counts.entry(m.clone()).or_default() += 1;
                }
            }
            Err(err) => {
                traps += 1;
                if failures.len() < 10 {
                    failures.push(format!("fuzz[{i}]: trap: {err:#}"));
                }
            }
        }
    }
    fuels.sort_unstable();
    let fuel_min = fuels.first().copied().unwrap_or(0);
    let fuel_max = fuels.last().copied().unwrap_or(0);
    let fuel_p99 = fuels
        .get(((fuels.len().saturating_sub(1)) * 99) / 100)
        .copied()
        .unwrap_or(0);
    FuzzReport {
        cases,
        traps,
        capability_violations: cap_violations,
        fuel_min,
        fuel_p99,
        fuel_max,
        fuel_budget,
        fuel_budget_pct: if fuel_budget == 0 {
            0.0
        } else {
            (fuel_max as f64 / fuel_budget as f64) * 100.0
        },
        decision_counts,
        mirror_counts,
        failures,
    }
}

fn run_declarative_fuzz_suite(
    decl: &crate::model::DeclarativeExperiment,
    contract: Option<&RouteContract>,
    allowed_backends: Option<&BTreeSet<String>>,
    capabilities: Option<&ScriptCapabilities>,
    fuel_budget: u64,
    cases: usize,
) -> FuzzReport {
    let hints = build_declarative_fuzz_hints(decl, contract);
    let mut methods: Vec<String> = vec![
        "GET".into(),
        "POST".into(),
        "PUT".into(),
        "DELETE".into(),
        "HEAD".into(),
        "OPTIONS".into(),
    ];
    for rule in &decl.rules {
        for m in &rule.matcher.methods {
            if !methods.iter().any(|x| x.eq_ignore_ascii_case(m)) {
                methods.push(m.to_ascii_uppercase());
            }
        }
    }
    let mut target_names: BTreeSet<String> = allowed_backends.cloned().unwrap_or_default();
    for rule in &decl.rules {
        for m in &rule.mirrors {
            target_names.insert(m.clone());
        }
        if let Some(p) = &rule.proxy {
            target_names.insert(p.clone());
        }
    }
    let backend_names: Vec<String> = target_names.into_iter().collect();
    let mut decision_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut mirror_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut cap_violations = 0usize;
    let mut failures = Vec::new();
    for i in 0..cases {
        let mut h = http::HeaderMap::new();
        let (method, path, body) = if let Some(rule) = decl.rules.get(i) {
            if let Some(ch) = &rule.cohort_header
                && let (Ok(name), Ok(val)) = (
                    http::header::HeaderName::from_bytes(ch.to_ascii_lowercase().as_bytes()),
                    http::header::HeaderValue::from_str("cohort-1"),
                )
            {
                h.insert(name, val);
            }
            for (hk, hv) in &rule.matcher.headers {
                if let (Ok(name), Ok(val)) = (
                    http::header::HeaderName::from_bytes(hk.to_ascii_lowercase().as_bytes()),
                    http::header::HeaderValue::from_str(hv),
                ) {
                    h.insert(name, val);
                }
            }
            let body = if rule.matcher.json_eq.is_empty() {
                None
            } else {
                let mut matched = Value::Object(serde_json::Map::new());
                for (ptr, val) in &rule.matcher.json_eq {
                    insert_json_pointer(&mut matched, ptr, Value::String(val.clone()));
                }
                serde_json::to_vec(&matched)
                    .ok()
                    .map(|raw| crate::body::BodyView {
                        bytes: bytes::Bytes::from(raw),
                        complete: true,
                    })
            };
            let method = rule
                .matcher
                .methods
                .first()
                .map(|m| m.to_ascii_uppercase())
                .unwrap_or_else(|| "POST".into());
            let path = rule
                .matcher
                .path_prefix
                .clone()
                .unwrap_or_else(|| "/".into());
            (method, path, body)
        } else {
            let mut rng = fuzz_mix((i as u64).wrapping_add(101));
            let mut next = || {
                rng = fuzz_mix(rng);
                rng as usize
            };
            for (hk, hv) in &hints.header_pairs {
                if !next().is_multiple_of(3)
                    && let (Ok(name), Ok(val)) = (
                        http::header::HeaderName::from_bytes(hk.as_bytes()),
                        http::header::HeaderValue::from_str(if next().is_multiple_of(2) {
                            hv.as_str()
                        } else {
                            "other"
                        }),
                    )
                {
                    h.insert(name, val);
                }
            }
            (
                methods[next() % methods.len()].clone(),
                hints.paths[next() % hints.paths.len()].clone(),
                hints.bodies[next() % hints.bodies.len()].clone(),
            )
        };
        let base_now_ms = (crate::controls::now_unix_secs() as u64).saturating_mul(1000);
        let queries = ["", "a=1&b=2", "canary=true", "page=1&limit=25"];
        let backend_health: BTreeMap<String, bool> = backend_names
            .iter()
            .enumerate()
            .map(|(bi, name)| {
                let ok = if i < decl.rules.len().max(2) {
                    true
                } else {
                    match (i + bi) % 4 {
                        0 => true,
                        1 => bi % 2 == 0,
                        2 => false,
                        _ => bi == 0,
                    }
                };
                (name.clone(), ok)
            })
            .collect();
        let req = RequestData {
            method,
            path,
            query: queries[i % queries.len()].to_owned(),
            host: hints.host.clone(),
            remote_addr: format!("10.0.{}.{}", (i / 255) % 255, (i % 254) + 1),
            scheme: if i % 2 == 0 { "https" } else { "http" }.into(),
            now_ms: base_now_ms.saturating_add((i as u64) * 1000),
            headers: RequestHeaders::from_gateway(&h),
            body,
            backend_health,
            ..Default::default()
        };
        let mut roll_state = (i as u32).wrapping_mul(2654435761);
        let outcome = decl.evaluate(
            &req,
            |b| req.backend_health.get(b).copied().unwrap_or(true),
            || {
                roll_state = roll_state.wrapping_add(1013904223);
                roll_state % 10_000
            },
        );
        if let Some(violation) =
            check_runtime_capabilities(&outcome, allowed_backends, capabilities)
        {
            cap_violations += 1;
            if failures.len() < 10 {
                failures.push(format!("fuzz[{i}]: {violation}"));
            }
        }
        *decision_counts
            .entry(decision_signature(&outcome))
            .or_default() += 1;
        for m in &outcome.mirrors {
            *mirror_counts.entry(m.clone()).or_default() += 1;
        }
    }
    FuzzReport {
        cases,
        traps: 0,
        capability_violations: cap_violations,
        fuel_min: 0,
        fuel_p99: 0,
        fuel_max: 0,
        fuel_budget,
        fuel_budget_pct: 0.0,
        decision_counts,
        mirror_counts,
        failures,
    }
}

fn diff_corpus(
    corpus: &[TestRequest],
    allowed_backends: Option<&BTreeSet<String>>,
    mut eval_pair: impl FnMut(usize, &RequestData) -> (String, String, bool),
) -> CorpusDiffReport {
    let (mut unchanged, mut changed, mut errors) = (0, 0, 0);
    let (mut transitions, mut before_decisions, mut after_decisions) =
        (BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
    for (idx, req_spec) in corpus.iter().enumerate() {
        let req = tools::test_request_to_data(req_spec, allowed_backends);
        let (b_label, a_label, after_err) = eval_pair(idx, &req);
        if after_err {
            errors += 1;
        }
        *before_decisions.entry(b_label.clone()).or_default() += 1;
        *after_decisions.entry(a_label.clone()).or_default() += 1;
        if b_label == a_label {
            unchanged += 1;
        } else {
            changed += 1;
            *transitions
                .entry(format!("{b_label} -> {a_label}"))
                .or_default() += 1;
        }
    }
    CorpusDiffReport {
        total: corpus.len(),
        unchanged,
        changed,
        errors,
        transitions,
        before_decisions,
        after_decisions,
    }
}

fn run_declarative_corpus_diff(
    before: Option<&crate::model::DeclarativeExperiment>,
    after: &crate::model::DeclarativeExperiment,
    corpus: &[TestRequest],
    allowed_backends: Option<&BTreeSet<String>>,
) -> CorpusDiffReport {
    diff_corpus(corpus, allowed_backends, |idx, req| {
        let det_roll = ((idx as u32).wrapping_mul(1103515245).wrapping_add(12345)) % 10_000;
        let is_healthy = |b: &str| req.backend_health.get(b).copied().unwrap_or(true);
        let b_label = before.map_or_else(
            || "pass".to_owned(),
            |d| decision_signature(&d.evaluate(req, is_healthy, || det_roll)),
        );
        let a_label = decision_signature(&after.evaluate(req, is_healthy, || det_roll));
        (b_label, a_label, false)
    })
}

fn eval_for_diff(
    fast: Option<&FastRequestPlan>,
    compiled: Option<&CompiledScript>,
    req: &Arc<RequestData>,
    cfg: &Option<Arc<PluginConfig>>,
) -> Result<super::RequestOutcome> {
    if let Some(plan) = fast {
        return plan.eval_request_with_config(req, cfg.as_deref(), None);
    }
    compiled
        .context("missing compiled script for diff")?
        .eval_request_fast(req.clone(), cfg.clone())
}

fn run_corpus_diff(
    before: (Option<&FastRequestPlan>, Option<&CompiledScript>),
    before_cfg: Option<Arc<PluginConfig>>,
    after: (Option<&FastRequestPlan>, Option<&CompiledScript>),
    after_cfg: Option<Arc<PluginConfig>>,
    corpus: &[TestRequest],
    allowed_backends: Option<&BTreeSet<String>>,
) -> CorpusDiffReport {
    diff_corpus(corpus, allowed_backends, |_, req| {
        let req = Arc::new(req.clone());
        let b_label = match eval_for_diff(before.0, before.1, &req, &before_cfg) {
            Ok(out) => decision_signature(&out),
            Err(e) => format!("error({e})"),
        };
        let (a_label, err) = match eval_for_diff(after.0, after.1, &req, &after_cfg) {
            Ok(out) => (decision_signature(&out), false),
            Err(e) => (format!("error({e})"), true),
        };
        (b_label, a_label, err)
    })
}

fn run_gateway_preflight(
    admin_url: &str,
    token_file: Option<&Path>,
    ca_file: Option<&Path>,
    manifest_yaml: &str,
) -> Result<Value> {
    let docs: Vec<Value> = parse_k8s_yaml_docs(manifest_yaml)?
        .into_iter()
        .filter(|doc| {
            matches!(
                doc["kind"].as_str().unwrap_or(""),
                "Gateway" | "HTTPRoute" | "GRPCRoute" | "RoutePolicy" | "ConfigMap"
            )
        })
        .collect();
    let timeout_secs =
        crate::runtime::env_parse_clamped("RGNIX_ADMIN_CLIENT_TIMEOUT_SECS", 15u64, 1, 300);
    crate::defense::cli::with_admin_http(
        admin_url,
        token_file,
        ca_file,
        std::time::Duration::from_secs(timeout_secs),
        move |client, base, token| {
            let mut results = Vec::new();
            let mut all_valid = true;
            for doc in docs {
                let kind = doc["kind"].as_str().unwrap_or("").to_owned();
                let (status, body) = crate::defense::cli::send_admin_json(
                    client,
                    crate::http_client::Method::POST,
                    &format!("{base}/v1/validate-gateway"),
                    token,
                    Some(serde_json::to_vec(&doc)?),
                    agent_max_admin_response_bytes(),
                )?;
                let valid = status.is_success() && body["valid"] == true;
                all_valid &= valid;
                results.push(json!({"kind": kind, "name": doc["metadata"]["name"], "status": status.as_u16(), "valid": valid, "response": body}));
            }
            Ok(json!({ "valid": all_valid, "results": results }))
        },
    )
}

// ---------------------------------------------------------------------------
// 3. Minimal Zero-Dependency MCP Server (`rgnix mcp`)
// ---------------------------------------------------------------------------

/// Server-pinned policy for MCP tool calls.
///
/// Untrusted MCP JSON-RPC arguments must never choose arbitrary outbound Admin
/// origins, arbitrary credential/CA files, or arbitrary local filesystem reads.
#[derive(Clone, Debug, Default)]
pub struct McpPolicy {
    pub guard: crate::defense::cli::WriteGuard,
    /// Server-pinned rgnix Admin API origin (e.g. `https://127.0.0.1:9090`).
    /// Loaded from `RGNIX_MCP_ADMIN_URL` when running `rgnix mcp`.
    pub admin_url: Option<String>,
    /// Server-pinned Admin API bearer token file path (`RGNIX_MCP_ADMIN_TOKEN_FILE`).
    pub admin_token_file: Option<PathBuf>,
    /// Server-pinned Admin API HTTPS CA bundle path (`RGNIX_MCP_ADMIN_CA_FILE`).
    pub admin_ca_file: Option<PathBuf>,
    /// Optional server-pinned root directory for local file reads (`RGNIX_MCP_READ_ROOT`).
    /// When `None`, arbitrary local file-path arguments are rejected (defense tools still allow
    /// exact matches to `guard.allowed_files`; inline YAML/JSON/RGL payloads always work).
    pub read_root: Option<PathBuf>,
    /// Optional GatewayClass `spec.controllerName` override (`RGNIX_CONTROLLER_NAME`).
    pub controller_name: Option<String>,
}

fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn same_pinned_path(requested: &Path, pinned: &Path) -> bool {
    requested
        .canonicalize()
        .ok()
        .zip(pinned.canonicalize().ok())
        .map_or(requested == pinned, |(a, b)| a == b)
}

impl McpPolicy {
    pub fn from_guard(guard: crate::defense::cli::WriteGuard) -> Self {
        Self {
            guard,
            admin_url: None,
            admin_token_file: None,
            admin_ca_file: None,
            read_root: None,
            controller_name: None,
        }
    }

    pub fn from_guard_and_env(guard: crate::defense::cli::WriteGuard) -> Self {
        Self {
            guard,
            admin_url: env_non_empty("RGNIX_MCP_ADMIN_URL"),
            admin_token_file: env_non_empty("RGNIX_MCP_ADMIN_TOKEN_FILE").map(PathBuf::from),
            admin_ca_file: env_non_empty("RGNIX_MCP_ADMIN_CA_FILE").map(PathBuf::from),
            read_root: env_non_empty("RGNIX_MCP_READ_ROOT").map(PathBuf::from),
            controller_name: env_non_empty("RGNIX_CONTROLLER_NAME"),
        }
    }

    pub fn effective_controller_name(&self) -> &str {
        self.controller_name
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(crate::gateway::CONTROLLER)
    }

    fn resolve_admin_target(
        &self,
        req_url: Option<&str>,
        req_token_file: Option<&str>,
        req_ca_file: Option<&str>,
    ) -> Result<(String, Option<PathBuf>, Option<PathBuf>)> {
        let pinned_raw = self.admin_url.as_deref().context(
            "MCP_ADMIN_FORBIDDEN: admin_url is not configured on MCP server (set RGNIX_MCP_ADMIN_URL)",
        )?;
        let pinned_base = crate::defense::cli::validate_admin_origin(pinned_raw)?;
        let pinned_parsed = url::Url::parse(&pinned_base)?;
        if let Some(u) = req_url {
            let req_base = crate::defense::cli::validate_admin_origin(u)
                .map_err(|_| anyhow::anyhow!("MCP_ADMIN_FORBIDDEN: invalid admin_url override"))?;
            let req_parsed = url::Url::parse(&req_base)?;
            ensure!(
                req_parsed.origin() == pinned_parsed.origin(),
                "MCP_ADMIN_FORBIDDEN: admin_url is pinned by server policy"
            );
        }
        if let Some(req_tok) = req_token_file {
            let pinned_tok = self.admin_token_file.as_deref().context(
                "MCP_ADMIN_FORBIDDEN: token_file is not configured on MCP server (set RGNIX_MCP_ADMIN_TOKEN_FILE)",
            )?;
            ensure!(
                same_pinned_path(Path::new(req_tok), pinned_tok),
                "MCP_ADMIN_FORBIDDEN: token_file is pinned by server policy"
            );
        }
        if let Some(req_ca) = req_ca_file {
            let pinned_ca = self.admin_ca_file.as_deref().context(
                "MCP_ADMIN_FORBIDDEN: ca_file is not configured on MCP server (set RGNIX_MCP_ADMIN_CA_FILE)",
            )?;
            ensure!(
                same_pinned_path(Path::new(req_ca), pinned_ca),
                "MCP_ADMIN_FORBIDDEN: ca_file is pinned by server policy"
            );
        }
        Ok((
            pinned_base,
            self.admin_token_file.clone(),
            self.admin_ca_file.clone(),
        ))
    }

    fn resolve_read_path(&self, raw: &Path, allow_defense_files: bool) -> Result<PathBuf> {
        ensure!(
            !raw.as_os_str().is_empty(),
            "MCP_PATH_FORBIDDEN: path cannot be empty"
        );
        ensure!(
            !raw.components()
                .any(|c| matches!(c, std::path::Component::ParentDir)),
            "MCP_PATH_FORBIDDEN: parent directory traversal is not allowed ({})",
            raw.display()
        );
        if let Ok(meta) = std::fs::symlink_metadata(raw) {
            ensure!(
                !meta.file_type().is_symlink(),
                "MCP_PATH_FORBIDDEN: symlinks are not allowed ({})",
                raw.display()
            );
        }
        if allow_defense_files
            && !self.guard.allowed_files.is_empty()
            && let Ok(canon_raw) = raw.canonicalize()
        {
            let matched = self.guard.allowed_files.iter().any(|allowed| {
                allowed
                    .canonicalize()
                    .ok()
                    .is_some_and(|canon_allowed| canon_allowed == canon_raw)
            });
            if matched {
                let meta = std::fs::metadata(&canon_raw)
                    .with_context(|| format!("stat {}", canon_raw.display()))?;
                ensure!(
                    meta.file_type().is_file(),
                    "MCP_PATH_FORBIDDEN: target must be a regular file ({})",
                    raw.display()
                );
                return Ok(canon_raw);
            }
        }
        let root = self.read_root.as_deref().context(
            "MCP_PATH_FORBIDDEN: local file reads require server-configured read_root (set RGNIX_MCP_READ_ROOT) or inline payload",
        )?;
        let canon_root = root
            .canonicalize()
            .with_context(|| format!("canonicalize MCP read_root {}", root.display()))?;
        ensure!(
            canon_root.is_dir(),
            "MCP_PATH_FORBIDDEN: configured read_root is not a directory"
        );
        let candidate = if raw.is_relative() {
            canon_root.join(raw)
        } else {
            // Lexically reject absolute paths outside configured read_root before issuing any
            // symlink_metadata/canonicalize syscalls to prevent a host path existence oracle.
            ensure!(
                raw.starts_with(&canon_root) || raw.starts_with(root),
                "MCP_PATH_FORBIDDEN: path is outside configured read_root"
            );
            raw.to_path_buf()
        };
        if let Ok(meta) = std::fs::symlink_metadata(&candidate) {
            ensure!(
                !meta.file_type().is_symlink(),
                "MCP_PATH_FORBIDDEN: path is outside configured read_root"
            );
        }
        for base in [canon_root.as_path(), root] {
            if let Ok(rel) = candidate.strip_prefix(base) {
                let mut cur = base.to_path_buf();
                for comp in rel.components() {
                    if let std::path::Component::Normal(seg) = comp {
                        cur.push(seg);
                        if let Ok(meta) = std::fs::symlink_metadata(&cur) {
                            ensure!(
                                !meta.file_type().is_symlink(),
                                "MCP_PATH_FORBIDDEN: path is outside configured read_root"
                            );
                        }
                    }
                }
                break;
            }
        }
        let canon_target = candidate
            .canonicalize()
            .ok()
            .filter(|t| t.starts_with(&canon_root))
            .ok_or_else(|| {
                anyhow::anyhow!("MCP_PATH_FORBIDDEN: path is outside configured read_root")
            })?;
        let meta = std::fs::metadata(&canon_target)
            .with_context(|| format!("stat {}", canon_target.display()))?;
        ensure!(
            meta.file_type().is_file(),
            "MCP_PATH_FORBIDDEN: target must be a regular file ({})",
            raw.display()
        );
        Ok(canon_target)
    }
}

pub fn run_mcp() -> Result<()> {
    run_mcp_with_guard(&crate::defense::cli::WriteGuard::default())
}

pub fn run_mcp_with_guard(guard: &crate::defense::cli::WriteGuard) -> Result<()> {
    let policy = McpPolicy::from_guard_and_env(guard.clone());
    run_mcp_with_policy(&policy)
}

pub fn run_mcp_with_policy(policy: &McpPolicy) -> Result<()> {
    let (stdin, stdout) = (std::io::stdin(), std::io::stdout());
    let (mut reader, mut writer) = (BufReader::new(stdin.lock()), stdout.lock());
    run_mcp_io_with_policy(&mut reader, &mut writer, policy)
}

const MAX_MCP_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
const MAX_MCP_HEADER_LINES: usize = 16;

fn mcp_max_message_bytes() -> usize {
    static MAX: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *MAX.get_or_init(|| {
        crate::runtime::env_parse_clamped(
            "RGNIX_MCP_MAX_MESSAGE_BYTES",
            MAX_MCP_MESSAGE_BYTES,
            64 * 1024,
            64 * 1024 * 1024,
        )
    })
}

fn mcp_max_fuzz_cases() -> usize {
    static MAX: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *MAX.get_or_init(|| {
        crate::runtime::env_parse_clamped("RGNIX_MCP_MAX_FUZZ_CASES", 1000usize, 1, 100_000)
    })
}

enum McpReadError {
    Io(std::io::Error),
    Parse(anyhow::Error),
}

pub fn run_mcp_io(reader: &mut impl BufRead, writer: &mut impl Write) -> Result<()> {
    run_mcp_io_with_guard(reader, writer, &crate::defense::cli::WriteGuard::default())
}

pub fn run_mcp_io_with_guard(
    reader: &mut impl BufRead,
    writer: &mut impl Write,
    guard: &crate::defense::cli::WriteGuard,
) -> Result<()> {
    let policy = McpPolicy::from_guard(guard.clone());
    run_mcp_io_with_policy(reader, writer, &policy)
}

pub fn run_mcp_io_with_policy(
    reader: &mut impl BufRead,
    writer: &mut impl Write,
    policy: &McpPolicy,
) -> Result<()> {
    run_mcp_io_with_hook(reader, writer, policy, None)
}

pub fn run_mcp_io_with_hook(
    reader: &mut impl BufRead,
    writer: &mut impl Write,
    policy: &McpPolicy,
    hook: Option<&dyn McpGovernanceHook>,
) -> Result<()> {
    loop {
        match read_mcp_message(reader) {
            Ok(Some(msg)) => {
                if let Some(reply) = handle_mcp_message_with_hook(&msg, policy, hook) {
                    writer.write_all(serde_json::to_string(&reply)?.as_bytes())?;
                    writer.write_all(b"\n")?;
                    writer.flush()?;
                }
            }
            Ok(None) => return Ok(()),
            Err(McpReadError::Parse(err)) => {
                let err_reply = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Parse error: {err:#}") }
                });
                writer.write_all(serde_json::to_string(&err_reply)?.as_bytes())?;
                writer.write_all(b"\n")?;
                writer.flush()?;
            }
            Err(McpReadError::Io(err)) => {
                if err.kind() == std::io::ErrorKind::UnexpectedEof {
                    let err_reply = json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": { "code": -32700, "message": format!("Parse error: truncated MCP message: {err}") }
                    });
                    let _ = writer.write_all(serde_json::to_string(&err_reply)?.as_bytes());
                    let _ = writer.write_all(b"\n");
                    let _ = writer.flush();
                    return Ok(());
                }
                return Err(err.into());
            }
        }
    }
}

fn read_bounded_line(
    reader: &mut impl BufRead,
    max_bytes: usize,
) -> std::result::Result<Option<String>, McpReadError> {
    use std::io::Read;
    let mut raw = Vec::new();
    let n = reader
        .by_ref()
        .take((max_bytes + 1) as u64)
        .read_until(b'\n', &mut raw)
        .map_err(McpReadError::Io)?;
    if n == 0 {
        return Ok(None);
    }
    if raw.len() > max_bytes {
        // Drain remaining bytes of the oversized line without buffering them into RAM.
        loop {
            let chunk = reader.fill_buf().map_err(McpReadError::Io)?;
            if chunk.is_empty() {
                break;
            }
            if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
                reader.consume(pos + 1);
                break;
            }
            let len = chunk.len();
            reader.consume(len);
        }
        return Err(McpReadError::Parse(anyhow::anyhow!(
            "MCP message line exceeds {max_bytes} bytes"
        )));
    }
    String::from_utf8(raw)
        .map(Some)
        .map_err(|e| McpReadError::Parse(anyhow::anyhow!("invalid UTF-8 in MCP message: {e}")))
}

fn read_mcp_message(reader: &mut impl BufRead) -> std::result::Result<Option<Value>, McpReadError> {
    let max_msg_bytes = mcp_max_message_bytes();
    let mut content_length: Option<usize> = None;
    let mut header_lines = 0usize;
    loop {
        let Some(line) = read_bounded_line(reader, max_msg_bytes)? else {
            if content_length.is_some() {
                return Err(McpReadError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "EOF before Content-Length body",
                )));
            }
            return Ok(None);
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if let Some(length) = content_length {
                let mut buf = vec![0u8; length];
                reader.read_exact(&mut buf).map_err(McpReadError::Io)?;
                return serde_json::from_slice(&buf)
                    .map(Some)
                    .map_err(|e| McpReadError::Parse(e.into()));
            }
            continue;
        }
        if let Some((hdr, val)) = trimmed.split_once(':')
            && !trimmed.starts_with('{')
            && !trimmed.starts_with('[')
        {
            header_lines += 1;
            if header_lines > MAX_MCP_HEADER_LINES {
                return Err(McpReadError::Parse(anyhow::anyhow!(
                    "MCP frame exceeds {MAX_MCP_HEADER_LINES} header lines"
                )));
            }
            if hdr.trim().eq_ignore_ascii_case("content-length") {
                let length: usize = val.trim().parse().map_err(|e| {
                    McpReadError::Parse(anyhow::anyhow!("invalid Content-Length: {e}"))
                })?;
                if length > max_msg_bytes {
                    return Err(McpReadError::Parse(anyhow::anyhow!(
                        "MCP message exceeds {max_msg_bytes} bytes"
                    )));
                }
                if let Some(prev) = content_length
                    && prev != length
                {
                    return Err(McpReadError::Parse(anyhow::anyhow!(
                        "conflicting Content-Length headers ({prev} vs {length})"
                    )));
                }
                content_length = Some(length);
                continue;
            }
            if hdr.trim().eq_ignore_ascii_case("content-type") {
                continue;
            }
        }
        return serde_json::from_str(trimmed)
            .map(Some)
            .map_err(|e| McpReadError::Parse(e.into()));
    }
}

/// Declarative MCP tool descriptor returned by `tools/list`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct McpToolSpec {
    pub name: String,
    pub description: String,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
}

/// Per-call context passed across [`McpGovernanceHook`] lifecycle methods so governance
/// hooks can correlate pre-call decisions, extra tool execution, and completion receipts
/// without mutating tool arguments.
#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct McpCallContext<'a> {
    pub request_id: &'a Value,
    pub tool: &'a str,
    pub policy: &'a McpPolicy,
    pub is_builtin: bool,
    pub extensions: BTreeMap<String, Value>,
}

impl<'a> McpCallContext<'a> {
    pub fn new(
        request_id: &'a Value,
        tool: &'a str,
        policy: &'a McpPolicy,
        is_builtin: bool,
    ) -> Self {
        Self {
            request_id,
            tool,
            policy,
            is_builtin,
            extensions: BTreeMap::new(),
        }
    }
}

/// Outcome observed by [`McpGovernanceHook::on_complete`] for every `tools/call` invocation,
/// including short-circuited and rejected calls.
#[derive(Debug)]
pub enum McpCallOutcome<'a> {
    Executed(&'a Result<(Value, bool)>),
    ShortCircuited { payload: &'a Value, ok: bool },
    BeforeError(&'a anyhow::Error),
}

/// Decision returned by [`McpGovernanceHook::before_call`] / [`McpGovernanceHook::before_call_with_ctx`].
#[derive(Clone, Debug)]
pub enum McpBeforeDecision {
    /// Proceed to tool execution using the supplied (possibly normalized) arguments.
    Proceed(Value),
    /// Short-circuit tool execution and return a structured JSON payload (e.g., approval ticket
    /// or policy denial) without invoking the underlying tool handler.
    ShortCircuit { payload: Value, ok: bool },
}

/// Pluggable governance and tool-extension hook for the MCP JSON-RPC dispatcher.
pub trait McpGovernanceHook: Send + Sync {
    fn server_name(&self) -> &str {
        "rgnix-mcp"
    }

    fn server_version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }

    fn protocol_version(&self) -> &str {
        "2024-11-05"
    }

    fn capabilities(&self) -> Value {
        json!({ "tools": {} })
    }

    /// Controls whether `extra_tools` / `call_extra_tool` may override built-in `rgnix_*` tools.
    /// Defaults to `false` to prevent accidental shadowing of built-in safety tools.
    fn allow_builtin_override(&self) -> bool {
        false
    }

    fn extra_tools(&self) -> Vec<McpToolSpec> {
        Vec::new()
    }

    fn filter_tools(&self, tools: Vec<McpToolSpec>) -> Vec<McpToolSpec> {
        tools
    }

    fn before_call(&self, _tool: &str, args: &Value) -> Result<McpBeforeDecision> {
        Ok(McpBeforeDecision::Proceed(args.clone()))
    }

    fn before_call_with_ctx(
        &self,
        ctx: &mut McpCallContext<'_>,
        args: &Value,
    ) -> Result<McpBeforeDecision> {
        self.before_call(ctx.tool, args)
    }

    fn call_extra_tool(
        &self,
        _tool: &str,
        _args: &Value,
        _policy: &McpPolicy,
    ) -> Result<Option<(Value, bool)>> {
        Ok(None)
    }

    fn call_extra_tool_with_ctx(
        &self,
        ctx: &McpCallContext<'_>,
        args: &Value,
    ) -> Result<Option<(Value, bool)>> {
        self.call_extra_tool(ctx.tool, args, ctx.policy)
    }

    fn after_call(
        &self,
        _tool: &str,
        _args: &Value,
        _result: &Result<(Value, bool)>,
    ) -> Result<Option<Value>> {
        Ok(None)
    }

    /// Unified completion hook invoked for executed, short-circuited, and pre-call-rejected calls.
    /// Defaults to delegating [`McpCallOutcome::Executed`] to [`McpGovernanceHook::after_call`].
    fn on_complete(
        &self,
        ctx: &McpCallContext<'_>,
        args: &Value,
        outcome: McpCallOutcome<'_>,
    ) -> Result<Option<Value>> {
        match outcome {
            McpCallOutcome::Executed(res) => self.after_call(ctx.tool, args, res),
            McpCallOutcome::ShortCircuited { .. } | McpCallOutcome::BeforeError(_) => Ok(None),
        }
    }
}

/// Returns the built-in open-source MCP tool descriptors for the supplied `WriteGuard`.
pub fn builtin_mcp_tools(guard: &crate::defense::cli::WriteGuard) -> Vec<McpToolSpec> {
    let tool = |name: &str, desc: &str, req: &[&str], strs: &[&str], extra: &[(&str, Value)]| {
        let mut props = serde_json::Map::new();
        for &k in strs {
            props.insert(k.into(), json!({"type": "string"}));
        }
        for (k, v) in extra {
            props.insert((*k).into(), v.clone());
        }
        let mut schema = json!({"type": "object", "properties": props});
        if !req.is_empty() {
            schema["required"] = json!(req);
        }
        McpToolSpec {
            name: name.into(),
            description: desc.into(),
            input_schema: schema,
        }
    };
    let ty = |t: &str| json!({"type": t});
    let def = |t: &str, v: Value| json!({"type": t, "default": v});
    let mut tools = vec![
        tool(
            "rgnix_inspect_route",
            "Inspect a K8s Gateway route contract (backends, Service labels, RGL API, capabilities, TTL, live status). Supports K8s API (k8s_namespace), local manifest, or admin_url.",
            &[],
            &[
                "route",
                "k8s_namespace",
                "manifest_path",
                "manifest_yaml",
                "admin_url",
                "token_file",
                "ca_file",
            ],
            &[],
        ),
        tool(
            "rgnix_verify_rgl",
            "Verify Agent RGL script or scriptless declarative params.json rules: strict null-safety, capabilities (incl. allowProxy), TTL/warmup, unit tests, fuzz + fuel, corpus diff & preflight.",
            &[],
            &[
                "source",
                "source_path",
                "before_source",
                "validate_admin_url",
                "validate_token_file",
                "validate_ca_file",
                "validate_manifest_yaml",
            ],
            &[
                ("params", ty("object")),
                ("contract", ty("object")),
                ("strict", def("boolean", json!(true))),
                (
                    "fuzz_cases",
                    json!({"type": "integer", "default": 100, "minimum": 0, "maximum": mcp_max_fuzz_cases()}),
                ),
                ("max_fuel_pct", def("number", json!(50.0))),
                ("tests", ty("object")),
                ("before_params", ty("object")),
                ("corpus", ty("array")),
            ],
        ),
        tool(
            "rgnix_wait_ready",
            "Wait for Gateway replicas to converge on expected_sha256 via K8s RoutePolicy.status (preferred single-channel) or legacy admin_url.",
            &["expected_sha256"],
            &[
                "k8s_namespace",
                "route_policy",
                "admin_url",
                "token_file",
                "expected_sha256",
                "ca_file",
            ],
            &[
                ("replicas", def("integer", json!(1))),
                ("timeout_seconds", def("integer", json!(60))),
            ],
        ),
        tool(
            "rgnix_defense_inspect",
            "Inspect a K8s SecurityPolicy (rgnix.io/v1beta1) or Standalone defense policy file, merged effective policy, sha256 digest, taint scope, and convergence status.",
            &[],
            &[
                "k8s_namespace",
                "policy",
                "file_path",
                "gateway_baseline_path",
            ],
            &[],
        ),
        tool(
            "rgnix_defense_verify",
            "Verify candidate WAF + honeypot SecurityPolicy: schema, linear-time regexes, locked Gateway non-downgrade check, benign zero-FP, attack corpus, and optional observe-vs-enforce cutoff checks.",
            &[],
            &["policy_yaml", "file_path", "gateway_policy_yaml"],
            &[
                ("policy_json", ty("object")),
                ("gateway_policy_json", ty("object")),
                ("corpus", ty("array")),
                ("attacks", ty("array")),
                ("verify_cutoff", def("boolean", json!(false))),
            ],
        ),
        tool(
            "rgnix_defense_wait",
            "Wait for Gateway replicas to converge on a SecurityPolicy expected_sha256 via K8s SecurityPolicy.status.",
            &["k8s_namespace", "policy", "expected_sha256"],
            &["k8s_namespace", "policy", "expected_sha256"],
            &[
                ("replicas", def("integer", json!(1))),
                ("timeout_seconds", def("integer", json!(60))),
            ],
        ),
        tool(
            "rgnix_defense_taint_list",
            "Inspect live top tainted/trapped/banned sources and gossip peer status via the server-pinned rgnix Admin API.",
            &[],
            &["admin_url", "token_file", "ca_file"],
            &[("limit", def("integer", json!(100)))],
        ),
        tool(
            "rgnix_defense_events",
            "Query recent redacted WAF/honeypot forensic hit events from the live in-memory ring buffer via the server-pinned rgnix Admin API.",
            &[],
            &[
                "admin_url",
                "token_file",
                "ca_file",
                "route",
                "action",
                "ip",
            ],
            &[("limit", def("integer", json!(50)))],
        ),
        tool(
            "rgnix_defense_scaffold",
            "Generate a collision-free AI deception SecurityPolicy (persona decoys, ai-mcp, labyrinth, shadowWrites, breadcrumbs) from K8s HTTPRoute/GRPCRoute manifests or OpenAPI specs.",
            &[],
            &[
                "manifest_yaml",
                "manifest_path",
                "openapi_yaml",
                "openapi_path",
                "target_kind",
                "target_name",
                "namespace",
                "policy_name",
            ],
            &[],
        ),
        tool(
            "rgnix_defense_audit_coverage",
            "Audit a SecurityPolicy for AI-agent loop coverage (read/reason/remember/act/report/stealth), obvious tell-words in decoy bodies, and route path collisions.",
            &[],
            &[
                "policy_yaml",
                "file_path",
                "manifest_yaml",
                "manifest_path",
                "openapi_yaml",
                "openapi_path",
            ],
            &[
                ("policy_json", ty("object")),
                ("min_percent", def("integer", json!(0))),
            ],
        ),
        tool(
            "rgnix_defense_export_intel",
            "Export confirmed high-confidence trapped/banned attacker indicators from the server-pinned rgnix Admin API in json, txt, stix, cloudflare, aws-waf, crowdsec, or xdp-cidr format.",
            &[],
            &["admin_url", "token_file", "ca_file", "format", "min_level"],
            &[
                ("min_score", def("integer", json!(10))),
                ("limit", def("integer", json!(200))),
            ],
        ),
    ];
    if guard.enabled {
        tools.extend([
            tool("rgnix_defense_apply", "Write a full validated WAF + honeypot SecurityPolicy to K8s (SSA) or allowlisted Standalone file with CAS, dry-run, downgrade guard, and audit reason.", &["reason"], &["k8s_namespace", "policy", "target_file", "manifest_yaml", "expected_sha256", "reason"], &[("spec", ty("object")), ("dry_run", def("boolean", json!(false))), ("allow_downgrade", def("boolean", json!(false)))]),
            tool("rgnix_defense_patch", "Atomically patch a SecurityPolicy or Standalone defense policy using typed incremental ops.", &["ops", "reason"], &["k8s_namespace", "policy", "target_file", "expected_sha256", "reason"], &[("ops", ty("array")), ("dry_run", def("boolean", json!(false))), ("allow_downgrade", def("boolean", json!(false)))]),
            tool("rgnix_defense_rollback", "Roll back a SecurityPolicy or Standalone defense policy to its previous revision (or emergency observe mode).", &["reason"], &["k8s_namespace", "policy", "target_file", "history_dir", "to_sha256", "reason"], &[("emergency_observe", def("boolean", json!(false)))]),
            tool("rgnix_defense_taint_clear", "Emergency untaint/unban a false-positive source IP, single composite/cookie actor (via disc), or all entries via the server-pinned rgnix Admin API, propagating gossip clear and XDP unban.", &["reason"], &["admin_url", "token_file", "ca_file", "ip", "disc", "reason"], &[("route_hash", ty("integer")), ("all", def("boolean", json!(false)))]),
        ]);
    }
    tools
}

pub fn handle_mcp_message(msg: &Value) -> Option<Value> {
    handle_mcp_message_with_guard(msg, &crate::defense::cli::WriteGuard::default())
}

pub fn handle_mcp_message_with_guard(
    msg: &Value,
    guard: &crate::defense::cli::WriteGuard,
) -> Option<Value> {
    let policy = McpPolicy::from_guard(guard.clone());
    handle_mcp_message_with_policy(msg, &policy)
}

pub fn handle_mcp_message_with_policy(msg: &Value, policy: &McpPolicy) -> Option<Value> {
    handle_mcp_message_with_hook(msg, policy, None)
}

fn merged_mcp_tools(
    guard: &crate::defense::cli::WriteGuard,
    hook: Option<&dyn McpGovernanceHook>,
) -> (Vec<McpToolSpec>, Vec<McpToolSpec>) {
    let mut pre_filter = builtin_mcp_tools(guard);
    let builtin_names: BTreeSet<String> = pre_filter.iter().map(|t| t.name.clone()).collect();
    if let Some(h) = hook {
        let allow_override = h.allow_builtin_override();
        for extra in h.extra_tools() {
            if builtin_names.contains(&extra.name) {
                if allow_override {
                    if let Some(slot) = pre_filter.iter_mut().find(|t| t.name == extra.name) {
                        *slot = extra;
                    }
                } else {
                    log::warn!(
                        "ignoring extra MCP tool {:?}: collides with built-in tool while allow_builtin_override is false",
                        extra.name
                    );
                }
            } else if !pre_filter.iter().any(|t| t.name == extra.name) {
                pre_filter.push(extra);
            }
        }
        let filtered = h.filter_tools(pre_filter.clone());
        (pre_filter, filtered)
    } else {
        let filtered = pre_filter.clone();
        (pre_filter, filtered)
    }
}

fn mcp_tool_reply(id: Value, val: &Value, ok: bool) -> Value {
    json!({
        "jsonrpc": "2.0", "id": id,
        "result": {
            "content": [{ "type": "text", "text": serde_json::to_string_pretty(val).unwrap_or_default() }],
            "isError": !ok
        }
    })
}

fn mcp_error_reply(id: Value, message: String) -> Value {
    json!({
        "jsonrpc": "2.0", "id": id,
        "result": {
            "content": [{ "type": "text", "text": message }],
            "isError": true
        }
    })
}

/// Async-safe wrapper for Streamable HTTP / SSE MCP servers running inside a Tokio runtime.
///
/// Offloads synchronous tool execution and governance hooks to `spawn_blocking` so Tokio
/// worker threads are never stalled.
pub async fn handle_mcp_message_async(
    msg: Value,
    policy: Arc<McpPolicy>,
    hook: Option<Arc<dyn McpGovernanceHook>>,
) -> Option<Value> {
    let id_for_err = msg.get("id").cloned();
    match tokio::task::spawn_blocking(move || {
        handle_mcp_message_with_hook(&msg, &policy, hook.as_deref())
    })
    .await
    {
        Ok(reply) => reply,
        Err(err) => {
            id_for_err.map(|id| mcp_error_reply(id, format!("MCP worker task failed: {err}")))
        }
    }
}

pub fn handle_mcp_message_with_hook(
    msg: &Value,
    policy: &McpPolicy,
    hook: Option<&dyn McpGovernanceHook>,
) -> Option<Value> {
    let guard = &policy.guard;
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    let id = msg.get("id").cloned();
    match method {
        "initialize" => Some(json!({
            "jsonrpc": "2.0", "id": id.unwrap_or(Value::Null),
            "result": {
                "protocolVersion": hook.map_or("2024-11-05", |h| h.protocol_version()),
                "capabilities": hook.map_or_else(|| json!({ "tools": {} }), |h| h.capabilities()),
                "serverInfo": {
                    "name": hook.map_or("rgnix-mcp", |h| h.server_name()),
                    "version": hook.map_or(env!("CARGO_PKG_VERSION"), |h| h.server_version())
                }
            }
        })),
        "notifications/initialized" | "notifications/cancelled" => None,
        "ping" => id.map(|id| json!({"jsonrpc": "2.0", "id": id, "result": {}})),
        "tools/list" => id.map(|id| {
            let (_, tools) = merged_mcp_tools(guard, hook);
            json!({"jsonrpc": "2.0", "id": id, "result": { "tools": tools }})
        }),
        "tools/call" => id.map(|id| {
            let name = msg.pointer("/params/name").and_then(Value::as_str).unwrap_or("");
            let raw_args = msg.pointer("/params/arguments").cloned().unwrap_or_else(|| json!({}));
            let builtin_names: BTreeSet<String> = builtin_mcp_tools(guard)
                .into_iter()
                .map(|t| t.name)
                .collect();
            let is_builtin = builtin_names.contains(name);
            let mut ctx = McpCallContext::new(&id, name, policy, is_builtin);
            if let Some(h) = hook {
                let (pre_filter, filtered) = merged_mcp_tools(guard, Some(h));
                let was_known = pre_filter.iter().any(|t| t.name == name);
                let is_allowed = filtered.iter().any(|t| t.name == name);
                if was_known && !is_allowed {
                    let err = anyhow::anyhow!(
                        "MCP_TOOL_DISABLED: tool {name:?} is disabled by governance policy"
                    );
                    return match h.on_complete(&ctx, &raw_args, McpCallOutcome::BeforeError(&err)) {
                        Ok(Some(augmented)) => mcp_tool_reply(id, &augmented, false),
                        Ok(None) => mcp_error_reply(id, format!("{err:#}")),
                        Err(after_err) => mcp_error_reply(
                            id,
                            format!("{err:#}; governance completion error: {after_err:#}"),
                        ),
                    };
                }
            }
            let effective_args = if let Some(h) = hook {
                match h.before_call_with_ctx(&mut ctx, &raw_args) {
                    Ok(McpBeforeDecision::Proceed(args)) => args,
                    Ok(McpBeforeDecision::ShortCircuit { payload, ok }) => {
                        return match h.on_complete(
                            &ctx,
                            &raw_args,
                            McpCallOutcome::ShortCircuited {
                                payload: &payload,
                                ok,
                            },
                        ) {
                            Ok(Some(augmented)) => mcp_tool_reply(id, &augmented, ok),
                            Ok(None) => mcp_tool_reply(id, &payload, ok),
                            Err(after_err) => mcp_error_reply(id, format!("{after_err:#}")),
                        };
                    }
                    Err(err) => {
                        return match h.on_complete(
                            &ctx,
                            &raw_args,
                            McpCallOutcome::BeforeError(&err),
                        ) {
                            Ok(Some(augmented)) => mcp_tool_reply(id, &augmented, false),
                            Ok(None) => mcp_error_reply(id, format!("{err:#}")),
                            Err(after_err) => mcp_error_reply(
                                id,
                                format!("{err:#}; governance completion error: {after_err:#}"),
                            ),
                        };
                    }
                }
            } else {
                raw_args
            };
            let exec_result = if let Some(h) = hook {
                if is_builtin && !h.allow_builtin_override() {
                    dispatch_mcp_tool(name, &effective_args, policy)
                } else {
                    match h.call_extra_tool_with_ctx(&ctx, &effective_args) {
                        Ok(Some(res)) => Ok(res),
                        Ok(None) => dispatch_mcp_tool(name, &effective_args, policy),
                        Err(err) => Err(err),
                    }
                }
            } else {
                dispatch_mcp_tool(name, &effective_args, policy)
            };
            let final_result = if let Some(h) = hook {
                match h.on_complete(&ctx, &effective_args, McpCallOutcome::Executed(&exec_result)) {
                    Ok(Some(augmented)) => match exec_result {
                        Ok((_, ok)) => Ok((augmented, ok)),
                        Err(_) => Ok((augmented, false)),
                    },
                    Ok(None) => exec_result,
                    Err(err) => match exec_result {
                        Ok((val, true)) => Ok((
                            json!({
                                "committed": true,
                                "governance_error": format!("{err:#}"),
                                "result": val,
                            }),
                            false,
                        )),
                        _ => Err(err),
                    },
                }
            } else {
                exec_result
            };
            match final_result {
                Ok((val, ok)) => mcp_tool_reply(id, &val, ok),
                Err(err) => mcp_error_reply(id, format!("{err:#}")),
            }
        }),
        _ => id.map(|id| json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": format!("method not found: {method}")}})),
    }
}

fn dispatch_mcp_tool(name: &str, args: &Value, policy: &McpPolicy) -> Result<(Value, bool)> {
    match name {
        "rgnix_inspect_route" => {
            let route = args["route"].as_str();
            let contract = if let Some(yaml) = args["manifest_yaml"].as_str() {
                inspect_route_from_yaml(yaml, route)?
            } else if let Some(path) = args["manifest_path"].as_str() {
                let safe_path = policy.resolve_read_path(Path::new(path), false)?;
                inspect_route_from_manifest(&safe_path, route)?
            } else if let Some(ns) = args["k8s_namespace"].as_str() {
                inspect_route_from_k8s(
                    ns,
                    route.context("route is required when using k8s_namespace")?,
                )?
            } else if args["admin_url"].as_str().is_some()
                || args["token_file"].as_str().is_some()
                || args["ca_file"].as_str().is_some()
                || policy.admin_url.is_some()
            {
                let (url, token_file, ca_file) = policy.resolve_admin_target(
                    args["admin_url"].as_str(),
                    args["token_file"].as_str(),
                    args["ca_file"].as_str(),
                )?;
                inspect_route_from_admin(
                    &url,
                    token_file.as_deref(),
                    ca_file.as_deref(),
                    route.context("route is required when using admin_url")?,
                )?
            } else {
                bail!("provide k8s_namespace, manifest_yaml, manifest_path, or admin_url");
            };
            Ok((serde_json::to_value(contract)?, true))
        }
        "rgnix_verify_rgl" => {
            let source = if let Some(s) = args["source"].as_str() {
                s.to_owned()
            } else if let Some(path) = args["source_path"].as_str() {
                let safe_path = policy.resolve_read_path(Path::new(path), false)?;
                super::read_source(&safe_path)?
            } else if args
                .get("params")
                .and_then(|p| p.get("rules"))
                .is_some_and(|r| !r.is_null())
            {
                String::new()
            } else {
                bail!("provide source, source_path, or declarative params.rules");
            };
            let corpus = match args.get("corpus").filter(|v| !v.is_null()) {
                Some(v) => {
                    let arr = v.as_array().context("corpus must be an array")?;
                    ensure!(
                        arr.len() <= MAX_INLINE_CORPUS_ITEMS,
                        "corpus exceeds {MAX_INLINE_CORPUS_ITEMS} requests"
                    );
                    Some(serde_json::from_value(v.clone())?)
                }
                None => None,
            };
            let req_val_url = args["validate_admin_url"].as_str();
            let req_val_tok = args["validate_token_file"].as_str();
            let req_val_ca = args["validate_ca_file"].as_str();
            let validate_manifest_yaml = args["validate_manifest_yaml"].as_str().map(str::to_owned);
            let (validate_admin_url, validate_token_file, validate_ca_file) = if req_val_url
                .is_some()
                || req_val_tok.is_some()
                || req_val_ca.is_some()
                || validate_manifest_yaml.is_some()
            {
                let (url, tok, ca) =
                    policy.resolve_admin_target(req_val_url, req_val_tok, req_val_ca)?;
                (Some(url), tok, ca)
            } else {
                (None, None, None)
            };
            let report = verify_rgl(VerifyInput {
                source,
                params: args.get("params").filter(|v| !v.is_null()).cloned(),
                contract: args
                    .get("contract")
                    .filter(|v| !v.is_null())
                    .cloned()
                    .map(serde_json::from_value)
                    .transpose()?,
                strict: args["strict"].as_bool().unwrap_or(true),
                tests: args.get("tests").filter(|v| !v.is_null()).cloned(),
                fuzz_cases: args["fuzz_cases"]
                    .as_u64()
                    .unwrap_or(100)
                    .min(mcp_max_fuzz_cases() as u64) as usize,
                max_fuel_pct: args["max_fuel_pct"].as_f64().unwrap_or(50.0),
                before_source: args["before_source"].as_str().map(str::to_owned),
                before_params: args.get("before_params").filter(|v| !v.is_null()).cloned(),
                corpus,
                validate_admin_url,
                validate_token_file,
                validate_ca_file,
                validate_manifest_yaml,
            })?;
            let ok = report.ok;
            Ok((serde_json::to_value(report)?, ok))
        }
        "rgnix_wait_ready" => {
            let expected = args["expected_sha256"]
                .as_str()
                .context("expected_sha256 is required")?;
            let timeout = args["timeout_seconds"].as_u64().unwrap_or(60);
            if let Some(ns) = args["k8s_namespace"].as_str() {
                let policy_name = args["route_policy"]
                    .as_str()
                    .context("route_policy is required when using k8s_namespace")?;
                let min_replicas = args["replicas"].as_u64().unwrap_or(1) as usize;
                let res = wait_ready_from_k8s_for_controller(
                    ns,
                    policy_name,
                    expected,
                    min_replicas,
                    timeout,
                    policy.effective_controller_name(),
                )?;
                return Ok((res, true));
            }
            let (admin_url, token_file, ca_file) = policy.resolve_admin_target(
                args["admin_url"].as_str(),
                args["token_file"].as_str(),
                args["ca_file"].as_str(),
            )?;
            let token_file = token_file.context(
                "MCP_ADMIN_FORBIDDEN: token_file is not configured on MCP server (set RGNIX_MCP_ADMIN_TOKEN_FILE)",
            )?;
            let fleet = crate::fleet::WaitOptions {
                admin_url,
                token_file,
                expected_sha256: expected.to_owned(),
                replicas: args["replicas"].as_u64().unwrap_or(1) as usize,
                timeout_seconds: timeout,
                ca_file,
            }
            .wait_value()?;
            Ok((
                json!({"converged": true, "mode": "admin_url", "fleet": fleet}),
                true,
            ))
        }
        "rgnix_defense_inspect"
        | "rgnix_defense_verify"
        | "rgnix_defense_wait"
        | "rgnix_defense_taint_list"
        | "rgnix_defense_events"
        | "rgnix_defense_scaffold"
        | "rgnix_defense_audit_coverage"
        | "rgnix_defense_export_intel"
        | "rgnix_defense_apply"
        | "rgnix_defense_patch"
        | "rgnix_defense_rollback"
        | "rgnix_defense_taint_clear" => dispatch_defense_mcp_tool(name, args, policy),
        other => bail!("unknown MCP tool {other}"),
    }
}

fn dispatch_defense_mcp_tool(
    name: &str,
    args: &Value,
    policy: &McpPolicy,
) -> Result<(Value, bool)> {
    use crate::defense::{DefensePolicy, cli};
    use crate::gateway::security_policy::{SECURITY_POLICY_KIND, Spec as K8sSpec};
    let guard = &policy.guard;
    let req_s = |k: &str| args[k].as_str().with_context(|| format!("{k} required"));
    let parse_json = |o: &Value| -> Result<DefensePolicy> {
        if o.get("kind").and_then(Value::as_str) == Some(SECURITY_POLICY_KIND) {
            Ok(serde_json::from_value::<K8sSpec>(o["spec"].clone())?.to_defense_policy())
        } else {
            Ok(serde_json::from_value(o.clone())?)
        }
    };
    let samples = |k: &str| -> Result<Vec<cli::CorpusSample>> {
        let Some(v) = args.get(k).filter(|v| !v.is_null()) else {
            return Ok(Vec::new());
        };
        let arr = v
            .as_array()
            .with_context(|| format!("{k} must be an array"))?;
        ensure!(
            arr.len() <= MAX_INLINE_CORPUS_ITEMS,
            "{k} exceeds {MAX_INLINE_CORPUS_ITEMS} samples"
        );
        Ok(serde_json::from_value(v.clone())?)
    };
    let req_write = || -> Result<&str> {
        ensure!(
            guard.enabled,
            "DEFENSE_WRITE_DISABLED: start rgnix mcp with --enable-defense-write"
        );
        args["reason"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .context("non-empty audit reason required")
    };
    let (exp, dry, down) = (
        args["expected_sha256"].as_str(),
        args["dry_run"].as_bool().unwrap_or(false),
        args["allow_downgrade"].as_bool().unwrap_or(false),
    );
    match name {
        "rgnix_defense_inspect" => {
            let v = if let Some(p) = args["file_path"].as_str() {
                let safe_path = policy.resolve_read_path(Path::new(p), true)?;
                let safe_gw = args["gateway_baseline_path"]
                    .as_str()
                    .map(|gw| policy.resolve_read_path(Path::new(gw), true))
                    .transpose()?;
                cli::inspect_file(&safe_path, safe_gw.as_deref())?
            } else if let Some(ns) = args["k8s_namespace"].as_str() {
                cli::inspect_k8s(ns, req_s("policy")?)?
            } else {
                bail!("provide file_path or k8s_namespace + policy");
            };
            Ok((v, true))
        }
        "rgnix_defense_verify" => {
            let gw = if let Some(y) = args["gateway_policy_yaml"].as_str() {
                Some(cli::parse_policy_document(y)?.0)
            } else if let Some(o) = args.get("gateway_policy_json").filter(|v| !v.is_null()) {
                Some(parse_json(o)?)
            } else {
                None
            };
            let corpus = samples("corpus")?;
            let attacks = samples("attacks")?;
            let verify_cutoff = args["verify_cutoff"].as_bool().unwrap_or(false);
            let r = if let Some(y) = args["policy_yaml"].as_str() {
                let m = cli::parse_policy_documents(y)?;
                cli::verify_manifest_with_cutoff(&m, gw.as_ref(), &corpus, &attacks, verify_cutoff)
            } else if let Some(p) = args["file_path"].as_str() {
                let safe_path = policy.resolve_read_path(Path::new(p), true)?;
                let m = cli::load_policy_manifest(&safe_path)?;
                cli::verify_manifest_with_cutoff(&m, gw.as_ref(), &corpus, &attacks, verify_cutoff)
            } else if let Some(o) = args.get("policy_json").filter(|v| !v.is_null()) {
                let cand = parse_json(o)?;
                let mut rep = cli::verify_policy(&cand, gw.as_ref(), &corpus, &attacks);
                if verify_cutoff {
                    let eff = match gw.as_ref() {
                        Some(g) => DefensePolicy::merge_gateway_and_route(g, &cand),
                        None => Ok(cand),
                    };
                    match eff.and_then(|p| crate::defense::intel::verify_cutoff(&p)) {
                        Ok(cut) => {
                            if !cut.ok {
                                for d in &cut.diagnostics {
                                    rep.diagnostics.push(format!("cutoff: {d}"));
                                }
                                rep.ok = false;
                            }
                            rep.cutoff = Some(cut);
                        }
                        Err(e) => {
                            rep.diagnostics.push(format!("cutoff: {e:#}"));
                            rep.ok = false;
                        }
                    }
                }
                rep
            } else {
                bail!("provide policy_yaml, policy_json, or file_path");
            };
            let ok = r.ok;
            Ok((serde_json::to_value(r)?, ok))
        }
        "rgnix_defense_scaffold" => {
            let mut terrain = crate::defense::intel::RouteTerrain::default();
            if let Some(y) = args["manifest_yaml"].as_str() {
                let t = crate::defense::intel::extract_terrain_from_k8s_yaml(y)?;
                terrain.read_paths.extend(t.read_paths);
                terrain.write_paths.extend(t.write_paths);
            } else if let Some(p) = args["manifest_path"].as_str() {
                let safe = policy.resolve_read_path(Path::new(p), true)?;
                let raw = String::from_utf8(read_bounded(&safe, 4 * 1024 * 1024)?)?;
                let t = crate::defense::intel::extract_terrain_from_k8s_yaml(&raw)?;
                terrain.read_paths.extend(t.read_paths);
                terrain.write_paths.extend(t.write_paths);
            }
            if let Some(y) = args["openapi_yaml"].as_str() {
                let t = crate::defense::intel::extract_terrain_from_openapi(y)?;
                terrain.read_paths.extend(t.read_paths);
                terrain.write_paths.extend(t.write_paths);
            } else if let Some(p) = args["openapi_path"].as_str() {
                let safe = policy.resolve_read_path(Path::new(p), true)?;
                let raw = String::from_utf8(read_bounded(&safe, 4 * 1024 * 1024)?)?;
                let t = crate::defense::intel::extract_terrain_from_openapi(&raw)?;
                terrain.read_paths.extend(t.read_paths);
                terrain.write_paths.extend(t.write_paths);
            }
            let report = crate::defense::intel::scaffold_policy(
                &terrain,
                args["target_kind"].as_str(),
                args["target_name"].as_str(),
                args["namespace"].as_str(),
                args["policy_name"].as_str(),
            )?;
            Ok((serde_json::to_value(report)?, true))
        }
        "rgnix_defense_audit_coverage" => {
            let pol = if let Some(y) = args["policy_yaml"].as_str() {
                cli::parse_policy_document(y)?.0
            } else if let Some(p) = args["file_path"].as_str() {
                let safe = policy.resolve_read_path(Path::new(p), true)?;
                cli::load_policy_file(&safe)?.0
            } else if let Some(o) = args.get("policy_json").filter(|v| !v.is_null()) {
                parse_json(o)?
            } else {
                bail!("provide policy_yaml, policy_json, or file_path");
            };
            let mut terrain = crate::defense::intel::RouteTerrain::default();
            let mut has_terrain = false;
            if let Some(y) = args["manifest_yaml"].as_str() {
                let t = crate::defense::intel::extract_terrain_from_k8s_yaml(y)?;
                terrain.read_paths.extend(t.read_paths);
                terrain.write_paths.extend(t.write_paths);
                has_terrain = true;
            } else if let Some(p) = args["manifest_path"].as_str() {
                let safe = policy.resolve_read_path(Path::new(p), true)?;
                let raw = String::from_utf8(read_bounded(&safe, 4 * 1024 * 1024)?)?;
                let t = crate::defense::intel::extract_terrain_from_k8s_yaml(&raw)?;
                terrain.read_paths.extend(t.read_paths);
                terrain.write_paths.extend(t.write_paths);
                has_terrain = true;
            }
            if let Some(y) = args["openapi_yaml"].as_str() {
                let t = crate::defense::intel::extract_terrain_from_openapi(y)?;
                terrain.read_paths.extend(t.read_paths);
                terrain.write_paths.extend(t.write_paths);
                has_terrain = true;
            } else if let Some(p) = args["openapi_path"].as_str() {
                let safe = policy.resolve_read_path(Path::new(p), true)?;
                let raw = String::from_utf8(read_bounded(&safe, 4 * 1024 * 1024)?)?;
                let t = crate::defense::intel::extract_terrain_from_openapi(&raw)?;
                terrain.read_paths.extend(t.read_paths);
                terrain.write_paths.extend(t.write_paths);
                has_terrain = true;
            }
            let min_pct = args["min_percent"].as_u64().unwrap_or(0).min(100) as u8;
            let report = crate::defense::intel::audit_coverage(
                &pol,
                has_terrain.then_some(&terrain),
                min_pct,
            );
            let ok = report.ok;
            Ok((serde_json::to_value(report)?, ok))
        }
        "rgnix_defense_export_intel" => {
            let (admin_url, token_file, ca_file) = policy.resolve_admin_target(
                args["admin_url"].as_str(),
                args["token_file"].as_str(),
                args["ca_file"].as_str(),
            )?;
            let fmt = args["format"].as_str().unwrap_or("json");
            let min_level = match args["min_level"]
                .as_str()
                .unwrap_or("trapped")
                .trim()
                .to_ascii_lowercase()
                .as_str()
            {
                "suspicious" => crate::defense::taint::TaintLevel::Suspicious,
                "trapped" => crate::defense::taint::TaintLevel::Trapped,
                "banned" => crate::defense::taint::TaintLevel::Banned,
                other => bail!("invalid min_level {other:?}"),
            };
            let min_score = args["min_score"].as_u64().unwrap_or(10) as u32;
            let limit = args["limit"].as_u64().unwrap_or(200) as usize;
            Ok((
                cli::admin_export_intel(
                    &admin_url,
                    token_file.as_deref(),
                    ca_file.as_deref(),
                    fmt,
                    min_level,
                    min_score,
                    limit,
                )?,
                true,
            ))
        }
        "rgnix_defense_taint_list" => {
            let (admin_url, token_file, ca_file) = policy.resolve_admin_target(
                args["admin_url"].as_str(),
                args["token_file"].as_str(),
                args["ca_file"].as_str(),
            )?;
            Ok((
                cli::admin_taint_list(
                    &admin_url,
                    token_file.as_deref(),
                    ca_file.as_deref(),
                    args["limit"].as_u64().unwrap_or(100) as usize,
                )?,
                true,
            ))
        }
        "rgnix_defense_events" => {
            let (admin_url, token_file, ca_file) = policy.resolve_admin_target(
                args["admin_url"].as_str(),
                args["token_file"].as_str(),
                args["ca_file"].as_str(),
            )?;
            Ok((
                cli::admin_defense_events(
                    &admin_url,
                    token_file.as_deref(),
                    ca_file.as_deref(),
                    args["limit"].as_u64().unwrap_or(50) as usize,
                    args["route"].as_str(),
                    args["action"].as_str(),
                    args["ip"].as_str(),
                )?,
                true,
            ))
        }
        "rgnix_defense_taint_clear" => {
            let reason = req_write()?;
            let (admin_url, token_file, ca_file) = policy.resolve_admin_target(
                args["admin_url"].as_str(),
                args["token_file"].as_str(),
                args["ca_file"].as_str(),
            )?;
            let ip = args["ip"].as_str();
            let disc = match args.get("disc") {
                None | Some(Value::Null) => None,
                Some(Value::Number(n)) => Some(
                    n.as_u64()
                        .filter(|&v| v != 0)
                        .ok_or_else(|| anyhow::anyhow!("disc must be a positive u64"))?,
                ),
                Some(Value::String(s)) if !s.trim().is_empty() => {
                    Some(cli::parse_discriminator_hash(s)?)
                }
                _ => anyhow::bail!("invalid disc parameter"),
            };
            let route_hash = args["route_hash"].as_u64();
            let all = args["all"].as_bool().unwrap_or(false);
            let target = if all {
                "all".to_owned()
            } else {
                format!(
                    "{}{}{}",
                    ip.unwrap_or(""),
                    disc.map(|d| format!("#disc:{d}")).unwrap_or_default(),
                    route_hash.map(|r| format!(":{r}")).unwrap_or_default()
                )
            };
            let detail = format!("reason={reason}");
            cli::record_defense_audit(
                &policy.guard,
                "taint_clear",
                &target,
                "attempt",
                Some(&detail),
            )?;
            let cleared = match cli::admin_taint_clear_full(
                &admin_url,
                token_file.as_deref(),
                ca_file.as_deref(),
                ip,
                disc,
                route_hash,
                all,
                Some(reason),
            ) {
                Ok(v) => v,
                Err(e) => {
                    let err_detail = format!("{detail} error={e:#}");
                    let _ = cli::record_defense_audit(
                        &policy.guard,
                        "taint_clear",
                        &target,
                        "error",
                        Some(&err_detail),
                    );
                    return Err(e);
                }
            };
            if let Err(e) = cli::record_defense_audit(
                &policy.guard,
                "taint_clear",
                &target,
                "committed",
                Some(&detail),
            ) {
                log::error!("defense taint_clear audit: {e}");
            }
            Ok((cleared, true))
        }
        "rgnix_defense_wait" => Ok((
            cli::wait_k8s_for_controller(
                req_s("k8s_namespace")?,
                req_s("policy")?,
                req_s("expected_sha256")?,
                args["replicas"].as_u64().unwrap_or(1) as usize,
                args["timeout_seconds"].as_u64().unwrap_or(60),
                policy.effective_controller_name(),
            )?,
            true,
        )),
        "rgnix_defense_apply" => {
            let rsn = req_write()?;
            let res = if let Some(f) = args["target_file"].as_str() {
                let cand = if let Some(y) = args["manifest_yaml"].as_str() {
                    let manifest = cli::parse_policy_documents(y)?;
                    let picked = if let Some(req_name) = args["policy"].as_str() {
                        manifest
                            .policies
                            .iter()
                            .find(|e| e.name.as_deref() == Some(req_name))
                            .with_context(|| {
                                format!("SecurityPolicy {req_name:?} not found in manifest_yaml")
                            })?
                    } else {
                        ensure!(
                            manifest.policies.len() == 1,
                            "manifest_yaml contains {} policies; specify `policy` name",
                            manifest.policies.len()
                        );
                        &manifest.policies[0]
                    };
                    picked.policy.clone()
                } else if let Some(v) = args.get("spec").filter(|v| !v.is_null()) {
                    parse_json(v)?
                } else {
                    bail!("provide spec or manifest_yaml");
                };
                cli::apply_to_file(Path::new(f), &cand, guard, exp, dry, down, None)?
            } else if let Some(ns) = args["k8s_namespace"].as_str() {
                let (pn, spec) = if let Some(y) = args["manifest_yaml"].as_str() {
                    let manifest = cli::parse_policy_documents(y)?;
                    let req_name = args["policy"].as_str();
                    let picked = if let Some(nm) = req_name {
                        manifest
                            .policies
                            .iter()
                            .find(|e| e.name.as_deref() == Some(nm))
                            .with_context(|| {
                                format!("SecurityPolicy {nm:?} not found in manifest_yaml")
                            })?
                    } else {
                        ensure!(
                            manifest.policies.len() == 1,
                            "manifest_yaml contains {} SecurityPolicies; specify `policy` name",
                            manifest.policies.len()
                        );
                        &manifest.policies[0]
                    };
                    let obj = picked
                        .k8s_doc
                        .as_ref()
                        .context("manifest_yaml entry must be a Kubernetes SecurityPolicy")?;
                    let pn = req_name
                        .or_else(|| obj["metadata"]["name"].as_str())
                        .context("policy name required")?
                        .to_owned();
                    (pn, serde_json::from_value(obj["spec"].clone())?)
                } else {
                    (
                        req_s("policy")?.to_owned(),
                        serde_json::from_value(
                            args.get("spec").cloned().context("spec required")?,
                        )?,
                    )
                };
                cli::apply_to_k8s(ns, &pn, &spec, guard, exp, rsn, dry, down)?
            } else {
                bail!("provide target_file or k8s_namespace + policy");
            };
            Ok((serde_json::to_value(res)?, true))
        }
        "rgnix_defense_patch" => {
            let rsn = req_write()?;
            let ops: Vec<cli::PatchOp> =
                serde_json::from_value(args.get("ops").cloned().context("ops required")?)?;
            let res = if let Some(f) = args["target_file"].as_str() {
                cli::patch_file(Path::new(f), &ops, guard, exp, dry, down, None)?
            } else if let Some(ns) = args["k8s_namespace"].as_str() {
                cli::patch_k8s(ns, req_s("policy")?, &ops, guard, exp, rsn, dry, down)?
            } else {
                bail!("provide target_file or k8s_namespace + policy");
            };
            Ok((serde_json::to_value(res)?, true))
        }
        "rgnix_defense_rollback" => {
            let rsn = req_write()?;
            let res = if let Some(f) = args["target_file"].as_str() {
                let hist = if let Some(pinned) = &guard.history_dir {
                    if let Some(req_h) = args["history_dir"].as_str() {
                        let req_p = PathBuf::from(req_h);
                        let same = req_p
                            .canonicalize()
                            .ok()
                            .zip(pinned.canonicalize().ok())
                            .map_or(req_p == *pinned, |(a, b)| a == b);
                        anyhow::ensure!(
                            same,
                            "DEFENSE_HISTORY_FORBIDDEN: history_dir is pinned by server WriteGuard"
                        );
                    }
                    pinned.clone()
                } else {
                    anyhow::ensure!(
                        !guard.enforce_file_allowlist,
                        "DEFENSE_HISTORY_FORBIDDEN: configure --defense-history-dir when file allowlist is enforced"
                    );
                    args["history_dir"]
                        .as_str()
                        .map(PathBuf::from)
                        .context("history_dir required")?
                };
                cli::rollback_file(Path::new(f), &hist, args["to_sha256"].as_str(), guard, None)?
            } else if let Some(ns) = args["k8s_namespace"].as_str() {
                cli::rollback_k8s(
                    ns,
                    req_s("policy")?,
                    args["to_sha256"].as_str(),
                    args["emergency_observe"].as_bool().unwrap_or(false),
                    rsn,
                    guard,
                )?
            } else {
                bail!("provide target_file or k8s_namespace + policy");
            };
            Ok((serde_json::to_value(res)?, true))
        }
        _ => unreachable!(),
    }
}

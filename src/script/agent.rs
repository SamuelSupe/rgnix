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
const MAX_ADMIN_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

pub fn parse_k8s_yaml_docs(raw: &str) -> Result<Vec<Value>> {
    let mut docs = Vec::new();
    for doc in serde_yaml_ng::Deserializer::from_str(raw) {
        let val = Value::deserialize(doc).context("parse Kubernetes YAML document")?;
        if !val.is_null() {
            ensure!(
                docs.len() < MAX_YAML_DOCS,
                "manifest exceeds maximum of {MAX_YAML_DOCS} YAML documents"
            );
            docs.push(val);
        }
    }
    Ok(docs)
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

fn validate_admin_base_url(admin_url: &str) -> Result<String> {
    let parsed =
        url::Url::parse(admin_url).with_context(|| format!("invalid admin_url {admin_url:?}"))?;
    ensure!(
        matches!(parsed.scheme(), "http" | "https"),
        "admin_url must use http:// or https://"
    );
    ensure!(
        parsed.username().is_empty() && parsed.password().is_none(),
        "admin_url must not contain embedded credentials"
    );
    Ok(admin_url.trim_end_matches('/').to_owned())
}

fn read_response_bounded(mut resp: reqwest::blocking::Response, limit: usize) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut out = Vec::new();
    resp.by_ref()
        .take((limit + 1) as u64)
        .read_to_end(&mut out)
        .context("read admin HTTP response body")?;
    ensure!(
        out.len() <= limit,
        "admin HTTP response exceeds {limit} byte limit"
    );
    Ok(out)
}

fn build_admin_client(ca_file: Option<&Path>) -> Result<reqwest::blocking::Client> {
    crate::tls_policy::init_crypto_provider();
    let mut b = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy();
    if let Some(path) = ca_file {
        for cert in reqwest::Certificate::from_pem_bundle(&read_bounded(path, 1024 * 1024)?)? {
            b = b.add_root_certificate(cert);
        }
    }
    b.build().context("build admin HTTP client")
}

fn read_bearer_token(token_file: Option<&Path>) -> Result<Option<String>> {
    token_file
        .map(|p| Ok(String::from_utf8(read_bounded(p, 4098)?)?.trim().to_owned()))
        .transpose()
}

pub fn inspect_route_from_admin(
    admin_url: &str,
    token_file: Option<&Path>,
    ca_file: Option<&Path>,
    route_filter: &str,
) -> Result<RouteContract> {
    let base = validate_admin_base_url(admin_url)?;
    let client = build_admin_client(ca_file)?;
    let token = read_bearer_token(token_file)?;
    let get_json = |path: &str| -> Result<Value> {
        let mut req = client.get(format!("{base}{path}"));
        if let Some(t) = &token {
            req = req.bearer_auth(t);
        }
        let resp = req.send().with_context(|| format!("GET {base}{path}"))?;
        let status = resp.status();
        let bytes = read_response_bounded(resp, MAX_ADMIN_RESPONSE_BYTES)?;
        let val: Value = serde_json::from_slice(&bytes).context("decode admin JSON response")?;
        ensure!(status.is_success(), "admin API returned {status}: {val}");
        Ok(val)
    };

    let hosts = get_json("/v1/routes")?;
    let backends = get_json("/v1/backends")?;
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
                    eps.iter()
                        .any(|e| e["weight"].as_u64().unwrap_or(0) > 0 && e["ejected"] != true)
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
    Ok(RouteContract {
        route: route_id,
        namespace: ns,
        allowed_backends,
        strict_null_check: sp["strict_null_check"].as_bool().unwrap_or(false),
        on_error: sp["on_error"].as_str().unwrap_or("failClosed").to_owned(),
        fallback_backend: sp["fallback_backend"].as_str().map(str::to_owned),
        capabilities: serde_json::from_value(sp["capabilities"].clone()).unwrap_or_default(),
        fuel_limit: FUEL,
        body_mode: route_val["settings"]["body_policy"]["inspection"]
            .as_str()
            .unwrap_or("off")
            .to_owned(),
        body_max_bytes: 0,
        max_experiment_ttl_secs: route_val["settings"]["experiment"]["max_experiment_ttl_secs"]
            .as_u64(),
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
            .is_some_and(|n| n != crate::gateway::CONTROLLER)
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

/// Runs a short-lived single-threaded Tokio future safely whether or not the caller
/// is already inside a Tokio runtime (prevents nested-runtime panics).
fn run_k8s_blocking<F, T>(fut: F) -> Result<T>
where
    F: std::future::Future<Output = Result<T>> + Send + 'static,
    T: Send + 'static,
{
    let exec = move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("create tokio runtime for K8s API client")?;
        rt.block_on(fut)
    };
    if tokio::runtime::Handle::try_current().is_ok() {
        std::thread::spawn(exec)
            .join()
            .map_err(|_| anyhow::anyhow!("K8s API helper thread panicked"))?
    } else {
        exec()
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
    run_k8s_blocking(async move {
        use kube::{Api, Client, api::ListParams, core::DynamicObject};
        let call_timeout = std::time::Duration::from_secs(15);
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
    let namespace = namespace.to_owned();
    let route_policy = route_policy.to_owned();
    let expected_sha256 = expected_sha256.to_owned();
    run_k8s_blocking(async move {
        use kube::{Api, Client, core::DynamicObject};
        let deadline =
            std::time::Instant::now() + std::time::Duration::from_secs(timeout_seconds.max(1));
        let remaining = || {
            deadline
                .saturating_duration_since(std::time::Instant::now())
                .min(std::time::Duration::from_secs(10))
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
                    if check_policy_generation(
                        &last_status,
                        &expected_sha256,
                        min_replicas,
                        obj.metadata.generation,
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
    ensure!(items.len() <= 10_000, "corpus exceeds 10000 requests");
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
                            let code = if e.to_string().contains("maxExperimentTtl") {
                                "RGL_TTL_EXCEEDED"
                            } else {
                                "RGL_INVALID_PARAMS"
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
                    let code = if e.to_string().contains("bad_backend") {
                        "RGL_UNKNOWN_BACKEND"
                    } else {
                        "RGL_CAPABILITY_FORBIDDEN"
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
        let fuzz = (input.fuzz_cases > 0).then(|| {
            run_declarative_fuzz_suite(
                &decl,
                allowed_set.as_ref(),
                capabilities.as_ref(),
                fuel_budget,
                input.fuzz_cases.min(1000),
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
            unit_tests: None,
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
            plugin_config.clone(),
            allowed_set.as_ref(),
            capabilities.as_ref(),
            fuel_budget,
            input.fuzz_cases.min(1000),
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

fn run_fuzz_suite(
    script: &CompiledScript,
    config: Option<Arc<PluginConfig>>,
    allowed_backends: Option<&BTreeSet<String>>,
    capabilities: Option<&ScriptCapabilities>,
    fuel_budget: u64,
    cases: usize,
) -> FuzzReport {
    let long_path = format!("/api/v1/query/{}", "a".repeat(1024));
    let long_q = format!("q={}", "x".repeat(512));
    let methods = ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS"];
    let paths = [
        "/",
        "/api/v1/query",
        "/api/v1/write",
        "/healthz",
        long_path.as_str(),
    ];
    let queries = [
        "",
        "limit=10&tenant=vip",
        "empty=&x=1+2&dup=a&dup=b",
        long_q.as_str(),
    ];
    let bodies: [Option<crate::body::BodyView>; 8] = [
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
            bytes: bytes::Bytes::from_static(br#"{"query_type":"dql_readonly","limit":100}"#),
            complete: true,
        }),
        Some(crate::body::BodyView {
            bytes: bytes::Bytes::from_static(br#"{"query_type":"write","rows":5}"#),
            complete: true,
        }),
        Some(crate::body::BodyView {
            bytes: bytes::Bytes::from_static(br#"{"query_type":"dql_readonly""#),
            complete: false,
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
    let backend_names: Vec<String> = allowed_backends
        .map(|s| s.iter().cloned().collect())
        .unwrap_or_default();
    let (mut fuels, mut traps, mut cap_violations) = (Vec::with_capacity(cases), 0usize, 0usize);
    let (mut decision_counts, mut mirror_counts, mut failures) =
        (BTreeMap::new(), BTreeMap::new(), Vec::new());

    for i in 0..cases {
        let mut headers = BTreeMap::new();
        if i % 3 != 0 {
            headers.insert("x-workspace-uuid".into(), vec![format!("ws-{i}")]);
        }
        if i % 4 == 1 {
            headers.insert("x-canary".into(), vec!["1".into()]);
        }
        if i % 5 == 2 {
            headers.insert("cookie".into(), vec![format!("sid=user-{i}; theme=dark")]);
        }
        if i % 7 == 3 {
            headers.insert("authorization".into(), vec!["Bearer tok-123".into()]);
        }
        let backend_health = backend_names
            .iter()
            .enumerate()
            .map(|(bi, name)| {
                let ok = match i % 4 {
                    0 => true,
                    1 => bi % 2 == 0,
                    2 => false,
                    _ => bi == 0,
                };
                (name.clone(), ok)
            })
            .collect();
        let req = Arc::new(RequestData {
            claims: if i % 6 == 0 {
                BTreeMap::from([("sub".into(), format!("u-{i}"))]).into()
            } else {
                Default::default()
            },
            method: methods[i % methods.len()].to_owned(),
            path: paths[i % paths.len()].to_owned(),
            query: queries[i % queries.len()].to_owned(),
            host: "query.guancedb.svc".into(),
            remote_addr: format!("10.0.{}.{}", (i / 255) % 255, (i % 254) + 1),
            scheme: if i % 2 == 0 { "https" } else { "http" }.into(),
            now_ms: 1_766_000_000_000 + (i as u64) * 1000,
            headers: RequestHeaders::from_multi(headers),
            body: bodies[i % bodies.len()].clone(),
            backend_health,
            defense: Default::default(),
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
    allowed_backends: Option<&BTreeSet<String>>,
    capabilities: Option<&ScriptCapabilities>,
    fuel_budget: u64,
    cases: usize,
) -> FuzzReport {
    let methods = ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS"];
    let paths = ["/", "/api/v1/query", "/api/v1/write", "/healthz"];
    let bodies: [Option<crate::body::BodyView>; 5] = [
        None,
        Some(crate::body::BodyView {
            bytes: bytes::Bytes::from_static(b"{}"),
            complete: true,
        }),
        Some(crate::body::BodyView {
            bytes: bytes::Bytes::from_static(br#"{"query_type":"dql_readonly"}"#),
            complete: true,
        }),
        Some(crate::body::BodyView {
            bytes: bytes::Bytes::from_static(br#"{"query_type":"write"}"#),
            complete: true,
        }),
        Some(crate::body::BodyView {
            bytes: bytes::Bytes::from_static(b"{invalid"),
            complete: true,
        }),
    ];
    let mut decision_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut mirror_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut cap_violations = 0usize;
    let mut failures = Vec::new();
    for i in 0..cases {
        let mut h = http::HeaderMap::new();
        if i % 2 == 0 {
            h.insert(
                "x-workspace-uuid",
                format!("ws-{}", i % 23).parse().unwrap(),
            );
        }
        let req = RequestData {
            method: methods[i % methods.len()].into(),
            path: paths[(i / 3) % paths.len()].into(),
            headers: RequestHeaders::from_gateway(&h),
            body: bodies[i % bodies.len()].clone(),
            ..Default::default()
        };
        let mut roll_state = (i as u32).wrapping_mul(2654435761);
        let outcome = decl.evaluate(
            &req,
            |_| true,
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

fn run_declarative_corpus_diff(
    before: Option<&crate::model::DeclarativeExperiment>,
    after: &crate::model::DeclarativeExperiment,
    corpus: &[TestRequest],
    allowed_backends: Option<&BTreeSet<String>>,
) -> CorpusDiffReport {
    let (mut unchanged, mut changed) = (0, 0);
    let (mut transitions, mut before_decisions, mut after_decisions) =
        (BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
    for (idx, req_spec) in corpus.iter().enumerate() {
        let req = tools::test_request_to_data(req_spec, allowed_backends);
        let det_roll = ((idx as u32).wrapping_mul(1103515245).wrapping_add(12345)) % 10_000;
        let b_label = before.map_or_else(
            || "pass".to_owned(),
            |d| decision_signature(&d.evaluate(&req, |_| true, || det_roll)),
        );
        let a_label = decision_signature(&after.evaluate(&req, |_| true, || det_roll));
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
        errors: 0,
        transitions,
        before_decisions,
        after_decisions,
    }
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
    let (mut unchanged, mut changed, mut errors) = (0, 0, 0);
    let (mut transitions, mut before_decisions, mut after_decisions) =
        (BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
    for req_spec in corpus {
        let req = Arc::new(tools::test_request_to_data(req_spec, allowed_backends));
        let b_label = match eval_for_diff(before.0, before.1, &req, &before_cfg) {
            Ok(out) => decision_signature(&out),
            Err(e) => format!("error({e})"),
        };
        let a_label = match eval_for_diff(after.0, after.1, &req, &after_cfg) {
            Ok(out) => decision_signature(&out),
            Err(e) => {
                errors += 1;
                format!("error({e})")
            }
        };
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

fn run_gateway_preflight(
    admin_url: &str,
    token_file: Option<&Path>,
    ca_file: Option<&Path>,
    manifest_yaml: &str,
) -> Result<Value> {
    let base = validate_admin_base_url(admin_url)?;
    let client = build_admin_client(ca_file)?;
    let token = read_bearer_token(token_file)?;
    let mut results = Vec::new();
    let mut all_valid = true;
    for doc in parse_k8s_yaml_docs(manifest_yaml)? {
        let kind = doc["kind"].as_str().unwrap_or("");
        if !matches!(
            kind,
            "Gateway" | "HTTPRoute" | "GRPCRoute" | "RoutePolicy" | "ConfigMap"
        ) {
            continue;
        }
        let mut req = client
            .post(format!("{base}/v1/validate-gateway"))
            .header("Content-Type", "application/json")
            .body(serde_json::to_vec(&doc)?);
        if let Some(t) = &token {
            req = req.bearer_auth(t);
        }
        let resp = req.send().context("POST /v1/validate-gateway")?;
        let status = resp.status();
        let bytes = read_response_bounded(resp, MAX_ADMIN_RESPONSE_BYTES)?;
        let body: Value = serde_json::from_slice(&bytes)?;
        let valid = status.is_success() && body["valid"] == true;
        all_valid &= valid;
        results.push(json!({"kind": kind, "name": doc["metadata"]["name"], "status": status.as_u16(), "valid": valid, "response": body}));
    }
    Ok(json!({ "valid": all_valid, "results": results }))
}

// ---------------------------------------------------------------------------
// 3. Minimal Zero-Dependency MCP Server (`rgnix mcp`)
// ---------------------------------------------------------------------------

pub fn run_mcp() -> Result<()> {
    run_mcp_with_guard(&crate::defense::cli::WriteGuard::default())
}

pub fn run_mcp_with_guard(guard: &crate::defense::cli::WriteGuard) -> Result<()> {
    let (stdin, stdout) = (std::io::stdin(), std::io::stdout());
    let (mut reader, mut writer) = (BufReader::new(stdin.lock()), stdout.lock());
    run_mcp_io_with_guard(&mut reader, &mut writer, guard)
}

const MAX_MCP_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
const MAX_MCP_HEADER_LINES: usize = 16;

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
    loop {
        match read_mcp_message(reader) {
            Ok(Some(msg)) => {
                if let Some(reply) = handle_mcp_message_with_guard(&msg, guard) {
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
            "MCP message line exceeds 4 MiB"
        )));
    }
    String::from_utf8(raw)
        .map(Some)
        .map_err(|e| McpReadError::Parse(anyhow::anyhow!("invalid UTF-8 in MCP message: {e}")))
}

fn read_mcp_message(reader: &mut impl BufRead) -> std::result::Result<Option<Value>, McpReadError> {
    let mut content_length: Option<usize> = None;
    let mut header_lines = 0usize;
    loop {
        let Some(line) = read_bounded_line(reader, MAX_MCP_MESSAGE_BYTES)? else {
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
                if length > MAX_MCP_MESSAGE_BYTES {
                    return Err(McpReadError::Parse(anyhow::anyhow!(
                        "MCP message exceeds 4 MiB"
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

pub fn handle_mcp_message(msg: &Value) -> Option<Value> {
    handle_mcp_message_with_guard(msg, &crate::defense::cli::WriteGuard::default())
}

pub fn handle_mcp_message_with_guard(
    msg: &Value,
    guard: &crate::defense::cli::WriteGuard,
) -> Option<Value> {
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    let id = msg.get("id").cloned();
    match method {
        "initialize" => Some(json!({
            "jsonrpc": "2.0", "id": id.unwrap_or(Value::Null),
            "result": {
                "protocolVersion": "2024-11-05", "capabilities": { "tools": {} },
                "serverInfo": { "name": "rgnix-mcp", "version": env!("CARGO_PKG_VERSION") }
            }
        })),
        "notifications/initialized" | "notifications/cancelled" => None,
        "ping" => id.map(|id| json!({"jsonrpc": "2.0", "id": id, "result": {}})),
        "tools/list" => id.map(|id| {
            let mut tools = vec![
                json!({
                    "name": "rgnix_inspect_route",
                    "description": "Inspect a K8s Gateway route contract (backends, Service labels, RGL API, capabilities, TTL, live status). Supports K8s API (k8s_namespace), local manifest, or admin_url.",
                    "inputSchema": { "type": "object", "properties": {
                        "route": {"type": "string"}, "k8s_namespace": {"type": "string"},
                        "manifest_path": {"type": "string"}, "manifest_yaml": {"type": "string"},
                        "admin_url": {"type": "string"}, "token_file": {"type": "string"},
                        "ca_file": {"type": "string"}
                    }}
                }),
                json!({
                    "name": "rgnix_verify_rgl",
                    "description": "Verify Agent RGL script or scriptless declarative params.json rules: strict null-safety, capabilities (incl. allowProxy), TTL/warmup, unit tests, fuzz + fuel, corpus diff & preflight.",
                    "inputSchema": { "type": "object", "properties": {
                        "source": {"type": "string"}, "source_path": {"type": "string"},
                        "params": {"type": "object"}, "contract": {"type": "object"},
                        "strict": {"type": "boolean", "default": true},
                        "fuzz_cases": {"type": "integer", "default": 100, "minimum": 0, "maximum": 1000},
                        "max_fuel_pct": {"type": "number", "default": 50.0},
                        "tests": {"type": "object"}, "before_source": {"type": "string"},
                        "before_params": {"type": "object"}, "corpus": {"type": "array"},
                        "validate_admin_url": {"type": "string"}, "validate_token_file": {"type": "string"},
                        "validate_manifest_yaml": {"type": "string"}
                    }}
                }),
                json!({
                    "name": "rgnix_wait_ready",
                    "description": "Wait for Gateway replicas to converge on expected_sha256 via K8s RoutePolicy.status (preferred single-channel) or legacy admin_url.",
                    "inputSchema": { "type": "object", "required": ["expected_sha256"], "properties": {
                        "k8s_namespace": {"type": "string"}, "route_policy": {"type": "string"},
                        "admin_url": {"type": "string"}, "token_file": {"type": "string"},
                        "expected_sha256": {"type": "string"},
                        "replicas": {"type": "integer", "default": 1},
                        "timeout_seconds": {"type": "integer", "default": 60}, "ca_file": {"type": "string"}
                    }}
                }),
                json!({"name": "rgnix_defense_inspect", "description": "Inspect a K8s SecurityPolicy (rgnix.io/v1beta1) or Standalone defense policy file, merged effective policy, sha256 digest, taint scope, and convergence status.",
                    "inputSchema": {"type": "object", "properties": {"k8s_namespace": {"type": "string"}, "policy": {"type": "string"}, "file_path": {"type": "string"}, "gateway_baseline_path": {"type": "string"}}}}),
                json!({"name": "rgnix_defense_verify", "description": "Verify candidate WAF + honeypot SecurityPolicy: schema, linear-time regexes, locked Gateway non-downgrade check, benign zero-FP and attack corpus checks.",
                    "inputSchema": {"type": "object", "properties": {"policy_yaml": {"type": "string"}, "policy_json": {"type": "object"}, "file_path": {"type": "string"}, "gateway_policy_yaml": {"type": "string"}, "gateway_policy_json": {"type": "object"}, "corpus": {"type": "array"}, "attacks": {"type": "array"}}}}),
                json!({"name": "rgnix_defense_wait", "description": "Wait for Gateway replicas to converge on a SecurityPolicy expected_sha256 via K8s SecurityPolicy.status.",
                    "inputSchema": {"type": "object", "required": ["k8s_namespace", "policy", "expected_sha256"], "properties": {"k8s_namespace": {"type": "string"}, "policy": {"type": "string"}, "expected_sha256": {"type": "string"}, "replicas": {"type": "integer", "default": 1}, "timeout_seconds": {"type": "integer", "default": 60}}}}),
                json!({"name": "rgnix_defense_taint_list", "description": "Inspect live top tainted/trapped/banned sources and gossip peer status via the rgnix Admin API.",
                    "inputSchema": {"type": "object", "required": ["admin_url"], "properties": {"admin_url": {"type": "string"}, "token_file": {"type": "string"}, "ca_file": {"type": "string"}, "limit": {"type": "integer", "default": 100}}}}),
                json!({"name": "rgnix_defense_events", "description": "Query recent redacted WAF/honeypot forensic hit events from the live in-memory ring buffer via the rgnix Admin API.",
                    "inputSchema": {"type": "object", "required": ["admin_url"], "properties": {"admin_url": {"type": "string"}, "token_file": {"type": "string"}, "ca_file": {"type": "string"}, "limit": {"type": "integer", "default": 50}, "route": {"type": "string"}, "action": {"type": "string"}, "ip": {"type": "string"}}}}),
            ];
            if guard.enabled {
                tools.extend([
                    json!({"name": "rgnix_defense_apply", "description": "Write a full validated WAF + honeypot SecurityPolicy to K8s (SSA) or allowlisted Standalone file with CAS, dry-run, downgrade guard, and audit reason.",
                        "inputSchema": {"type": "object", "required": ["reason"], "properties": {"k8s_namespace": {"type": "string"}, "policy": {"type": "string"}, "target_file": {"type": "string"}, "manifest_yaml": {"type": "string"}, "spec": {"type": "object"}, "expected_sha256": {"type": "string"}, "reason": {"type": "string"}, "dry_run": {"type": "boolean", "default": false}, "allow_downgrade": {"type": "boolean", "default": false}}}}),
                    json!({"name": "rgnix_defense_patch", "description": "Atomically patch a SecurityPolicy or Standalone defense policy using typed incremental ops.",
                        "inputSchema": {"type": "object", "required": ["ops", "reason"], "properties": {"k8s_namespace": {"type": "string"}, "policy": {"type": "string"}, "target_file": {"type": "string"}, "ops": {"type": "array"}, "expected_sha256": {"type": "string"}, "reason": {"type": "string"}, "dry_run": {"type": "boolean", "default": false}, "allow_downgrade": {"type": "boolean", "default": false}}}}),
                    json!({"name": "rgnix_defense_rollback", "description": "Roll back a SecurityPolicy or Standalone defense policy to its previous revision (or emergency observe mode).",
                        "inputSchema": {"type": "object", "required": ["reason"], "properties": {"k8s_namespace": {"type": "string"}, "policy": {"type": "string"}, "target_file": {"type": "string"}, "history_dir": {"type": "string"}, "to_sha256": {"type": "string"}, "emergency_observe": {"type": "boolean", "default": false}, "reason": {"type": "string"}}}}),
                    json!({"name": "rgnix_defense_taint_clear", "description": "Emergency untaint/unban a false-positive source IP (or all entries) via the rgnix Admin API, propagating gossip clear and XDP unban.",
                        "inputSchema": {"type": "object", "required": ["admin_url", "reason"], "properties": {"admin_url": {"type": "string"}, "token_file": {"type": "string"}, "ca_file": {"type": "string"}, "ip": {"type": "string"}, "route_hash": {"type": "integer"}, "all": {"type": "boolean", "default": false}, "reason": {"type": "string"}}}}),
                ]);
            }
            json!({
                "jsonrpc": "2.0", "id": id,
                "result": { "tools": tools }
            })
        }),
        "tools/call" => id.map(|id| {
            let name = msg.pointer("/params/name").and_then(Value::as_str).unwrap_or("");
            let args = msg.pointer("/params/arguments").cloned().unwrap_or_else(|| json!({}));
            match dispatch_mcp_tool(name, &args, guard) {
                Ok((val, ok)) => json!({
                    "jsonrpc": "2.0", "id": id,
                    "result": { "content": [{ "type": "text", "text": serde_json::to_string_pretty(&val).unwrap_or_default() }], "isError": !ok }
                }),
                Err(err) => json!({
                    "jsonrpc": "2.0", "id": id,
                    "result": { "content": [{ "type": "text", "text": format!("{err:#}") }], "isError": true }
                }),
            }
        }),
        _ => id.map(|id| json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": format!("method not found: {method}")}})),
    }
}

fn dispatch_mcp_tool(
    name: &str,
    args: &Value,
    guard: &crate::defense::cli::WriteGuard,
) -> Result<(Value, bool)> {
    match name {
        "rgnix_inspect_route" => {
            let route = args["route"].as_str();
            let contract = if let Some(yaml) = args["manifest_yaml"].as_str() {
                inspect_route_from_yaml(yaml, route)?
            } else if let Some(path) = args["manifest_path"].as_str() {
                inspect_route_from_manifest(Path::new(path), route)?
            } else if let Some(ns) = args["k8s_namespace"].as_str() {
                inspect_route_from_k8s(
                    ns,
                    route.context("route is required when using k8s_namespace")?,
                )?
            } else if let Some(url) = args["admin_url"].as_str() {
                inspect_route_from_admin(
                    url,
                    args["token_file"].as_str().map(Path::new),
                    args["ca_file"].as_str().map(Path::new),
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
                super::read_source(Path::new(path))?
            } else if args
                .get("params")
                .and_then(|p| p.get("rules"))
                .is_some_and(|r| !r.is_null())
            {
                String::new()
            } else {
                bail!("provide source, source_path, or declarative params.rules");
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
                fuzz_cases: args["fuzz_cases"].as_u64().unwrap_or(100) as usize,
                max_fuel_pct: args["max_fuel_pct"].as_f64().unwrap_or(50.0),
                before_source: args["before_source"].as_str().map(str::to_owned),
                before_params: args.get("before_params").filter(|v| !v.is_null()).cloned(),
                corpus: args
                    .get("corpus")
                    .filter(|v| !v.is_null())
                    .cloned()
                    .map(serde_json::from_value)
                    .transpose()?,
                validate_admin_url: args["validate_admin_url"].as_str().map(str::to_owned),
                validate_token_file: args["validate_token_file"].as_str().map(PathBuf::from),
                validate_ca_file: args["validate_ca_file"].as_str().map(PathBuf::from),
                validate_manifest_yaml: args["validate_manifest_yaml"].as_str().map(str::to_owned),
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
                let policy = args["route_policy"]
                    .as_str()
                    .context("route_policy is required when using k8s_namespace")?;
                let min_replicas = args["replicas"].as_u64().unwrap_or(1) as usize;
                let res = wait_ready_from_k8s(ns, policy, expected, min_replicas, timeout)?;
                return Ok((res, true));
            }
            crate::fleet::WaitOptions {
                admin_url: args["admin_url"]
                    .as_str()
                    .context("provide k8s_namespace+route_policy or admin_url+token_file")?
                    .to_owned(),
                token_file: PathBuf::from(
                    args["token_file"]
                        .as_str()
                        .context("token_file is required with admin_url")?,
                ),
                expected_sha256: expected.to_owned(),
                replicas: args["replicas"].as_u64().unwrap_or(2) as usize,
                timeout_seconds: timeout,
                ca_file: args["ca_file"].as_str().map(PathBuf::from),
            }
            .run()?;
            Ok((json!({"converged": true, "mode": "admin_url"}), true))
        }
        "rgnix_defense_inspect"
        | "rgnix_defense_verify"
        | "rgnix_defense_wait"
        | "rgnix_defense_taint_list"
        | "rgnix_defense_events"
        | "rgnix_defense_apply"
        | "rgnix_defense_patch"
        | "rgnix_defense_rollback"
        | "rgnix_defense_taint_clear" => dispatch_defense_mcp_tool(name, args, guard),
        other => bail!("unknown MCP tool {other}"),
    }
}

fn dispatch_defense_mcp_tool(
    name: &str,
    args: &Value,
    guard: &crate::defense::cli::WriteGuard,
) -> Result<(Value, bool)> {
    use crate::defense::{DefensePolicy, cli};
    use crate::gateway::security_policy::{SECURITY_POLICY_KIND, Spec as K8sSpec};
    let req_s = |k: &str| args[k].as_str().with_context(|| format!("{k} required"));
    let parse_json = |o: &Value| -> Result<DefensePolicy> {
        if o.get("kind").and_then(Value::as_str) == Some(SECURITY_POLICY_KIND) {
            Ok(serde_json::from_value::<K8sSpec>(o["spec"].clone())?.to_defense_policy())
        } else {
            Ok(serde_json::from_value(o.clone())?)
        }
    };
    let samples = |k: &str| -> Result<Vec<cli::CorpusSample>> {
        Ok(args
            .get(k)
            .filter(|v| !v.is_null())
            .cloned()
            .map(serde_json::from_value)
            .transpose()?
            .unwrap_or_default())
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
                cli::inspect_file(
                    Path::new(p),
                    args["gateway_baseline_path"].as_str().map(Path::new),
                )?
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
            let r = if let Some(y) = args["policy_yaml"].as_str() {
                let m = cli::parse_policy_documents(y)?;
                cli::verify_manifest(&m, gw.as_ref(), &corpus, &attacks)
            } else if let Some(p) = args["file_path"].as_str() {
                let m = cli::load_policy_manifest(Path::new(p))?;
                cli::verify_manifest(&m, gw.as_ref(), &corpus, &attacks)
            } else if let Some(o) = args.get("policy_json").filter(|v| !v.is_null()) {
                cli::verify_policy(&parse_json(o)?, gw.as_ref(), &corpus, &attacks)
            } else {
                bail!("provide policy_yaml, policy_json, or file_path");
            };
            let ok = r.ok;
            Ok((serde_json::to_value(r)?, ok))
        }
        "rgnix_defense_taint_list" => Ok((
            cli::admin_taint_list(
                req_s("admin_url")?,
                args["token_file"].as_str().map(Path::new),
                args["ca_file"].as_str().map(Path::new),
                args["limit"].as_u64().unwrap_or(100) as usize,
            )?,
            true,
        )),
        "rgnix_defense_events" => Ok((
            cli::admin_defense_events(
                req_s("admin_url")?,
                args["token_file"].as_str().map(Path::new),
                args["ca_file"].as_str().map(Path::new),
                args["limit"].as_u64().unwrap_or(50) as usize,
                args["route"].as_str(),
                args["action"].as_str(),
                args["ip"].as_str(),
            )?,
            true,
        )),
        "rgnix_defense_taint_clear" => {
            let _rsn = req_write()?;
            Ok((
                cli::admin_taint_clear(
                    req_s("admin_url")?,
                    args["token_file"].as_str().map(Path::new),
                    args["ca_file"].as_str().map(Path::new),
                    args["ip"].as_str(),
                    args["route_hash"].as_u64(),
                    args["all"].as_bool().unwrap_or(false),
                )?,
                true,
            ))
        }
        "rgnix_defense_wait" => Ok((
            cli::wait_k8s(
                req_s("k8s_namespace")?,
                req_s("policy")?,
                req_s("expected_sha256")?,
                args["replicas"].as_u64().unwrap_or(1) as usize,
                args["timeout_seconds"].as_u64().unwrap_or(60),
            )?,
            true,
        )),
        "rgnix_defense_apply" => {
            let rsn = req_write()?;
            let res = if let Some(f) = args["target_file"].as_str() {
                let cand = if let Some(y) = args["manifest_yaml"].as_str() {
                    cli::parse_policy_document(y)?.0
                } else if let Some(v) = args.get("spec").filter(|v| !v.is_null()) {
                    parse_json(v)?
                } else {
                    bail!("provide spec or manifest_yaml");
                };
                cli::apply_to_file(Path::new(f), &cand, guard, exp, dry, down, None)?
            } else if let Some(ns) = args["k8s_namespace"].as_str() {
                let (pn, spec) = if let Some(y) = args["manifest_yaml"].as_str() {
                    let obj = cli::parse_policy_document(y)?
                        .1
                        .context("manifest_yaml must be SecurityPolicy")?;
                    let pn = args["policy"]
                        .as_str()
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

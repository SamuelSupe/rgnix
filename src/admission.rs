use crate::runtime::http::{Handler, Session as ServerSession};
use crate::{diagnostics::read_json, runtime::Shared};
use async_trait::async_trait;
use serde_json::{Value, json};
use std::sync::Arc;

/// Context supplied to [`AdmissionHook::validate`] after built-in validation passes.
#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct AdmissionContext<'a> {
    pub path: &'a str,
    pub kind: &'a str,
    pub group: &'a str,
    pub operation: &'a str,
    pub namespace: Option<&'a str>,
    pub username: Option<&'a str>,
    pub object: &'a Value,
    pub old_object: &'a Value,
}

/// Decision returned by [`AdmissionHook::validate`].
#[derive(Clone, Debug)]
pub enum AdmissionDecision {
    Allow { warnings: Vec<String> },
    Deny { code: u16, message: String },
}

/// Pluggable validating admission hook invoked after `rgnix`'s built-in K8s validation passes.
#[async_trait]
pub trait AdmissionHook: Send + Sync {
    async fn validate(&self, ctx: &AdmissionContext<'_>, shared: &Arc<Shared>)
    -> AdmissionDecision;
}

pub struct Admission {
    pub shared: Arc<Shared>,
    pub controller_user: Option<String>,
    pub hook: Option<Arc<dyn AdmissionHook>>,
}
#[async_trait]
impl Handler for Admission {
    async fn response(&self, session: &mut ServerSession) -> http::Response<Vec<u8>> {
        let path = session.req_header().uri.path().to_owned();
        if !matches!(path.as_str(), "/admission/ingress" | "/admission/gateway") {
            return reply(404, json!({"error":"unknown admission endpoint"}));
        }
        let input: Value = match read_json(session).await {
            Ok(v) => v,
            Err((status, value)) => return reply(status, value),
        };
        let request = &input["request"];
        let Some(uid) = request["uid"].as_str() else {
            return reply(
                400,
                json!({"error":"AdmissionReview request.uid is required"}),
            );
        };
        let result = self.validate(&path, request).await;
        let (allowed, code, message, warnings) = match result {
            Ok(value) => (true, 200, "accepted".to_owned(), value),
            Err((code, error)) => (false, code, error, vec![]),
        };
        let audit = self.shared.audit.clone();
        let version = self.shared.snapshot.load().version;
        let actor = request["userInfo"]["username"]
            .as_str()
            .unwrap_or("admission")
            .to_owned();
        let op = format!(
            "admission/{}/{}",
            request["operation"].as_str().unwrap_or("unknown"),
            request["kind"]["kind"].as_str().unwrap_or("unknown")
        );
        let outcome = if allowed { "allowed" } else { "denied" }.to_owned();
        let detail = (!allowed).then(|| message.clone());
        let sync = !allowed;
        if let Err(e) = tokio::task::spawn_blocking(move || {
            let rec = crate::audit::AuditRecord::new(&actor, &op, version, &outcome, sync)
                .with_detail(detail.as_deref());
            audit.record_event(&rec)
        })
        .await
        .map_err(|e| anyhow::anyhow!("admission audit task join error: {e}"))
        .and_then(|r| r)
        {
            log::error!("admission audit: {e}");
        }
        reply(
            200,
            json!({"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","response":{"uid":uid,"allowed":allowed,"status":{"code":code,"message":message},"warnings":warnings}}),
        )
    }
}
impl Admission {
    fn is_managed(
        &self,
        gateway: bool,
        value: &Value,
        prefix: &str,
    ) -> Result<bool, (u16, String)> {
        if gateway {
            let candidate = serde_json::from_value(value.clone())
                .map_err(|_| (400, format!("invalid {prefix}Gateway resource")))?;
            crate::gateway::managed(&self.shared, &candidate)
        } else {
            let candidate = serde_json::from_value(value.clone())
                .map_err(|_| (400, format!("invalid {prefix}Ingress")))?;
            crate::ingress::managed(&self.shared, &candidate)
        }
        .map_err(|error| (503, error.to_string()))
    }
    pub(crate) async fn validate(
        &self,
        path: &str,
        request: &Value,
    ) -> Result<Vec<String>, (u16, String)> {
        let is_gateway_resource = (request["kind"]["group"] == "gateway.networking.k8s.io"
            && matches!(
                request["kind"]["kind"].as_str(),
                Some(
                    "Gateway"
                        | "HTTPRoute"
                        | "GRPCRoute"
                        | "TLSRoute"
                        | "TCPRoute"
                        | "BackendTLSPolicy"
                        | "ReferenceGrant"
                )
            ))
            || (request["kind"]["group"] == crate::gateway::route_policy::POLICY_GROUP
                && request["kind"]["kind"] == crate::gateway::route_policy::POLICY_KIND
                && request["kind"]["version"]
                    .as_str()
                    .is_none_or(crate::gateway::route_policy::is_supported_version))
            || (request["kind"]["group"] == crate::gateway::security_policy::SECURITY_POLICY_GROUP
                && request["kind"]["kind"]
                    == crate::gateway::security_policy::SECURITY_POLICY_KIND
                && request["kind"]["version"]
                    .as_str()
                    .is_none_or(|v| v == crate::gateway::security_policy::SECURITY_POLICY_VERSION))
            || (request["kind"]["group"] == crate::gateway::proxy_config::PROXY_CONFIG_GROUP
                && request["kind"]["kind"] == crate::gateway::proxy_config::PROXY_CONFIG_KIND
                && request["kind"]["version"]
                    .as_str()
                    .is_none_or(|v| v == crate::gateway::proxy_config::PROXY_CONFIG_VERSION))
            || (request["kind"]["group"] == "" && request["kind"]["kind"] == "ConfigMap");
        let is_ingress_resource =
            request["kind"]["group"] == "networking.k8s.io" && request["kind"]["kind"] == "Ingress";
        let gateway = match path {
            "/admission/gateway" if is_gateway_resource => true,
            "/admission/ingress" if is_ingress_resource => false,
            _ => return Err((400, "unsupported admission resource".into())),
        };
        if request["operation"] == "DELETE" {
            if let Some(hook) = &self.hook {
                let old = &request["oldObject"];
                let ctx = AdmissionContext {
                    path,
                    kind: request["kind"]["kind"].as_str().unwrap_or(""),
                    group: request["kind"]["group"].as_str().unwrap_or(""),
                    operation: "DELETE",
                    namespace: old["metadata"]["namespace"]
                        .as_str()
                        .or_else(|| request["namespace"].as_str()),
                    username: request["userInfo"]["username"].as_str(),
                    object: old,
                    old_object: old,
                };
                match hook.validate(&ctx, &self.shared).await {
                    AdmissionDecision::Allow { warnings } => return Ok(warnings),
                    AdmissionDecision::Deny { code, message } => {
                        return Err((code.clamp(400, 599), message));
                    }
                }
            }
            return Ok(vec![]);
        }
        if !matches!(request["operation"].as_str(), Some("CREATE" | "UPDATE")) {
            return Err((400, "unsupported admission operation".into()));
        }
        let mut object = request["object"].clone();
        if object["metadata"]["namespace"].is_null() {
            object["metadata"]["namespace"] = request["namespace"].clone();
        }
        if !self.is_managed(gateway, &object, "")? {
            return Ok(vec![]);
        }
        let old = &request["oldObject"];
        let previously_selected = !old.is_null() && self.is_managed(gateway, old, "previous ")?;
        let controlled = ["rgnix.io/rollout-state", "rgnix.io/rolled-back-revision"];
        let changed = controlled.iter().any(|key| {
            old["metadata"]["annotations"][key] != request["object"]["metadata"]["annotations"][key]
                || (!previously_selected && !object["metadata"]["annotations"][key].is_null())
        });
        if changed {
            if self
                .controller_user
                .as_ref()
                .is_none_or(|name| request["userInfo"]["username"].as_str() != Some(name))
            {
                return Err((
                    403,
                    "rollout progress is controller-owned; use the authorized rollout API".into(),
                ));
            }
            let mut previous = old["metadata"]["annotations"].clone();
            let mut next = request["object"]["metadata"]["annotations"].clone();
            for key in controlled {
                if let Some(values) = previous.as_object_mut() {
                    values.remove(key);
                }
                if let Some(values) = next.as_object_mut() {
                    values.remove(key);
                }
            }
            // A controller must still retract/roll back traffic when an unrelated application edit is invalid.
            if old["spec"] == request["object"]["spec"] && previous == next {
                return Ok(vec![]);
            }
        }
        let _permit = self
            .shared
            .admission_validations
            .try_acquire()
            .map_err(|_| (429, "validation capacity exhausted; retry".into()))?;
        let object_for_hook = object.clone();
        let shared = self.shared.clone();
        let result = tokio::task::spawn_blocking(move || {
            if gateway {
                crate::gateway::validate(&shared, serde_json::from_value(object)?)
            } else {
                crate::ingress::validate(&shared, serde_json::from_value(object)?)
            }
        })
        .await
        .map_err(|_| (500, "validation task failed".into()))?
        .map_err(|e| (422, e.to_string()))?;
        if result["valid"] != true {
            return Err((422, result["errors"].to_string()));
        }
        let mut warnings: Vec<String> = result["warnings"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|w| w.to_string())
            .collect();
        if let Some(hook) = &self.hook {
            let ctx = AdmissionContext {
                path,
                kind: request["kind"]["kind"].as_str().unwrap_or(""),
                group: request["kind"]["group"].as_str().unwrap_or(""),
                operation: request["operation"].as_str().unwrap_or(""),
                namespace: object_for_hook["metadata"]["namespace"]
                    .as_str()
                    .or_else(|| request["namespace"].as_str()),
                username: request["userInfo"]["username"].as_str(),
                object: &object_for_hook,
                old_object: old,
            };
            match hook.validate(&ctx, &self.shared).await {
                AdmissionDecision::Allow {
                    warnings: extra_warnings,
                } => warnings.extend(extra_warnings),
                AdmissionDecision::Deny { code, message } => {
                    return Err((if code == 0 { 403 } else { code }, message));
                }
            }
        }
        Ok(warnings)
    }
}
fn reply(status: u16, body: Value) -> http::Response<Vec<u8>> {
    http::Response::builder()
        .status(status)
        .header("Content-Type", "application/json")
        .body(serde_json::to_vec(&body).unwrap())
        .unwrap()
}
pub(crate) mod tls;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway::{
        Options, PreviewInput,
        controller::Resources,
        references::test_fixtures::{basic_gateway_resources, obj as dyn_obj},
    };
    use crate::model::{Listener, RuntimeSnapshot};

    fn setup_gateway_parts() -> (Arc<Shared>, Resources, Options) {
        let shared = Shared::for_test(RuntimeSnapshot::empty(vec![
            Listener::for_test("127.0.0.1:8080", false),
            Listener::for_test("127.0.0.1:8443", true),
        ]));
        let mut resources = basic_gateway_resources("app", "app", "10.0.0.10");
        resources.insert(
            "HTTPRoute".into(),
            vec![
                dyn_obj(json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "HTTPRoute",
                    "metadata": {"name": "checkout", "namespace": "app", "uid": "rt-1"},
                    "spec": {
                        "parentRefs": [{"name": "edge", "namespace": "edge"}],
                        "rules": [{"backendRefs": [{"name": "app", "port": 80}]}]
                    }
                })),
                dyn_obj(json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "HTTPRoute",
                    "metadata": {"name": "foreign", "namespace": "app", "uid": "rt-2"},
                    "spec": {
                        "parentRefs": [{"name": "other-gw", "namespace": "other"}],
                        "rules": [{"backendRefs": [{"name": "app", "port": 80}]}]
                    }
                })),
            ],
        );
        let options = Options::for_test();
        *shared.gateway_preview.lock().unwrap() =
            Some(PreviewInput::for_test(options.clone(), resources.clone()));
        (shared, resources, options)
    }

    fn setup_gateway_shared() -> Arc<Shared> {
        setup_gateway_parts().0
    }

    #[tokio::test]
    async fn gateway_admission_validates_route_policy_and_skips_foreign_targets() {
        let admission = Admission {
            shared: setup_gateway_shared(),
            controller_user: None,
            hook: None,
        };
        let valid_v1beta1 = json!({
            "uid": "u0",
            "kind": {"group": "rgnix.io", "version": "v1beta1", "kind": "RoutePolicy"},
            "operation": "CREATE",
            "namespace": "app",
            "object": {
                "apiVersion": "rgnix.io/v1beta1",
                "kind": "RoutePolicy",
                "metadata": {"name": "ok-policy-beta", "namespace": "app"},
                "spec": {
                    "targetRefs": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": "checkout"}],
                    "rateLimit": {"local": {"requestsPerSecond": 50, "burst": 100}}
                }
            }
        });
        let beta_warnings = admission
            .validate("/admission/gateway", &valid_v1beta1)
            .await
            .unwrap();
        assert!(
            beta_warnings.is_empty(),
            "v1beta1 should emit no deprecation warning: {beta_warnings:?}"
        );

        let valid_req = json!({
            "uid": "u1",
            "kind": {"group": "rgnix.io", "version": "v1alpha1", "kind": "RoutePolicy"},
            "operation": "CREATE",
            "namespace": "app",
            "object": {
                "apiVersion": "rgnix.io/v1alpha1",
                "kind": "RoutePolicy",
                "metadata": {"name": "ok-policy", "namespace": "app"},
                "spec": {
                    "targetRefs": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": "checkout"}],
                    "rateLimit": {"local": {"requestsPerSecond": 50, "burst": 100}}
                }
            }
        });
        let alpha_warnings = admission
            .validate("/admission/gateway", &valid_req)
            .await
            .unwrap();
        assert!(
            alpha_warnings.iter().any(|w| w.contains("v1beta1")),
            "deprecated v1alpha1 should emit v1beta1 migration warning: {alpha_warnings:?}"
        );

        let unsupported_version = json!({
            "uid": "u-bad-ver",
            "kind": {"group": "rgnix.io", "version": "v99", "kind": "RoutePolicy"},
            "operation": "CREATE",
            "namespace": "app",
            "object": {
                "apiVersion": "rgnix.io/v99",
                "kind": "RoutePolicy",
                "metadata": {"name": "future-policy", "namespace": "app"},
                "spec": {
                    "targetRefs": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": "checkout"}]
                }
            }
        });
        let ver_err = admission
            .validate("/admission/gateway", &unsupported_version)
            .await
            .unwrap_err();
        assert_eq!(ver_err.0, 400);

        // RoutePolicy enabling proxy cache without --cache-dir fails on the target route;
        // admission must catch and reject it instead of returning allowed=true.
        let bad_cache_req = json!({
            "uid": "u2",
            "kind": {"group": "rgnix.io", "version": "v1alpha1", "kind": "RoutePolicy"},
            "operation": "CREATE",
            "namespace": "app",
            "object": {
                "apiVersion": "rgnix.io/v1alpha1",
                "kind": "RoutePolicy",
                "metadata": {"name": "bad-cache", "namespace": "app"},
                "spec": {
                    "targetRefs": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": "checkout"}],
                    "cache": {"enabled": true, "valid": {"200": "30s"}}
                }
            }
        });
        let err = admission
            .validate("/admission/gateway", &bad_cache_req)
            .await
            .unwrap_err();
        assert_eq!(err.0, 422);
        assert!(err.1.contains("--cache-dir"), "unexpected error: {}", err.1);

        // RoutePolicy targeting a route bound to another Gateway must be ignored by this controller.
        let foreign_req = json!({
            "uid": "u3",
            "kind": {"group": "rgnix.io", "version": "v1alpha1", "kind": "RoutePolicy"},
            "operation": "CREATE",
            "namespace": "app",
            "object": {
                "apiVersion": "rgnix.io/v1alpha1",
                "kind": "RoutePolicy",
                "metadata": {"name": "foreign-policy", "namespace": "app"},
                "spec": {
                    "targetRefs": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": "foreign"}],
                    "cache": {"enabled": true}
                }
            }
        });
        assert!(
            admission
                .validate("/admission/gateway", &foreign_req)
                .await
                .is_ok()
        );

        // Endpoint isolation: RoutePolicy must be rejected on /admission/ingress.
        let wrong_ep = admission
            .validate("/admission/ingress", &valid_req)
            .await
            .unwrap_err();
        assert_eq!(wrong_ep.0, 400);
    }

    #[tokio::test]
    async fn gateway_configmap_admission_service_tags_weight0_and_kill_switch() {
        let (shared, mut resources, options) = setup_gateway_parts();
        let svc = |name: &str, uid: &str, labels: Value| {
            dyn_obj(json!({
                "apiVersion": "v1", "kind": "Service",
                "metadata": {"name": name, "namespace": "app", "uid": uid, "labels": labels},
                "spec": {"ports": [{"port": 8080, "targetPort": 8080}]}
            }))
        };
        let ep = |name: &str, uid: &str, ip: &str| {
            dyn_obj(json!({
                "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice",
                "metadata": {"name": format!("{name}-ep"), "namespace": "app",
                    "labels": {"kubernetes.io/service-name": name},
                    "ownerReferences": [{"apiVersion": "v1", "kind": "Service", "name": name, "uid": uid}]},
                "addressType": "IPv4", "ports": [{"port": 8080}],
                "endpoints": [{"addresses": [ip], "conditions": {"ready": true}}]
            }))
        };
        resources.insert("Service".into(), vec![
            svc("query-v1", "svc-v1", json!({"app.kubernetes.io/version": "v1.59.1", "rgnix.io/variant": "baseline", "rgnix.io/git-sha": "4f38c28"})),
            svc("query-v2", "svc-v2", json!({"app.kubernetes.io/version": "v1.59.2", "rgnix.io/variant": "candidate-v2"})),
        ]);
        resources.insert(
            "EndpointSlice".into(),
            vec![
                ep("query-v1", "svc-v1", "10.0.0.11"),
                ep("query-v2", "svc-v2", "10.0.0.12"),
            ],
        );
        resources.insert("HTTPRoute".into(), vec![dyn_obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute",
            "metadata": {"name": "query-node", "namespace": "app", "uid": "rt-query"},
            "spec": {"parentRefs": [{"name": "edge", "namespace": "edge"}],
                "rules": [{"backendRefs": [{"name": "query-v1", "port": 8080, "weight": 100}, {"name": "query-v2", "port": 8080, "weight": 0}]}]}
        }))]);
        resources.insert("RoutePolicy".into(), vec![dyn_obj(json!({
            "apiVersion": "rgnix.io/v1beta1", "kind": "RoutePolicy",
            "metadata": {"name": "query-policy", "namespace": "app", "uid": "rp-query"},
            "spec": {
                "targetRefs": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": "query-node"}],
                "traffic": {"revision": "exp-001", "maxExperimentTtl": "2h",
                    "backends": [{"service": "query-v1:8080", "weight": 100}, {"service": "query-v2:8080", "weight": 0}]},
                "script": {
                    "configMapRef": "query-rgl", "key": "route.rgl",
                    "configRef": {"configMapRef": "query-rgl", "key": "params.json"},
                    "strictNullCheck": true, "onError": "failOpen",
                    "capabilities": {"allowReply": false, "allowPathRewrite": false, "allowMirror": true, "maxMirrorsPerRequest": 2, "protectedHeaders": ["authorization"]}
                }
            }
        }))]);
        let exp_1h = (chrono::Utc::now() + chrono::Duration::seconds(3600)).to_rfc3339();
        let valid_cm = json!({
            "apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": "query-rgl", "namespace": "app", "uid": "cm-1"},
            "data": {
                "route.rgl": "function on_request()\n if backend.healthy(\"query-v2:8080\") then route.add_mirror(\"query-v2:8080\") end\n return route.pass()\nend\n",
                "params.json": format!("{{\"enabled\": true, \"mode\": \"shadow\", \"expires_at\": \"{exp_1h}\"}}")
            }
        });
        resources.insert("ConfigMap".into(), vec![dyn_obj(valid_cm.clone())]);

        let preview_input = PreviewInput::for_test(options.clone(), resources.clone());
        let mut build_history = crate::gateway::build::History::default();
        build_history.strict.insert("rt-query".into());
        let (built, _) = crate::gateway::build::build(&resources, &options, &shared, build_history);
        let route = built
            .snapshot
            .hosts
            .iter()
            .flat_map(|h| &h.routes)
            .find(|r| r.id.starts_with("app/query-node:"))
            .expect("route built");
        assert!(
            route.allowed_backends.contains_key("query-v1:8080")
                && route.allowed_backends.contains_key("query-v2:8080")
        );
        let v1_tags = &built.snapshot.backends[&route.allowed_backends["query-v1:8080"]].tags;
        assert_eq!(
            (
                v1_tags.variant.as_deref(),
                v1_tags.version.as_deref(),
                v1_tags.commit.as_deref()
            ),
            (Some("baseline"), Some("v1.59.1"), Some("4f38c28"))
        );
        assert_eq!(
            built.snapshot.backends[&route.allowed_backends["query-v2:8080"]]
                .tags
                .variant
                .as_deref(),
            Some("candidate-v2")
        );
        assert!(!route.settings.experiment.experiments_disabled);

        // Gateway Kill Switch
        let mut kill_res = resources.clone();
        kill_res.upsert("Gateway", dyn_obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway",
            "metadata": {"name": "edge", "namespace": "edge", "uid": "gw-1", "annotations": {"rgnix.io/experiments-disabled": "true"}},
            "spec": {"gatewayClassName": "rgnix", "listeners": [{"name": "http", "protocol": "HTTP", "port": 80, "allowedRoutes": {"namespaces": {"from": "All"}}}]}
        })));
        let mut kill_hist = crate::gateway::build::History::default();
        kill_hist.strict.insert("rt-query".into());
        let (killed, _) = crate::gateway::build::build(&kill_res, &options, &shared, kill_hist);
        assert!(
            killed
                .snapshot
                .hosts
                .iter()
                .flat_map(|h| &h.routes)
                .find(|r| r.id.starts_with("app/query-node:"))
                .unwrap()
                .settings
                .experiment
                .experiments_disabled
        );

        // ConfigMap Admission Webhook
        *shared.gateway_preview.lock().unwrap() = Some(preview_input);
        let admission = Admission {
            shared: shared.clone(),
            controller_user: None,
            hook: None,
        };
        let cm_review = |uid: &str, obj: Value| json!({"uid": uid, "kind": {"group": "", "version": "v1", "kind": "ConfigMap"}, "operation": "UPDATE", "namespace": "app", "object": obj});

        assert!(
            admission
                .validate("/admission/gateway", &cm_review("cm-ok", valid_cm))
                .await
                .is_ok()
        );

        let bad_rgl = admission.validate("/admission/gateway", &cm_review("cm-bad-rgl", json!({
            "apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "query-rgl", "namespace": "app"},
            "data": {"route.rgl": "function on_request()\n local h = req.header(\"x\")\n if str.starts_with(h, \"a\") then return route.pass() end\n return route.pass()\nend", "params.json": format!("{{\"enabled\": true, \"expires_at\": \"{exp_1h}\"}}")}
        }))).await.unwrap_err();
        assert_eq!(bad_rgl.0, 422);
        assert!(bad_rgl.1.contains("RGL_NULLABLE_USE"));

        let missing_ttl = admission.validate("/admission/gateway", &cm_review("cm-no-ttl", json!({
            "apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "query-rgl", "namespace": "app"},
            "data": {"route.rgl": "function on_request() return route.pass() end", "params.json": "{\"enabled\": true}"}
        }))).await.unwrap_err();
        assert_eq!(missing_ttl.0, 422);
        assert!(missing_ttl.1.contains("maxExperimentTtl"));

        let over_ttl = admission.validate("/admission/gateway", &cm_review("cm-over-ttl", json!({
            "apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "query-rgl", "namespace": "app"},
            "data": {"route.rgl": "function on_request() return route.pass() end", "params.json": "{\"enabled\": true, \"expires_at\": \"2099-01-01T00:00:00Z\"}"}
        }))).await.unwrap_err();
        assert_eq!(over_ttl.0, 422);
        assert!(over_ttl.1.contains("maxExperimentTtl"));

        assert!(admission.validate("/admission/gateway", &cm_review("cm-unrelated", json!({
            "apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "other-app-config", "namespace": "app"}, "data": {"foo": "bar"}
        }))).await.is_ok());
    }

    #[tokio::test]
    async fn gateway_admission_validates_security_policy_create_and_update() {
        let admission = Admission {
            shared: setup_gateway_shared(),
            controller_user: None,
            hook: None,
        };
        // Valid Gateway-targeted SecurityPolicy in `edge` (even though watchNamespaces=["app"]).
        let valid_gw_sp = json!({
            "uid": "sp-gw-ok",
            "kind": {"group": "rgnix.io", "version": "v1beta1", "kind": "SecurityPolicy"},
            "operation": "CREATE",
            "namespace": "edge",
            "object": {
                "apiVersion": "rgnix.io/v1beta1",
                "kind": "SecurityPolicy",
                "metadata": {"name": "gw-waf", "namespace": "edge"},
                "spec": {
                    "targetRefs": [{"group": "gateway.networking.k8s.io", "kind": "Gateway", "name": "edge"}],
                    "mode": "enforce"
                }
            }
        });
        assert!(
            admission
                .validate("/admission/gateway", &valid_gw_sp)
                .await
                .is_ok()
        );

        // Broken Gateway-targeted SecurityPolicy (missing decoy ConfigMap) must be rejected with 422!
        let bad_gw_sp = json!({
            "uid": "sp-gw-bad",
            "kind": {"group": "rgnix.io", "version": "v1beta1", "kind": "SecurityPolicy"},
            "operation": "UPDATE",
            "namespace": "edge",
            "object": {
                "apiVersion": "rgnix.io/v1beta1",
                "kind": "SecurityPolicy",
                "metadata": {"name": "gw-waf", "namespace": "edge"},
                "spec": {
                    "targetRefs": [{"group": "gateway.networking.k8s.io", "kind": "Gateway", "name": "edge"}],
                    "mode": "enforce",
                    "deception": {
                        "decoys": [{
                            "name": "env",
                            "matchPaths": ["/.env"],
                            "bodyConfigMapRef": {"name": "missing-cm", "key": "body.txt"}
                        }]
                    }
                }
            }
        });
        let err = admission
            .validate("/admission/gateway", &bad_gw_sp)
            .await
            .unwrap_err();
        assert_eq!(err.0, 422, "expected 422 rejection: {err:?}");

        // Valid route-targeted SecurityPolicy in `app` is accepted; invalid mode is rejected.
        let valid_route_sp = json!({
            "uid": "sp-rt-ok",
            "kind": {"group": "rgnix.io", "version": "v1beta1", "kind": "SecurityPolicy"},
            "operation": "CREATE",
            "namespace": "app",
            "object": {
                "apiVersion": "rgnix.io/v1beta1",
                "kind": "SecurityPolicy",
                "metadata": {"name": "rt-waf", "namespace": "app"},
                "spec": {
                    "targetRefs": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": "checkout"}],
                    "mode": "observe"
                }
            }
        });
        assert!(
            admission
                .validate("/admission/gateway", &valid_route_sp)
                .await
                .is_ok()
        );

        let bad_route_sp = json!({
            "uid": "sp-rt-bad",
            "kind": {"group": "rgnix.io", "version": "v1beta1", "kind": "SecurityPolicy"},
            "operation": "CREATE",
            "namespace": "app",
            "object": {
                "apiVersion": "rgnix.io/v1beta1",
                "kind": "SecurityPolicy",
                "metadata": {"name": "rt-waf-bad", "namespace": "app"},
                "spec": {
                    "targetRefs": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": "checkout"}],
                    "mode": "not-a-valid-mode"
                }
            }
        });
        let err = admission
            .validate("/admission/gateway", &bad_route_sp)
            .await
            .unwrap_err();
        assert_eq!(err.0, 422);

        // Endpoint isolation: SecurityPolicy rejected on /admission/ingress.
        let wrong_ep = admission
            .validate("/admission/ingress", &valid_route_sp)
            .await
            .unwrap_err();
        assert_eq!(wrong_ep.0, 400);
    }
}

use crate::runtime::http::{Handler, Session as ServerSession};
use crate::{diagnostics::read_json, runtime::Shared};
use async_trait::async_trait;
use serde_json::{Value, json};
use std::sync::Arc;

pub struct Admission {
    pub shared: Arc<Shared>,
    pub controller_user: Option<String>,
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
    async fn validate(&self, path: &str, request: &Value) -> Result<Vec<String>, (u16, String)> {
        let is_gateway_resource = (request["kind"]["group"] == "gateway.networking.k8s.io"
            && matches!(
                request["kind"]["kind"].as_str(),
                Some("Gateway" | "HTTPRoute" | "GRPCRoute")
            ))
            || (request["kind"]["group"] == crate::gateway::route_policy::POLICY_GROUP
                && request["kind"]["kind"] == crate::gateway::route_policy::POLICY_KIND
                && request["kind"]["version"]
                    .as_str()
                    .is_none_or(crate::gateway::route_policy::is_supported_version));
        let is_ingress_resource =
            request["kind"]["group"] == "networking.k8s.io" && request["kind"]["kind"] == "Ingress";
        let gateway = match path {
            "/admission/gateway" if is_gateway_resource => true,
            "/admission/ingress" if is_ingress_resource => false,
            _ => return Err((400, "unsupported admission resource".into())),
        };
        if request["operation"] == "DELETE" {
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
        Ok(result["warnings"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|w| w.to_string())
            .collect())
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
    use crate::gateway::{Options, PreviewInput, controller::Resources};
    use crate::model::{Listener, RuntimeSnapshot};
    use kube::core::DynamicObject;
    use std::net::SocketAddr;

    fn dyn_obj(value: Value) -> Arc<DynamicObject> {
        Arc::new(serde_json::from_value(value).unwrap())
    }

    fn setup_gateway_shared() -> Arc<Shared> {
        let listeners = vec![
            Listener {
                address: "127.0.0.1:8080".parse::<SocketAddr>().unwrap(),
                tls: false,
                http2: true,
                proxy_protocol: false,
                proxy_trusted: vec![],
                tls_policy: Default::default(),
            },
            Listener {
                address: "127.0.0.1:8443".parse::<SocketAddr>().unwrap(),
                tls: true,
                http2: true,
                proxy_protocol: false,
                proxy_trusted: vec![],
                tls_policy: Default::default(),
            },
        ];
        let shared = Shared::for_test(RuntimeSnapshot::empty(listeners));
        let mut resources = Resources::new();
        resources.insert(
            "GatewayClass".into(),
            vec![dyn_obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "GatewayClass",
                "metadata": {"name": "edge", "uid": "gc-1"},
                "spec": {"controllerName": "rgnix.io/gateway-controller"}
            }))],
        );
        resources.insert(
            "Gateway".into(),
            vec![dyn_obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "Gateway",
                "metadata": {"name": "edge", "namespace": "edge", "uid": "gw-1"},
                "spec": {
                    "gatewayClassName": "edge",
                    "listeners": [{
                        "name": "http",
                        "protocol": "HTTP",
                        "port": 80,
                        "allowedRoutes": {"namespaces": {"from": "All"}}
                    }]
                }
            }))],
        );
        resources.insert(
            "Service".into(),
            vec![dyn_obj(json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "app", "namespace": "app", "uid": "svc-1"},
                "spec": {"ports": [{"port": 80, "targetPort": 8080}]}
            }))],
        );
        resources.insert(
            "EndpointSlice".into(),
            vec![dyn_obj(json!({
                "apiVersion": "discovery.k8s.io/v1",
                "kind": "EndpointSlice",
                "metadata": {
                    "name": "app-abc",
                    "namespace": "app",
                    "labels": {"kubernetes.io/service-name": "app"},
                    "ownerReferences": [{"apiVersion": "v1", "kind": "Service", "name": "app", "uid": "svc-1"}]
                },
                "addressType": "IPv4",
                "ports": [{"port": 8080}],
                "endpoints": [{"addresses": ["10.0.0.10"], "conditions": {"ready": true}}]
            }))],
        );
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
        let options = Options {
            namespace: "edge".into(),
            name: "edge".into(),
            namespaces: vec!["app".into()],
            publish_namespace: "edge".into(),
            publish_service: "edge".into(),
            identity: "test".into(),
            http_port: 80,
            https_port: 443,
            identity_policy: Default::default(),
            cache_zone: None,
            upload_temp_dir: None,
            artifact_policy: Default::default(),
        };
        *shared.gateway_preview.lock().unwrap() = Some(PreviewInput::for_test(options, resources));
        shared
    }

    #[tokio::test]
    async fn gateway_admission_validates_route_policy_and_skips_foreign_targets() {
        let admission = Admission {
            shared: setup_gateway_shared(),
            controller_user: None,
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
}

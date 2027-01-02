use super::*;
use crate::gateway::references::test_fixtures::dyn_spec;
use kube::core::DynamicObject;
use std::{sync::Arc, time::Duration};

fn dyn_obj(kind: &str, ns: &str, name: &str, spec: serde_json::Value) -> Arc<DynamicObject> {
    let api = if kind == POLICY_KIND {
        "rgnix.io/v1alpha1"
    } else {
        "gateway.networking.k8s.io/v1"
    };
    dyn_spec(api, kind, ns, name, spec)
}

fn apply_empty(
    policies: &Policies,
    target: (&str, &str, &str),
    options: &Options,
) -> Result<(Settings, backend::Options, Option<rollout::Policy>)> {
    let (mut settings, mut upstream, mut rollout) =
        (Settings::default(), backend::Options::default(), None);
    let deps = crate::ingress::Resources {
        ingresses: vec![],
        classes: vec![],
        services: vec![],
        slices: vec![],
        secrets: vec![],
        maps: vec![],
    };
    policies.apply(
        target,
        &mut settings,
        &mut upstream,
        &mut rollout,
        (&deps, &crate::ingress::BackendResources::new(&[], &[])),
        options,
    )?;
    Ok((settings, upstream, rollout))
}

#[test]
fn route_policy_attaches_and_enforces_older_wins_and_fail_closed() {
    let mut resources = Resources::new();
    resources.insert(
        "HTTPRoute".into(),
        vec![dyn_obj("HTTPRoute", "app", "checkout", json!({}))],
    );
    resources.insert(
        POLICY_KIND.into(),
        vec![
            dyn_obj(
                POLICY_KIND,
                "app",
                "a-first",
                json!({
                    "targetRefs": [{"group": GROUP, "kind": "HTTPRoute", "name": "checkout"}],
                    "rateLimit": {
                        "local": {"requestsPerSecond": 50, "burst": 100, "key": "ip"},
                        "external": {
                            "endpoint": "http://rls.app.svc:8081",
                            "domain": "checkout",
                            "timeout": "40ms",
                            "failureMode": "local",
                            "key": "header:x-tenant"
                        }
                    },
                    "timeouts": {"clientBodyTotal": "12s"},
                    "request": {
                        "buffering": true,
                        "nextUpstream": ["error", "timeout", "http_503"],
                        "tries": 2,
                        "backoff": "50ms"
                    },
                    "upstream": {
                        "sslPqc": "required",
                        "sslGroups": "X25519MLKEM768"
                    }
                }),
            ),
            dyn_obj(
                POLICY_KIND,
                "app",
                "b-conflict",
                json!({
                    "targetRefs": [{"group": GROUP, "kind": "HTTPRoute", "name": "checkout"}],
                    "concurrency": {"limit": 10, "key": "ip"}
                }),
            ),
        ],
    );
    let options = Options::for_test();
    let mut updates = vec![];
    let policies = Policies::build(&resources, &options, &mut updates);
    assert_eq!(updates.len(), 2);
    assert_eq!(
        updates[0].status["ancestors"][0]["conditions"][0]["reason"],
        "Accepted"
    );
    assert_eq!(
        updates[1].status["ancestors"][0]["conditions"][0]["reason"],
        "Conflicted"
    );
    let (settings, _, _) =
        apply_empty(&policies, ("app", "HTTPRoute", "checkout"), &options).unwrap();
    assert_eq!(settings.traffic.rate.as_ref().unwrap().per_second, 50);
    assert_eq!(
        settings.traffic.external_rate.as_ref().unwrap().domain,
        "checkout"
    );
    assert!(settings.proxy_request.buffering);
    assert_eq!(settings.proxy_request.tries, 2);
    assert_eq!(settings.proxy_request.backoff, Duration::from_millis(50));
    assert_eq!(settings.client_body_total_timeout, Duration::from_secs(12));
    assert_eq!(
        settings.upstream.tls_policy.pqc,
        crate::tls_policy::PqcMode::Required
    );
    assert_eq!(
        settings.upstream.tls_policy.groups,
        Some(vec![crate::tls_policy::KxGroup::X25519MLKEM768])
    );
}

#[test]
fn route_policy_traffic_rollback_accepts_integer_error_percent_and_rejects_invalid() {
    let mut resources = Resources::new();
    resources.insert(
        "HTTPRoute".into(),
        ["canary-ok", "canary-float", "canary-zero"]
            .into_iter()
            .map(|name| dyn_obj("HTTPRoute", "app", name, json!({})))
            .collect(),
    );
    let rollback_policy = |name: &str,
                           target: &str,
                           rev: &str,
                           backends: serde_json::Value,
                           err_pct: serde_json::Value| {
        dyn_obj(
            POLICY_KIND,
            "app",
            name,
            json!({
                "targetRefs": [{"group": GROUP, "kind": "HTTPRoute", "name": target}],
                "traffic": {
                    "revision": rev,
                    "backends": backends,
                    "rollback": {
                        "fallback": "stable:80",
                        "minRequests": 10,
                        "errorPercent": err_pct,
                        "windowSeconds": 60
                    }
                }
            }),
        )
    };
    let stable_only = json!([{"service": "stable:80", "weight": 100}]);
    resources.insert(
        POLICY_KIND.into(),
        vec![
            rollback_policy(
                "p-ok",
                "canary-ok",
                "rev-1",
                json!([{"service": "stable:80", "weight": 80}, {"service": "canary:80", "weight": 20}]),
                json!(50),
            ),
            rollback_policy("p-float", "canary-float", "rev-2", stable_only.clone(), json!(50.5)),
            rollback_policy("p-zero", "canary-zero", "rev-3", stable_only, json!(0)),
        ],
    );
    let options = Options::for_test();
    let mut updates = vec![];
    let policies = Policies::build(&resources, &options, &mut updates);
    let reason_of = |name: &str| {
        updates
            .iter()
            .find(|u| u.object.name_any() == name)
            .unwrap()
            .status["ancestors"][0]["conditions"][0]["reason"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(reason_of("p-ok"), "Accepted");
    assert_eq!(reason_of("p-float"), "Invalid");
    assert_eq!(reason_of("p-zero"), "Invalid");

    let (_, _, rollout) =
        apply_empty(&policies, ("app", "HTTPRoute", "canary-ok"), &options).unwrap();
    let rollback = rollout.unwrap().rollback.unwrap();
    assert_eq!(rollback.fallback, "stable:80");
    assert_eq!(rollback.error_percent, 50);
}

#[test]
fn route_policy_accepts_dotted_dns_subdomain_secret_and_configmap_names() {
    let mut resources = Resources::new();
    resources.insert(
        "HTTPRoute".into(),
        vec![dyn_obj(
            "HTTPRoute",
            "app",
            "api",
            json!({
                "parentRefs": [{"name": "edge", "namespace": "edge"}],
                "rules": [{"backendRefs": [{"name": "svc", "port": 80}]}]
            }),
        )],
    );
    resources.insert(
        POLICY_KIND.into(),
        vec![dyn_spec(
            POLICY_API_VERSION,
            POLICY_KIND,
            "app",
            "dotted.policy.v1",
            json!({
                "targetRefs": [{"kind": "HTTPRoute", "name": "api"}],
                "rateLimit": {"external": {"endpoint": "https://rls.app.svc:8081", "domain": "api", "caSecret": "kube-root-ca.crt"}},
                "security": {"jwt": {"secretName": "jwt.keys.v1", "issuer": "https://issuer.example.com", "audience": "api"}},
                "upstream": {"caSecret": "upstream.ca.bundle.pem", "clientSecret": "api.prod.example.com-tls"},
                "script": {"configMapRef": "router.script.v2", "key": "route.rgl"},
                "traffic": {
                    "revision": "rev-1",
                    "backends": [{"service": "svc:80", "weight": 100}],
                    "mirrorGuard": {"replaceHeaderFromSecret": {"header": "x-api-key", "secretRef": "shadow.creds.v1", "key": "token"}}
                }
            }),
        )],
    );
    let options = Options::for_test();
    let mut updates = vec![];
    let _ = Policies::build(&resources, &options, &mut updates);
    let status = &updates
        .iter()
        .find(|u| u.object.name_any() == "dotted.policy.v1")
        .unwrap()
        .status;
    assert_eq!(
        status["ancestors"][0]["conditions"][0]["reason"], "Accepted",
        "dotted RFC 1123 DNS-subdomain Secret/ConfigMap names must be accepted: {status}"
    );
}

#[test]
fn route_policy_external_rate_limit_enforces_reference_grant_group_empty_and_fail_closed() {
    let mut resources = Resources::new();
    resources.insert(
        "HTTPRoute".into(),
        vec![
            dyn_obj("HTTPRoute", "app", "r-cross-denied", json!({})),
            dyn_obj("HTTPRoute", "app", "r-cross-ok", json!({})),
            dyn_obj("HTTPRoute", "app", "r-group-empty", json!({})),
            dyn_obj("HTTPRoute", "app", "r-bad-same-ns", json!({})),
            dyn_obj("HTTPRoute", "victim", "r-victim", json!({})),
        ],
    );
    resources.insert(
        "ReferenceGrant".into(),
        vec![dyn_spec(
            "gateway.networking.k8s.io/v1beta1",
            "ReferenceGrant",
            "platform",
            "allow-rls",
            json!({
                "from": [{"group": POLICY_GROUP, "kind": POLICY_KIND, "namespace": "app"}],
                "to": [{"group": "", "kind": "Service", "name": "rls-shared"}]
            }),
        )],
    );
    resources.insert(
        POLICY_KIND.into(),
        vec![
            dyn_obj(
                POLICY_KIND,
                "app",
                "p-cross-denied",
                json!({
                    "targetRefs": [{"group": GROUP, "kind": "HTTPRoute", "name": "r-cross-denied"}],
                    "rateLimit": {"external": {"endpoint": "http://rls-private.platform.svc:8081", "domain": "api"}}
                }),
            ),
            dyn_obj(
                POLICY_KIND,
                "app",
                "p-cross-ok",
                json!({
                    "targetRefs": [{"group": GROUP, "kind": "HTTPRoute", "name": "r-cross-ok"}],
                    "rateLimit": {"external": {"endpoint": "http://rls-shared.platform.svc.cluster.local:8081", "domain": "api"}}
                }),
            ),
            dyn_obj(
                POLICY_KIND,
                "app",
                "p-group-empty",
                json!({
                    "targetRefs": [{"group": "", "kind": "HTTPRoute", "name": "r-group-empty"}],
                    "concurrency": {"limit": 5, "key": "ip"}
                }),
            ),
            dyn_obj(
                POLICY_KIND,
                "app",
                "p-bad-same-ns",
                json!({
                    "targetRefs": [{"group": GROUP, "kind": "HTTPRoute", "name": "r-bad-same-ns", "namespace": "app"}],
                    "concurrency": {"limit": 5, "key": "ip"}
                }),
            ),
            dyn_obj(
                POLICY_KIND,
                "app",
                "p-cross-dos",
                json!({
                    "targetRefs": [{"group": GROUP, "kind": "HTTPRoute", "name": "r-victim", "namespace": "victim"}],
                    "concurrency": {"limit": 5, "key": "ip"}
                }),
            ),
        ],
    );
    let options = Options::for_test();
    let mut updates = vec![];
    let policies = Policies::build(&resources, &options, &mut updates);
    let reason = |name: &str| {
        updates
            .iter()
            .find(|u| u.object.name_any() == name)
            .unwrap()
            .status["ancestors"][0]["conditions"][0]["reason"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(reason("p-cross-denied"), "Invalid");
    assert!(apply_empty(&policies, ("app", "HTTPRoute", "r-cross-denied"), &options).is_err());

    assert_eq!(reason("p-cross-ok"), "Accepted");
    assert!(apply_empty(&policies, ("app", "HTTPRoute", "r-cross-ok"), &options).is_ok());

    assert_eq!(reason("p-group-empty"), "Accepted");
    let (settings, _, _) =
        apply_empty(&policies, ("app", "HTTPRoute", "r-group-empty"), &options).unwrap();
    assert_eq!(settings.traffic.concurrency.as_ref().unwrap().limit, 5);

    // Same-namespace targetRef with disallowed `namespace` field MUST fail closed.
    assert_eq!(reason("p-bad-same-ns"), "Invalid");
    assert!(apply_empty(&policies, ("app", "HTTPRoute", "r-bad-same-ns"), &options).is_err());

    // Cross-namespace targetRef MUST NOT claim/DoS victim namespace's route.
    assert!(apply_empty(&policies, ("victim", "HTTPRoute", "r-victim"), &options).is_ok());
}

#[test]
fn route_policy_supports_https_external_auth_custom_health_compression_levels_and_eddsa() {
    let mut resources = Resources::new();
    resources.insert(
        "HTTPRoute".into(),
        vec![dyn_obj(
            "HTTPRoute",
            "app",
            "api",
            json!({ "parentRefs": [{"name": "edge", "namespace": "edge"}] }),
        )],
    );
    resources.insert(
        POLICY_KIND.into(),
        vec![dyn_obj(
            POLICY_KIND,
            "app",
            "api-policy",
            json!({
                "targetRefs": [{"group": GROUP, "kind": "HTTPRoute", "name": "api"}],
                "compression": ["gzip", "br"],
                "gzipLevel": 6,
                "brotliLevel": 9,
                "upstream": {
                    "healthPath": "/readyz",
                    "healthInterval": "5s",
                    "healthTimeout": "2s",
                    "healthStatus": 204
                },
                "security": {
                    "externalAuth": {
                        "service": "https://auth-svc:8443/verify",
                        "timeout": "2s"
                    }
                }
            }),
        )],
    );
    let options = Options::for_test();
    let mut updates = vec![];
    let policies = Policies::build(&resources, &options, &mut updates);
    assert_eq!(
        updates[0].status["ancestors"][0]["conditions"][0]["reason"],
        "Accepted"
    );

    // Build mock K8s Service + EndpointSlice for auth-svc so apply_resources resolves https://.
    let mut k8s_res = crate::ingress::Resources {
        ingresses: vec![],
        classes: vec![],
        services: vec![Arc::new(
            serde_json::from_value(json!({
                "metadata": {"name": "auth-svc", "namespace": "app"},
                "spec": {"ports": [{"port": 8443, "targetPort": 8443}]}
            }))
            .unwrap(),
        )],
        slices: vec![Arc::new(
            serde_json::from_value(json!({
                "metadata": {
                    "name": "auth-svc-slice",
                    "namespace": "app",
                    "labels": {"kubernetes.io/service-name": "auth-svc"}
                },
                "addressType": "IPv4",
                "endpoints": [{"addresses": ["10.42.0.9"], "conditions": {"ready": true}}],
                "ports": [{"port": 8443}]
            }))
            .unwrap(),
        )],
        secrets: vec![],
        maps: vec![],
    };
    let bidx = crate::ingress::BackendResources::new(&k8s_res.services, &k8s_res.slices);
    let mut settings = crate::model::Settings::default();
    let mut upstream = crate::backend::Options::default();
    let mut rollout = None;
    policies
        .apply(
            ("app", "HTTPRoute", "api"),
            &mut settings,
            &mut upstream,
            &mut rollout,
            (&k8s_res, &bidx),
            &options,
        )
        .unwrap();
    assert_eq!(settings.compression.gzip, 6);
    assert_eq!(settings.compression.brotli, 9);
    let hc = upstream.health.as_ref().unwrap();
    assert_eq!(hc.path, "/readyz");
    assert_eq!(hc.interval, std::time::Duration::from_secs(5));
    assert_eq!(hc.timeout, std::time::Duration::from_secs(2));
    assert_eq!(hc.status, 204);
    let ext = settings.security.external.as_ref().unwrap();
    assert_eq!(ext.url, "https://auth-svc.app.svc:8443/verify");
    assert_eq!(ext.server_name.as_deref(), Some("auth-svc.app.svc"));
    assert_eq!(ext.endpoints, vec!["10.42.0.9:8443".parse().unwrap()]);
    let _ = &mut k8s_res;
}

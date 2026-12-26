use crate::gateway::{
    controller::Options,
    references, route_policy, security_policy,
    status::{Update, condition},
};
use crate::model::Settings;
use anyhow::{Result, ensure};
use kube::{ResourceExt, core::DynamicObject};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub(super) struct PolicyObservation {
    pub script_digest: Option<String>,
    pub params_digest: Option<String>,
    pub rollback_reason: Option<String>,
}

pub(super) type PolicyObservations = BTreeMap<(String, String, String), PolicyObservation>;

pub(super) fn route_settings(
    object: &DynamicObject,
    options: &Options,
    quota: Option<&crate::tenancy::Quota>,
    grpc: bool,
    resources: &crate::ingress::Resources,
    backends: &crate::ingress::BackendResources<'_>,
) -> Result<(Settings, crate::backend::Options, bool)> {
    let annotations = crate::ingress::policy::annotations(object.annotations());
    ensure!(
        !annotations.contains_key("rgnix.io/client-ca-secret")
            && !annotations.contains_key("rgnix.io/verify-client"),
        "frontend client certificate policy is not supported on Gateway routes"
    );
    let (mut settings, backend, tls) = crate::ingress::policy::parse(&annotations)?;
    let access = settings.identity.access.clone();
    settings.identity = options.identity_policy.clone();
    settings.identity.access = access;
    crate::ingress::policy::apply_resources(
        &mut settings,
        &annotations,
        resources,
        backends,
        &object.namespace().unwrap_or_default(),
    )?;
    if grpc {
        settings.upstream.protocol = crate::upstream::Protocol::Http2;
    }
    if let Some(quota) = quota {
        quota.constrain(&mut settings);
    }
    Ok((settings, backend, tls))
}

pub(super) fn enrich_policy_statuses(updates: &mut [Update], observations: &PolicyObservations) {
    for update in updates.iter_mut() {
        let security = update.kind == security_policy::SECURITY_POLICY_KIND;
        if !security && update.kind != route_policy::POLICY_KIND {
            continue;
        }
        // Only enrich Accepted RoutePolicies so Conflicted/Invalid policies never falsely
        // report `rgnix.io/Converged=True` or another policy's `observedScriptDigest`.
        let accepted = update.status["ancestors"]
            .as_array()
            .and_then(|a| a.first())
            .and_then(|a| a["conditions"].as_array())
            .is_some_and(|cs| {
                cs.iter().any(|c| {
                    c["type"].as_str() == Some("Accepted") && c["status"].as_str() == Some("True")
                })
            });
        if !accepted {
            continue;
        }
        let Some((kind, name)) = references::policy_target(&update.object) else {
            continue;
        };
        let key = (update.object.namespace().unwrap_or_default(), kind, name);
        if security {
            if key.1 != "Gateway" && !observations.contains_key(&key) {
                let status = &mut update.status;
                status
                    .as_object_mut()
                    .unwrap()
                    .retain(|k, _| matches!(k.as_str(), "ancestors" | "readyReplicas"));
                let condition = &mut status["ancestors"][0]["conditions"][1];
                condition["status"] = json!("Unknown");
                condition["reason"] = json!("Pending");
                condition["message"] = json!("Target route is not programmed");
            }
            continue;
        }
        let Some(PolicyObservation {
            script_digest,
            params_digest,
            rollback_reason,
        }) = observations.get(&key)
        else {
            continue;
        };
        if let Some(obj) = update.status.as_object_mut() {
            if let Some(d) = script_digest {
                obj.insert("observedScriptDigest".into(), json!(d));
            }
            if let Some(d) = params_digest {
                obj.insert("observedParamsDigest".into(), json!(d));
            }
            obj.insert("rollbackActive".into(), json!(rollback_reason.is_some()));
            if let Some(reason) = rollback_reason {
                obj.insert("rollbackReason".into(), json!(reason));
                if let Some(conds) = obj
                    .get_mut("ancestors")
                    .and_then(Value::as_array_mut)
                    .and_then(|a| a.first_mut())
                    .and_then(|a| a.get_mut("conditions"))
                    .and_then(Value::as_array_mut)
                {
                    conds.push(condition(
                        &update.object,
                        "rgnix.io/AutoRollback",
                        true,
                        "AutoRollbackTriggered",
                        reason,
                    ));
                }
            }
        }
    }
}

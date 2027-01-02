#[cfg(test)]
use super::CONTROLLER;
use super::controller::{Options, SharedVersions, resource_with_version, version_for};
use crate::runtime::Shared;
use anyhow::Result;
use futures::{StreamExt, stream};
use k8s_openapi::{api::core::v1::Service, chrono::Utc};
use kube::{
    Api, Client, ResourceExt,
    api::{Patch, PatchParams},
    core::DynamicObject,
};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};

fn api_timeout() -> Duration {
    crate::ingress::k8s::k8s_api_timeout()
}

fn lease_renewal() -> Duration {
    crate::ingress::k8s::lease_renew_interval()
}

fn status_concurrency() -> usize {
    crate::ingress::k8s::status_concurrency()
}

#[derive(Clone)]
pub(crate) struct Update {
    pub kind: String,
    pub object: Arc<DynamicObject>,
    pub status: Value,
}
impl Update {
    pub fn new(kind: &str, object: &Arc<DynamicObject>, status: Value) -> Self {
        Self {
            kind: kind.into(),
            object: object.clone(),
            status,
        }
    }
}
pub(super) fn condition(
    object: &DynamicObject,
    type_: &str,
    status: bool,
    reason: &str,
    message: &str,
) -> Value {
    json!({"type":type_,"status":if status {"True"} else {"False"},"reason":reason,"message":message.chars().take(2048).collect::<String>(),"observedGeneration":object.metadata.generation.unwrap_or(1),"lastTransitionTime":Utc::now().to_rfc3339_opts(k8s_openapi::chrono::SecondsFormat::Secs, true)})
}

/// Only published candidates have replica observations. In particular,
/// EndpointSlice membership cannot acknowledge a new script or policy.
pub(crate) fn record_publication(updates: &mut [Update], replicas: usize) {
    for update in updates {
        let status = &mut update.status;
        let route = update.kind == super::route_policy::POLICY_KIND;
        if route {
            // Only accepted policies with a built target have observations.
            if !status["rollbackActive"].is_boolean() {
                continue;
            }
        } else if update.kind != super::security_policy::SECURITY_POLICY_KIND
            || !status["observedDefenseDigest"].is_string()
        {
            continue;
        }
        status["readyReplicas"] = json!(replicas);
        let digest = status["observedScriptDigest"]
            .as_str()
            .or_else(|| status["observedParamsDigest"].as_str())
            .unwrap_or("none");
        let mut observed = if route {
            condition(
                &update.object,
                "rgnix.io/Converged",
                true,
                "Converged",
                &format!("digest={digest} replicas={replicas}"),
            )
        } else {
            condition(
                &update.object,
                "Converged",
                true,
                "Ready",
                "SecurityPolicy active",
            )
        };
        if replicas == 0 {
            observed["status"] = json!("Unknown");
            observed["reason"] = json!("Pending");
            observed["message"] = json!("Waiting for a ready replica to confirm publication");
        }
        if let Some(conditions) = status["ancestors"][0]["conditions"].as_array_mut() {
            conditions.retain(|c| c["type"] != observed["type"]);
            conditions.push(observed);
        }
    }
}

// JSON Merge Patch preserves absent keys. Remove obsolete observations without
// touching unrelated fields or issuing another patch once the key is gone.
fn clear_obsolete_fields(kind: &str, status: &mut Value, previous: &Value) {
    let fields: &[&str] = match kind {
        super::route_policy::POLICY_KIND => &[
            "observedScriptDigest",
            "observedParamsDigest",
            "readyReplicas",
            "rollbackActive",
            "rollbackReason",
        ],
        super::security_policy::SECURITY_POLICY_KIND => &[
            "observedDeclaredDigest",
            "observedDefenseDigest",
            "readyReplicas",
            "mode",
            "taintScope",
            "accessBaselineEnforced",
            "activeExceptions",
            "expiredExceptions",
            "mirrorBaselineEnforced",
        ],
        _ => return,
    };
    for &field in fields {
        if status.get(field).is_none() && !previous[field].is_null() {
            status[field] = Value::Null;
        }
    }
}

fn stable_conditions(new: &mut Value, old: &Value) {
    if let Some(conditions) = new.get_mut("conditions").and_then(Value::as_array_mut) {
        for condition in conditions {
            if let Some(previous) = old["conditions"].as_array().and_then(|cs| {
                cs.iter()
                    .find(|c| c["type"] == condition["type"] && c["status"] == condition["status"])
            }) && previous["lastTransitionTime"].is_string()
            {
                condition["lastTransitionTime"] = previous["lastTransitionTime"].clone();
            }
        }
    }
    for (array, key) in [
        ("listeners", "name"),
        ("parents", "parentRef"),
        ("ancestors", "ancestorRef"),
    ] {
        if let Some(entries) = new.get_mut(array).and_then(Value::as_array_mut) {
            for entry in entries {
                if let Some(previous) = old[array].as_array().and_then(|items| {
                    items.iter().find(|item| {
                        item[key] == entry[key] && item["controllerName"] == entry["controllerName"]
                    })
                }) {
                    stable_conditions(entry, previous);
                }
            }
        }
    }
}

fn merge_owned_entries(
    desired: &mut Vec<Value>,
    current: &[Value],
    owned: impl Fn(&Value) -> bool,
) {
    // Each Gateway reconciles independently. Prepending its entries on every pass
    // makes two otherwise converged controllers continually reorder each other.
    let mut replacements = std::mem::take(desired).into_iter();
    for entry in current {
        if !owned(entry) {
            desired.push(entry.clone());
        } else if let Some(next) = replacements.next() {
            desired.push(next);
        }
    }
    desired.extend(replacements);
}

async fn refresh_leadership(client: &Client, options: &Options, shared: &Shared) -> bool {
    let digest = crate::ingress::k8s::short_digest(&options.name);
    let prefix: String = options
        .name
        .chars()
        .take(40)
        .collect::<String>()
        .trim_end_matches(['.', '-'])
        .to_owned();
    let prefix = if prefix.is_empty() {
        "rgnix"
    } else {
        prefix.as_str()
    };
    let name = format!("{prefix}-gw-{}", &digest[..12]);
    crate::ingress::k8s::claim_lease(
        client,
        &options.namespace,
        &name,
        &options.identity,
        &shared.telemetry,
        api_timeout(),
    )
    .await
    .unwrap_or(false)
}

pub(super) fn owns_parent(parent: &Value, object: &DynamicObject, options: &Options) -> bool {
    parent["name"] == options.name
        && parent["namespace"]
            .as_str()
            .unwrap_or(&object.namespace().unwrap_or_default())
            == options.namespace
        && parent["group"].as_str().unwrap_or(super::GROUP) == super::GROUP
        && parent["kind"].as_str().unwrap_or("Gateway") == "Gateway"
}

pub(super) fn detach_policy(
    kind: &str,
    object: &Arc<DynamicObject>,
    options: &Options,
    updates: &mut Vec<Update>,
) {
    if object.data["status"]["ancestors"]
        .as_array()
        .is_some_and(|ancestors| {
            ancestors.iter().any(|a| {
                a["controllerName"] == options.effective_controller_name()
                    && owns_parent(&a["ancestorRef"], object, options)
            })
        })
    {
        updates.push(Update::new(kind, object, json!({"ancestors":[]})));
    }
}

async fn publish(
    client: &Client,
    update: &Update,
    addresses: Option<&Value>,
    options: &Options,
    versions: &SharedVersions,
) -> Result<()> {
    let ar = resource_with_version(&update.kind, version_for(versions, &update.kind));
    let api: Api<DynamicObject> = if let Some(ns) = update.object.namespace() {
        Api::namespaced_with(client.clone(), &ns, &ar)
    } else {
        Api::all_with(client.clone(), &ar)
    };
    let current = api.get(&update.object.name_any()).await?;
    if current.uid() != update.object.uid()
        || current.metadata.generation != update.object.metadata.generation
    {
        return Ok(());
    }
    let mut status = update.status.clone();
    let detaching = status["ancestors"].as_array().is_some_and(Vec::is_empty);
    // A failed Service read carries no information about previous addresses.
    // Read them from the same Gateway version used to guard the status patch.
    if update.kind == "Gateway"
        && let Some(addresses) = addresses.or_else(|| current.data["status"].get("addresses"))
    {
        status["addresses"] = addresses.clone();
    }
    stable_conditions(&mut status, &current.data["status"]);
    if update.kind.ends_with("Route")
        || update.kind == "BackendTLSPolicy"
        || update.kind == super::route_policy::POLICY_KIND
        || update.kind == super::security_policy::SECURITY_POLICY_KIND
    {
        let (array, reference) = if update.kind == "BackendTLSPolicy"
            || update.kind == super::route_policy::POLICY_KIND
            || update.kind == super::security_policy::SECURITY_POLICY_KIND
        {
            ("ancestors", "ancestorRef")
        } else {
            ("parents", "parentRef")
        };
        // Merge this controller's parent entries while retaining other implementations' status.
        let desired = status[array].as_array_mut().unwrap();
        if let Some(parents) = current.data["status"][array].as_array() {
            merge_owned_entries(desired, parents, |p| {
                p["controllerName"] == options.effective_controller_name()
                    && owns_parent(&p[reference], &current, options)
            });
        }
    }
    // On a transfer the new Gateway may already have published its digests.
    if !detaching
        || !status["ancestors"].as_array().is_some_and(|ancestors| {
            ancestors
                .iter()
                .any(|a| a["controllerName"] == options.effective_controller_name())
        })
    {
        clear_obsolete_fields(&update.kind, &mut status, &current.data["status"]);
    }
    if status.as_object().is_some_and(|fields| {
        fields
            .iter()
            .all(|(key, value)| current.data["status"].get(key) == Some(value))
    }) {
        return Ok(());
    }
    let patch = json!({"metadata":{"resourceVersion":current.resource_version()},"status":status});
    let pp = PatchParams {
        field_manager: Some(options.effective_field_manager().to_owned()),
        ..Default::default()
    };
    api.patch_status(&current.name_any(), &pp, &Patch::Merge(&patch))
        .await?;
    Ok(())
}

async fn service_addresses(client: &Client, options: &Options) -> Result<Value> {
    let api = Api::<Service>::namespaced(client.clone(), &options.publish_namespace);
    let service =
        tokio::time::timeout(api_timeout(), api.get_opt(&options.publish_service)).await??;
    Ok(json!(
        service
            .as_ref()
            .map(super::operator::gateway_status_addresses)
            .unwrap_or_default()
    ))
}

async fn reconcile(
    client: &Client,
    options: &Options,
    versions: &SharedVersions,
    shared: &Shared,
    updates: Vec<Update>,
) {
    let acquired = refresh_leadership(client, options, shared).await;
    let renew_period = lease_renewal();
    let mut renew =
        tokio::time::interval_at(tokio::time::Instant::now() + renew_period, renew_period);
    renew.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let route_policies: Arc<Vec<Arc<DynamicObject>>> = Arc::new(
        updates
            .iter()
            .filter(|u| u.kind == super::route_policy::POLICY_KIND)
            .map(|u| u.object.clone())
            .collect(),
    );
    let mut pending = stream::iter(updates)
        .map(|update| {
            let route_policies = route_policies.clone();
            async move {
                if acquired {
                    let addresses = if update.kind == "Gateway" {
                        match service_addresses(client, options).await {
                            Ok(addresses) => Some(addresses),
                            Err(error) => {
                                shared.telemetry.report_errors.inc();
                                log::warn!(
                                    "Gateway publish Service {}/{}: {error:#}",
                                    options.publish_namespace,
                                    options.publish_service
                                );
                                None
                            }
                        }
                    } else {
                        None
                    };
                    let result = tokio::time::timeout(
                        api_timeout(),
                        publish(client, &update, addresses.as_ref(), options, versions),
                    )
                    .await;
                    if !matches!(result, Ok(Ok(()))) {
                        shared.telemetry.report_errors.inc();
                        log::warn!(
                            "Gateway status {} {}: {result:?}",
                            update.kind,
                            update.object.name_any()
                        );
                    }
                }
                if matches!(update.kind.as_str(), "HTTPRoute" | "GRPCRoute")
                    && let Err(error) =
                        crate::ingress::release::reconcile_object_with_field_manager(
                            client,
                            shared,
                            &update.kind,
                            version_for(versions, &update.kind),
                            &update.object,
                            &route_policies,
                            acquired,
                            options.field_manager.as_deref(),
                        )
                        .await
                {
                    log::warn!(
                        "Gateway rollout {} {}: {error:#}",
                        update.kind,
                        update.object.name_any()
                    );
                }
            }
        })
        .buffer_unordered(status_concurrency());
    loop {
        tokio::select! {
            biased;
            _ = renew.tick(), if acquired => {
                // Dropping pending futures on Lease loss also stops queued writes.
                if !refresh_leadership(client, options, shared).await {
                    break;
                }
            }
            result = pending.next() => if result.is_none() { break; },
        }
    }
}

pub(super) async fn run(
    client: Client,
    options: Options,
    versions: SharedVersions,
    mut reports: tokio::sync::watch::Receiver<Vec<Update>>,
    shared: Arc<Shared>,
    mut shutdown: crate::runtime::ShutdownWatch,
) {
    let mut ticker = tokio::time::interval(lease_renewal());
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! { _=shutdown.changed()=>break, result=reports.changed()=>if result.is_err(){break;}, _=ticker.tick()=>{} }
        let updates = reports.borrow_and_update().clone();
        tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            _ = reconcile(&client, &options, &versions, &shared, updates) => {},
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_status_clears_removed_fields_once_and_preserves_unowned_keys() {
        let mut previous = json!({
            "observedScriptDigest":"old", "observedParamsDigest":"old",
            "rollbackReason":"old", "rollbackActive":true, "readyReplicas":3,
            "otherController":"keep"
        });
        let mut next = json!({"rollbackActive":false, "readyReplicas":1});
        clear_obsolete_fields("RoutePolicy", &mut next, &previous);
        for key in [
            "observedScriptDigest",
            "observedParamsDigest",
            "rollbackReason",
        ] {
            assert_eq!(next.get(key), Some(&Value::Null));
            previous.as_object_mut().unwrap().remove(key);
        }
        assert_eq!(next["rollbackActive"], false);
        assert_eq!(next["readyReplicas"], 1);
        assert!(next.get("otherController").is_none());
        let mut second = json!({"rollbackActive":false, "readyReplicas":1});
        clear_obsolete_fields("RoutePolicy", &mut second, &previous);
        assert_eq!(second, json!({"rollbackActive":false, "readyReplicas":1}));
        let mut rejected = json!({"readyReplicas":0});
        clear_obsolete_fields(
            "SecurityPolicy",
            &mut rejected,
            &json!({"observedDefenseDigest":"effective","observedDeclaredDigest":"declared","mode":"observe"}),
        );
        assert_eq!(
            rejected,
            json!({"readyReplicas":0,"observedDefenseDigest":null,"observedDeclaredDigest":null,"mode":null})
        );
        let mut detached = json!({"ancestors":[]});
        clear_obsolete_fields("SecurityPolicy", &mut detached, &previous);
        assert_eq!(detached, json!({"ancestors":[],"readyReplicas":null}));
    }

    #[test]
    fn unchanged_status_preserves_each_controllers_transition_without_adding_fields() {
        let parent = |controller: &str, time: &str| {
            json!({
                "controllerName": controller,
                "parentRef": {"name": "edge"},
                "conditions": [{"type": "Accepted", "status": "True", "lastTransitionTime": time}]
            })
        };
        let old = json!({"parents": [
            parent("example.test/other", "2026-11-01T00:00:00Z"),
            parent(CONTROLLER, "2026-11-02T00:00:00Z")
        ]});
        let mut new = old.clone();
        new["parents"][1]["conditions"][0]["lastTransitionTime"] = json!("2026-12-01T00:00:00Z");
        stable_conditions(&mut new, &old);
        assert_eq!(new, old);

        let mut changed = json!({"parents": [parent(CONTROLLER, "2026-12-01T00:00:00Z")]});
        changed["parents"][0]["conditions"][0]["status"] = json!("False");
        let expected = changed.clone();
        stable_conditions(&mut changed, &old);
        assert_eq!(changed, expected);

        let mut ours = vec![old["parents"][1].clone()];
        let current = old["parents"].as_array().unwrap();
        let owned = |entry: &Value| entry["controllerName"] == CONTROLLER;
        merge_owned_entries(&mut ours, current, owned);
        assert_eq!(&ours, current);
        let mut detached = Vec::new();
        merge_owned_entries(&mut detached, current, owned);
        assert_eq!(detached, [current[0].clone()]);
    }
}

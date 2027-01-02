//! Gateway API Policy Attachment CRD (`rgnix.io/v1beta1`, legacy `rgnix.io/v1alpha1`, kind `RoutePolicy`).
//!
//! Replaces multiline JSON annotations with strongly typed, schema-validated Kubernetes YAML
//! targeting `HTTPRoute` or `GRPCRoute` resources in the same namespace.

mod apply;
mod spec;
#[cfg(test)]
mod tests;

pub use spec::*;

use self::{apply::apply_spec_fields, spec::validate_spec};
use super::{
    GROUP,
    controller::{Options, Resources},
    references::{
        ancestor_status, find, is_same_ns_route_target, objects, permitted_from_group,
        target_group_val, text,
    },
    status::{Update, condition},
};
use crate::{backend, model::Settings, rollout};
use anyhow::{Context, Result, ensure};
use kube::ResourceExt;
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeMap;

pub const POLICY_GROUP: &str = "rgnix.io";
pub const POLICY_VERSION: &str = "v1beta1";
pub const LEGACY_POLICY_VERSION: &str = "v1alpha1";
pub const POLICY_API_VERSION: &str = "rgnix.io/v1beta1";
pub const LEGACY_POLICY_API_VERSION: &str = "rgnix.io/v1alpha1";
pub const POLICY_KIND: &str = "RoutePolicy";

pub fn is_supported_version(version: &str) -> bool {
    matches!(version, POLICY_VERSION | LEGACY_POLICY_VERSION)
}

pub fn is_supported_api_version(api_version: &str) -> bool {
    matches!(api_version, POLICY_API_VERSION | LEGACY_POLICY_API_VERSION)
}

type PolicySlot = std::result::Result<ValidatedPolicy, String>;
/// Nested map (`namespace -> kind -> name -> slot`) avoids per-route String allocations on lookup.
pub(crate) struct Policies(BTreeMap<String, BTreeMap<String, BTreeMap<String, PolicySlot>>>);

#[derive(Clone)]
pub(crate) struct ValidatedPolicy {
    pub spec: Spec,
    pub rollout: Option<rollout::Policy>,
}

pub(crate) fn effective_traffic_policy<'a>(
    policies: impl IntoIterator<Item = &'a kube::core::DynamicObject>,
    namespace: &str,
    kind: &str,
    name: &str,
) -> Result<Option<rollout::Policy>> {
    let mut matching: Vec<&kube::core::DynamicObject> = policies
        .into_iter()
        .filter(|object| {
            object.namespace().as_deref() == Some(namespace)
                && object.data["spec"]["targetRefs"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|target| {
                        is_same_ns_route_target(target)
                            && target_group_val(target) == GROUP
                            && text(target, "kind", "") == kind
                            && text(target, "name", "") == name
                    })
        })
        .collect();
    matching.sort_by(|a, b| super::references::compare_objects(a, b));
    let Some(winner) = matching.first() else {
        return Ok(None);
    };
    let spec = <Spec as Deserialize>::deserialize(&winner.data["spec"])
        .map_err(|e| anyhow::anyhow!("unsupported RoutePolicy: {e}"))?;
    let validated = validate_spec(&spec)?;
    Ok(validated.rollout)
}

impl Policies {
    #[cfg(test)]
    pub(crate) fn build(
        resources: &Resources,
        options: &Options,
        updates: &mut Vec<Update>,
    ) -> Self {
        let empty = super::build::new_typed_entries(0);
        let mut scratch = super::build::new_typed_entries(0);
        Self::build_cached(resources, options, updates, &empty, &mut scratch)
    }

    pub(super) fn build_cached(
        resources: &Resources,
        options: &Options,
        updates: &mut Vec<Update>,
        prev_specs: &super::build::TypedEntries<Spec>,
        next_specs: &mut super::build::TypedEntries<Spec>,
    ) -> Self {
        let mut policies: Vec<_> = objects(resources, POLICY_KIND).iter().collect();
        // Timestamped cluster policies strictly sort ahead of untimestamped drafts (CE-13).
        policies.sort_by(|a, b| super::references::compare_objects(a, b));
        let mut targets: BTreeMap<String, BTreeMap<String, BTreeMap<String, PolicySlot>>> =
            BTreeMap::new();
        for object in policies {
            if !super::references::policy_in_scope(resources, options, object) {
                super::status::detach_policy(POLICY_KIND, object, options, updates);
                continue;
            }
            let namespace = object.namespace().unwrap_or_default();
            let parsed = super::build::parse_spec_cached(object, prev_specs, next_specs)
                .map_err(|e| anyhow::anyhow!("unsupported RoutePolicy: {e}"))
                .and_then(|s| {
                    let validated = validate_spec(&s)?;
                    if let Some(ext) = s.rate_limit.as_ref().and_then(|rl| rl.external.as_ref()) {
                        let probe = crate::traffic::ExternalRateLimit {
                            endpoint: ext.endpoint.clone(),
                            domain: ext.domain.clone(),
                            timeout: std::time::Duration::from_millis(50),
                            failure: ext.failure_mode,
                            key: crate::traffic::Key::Ip,
                            descriptor_key: "k".into(),
                            headers_passthrough: false,
                            ca_pem: None,
                        };
                        probe.validate_kubernetes_with_grant(&namespace, |tns, svc| {
                            permitted_from_group(
                                resources,
                                POLICY_GROUP,
                                &namespace,
                                POLICY_KIND,
                                tns,
                                "Service",
                                svc,
                            )
                        })?;
                    }
                    Ok(validated)
                })
                .map_err(|e| format!("{e:#}"));
            let mut conflicted = false;
            let mut found = false;
            for target in object.data["spec"]["targetRefs"]
                .as_array()
                .into_iter()
                .flatten()
            {
                let group = target_group_val(target);
                let kind = text(target, "kind", "");
                let name = text(target, "name", "");
                let same_ns = target
                    .get("namespace")
                    .is_none_or(|v| v.is_null() || v.as_str() == Some(namespace.as_str()));
                if same_ns
                    && group == GROUP
                    && matches!(kind, "HTTPRoute" | "GRPCRoute")
                    && !name.is_empty()
                {
                    found |= find(resources, kind, &namespace, name).is_some();
                    // Even an invalid same-namespace policy claims its target: routes fail closed.
                    let by_name = targets
                        .entry(namespace.clone())
                        .or_default()
                        .entry(kind.to_owned())
                        .or_default();
                    if let std::collections::btree_map::Entry::Vacant(entry) =
                        by_name.entry(name.to_owned())
                    {
                        entry.insert(parsed.clone());
                    } else {
                        conflicted = true;
                    }
                }
            }
            let accepted = parsed.is_ok() && found && !conflicted;
            let reason = if conflicted {
                "Conflicted"
            } else if !found {
                "TargetNotFound"
            } else if accepted {
                "Accepted"
            } else {
                "Invalid"
            };
            let message = parsed
                .as_ref()
                .err()
                .map(String::as_str)
                .unwrap_or(if conflicted {
                    "An older RoutePolicy already owns this target"
                } else if !found {
                    "Target HTTPRoute or GRPCRoute not found in namespace"
                } else {
                    "RoutePolicy accepted"
                });
            updates.push(Update::new(
                POLICY_KIND,
                object,
                ancestor_status(
                    options,
                    json!([condition(object, "Accepted", accepted, reason, message)]),
                ),
            ));
        }
        Self(targets)
    }

    #[inline]
    fn lookup(&self, namespace: &str, kind: &str, name: &str) -> Option<&PolicySlot> {
        self.0.get(namespace)?.get(kind)?.get(name)
    }

    /// Returns true if any RoutePolicy (valid OR invalid) claims `(namespace, kind, name)`.
    #[inline]
    pub(super) fn targets_route(&self, namespace: &str, kind: &str, name: &str) -> bool {
        !self.0.is_empty() && self.lookup(namespace, kind, name).is_some()
    }

    pub(super) fn has_external_rate(&self, namespace: &str, kind: &str, name: &str) -> bool {
        !self.0.is_empty()
            && self
                .lookup(namespace, kind, name)
                .and_then(|s| s.as_ref().ok())
                .is_some_and(|p| {
                    p.spec
                        .rate_limit
                        .as_ref()
                        .is_some_and(|rl| rl.external.is_some())
                })
    }

    pub(super) fn script_spec(
        &self,
        namespace: &str,
        kind: &str,
        name: &str,
    ) -> Option<&ScriptSpec> {
        if self.0.is_empty() {
            return None;
        }
        let policy = self.lookup(namespace, kind, name)?.as_ref().ok()?;
        policy.spec.script.as_ref()
    }

    pub(crate) fn apply(
        &self,
        target: (&str, &str, &str),
        settings: &mut Settings,
        upstream: &mut backend::Options,
        rollout: &mut Option<rollout::Policy>,
        dependencies: (
            &crate::ingress::Resources,
            &crate::ingress::BackendResources<'_>,
        ),
        options: &Options,
    ) -> Result<()> {
        if self.0.is_empty() {
            return Ok(());
        }
        let (namespace, kind, name) = target;
        let cache_zone = options.cache_zone.as_ref();
        let upload_temp_dir = options.upload_temp_dir.as_deref();
        let Some(entry) = self.lookup(namespace, kind, name) else {
            return Ok(());
        };
        let policy = entry.as_ref().map_err(|e| anyhow::anyhow!("{e}"))?;
        if let Some(cache) = &policy.spec.cache
            && cache.enabled
        {
            ensure!(
                cache_zone.is_some(),
                "RoutePolicy enables proxy caching, but controller has no --cache-dir configured"
            );
        }
        apply_spec_fields(
            &policy.spec,
            settings,
            upstream,
            cache_zone,
            upload_temp_dir,
        )?;
        if let Some(rl) = &policy.spec.rate_limit
            && let Some(ext) = &rl.external
            && let Some(ca_name) = &ext.ca_secret
            && let Some(external_rate) = settings.traffic.external_rate.as_mut()
        {
            let bytes = crate::ingress::policy::secret_indexed(
                dependencies.0,
                dependencies.1,
                namespace,
                ca_name,
                "ca.crt",
            )
            .with_context(|| format!("external rateLimit caSecret {ca_name} missing ca.crt"))?;
            let pem = String::from_utf8(bytes.to_vec())
                .context("external rateLimit caSecret ca.crt must be UTF-8 PEM")?;
            external_rate.ca_pem = Some(pem);
            external_rate.validate()?;
        }
        if let Some(t) = &policy.spec.traffic
            && let Some(guard_spec) = &t.mirror_guard
            && let Some(rep) = &guard_spec.replace_header_from_secret
            && let Some(guard) = settings.experiment.mirror_guard.as_mut()
        {
            let bytes = crate::ingress::policy::secret_indexed(
                dependencies.0,
                dependencies.1,
                namespace,
                &rep.secret_ref,
                &rep.key,
            )
            .with_context(|| {
                format!(
                    "mirrorGuard replaceHeaderFromSecret Secret {} missing key {}",
                    rep.secret_ref, rep.key
                )
            })?;
            let val = String::from_utf8(bytes.to_vec())
                .context("mirrorGuard replaceHeaderFromSecret value must be UTF-8")?;
            let trimmed = val.trim().to_owned();
            ensure!(
                !trimmed.is_empty() && trimmed.len() <= 8192,
                "mirrorGuard replaceHeaderFromSecret value must be 1..=8192 bytes"
            );
            http::header::HeaderValue::from_str(&trimmed)
                .context("mirrorGuard replaceHeaderFromSecret value is not a valid HTTP header")?;
            guard
                .replace_headers
                .push((rep.header.to_ascii_lowercase(), trimmed));
        }
        // Resolve same-namespace Secret/Service dependencies declared in RoutePolicy.
        let mut synthetic_annotations = BTreeMap::new();
        if let Some(sec) = &policy.spec.security {
            if let Some(jwt) = &sec.jwt {
                synthetic_annotations.insert("rgnix.io/jwt-secret".into(), jwt.secret_name.clone());
                synthetic_annotations.insert("rgnix.io/jwt-issuer".into(), jwt.issuer.clone());
                synthetic_annotations.insert("rgnix.io/jwt-audience".into(), jwt.audience.clone());
                synthetic_annotations
                    .insert("rgnix.io/jwt-algorithm".into(), jwt.algorithm.clone());
            }
            if let Some(auth) = &sec.external_auth {
                synthetic_annotations.insert("rgnix.io/auth-service".into(), auth.service.clone());
                synthetic_annotations.insert("rgnix.io/auth-timeout".into(), auth.timeout.clone());
                if !auth.response_headers.is_empty() {
                    synthetic_annotations.insert(
                        "rgnix.io/auth-response-headers".into(),
                        auth.response_headers.join(","),
                    );
                }
                if let Some(method) = &auth.method {
                    synthetic_annotations.insert("rgnix.io/auth-method".into(), method.clone());
                }
                if !auth.forward_headers.is_empty() {
                    synthetic_annotations.insert(
                        "rgnix.io/auth-forward-headers".into(),
                        auth.forward_headers.join(","),
                    );
                }
                if let Some(ca_ref) = &auth.ca_secret_ref {
                    synthetic_annotations.insert("rgnix.io/auth-ca-secret".into(), ca_ref.clone());
                }
                if let Some(sn) = &auth.server_name {
                    synthetic_annotations.insert("rgnix.io/auth-server-name".into(), sn.clone());
                }
            }
        }
        if let Some(up) = &policy.spec.upstream {
            if let Some(ca) = &up.ca_secret {
                synthetic_annotations.insert("rgnix.io/upstream-ca-secret".into(), ca.clone());
            }
            if let Some(client) = &up.client_secret {
                synthetic_annotations
                    .insert("rgnix.io/upstream-client-secret".into(), client.clone());
            }
        }
        if !synthetic_annotations.is_empty() {
            crate::ingress::policy::apply_resources(
                settings,
                &synthetic_annotations,
                dependencies.0,
                dependencies.1,
                namespace,
            )?;
        }
        if let Some(policy_rollout) = &policy.rollout {
            ensure!(
                rollout.is_none(),
                "RoutePolicy traffic cannot be combined with rgnix.io/traffic-policy annotation on the same route"
            );
            *rollout = Some(policy_rollout.clone());
        }
        Ok(())
    }
}

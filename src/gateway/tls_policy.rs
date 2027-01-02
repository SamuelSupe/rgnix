use super::{
    controller::{Options, Resources},
    references::{ancestor_status, find, objects, text},
    status::{Update, condition},
};
use crate::upstream::Transport;
use anyhow::{Context, Result, ensure};
use kube::ResourceExt;
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeMap;

type PolicySlot = std::result::Result<Transport, String>;
/// Nested map (`namespace -> service -> section -> slot`) allows zero-allocation lookups per backend.
pub(crate) struct Policies(
    BTreeMap<String, BTreeMap<String, BTreeMap<Option<String>, PolicySlot>>>,
);
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Spec {
    target_refs: Vec<super::spec::Reference>,
    validation: Validation,
    #[serde(default)]
    options: BTreeMap<String, String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SubjectAltNameSpec {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    uri: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Validation {
    hostname: String,
    #[serde(default)]
    ca_certificate_refs: Vec<super::spec::Reference>,
    #[serde(
        default,
        rename = "wellKnownCACertificates",
        alias = "wellKnownCaCertificates"
    )]
    well_known_ca_certificates: Option<String>,
    #[serde(default)]
    subject_alt_names: Vec<SubjectAltNameSpec>,
}
fn parse_subject_alt_names(
    specs: &[SubjectAltNameSpec],
) -> Result<Vec<crate::upstream::SubjectAltName>> {
    ensure!(
        specs.len() <= 32,
        "BackendTLSPolicy supports at most 32 subjectAltNames"
    );
    let mut out = Vec::with_capacity(specs.len());
    for entry in specs {
        match entry.kind.as_str() {
            "Hostname" => {
                ensure!(
                    entry.uri.is_none(),
                    "BackendTLSPolicy subjectAltNames Hostname entry cannot set uri"
                );
                let host = entry
                    .hostname
                    .as_deref()
                    .context("BackendTLSPolicy subjectAltNames Hostname entry requires hostname")?;
                ensure!(
                    !host.starts_with('*') && super::routes::valid_hostname(host),
                    "invalid BackendTLSPolicy subjectAltNames hostname {host:?}"
                );
                out.push(crate::upstream::SubjectAltName::Hostname {
                    hostname: host.to_owned(),
                });
            }
            "URI" => {
                ensure!(
                    entry.hostname.is_none(),
                    "BackendTLSPolicy subjectAltNames URI entry cannot set hostname"
                );
                let uri = entry
                    .uri
                    .as_deref()
                    .context("BackendTLSPolicy subjectAltNames URI entry requires uri")?;
                ensure!(
                    !uri.is_empty() && uri.len() <= 2048 && !uri.chars().any(char::is_control),
                    "invalid BackendTLSPolicy subjectAltNames uri {uri:?}"
                );
                let parsed = url::Url::parse(uri).with_context(|| {
                    format!("invalid BackendTLSPolicy subjectAltNames uri {uri:?}")
                })?;
                ensure!(
                    !parsed.scheme().is_empty(),
                    "BackendTLSPolicy subjectAltNames uri requires a scheme"
                );
                out.push(crate::upstream::SubjectAltName::Uri {
                    uri: uri.to_owned(),
                });
            }
            other => {
                anyhow::bail!(
                    "unsupported BackendTLSPolicy subjectAltNames type {other:?} (expected Hostname or URI)"
                );
            }
        }
    }
    Ok(out)
}
fn transport(resources: &Resources, namespace: &str, spec: &Spec) -> Result<Transport> {
    ensure!(
        !spec.target_refs.is_empty() && spec.target_refs.len() <= 16 && spec.options.is_empty(),
        "1..=16 targetRefs and no implementation-specific TLS options are supported"
    );
    for target in &spec.target_refs {
        ensure!(
            target.group.as_deref().unwrap_or("").is_empty()
                && target.kind.as_deref() == Some("Service")
                && target.namespace.is_none()
                && target.port.is_none(),
            "targetRef must be a local Service, optionally with sectionName"
        );
    }
    ensure!(
        !spec.validation.hostname.starts_with('*')
            && super::routes::valid_hostname(&spec.validation.hostname),
        "invalid backend TLS hostname"
    );
    let subject_alt_names = parse_subject_alt_names(&spec.validation.subject_alt_names)?;
    let mut transport = Transport::default();
    transport.server_name = Some(spec.validation.hostname.clone());
    transport.subject_alt_names = subject_alt_names;
    if spec.validation.ca_certificate_refs.is_empty() {
        ensure!(
            spec.validation.well_known_ca_certificates.as_deref() == Some("System"),
            "InvalidCACertificateRef: system trust or a CA reference is required"
        );
    } else {
        ensure!(
            spec.validation.well_known_ca_certificates.is_none()
                && spec.validation.ca_certificate_refs.len() <= 8,
            "InvalidCACertificateRef: choose system trust or at most eight CA references"
        );
        let mut pem = String::new();
        for reference in &spec.validation.ca_certificate_refs {
            let kind = reference.kind.as_deref().unwrap_or("ConfigMap");
            ensure!(
                reference.group.as_deref().unwrap_or("").is_empty()
                    && matches!(kind, "ConfigMap" | "Secret"),
                "InvalidKind: unsupported CA group or kind"
            );
            ensure!(
                reference.namespace.is_none()
                    && reference.section_name.is_none()
                    && reference.port.is_none(),
                "InvalidCACertificateRef: CA references must be local objects"
            );
            let object = find(resources, kind, namespace, &reference.name)
                .context("InvalidCACertificateRef: CA object is missing")?;
            let ca = match kind {
                "ConfigMap" => {
                    if let Some(s) = object.data["data"]["ca.crt"].as_str() {
                        s.to_owned()
                    } else if let Some(b64_raw) = object.data["binaryData"]["ca.crt"].as_str() {
                        let decoded = openssl::base64::decode_block(b64_raw.trim())
                            .context("InvalidCACertificateRef: binaryData ca.crt base64")?;
                        String::from_utf8(decoded)
                            .context("InvalidCACertificateRef: binaryData ca.crt must be UTF-8")?
                    } else {
                        anyhow::bail!("InvalidCACertificateRef: ca.crt missing");
                    }
                }
                "Secret" => {
                    let secret: k8s_openapi::api::core::v1::Secret =
                        serde_json::from_value(serde_json::to_value(object)?)?;
                    String::from_utf8(
                        secret
                            .data
                            .context("InvalidCACertificateRef: Secret data missing")?
                            .get("ca.crt")
                            .context("InvalidCACertificateRef: ca.crt missing")?
                            .0
                            .clone(),
                    )
                    .context("InvalidCACertificateRef: ca.crt must be valid UTF-8")?
                }
                _ => unreachable!(),
            };
            ensure!(
                pem.len() + ca.len() < 1024 * 1024,
                "InvalidCACertificateRef: CA bundle exceeds 1 MiB"
            );
            pem.push_str(&ca);
            pem.push('\n');
        }
        transport
            .set_ca(pem)
            .context("InvalidCACertificateRef: invalid CA bundle")?;
    }
    Ok(transport)
}
fn service_referenced_by_routes(
    resources: &Resources,
    options: &Options,
    svc_ns: &str,
    svc_name: &str,
) -> (bool, bool) {
    let mut any_route = false;
    let mut our_route = false;
    for kind in ["HTTPRoute", "GRPCRoute"] {
        for route in objects(resources, kind) {
            let route_ns = route.namespace().unwrap_or_default();
            let refs_service = route.data["spec"]["rules"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|rule| {
                    let direct = rule["backendRefs"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .any(|b| {
                            text(b, "group", "").is_empty()
                                && text(b, "kind", "Service") == "Service"
                                && b["namespace"].as_str().unwrap_or(&route_ns) == svc_ns
                                && text(b, "name", "") == svc_name
                        });
                    let mirror = rule["filters"].as_array().into_iter().flatten().any(|f| {
                        let b = &f["requestMirror"]["backendRef"];
                        b.is_object()
                            && text(b, "group", "").is_empty()
                            && text(b, "kind", "Service") == "Service"
                            && b["namespace"].as_str().unwrap_or(&route_ns) == svc_ns
                            && text(b, "name", "") == svc_name
                    });
                    direct || mirror
                });
            if !refs_service {
                continue;
            }
            any_route = true;
            let parents = super::references::parse_parent_refs(route);
            if parents.is_empty()
                || parents
                    .iter()
                    .any(|p| super::build::parent_targets(p, &route_ns, options))
            {
                our_route = true;
            }
        }
    }
    // Also count in-scope RoutePolicy/SecurityPolicy service references (mirrors/honeypot/forensic).
    if !our_route {
        for kind in [
            super::route_policy::POLICY_KIND,
            super::security_policy::SECURITY_POLICY_KIND,
        ] {
            for pol in objects(resources, kind) {
                if !super::references::policy_in_scope(resources, options, pol) {
                    continue;
                }
                let pns = pol.namespace().unwrap_or_default();
                let matches_svc_str = |raw: &str| {
                    let host_part = raw.split('/').next().unwrap_or(raw);
                    let svc_only = host_part.split(':').next().unwrap_or(host_part);
                    if let Some((ns, nm)) = svc_only.split_once('.') {
                        nm == svc_name && ns == svc_ns
                    } else if let Some((ns, nm)) = raw.split_once('/') {
                        let nm = nm.split(':').next().unwrap_or(nm);
                        ns == svc_ns && nm == svc_name
                    } else {
                        pns == svc_ns && svc_only == svc_name
                    }
                };
                let rp_traffic = &pol.data["spec"]["traffic"];
                let rp_refs = rp_traffic["backends"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|b| b["service"].as_str())
                    .chain(rp_traffic["mirror"]["service"].as_str())
                    .chain(
                        rp_traffic["mirrors"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter_map(|m| m["service"].as_str()),
                    )
                    .chain(pol.data["spec"]["security"]["externalAuth"]["service"].as_str())
                    .any(matches_svc_str);
                let hp_ref = &pol.data["spec"]["deception"]["honeypotBackendRef"];
                let fm_ref = &pol.data["spec"]["forensic"]["mirrorBackendRef"];
                let sec_refs = [hp_ref, fm_ref].iter().any(|b| {
                    b.is_object()
                        && b["namespace"].as_str().unwrap_or(&pns) == svc_ns
                        && text(b, "name", "") == svc_name
                });
                if rp_refs || sec_refs {
                    any_route = true;
                    our_route = true;
                    break;
                }
            }
        }
    }
    (any_route, our_route)
}

/// Returns `true` if `BackendTLSPolicy` is within watch scope and NOT exclusively targeting
/// Services referenced by other Gateways. Shared between `Policies::build` and admission `preflight`.
pub(crate) fn is_policy_in_scope(
    resources: &Resources,
    options: &Options,
    object: &kube::core::DynamicObject,
) -> bool {
    let namespace = object.namespace().unwrap_or_default();
    if !options.watches_namespace(&namespace) {
        return false;
    }
    let target_refs = object.data["spec"]["targetRefs"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    if !target_refs.is_empty() {
        let mut any_referenced_somewhere = false;
        let mut referenced_by_us = false;
        for target in target_refs {
            if text(target, "group", "").is_empty()
                && text(target, "kind", "") == "Service"
                && target
                    .get("namespace")
                    .is_none_or(serde_json::Value::is_null)
            {
                let name = text(target, "name", "");
                if !name.is_empty() {
                    let (any_r, our_r) =
                        service_referenced_by_routes(resources, options, &namespace, name);
                    any_referenced_somewhere |= any_r;
                    referenced_by_us |= our_r;
                }
            }
        }
        if any_referenced_somewhere && !referenced_by_us {
            return false;
        }
    }
    true
}

impl Policies {
    pub(crate) fn build(
        resources: &Resources,
        options: &Options,
        updates: &mut Vec<Update>,
    ) -> Self {
        let mut policies: Vec<_> = objects(resources, "BackendTLSPolicy").iter().collect();
        // Timestamped cluster policies strictly sort ahead of untimestamped drafts (CE-20).
        policies.sort_by(|a, b| super::references::compare_objects(a, b));
        let mut targets = BTreeMap::new();
        for object in policies {
            let namespace = object.namespace().unwrap_or_default();
            if !is_policy_in_scope(resources, options, object) {
                continue;
            }
            let spec = <Spec as Deserialize>::deserialize(&object.data["spec"]);
            let result = spec
                .as_ref()
                .map_err(|e| anyhow::anyhow!("unsupported BackendTLSPolicy: {e}"))
                .and_then(|s| transport(resources, &namespace, s))
                .map_err(|e| format!("{e:#}"));
            // Even an invalid TLS policy claims its target: traffic must fail closed.
            let mut conflicted = false;
            let mut found = false;
            for target in object.data["spec"]["targetRefs"]
                .as_array()
                .into_iter()
                .flatten()
            {
                if text(target, "group", "").is_empty()
                    && text(target, "kind", "") == "Service"
                    && target
                        .get("namespace")
                        .is_none_or(serde_json::Value::is_null)
                    && target.get("port").is_none_or(serde_json::Value::is_null)
                {
                    let name = text(target, "name", "");
                    let section = target["sectionName"].as_str().map(str::to_owned);
                    found |= find(resources, "Service", &namespace, name).is_some_and(|service| {
                        section.as_ref().is_none_or(|section| {
                            service.data["spec"]["ports"]
                                .as_array()
                                .is_some_and(|ports| {
                                    ports.iter().any(|port| port["name"] == *section)
                                })
                        })
                    });
                    let svc_entries = targets
                        .entry(namespace.clone())
                        .or_insert_with(BTreeMap::new)
                        .entry(name.to_owned())
                        .or_insert_with(BTreeMap::new);
                    if let std::collections::btree_map::Entry::Vacant(entry) =
                        svc_entries.entry(section)
                    {
                        entry.insert(result.clone());
                    } else {
                        conflicted = true;
                    }
                }
            }
            let accepted = result.is_ok() && found && !conflicted;
            let ref_reason = result.as_ref().err().and_then(|message| {
                ["InvalidKind", "InvalidCACertificateRef"]
                    .into_iter()
                    .find(|&reason| message.starts_with(reason))
            });
            let reason = if conflicted {
                "Conflicted"
            } else if !found {
                "TargetNotFound"
            } else if ref_reason.is_some() {
                "NoValidCACertificate"
            } else if accepted {
                "Accepted"
            } else {
                "Invalid"
            };
            let message = result
                .as_ref()
                .err()
                .map(String::as_str)
                .unwrap_or(if conflicted {
                    "An older policy owns this target"
                } else {
                    "Backend TLS policy evaluated"
                });
            updates.push(Update::new(
                "BackendTLSPolicy",
                object,
                ancestor_status(
                    options,
                    json!([
                        condition(object, "Accepted", accepted, reason, message),
                        condition(
                            object,
                            "ResolvedRefs",
                            ref_reason.is_none(),
                            ref_reason.unwrap_or("ResolvedRefs"),
                            message
                        )
                    ]),
                ),
            ));
        }
        Self(targets)
    }
    pub(crate) fn apply(
        &self,
        namespace: &str,
        service: &str,
        section: Option<&str>,
        backend: &mut crate::backend::Backend,
    ) -> Result<bool> {
        if self.0.is_empty() {
            return Ok(false);
        }
        let Some(svc_map) = self.0.get(namespace).and_then(|m| m.get(service)) else {
            return Ok(false);
        };
        let policy = section
            .and_then(|s| {
                svc_map
                    .iter()
                    .find(|(k, _)| k.as_deref() == Some(s))
                    .map(|(_, v)| v)
            })
            .or_else(|| svc_map.get(&None));
        let Some(policy) = policy else {
            return Ok(false);
        };
        let mut transport = policy.as_ref().map_err(|e| anyhow::anyhow!("{e}"))?.clone();
        transport.protocol = backend.profile.protocol.clone();
        transport.identity_pem = backend.profile.identity_pem.clone();
        transport.identity_digest = backend.profile.identity_digest.clone();
        transport.tls_policy = backend.profile.tls_policy.clone();
        backend.tls = true;
        backend.hostname = transport.server_name.clone().unwrap();
        backend.ca_pem = transport.ca_pem.clone();
        backend.profile = transport;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway::references::test_fixtures::dyn_spec;
    use crate::tls_policy::{KxGroup, PqcMode, TlsPolicy};

    #[test]
    fn backend_tls_policy_preserves_upstream_pqc_policy() {
        let mut resources = Resources::new();
        resources.insert(
            "Service".into(),
            vec![dyn_spec(
                "v1",
                "Service",
                "app",
                "api",
                json!({"ports": [{"name": "https", "port": 443}]}),
            )],
        );
        resources.insert(
            "BackendTLSPolicy".into(),
            vec![dyn_spec(
                "gateway.networking.k8s.io/v1",
                "BackendTLSPolicy",
                "app",
                "api-tls",
                json!({
                    "targetRefs": [{"group": "", "kind": "Service", "name": "api"}],
                    "validation": {
                        "hostname": "api.internal.example.com",
                        "wellKnownCACertificates": "System"
                    }
                }),
            )],
        );
        let options = Options::for_test();
        let mut updates = vec![];
        let policies = Policies::build(&resources, &options, &mut updates);
        let mut backend =
            crate::backend::Backend::new(vec![], false, "api.app.svc".into(), "api.app.svc".into());
        backend.profile.tls_policy = TlsPolicy {
            pqc: PqcMode::Required,
            groups: Some(vec![KxGroup::X25519MLKEM768]),
            ..Default::default()
        };
        assert!(policies.apply("app", "api", None, &mut backend).unwrap());
        assert!(backend.tls);
        assert_eq!(backend.hostname, "api.internal.example.com");
        assert_eq!(backend.profile.tls_policy.pqc, PqcMode::Required);
        assert_eq!(
            backend.profile.tls_policy.groups,
            Some(vec![KxGroup::X25519MLKEM768])
        );
    }

    #[test]
    fn backend_tls_policy_subject_alt_names_validation_matching_and_scope() {
        use crate::upstream::SubjectAltName;
        use openssl::{
            asn1::Asn1Time,
            hash::MessageDigest,
            pkey::PKey,
            rsa::Rsa,
            x509::{X509Builder, X509NameBuilder, extension::SubjectAlternativeName},
        };

        let mut resources = Resources::new();
        resources.insert(
            "Service".into(),
            vec![
                dyn_spec(
                    "v1",
                    "Service",
                    "app",
                    "api",
                    json!({"ports": [{"name": "https", "port": 443}]}),
                ),
                dyn_spec(
                    "v1",
                    "Service",
                    "app",
                    "bad-san",
                    json!({"ports": [{"name": "https", "port": 443}]}),
                ),
                dyn_spec(
                    "v1",
                    "Service",
                    "other",
                    "unwatched",
                    json!({"ports": [{"name": "https", "port": 443}]}),
                ),
            ],
        );
        resources.insert(
            "BackendTLSPolicy".into(),
            vec![
                dyn_spec(
                    "gateway.networking.k8s.io/v1",
                    "BackendTLSPolicy",
                    "app",
                    "api-san",
                    json!({
                        "targetRefs": [{"group": "", "kind": "Service", "name": "api"}],
                        "validation": {
                            "hostname": "api.internal.example.com",
                            "wellKnownCACertificates": "System",
                            "subjectAltNames": [
                                {"type": "Hostname", "hostname": "api.svc.internal"},
                                {"type": "URI", "uri": "spiffe://cluster.local/ns/app/sa/api"}
                            ]
                        }
                    }),
                ),
                dyn_spec(
                    "gateway.networking.k8s.io/v1",
                    "BackendTLSPolicy",
                    "app",
                    "bad-san-policy",
                    json!({
                        "targetRefs": [{"group": "", "kind": "Service", "name": "bad-san"}],
                        "validation": {
                            "hostname": "bad.internal.example.com",
                            "wellKnownCACertificates": "System",
                            "subjectAltNames": [
                                {"type": "IPAddress", "hostname": "10.0.0.1"}
                            ]
                        }
                    }),
                ),
                dyn_spec(
                    "gateway.networking.k8s.io/v1",
                    "BackendTLSPolicy",
                    "other",
                    "other-gw-policy",
                    json!({
                        "targetRefs": [{"group": "", "kind": "Service", "name": "unwatched"}],
                        "validation": {
                            "hostname": "unwatched.example.com",
                            "wellKnownCACertificates": "System"
                        }
                    }),
                ),
            ],
        );
        let mut options = Options::for_test();
        options.namespaces = vec!["app".into()];
        let mut updates = vec![];
        let policies = Policies::build(&resources, &options, &mut updates);

        // Out-of-scope namespace policy must NOT receive status updates from this Gateway.
        assert!(
            !updates
                .iter()
                .any(|u| u.object.name_any() == "other-gw-policy"),
            "out-of-scope namespace BackendTLSPolicy must be ignored"
        );
        // Unsupported SAN type must be rejected fail-closed.
        let bad_up = updates
            .iter()
            .find(|u| u.object.name_any() == "bad-san-policy")
            .expect("bad-san-policy status update");
        assert_eq!(
            bad_up.status["ancestors"][0]["conditions"][0]["status"],
            "False"
        );

        let mut backend =
            crate::backend::Backend::new(vec![], false, "api.app.svc".into(), "api.app.svc".into());
        assert!(policies.apply("app", "api", None, &mut backend).unwrap());
        assert_eq!(
            backend.profile.subject_alt_names,
            vec![
                SubjectAltName::Hostname {
                    hostname: "api.svc.internal".into()
                },
                SubjectAltName::Uri {
                    uri: "spiffe://cluster.local/ns/app/sa/api".into()
                },
            ]
        );
        let mut bad_backend =
            crate::backend::Backend::new(vec![], false, "bad.app.svc".into(), "bad.app.svc".into());
        assert!(
            policies
                .apply("app", "bad-san", None, &mut bad_backend)
                .is_err()
        );

        // Real X.509 SAN matching: wildcard single-label DNS & exact URI matching.
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "api.svc.internal").unwrap();
        let name = name.build();
        let mut b = X509Builder::new().unwrap();
        b.set_version(2).unwrap();
        b.set_subject_name(&name).unwrap();
        b.set_issuer_name(&name).unwrap();
        b.set_pubkey(&key).unwrap();
        b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        let san_ext = SubjectAlternativeName::new()
            .dns("*.svc.internal")
            .uri("spiffe://cluster.local/ns/app/sa/api")
            .build(&b.x509v3_context(None, None))
            .unwrap();
        b.append_extension(san_ext).unwrap();
        b.sign(&key, MessageDigest::sha256()).unwrap();
        let cert = b.build();

        assert!(SubjectAltName::matches_any_x509(
            &[SubjectAltName::Hostname {
                hostname: "api.svc.internal".into()
            }],
            &cert
        ));
        assert!(!SubjectAltName::matches_any_x509(
            &[SubjectAltName::Hostname {
                hostname: "deep.sub.svc.internal".into()
            }],
            &cert
        ));
        assert!(SubjectAltName::matches_any_x509(
            &[SubjectAltName::Uri {
                uri: "spiffe://cluster.local/ns/app/sa/api".into()
            }],
            &cert
        ));
        assert!(!SubjectAltName::matches_any_x509(
            &[SubjectAltName::Uri {
                uri: "spiffe://cluster.local/ns/other/sa/api".into()
            }],
            &cert
        ));
    }
}

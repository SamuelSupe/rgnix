#[cfg(test)]
use super::CONTROLLER;
use super::{History, Options, Resources};
use crate::certificates::{FastBuildHasher, FastMap};
use k8s_openapi::api::{
    core::v1::{Secret, Service},
    discovery::v1::EndpointSlice,
    networking::v1::{IngressServiceBackend, IngressSpec},
};
use kube::ResourceExt;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashMap},
    sync::Arc,
};

pub(crate) struct BackendResources<'a> {
    services: FastMap<(&'a str, &'a str), &'a Service>,
    slices: FastMap<(&'a str, &'a str), Vec<&'a EndpointSlice>>,
    secrets: FastMap<(&'a str, &'a str), &'a Secret>,
}

impl<'a> BackendResources<'a> {
    pub(crate) fn new(services: &'a [Arc<Service>], slices: &'a [Arc<EndpointSlice>]) -> Self {
        let hasher = FastBuildHasher::default();
        let mut index = Self {
            services: HashMap::with_capacity_and_hasher(services.len(), hasher),
            slices: HashMap::with_capacity_and_hasher(slices.len(), hasher),
            secrets: HashMap::with_hasher(hasher),
        };
        for service in services {
            if let Some(namespace) = service.metadata.namespace.as_deref() {
                let name = service
                    .metadata
                    .name
                    .as_deref()
                    .or(service.metadata.generate_name.as_deref())
                    .unwrap_or_default();
                index.services.entry((namespace, name)).or_insert(service);
            }
        }
        for slice in slices {
            if let Some(namespace) = slice.metadata.namespace.as_deref()
                && let Some(service) = slice.labels().get("kubernetes.io/service-name")
            {
                index
                    .slices
                    .entry((namespace, service))
                    .or_default()
                    .push(slice);
            }
        }
        index
    }

    pub(crate) fn with_secrets(mut self, secrets: &'a [Arc<Secret>]) -> Self {
        self.secrets.reserve(secrets.len());
        for secret in secrets {
            if let Some(namespace) = secret.metadata.namespace.as_deref() {
                let name = secret
                    .metadata
                    .name
                    .as_deref()
                    .or(secret.metadata.generate_name.as_deref())
                    .unwrap_or_default();
                self.secrets.entry((namespace, name)).or_insert(secret);
            }
        }
        self
    }

    pub(crate) fn secret(&self, namespace: &str, name: &str) -> Option<&'a Secret> {
        self.secrets.get(&(namespace, name)).copied()
    }

    pub(crate) fn service(&self, namespace: &str, name: &str) -> Option<&'a Service> {
        self.services.get(&(namespace, name)).copied()
    }

    pub(crate) fn resolve(
        &self,
        namespace: &str,
        reference: &IngressServiceBackend,
    ) -> (crate::model::Backend, Option<String>) {
        let name = reference.name.as_str();
        super::service_backend(
            self.service(namespace, name),
            self.slices
                .get(&(namespace, name))
                .map_or(&[], Vec::as_slice),
            namespace,
            reference,
        )
    }
}

impl Resources {
    pub(super) fn prepare(&mut self, options: &Options, history: &History) -> [u8; 32] {
        self.classes.retain(|c| c.name_any() == options.class);
        let class = self.classes.first();
        let enabled = class.is_some_and(|c| {
            c.spec.as_ref().is_some_and(|s| {
                s.controller.as_deref() == Some(options.effective_controller_name())
            })
        });
        let default = class.is_some_and(|c| {
            c.annotations()
                .get("ingressclass.kubernetes.io/is-default-class")
                .is_some_and(|v| v == "true")
        });
        self.ingresses.retain(|i| {
            enabled
                && i.spec.as_ref().is_some_and(|s| {
                    s.ingress_class_name
                        .as_ref()
                        .map_or(default, |c| c == &options.class)
                })
        });
        // Timestamped cluster Ingresses strictly sort ahead of untimestamped drafts (CE-20).
        sort_ingresses(&mut self.ingresses);
        let mut services = BTreeSet::new();
        let mut secrets = BTreeSet::new();
        let mut maps = BTreeSet::new();
        let mut checkpoints = BTreeSet::new();
        let maps_by_key: HashMap<(String, String), &Arc<k8s_openapi::api::core::v1::ConfigMap>> =
            self.maps
                .iter()
                .map(|m| ((m.namespace().unwrap_or_default(), m.name_any()), m))
                .collect();
        for ingress in &self.ingresses {
            let ns = ingress.namespace().unwrap_or_default();
            let uid = ingress.uid().unwrap_or_default();
            for spec in ingress.spec.iter().chain(history.routes.get(&uid)) {
                service_dependencies(spec, &ns, &mut services);
            }
            if let Some(spec) = &ingress.spec {
                for tls in spec.tls.iter().flatten() {
                    if let Some(name) = &tls.secret_name {
                        secrets.insert((ns.clone(), name.clone()));
                    }
                }
            }
            let policies = super::policy::annotations(ingress.annotations());
            for values in
                std::iter::once(&policies).chain(history.accepted.get(&uid).map(|a| &a.policy))
            {
                super::policy::dependencies(values, &ns, &mut services, &mut secrets);
            }
            if ingress.annotations().get("rgnix.io/script").is_none()
                && (!policies.is_empty() || history.accepted.contains_key(&uid))
            {
                if let Some(accepted) =
                    super::checkpoint::restore_indexed(&maps_by_key, options, &uid, "builtin")
                {
                    service_dependencies(&accepted.spec, &ns, &mut services);
                    super::policy::dependencies(&accepted.policy, &ns, &mut services, &mut secrets);
                }
                checkpoints.insert(super::checkpoint::name(&options.class, &uid));
            }
            if let Some((name, _)) = ingress
                .annotations()
                .get("rgnix.io/script")
                .and_then(|r| r.split_once('/'))
            {
                maps.insert((ns.clone(), name.to_string()));
                {
                    let plugin_uid = maps_by_key
                        .get(&(ns, name.to_owned()))
                        .copied()
                        .and_then(|m| m.uid());
                    if let Some(accepted) = plugin_uid.as_deref().and_then(|id| {
                        super::checkpoint::restore_indexed(&maps_by_key, options, &uid, id)
                    }) && accepted.namespace == ingress.namespace().unwrap_or_default()
                        && accepted.name == ingress.name_any()
                    {
                        service_dependencies(&accepted.spec, &accepted.namespace, &mut services);
                        super::policy::dependencies(
                            &accepted.policy,
                            &accepted.namespace,
                            &mut services,
                            &mut secrets,
                        );
                    }
                    checkpoints.insert(super::checkpoint::name(&options.class, &uid));
                }
            }
        }
        self.services
            .retain(|s| services.contains(&(s.namespace().unwrap_or_default(), s.name_any())));
        self.slices.retain(|s| {
            s.labels()
                .get("kubernetes.io/service-name")
                .is_some_and(|name| {
                    services.contains(&(s.namespace().unwrap_or_default(), name.clone()))
                })
        });
        self.secrets
            .retain(|s| secrets.contains(&(s.namespace().unwrap_or_default(), s.name_any())));
        self.maps.retain(|m| {
            maps.contains(&(m.namespace().unwrap_or_default(), m.name_any()))
                || (m.namespace().as_deref() == Some(&options.publish_namespace)
                    && checkpoints.contains(&m.name_any()))
        });
        self.services.sort_by_key(|s| (s.namespace(), s.name_any()));
        self.slices.sort_by_key(|s| (s.namespace(), s.name_any()));
        self.secrets.sort_by_key(|s| (s.namespace(), s.name_any()));
        self.maps.sort_by_key(|s| (s.namespace(), s.name_any()));
        // Status, resourceVersion and unrelated resources must not trigger recompilation/publication.
        // Stream directly into SHA-256 without materializing a cluster-wide serde_json::Value DOM.
        use std::io::Write;
        let mut out =
            std::io::BufWriter::with_capacity(16 * 1024, crate::model::HashWriter(Sha256::new()));
        for c in &self.classes {
            let _ = serde_json::to_writer(
                &mut out,
                &(
                    c.uid(),
                    &c.spec,
                    c.annotations()
                        .get("ingressclass.kubernetes.io/is-default-class"),
                ),
            );
        }
        let _ = out.write_all(b"\x1f");
        for i in &self.ingresses {
            let _ = serde_json::to_writer(
                &mut out,
                &(
                    i.uid(),
                    i.namespace(),
                    i.name_any(),
                    i.creation_timestamp(),
                    &i.spec,
                    i.annotations().get("rgnix.io/script"),
                    i.annotations().get("rgnix.io/rolled-back-revision"),
                    i.annotations().get(super::release::PROGRESS),
                    super::policy::annotations(i.annotations()),
                ),
            );
        }
        let _ = out.write_all(b"\x1f");
        for s in &self.services {
            let _ =
                serde_json::to_writer(&mut out, &(s.namespace(), s.name_any(), s.uid(), &s.spec));
        }
        let _ = out.write_all(b"\x1f");
        for s in &self.slices {
            let _ = serde_json::to_writer(
                &mut out,
                &(
                    s.namespace(),
                    s.name_any(),
                    &s.address_type,
                    &s.endpoints,
                    &s.ports,
                    s.labels().get("kubernetes.io/service-name"),
                    s.owner_references(),
                ),
            );
        }
        let _ = out.write_all(b"\x1f");
        for s in &self.secrets {
            let _ = serde_json::to_writer(&mut out, &(s.namespace(), s.name_any(), &s.data));
        }
        let _ = out.write_all(b"\x1f");
        for m in &self.maps {
            let _ = serde_json::to_writer(
                &mut out,
                &(
                    m.namespace(),
                    m.name_any(),
                    m.uid(),
                    &m.data,
                    &m.binary_data,
                ),
            );
        }
        let _ = out.flush();
        out.into_inner().unwrap().0.finalize().into()
    }
}

pub(super) fn sort_ingresses(ingresses: &mut [Arc<k8s_openapi::api::networking::v1::Ingress>]) {
    ingresses.sort_by_key(|i| {
        (
            i.creation_timestamp().is_none(),
            i.creation_timestamp(),
            i.namespace(),
            i.name_any(),
        )
    });
}

pub(super) fn ingress_backends(
    spec: &IngressSpec,
) -> impl Iterator<Item = &k8s_openapi::api::networking::v1::IngressBackend> {
    spec.default_backend.iter().chain(
        spec.rules
            .iter()
            .flatten()
            .flat_map(|r| r.http.iter())
            .flat_map(|h| &h.paths)
            .map(|p| &p.backend),
    )
}

fn service_dependencies(spec: &IngressSpec, ns: &str, names: &mut BTreeSet<(String, String)>) {
    for service in ingress_backends(spec).filter_map(|b| b.service.as_ref()) {
        names.insert((ns.into(), service.name.clone()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn indexed_backend_resolution_scopes_names_and_checks_service_ownership() {
        let service = |namespace, uid| {
            Arc::new(
                serde_json::from_value(json!({
                    "metadata": {"name": "app", "namespace": namespace, "uid": uid},
                    "spec": {"ports": [{"name": "http", "port": 80}]}
                }))
                .unwrap(),
            )
        };
        let slice = |namespace, uid, address| {
            Arc::new(
                serde_json::from_value(json!({
                    "metadata": {
                        "namespace": namespace,
                        "labels": {"kubernetes.io/service-name": "app"},
                        "ownerReferences": [{"apiVersion": "v1", "kind": "Service", "name": "app", "uid": uid}]
                    },
                    "addressType": "IPv4",
                    "ports": [{"name": "http", "port": 8080}],
                    "endpoints": [{"addresses": [address]}]
                }))
                .unwrap(),
            )
        };
        let services = [service("team-a", "current"), service("team-b", "other")];
        let slices = [
            slice("team-a", "old", "192.0.2.1"),
            slice("team-b", "other", "192.0.2.2"),
            slice("team-a", "current", "192.0.2.3"),
        ];
        let index = BackendResources::new(&services, &slices);
        let named =
            serde_json::from_value(json!({"name": "app", "port": {"name": "http"}})).unwrap();
        let numeric =
            serde_json::from_value(json!({"name": "app", "port": {"number": 80}})).unwrap();
        for (namespace, reference, expected) in [
            ("team-a", &named, "192.0.2.3:8080"),
            ("team-b", &numeric, "192.0.2.2:8080"),
        ] {
            let (backend, warning) = index.resolve(namespace, reference);
            assert_eq!(warning, None);
            assert_eq!(backend.endpoints.len(), 1);
            assert_eq!(backend.endpoints[0].address.to_string(), expected);
        }
        assert!(index.resolve("missing", &named).1.is_some());
    }

    #[test]
    fn prepare_digest_detects_in_place_configmap_binary_data_updates() {
        let options = Options::for_test();
        let make_resources = |wasm_bytes: &[u8], rv: &str| {
            let class = Arc::new(
                serde_json::from_value(json!({
                    "metadata": {"name": "rgnix", "uid": "cls-1"},
                    "spec": {"controller": CONTROLLER}
                }))
                .unwrap(),
            );
            let ingress = Arc::new(
                serde_json::from_value(json!({
                    "metadata": {
                        "name": "app",
                        "namespace": "default",
                        "uid": "ing-1",
                        "annotations": {"rgnix.io/script": "plugin-cm/main.wasm"}
                    },
                    "spec": {
                        "ingressClassName": "rgnix",
                        "rules": [{
                            "host": "example.com",
                            "http": {
                                "paths": [{
                                    "path": "/",
                                    "pathType": "Prefix",
                                    "backend": {"service": {"name": "web", "port": {"number": 80}}}
                                }]
                            }
                        }]
                    }
                }))
                .unwrap(),
            );
            let cm = Arc::new(
                serde_json::from_value(json!({
                    "metadata": {
                        "name": "plugin-cm",
                        "namespace": "default",
                        "uid": "cm-1",
                        "resourceVersion": rv
                    },
                    "binaryData": {
                        "main.wasm": crate::script::encode_base64(wasm_bytes)
                    }
                }))
                .unwrap(),
            );
            Resources {
                ingresses: vec![ingress],
                classes: vec![class],
                services: vec![],
                slices: vec![],
                secrets: vec![],
                maps: vec![cm],
            }
        };
        let history = History::default();
        let d_old = make_resources(b"\0asm\x01\0\0\0old", "3").prepare(&options, &history);
        let d_same = make_resources(b"\0asm\x01\0\0\0old", "4").prepare(&options, &history);
        let d_new = make_resources(b"\0asm\x01\0\0\0new", "5").prepare(&options, &history);
        assert_eq!(
            d_old, d_same,
            "resourceVersion-only changes must not change digest"
        );
        assert_ne!(
            d_old, d_new,
            "in-place ConfigMap binaryData updates must change input digest"
        );
    }

    #[test]
    fn service_backend_host_header_distinguishes_ports_on_same_service() {
        let service = Arc::new(
            serde_json::from_value(json!({
                "metadata": {"name": "catalog", "namespace": "shop", "uid": "svc-1"},
                "spec": {"ports": [
                    {"name": "http", "port": 80},
                    {"name": "alt", "port": 81}
                ]}
            }))
            .unwrap(),
        );
        let slice = Arc::new(
            serde_json::from_value(json!({
                "metadata": {
                    "namespace": "shop",
                    "labels": {"kubernetes.io/service-name": "catalog"},
                    "ownerReferences": [{"apiVersion": "v1", "kind": "Service", "name": "catalog", "uid": "svc-1"}]
                },
                "addressType": "IPv4",
                "ports": [
                    {"name": "http", "port": 8080},
                    {"name": "alt", "port": 8081}
                ],
                "endpoints": [{"addresses": ["192.0.2.10"]}]
            }))
            .unwrap(),
        );
        let services = [service];
        let slices = [slice];
        let index = BackendResources::new(&services, &slices);
        let port80 =
            serde_json::from_value(json!({"name": "catalog", "port": {"number": 80}})).unwrap();
        let port81 =
            serde_json::from_value(json!({"name": "catalog", "port": {"number": 81}})).unwrap();
        let named_alt =
            serde_json::from_value(json!({"name": "catalog", "port": {"name": "alt"}})).unwrap();
        let (b80, w80) = index.resolve("shop", &port80);
        let (b81, w81) = index.resolve("shop", &port81);
        let (balt, walt) = index.resolve("shop", &named_alt);
        assert_eq!((w80, w81, walt), (None, None, None));
        assert_eq!(b80.hostname, "catalog.shop.svc");
        assert_eq!(b81.hostname, "catalog.shop.svc");
        assert_eq!(b80.host_header, "catalog.shop.svc:80");
        assert_eq!(b81.host_header, "catalog.shop.svc:81");
        assert_eq!(balt.host_header, "catalog.shop.svc:81");
    }
}

use crate::gateway::{controller::Resources, references::permitted, spec, tls_policy};
use crate::model::{Backend, Settings};
use anyhow::{Result, ensure};
use k8s_openapi::api::networking::v1::{IngressServiceBackend, ServiceBackendPort};
use std::{collections::BTreeMap, sync::Arc};

pub(super) struct ResolvedRuleBackends {
    pub weights: Vec<(Option<String>, u32)>,
    pub bindings: BTreeMap<String, String>,
    pub mirror_backend: Option<String>,
}

pub(super) struct BackendContext<'a> {
    pub resources: &'a Resources,
    pub backend_index: &'a crate::ingress::BackendResources<'a>,
    pub tls_policies: &'a tls_policy::Policies,
    pub ns: &'a str,
    pub kind: &'a str,
    pub uid: &'a str,
    pub listener_valid: bool,
    pub failed_policy: bool,
    pub allow_zero_weight: bool,
    pub settings: &'a Settings,
    pub backend_options: &'a crate::backend::Options,
    pub backend_tls: bool,
}

pub(super) fn resolve_rule_backends(
    ctx: &BackendContext<'_>,
    rule: &spec::Rule,
    snapshot_backends: &mut BTreeMap<String, Arc<Backend>>,
    resolved: &mut bool,
    ref_reason: &mut &'static str,
) -> ResolvedRuleBackends {
    let mut weights = Vec::new();
    let mut bindings = BTreeMap::new();
    let mut mirror_backend = None;
    for (backend, mirrored) in rule
        .backend_refs
        .iter()
        .map(|b| (b, false))
        .chain(rule.mirror().map(|m| (&m.backend_ref, true)))
        .filter(|_| !ctx.failed_policy)
    {
        let weight = backend.weight.unwrap_or(1);
        if weight == 0 && !ctx.allow_zero_weight && !mirrored {
            continue;
        }
        let backend_ns = backend.namespace.as_deref().unwrap_or(ctx.ns);
        let key = format!(
            "gateway:{}:{backend_ns}/{}:{}",
            ctx.uid,
            backend.name,
            backend.port.unwrap_or(0)
        );
        let invalid = if !backend.group.as_deref().unwrap_or("").is_empty()
            || backend.kind.as_deref().unwrap_or("Service") != "Service"
        {
            Some("InvalidKind")
        } else if !permitted(
            ctx.resources,
            ctx.ns,
            ctx.kind,
            backend_ns,
            "Service",
            &backend.name,
        ) {
            Some("RefNotPermitted")
        } else if !backend.filters.is_empty() || backend.port.is_none() {
            Some("UnsupportedValue")
        } else {
            None
        };
        if let Some(error) = invalid {
            *resolved = false;
            *ref_reason = error;
            if !mirrored {
                weights.push((None, weight));
            }
            continue;
        }
        let reference = IngressServiceBackend {
            name: backend.name.clone(),
            port: Some(ServiceBackendPort {
                name: None,
                number: backend.port.map(i32::from),
            }),
        };
        let (mut backend_value, error) = ctx.backend_index.resolve(backend_ns, &reference);
        if error.is_some() {
            *resolved = false;
            *ref_reason = "BackendNotFound";
            if !mirrored {
                weights.push((None, weight));
            }
            continue;
        }
        backend_value.tls = ctx.backend_tls;
        backend_value.options = ctx.backend_options.clone();
        backend_value.profile = ctx.settings.upstream.clone();
        backend_value.ca_pem = ctx.settings.upstream.ca_pem.clone();
        if let Some(name) = &ctx.settings.upstream.server_name {
            backend_value.hostname = name.clone();
        }
        let svc_obj = ctx.backend_index.service(backend_ns, &backend.name);
        let svc_labels = svc_obj.and_then(|s| s.metadata.labels.as_ref());
        backend_value.tags = crate::backend::BackendTags {
            variant: Some(
                svc_labels
                    .and_then(|l| l.get("rgnix.io/variant"))
                    .cloned()
                    .unwrap_or_else(|| backend.name.clone()),
            ),
            version: svc_labels.and_then(|l| {
                l.get("app.kubernetes.io/version")
                    .or_else(|| l.get("version"))
                    .cloned()
            }),
            commit: svc_labels.and_then(|l| l.get("rgnix.io/git-sha")).cloned(),
        };
        let service_port = svc_obj
            .and_then(|s| s.spec.as_ref())
            .and_then(|s| s.ports.as_ref())
            .and_then(|ports| {
                ports.iter().find(|p| {
                    Some(p.port) == backend.port.map(i32::from)
                        && p.protocol.as_deref().unwrap_or("TCP") == "TCP"
                })
            });
        let tls = ctx.tls_policies.apply(
            backend_ns,
            &backend.name,
            service_port.and_then(|p| p.name.as_deref()),
            &mut backend_value,
        );
        if tls.is_err() {
            *resolved = false;
            *ref_reason = "InvalidCACertificateRef";
            if !mirrored {
                weights.push((None, weight));
            }
            continue;
        }
        match service_port.and_then(|p| p.app_protocol.as_deref()) {
            None => {}
            Some(protocol)
                if protocol.eq_ignore_ascii_case("kubernetes.io/ws")
                    || protocol.eq_ignore_ascii_case("http") => {}
            Some(protocol)
                if backend_value.tls
                    && (protocol.eq_ignore_ascii_case("https")
                        || protocol.eq_ignore_ascii_case("kubernetes.io/wss")) => {}
            Some(protocol)
                if protocol.eq_ignore_ascii_case("kubernetes.io/h2c")
                    || protocol.eq_ignore_ascii_case("h2c")
                    || protocol.eq_ignore_ascii_case("http2")
                    || protocol.eq_ignore_ascii_case("grpc")
                    || (backend_value.tls && protocol.eq_ignore_ascii_case("grpcs")) =>
            {
                backend_value.profile.protocol = crate::upstream::Protocol::Http2;
            }
            Some(_) => {
                *resolved = false;
                *ref_reason = "UnsupportedProtocol";
                if !mirrored {
                    weights.push((None, weight));
                }
                continue;
            }
        }
        if !ctx.listener_valid {
            continue;
        }
        snapshot_backends
            .entry(key.clone())
            .or_insert_with(|| Arc::new(backend_value));
        if mirrored {
            mirror_backend = Some(key);
            continue;
        }
        bindings.insert(
            format!("{backend_ns}/{}:{}", backend.name, backend.port.unwrap()),
            key.clone(),
        );
        if backend_ns == ctx.ns {
            bindings.insert(
                format!("{}:{}", backend.name, backend.port.unwrap()),
                key.clone(),
            );
        }
        weights.push((Some(key), weight));
    }
    ResolvedRuleBackends {
        weights,
        bindings,
        mirror_backend,
    }
}

pub(super) fn validate_gateway_retry(retry: &spec::Retry) -> Result<()> {
    if let Some(attempts) = retry.attempts {
        ensure!(
            (1..=16).contains(&attempts),
            "HTTPRoute retry.attempts must be 1..=16"
        );
    }
    for &code in &retry.codes {
        ensure!(
            matches!(code, 403 | 404 | 429 | 500 | 502 | 503 | 504),
            "unsupported HTTPRoute retry status code {code}"
        );
    }
    if let Some(backoff) = &retry.backoff {
        let dur = crate::gateway::timeouts::duration(backoff)?;
        ensure!(
            dur <= std::time::Duration::from_secs(30),
            "HTTPRoute retry.backoff must be <= 30s"
        );
    }
    Ok(())
}

pub(super) fn apply_gateway_retry(
    retry: &spec::Retry,
    policy: &mut crate::upstream::RequestPolicy,
    upload_temp_dir: Option<&std::path::Path>,
) {
    policy.configured = true;
    policy.buffering = true;
    if let Some(dir) = upload_temp_dir {
        policy.temp_path = dir.to_path_buf();
    }
    policy.next.clear();
    policy.next.insert("error".into());
    policy.next.insert("timeout".into());
    if retry.codes.is_empty() {
        policy.next.insert("http_502".into());
        policy.next.insert("http_503".into());
        policy.next.insert("http_504".into());
    } else {
        for &code in &retry.codes {
            policy.next.insert(format!("http_{code}"));
        }
    }
    // Gateway API `attempts` is the number of retries after the initial attempt.
    policy.tries = retry.attempts.map_or(2, |a| a as usize + 1);
    if let Some(backoff) = &retry.backoff
        && let Ok(dur) = crate::gateway::timeouts::duration(backoff)
    {
        policy.backoff = dur;
    }
}

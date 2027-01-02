use anyhow::{Result, ensure};
#[cfg(feature = "kubernetes")]
use k8s_openapi::api::networking::v1::IngressSpec;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Domains(pub BTreeMap<String, BTreeSet<String>>);

pub fn namespace_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && !value.starts_with('-')
        && !value.ends_with('-')
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
/// RFC 1123 DNS-subdomain name (used for Kubernetes Secret, ConfigMap, Gateway,
/// GatewayClass, and Gateway API SectionName/rule names; `<= 253` chars, `.` allowed).
pub fn dns_subdomain_name(value: &str) -> bool {
    !value.is_empty() && value.len() <= 253 && value.split('.').all(namespace_name)
}
fn valid_host(host: &str) -> bool {
    let name = host.strip_prefix("*.").unwrap_or(host);
    host.is_empty() || dns_subdomain_name(name)
}
fn covers(pattern: &str, host: &str) -> bool {
    pattern == host
        || (!host.starts_with("*.")
            && pattern.strip_prefix("*.").is_some_and(|suffix| {
                host.strip_suffix(suffix)
                    .and_then(|p| p.strip_suffix('.'))
                    .is_some_and(|p| !p.is_empty() && !p.contains('.'))
            }))
}
fn overlap(left: &str, right: &str) -> bool {
    covers(left, right) || covers(right, left)
}

fn parent_wildcard(host: &str) -> Option<String> {
    if host.is_empty() || host.starts_with("*.") {
        return None;
    }
    let (label, suffix) = host.split_once('.')?;
    (!label.is_empty()).then(|| format!("*.{suffix}"))
}

/// Returns all ancestor wildcard patterns covering `host` under multi-label Gateway matching
/// (e.g. `api.prod.example.com` -> `["*.prod.example.com", "*.example.com"]`,
/// `*.prod.example.com` -> `["*.example.com"]`).
fn ancestor_wildcards(host: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = host.strip_prefix("*.").unwrap_or(host);
    while let Some((label, suffix)) = cur.split_once('.') {
        if !label.is_empty() {
            out.push(format!("*.{suffix}"));
        }
        cur = suffix;
    }
    out
}

fn covers_multilabel(pattern: &str, host: &str) -> bool {
    if pattern == host {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        let target = host.strip_prefix("*.").unwrap_or(host);
        return target
            .strip_suffix(suffix)
            .and_then(|p| p.strip_suffix('.'))
            .is_some_and(|p| !p.is_empty());
    }
    false
}

fn overlap_multilabel(left: &str, right: &str) -> bool {
    covers_multilabel(left, right) || covers_multilabel(right, left)
}

fn normalize_host(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

impl Domains {
    pub fn validate(&self) -> Result<()> {
        let max_grants = super::tenancy_max_namespaces().saturating_mul(4).max(4096);
        ensure!(
            self.0.len() <= max_grants,
            "at most {max_grants} domain grants"
        );
        // Check both single-label parent wildcards AND multi-label / wildcard-to-wildcard
        // ancestors so Gateway API multi-label wildcard matching cannot bypass tenant grants.
        for (host, namespaces) in &self.0 {
            ensure!(
                valid_host(host)
                    && !namespaces.is_empty()
                    && namespaces.iter().all(|n| namespace_name(n)),
                "invalid domain grant"
            );
            for wildcard in parent_wildcard(host)
                .into_iter()
                .chain(ancestor_wildcards(host))
            {
                if let Some(owners) = self.0.get(&wildcard) {
                    ensure!(
                        namespaces == owners,
                        "overlapping domain grants must authorize the same namespaces"
                    );
                }
            }
        }
        Ok(())
    }
    #[cfg(feature = "kubernetes")]
    pub fn authorize(&self, namespace: &str, spec: &IngressSpec) -> Result<()> {
        for host in hosts(spec) {
            let direct = self.0.get(&host).is_some_and(|o| o.contains(namespace));
            let via_wildcard = !direct
                && parent_wildcard(&host)
                    .and_then(|w| self.0.get(&w))
                    .is_some_and(|o| o.contains(namespace));
            ensure!(
                direct || via_wildcard,
                "namespace {namespace} is not authorized for domain {host:?}"
            );
        }
        Ok(())
    }
}
#[cfg(feature = "kubernetes")]
pub fn hosts(spec: &IngressSpec) -> BTreeSet<String> {
    let mut names: BTreeSet<_> = spec
        .rules
        .iter()
        .flatten()
        .map(|r| normalize_host(r.host.as_deref().unwrap_or("")))
        .chain(
            spec.tls
                .iter()
                .flatten()
                .flat_map(|t| t.hosts.iter().flatten())
                .map(|n| normalize_host(n)),
        )
        .collect();
    if spec.default_backend.is_some() {
        names.insert(String::new());
    }
    names
}

#[cfg(feature = "kubernetes")]
/// Without explicit grants, domains belong to the first namespace, across all path types.
pub fn claim(
    namespace: &str,
    spec: &IngressSpec,
    grants: Option<&Domains>,
    owners: &mut BTreeMap<String, String>,
) -> Result<()> {
    if let Some(grants) = grants {
        return grants.authorize(namespace, spec);
    }
    let names = hosts(spec);
    for host in &names {
        let conflict = if host.starts_with("*.") {
            owners
                .iter()
                .any(|(other, owner)| owner != namespace && overlap(host, other))
        } else {
            owners.get(host).is_some_and(|owner| owner != namespace)
                || parent_wildcard(host)
                    .and_then(|w| owners.get(&w))
                    .is_some_and(|owner| owner != namespace)
        };
        ensure!(
            !conflict,
            "domain {host:?} belongs to another namespace; configure an explicit shared domain grant"
        );
    }
    for host in names {
        owners.entry(host).or_insert_with(|| namespace.into());
    }
    Ok(())
}

/// Read-only multi-tenant domain ownership validation for Gateway API routes.
/// Does NOT mutate `owners`; callers must invoke `commit_gateway` once the route
/// is accepted (or programmed fail-closed) so rejected routes cannot squat domains.
pub fn check_gateway(
    namespace: &str,
    hostnames: &[String],
    grants: Option<&Domains>,
    owners: &BTreeMap<String, String>,
) -> Result<BTreeSet<String>> {
    let names: BTreeSet<String> = if hostnames.is_empty() {
        std::iter::once(String::new()).collect()
    } else {
        hostnames.iter().map(|h| normalize_host(h)).collect()
    };
    if let Some(grants) = grants {
        for host in &names {
            let direct = grants.0.get(host).is_some_and(|o| o.contains(namespace));
            let via_wc = !direct
                && parent_wildcard(host)
                    .into_iter()
                    .chain(ancestor_wildcards(host))
                    .any(|w| grants.0.get(&w).is_some_and(|o| o.contains(namespace)));
            ensure!(
                direct || via_wc,
                "namespace {namespace} is not authorized for domain {host:?}"
            );
        }
        return Ok(names);
    }
    for host in &names {
        let conflict = if host.is_empty() {
            owners.get("").is_some_and(|owner| owner != namespace)
        } else {
            owners.iter().any(|(other, owner)| {
                !other.is_empty() && owner != namespace && overlap_multilabel(host, other)
            })
        };
        ensure!(
            !conflict,
            "domain {host:?} belongs to another namespace; configure an explicit shared domain grant"
        );
    }
    Ok(names)
}

/// Records validated Gateway host ownership after a route is programmed.
pub fn commit_gateway(
    namespace: &str,
    names: BTreeSet<String>,
    owners: &mut BTreeMap<String, String>,
) {
    for host in names {
        owners.entry(host).or_insert_with(|| namespace.into());
    }
}

/// Multi-tenant domain ownership enforcement for Gateway API routes (supports multi-label
/// wildcard overlap detection when explicit domain grants are not configured).
#[cfg(test)]
pub fn claim_gateway(
    namespace: &str,
    hostnames: &[String],
    grants: Option<&Domains>,
    owners: &mut BTreeMap<String, String>,
) -> Result<()> {
    let names = check_gateway(namespace, hostnames, grants, owners)?;
    if grants.is_none() {
        commit_gateway(namespace, names, owners);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_subdomain_allows_dotted_k8s_resources_while_namespace_stays_strict_label() {
        for valid_sub in [
            "kube-root-ca.crt",
            "api.prod.example.com-tls",
            "jwt.keys.v1",
            "api.v1",
            "simple-name",
            "a",
        ] {
            assert!(
                dns_subdomain_name(valid_sub),
                "expected valid DNS subdomain: {valid_sub}"
            );
        }
        assert!(!namespace_name("kube-root-ca.crt"));
        assert!(!namespace_name("api.prod.example.com-tls"));
        assert!(namespace_name("prod-edge-01"));

        for invalid in [
            "",
            ".leading",
            "trailing.",
            "double..dot",
            "-leading-dash.ok",
            "bad-.label",
            "UPPER.case",
            "has/slash",
            &"a".repeat(254),
            &format!("{}.ok", "a".repeat(64)),
        ] {
            assert!(
                !dns_subdomain_name(invalid),
                "expected invalid DNS subdomain: {invalid}"
            );
        }
        // Exactly 253 chars made of valid labels is accepted.
        let max_len = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(max_len.len(), 253);
        assert!(dns_subdomain_name(&max_len));
    }
}

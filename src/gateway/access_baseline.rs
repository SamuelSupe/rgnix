//! Non-weakenable Gateway-level platform authentication and upstream TLS baseline
//! attached via Gateway-targeted `SecurityPolicy.spec.accessBaseline`.

#[cfg(feature = "kubernetes")]
use super::{
    controller::Resources,
    references::permitted_from_group,
    security_policy::{SECURITY_POLICY_GROUP, SECURITY_POLICY_KIND},
};
#[cfg(feature = "kubernetes")]
use crate::{model::Settings, security::jwt::Jwt, tls_policy::PqcMode};
#[cfg(feature = "kubernetes")]
use anyhow::bail;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::time::Duration;
#[cfg(feature = "kubernetes")]
use std::{collections::BTreeMap, sync::Arc};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RequiredAuthMode {
    #[default]
    None,
    Jwt,
    ExternalAuth,
    Any,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BaselineJwtSpec {
    pub secret_name: String,
    #[serde(default)]
    pub namespace: Option<String>,
    pub issuer: String,
    pub audience: String,
    #[serde(default = "default_rs256")]
    pub algorithm: String,
}

fn default_rs256() -> String {
    "RS256".into()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BaselineExternalAuthSpec {
    pub service: String,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default = "default_auth_timeout")]
    pub timeout: String,
    #[serde(default)]
    pub response_headers: Vec<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub forward_headers: Vec<String>,
    #[serde(default)]
    pub ca_secret_ref: Option<String>,
    #[serde(default)]
    pub server_name: Option<String>,
}

fn default_auth_timeout() -> String {
    "3s".into()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessBaselineException {
    pub namespace: String,
    pub route_kind: String,
    pub route_name: String,
    pub allow_unauthenticated: bool,
    pub allow_plaintext_upstream: bool,
    pub allow_without_mtls: bool,
    pub allow_without_pqc: bool,
    pub reason: String,
    pub expires_at: Option<String>,
}

impl Default for AccessBaselineException {
    fn default() -> Self {
        Self {
            namespace: String::new(),
            route_kind: "HTTPRoute".into(),
            route_name: String::new(),
            allow_unauthenticated: false,
            allow_plaintext_upstream: false,
            allow_without_mtls: false,
            allow_without_pqc: false,
            reason: String::new(),
            expires_at: None,
        }
    }
}

impl AccessBaselineException {
    pub fn validate(&self) -> Result<Option<i64>> {
        ensure!(
            crate::tenancy::namespace_name(&self.namespace),
            "accessBaseline exception has invalid namespace {:?}",
            self.namespace
        );
        ensure!(
            matches!(self.route_kind.as_str(), "HTTPRoute" | "GRPCRoute"),
            "accessBaseline exception routeKind must be HTTPRoute or GRPCRoute"
        );
        ensure!(
            crate::tenancy::dns_subdomain_name(&self.route_name),
            "accessBaseline exception has invalid routeName {:?}",
            self.route_name
        );
        ensure!(
            !self.reason.trim().is_empty() && self.reason.len() <= 512,
            "accessBaseline exception requires a non-empty reason (<= 512 chars)"
        );
        ensure!(
            self.allow_unauthenticated
                || self.allow_plaintext_upstream
                || self.allow_without_mtls
                || self.allow_without_pqc,
            "accessBaseline exception must grant at least one explicit exception flag"
        );
        self.expires_at
            .as_deref()
            .map(crate::model::parse_rfc3339_unix)
            .transpose()
            .context("invalid accessBaseline exception expiresAt")
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessBaselineSpec {
    pub require_auth: RequiredAuthMode,
    pub default_jwt: Option<BaselineJwtSpec>,
    pub default_external_auth: Option<BaselineExternalAuthSpec>,
    pub trusted_jwt_issuers: Vec<String>,
    pub require_upstream_tls: bool,
    pub require_upstream_mtls: bool,
    pub require_upstream_pqc: bool,
    pub approved_exceptions: Vec<AccessBaselineException>,
}

impl AccessBaselineSpec {
    pub fn is_active(&self) -> bool {
        self.require_auth != RequiredAuthMode::None
            || self.default_jwt.is_some()
            || self.default_external_auth.is_some()
            || !self.trusted_jwt_issuers.is_empty()
            || self.require_upstream_tls
            || self.require_upstream_mtls
            || self.require_upstream_pqc
            || !self.approved_exceptions.is_empty()
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.trusted_jwt_issuers.len() <= 64,
            "accessBaseline.trustedJwtIssuers allows at most 64 entries"
        );
        for iss in &self.trusted_jwt_issuers {
            ensure!(
                !iss.is_empty() && iss.len() <= 1024 && !iss.chars().any(char::is_control),
                "invalid trustedJwtIssuers entry {iss:?}"
            );
        }
        if let Some(jwt) = &self.default_jwt {
            ensure!(
                crate::tenancy::dns_subdomain_name(&jwt.secret_name),
                "invalid accessBaseline.defaultJwt.secretName"
            );
            if let Some(ns) = &jwt.namespace {
                ensure!(
                    crate::tenancy::namespace_name(ns),
                    "invalid accessBaseline.defaultJwt.namespace"
                );
            }
            ensure!(
                !jwt.issuer.is_empty()
                    && jwt.issuer.len() <= 1024
                    && !jwt.audience.is_empty()
                    && jwt.audience.len() <= 1024
                    && crate::security::jwt::is_supported_algorithm(&jwt.algorithm),
                "invalid accessBaseline.defaultJwt issuer/audience/algorithm"
            );
        }
        if let Some(ext) = &self.default_external_auth {
            #[cfg(feature = "kubernetes")]
            crate::ingress::policy::auth_service_with_scheme(&ext.service)?;
            #[cfg(not(feature = "kubernetes"))]
            ensure!(
                !ext.service.trim().is_empty(),
                "accessBaseline.defaultExternalAuth.service cannot be empty"
            );
            if let Some(ns) = &ext.namespace {
                ensure!(
                    crate::tenancy::namespace_name(ns),
                    "invalid accessBaseline.defaultExternalAuth.namespace"
                );
            }
            let timeout = crate::config::duration(&ext.timeout)?;
            ensure!(
                !timeout.is_zero() && timeout <= Duration::from_secs(30),
                "accessBaseline.defaultExternalAuth timeout must be 1ms..=30s"
            );
            if let Some(ca_ref) = &ext.ca_secret_ref {
                ensure!(
                    crate::tenancy::dns_subdomain_name(ca_ref.trim()),
                    "invalid accessBaseline.defaultExternalAuth.caSecretRef"
                );
            }
            let check = crate::security::External {
                url: "http://auth/".into(),
                timeout,
                response_headers: ext
                    .response_headers
                    .iter()
                    .map(|h| h.trim().to_ascii_lowercase())
                    .filter(|h| !h.is_empty())
                    .collect(),
                method: ext.method.as_ref().map(|m| m.trim().to_ascii_uppercase()),
                forward_headers: ext
                    .forward_headers
                    .iter()
                    .map(|h| h.trim().to_ascii_lowercase())
                    .filter(|h| !h.is_empty())
                    .collect(),
                server_name: ext.server_name.as_ref().map(|s| s.trim().to_owned()),
                ..Default::default()
            };
            check.validate()?;
        }
        ensure!(
            self.approved_exceptions.len() <= 256,
            "accessBaseline.approvedExceptions allows at most 256 entries"
        );
        for exc in &self.approved_exceptions {
            exc.validate()?;
        }
        Ok(())
    }
}

#[cfg(feature = "kubernetes")]
#[derive(Clone, Debug)]
struct CompiledException {
    spec: AccessBaselineException,
    expires_at_unix: Option<i64>,
}

#[cfg(feature = "kubernetes")]
#[derive(Clone)]
pub struct CompiledAccessBaseline {
    pub spec: AccessBaselineSpec,
    default_jwt: Option<Arc<Jwt>>,
    default_external: Option<crate::security::External>,
    exceptions: Vec<CompiledException>,
}

#[cfg(feature = "kubernetes")]
fn now_unix_secs() -> i64 {
    crate::controls::now_unix_secs()
}

#[cfg(feature = "kubernetes")]
impl CompiledAccessBaseline {
    pub(crate) fn compile(
        spec: &AccessBaselineSpec,
        policy_ns: &str,
        res: &Resources,
        bidx: &crate::ingress::BackendResources<'_>,
    ) -> Result<Self> {
        spec.validate()?;
        let default_jwt = if let Some(jwt) = &spec.default_jwt {
            let tns = jwt.namespace.as_deref().unwrap_or(policy_ns);
            if tns != policy_ns {
                ensure!(
                    permitted_from_group(
                        res,
                        SECURITY_POLICY_GROUP,
                        policy_ns,
                        SECURITY_POLICY_KIND,
                        tns,
                        "Secret",
                        &jwt.secret_name
                    ),
                    "RefNotPermitted: accessBaseline.defaultJwt Secret {tns}/{} requires ReferenceGrant",
                    jwt.secret_name
                );
            }
            let sec = bidx.secret(tns, &jwt.secret_name).with_context(|| {
                format!(
                    "accessBaseline.defaultJwt Secret {tns}/{} not found",
                    jwt.secret_name
                )
            })?;
            let bytes = sec
                .data
                .as_ref()
                .and_then(|d| d.get("jwks.json"))
                .map(|b| b.0.as_slice())
                .with_context(|| {
                    format!(
                        "accessBaseline.defaultJwt Secret {tns}/{} missing jwks.json",
                        jwt.secret_name
                    )
                })?;
            let jspec = crate::security::jwt::Spec {
                source: format!("secret:{tns}/{}", jwt.secret_name),
                issuer: jwt.issuer.clone(),
                audience: jwt.audience.clone(),
                algorithm: jwt.algorithm.clone(),
            };
            Some(Jwt::from_bytes(jspec, bytes)?)
        } else {
            None
        };

        let default_external = if let Some(ext) = &spec.default_external_auth {
            let tns = ext.namespace.as_deref().unwrap_or(policy_ns);
            let (svc_be, path, use_tls) =
                crate::ingress::policy::auth_service_with_scheme(&ext.service)?;
            if tns != policy_ns {
                ensure!(
                    permitted_from_group(
                        res,
                        SECURITY_POLICY_GROUP,
                        policy_ns,
                        SECURITY_POLICY_KIND,
                        tns,
                        "Service",
                        &svc_be.name
                    ),
                    "RefNotPermitted: accessBaseline.defaultExternalAuth Service {tns}/{} requires ReferenceGrant",
                    svc_be.name
                );
            }
            let (backend, warning) = bidx.resolve(tns, &svc_be);
            ensure!(
                warning.is_none() && !backend.endpoints.is_empty(),
                "accessBaseline.defaultExternalAuth Service {tns}/{} unavailable",
                svc_be.name
            );
            let endpoints = backend.endpoints.iter().map(|e| e.address).collect();
            let address = backend.endpoints[0].address;
            let server_name = if use_tls {
                Some(
                    ext.server_name
                        .as_deref()
                        .map(str::trim)
                        .map(str::to_owned)
                        .unwrap_or_else(|| backend.hostname.clone()),
                )
            } else {
                None
            };
            let ca_pem = if let Some(ca_ref) = &ext.ca_secret_ref {
                let ca_name = ca_ref.trim();
                if tns != policy_ns {
                    ensure!(
                        permitted_from_group(
                            res,
                            SECURITY_POLICY_GROUP,
                            policy_ns,
                            SECURITY_POLICY_KIND,
                            tns,
                            "Secret",
                            ca_name
                        ),
                        "RefNotPermitted: accessBaseline.defaultExternalAuth caSecretRef {tns}/{ca_name} requires ReferenceGrant"
                    );
                }
                let sec = bidx.secret(tns, ca_name).with_context(|| {
                    format!(
                        "accessBaseline.defaultExternalAuth caSecretRef {tns}/{ca_name} not found"
                    )
                })?;
                let bytes = sec
                    .data
                    .as_ref()
                    .and_then(|d| d.get("ca.crt"))
                    .map(|b| b.0.as_slice())
                    .with_context(|| {
                        format!(
                            "accessBaseline.defaultExternalAuth caSecretRef {tns}/{ca_name} missing ca.crt"
                        )
                    })?;
                Some(
                    String::from_utf8(bytes.to_vec())
                        .context("accessBaseline.defaultExternalAuth ca.crt must be UTF-8")?,
                )
            } else {
                None
            };
            let url = if let Some(sn) = &server_name {
                format!("https://{sn}:{}{path}", address.port())
            } else {
                format!("http://{address}{path}")
            };
            let auth = crate::security::External {
                url,
                endpoints,
                pool: Some(Arc::new(backend)),
                timeout: crate::config::duration(&ext.timeout)?,
                response_headers: ext
                    .response_headers
                    .iter()
                    .map(|h| h.trim().to_ascii_lowercase())
                    .filter(|h| !h.is_empty())
                    .collect(),
                method: ext.method.as_ref().map(|m| m.trim().to_ascii_uppercase()),
                forward_headers: ext
                    .forward_headers
                    .iter()
                    .map(|h| h.trim().to_ascii_lowercase())
                    .filter(|h| !h.is_empty())
                    .collect(),
                server_name,
                ca_pem,
            };
            auth.validate()?;
            Some(auth)
        } else {
            None
        };

        let mut exceptions = Vec::with_capacity(spec.approved_exceptions.len());
        for exc in &spec.approved_exceptions {
            let exp = exc.validate()?;
            exceptions.push(CompiledException {
                spec: exc.clone(),
                expires_at_unix: exp,
            });
        }
        Ok(Self {
            spec: spec.clone(),
            default_jwt,
            default_external,
            exceptions,
        })
    }

    pub fn exception_counts(&self) -> (usize, usize) {
        let now = now_unix_secs();
        let mut active = 0usize;
        let mut expired = 0usize;
        for exc in &self.exceptions {
            if exc.expires_at_unix.is_some_and(|e| now >= e) {
                expired += 1;
            } else {
                active += 1;
            }
        }
        (active, expired)
    }

    fn matching_exception_at(
        &self,
        ns: &str,
        kind: &str,
        name: &str,
        now: i64,
    ) -> Option<&AccessBaselineException> {
        self.exceptions
            .iter()
            .find(|e| {
                e.spec.namespace == ns
                    && e.spec.route_kind == kind
                    && e.spec.route_name == name
                    && e.expires_at_unix.is_none_or(|exp| now < exp)
            })
            .map(|e| &e.spec)
    }

    /// Applies inherited platform defaults and enforces non-weakenable authentication & upstream TLS
    /// invariants on a route. Fails closed with `PolicyLocked:` on any unauthorized weakening.
    pub fn enforce_route(
        &self,
        route: (&str, &str, &str),
        settings: &mut Settings,
        weights: &[(Option<String>, u32)],
        mirror_backends: &[Option<String>],
        backends: &BTreeMap<String, Arc<crate::backend::Backend>>,
    ) -> Result<()> {
        self.enforce_route_at(
            route,
            settings,
            weights,
            mirror_backends,
            backends,
            now_unix_secs(),
        )
    }

    pub(crate) fn enforce_route_at(
        &self,
        (ns, kind, name): (&str, &str, &str),
        settings: &mut Settings,
        weights: &[(Option<String>, u32)],
        mirror_backends: &[Option<String>],
        backends: &BTreeMap<String, Arc<crate::backend::Backend>>,
        now: i64,
    ) -> Result<()> {
        let exc = self.matching_exception_at(ns, kind, name, now);
        let allow_unauth = exc.is_some_and(|e| e.allow_unauthenticated);
        let allow_plain = exc.is_some_and(|e| e.allow_plaintext_upstream);
        let allow_no_mtls = exc.is_some_and(|e| e.allow_without_mtls);
        let allow_no_pqc = exc.is_some_and(|e| e.allow_without_pqc);

        // 1. Prevent tenant routes from replacing platform-mandated default authenticators with
        //    untrusted keys/services, then inherit platform defaults when the route omits them.
        if !allow_unauth {
            if let Some(def_jwt) = &self.default_jwt {
                if let Some(route_jwt) = &settings.security.jwt {
                    ensure!(
                        route_jwt.spec.source == def_jwt.spec.source,
                        "PolicyLocked: route {kind} {ns}/{name} cannot override platform accessBaseline.defaultJwt key source ({:?})",
                        route_jwt.spec.source
                    );
                } else {
                    settings.security.jwt = Some(def_jwt.clone());
                }
            }
            if let Some(def_ext) = &self.default_external {
                if let Some(route_ext) = &settings.security.external {
                    ensure!(
                        route_ext.url == def_ext.url,
                        "PolicyLocked: route {kind} {ns}/{name} cannot override platform accessBaseline.defaultExternalAuth service"
                    );
                } else {
                    settings.security.external = Some(def_ext.clone());
                }
            }
        }

        // 2. Enforce trusted JWT issuer allowlist whenever a JWT authenticator is active
        //    (falling back to [defaultJwt.issuer] when trustedJwtIssuers is omitted).
        if let Some(jwt) = &settings.security.jwt {
            if !self.spec.trusted_jwt_issuers.is_empty() {
                ensure!(
                    self.spec
                        .trusted_jwt_issuers
                        .iter()
                        .any(|iss| iss == &jwt.spec.issuer),
                    "PolicyLocked: route {kind} {ns}/{name} JWT issuer {:?} is not in platform trustedJwtIssuers",
                    jwt.spec.issuer
                );
            } else if let Some(def_jwt) = &self.spec.default_jwt {
                ensure!(
                    jwt.spec.issuer == def_jwt.issuer,
                    "PolicyLocked: route {kind} {ns}/{name} JWT issuer {:?} does not match platform accessBaseline.defaultJwt.issuer",
                    jwt.spec.issuer
                );
            }
        }

        // 3. Enforce minimum authentication requirement.
        if !allow_unauth {
            match self.spec.require_auth {
                RequiredAuthMode::None => {}
                RequiredAuthMode::Jwt => ensure!(
                    settings.security.jwt.is_some(),
                    "PolicyLocked: platform baseline requires JWT authentication on {kind} {ns}/{name}"
                ),
                RequiredAuthMode::ExternalAuth => ensure!(
                    settings.security.external.is_some(),
                    "PolicyLocked: platform baseline requires externalAuth on {kind} {ns}/{name}"
                ),
                RequiredAuthMode::Any => ensure!(
                    settings.security.jwt.is_some() || settings.security.external.is_some(),
                    "PolicyLocked: platform baseline requires JWT or externalAuth on {kind} {ns}/{name}"
                ),
            }
        }

        // 4. Enforce upstream TLS, mTLS, and PQC requirements across all resolved primary and
        //    shadow mirror rule backends.
        let need_tls = (self.spec.require_upstream_tls && !allow_plain)
            || (self.spec.require_upstream_mtls && !allow_no_mtls)
            || (self.spec.require_upstream_pqc && !allow_no_pqc);
        if need_tls {
            for be_key in weights
                .iter()
                .filter_map(|(k, _)| k.as_deref())
                .chain(mirror_backends.iter().filter_map(|k| k.as_deref()))
            {
                let Some(be) = backends.get(be_key) else {
                    continue;
                };
                if (self.spec.require_upstream_tls && !allow_plain) && !be.tls {
                    bail!(
                        "PolicyLocked: platform baseline requires encrypted upstream TLS for backend {be_key} on {kind} {ns}/{name}"
                    );
                }
                if (self.spec.require_upstream_mtls && !allow_no_mtls)
                    && !(be.tls
                        && (be.profile.identity_pem.is_some()
                            || settings.upstream.identity_pem.is_some()))
                {
                    bail!(
                        "PolicyLocked: platform baseline requires upstream mTLS client certificate for backend {be_key} on {kind} {ns}/{name}"
                    );
                }
                if (self.spec.require_upstream_pqc && !allow_no_pqc)
                    && !(be.tls
                        && (be.profile.tls_policy.pqc == PqcMode::Required
                            || settings.upstream.tls_policy.pqc == PqcMode::Required))
                {
                    bail!(
                        "PolicyLocked: platform baseline requires upstream hybrid PQC (sslPqc=required) for backend {be_key} on {kind} {ns}/{name}"
                    );
                }
            }
        }
        Ok(())
    }
}

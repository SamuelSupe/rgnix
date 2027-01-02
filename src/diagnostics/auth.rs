use super::Options;
use crate::model::RuntimeSnapshot;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, sync::Arc};

/// Extended identity metadata returned by external [`AuthVerifier`] implementations
/// (e.g., OIDC/mTLS agent verifiers) without altering [`Principal`] wire compatibility.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AuthIdentity {
    pub principal: Principal,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_sponsor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_method: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
}

/// Three-state authentication decision returned by [`AuthVerifier::verify`].
#[derive(Clone, Debug)]
pub enum AuthDecision {
    /// Authenticated with full structured identity metadata.
    Authenticated(AuthIdentity),
    /// Verifier does not handle these credentials; caller may fall through to built-in static tokens.
    Abstain,
    /// Verifier explicitly rejected the presented credentials (e.g., expired, tampered, or revoked);
    /// callers MUST fail closed and MUST NOT fall back to static bearer tokens.
    Deny { reason: String },
}

/// Pluggable authentication verifier for Admin API and management surfaces.
pub trait AuthVerifier: Send + Sync {
    /// Legacy simple principal hook retained for backward compatibility.
    fn authenticate(&self, _headers: &http::HeaderMap) -> Option<Principal> {
        None
    }

    fn authenticate_identity(&self, headers: &http::HeaderMap) -> Option<AuthIdentity> {
        self.authenticate(headers).map(|principal| AuthIdentity {
            principal,
            agent_id: None,
            human_sponsor: None,
            auth_method: Some("custom".into()),
            groups: Vec::new(),
        })
    }

    /// Preferred three-state verification hook supporting explicit fail-closed denial.
    ///
    /// Defaults to mapping [`AuthVerifier::authenticate_identity`]: `Some(id)` yields
    /// [`AuthDecision::Authenticated`] and `None` yields [`AuthDecision::Abstain`].
    fn verify(&self, headers: &http::HeaderMap) -> AuthDecision {
        match self.authenticate_identity(headers) {
            Some(identity) => AuthDecision::Authenticated(identity),
            None => AuthDecision::Abstain,
        }
    }

    /// Indicates whether [`AuthVerifier::verify`] may perform blocking I/O or heavy crypto.
    ///
    /// Defaults to `true` so the single-threaded Admin server isolates external verifiers onto
    /// `spawn_blocking` workers. Pure in-memory verifiers may override this to return `false`.
    fn may_block(&self) -> bool {
        true
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Reader,
    Writer,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Principal {
    pub name: String,
    pub role: Role,
    /// An omitted scope grants global administration; an empty list grants nothing.
    pub namespaces: Option<BTreeSet<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct User {
    name: String,
    role: Role,
    namespaces: Option<BTreeSet<String>>,
    token_sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    users: Vec<User>,
    #[serde(default)]
    disabled: bool,
    #[serde(default)]
    revoked_tokens_sha256: Vec<String>,
}
#[derive(Clone, Default)]
pub struct Credentials {
    entries: Vec<([u8; 32], Principal)>,
    disabled: bool,
    revoked: Vec<[u8; 32]>,
    custom_verifier: Option<Arc<dyn AuthVerifier>>,
}
fn parse_sha256_hex(hex: &str, label: &str) -> Result<[u8; 32]> {
    ensure!(
        hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()),
        "{label} requires 64 hexadecimal digits"
    );
    let mut hash = [0u8; 32];
    for (i, byte) in hash.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| anyhow::anyhow!("invalid {label}"))?;
    }
    Ok(hash)
}
impl Credentials {
    pub fn load(options: &Options) -> Result<Self> {
        let mut entries = vec![];
        let mut disabled = false;
        let mut revoked = vec![];
        for (path, name, role) in [
            (&options.admin_token_file, "writer", Role::Writer),
            (&options.admin_read_token_file, "reader", Role::Reader),
        ] {
            if let Some(hash) = Options::token_hash(path)? {
                entries.push((
                    hash,
                    Principal {
                        name: name.into(),
                        role,
                        namespaces: None,
                    },
                ));
            }
        }
        if let Some(path) = &options.admin_users_file {
            let bytes = crate::controls::read_bounded(path, 1024 * 1024)?;
            let file: File = serde_json::from_slice(&bytes)?;
            disabled = file.disabled;
            ensure!(
                file.users.len() <= 1024,
                "at most 1024 management identities"
            );
            ensure!(
                file.revoked_tokens_sha256.len() <= 4096,
                "at most 4096 revoked token digests"
            );
            for raw_revoked in file.revoked_tokens_sha256 {
                revoked.push(parse_sha256_hex(&raw_revoked, "revoked_tokens_sha256")?);
            }
            for user in file.users {
                ensure!(
                    !user.name.is_empty()
                        && user.name.len() <= 128
                        && user
                            .name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"-_.@".contains(&b)),
                    "invalid management identity name"
                );
                let hash = parse_sha256_hex(&user.token_sha256, "token_sha256")?;
                if let Some(names) = &user.namespaces {
                    ensure!(
                        names.len() <= 1024
                            && names.iter().all(|n| crate::tenancy::namespace_name(n)),
                        "invalid management namespace scope"
                    );
                }
                entries.push((
                    hash,
                    Principal {
                        name: user.name,
                        role: user.role,
                        namespaces: user.namespaces,
                    },
                ));
            }
        }
        let mut names = BTreeSet::new();
        let mut hashes = BTreeSet::new();
        for (hash, user) in &entries {
            ensure!(
                names.insert(&user.name) && hashes.insert(*hash),
                "management identities and tokens must be distinct"
            );
        }
        Ok(Self {
            entries,
            disabled,
            revoked,
            custom_verifier: None,
        })
    }
    pub fn with_custom_verifier(mut self, verifier: Arc<dyn AuthVerifier>) -> Self {
        self.custom_verifier = Some(verifier);
        self
    }
    pub fn is_disabled(&self) -> bool {
        self.disabled
    }
    fn authenticate_static(&self, headers: &http::HeaderMap) -> Option<Principal> {
        let mut values = headers.get_all("authorization").iter();
        let token = values.next()?.to_str().ok()?.strip_prefix("Bearer ")?;
        if token.len() > 4096 || values.next().is_some() {
            return None;
        }
        let hash = Sha256::digest(token.as_bytes());
        if self
            .revoked
            .iter()
            .any(|rev| crate::crypto::constant_time_eq(rev, &hash))
        {
            return None;
        }
        self.entries
            .iter()
            .find(|(expected, _)| crate::crypto::constant_time_eq(expected, &hash))
            .map(|(_, user)| user.clone())
    }
    pub fn verify(&self, headers: &http::HeaderMap) -> AuthDecision {
        if self.disabled {
            return AuthDecision::Deny {
                reason: "management authentication is administratively disabled".into(),
            };
        }
        if let Some(custom) = &self.custom_verifier {
            match custom.verify(headers) {
                AuthDecision::Authenticated(identity) => {
                    return AuthDecision::Authenticated(identity);
                }
                AuthDecision::Deny { reason } => return AuthDecision::Deny { reason },
                AuthDecision::Abstain => {}
            }
        }
        match self.authenticate_static(headers) {
            Some(principal) => AuthDecision::Authenticated(AuthIdentity {
                principal,
                agent_id: None,
                human_sponsor: None,
                auth_method: Some("static_bearer".into()),
                groups: Vec::new(),
            }),
            None => AuthDecision::Abstain,
        }
    }
    pub fn authenticate(&self, headers: &http::HeaderMap) -> Option<Principal> {
        match self.verify(headers) {
            AuthDecision::Authenticated(identity) => Some(identity.principal),
            AuthDecision::Abstain | AuthDecision::Deny { .. } => None,
        }
    }
}

impl AuthVerifier for Credentials {
    fn authenticate(&self, headers: &http::HeaderMap) -> Option<Principal> {
        Credentials::authenticate(self, headers)
    }

    fn authenticate_identity(&self, headers: &http::HeaderMap) -> Option<AuthIdentity> {
        match Credentials::verify(self, headers) {
            AuthDecision::Authenticated(identity) => Some(identity),
            AuthDecision::Abstain | AuthDecision::Deny { .. } => None,
        }
    }

    fn verify(&self, headers: &http::HeaderMap) -> AuthDecision {
        Credentials::verify(self, headers)
    }

    fn may_block(&self) -> bool {
        self.custom_verifier.as_ref().is_some_and(|v| v.may_block())
    }
}
impl Principal {
    pub fn writer(&self) -> bool {
        matches!(self.role, Role::Writer)
    }
    pub fn global(&self) -> bool {
        self.namespaces.is_none()
    }
    pub fn allows(&self, namespace: &str) -> bool {
        self.namespaces
            .as_ref()
            .is_none_or(|names| names.contains(namespace))
    }
    pub fn route(&self, route: &crate::model::Route) -> bool {
        self.global()
            || route
                .id
                .split_once('/')
                .is_some_and(|(ns, _)| self.allows(ns))
    }
    pub fn view(&self, snapshot: &RuntimeSnapshot) -> RuntimeSnapshot {
        let mut view = snapshot.clone();
        if self.global() {
            return view;
        }
        view.source_bundle = None;
        let gateway_mode = view.gateway.is_some();
        for host in &mut view.hosts {
            host.routes
                .retain(|route| (host.ingress || gateway_mode) && self.route(route));
        }
        if let Some(gateway) = &mut view.gateway {
            for listener in &mut gateway.listeners {
                listener.entries.retain(|entry| self.route(&entry.route));
            }
        }
        view.hosts.retain(|h| !h.routes.is_empty());
        let backends: BTreeSet<_> = view
            .hosts
            .iter()
            .flat_map(|h| &h.routes)
            .flat_map(|r| r.allowed_backends.values().cloned())
            .collect();
        view.backends.retain(|key, _| backends.contains(key));
        view.certificates.retain(|c| {
            view.hosts
                .iter()
                .any(|h| h.listener == c.listener && h.names.contains(&c.name))
        });
        view.reindex();
        view
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct CustomOidcVerifier;
    impl AuthVerifier for CustomOidcVerifier {
        fn verify(&self, headers: &http::HeaderMap) -> AuthDecision {
            match headers.get("x-oidc-token").and_then(|v| v.to_str().ok()) {
                Some("valid-agent") => AuthDecision::Authenticated(AuthIdentity {
                    principal: Principal {
                        name: "agent-oidc".into(),
                        role: Role::Writer,
                        namespaces: None,
                    },
                    agent_id: Some("agent-007".into()),
                    human_sponsor: Some("sponsor@example.com".into()),
                    auth_method: Some("oidc_jwt".into()),
                    groups: vec!["platform".into()],
                }),
                Some("revoked") => AuthDecision::Deny {
                    reason: "oidc token revoked".into(),
                },
                _ => AuthDecision::Abstain,
            }
        }

        fn may_block(&self) -> bool {
            false
        }
    }

    #[test]
    fn custom_verifier_deny_never_falls_back_to_static_bearer() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let tok_path = dir.path().join("admin.token");
        let static_tok = "static-admin-token-0123456789abcdef0123456789";
        std::fs::write(&tok_path, static_tok)?;
        let opts = Options {
            admin_token_file: Some(tok_path),
            ..Default::default()
        };
        let creds = Credentials::load(&opts)?.with_custom_verifier(Arc::new(CustomOidcVerifier));

        // 1. Authenticated via custom verifier returns full AuthIdentity.
        let mut h_ok = http::HeaderMap::new();
        h_ok.insert(
            "x-oidc-token",
            http::HeaderValue::from_static("valid-agent"),
        );
        let id = creds.authenticate_identity(&h_ok).expect("custom auth");
        assert_eq!(id.principal.name, "agent-oidc");
        assert_eq!(id.agent_id.as_deref(), Some("agent-007"));
        assert_eq!(id.human_sponsor.as_deref(), Some("sponsor@example.com"));

        // 2. Explicit Deny MUST NOT fall back even when a valid static Bearer token is also sent.
        let mut h_deny = http::HeaderMap::new();
        h_deny.insert("x-oidc-token", http::HeaderValue::from_static("revoked"));
        h_deny.insert(
            http::header::AUTHORIZATION,
            http::HeaderValue::from_str(&format!("Bearer {static_tok}")).unwrap(),
        );
        assert!(matches!(
            creds.verify(&h_deny),
            AuthDecision::Deny { ref reason } if reason.contains("revoked")
        ));
        assert!(creds.authenticate(&h_deny).is_none());

        // 3. Abstain falls through cleanly to static Bearer token.
        let mut h_static = http::HeaderMap::new();
        h_static.insert(
            http::header::AUTHORIZATION,
            http::HeaderValue::from_str(&format!("Bearer {static_tok}")).unwrap(),
        );
        let static_id = creds
            .authenticate_identity(&h_static)
            .expect("static fallback");
        assert_eq!(static_id.principal.name, "writer");
        assert_eq!(static_id.auth_method.as_deref(), Some("static_bearer"));
        Ok(())
    }
}

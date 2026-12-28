//! Platform-controlled plugin provenance, publisher trust, capability ceilings, and revocation
//! policy (`--plugin-trust-policy-file`), loaded independently from tenant route configuration.

use super::{PluginFormat, artifact, decode_base64};
use crate::model::ScriptCapabilities;
use anyhow::{Context, Result, bail, ensure};
use openssl::pkey::PKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, path::Path};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PublisherPolicy {
    pub public_key_pem: String,
    pub allowed_namespaces: Vec<String>,
    pub max_capabilities: Option<ScriptCapabilities>,
}

impl PublisherPolicy {
    pub fn validate(&self, name: &str) -> Result<()> {
        ensure!(
            !name.is_empty() && name.len() <= 128 && !name.chars().any(char::is_control),
            "invalid publisher name {name:?}"
        );
        ensure!(
            !self.public_key_pem.trim().is_empty() && self.public_key_pem.len() <= 16 * 1024,
            "publisher {name:?} public_key_pem must be non-empty and <= 16 KiB"
        );
        PKey::public_key_from_pem(self.public_key_pem.as_bytes())
            .with_context(|| format!("publisher {name:?} has invalid PEM public key"))?;
        ensure!(
            self.allowed_namespaces.len() <= 256,
            "publisher {name:?} allows at most 256 namespaces"
        );
        for ns in &self.allowed_namespaces {
            ensure!(
                crate::tenancy::namespace_name(ns),
                "publisher {name:?} has invalid allowed_namespace {ns:?}"
            );
        }
        Ok(())
    }

    pub fn allows_namespace(&self, ns: &str) -> bool {
        self.allowed_namespaces.is_empty() || self.allowed_namespaces.iter().any(|n| n == ns)
    }

    pub fn allows_capabilities(&self, req: &ScriptCapabilities) -> Result<()> {
        let Some(max) = &self.max_capabilities else {
            return Ok(());
        };
        ensure!(
            !req.allow_proxy || max.allow_proxy,
            "PluginProvenanceDenied: publisher does not authorize allowProxy"
        );
        ensure!(
            !req.allow_mirror || max.allow_mirror,
            "PluginProvenanceDenied: publisher does not authorize allowMirror"
        );
        ensure!(
            !req.allow_reply || max.allow_reply,
            "PluginProvenanceDenied: publisher does not authorize allowReply"
        );
        ensure!(
            !req.allow_path_rewrite || max.allow_path_rewrite,
            "PluginProvenanceDenied: publisher does not authorize allowPathRewrite"
        );
        ensure!(
            !req.allow_security_write || max.allow_security_write,
            "PluginProvenanceDenied: publisher does not authorize allowSecurityWrite"
        );
        for hdr in &max.protected_headers {
            ensure!(
                req.protected_headers
                    .iter()
                    .any(|h| h.eq_ignore_ascii_case(hdr)),
                "PluginProvenanceDenied: publisher requires protectedHeader {hdr:?}"
            );
        }
        ensure!(
            req.max_mirrors_per_request <= max.max_mirrors_per_request,
            "PluginProvenanceDenied: requested maxMirrorsPerRequest ({}) exceeds publisher ceiling ({})",
            req.max_mirrors_per_request,
            max.max_mirrors_per_request
        );
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PluginTrustPolicy {
    pub require_signed_artifacts: bool,
    pub allow_configmap_wasm: bool,
    pub allow_configmap_rgl: bool,
    pub configmap_rgl_allowed_namespaces: Vec<String>,
    pub configmap_wasm_allowed_namespaces: Vec<String>,
    pub publishers: BTreeMap<String, PublisherPolicy>,
    pub revoked_artifact_sha256: Vec<String>,
    pub revoked_publishers: Vec<String>,
}

impl Default for PluginTrustPolicy {
    fn default() -> Self {
        Self {
            require_signed_artifacts: false,
            allow_configmap_wasm: true,
            allow_configmap_rgl: true,
            configmap_rgl_allowed_namespaces: Vec::new(),
            configmap_wasm_allowed_namespaces: Vec::new(),
            publishers: BTreeMap::new(),
            revoked_artifact_sha256: Vec::new(),
            revoked_publishers: Vec::new(),
        }
    }
}

impl PluginTrustPolicy {
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = crate::controls::read_bounded(path, 1024 * 1024)?;
        Self::parse_bytes(&bytes)
    }

    pub fn parse_bytes(bytes: &[u8]) -> Result<Self> {
        let mut policy: Self = serde_json::from_slice(bytes)?;
        policy.validate()?;
        for h in &mut policy.revoked_artifact_sha256 {
            *h = h.trim().to_ascii_lowercase();
        }
        Ok(policy)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.publishers.len() <= 128
                && self.revoked_artifact_sha256.len() <= 4096
                && self.revoked_publishers.len() <= 256
                && self.configmap_rgl_allowed_namespaces.len() <= 256
                && self.configmap_wasm_allowed_namespaces.len() <= 256,
            "plugin trust policy list exceeds bounds"
        );
        for ns in self
            .configmap_rgl_allowed_namespaces
            .iter()
            .chain(&self.configmap_wasm_allowed_namespaces)
        {
            ensure!(
                crate::tenancy::namespace_name(ns),
                "invalid namespace {ns:?} in plugin trust policy"
            );
        }
        for (name, pub_pol) in &self.publishers {
            pub_pol.validate(name)?;
        }
        for h in &self.revoked_artifact_sha256 {
            artifact::parse_sha256_hex(h)
                .with_context(|| format!("invalid revoked_artifact_sha256 entry {h:?}"))?;
        }
        for p in &self.revoked_publishers {
            ensure!(
                !p.is_empty() && p.len() <= 128 && !p.chars().any(char::is_control),
                "invalid revoked_publishers entry {p:?}"
            );
        }
        if self.require_signed_artifacts {
            ensure!(
                !self.publishers.is_empty(),
                "require_signed_artifacts requires at least one platform publisher public key"
            );
        }
        Ok(())
    }

    pub fn is_revoked_sha256(&self, sha256_hex: &str) -> bool {
        self.revoked_artifact_sha256
            .iter()
            .any(|r| r.eq_ignore_ascii_case(sha256_hex))
    }

    pub fn is_revoked_publisher(&self, name: &str) -> bool {
        self.revoked_publishers.iter().any(|p| p == name)
    }

    pub fn check_configmap(&self, ns: &str, format: PluginFormat, source: &[u8]) -> Result<()> {
        let sha_hex = format!("{:x}", Sha256::digest(source));
        ensure!(
            !self.is_revoked_sha256(&sha_hex),
            "PluginRevoked: plugin digest {sha_hex} is revoked by platform trust policy"
        );
        if format.is_wasm() {
            ensure!(
                self.allow_configmap_wasm,
                "PluginProvenanceDenied: ConfigMap Wasm plugins are disabled by platform trust policy"
            );
            ensure!(
                self.configmap_wasm_allowed_namespaces.is_empty()
                    || self
                        .configmap_wasm_allowed_namespaces
                        .iter()
                        .any(|n| n == ns),
                "PluginProvenanceDenied: namespace {ns:?} is not authorized for ConfigMap Wasm plugins"
            );
        } else {
            ensure!(
                self.allow_configmap_rgl,
                "PluginProvenanceDenied: ConfigMap RGL plugins are disabled by platform trust policy"
            );
            ensure!(
                self.configmap_rgl_allowed_namespaces.is_empty()
                    || self
                        .configmap_rgl_allowed_namespaces
                        .iter()
                        .any(|n| n == ns),
                "PluginProvenanceDenied: namespace {ns:?} is not authorized for ConfigMap RGL plugins"
            );
        }
        Ok(())
    }

    /// Verifies artifact provenance against platform-managed publisher keys, namespace scope,
    /// capability ceilings, and revocation lists (independent of tenant-selected `publicKeyRef`).
    pub fn verify_artifact(
        &self,
        ns: &str,
        sha256_hex: &str,
        bytes: &[u8],
        inline_sig_b64: Option<&str>,
        requested_caps: &ScriptCapabilities,
    ) -> Result<Option<String>> {
        ensure!(
            !self.is_revoked_sha256(sha256_hex),
            "PluginRevoked: artifact {sha256_hex} is revoked by platform trust policy"
        );
        if !self.require_signed_artifacts && self.publishers.is_empty() {
            return Ok(None);
        }
        let sig_b64 = inline_sig_b64.ok_or_else(|| {
            anyhow::anyhow!(
                "PluginProvenanceDenied: platform trust policy requires a signed artifact signature"
            )
        })?;
        let sig = decode_base64(sig_b64).context("invalid base64 artifact signature")?;
        let mut cap_err: Option<anyhow::Error> = None;
        let mut ns_denied = false;
        let mut revoked_match: Option<String> = None;
        for (name, pub_pol) in &self.publishers {
            if artifact::verify_signature(bytes, pub_pol.public_key_pem.as_bytes(), &sig).is_ok() {
                if self.is_revoked_publisher(name) {
                    revoked_match = Some(name.clone());
                    continue;
                }
                if !pub_pol.allows_namespace(ns) {
                    ns_denied = true;
                    continue;
                }
                if let Err(e) = pub_pol.allows_capabilities(requested_caps) {
                    cap_err = Some(e);
                    continue;
                }
                return Ok(Some(name.clone()));
            }
        }
        if let Some(name) = revoked_match {
            bail!("PluginRevoked: artifact publisher {name:?} is revoked by platform trust policy");
        }
        if let Some(e) = cap_err {
            return Err(e);
        }
        if ns_denied {
            bail!(
                "PluginProvenanceDenied: artifact publisher is not authorized for namespace {ns:?}"
            );
        }
        bail!(
            "PluginProvenanceDenied: artifact signature did not verify against any trusted platform publisher"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::sign::Signer;

    fn gen_ed25519() -> (PKey<openssl::pkey::Private>, String) {
        let priv_key = PKey::generate_ed25519().unwrap();
        let pub_pem = String::from_utf8(priv_key.public_key_to_pem().unwrap()).unwrap();
        (priv_key, pub_pem)
    }

    fn sign_ed25519(priv_key: &PKey<openssl::pkey::Private>, payload: &[u8]) -> String {
        let mut signer = Signer::new_without_digest(priv_key).unwrap();
        let sig = signer.sign_oneshot_to_vec(payload).unwrap();
        crate::script::encode_base64(&sig)
    }

    #[test]
    fn platform_plugin_trust_enforces_publisher_scope_capabilities_configmap_and_revocation() {
        let (platform_priv, platform_pub) = gen_ed25519();
        let (tenant_priv, _tenant_pub) = gen_ed25519();
        let wasm = b"\0asm\x01\0\0\0";
        let sha_hex = format!("{:x}", Sha256::digest(wasm));
        let valid_sig = sign_ed25519(&platform_priv, wasm);
        let tenant_self_sig = sign_ed25519(&tenant_priv, wasm);

        let mut policy = PluginTrustPolicy {
            require_signed_artifacts: true,
            allow_configmap_wasm: false,
            allow_configmap_rgl: true,
            configmap_rgl_allowed_namespaces: vec!["platform-exp".into()],
            configmap_wasm_allowed_namespaces: vec![],
            publishers: BTreeMap::from([(
                "platform-ci".into(),
                PublisherPolicy {
                    public_key_pem: platform_pub,
                    allowed_namespaces: vec!["orders".into()],
                    max_capabilities: Some(ScriptCapabilities {
                        allow_proxy: false,
                        allow_mirror: true,
                        allow_reply: false,
                        allow_path_rewrite: false,
                        allow_security_write: false,
                        max_mirrors_per_request: 2,
                        protected_headers: vec![],
                    }),
                },
            )]),
            revoked_artifact_sha256: vec![],
            revoked_publishers: vec![],
        };
        policy.validate().unwrap();

        let safe_caps = ScriptCapabilities {
            allow_proxy: false,
            allow_mirror: true,
            allow_reply: false,
            allow_path_rewrite: false,
            allow_security_write: false,
            max_mirrors_per_request: 2,
            protected_headers: vec![],
        };
        // 1. Authorized publisher + namespace + capabilities -> allowed.
        assert_eq!(
            policy
                .verify_artifact("orders", &sha_hex, wasm, Some(&valid_sig), &safe_caps)
                .unwrap()
                .as_deref(),
            Some("platform-ci")
        );
        // 2. Unsigned or tenant-self-signed artifact -> rejected.
        assert!(
            policy
                .verify_artifact("orders", &sha_hex, wasm, None, &safe_caps)
                .is_err()
        );
        assert!(
            policy
                .verify_artifact("orders", &sha_hex, wasm, Some(&tenant_self_sig), &safe_caps)
                .is_err()
        );
        // 3. Unauthorized namespace -> rejected.
        assert!(
            policy
                .verify_artifact("payments", &sha_hex, wasm, Some(&valid_sig), &safe_caps)
                .is_err()
        );
        // 4. Exceeding capability ceiling (allow_proxy: true) -> rejected.
        let mut escalated = safe_caps.clone();
        escalated.allow_proxy = true;
        assert!(
            policy
                .verify_artifact("orders", &sha_hex, wasm, Some(&valid_sig), &escalated)
                .is_err()
        );
        // 5. ConfigMap gating: Wasm denied everywhere, RGL allowed only in platform-exp.
        assert!(
            policy
                .check_configmap("orders", PluginFormat::Wasm, wasm)
                .is_err()
        );
        assert!(
            policy
                .check_configmap("orders", PluginFormat::Rgl, b"function on_request() end")
                .is_err()
        );
        assert!(
            policy
                .check_configmap(
                    "platform-exp",
                    PluginFormat::Rgl,
                    b"function on_request() end"
                )
                .is_ok()
        );
        // 6. Revoking artifact digest or publisher blocks previously-valid artifact immediately.
        policy.revoked_artifact_sha256.push(sha_hex.clone());
        assert!(
            policy
                .verify_artifact("orders", &sha_hex, wasm, Some(&valid_sig), &safe_caps)
                .is_err()
        );
        policy.revoked_artifact_sha256.clear();
        policy.revoked_publishers.push("platform-ci".into());
        assert!(
            policy
                .verify_artifact("orders", &sha_hex, wasm, Some(&valid_sig), &safe_caps)
                .is_err()
        );
    }
}

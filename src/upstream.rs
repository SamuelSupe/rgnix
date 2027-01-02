use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
mod request;
pub use request::RequestPolicy;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub enum Protocol {
    #[default]
    Http1,
    Http2,
    Auto,
}
impl Protocol {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "1.1" => Ok(Self::Http1),
            "2" | "2.0" => Ok(Self::Http2),
            "auto" => Ok(Self::Auto),
            _ => anyhow::bail!("upstream HTTP version expects 1.1, 2 or auto"),
        }
    }
    pub fn versions(&self) -> (u8, u8) {
        match self {
            Self::Http1 => (1, 1),
            Self::Http2 => (2, 2),
            Self::Auto => (2, 1),
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "PascalCase")]
pub enum SubjectAltName {
    Hostname {
        hostname: String,
    },
    #[serde(rename = "URI")]
    Uri {
        uri: String,
    },
}

impl SubjectAltName {
    /// RFC 6125 single-label DNS wildcard match against a certificate DNS SAN.
    fn dns_san_matches(cert_dns: &str, expected: &str) -> bool {
        if cert_dns.eq_ignore_ascii_case(expected) {
            return true;
        }
        if let Some(suffix) = cert_dns.strip_prefix("*.") {
            // Single non-empty left-most label in `expected` followed by `.{suffix}`.
            if let Some((first_label, rest)) = expected.split_once('.') {
                return !first_label.is_empty() && rest.eq_ignore_ascii_case(suffix);
            }
        }
        false
    }

    pub fn matches_x509(&self, cert: &openssl::x509::X509Ref) -> bool {
        let Some(sans) = cert.subject_alt_names() else {
            return false;
        };
        match self {
            Self::Hostname { hostname } => sans
                .iter()
                .filter_map(|gn| gn.dnsname())
                .any(|dns| Self::dns_san_matches(dns, hostname)),
            Self::Uri { uri } => sans
                .iter()
                .filter_map(|gn| gn.uri())
                .any(|cert_uri| cert_uri == uri),
        }
    }

    pub fn matches_any_x509(expected: &[Self], cert: &openssl::x509::X509Ref) -> bool {
        expected.iter().any(|san| san.matches_x509(cert))
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Transport {
    pub protocol: Protocol,
    pub server_name: Option<String>,
    pub ca_pem: Option<String>,
    #[serde(skip)]
    pub ca: Option<Arc<Box<[openssl::x509::X509]>>>,
    #[serde(skip)]
    pub identity_pem: Option<(String, String)>,
    pub identity_digest: Option<String>,
    #[serde(skip)]
    ca_digest: [u8; 32],
    #[serde(default)]
    pub tls_policy: crate::tls_policy::TlsPolicy,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subject_alt_names: Vec<SubjectAltName>,
}
/// Strictly validates a configured upstream TLS server name (`upstream-server-name`,
/// `RoutePolicy.spec.upstream.serverName`, `proxy_ssl_name`) as a non-wildcard DNS hostname.
/// Rejects IP literals (which bypass `crate::http_client::resolve`), `@` userinfo, `?`/`#`/`/`/`:`,
/// whitespace, and control characters (including `\0` which panics OpenSSL `set_hostname`).
pub(crate) fn validate_server_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty() && name.len() <= 253,
        "upstream server name must be 1..=253 characters"
    );
    ensure!(
        name.parse::<std::net::IpAddr>().is_err(),
        "upstream server name must be a DNS hostname, not a literal IP address"
    );
    ensure!(
        !name.starts_with('.')
            && !name.ends_with('.')
            && name.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }),
        "invalid upstream server name"
    );
    Ok(())
}

/// Builds a validated upstream `http://` or `https://` URL targeting `address`
/// and `uri`, verifying that TLS `server_name` is either a valid DNS hostname or
/// an IP literal matching `address.ip()` and contains no URL userinfo.
pub(crate) fn endpoint_url(
    tls: bool,
    server_name: &str,
    address: std::net::SocketAddr,
    uri: &str,
) -> Result<String> {
    if !tls {
        return Ok(format!("http://{address}{uri}"));
    }
    let host = match server_name.parse::<std::net::IpAddr>() {
        Ok(ip) => {
            ensure!(
                ip == address.ip(),
                "TLS server_name IP mismatches target endpoint"
            );
            match ip {
                std::net::IpAddr::V6(v6) => format!("[{v6}]"),
                std::net::IpAddr::V4(v4) => v4.to_string(),
            }
        }
        Err(_) => {
            validate_server_name(server_name)?;
            server_name.to_owned()
        }
    };
    let formatted = format!("https://{host}:{}{uri}", address.port());
    let parsed = url::Url::parse(&formatted)?;
    ensure!(
        parsed.username().is_empty() && parsed.password().is_none(),
        "upstream URL must not contain userinfo"
    );
    Ok(formatted)
}

impl Transport {
    pub fn set_identity(&mut self, cert: String, key: String) -> Result<()> {
        ensure!(
            cert.len() + key.len() <= 1024 * 1024,
            "upstream identity exceeds 1 MiB"
        );
        let parsed = crate::model::Certificate::parse(cert.as_bytes(), key.as_bytes())?;
        let normalized_key = String::from_utf8(parsed.key.private_key_to_pem_pkcs8()?)?;
        use sha2::Digest;
        self.identity_digest = Some(format!(
            "{:x}",
            sha2::Sha256::digest(format!("{cert}{key}"))
        ));
        self.identity_pem = Some((cert, normalized_key));
        Ok(())
    }
    pub fn client_builder(&self) -> Result<crate::http_client::ClientBuilder> {
        self.client_builder_for(true)
    }
    pub fn client_builder_for(&self, tls: bool) -> Result<crate::http_client::ClientBuilder> {
        crate::tls_policy::init_crypto_provider();
        let builder = crate::http_client::Client::builder()
            .no_proxy()
            .redirect(crate::http_client::redirect::Policy::none());
        if !tls {
            return Ok(builder.tls_built_in_root_certs(false));
        }
        // Always reuse our cached native root store via `rustls_client_config` instead of
        // synchronously reloading OS CA bundles on Tokio worker threads, and
        // configure ALPN explicitly so HTTP/2 works under all TLS policies.
        let mut tls_config = self.tls_policy.rustls_client_config_with_sans(
            self.ca_pem.as_deref(),
            self.identity_pem.as_ref(),
            &self.subject_alt_names,
        )?;
        tls_config.alpn_protocols = match self.protocol {
            Protocol::Http1 => vec![b"http/1.1".to_vec()],
            Protocol::Http2 => vec![b"h2".to_vec()],
            Protocol::Auto => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        };
        Ok(builder.use_preconfigured_tls(tls_config))
    }
    pub fn set_ca(&mut self, pem: String) -> Result<()> {
        ensure!(pem.len() <= 1024 * 1024, "upstream CA exceeds 1 MiB");
        let certs = openssl::x509::X509::stack_from_pem(pem.as_bytes())?;
        ensure!(!certs.is_empty(), "empty upstream CA bundle");
        use sha2::Digest;
        self.ca_digest = sha2::Sha256::digest(pem.as_bytes()).into();
        self.ca = Some(Arc::new(certs.into_boxed_slice()));
        self.ca_pem = Some(pem);
        Ok(())
    }
    pub fn pool_key(&self) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut hash = std::collections::hash_map::DefaultHasher::new();
        self.ca_digest.hash(&mut hash);
        self.server_name.hash(&mut hash);
        self.identity_digest.hash(&mut hash);
        self.protocol.versions().hash(&mut hash);
        self.tls_policy.hash(&mut hash);
        self.subject_alt_names.hash(&mut hash);
        hash.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls_policy::{PqcMode, TlsPolicy};

    #[test]
    fn pool_key_tracks_tls_policy_and_client_builder_supports_custom_mtls() {
        let (cert, key, _) = crate::certificates::test_self_signed("localhost", &[], &[], 1);
        let cert_pem = String::from_utf8(cert.to_pem().unwrap()).unwrap();
        let key_pem = String::from_utf8(key.private_key_to_pem_pkcs8().unwrap()).unwrap();

        let mut base = Transport::default();
        base.set_ca(cert_pem.clone()).unwrap();
        base.set_identity(cert_pem, key_pem).unwrap();
        assert!(base.client_builder().unwrap().build().is_ok());

        let mut required = base.clone();
        required.tls_policy = TlsPolicy {
            pqc: PqcMode::Required,
            groups: None,
            ..Default::default()
        };
        assert_ne!(base.pool_key(), required.pool_key());
        assert!(required.client_builder().unwrap().build().is_ok());
    }
}

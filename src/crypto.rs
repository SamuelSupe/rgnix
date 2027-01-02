//! Pure `aws-lc-rs` + strict ASN.1 DER cryptographic & X.509 primitives.
//!
//! Eliminates all `openssl` / `libssl` / `libcrypto` runtime dependencies so the
//! entire gateway operates on a single Rust-managed `rustls` + `aws-lc-rs` stack.

use anyhow::{Context, Result, bail, ensure};
use aws_lc_rs::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    constant_time, digest,
    encoding::{AsDer, Pkcs8V1Der, PublicKeyX509Der},
    hmac,
    rand::{SecureRandom, SystemRandom},
    rsa,
    signature::{
        self, ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING,
        ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA256_ASN1, ECDSA_P384_SHA384_ASN1,
        ECDSA_P384_SHA384_ASN1_SIGNING, ED25519, EcdsaKeyPair, Ed25519KeyPair, KeyPair,
        RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_SHA256, UnparsedPublicKey,
    },
};
use base64::Engine;
use chrono::{NaiveDate, TimeZone, Utc};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use sha2::{Digest, Sha256};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

// --- Base64, Constant-Time Compare, CSPRNG, Hashing, HMAC, AEAD ---

pub fn base64_encode(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

pub fn base64_decode(raw: &str) -> Result<Vec<u8>> {
    let cleaned: String = raw.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    base64::engine::general_purpose::STANDARD
        .decode(cleaned)
        .context("invalid base64 input")
}

pub fn base64url_encode(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && constant_time::verify_slices_are_equal(a, b).is_ok()
}

pub fn random_bytes(dst: &mut [u8]) -> Result<()> {
    SystemRandom::new()
        .fill(dst)
        .map_err(|_| anyhow::anyhow!("CSPRNG fill failed"))
}

pub fn sha1(data: &[u8]) -> [u8; 20] {
    let d = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, data);
    d.as_ref().try_into().expect("SHA-1 digest is 20 bytes")
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&k, data);
    tag.as_ref()
        .try_into()
        .expect("HMAC-SHA256 tag is 32 bytes")
}

pub fn aes_256_gcm_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 16])> {
    let unbound = UnboundKey::new(&AES_256_GCM, key)
        .map_err(|_| anyhow::anyhow!("invalid AES-256-GCM key"))?;
    let less_safe = LessSafeKey::new(unbound);
    let mut buf = plaintext.to_vec();
    let tag = less_safe
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(*nonce),
            Aad::from(aad),
            &mut buf,
        )
        .map_err(|_| anyhow::anyhow!("AES-256-GCM encryption failed"))?;
    let tag_bytes: [u8; 16] = tag
        .as_ref()
        .try_into()
        .expect("AES-256-GCM tag is 16 bytes");
    Ok((buf, tag_bytes))
}

pub fn aes_256_gcm_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>> {
    let unbound = UnboundKey::new(&AES_256_GCM, key)
        .map_err(|_| anyhow::anyhow!("invalid AES-256-GCM key"))?;
    let less_safe = LessSafeKey::new(unbound);
    let mut buf = Vec::with_capacity(ciphertext.len() + tag.len());
    buf.extend_from_slice(ciphertext);
    buf.extend_from_slice(tag);
    let plain_len = less_safe
        .open_in_place(
            Nonce::assume_unique_for_key(*nonce),
            Aad::from(aad),
            &mut buf,
        )
        .map_err(|_| anyhow::anyhow!("AES-256-GCM decryption/authentication failed"))?
        .len();
    buf.truncate(plain_len);
    Ok(buf)
}

// --- Signing Keys (ECDSA P-256 / P-384, Ed25519, RSA-2048 / RSA-4096) ---

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyAlgorithm {
    EcdsaP256,
    EcdsaP384,
    Ed25519,
    Rsa,
}

enum KeyInner {
    EcdsaP256(EcdsaKeyPair),
    EcdsaP384(EcdsaKeyPair),
    Ed25519(Ed25519KeyPair),
    Rsa(rsa::KeyPair),
}

pub struct SigningKey {
    inner: KeyInner,
    pkcs8_der: Vec<u8>,
    spki_der: Vec<u8>,
}

impl Clone for SigningKey {
    fn clone(&self) -> Self {
        Self::from_pkcs8_der(&self.pkcs8_der).expect("cloned SigningKey pkcs8_der is valid")
    }
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey")
            .field("algorithm", &self.algorithm())
            .finish_non_exhaustive()
    }
}

// Pre-encoded X.509 AlgorithmIdentifier DER sequences for signature algorithms.
const SIG_ALG_ECDSA_SHA256: &[u8] = &[
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
]; // 1.2.840.10045.4.3.2
const SIG_ALG_ECDSA_SHA384: &[u8] = &[
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03,
]; // 1.2.840.10045.4.3.3
const SIG_ALG_RSA_SHA256: &[u8] = &[
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
]; // 1.2.840.113549.1.1.11 + NULL
const SIG_ALG_ED25519: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70]; // 1.3.101.112

impl SigningKey {
    pub fn algorithm(&self) -> KeyAlgorithm {
        match &self.inner {
            KeyInner::EcdsaP256(_) => KeyAlgorithm::EcdsaP256,
            KeyInner::EcdsaP384(_) => KeyAlgorithm::EcdsaP384,
            KeyInner::Ed25519(_) => KeyAlgorithm::Ed25519,
            KeyInner::Rsa(_) => KeyAlgorithm::Rsa,
        }
    }

    pub fn pkcs8_der(&self) -> &[u8] {
        &self.pkcs8_der
    }

    pub fn spki_der(&self) -> &[u8] {
        &self.spki_der
    }

    pub fn to_pkcs8_pem(&self) -> Vec<u8> {
        pem::encode(&pem::Pem::new("PRIVATE KEY", self.pkcs8_der.clone())).into_bytes()
    }

    pub fn to_public_key_pem(&self) -> Vec<u8> {
        pem::encode(&pem::Pem::new("PUBLIC KEY", self.spki_der.clone())).into_bytes()
    }

    pub fn generate_p256() -> Result<Self> {
        let kp = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING)
            .map_err(|_| anyhow::anyhow!("generate EC P-256 key"))?;
        Self::from_ecdsa_p256(kp)
    }

    pub fn generate_p384() -> Result<Self> {
        let kp = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_ASN1_SIGNING)
            .map_err(|_| anyhow::anyhow!("generate EC P-384 key"))?;
        Self::from_ecdsa_p384(kp)
    }

    pub fn generate_ed25519() -> Result<Self> {
        let kp = Ed25519KeyPair::generate().map_err(|_| anyhow::anyhow!("generate Ed25519 key"))?;
        Self::from_ed25519(kp)
    }

    pub fn generate_rsa(bits: u32) -> Result<Self> {
        let size = match bits {
            2048 => rsa::KeySize::Rsa2048,
            3072 => rsa::KeySize::Rsa3072,
            4096 => rsa::KeySize::Rsa4096,
            _ => bail!("unsupported RSA key size {bits}"),
        };
        let kp =
            rsa::KeyPair::generate(size).map_err(|_| anyhow::anyhow!("generate RSA-{bits} key"))?;
        Self::from_rsa(kp)
    }

    fn from_ecdsa_p256(kp: EcdsaKeyPair) -> Result<Self> {
        let pkcs8 = kp
            .to_pkcs8v1()
            .map_err(|_| anyhow::anyhow!("encode P-256 PKCS#8"))?
            .as_ref()
            .to_vec();
        let spki = AsDer::<PublicKeyX509Der<'static>>::as_der(kp.public_key())
            .map_err(|_| anyhow::anyhow!("encode P-256 SPKI"))?
            .as_ref()
            .to_vec();
        Ok(Self {
            inner: KeyInner::EcdsaP256(kp),
            pkcs8_der: pkcs8,
            spki_der: spki,
        })
    }

    fn from_ecdsa_p384(kp: EcdsaKeyPair) -> Result<Self> {
        let pkcs8 = kp
            .to_pkcs8v1()
            .map_err(|_| anyhow::anyhow!("encode P-384 PKCS#8"))?
            .as_ref()
            .to_vec();
        let spki = AsDer::<PublicKeyX509Der<'static>>::as_der(kp.public_key())
            .map_err(|_| anyhow::anyhow!("encode P-384 SPKI"))?
            .as_ref()
            .to_vec();
        Ok(Self {
            inner: KeyInner::EcdsaP384(kp),
            pkcs8_der: pkcs8,
            spki_der: spki,
        })
    }

    fn from_ed25519(kp: Ed25519KeyPair) -> Result<Self> {
        let pkcs8 = kp
            .to_pkcs8v1()
            .map_err(|_| anyhow::anyhow!("encode Ed25519 PKCS#8"))?
            .as_ref()
            .to_vec();
        let spki = AsDer::<PublicKeyX509Der<'static>>::as_der(kp.public_key())
            .map_err(|_| anyhow::anyhow!("encode Ed25519 SPKI"))?
            .as_ref()
            .to_vec();
        Ok(Self {
            inner: KeyInner::Ed25519(kp),
            pkcs8_der: pkcs8,
            spki_der: spki,
        })
    }

    fn from_rsa(kp: rsa::KeyPair) -> Result<Self> {
        let pkcs8 = AsDer::<Pkcs8V1Der<'static>>::as_der(&kp)
            .map_err(|_| anyhow::anyhow!("encode RSA PKCS#8"))?
            .as_ref()
            .to_vec();
        let spki = AsDer::<PublicKeyX509Der<'static>>::as_der(kp.public_key())
            .map_err(|_| anyhow::anyhow!("encode RSA SPKI"))?
            .as_ref()
            .to_vec();
        Ok(Self {
            inner: KeyInner::Rsa(kp),
            pkcs8_der: pkcs8,
            spki_der: spki,
        })
    }

    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self> {
        if let Ok(kp) = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, der) {
            return Self::from_ecdsa_p256(kp);
        }
        if let Ok(kp) = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, der) {
            return Self::from_ecdsa_p384(kp);
        }
        if let Ok(kp) = Ed25519KeyPair::from_pkcs8_maybe_unchecked(der) {
            return Self::from_ed25519(kp);
        }
        if let Ok(kp) = rsa::KeyPair::from_pkcs8(der) {
            return Self::from_rsa(kp);
        }
        bail!("unsupported or invalid PKCS#8 private key")
    }

    /// Parses a private key from PEM, supporting PKCS#8 (`PRIVATE KEY`),
    /// traditional RSA PKCS#1 (`RSA PRIVATE KEY`), and SEC1 EC (`EC PRIVATE KEY`).
    pub fn from_pem(pem_bytes: &[u8]) -> Result<Self> {
        let key_der = PrivateKeyDer::from_pem_slice(pem_bytes)
            .map_err(|e| anyhow::anyhow!("parse private key PEM: {e}"))?;
        match key_der {
            PrivateKeyDer::Pkcs8(der) => Self::from_pkcs8_der(der.secret_pkcs8_der()),
            PrivateKeyDer::Pkcs1(der) => {
                let kp = rsa::KeyPair::from_der(der.secret_pkcs1_der())
                    .map_err(|_| anyhow::anyhow!("invalid PKCS#1 RSA private key"))?;
                Self::from_rsa(kp)
            }
            PrivateKeyDer::Sec1(der) => {
                let raw = der.secret_sec1_der();
                if let Ok(kp) =
                    EcdsaKeyPair::from_private_key_der(&ECDSA_P256_SHA256_ASN1_SIGNING, raw)
                {
                    return Self::from_ecdsa_p256(kp);
                }
                if let Ok(kp) =
                    EcdsaKeyPair::from_private_key_der(&ECDSA_P384_SHA384_ASN1_SIGNING, raw)
                {
                    return Self::from_ecdsa_p384(kp);
                }
                bail!("unsupported or invalid SEC1 EC private key")
            }
            _ => bail!("unsupported private key format"),
        }
    }

    pub fn p256_jwk_xy(&self) -> Result<([u8; 32], [u8; 32])> {
        let KeyInner::EcdsaP256(kp) = &self.inner else {
            bail!("need EC P-256 key");
        };
        let pub_bytes = kp.public_key().as_ref();
        ensure!(
            pub_bytes.len() == 65 && pub_bytes[0] == 0x04,
            "unexpected EC P-256 uncompressed public key length"
        );
        let mut x = [0u8; 32];
        let mut y = [0u8; 32];
        x.copy_from_slice(&pub_bytes[1..33]);
        y.copy_from_slice(&pub_bytes[33..65]);
        Ok((x, y))
    }

    pub fn sign_es256_fixed(&self, msg: &[u8]) -> Result<[u8; 64]> {
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &self.pkcs8_der)
            .map_err(|_| anyhow::anyhow!("need EC P-256 key for ES256 signing"))?;
        let sig = kp
            .sign(&SystemRandom::new(), msg)
            .map_err(|_| anyhow::anyhow!("ES256 sign failed"))?;
        sig.as_ref()
            .try_into()
            .map_err(|_| anyhow::anyhow!("unexpected ES256 fixed signature length"))
    }

    /// Signs a message using the same convention as artifact verification
    /// (Ed25519 raw, or RSA-PKCS1-SHA256 / ECDSA-ASN1-SHA256).
    pub fn sign_artifact(&self, msg: &[u8]) -> Result<Vec<u8>> {
        let rng = SystemRandom::new();
        match &self.inner {
            KeyInner::Ed25519(kp) => Ok(kp.sign(msg).as_ref().to_vec()),
            KeyInner::EcdsaP256(kp) => Ok(kp
                .sign(&rng, msg)
                .map_err(|_| anyhow::anyhow!("ECDSA P-256 sign failed"))?
                .as_ref()
                .to_vec()),
            KeyInner::EcdsaP384(kp) => Ok(kp
                .sign(&rng, msg)
                .map_err(|_| anyhow::anyhow!("ECDSA P-384 sign failed"))?
                .as_ref()
                .to_vec()),
            KeyInner::Rsa(kp) => {
                let mut sig = vec![0u8; kp.public_modulus_len()];
                kp.sign(&RSA_PKCS1_SHA256, &rng, msg, &mut sig)
                    .map_err(|_| anyhow::anyhow!("RSA SHA-256 sign failed"))?;
                Ok(sig)
            }
        }
    }

    pub fn sign_x509(&self, tbs: &[u8]) -> Result<(Vec<u8>, &'static [u8])> {
        let rng = SystemRandom::new();
        match &self.inner {
            KeyInner::EcdsaP256(kp) => {
                let sig = kp
                    .sign(&rng, tbs)
                    .map_err(|_| anyhow::anyhow!("ECDSA P-256 X.509 sign failed"))?;
                Ok((sig.as_ref().to_vec(), SIG_ALG_ECDSA_SHA256))
            }
            KeyInner::EcdsaP384(kp) => {
                let sig = kp
                    .sign(&rng, tbs)
                    .map_err(|_| anyhow::anyhow!("ECDSA P-384 X.509 sign failed"))?;
                Ok((sig.as_ref().to_vec(), SIG_ALG_ECDSA_SHA384))
            }
            KeyInner::Ed25519(kp) => Ok((kp.sign(tbs).as_ref().to_vec(), SIG_ALG_ED25519)),
            KeyInner::Rsa(kp) => {
                let mut sig = vec![0u8; kp.public_modulus_len()];
                kp.sign(&RSA_PKCS1_SHA256, &rng, tbs, &mut sig)
                    .map_err(|_| anyhow::anyhow!("RSA X.509 sign failed"))?;
                Ok((sig, SIG_ALG_RSA_SHA256))
            }
        }
    }

    #[cfg(test)]
    pub fn rsa_modulus_exponent(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let KeyInner::Rsa(kp) = &self.inner else {
            bail!("not an RSA key");
        };
        let pub_key = kp.public_key();
        Ok((
            pub_key.modulus().big_endian_without_leading_zero().to_vec(),
            pub_key
                .exponent()
                .big_endian_without_leading_zero()
                .to_vec(),
        ))
    }

    #[cfg(test)]
    pub fn sign_rs256(&self, msg: &[u8]) -> Result<Vec<u8>> {
        let KeyInner::Rsa(kp) = &self.inner else {
            bail!("not an RSA key");
        };
        let mut sig = vec![0u8; kp.public_modulus_len()];
        kp.sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), msg, &mut sig)
            .map_err(|_| anyhow::anyhow!("RS256 sign failed"))?;
        Ok(sig)
    }

    #[cfg(test)]
    pub fn sign_ed25519(&self, msg: &[u8]) -> Result<Vec<u8>> {
        let KeyInner::Ed25519(kp) = &self.inner else {
            bail!("not an Ed25519 key");
        };
        Ok(kp.sign(msg).as_ref().to_vec())
    }

    #[cfg(test)]
    pub fn ed25519_public_bytes(&self) -> Result<[u8; 32]> {
        let KeyInner::Ed25519(kp) = &self.inner else {
            bail!("not an Ed25519 key");
        };
        kp.public_key()
            .as_ref()
            .try_into()
            .map_err(|_| anyhow::anyhow!("unexpected Ed25519 public key length"))
    }

    #[cfg(test)]
    pub fn to_rsa_pkcs1_pem(&self) -> Result<Vec<u8>> {
        let KeyInner::Rsa(_) = &self.inner else {
            bail!("not an RSA key");
        };
        let mut r = DerReader::new(&self.pkcs8_der);
        let seq = r.read_tlv(0x30).context("PKCS#8 SEQUENCE")?;
        let mut inner = DerReader::new(seq.value);
        let _ver = inner.read_tlv(0x02).context("PKCS#8 version")?;
        let _alg = inner.read_tlv(0x30).context("PKCS#8 algorithm")?;
        let pkcs1_der = inner.read_tlv(0x04).context("PKCS#8 privateKey")?;
        Ok(pem::encode(&pem::Pem::new("RSA PRIVATE KEY", pkcs1_der.value.to_vec())).into_bytes())
    }
}

// --- SPKI Public Key Parsing & Artifact Signature Verification ---

const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]; // 1.2.840.113549.1.1.1
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]; // 1.2.840.10045.2.1
const OID_PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]; // 1.2.840.10045.3.1.7
const OID_SECP384R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22]; // 1.3.132.0.34
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70]; // 1.3.101.112

pub struct ParsedSpki {
    pub algorithm: KeyAlgorithm,
    pub raw_key_bytes: Vec<u8>,
}

pub fn parse_public_key_pem(pem_bytes: &[u8]) -> Result<ParsedSpki> {
    let text = std::str::from_utf8(pem_bytes).context("public key PEM is not valid UTF-8")?;
    let block = pem::parse(text).context("invalid PEM public key")?;
    ensure!(
        block.tag() == "PUBLIC KEY",
        "expected PUBLIC KEY PEM block, got {}",
        block.tag()
    );
    parse_spki_der(block.contents())
}

pub fn parse_spki_der(spki_der: &[u8]) -> Result<ParsedSpki> {
    let mut r = DerReader::new(spki_der);
    let seq = r.read_tlv(0x30).context("SPKI must be a SEQUENCE")?;
    ensure!(r.is_empty(), "trailing bytes after SPKI");
    let mut inner = DerReader::new(seq.value);
    let alg_seq = inner.read_tlv(0x30).context("SPKI AlgorithmIdentifier")?;
    let bit_str = inner.read_tlv(0x03).context("SPKI subjectPublicKey")?;
    ensure!(inner.is_empty(), "trailing bytes in SPKI");
    ensure!(
        !bit_str.value.is_empty() && bit_str.value[0] == 0,
        "SPKI BIT STRING must have 0 unused bits"
    );
    let key_bytes = &bit_str.value[1..];

    let mut alg_r = DerReader::new(alg_seq.value);
    let oid = alg_r.read_tlv(0x06).context("SPKI algorithm OID")?;
    let algorithm = if oid.value == OID_ED25519 {
        ensure!(key_bytes.len() == 32, "invalid Ed25519 public key length");
        KeyAlgorithm::Ed25519
    } else if oid.value == OID_EC_PUBLIC_KEY {
        let curve = alg_r.read_tlv(0x06).context("EC curve OID")?;
        if curve.value == OID_PRIME256V1 {
            ensure!(
                key_bytes.len() == 65 && key_bytes[0] == 0x04,
                "invalid EC P-256 public key"
            );
            KeyAlgorithm::EcdsaP256
        } else if curve.value == OID_SECP384R1 {
            ensure!(
                key_bytes.len() == 97 && key_bytes[0] == 0x04,
                "invalid EC P-384 public key"
            );
            KeyAlgorithm::EcdsaP384
        } else {
            bail!("unsupported EC curve OID in public key");
        }
    } else if oid.value == OID_RSA_ENCRYPTION {
        // Validate structural RSA public key SEQUENCE { modulus INTEGER, exponent INTEGER }.
        let mut rsa_r = DerReader::new(key_bytes);
        let rsa_seq = rsa_r.read_tlv(0x30).context("RSA RSAPublicKey")?;
        ensure!(rsa_r.is_empty(), "trailing bytes in RSA public key");
        let mut parts = DerReader::new(rsa_seq.value);
        let _n = parts.read_tlv(0x02).context("RSA modulus")?;
        let _e = parts.read_tlv(0x02).context("RSA exponent")?;
        ensure!(parts.is_empty(), "trailing bytes in RSAPublicKey");
        KeyAlgorithm::Rsa
    } else {
        bail!("unsupported SPKI algorithm OID");
    };

    Ok(ParsedSpki {
        algorithm,
        raw_key_bytes: key_bytes.to_vec(),
    })
}

pub fn verify_spki_signature(pub_pem: &[u8], message: &[u8], sig: &[u8]) -> Result<bool> {
    let spki = parse_public_key_pem(pub_pem)?;
    if spki.algorithm == KeyAlgorithm::EcdsaP384 {
        let ok256 = UnparsedPublicKey::new(&ECDSA_P384_SHA256_ASN1, &spki.raw_key_bytes)
            .verify(message, sig)
            .is_ok();
        let ok384 = UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, &spki.raw_key_bytes)
            .verify(message, sig)
            .is_ok();
        return Ok(ok256 || ok384);
    }
    let alg: &'static dyn signature::VerificationAlgorithm = match spki.algorithm {
        KeyAlgorithm::Ed25519 => &ED25519,
        KeyAlgorithm::EcdsaP256 => &ECDSA_P256_SHA256_ASN1,
        KeyAlgorithm::Rsa => &RSA_PKCS1_2048_8192_SHA256,
        KeyAlgorithm::EcdsaP384 => unreachable!(),
    };
    let verifier = UnparsedPublicKey::new(alg, &spki.raw_key_bytes);
    Ok(verifier.verify(message, sig).is_ok())
}

/// Converts a DER-encoded ECDSA signature (`SEQUENCE { INTEGER r, INTEGER s }`)
/// to fixed-width `r || s` (e.g., 64 bytes for P-256).
#[cfg(test)]
pub fn ecdsa_der_sig_to_fixed_rs(der: &[u8], coord_len: usize) -> Result<Vec<u8>> {
    let mut r = DerReader::new(der);
    let seq = r.read_tlv(0x30).context("ECDSA sig SEQUENCE")?;
    ensure!(r.is_empty(), "trailing bytes after ECDSA sig");
    let mut inner = DerReader::new(seq.value);
    let r_int = inner.read_tlv(0x02).context("ECDSA sig r")?;
    let s_int = inner.read_tlv(0x02).context("ECDSA sig s")?;
    ensure!(inner.is_empty(), "trailing bytes in ECDSA sig");
    let mut out = vec![0u8; coord_len * 2];
    copy_der_positive_uint(r_int.value, &mut out[..coord_len])?;
    copy_der_positive_uint(s_int.value, &mut out[coord_len..])?;
    Ok(out)
}

#[cfg(test)]
fn copy_der_positive_uint(raw: &[u8], dst: &mut [u8]) -> Result<()> {
    ensure!(!raw.is_empty(), "empty ASN.1 INTEGER");
    ensure!(raw[0] & 0x80 == 0, "negative ECDSA signature component");
    let trimmed = raw.strip_prefix(&[0]).unwrap_or(raw);
    ensure!(
        !trimmed.is_empty() && trimmed.iter().any(|&b| b != 0),
        "zero ECDSA signature component"
    );
    ensure!(
        trimmed.len() <= dst.len(),
        "ECDSA signature component exceeds {}-byte curve order",
        dst.len()
    );
    let offset = dst.len() - trimmed.len();
    dst[offset..].copy_from_slice(trimmed);
    Ok(())
}

// --- Minimal Strict ASN.1 DER Reader ---

#[derive(Clone, Copy)]
struct Tlv<'a> {
    tag: u8,
    full: &'a [u8],
    value: &'a [u8],
}

struct DerReader<'a> {
    buf: &'a [u8],
}

impl<'a> DerReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    fn peek_tag(&self) -> Option<u8> {
        self.buf.first().copied()
    }

    fn read_any(&mut self) -> Result<Tlv<'a>> {
        ensure!(self.buf.len() >= 2, "truncated ASN.1 DER TLV");
        let start = self.buf;
        let tag = self.buf[0];
        ensure!(tag & 0x1f != 0x1f, "unsupported high-tag-number ASN.1 form");
        let len_byte = self.buf[1];
        let (len, hdr_len) = if len_byte & 0x80 == 0 {
            (usize::from(len_byte), 2usize)
        } else {
            let count = usize::from(len_byte & 0x7f);
            ensure!(
                (1..=4).contains(&count),
                "invalid/indefinite ASN.1 DER length"
            );
            ensure!(self.buf.len() >= 2 + count, "truncated ASN.1 length bytes");
            let mut len = 0usize;
            for &b in &self.buf[2..2 + count] {
                len = (len << 8) | usize::from(b);
            }
            ensure!(len >= 0x80, "non-minimal ASN.1 DER length");
            ensure!(self.buf[2] != 0, "non-canonical ASN.1 DER length");
            (len, 2 + count)
        };
        let total = hdr_len
            .checked_add(len)
            .context("ASN.1 DER length overflow")?;
        ensure!(self.buf.len() >= total, "truncated ASN.1 DER value");
        let full = &start[..total];
        let value = &start[hdr_len..total];
        self.buf = &start[total..];
        Ok(Tlv { tag, full, value })
    }

    fn read_tlv(&mut self, expected_tag: u8) -> Result<Tlv<'a>> {
        let tlv = self.read_any()?;
        ensure!(
            tlv.tag == expected_tag,
            "unexpected ASN.1 tag 0x{:02x}, expected 0x{:02x}",
            tlv.tag,
            expected_tag
        );
        Ok(tlv)
    }
}

// --- Strict ASN.1 DER X.509 Certificate Parser ---

const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03]; // 2.5.4.3
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11]; // 2.5.29.17

#[derive(Clone, Debug)]
pub struct ParsedX509 {
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub not_before_str: String,
    pub not_after_str: String,
    pub issuer_der: Vec<u8>,
    pub subject_der: Vec<u8>,
    pub common_names: Vec<String>,
    pub dns_sans: Vec<String>,
    pub ip_sans: Vec<IpAddr>,
    pub uri_sans: Vec<String>,
    pub spki_der: Vec<u8>,
    pub sha256: [u8; 32],
}

pub fn parse_pem_certificates(pem_bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    for item in CertificateDer::pem_slice_iter(pem_bytes) {
        let cert = item.map_err(|e| anyhow::anyhow!("invalid PEM certificate: {e}"))?;
        let der = cert.as_ref().to_vec();
        // Strictly validate DER structure so malformed PEM payloads are rejected early.
        parse_x509_der(&der).context("invalid X.509 certificate DER in PEM bundle")?;
        out.push(der);
    }
    Ok(out)
}

pub fn encode_cert_pem(der: &[u8]) -> Vec<u8> {
    pem::encode(&pem::Pem::new("CERTIFICATE", der.to_vec())).into_bytes()
}

pub fn parse_x509_der(der: &[u8]) -> Result<ParsedX509> {
    let mut top = DerReader::new(der);
    let cert_seq = top.read_tlv(0x30).context("X.509 outer SEQUENCE")?;
    ensure!(top.is_empty(), "trailing bytes after X.509 certificate");

    let mut cert = DerReader::new(cert_seq.value);
    let tbs = cert.read_tlv(0x30).context("X.509 TBSCertificate")?;
    let _sig_alg = cert.read_tlv(0x30).context("X.509 signatureAlgorithm")?;
    let _sig_val = cert.read_tlv(0x03).context("X.509 signatureValue")?;
    ensure!(cert.is_empty(), "trailing fields in X.509 Certificate");

    let mut t = DerReader::new(tbs.value);
    // Optional explicit [0] version
    if t.peek_tag() == Some(0xa0) {
        let _ver = t.read_tlv(0xa0)?;
    }
    let _serial = t.read_tlv(0x02).context("X.509 serialNumber")?;
    let _tbs_sig_alg = t.read_tlv(0x30).context("X.509 tbs signature")?;
    let issuer = t.read_tlv(0x30).context("X.509 issuer")?;
    let validity = t.read_tlv(0x30).context("X.509 validity")?;
    let subject = t.read_tlv(0x30).context("X.509 subject")?;
    let spki = t.read_tlv(0x30).context("X.509 subjectPublicKeyInfo")?;

    let mut vr = DerReader::new(validity.value);
    let nb = vr.read_any().context("X.509 notBefore")?;
    let na = vr.read_any().context("X.509 notAfter")?;
    ensure!(vr.is_empty(), "trailing bytes in X.509 validity");
    let (not_before_unix, not_before_str) = parse_asn1_time(nb)?;
    let (not_after_unix, not_after_str) = parse_asn1_time(na)?;

    let common_names = parse_common_names(subject.value)?;
    let mut dns_sans = Vec::new();
    let mut ip_sans = Vec::new();
    let mut uri_sans = Vec::new();

    // Optional fields: issuerUniqueID [1], subjectUniqueID [2], extensions [3]
    while !t.is_empty() {
        let field = t.read_any()?;
        if field.tag == 0xa3 {
            let mut er = DerReader::new(field.value);
            let exts = er.read_tlv(0x30).context("X.509 extensions SEQUENCE")?;
            let mut ext_list = DerReader::new(exts.value);
            while !ext_list.is_empty() {
                let ext = ext_list.read_tlv(0x30).context("X.509 Extension")?;
                let mut ex = DerReader::new(ext.value);
                let oid = ex.read_tlv(0x06).context("Extension OID")?;
                if ex.peek_tag() == Some(0x01) {
                    let _critical = ex.read_tlv(0x01)?;
                }
                let val = ex.read_tlv(0x04).context("Extension extnValue")?;
                if oid.value == OID_SUBJECT_ALT_NAME {
                    parse_san_extension(val.value, &mut dns_sans, &mut ip_sans, &mut uri_sans)?;
                }
            }
        }
    }

    Ok(ParsedX509 {
        not_before_unix,
        not_after_unix,
        not_before_str,
        not_after_str,
        issuer_der: issuer.full.to_vec(),
        subject_der: subject.full.to_vec(),
        common_names,
        dns_sans,
        ip_sans,
        uri_sans,
        spki_der: spki.full.to_vec(),
        sha256: sha256(der),
    })
}

/// Checks whether a parsed X.509 certificate matches a `rustls::pki_types::ServerName`.
/// Uses SAN entries exclusively when any DNS or IP SAN is present; falls back to CN only
/// for DNS names on legacy certificates with no SANs.
pub fn matches_server_name(
    parsed: &ParsedX509,
    server_name: &rustls_pki_types::ServerName<'_>,
) -> bool {
    match server_name {
        rustls_pki_types::ServerName::IpAddress(ip) => {
            let addr = IpAddr::from(*ip);
            parsed.ip_sans.contains(&addr)
        }
        rustls_pki_types::ServerName::DnsName(dns) => {
            let target = dns.as_ref().trim_end_matches('.').to_ascii_lowercase();
            let dns_match = |pattern: &str| {
                let pat = pattern.trim_end_matches('.').to_ascii_lowercase();
                pat == target
                    || (!target.starts_with("*.")
                        && pat.strip_prefix("*.").is_some_and(|suffix| {
                            target
                                .strip_suffix(suffix)
                                .and_then(|p| p.strip_suffix('.'))
                                .is_some_and(|p| !p.is_empty() && !p.contains('.'))
                        }))
            };
            if !parsed.dns_sans.is_empty() || !parsed.ip_sans.is_empty() {
                parsed.dns_sans.iter().any(|san| dns_match(san))
            } else {
                parsed.common_names.iter().any(|cn| dns_match(cn))
            }
        }
        _ => false,
    }
}

fn parse_asn1_time(tlv: Tlv<'_>) -> Result<(i64, String)> {
    let s = std::str::from_utf8(tlv.value).context("non-UTF-8 ASN.1 time")?;
    let (year, rest) = match tlv.tag {
        // UTCTime: YYMMDDHHMMSSZ (RFC 5280: 50..=99 -> 19xx, 00..=49 -> 20xx)
        0x17 => {
            ensure!(s.len() == 13 && s.ends_with('Z'), "invalid UTCTime {s:?}");
            let yy: i32 = s[0..2].parse().context("UTCTime year")?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &s[2..12])
        }
        // GeneralizedTime: YYYYMMDDHHMMSSZ
        0x18 => {
            ensure!(
                s.len() == 15 && s.ends_with('Z'),
                "invalid GeneralizedTime {s:?}"
            );
            let year: i32 = s[0..4].parse().context("GeneralizedTime year")?;
            (year, &s[4..14])
        }
        other => bail!("unexpected ASN.1 time tag 0x{other:02x}"),
    };
    let month: u32 = rest[0..2].parse().context("ASN.1 time month")?;
    let day: u32 = rest[2..4].parse().context("ASN.1 time day")?;
    let hour: u32 = rest[4..6].parse().context("ASN.1 time hour")?;
    let min: u32 = rest[6..8].parse().context("ASN.1 time minute")?;
    let sec: u32 = rest[8..10].parse().context("ASN.1 time second")?;
    let dt = NaiveDate::from_ymd_opt(year, month, day)
        .and_then(|d| d.and_hms_opt(hour, min, sec))
        .context("invalid calendar date in ASN.1 time")?;
    let utc = Utc.from_utc_datetime(&dt);
    Ok((utc.timestamp(), utc.to_rfc3339()))
}

fn parse_common_names(subject_seq: &[u8]) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut r = DerReader::new(subject_seq);
    while !r.is_empty() {
        let rdn = r.read_tlv(0x31).context("RDN SET")?;
        let mut sr = DerReader::new(rdn.value);
        while !sr.is_empty() {
            let atv = sr.read_tlv(0x30).context("AttributeTypeAndValue")?;
            let mut ar = DerReader::new(atv.value);
            let oid = ar.read_tlv(0x06)?;
            let val = ar.read_any()?;
            if oid.value == OID_COMMON_NAME
                && let Ok(text) = std::str::from_utf8(val.value)
            {
                out.push(text.to_owned());
            }
        }
    }
    Ok(out)
}

fn parse_san_extension(
    san_der: &[u8],
    dns_sans: &mut Vec<String>,
    ip_sans: &mut Vec<IpAddr>,
    uri_sans: &mut Vec<String>,
) -> Result<()> {
    let mut r = DerReader::new(san_der);
    let seq = r.read_tlv(0x30).context("SAN GeneralNames SEQUENCE")?;
    let mut g = DerReader::new(seq.value);
    while !g.is_empty() {
        let name = g.read_any()?;
        match name.tag {
            // dNSName [2] IMPLICIT IA5String
            0x82 => {
                if let Ok(s) = std::str::from_utf8(name.value) {
                    dns_sans.push(s.to_owned());
                }
            }
            // uniformResourceIdentifier [6] IMPLICIT IA5String
            0x86 => {
                if let Ok(s) = std::str::from_utf8(name.value) {
                    uri_sans.push(s.to_owned());
                }
            }
            // iPAddress [7] IMPLICIT OCTET STRING (4 bytes IPv4 or 16 bytes IPv6)
            0x87 => match name.value.len() {
                4 => {
                    let b: [u8; 4] = name.value.try_into().unwrap();
                    ip_sans.push(IpAddr::V4(Ipv4Addr::from(b)));
                }
                16 => {
                    let b: [u8; 16] = name.value.try_into().unwrap();
                    ip_sans.push(IpAddr::V6(Ipv6Addr::from(b)));
                }
                _ => {}
            },
            _ => {}
        }
    }
    Ok(())
}

// --- Pure-Rust ASN.1 DER Encoder for X.509 Certificates & PKCS#10 CSRs ---

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let len = value.len();
    let mut out = Vec::with_capacity(len + 6);
    out.push(tag);
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x84);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
    out.extend_from_slice(value);
    out
}

fn der_sequence(parts: &[&[u8]]) -> Vec<u8> {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut body = Vec::with_capacity(total);
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

fn der_set(parts: &[&[u8]]) -> Vec<u8> {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut body = Vec::with_capacity(total);
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x31, &body)
}

fn der_integer_positive(bytes: &[u8]) -> Vec<u8> {
    // Strip leading zeroes while keeping at least one byte, and prepend 0x00 if MSB is set.
    let first_nz = bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(bytes.len() - 1);
    let trimmed = &bytes[first_nz..];
    if trimmed[0] & 0x80 != 0 {
        let mut buf = Vec::with_capacity(trimmed.len() + 1);
        buf.push(0x00);
        buf.extend_from_slice(trimmed);
        der_tlv(0x02, &buf)
    } else {
        der_tlv(0x02, trimmed)
    }
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(bytes.len() + 1);
    buf.push(0x00);
    buf.extend_from_slice(bytes);
    der_tlv(0x03, &buf)
}

fn der_oid(encoded_body: &[u8]) -> Vec<u8> {
    der_tlv(0x06, encoded_body)
}

fn der_cn_name(common_name: Option<&str>) -> Vec<u8> {
    let Some(cn) = common_name.filter(|s| !s.is_empty() && s.len() <= 64) else {
        return der_sequence(&[]);
    };
    let oid = der_oid(OID_COMMON_NAME);
    let val = der_tlv(0x0c, cn.as_bytes()); // UTF8String
    let atv = der_sequence(&[&oid, &val]);
    let rdn = der_set(&[&atv]);
    der_sequence(&[&rdn])
}

fn der_time(unix_secs: i64) -> Result<Vec<u8>> {
    let dt = Utc
        .timestamp_opt(unix_secs, 0)
        .single()
        .context("invalid Unix timestamp for ASN.1 time")?;
    let year = dt.format("%Y").to_string().parse::<i32>()?;
    if (1950..=2049).contains(&year) {
        let s = dt.format("%y%m%d%H%M%SZ").to_string();
        Ok(der_tlv(0x17, s.as_bytes()))
    } else {
        let s = dt.format("%Y%m%d%H%M%SZ").to_string();
        Ok(der_tlv(0x18, s.as_bytes()))
    }
}

fn der_extension(oid_body: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let oid = der_oid(oid_body);
    let val = der_tlv(0x04, value_der);
    if critical {
        let crit = der_tlv(0x01, &[0xff]);
        der_sequence(&[&oid, &crit, &val])
    } else {
        der_sequence(&[&oid, &val])
    }
}

fn der_san_extension(dns_sans: &[&str], ip_sans: &[IpAddr], uri_sans: &[&str]) -> Vec<u8> {
    let mut entries = Vec::new();
    for dns in dns_sans {
        entries.push(der_tlv(0x82, dns.as_bytes()));
    }
    for uri in uri_sans {
        entries.push(der_tlv(0x86, uri.as_bytes()));
    }
    for ip in ip_sans {
        match ip {
            IpAddr::V4(v4) => entries.push(der_tlv(0x87, &v4.octets())),
            IpAddr::V6(v6) => entries.push(der_tlv(0x87, &v6.octets())),
        }
    }
    let refs: Vec<&[u8]> = entries.iter().map(Vec::as_slice).collect();
    let san_seq = der_sequence(&refs);
    der_extension(OID_SUBJECT_ALT_NAME, false, &san_seq)
}

const OID_EXTENSION_REQUEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e]; // 1.2.840.113549.1.9.14
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13]; // 2.5.29.19
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f]; // 2.5.29.15
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25]; // 2.5.29.37
const OID_EKU_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]; // 1.3.6.1.5.5.7.3.1
const OID_EKU_CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02]; // 1.3.6.1.5.5.7.3.2
const OID_ACME_IDENTIFIER: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x1f]; // 1.3.6.1.5.5.7.1.31

/// Builds a PKCS#10 DER Certificate Signing Request with optional CN (<= 64 chars)
/// and DNS Subject Alternative Name extension.
pub fn build_csr_der(
    key: &SigningKey,
    common_name: Option<&str>,
    dns_sans: &[&str],
) -> Result<Vec<u8>> {
    let version = der_tlv(0x02, &[0x00]); // v1(0)
    let subject = der_cn_name(common_name);
    let spki = key.spki_der();

    let attrs = if dns_sans.is_empty() {
        der_tlv(0xa0, &[])
    } else {
        let san_ext = der_san_extension(dns_sans, &[], &[]);
        let exts_seq = der_sequence(&[&san_ext]);
        let ext_req_oid = der_oid(OID_EXTENSION_REQUEST);
        let ext_req_vals = der_set(&[&exts_seq]);
        let attr = der_sequence(&[&ext_req_oid, &ext_req_vals]);
        der_tlv(0xa0, &attr)
    };

    let cri = der_sequence(&[&version, &subject, spki, &attrs]);
    let (sig_bytes, sig_alg) = key.sign_x509(&cri)?;
    let sig_bits = der_bit_string(&sig_bytes);
    Ok(der_sequence(&[&cri, sig_alg, &sig_bits]))
}

#[derive(Clone, Debug)]
pub struct CertBuildParams<'a> {
    pub common_name: Option<&'a str>,
    pub dns_sans: &'a [&'a str],
    pub ip_sans: &'a [IpAddr],
    pub uri_sans: &'a [&'a str],
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub is_ca: bool,
    pub server_auth: bool,
    pub client_auth: bool,
    /// Optional RFC 8737 `acmeIdentifier` SHA-256 digest (critical extension).
    pub acme_identifier_sha256: Option<[u8; 32]>,
    /// Optional explicit serial number bytes; random 16-byte positive serial when `None`.
    pub serial: Option<Vec<u8>>,
}

pub fn build_signed_cert_der(
    params: &CertBuildParams<'_>,
    subject_key: &SigningKey,
    issuer_subject_der: Option<&[u8]>,
    issuer_key: &SigningKey,
) -> Result<Vec<u8>> {
    build_signed_cert_from_spki_der(
        params,
        subject_key.spki_der(),
        None,
        issuer_subject_der,
        issuer_key,
    )
}

pub fn build_signed_cert_from_spki_der(
    params: &CertBuildParams<'_>,
    subject_spki_der: &[u8],
    explicit_subject_der: Option<&[u8]>,
    issuer_subject_der: Option<&[u8]>,
    issuer_key: &SigningKey,
) -> Result<Vec<u8>> {
    let version = der_tlv(0xa0, &der_tlv(0x02, &[0x02])); // v3 (2)
    let serial_bytes = match &params.serial {
        Some(s) if !s.is_empty() => s.clone(),
        _ => {
            let mut sr = [0u8; 16];
            random_bytes(&mut sr)?;
            sr[0] &= 0x7f;
            sr[15] |= 1;
            sr.to_vec()
        }
    };
    let serial = der_integer_positive(&serial_bytes);
    let subject_name = match explicit_subject_der {
        Some(raw) => raw.to_vec(),
        None => der_cn_name(params.common_name),
    };
    let issuer_name = issuer_subject_der.unwrap_or(&subject_name);
    let nb = der_time(params.not_before_unix)?;
    let na = der_time(params.not_after_unix)?;
    let validity = der_sequence(&[&nb, &na]);

    let mut exts: Vec<Vec<u8>> = Vec::new();
    if params.is_ca {
        // BasicConstraints: SEQUENCE { cA BOOLEAN TRUE }
        let bc = der_sequence(&[&der_tlv(0x01, &[0xff])]);
        exts.push(der_extension(OID_BASIC_CONSTRAINTS, true, &bc));
        // KeyUsage: BIT STRING (keyCertSign=bit5, cRLSign=bit6 -> 0x06, unused=1)
        let ku = der_tlv(0x03, &[0x01, 0x06]);
        exts.push(der_extension(OID_KEY_USAGE, true, &ku));
    } else {
        // KeyUsage: digitalSignature (bit 0 = 0x80) | keyEncipherment (bit 2 = 0x20) -> 0xa0, unused=5
        let ku = der_tlv(0x03, &[0x05, 0xa0]);
        exts.push(der_extension(OID_KEY_USAGE, true, &ku));
    }
    if params.server_auth || params.client_auth {
        let mut eku_oids = Vec::new();
        if params.server_auth {
            eku_oids.push(der_oid(OID_EKU_SERVER_AUTH));
        }
        if params.client_auth {
            eku_oids.push(der_oid(OID_EKU_CLIENT_AUTH));
        }
        let refs: Vec<&[u8]> = eku_oids.iter().map(Vec::as_slice).collect();
        let eku = der_sequence(&refs);
        exts.push(der_extension(OID_EXT_KEY_USAGE, false, &eku));
    }
    if !params.dns_sans.is_empty() || !params.ip_sans.is_empty() || !params.uri_sans.is_empty() {
        exts.push(der_san_extension(
            params.dns_sans,
            params.ip_sans,
            params.uri_sans,
        ));
    }
    if let Some(digest) = params.acme_identifier_sha256 {
        // RFC 8737: critical extension 1.3.6.1.5.5.7.1.31 whose value is DER OCTET STRING(32)
        let oct = der_tlv(0x04, &digest);
        exts.push(der_extension(OID_ACME_IDENTIFIER, true, &oct));
    }

    let sig_alg = match issuer_key.algorithm() {
        KeyAlgorithm::EcdsaP256 => SIG_ALG_ECDSA_SHA256,
        KeyAlgorithm::EcdsaP384 => SIG_ALG_ECDSA_SHA384,
        KeyAlgorithm::Ed25519 => SIG_ALG_ED25519,
        KeyAlgorithm::Rsa => SIG_ALG_RSA_SHA256,
    };

    let tbs = if exts.is_empty() {
        der_sequence(&[
            &version,
            &serial,
            sig_alg,
            issuer_name,
            &validity,
            &subject_name,
            subject_spki_der,
        ])
    } else {
        let ext_refs: Vec<&[u8]> = exts.iter().map(Vec::as_slice).collect();
        let exts_seq = der_sequence(&ext_refs);
        let exts_explicit = der_tlv(0xa3, &exts_seq);
        der_sequence(&[
            &version,
            &serial,
            sig_alg,
            issuer_name,
            &validity,
            &subject_name,
            subject_spki_der,
            &exts_explicit,
        ])
    };

    let (sig_bytes, signed_alg) = issuer_key.sign_x509(&tbs)?;
    debug_assert_eq!(sig_alg, signed_alg);
    let sig_bits = der_bit_string(&sig_bytes);
    Ok(der_sequence(&[&tbs, signed_alg, &sig_bits]))
}

#[cfg(test)]
pub struct ParsedCsr {
    pub subject_der: Vec<u8>,
    pub spki_der: Vec<u8>,
    pub dns_sans: Vec<String>,
}

#[cfg(test)]
pub fn parse_csr_der(csr_der: &[u8]) -> Result<ParsedCsr> {
    let mut top = DerReader::new(csr_der);
    let seq = top.read_tlv(0x30).context("CSR outer SEQUENCE")?;
    ensure!(top.is_empty(), "trailing bytes after CSR");
    let mut outer = DerReader::new(seq.value);
    let cri = outer
        .read_tlv(0x30)
        .context("CSR CertificationRequestInfo")?;
    let _sig_alg = outer.read_tlv(0x30)?;
    let _sig_val = outer.read_tlv(0x03)?;

    let mut c = DerReader::new(cri.value);
    let _ver = c.read_tlv(0x02)?;
    let subject = c.read_tlv(0x30)?;
    let spki = c.read_tlv(0x30)?;
    let mut dns_sans = Vec::new();
    let mut ip_sans = Vec::new();
    let mut uri_sans = Vec::new();
    if c.peek_tag() == Some(0xa0) {
        let attrs = c.read_tlv(0xa0)?;
        let mut ar = DerReader::new(attrs.value);
        while !ar.is_empty() {
            let attr = ar.read_tlv(0x30)?;
            let mut atr = DerReader::new(attr.value);
            let oid = atr.read_tlv(0x06)?;
            let vals = atr.read_tlv(0x31)?;
            if oid.value == OID_EXTENSION_REQUEST {
                let mut vr = DerReader::new(vals.value);
                let exts_seq = vr.read_tlv(0x30)?;
                let mut er = DerReader::new(exts_seq.value);
                while !er.is_empty() {
                    let ext = er.read_tlv(0x30)?;
                    let mut ex = DerReader::new(ext.value);
                    let eoid = ex.read_tlv(0x06)?;
                    if ex.peek_tag() == Some(0x01) {
                        let _ = ex.read_tlv(0x01)?;
                    }
                    let eval = ex.read_tlv(0x04)?;
                    if eoid.value == OID_SUBJECT_ALT_NAME {
                        parse_san_extension(
                            eval.value,
                            &mut dns_sans,
                            &mut ip_sans,
                            &mut uri_sans,
                        )?;
                    }
                }
            }
        }
    }
    Ok(ParsedCsr {
        subject_der: subject.full.to_vec(),
        spki_der: spki.full.to_vec(),
        dns_sans,
    })
}

pub fn build_self_signed_cert_der(
    params: &CertBuildParams<'_>,
    key: &SigningKey,
) -> Result<Vec<u8>> {
    build_signed_cert_der(params, key, None, key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aead_hmac_sha1_and_constant_time_roundtrip() {
        let key = [0x42u8; 32];
        let nonce = [0x11u8; 12];
        let (ct, tag) = aes_256_gcm_encrypt(&key, &nonce, b"aad", b"hello rgnix").unwrap();
        let pt = aes_256_gcm_decrypt(&key, &nonce, b"aad", &ct, &tag).unwrap();
        assert_eq!(pt, b"hello rgnix");
        assert!(aes_256_gcm_decrypt(&key, &nonce, b"bad-aad", &ct, &tag).is_err());

        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secrex"));
        assert!(!constant_time_eq(b"secret", b"short"));

        // RFC 6455 Sec-WebSocket-Accept test vector
        let ws = sha1(b"dGhlIHNhbXBsZSBub25jZQ==258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        assert_eq!(base64_encode(&ws), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");

        let mac = hmac_sha256(b"key", b"data");
        assert_eq!(mac.len(), 32);
    }

    #[test]
    fn keygen_sign_verify_and_x509_roundtrip_all_algorithms() {
        let now = Utc::now().timestamp();
        for key in [
            SigningKey::generate_p256().unwrap(),
            SigningKey::generate_p384().unwrap(),
            SigningKey::generate_ed25519().unwrap(),
            SigningKey::generate_rsa(2048).unwrap(),
        ] {
            let pem = key.to_pkcs8_pem();
            let reloaded = SigningKey::from_pem(&pem).unwrap();
            assert_eq!(key.spki_der(), reloaded.spki_der());

            let pub_pem = key.to_public_key_pem();
            let sig = key.sign_artifact(b"plugin-bytes").unwrap();
            assert!(verify_spki_signature(&pub_pem, b"plugin-bytes", &sig).unwrap());
            assert!(!verify_spki_signature(&pub_pem, b"tampered", &sig).unwrap());

            let ip: IpAddr = "127.0.0.1".parse().unwrap();
            let cert_der = build_self_signed_cert_der(
                &CertBuildParams {
                    common_name: Some("example.test"),
                    dns_sans: &["example.test", "*.example.test"],
                    ip_sans: &[ip],
                    uri_sans: &["spiffe://cluster.local/ns/default/sa/app"],
                    not_before_unix: now - 60,
                    not_after_unix: now + 86_400,
                    is_ca: false,
                    server_auth: true,
                    client_auth: true,
                    acme_identifier_sha256: Some([0xab; 32]),
                    serial: None,
                },
                &key,
            )
            .unwrap();
            let parsed = parse_x509_der(&cert_der).unwrap();
            assert_eq!(parsed.common_names, vec!["example.test"]);
            assert_eq!(parsed.dns_sans, vec!["example.test", "*.example.test"]);
            assert_eq!(parsed.ip_sans, vec![ip]);
            assert_eq!(
                parsed.uri_sans,
                vec!["spiffe://cluster.local/ns/default/sa/app"]
            );
            assert_eq!(parsed.spki_der, key.spki_der());
            assert_eq!(parsed.not_before_unix, now - 60);
            assert_eq!(parsed.not_after_unix, now + 86_400);

            let csr_der = build_csr_der(&key, Some("example.test"), &["example.test"]).unwrap();
            assert!(!csr_der.is_empty());
        }
    }

    #[test]
    fn ca_signed_cert_verifies_with_rustls_webpki() {
        let now = Utc::now().timestamp();
        let ca_key = SigningKey::generate_p256().unwrap();
        let ca_der = build_self_signed_cert_der(
            &CertBuildParams {
                common_name: Some("Test Root CA"),
                dns_sans: &[],
                ip_sans: &[],
                uri_sans: &[],
                not_before_unix: now - 60,
                not_after_unix: now + 86_400 * 365,
                is_ca: true,
                server_auth: false,
                client_auth: false,
                acme_identifier_sha256: None,
                serial: None,
            },
            &ca_key,
        )
        .unwrap();
        let ca_parsed = parse_x509_der(&ca_der).unwrap();

        let leaf_key = SigningKey::generate_p256().unwrap();
        let leaf_der = build_signed_cert_der(
            &CertBuildParams {
                common_name: Some("svc.example.test"),
                dns_sans: &["svc.example.test"],
                ip_sans: &[],
                uri_sans: &["spiffe://cluster.local/ns/default/sa/svc"],
                not_before_unix: now - 60,
                not_after_unix: now + 86_400,
                is_ca: false,
                server_auth: true,
                client_auth: true,
                acme_identifier_sha256: None,
                serial: None,
            },
            &leaf_key,
            Some(&ca_parsed.subject_der),
            &ca_key,
        )
        .unwrap();

        let ca_cert_der = CertificateDer::from(ca_der);
        let anchor = webpki::anchor_from_trusted_cert(&ca_cert_der).unwrap();
        let ee_der = CertificateDer::from(leaf_der);
        let ee = webpki::EndEntityCert::try_from(&ee_der).unwrap();
        let now_time = rustls_pki_types::UnixTime::since_unix_epoch(
            std::time::Duration::from_secs(now as u64),
        );
        let anchors = [anchor];
        let verified = ee
            .verify_for_usage(
                webpki::ALL_VERIFICATION_ALGS,
                &anchors,
                &[],
                now_time,
                webpki::KeyUsage::client_auth(),
                None,
                None,
            )
            .unwrap();
        assert_eq!(verified.intermediate_certificates().count(), 0);
    }
}

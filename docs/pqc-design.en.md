---
search:
  exclude: true
---

# Initial post-quantum TLS design (archive) { #rgnix-全栈后量子密码学pqc稳定支持设计方案 }

> This archived proposal describes the source, paths and test procedures as they stood when it was written. To deploy v0.7.0, use the [TLS configuration guide](tls-pqc.md).
>
> The proposal covers the `rgnix` data plane (HTTP/1.1, HTTP/2, HTTP/3 and upstreams), control and management planes (admission HTTPS and Kubernetes client), and all auxiliary outbound clients (`auth_request`, JWKS, active health checks, OTLP export, Wasm artifact downloads and Fleet/XDP diagnostics).
>
> Two decisions had been confirmed.
> 1. **Release and runtime requirements.** The host or container would provide **OpenSSL ≥ 3.5 LTS**. Link dynamically to system `libssl3` without a static custom or vendored OpenSSL build.
> 2. **Implementation order.** Merge **M1 (standardize on `aws-lc-rs` in Rust) and M2 (`TlsPolicy`, explicit OpenSSL groups, configuration and startup checks)** first.

---

## 1. Background and goals

### 1.1 Background

When this proposal was written, `rgnix` supported TLS 1.3 by default on every path, but post-quantum cryptography (PQC) support varied.

1. **HTTP/3 and QUIC lacked PQC support.** `Cargo.toml` and `src/proxy/hyper/h3_tls.rs` hardcoded the `rustls` provider `ring` with only `X25519`, `SECP256R1` and `SECP384R1`. It could not negotiate hybrid ML-KEM groups.
2. **HTTP/1.1, HTTP/2 and management depended on the environment.** `openssl = "0.10"` dynamically linked system `libssl3` without explicit TLS groups. The OpenSSL version on the host or in the container determined the behavior. Development machines running OpenSSL 3.6.x on macOS or OpenSSL 3.5.x on Ubuntu 25.x could negotiate `X25519MLKEM768` by default. The **official `Dockerfile`, `Dockerfile.release` and CI/release builds used `debian:bookworm` with OpenSSL 3.0.x**. Published containers and binaries therefore **lacked PQC by default**.
3. **Auxiliary HTTPS clients differed across platforms.** `auth_request`, JWKS, active health checks and OTLP export used `reqwest` (`native-tls`) over system OpenSSL on Linux and Security.framework on macOS. `kube` used `openssl-tls` for the API server. There was no consistent PQC negotiation policy.
4. **Configuration, validation and observability were missing.** Listeners and upstreams could not enable, disable or require PQC individually. Startup skipped crypto library capability checks. Metrics and access log variables did not expose the negotiated key exchange group.

### 1.2 Goals

| Area | Goal |
|---|---|
| **Consistency** | Cover all eight TLS boundaries (downstream H1/H2/H3, upstreams, admission, Kubernetes API and auxiliary outbound clients) with identical defaults on macOS, Linux and container images. |
| **HNDL protection (phase 1)** | Prefer the IANA hybrid group **`X25519MLKEM768`** (`0x11ec`, NIST FIPS 203 ML-KEM-768 + X25519), followed by **`SecP256r1MLKEM768`** (`0x11eb`). Allow classical ECDHE fallback (`X25519` / `P-256` / `P-384`). |
| **Preserve performance** | Keep the custom H1/H2 `SocketSslStream` (`SSL_set_fd`), Linux **kTLS (`SSL_OP_ENABLE_KTLS`)**, buffer reuse and 16 KiB vectored write coalescing. Use dual `key_share` in upstream handshakes to avoid HelloRetryRequest (HRR) for classical upstreams. |
| **Deterministic behavior** | Probe PQC capabilities at startup and reload. Fail immediately when strict mode (`required`) cannot be met. Never silently fall back to classical algorithms. |
| **Configuration and rollback** | Provide nginx-compatible directives (`ssl_ecdh_curve`, `ssl_pqc`, `proxy_ssl_groups`, `proxy_ssl_pqc`) and Gateway/Ingress policy extensions with per-listener or per-upstream emergency rollback and hot reload. |
| **Observability** | Expose low-cardinality Prometheus handshake metrics, a startup capability gauge, a diagnostics summary and the `$ssl_curve` access log variable. |
| **Future work (phase 2)** | Plan model and code interfaces for NIST FIPS 204 post-quantum certificate signatures (**ML-DSA-44/65/87**) and dual classical/PQC certificates. |

### 1.3 Outside phase 1

- Keep ECDSA/RSA certificates on public and private networks while WebPKI evolves. Focus on hybrid key exchange to address harvest-now-decrypt-later threats, with ML-DSA planned for phase 2.
- Avoid rewriting the entire H1/H2 data plane from OpenSSL to `rustls` in phase 1. This would risk a kTLS regression and changes to roughly 1,200 lines of core certificate and mTLS code.

---

## 2. TLS boundaries at the time of the proposal

| # | TLS boundary | Direction | Code | Original stack | Original PQC support | Proposed target |
|---|---|---|---|---|---|---|
| 1 | Downstream proxy HTTPS (H1/H2) | Server | `src/proxy/hyper/tls.rs` (`acceptor`) | `openssl 0.10` + system `libssl3` | Host-dependent. **None** on official Bookworm images. | Dynamically linked host/container OpenSSL ≥ 3.5 and explicit policy |
| 2 | Downstream proxy HTTP/3 (QUIC) | Server | `src/proxy/hyper/h3_tls.rs` (`config`) | `quinn 0.11` + `rustls 0.23` (`ring`) | **Unsupported** | `rustls 0.23` + `aws-lc-rs` and unified policy |
| 3 | Upstream HTTPS (H1/H2) | Client | `src/proxy/hyper/tls.rs` (`connector`) | `openssl 0.10` + system `libssl3` | Host-dependent. **None** on official images. | Host/container OpenSSL ≥ 3.5 and dual `key_share` to avoid HRR |
| 4 | Admission and management HTTPS | Server | `src/runtime/http.rs`, `src/admission/tls.rs` | `openssl 0.10` + system `libssl3` | Host-dependent. **None** on official images. | Host/container OpenSSL ≥ 3.5 and unified policy |
| 5 | External authentication (`auth_request`) | Client | `src/runtime.rs` (`auth_client`) | `reqwest 0.12` (`native-tls`) | Platform-dependent. **None** on Bookworm. | `reqwest` (`rustls` + `aws-lc-rs`) |
| 6 | JWKS, Wasm artifact, Fleet and XDP clients | Client | `src/security/jwt.rs`, `src/script/artifact.rs`, `src/fleet.rs`, `src/xdp/diagnostics.rs` | `reqwest 0.12` (`native-tls`) | Platform-dependent. **None** on Bookworm. | `reqwest` (`rustls` + `aws-lc-rs`) |
| 7 | Active health checks and OTLP export | Client | `src/upstream.rs`, `src/backend.rs`, `src/otlp/config.rs` | `reqwest 0.12` (`native-tls`) | Platform-dependent. **None** on Bookworm. | `reqwest` (`rustls` + `aws-lc-rs`) |
| 8 | Kubernetes API client | Client | `Cargo.toml`, `src/ingress/mod.rs`, `src/ingress/release.rs`, `src/gateway/controller.rs` | `kube 2.0` (`openssl-tls`) | Host-dependent. **None** on official images. | `kube` (`rustls-tls` + `aws-lc-rs`) |

---

## 3. Choosing a cryptographic stack

### 3.1 Options

| Criterion | A (recommended) — OpenSSL ≥ 3.5 (H1/H2) + `rustls`/`aws-lc-rs` (H3 and auxiliary clients) | B — Replace OpenSSL throughout with `rustls` + `aws-lc-rs` | C — `openssl-sys/aws-lc` + `rustls`/`aws-lc-rs` |
|---|---|---|---|
| **PQC coverage** | `X25519MLKEM768` / `SecP256r1MLKEM768` on all eight boundaries | Same as A | Possible, subject to the `openssl` crate's bindings for `aws-lc` |
| **Linux kTLS and throughput** | **Preserves** `SocketSslStream` + `SSL_OP_ENABLE_KTLS` to avoid regressions for large messages and high concurrency | Loses Linux kTLS because `tokio-rustls` lacks support. Requires new nginx performance comparisons. | **No Linux kTLS**. AWS-LC lacks OpenSSL-style kTLS. |
| **Implementation cost** | **Low**. Policy model, Cargo features, configuration and observability. Preserve X.509/mTLS semantics. | **High**. Rewrite `tls.rs`, `certificates.rs` and dynamic per-route X.509 verification in `security/mtls.rs`, roughly 1,200 lines. | **Medium to high**. Adapt `mozilla_intermediate_v5` and accommodate some OpenSSL 3.x API differences. |
| **Dependencies** | Remove `ring` and `native-tls`. Standardize Rust on `aws-lc-rs`. | Only `aws-lc-rs` | Only `aws-lc-sys`, but an experimental `rust-openssl` feature |
| **Environment consistency** | Move containers to Debian Trixie (OpenSSL 3.5 LTS), require OpenSSL ≥ 3.5 LTS on binary deployment hosts, and enforce `--require-pqc` at startup to prevent silent downgrade. | No external `libssl3` dependency | No external `libssl3` dependency |
| **FIPS 140-3 path** | OpenSSL 3.5 FIPS provider and `aws-lc-rs/fips` as options | `aws-lc-rs/fips` only | `aws-lc-fips-sys` (experimental) |
| **Phase 2 ML-DSA** | OpenSSL 3.5+ and `rustls 0.23.45` (`aws-lc-rs`) both support `ML-DSA-44/65/87` natively | `rustls 0.23.45` supports verification but requires extra X.509 diagnostic parsing | Depends on upstream `aws-lc` |

### 3.2 Architecture decision

The proposal chose **option A**.
1. Keep OpenSSL for **downstream H1/H2, upstreams, admission HTTPS and the X.509/mTLS model**. Set the build and release baseline to **OpenSSL ≥ 3.5 LTS**.
2. Move **HTTP/3 (QUIC) and all auxiliary Rust clients (`reqwest`, `kube`)** to **`rustls 0.23` + `aws-lc-rs`**, removing `ring` and `native-tls`.
3. Introduce **one `TlsPolicy` abstraction** over both engines. Separate configuration syntax, defaults, validation and monitoring from the underlying crypto library. A future shift to option B (all `rustls`) could preserve user configuration and dashboards.

### 3.3 Architecture diagram

```mermaid
flowchart TB
    subgraph Config["Configuration and policy inputs"]
        NginxCfg["nginx configuration<br/>ssl_pqc / ssl_ecdh_curve<br/>proxy_ssl_pqc / proxy_ssl_groups"]
        K8sCfg["Gateway API / Ingress<br/>Listener / BackendTLSPolicy / Annotations"]
        CliCfg["CLI / startup options<br/>--require-pqc"]
    end

    subgraph Policy["Policy and capability checks (src/tls_policy.rs)"]
        TlsPolicy["TlsPolicy / PqcMode / KxGroup<br/>Shared capabilities and engine mapping"]
        Probe["Startup PQC check<br/>OpenSSL probe + rustls provider check"]
    end

    subgraph OpenSSLEngine["OpenSSL >= 3.5 LTS (retains kTLS + SocketSslStream)"]
        H12Down["Downstream H1/H2 SslAcceptor<br/>set_groups_list(...)"]
        H12Up["Upstream SslConnector<br/>Dual key_share (*X25519MLKEM768:*X25519)"]
        AdminTLS["Admission / management HTTPS<br/>ReloadingCertificate"]
    end

    subgraph RustlsEngine["rustls 0.23 + aws-lc-rs (global CryptoProvider)"]
        H3Down["Downstream HTTP/3 (quinn)<br/>Policy-defined kx_groups"]
        AuxClients["reqwest clients<br/>auth_request / JWKS / health / OTLP"]
        KubeClient["kube API Client<br/>rustls-tls + aws-lc-rs"]
    end

    subgraph Obs["Observability and acceptance"]
        Metrics["Prometheus metrics<br/>rgnix_tls_handshakes_total<br/>rgnix_tls_pqc_capable"]
        Logs["Access logs and diagnostics<br/>$ssl_curve / /diagnostics"]
    end

    NginxCfg --> TlsPolicy
    K8sCfg --> TlsPolicy
    CliCfg --> Probe
    TlsPolicy --> Probe
    TlsPolicy --> H12Down
    TlsPolicy --> H12Up
    TlsPolicy --> AdminTLS
    TlsPolicy --> H3Down
    TlsPolicy --> AuxClients
    TlsPolicy --> KubeClient

    H12Down -->|"SSL_get0_group_name"| Metrics
    H12Up -->|"SSL_get0_group_name"| Metrics
    H3Down -->|"HandshakeData.negotiated_key_exchange_group"| Metrics
    Probe --> Metrics
    H12Down --> Logs
    H3Down --> Logs
```

---

## 4. Core module design

### 4.1 Shared TLS policy model (new `src/tls_policy.rs`)

Normalize the model to handle differences in group names and capabilities between OpenSSL and `rustls`.

```rust
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PqcMode {
    /// Default to hybrid post-quantum groups with classical curve fallback.
    #[default]
    Preferred,
    /// Allow only post-quantum or hybrid groups. Reject unsupported peers and fail startup without PQC.
    Required,
    /// Classical groups only, for legacy middleboxes or emergency rollback.
    Disabled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum KxGroup {
    // Shared by OpenSSL >= 3.5 and rustls 0.23 with aws-lc-rs.
    X25519MLKEM768,      // IANA 0x11ec (first preference by default)
    SecP256r1MLKEM768,   // IANA 0x11eb (NIST/FIPS hybrid curve)
    X25519,              // 0x001d
    SecP256r1,           // 0x0017 (P-256 / prime256v1)
    SecP384r1,           // 0x0018 (P-384)
    // Pure post-quantum groups supported by both engines. Explicit opt-in only.
    MLKEM768,            // 0x0201
    MLKEM1024,           // 0x0202
    // Built into OpenSSL 3.5+ only, unavailable in rustls 0.23.45.
    SecP384r1MLKEM1024,  // 0x11ed
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, serde::Serialize)]
pub struct TlsPolicy {
    pub pqc: PqcMode,
    /// Explicit ordered key exchange groups. None selects the preset for the `pqc` mode.
    pub groups: Option<Vec<KxGroup>>,
}
```

#### Expanding default presets

Choose groups from the **shared capabilities** of OpenSSL 3.5+ and `rustls 0.23.45` (`aws-lc-rs`) so H1/H2 and H3 behave consistently.

| `PqcMode` | Ordered `KxGroup` list | OpenSSL server `set_groups_list` | OpenSSL upstream client `set_groups_list` | `rustls` `kx_groups` |
|---|---|---|---|---|
| `Preferred` (default) | `X25519MLKEM768`, `SecP256r1MLKEM768`, `X25519`, `SecP256r1`, `SecP384r1` | `X25519MLKEM768:SecP256r1MLKEM768:X25519:P-256:P-384` | `*X25519MLKEM768:SecP256r1MLKEM768:*X25519:P-256:P-384` | `[X25519MLKEM768, SECP256R1MLKEM768, X25519, SECP256R1, SECP384R1]` |
| `Required` | `X25519MLKEM768`, `SecP256r1MLKEM768` | `X25519MLKEM768:SecP256r1MLKEM768` | `*X25519MLKEM768:SecP256r1MLKEM768` | `[X25519MLKEM768, SECP256R1MLKEM768]` |
| `Disabled` | `X25519`, `SecP256r1`, `SecP384r1` | `X25519:P-256:P-384` | `*X25519:P-256:P-384` | `[X25519, SECP256R1, SECP384R1]` |

#### Validation invariants

1. **Normalize aliases.** Accept common nginx/OpenSSL aliases case-insensitively. Map `prime256v1` / `P-256` / `secp256r1` to `SecP256r1` and `P-384` / `secp384r1` to `SecP384r1`. Match names such as `X25519MLKEM768` directly.
2. **Detect conflicts between mode and custom groups.**
   - When `pqc == Required`, `groups` **must exclude** classical groups. Every entry must satisfy `is_pqc() == true` or configuration fails.
   - When `pqc == Disabled`, `groups` **must exclude** all PQC groups or configuration fails.
   - **Enforce the TLS version for strict PQC.** `mozilla_intermediate_v5` includes finite-field `DHE-RSA-AES128/256-GCM-SHA256/384` (FFDHE_2048) in its TLS 1.2 suites by default. `set_groups_list` alone cannot enforce strict PQC against TLS 1.2 DHE fallback. When `pqc == Required` or all configured groups are PQC, **set OpenSSL `min_proto_version` to `SslVersion::TLS1_3`** and limit `rustls` to `&[&rustls::version::TLS13]`.
3. **Check cross-engine capabilities.**
   - If a listener enables `http3 on` and explicitly requests `SecP384r1MLKEM1024` (absent from `rustls 0.23.45`), reject the configuration with a clear error. Even if other groups are compatible, silently dropping one would leave H2 and H3 with different policies.
4. **Keep hot reload cache keys in sync (`src/proxy/hyper/prepared.rs`).**
   - Both `Listener` (downstream `tls_policy`) and `Transport` (upstream `tls_policy`) implement `Serialize` and `Hash`.
     - `prepared.rs::tls_key` already hashes the serialized `listener`. Adding `tls_policy: TlsPolicy` to `model::Listener` automatically rebuilds `SslAcceptor` and `QuicServerConfig` on reload.
     - In `upstream::Transport::pool_key`, include the policy with `self.tls_policy.hash(&mut hash)`. Changes to `proxy_ssl_pqc` or `proxy_ssl_groups` must take effect immediately with separate connection pools.

---

### 4.2 Cargo dependencies and features (`Cargo.toml`)

The locked versions at the time (`rustls 0.23.45`, `quinn 0.11.12`, `reqwest 0.12.28`, `kube 2.0.1`, `openssl 0.10.81`) all supported the proposed features natively.

```toml
[features]
default = []
http3 = ["dep:h3", "dep:h3-quinn", "dep:quinn"]
jemalloc = ["dep:tikv-jemallocator"]

[dependencies]
# 1. Require rustls for reqwest, kube and optional http3.
#    Enable aws-lc-rs and prefer-post-quantum explicitly to decouple TLS from ring.
rustls = { version = "0.23", default-features = false, features = ["std", "aws-lc-rs", "prefer-post-quantum", "tls12"] }
#    Reuse reqwest's crate version for rustls::ClientConfig with custom proxy_ssl_pqc/groups.
rustls-native-certs = "0.8"

# 2. Move HTTP/3 and QUIC from rustls-ring to rustls-aws-lc-rs.
quinn = { version = "0.11", default-features = false, features = ["runtime-tokio", "rustls-aws-lc-rs"], optional = true }

# 3. Switch reqwest from native-tls to rustls-tls-native-roots-no-provider.
#    Use the process-wide aws-lc-rs CryptoProvider to prefer X25519MLKEM768 on Linux and macOS.
reqwest = { version = "0.12", default-features = false, features = ["rustls-tls-native-roots-no-provider", "blocking", "http2"] }

# 4. Switch kube from openssl-tls to rustls-tls + aws-lc-rs.
kube = { version = "2", default-features = false, features = ["client", "runtime", "rustls-tls", "aws-lc-rs"] }

# 5. Keep dynamically linked openssl for H1/H2. Require host/container OpenSSL >= 3.5 LTS.
openssl = "0.10"
tokio-openssl = { version = "0.6" }
```

#### Global `CryptoProvider` initialization

With `reqwest` using `rustls-tls-native-roots-no-provider` and `kube` using `rustls-tls` + `aws-lc-rs`, install a global `rustls::crypto::CryptoProvider`. Otherwise direct construction in unit tests or library paths that skip `main()` can panic. Provide an idempotent initializer in `src/tls_policy.rs` and call it at the `src/main.rs` entry point and wherever `reqwest`, `kube` or `h3_tls` clients are constructed.

```rust
pub fn init_crypto_provider() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let provider = TlsPolicy::default()
                .rustls_provider()
                .expect("default rustls aws-lc-rs provider must be valid");
            let owned = Arc::try_unwrap(provider).unwrap_or_else(|arc| (*arc).clone());
            let _ = owned.install_default();
        }
    });
}
```

> **Dependency tree observations**
> - `native-tls`, `hyper-tls`, `tokio-native-tls` and `hyper-openssl` were removed from `Cargo.lock`.
> - `rustls` / `quinn` / `reqwest` / `kube` converged on one `aws-lc-rs`. The only remaining `ring` dependency was inside the non-TLS `jsonwebtoken 9.3` library.
> - With `reqwest` using `rustls-tls-native-roots-no-provider`, system trust roots (`/etc/ssl/certs` / macOS Keychain) still loaded automatically for compatibility with existing deployments.

---

### 4.3 HTTP/1.1 and HTTP/2 data plane (OpenSSL ≥ 3.5)

#### 1) Downstream listeners (`src/proxy/hyper/tls.rs::acceptor`) and management (`src/runtime/http.rs::Listener::bind`)

Apply the group list explicitly after `mozilla_intermediate_v5` and `set_min_proto_version(Some(SslVersion::TLS1_2))`.

```rust
let groups = listener.tls_policy.openssl_server_groups(openssl_caps)?;
builder.set_groups_list(&groups)?;
```

- **kTLS compatibility.** `tls.rs` already enables `SSL_OP_ENABLE_KTLS` (`1 << 3`) and `SocketSslStream` (`SSL_set_fd`). kTLS handles symmetric record encryption (AES-GCM / ChaCha20-Poly1305) only after the handshake. Hybrid ML-KEM key exchange occurs entirely during the handshake, so the two operations are independent.
- **Session resumption and PQC**
  - Keep `SslSessionCacheMode::SERVER` and TLS 1.3 session tickets for single certificates without mTLS. The proposal assumed PSK resumption with symmetric security equivalent to AES-256 / SHA-384 to avoid repeating ML-KEM encapsulation and decapsulation.
  - The design estimated a 128-bit security margin against Grover's algorithm for `AES-256-GCM-SHA384`, the preferred OpenSSL TLS 1.3 suite at the time.

#### 2) Upstream connections (`src/proxy/hyper/tls.rs::connector`) with dual `key_share` to avoid HRR

As a TLS client, `rgnix` faces both PQC-capable backends such as OpenSSL 3.5+, Envoy and Go 1.24+, and legacy services limited to classical X25519.

- **With only an `X25519MLKEM768` key share**, a classical backend would issue a **HelloRetryRequest (HRR)** for an `X25519` key share, adding **one full RTT per new upstream TLS connection**.
- **Proposed optimization.** Use OpenSSL 3.5+ `*` syntax on `connector`. Keep the specified group order and mark both the **first PQC group** and the **first classical group** with `*`.
  ```text
  *X25519MLKEM768:SecP256r1MLKEM768:*X25519:P-256:P-384
  ```
  - Tests with OpenSSL 3.5.3 on Linux and 3.6.3 on macOS sent `X25519MLKEM768` (1,216 B) and `X25519` (32 B) as two `key_share` entries in the initial ClientHello. They retained `SecP256r1MLKEM768` ahead of classical curves.
  - **Observed results.** PQC backends negotiated `X25519MLKEM768` (`HRR=False`) in one RTT. Classical backends negotiated `X25519` (`HRR=False`) in one RTT. **Neither incurred an extra HRR round trip.**
- **Older libraries.** If an external custom build links against OpenSSL < 3.5, `openssl_caps` detects missing `*` syntax and `X25519MLKEM768` support. The connector avoids passing unrecognized names to the older library. See section 4.6 for the startup probe.

---

### 4.4 HTTP/3 and QUIC data plane (`src/proxy/hyper/h3_tls.rs` and `h3.rs`)

1. **Replace the provider.**
   The old code at `src/proxy/hyper/h3_tls.rs:34` used the following provider.
   ```rust
   let provider = Arc::new(rustls::crypto::ring::default_provider());
   ```
   Replace it with a provider built from the listener's `TlsPolicy` using `aws-lc-rs`.
   ```rust
   let mut provider = rustls::crypto::aws_lc_rs::default_provider();
   provider.kx_groups = listener.tls_policy.rustls_kx_groups()?;
   let provider = Arc::new(provider);
   ```
   > In `h3_tls.rs`, change the `config` signature from `(snapshot, address)` to `(snapshot, listener)` to read `listener.tls_policy` directly.

2. **QUIC anti-amplification and initial packet size**
   - For `X25519MLKEM768`, the server's `ServerHello` carries 1,120 bytes of ciphertext and public key (1,088 B ML-KEM-768 ciphertext and 32 B X25519 public key), about **1,088 bytes** more than X25519 alone (32 B).
   - RFC 9000 section 8.1 limits server transmissions to three times the bytes received from a client before source address validation.
     - The design assumed an `X25519MLKEM768` ClientHello spanning two QUIC Initial datagrams (≥ 2,400 bytes). This would give the server at least **7,200 bytes** for the first flight, enough for `ServerHello` (about 1.2 KB), a typical ECDSA chain (about 1.5–2.5 KB), `CertificateVerify` and `Finished` in **one RTT**.
     - **Recommendation in the proposal.** Documentation and diagnostic checks would recommend **ECDSA P-256 certificates** with a chain depth ≤ 2 for HTTP/3. A long three-level RSA-4096 chain could exceed the 7,200-byte budget and require another RTT.
   - Keep `h3_tls.rs:92-95`'s `ServerSessionMemoryCache` and `send_tls13_tickets = 2` for efficient one-RTT resumption.

---

### 4.5 Consistent PQC for auxiliary outbound clients

| Module | Location | Proposed changes |
|---|---|---|
| External authentication (`auth_request`) | `src/runtime.rs:248,671` | Call `init_crypto_provider()` before construction. `reqwest::Client::builder()` automatically uses the global `aws-lc-rs` `CryptoProvider`. |
| JWKS / Wasm artifacts / Fleet and XDP | `src/security/jwt.rs:55,142`, `src/script/artifact.rs:172`, `src/fleet.rs:484`, `src/xdp/diagnostics.rs:42` | Call `init_crypto_provider()` before construction. Both blocking and async `reqwest` clients use `rustls` + `aws-lc-rs`. |
| Active health checks | `src/upstream.rs:60-77`, `src/backend.rs:457` | `Transport::client_builder()` uses the global `aws-lc-rs` provider by default. For a nondefault upstream `tls_policy` such as `proxy_ssl_pqc off / required` or custom `proxy_ssl_groups`, use `rustls::ClientConfig` and `reqwest::ClientBuilder::use_preconfigured_tls` to match the data plane's `tls::connector`. |
| OTLP telemetry export | `src/otlp/config.rs:125-148` | Call `init_crypto_provider()` before construction. Keep custom CA handling with `from_pem_bundle`. |
| Kubernetes API client | `Cargo.toml:44`, `src/ingress/mod.rs`, `src/ingress/release.rs`, `src/gateway/controller.rs` | Before `Client::try_default()` call `init_crypto_provider()`. `kube` (`rustls-tls` + `aws-lc-rs`) automatically connects to the API server through the default `CryptoProvider`. |

> **Checks to include.** For `reqwest 0.12`, unit-test `ClientBuilder::use_preconfigured_tls(rustls::ClientConfig)` and `reqwest::Identity::from_pkcs8_pem` with the `rustls` feature to cover mTLS health checks and custom OTLP CAs. Since `use_preconfigured_tls` takes over root certificates and client authentication, build the full config only when an upstream overrides `tls_policy` with a nondefault value. Either assemble `rustls::ClientConfig` in that case or centralize construction in `src/tls_policy.rs` for every `rustls::ClientConfig`.

---

### 4.6 Startup PQC capability checks and fallback

An old dynamic library must never silently reduce a configured PQC policy to classical algorithms.

#### Probe (`src/tls_policy.rs::CryptoCapabilities::detect()`)

Run a single read-only probe at process startup.
1. **OpenSSL**
   - Build a temporary `SslContextBuilder::new(SslMethod::tls())`. Test `set_groups_list("X25519MLKEM768")`, `set_groups_list("SecP256r1MLKEM768")` and `set_groups_list("*X25519MLKEM768:*X25519")` in order. Record `openssl::version::version()`.
2. **Rustls**
   - Check whether the installed default `CryptoProvider` contains `NamedGroup::X25519MLKEM768` and `NamedGroup::SECP256R1MLKEM768`.

#### Decision matrix

| Environment | Startup flag `--require-pqc` | Any policy set to `Required` | OpenSSL PQC | Behavior |
|---|---|---|---|---|
| Official image / OpenSSL ≥ 3.5 | Any | Any | **Yes** | Start normally with `rgnix_tls_pqc_capable{engine="openssl"} = 1` and `X25519MLKEM768` enabled by default across the stack. |
| Older external host (OpenSSL < 3.5) | **On** | Any | **No** | **Fail startup** with an explicit message that the host lacks ML-KEM support. Recommend upgrading to ≥ 3.5 or using the Debian Trixie official image. |
| Older external host (OpenSSL < 3.5) | Off | **Yes** | **No** | **Reject configuration loading or reload**, retaining the last valid snapshot. |
| Older external host (OpenSSL < 3.5) | Off | No (all `Preferred`) | **No** | Allow startup. Keep PQC on H3 and auxiliary clients. Remove unsupported H1/H2 groups, emit a prominent **`WARN`** and report `rgnix_tls_pqc_capable{engine="openssl"} = 0` for alerting. |

---

## 5. Configuration design

### 5.1 Nginx-style directives (`src/config/`)

Add the following directives to `src/config/mod.rs` in the `http`, `server` and `location` scopes, following nginx conventions and existing `rgnix` validation practices.

| Directive | Scope | Arguments | Default | Behavior |
|---|---|---|---|---|
| `ssl_pqc` | `http`, `server` | `on` \| `off` \| `required` | `on` (maps to `Preferred`) | Controls PQC for downstream listeners (H1/H2/H3) and admission. |
| `ssl_ecdh_curve` | `http`, `server` | `auto` \| colon-separated groups | `auto` (expanded from `ssl_pqc`) | Set the downstream key exchange group order with nginx-compatible syntax, for example `X25519MLKEM768:SecP256r1MLKEM768:X25519:prime256v1`. |
| `proxy_ssl_pqc` | `http`, `server`, `location` | `on` \| `off` \| `required` | `on` (maps to `Preferred`) | Controls upstream and active HTTPS health check PQC policy. Use `off` for specific older backends that cannot handle large ClientHellos. |
| `proxy_ssl_groups` | `http`, `server`, `location` | `auto` \| colon-separated groups | `auto` (expanded from `proxy_ssl_pqc`) | Set upstream TLS key exchange groups explicitly. |

**Consistency across `server` blocks sharing a port**
Follow the existing `listener` merge logic. If the same `listen <addr> ssl` is shared by multiple `server` blocks that disagree on `ssl_pqc` or `ssl_ecdh_curve`, fail at configuration compilation. TLS `supported_groups` belongs to the listener context, and QUIC needs the configuration before decoding SNI.

#### Example configuration

```nginx
http {
    # Defaults are equivalent to ssl_pqc on; proxy_ssl_pqc on;
    ssl_pqc on;

    server {
        listen 443 ssl;
        http3 on;
        server_name api.example.com;
        ssl_certificate /etc/rgnix/tls.crt;
        ssl_certificate_key /etc/rgnix/tls.key;

        # Require post-quantum upstream key exchange for a strict internal endpoint.
        location /secure/ {
            proxy_pass https://internal_core;
            proxy_ssl_pqc required;
        }

        # Fall back to classical curves on this path for a legacy middlebox.
        location /legacy/ {
            proxy_pass https://legacy_vendor;
            proxy_ssl_pqc off;
        }
    }
}
```

### 5.2 Kubernetes Gateway API and Ingress integration (`src/ingress/`)

- **Defaults.** HTTPS listeners generated by `Gateway` and `Ingress` and their `BackendTLSPolicy` resources inherit `PqcMode::Preferred` automatically.
- **Policy overrides** consistent with `docs/platform-policies.md`
  - Gateway / Ingress annotations include `rgnix.io/ssl-pqc: "on" | "off" | "required"` and `rgnix.io/ssl-groups: "X25519MLKEM768:X25519:P-256"`.
  - Backend policy annotations include `rgnix.io/proxy-ssl-pqc: "on" | "off" | "required"` and `rgnix.io/proxy-ssl-groups: "..."`.
- **CLI options** (`src/diagnostics.rs` / `src/main.rs`)
  - `--require-pqc` (environment variable `RGNIX_REQUIRE_PQC=1`) requires runtime `X25519MLKEM768` support on both engines or startup fails.

---

## 6. Builds, packaging and container releases

**The release environment was critical to consistent support beyond development machines.** At the time, all build pipelines still used OpenSSL 3.0.x.

- `Dockerfile` used `FROM rust:1.98-bookworm` + `FROM debian:bookworm-slim` (OpenSSL 3.0.x)
- `Dockerfile.release` used `FROM debian:bookworm-slim` (OpenSSL 3.0.x)
- `.github/workflows/ci.yml` (`artifact` job) and `.github/workflows/release.yml` (`native` job) used `container: rust:1.98-bookworm`.

### 6.1 Proposed container upgrade

1. **Move `Dockerfile` and `Dockerfile.release` to Debian 13 (`trixie`).**
   - Build stage uses `FROM rust:1.98-trixie AS build`.
   - Runtime stage uses `FROM debian:trixie-slim AS runtime`.
   - **Rationale.** Debian 13 (`trixie`) ships **OpenSSL 3.5 LTS** with support through 2030 and upstream security updates. This would provide OpenSSL 3.5+ and kTLS on `amd64` and `arm64` without maintaining custom C build scripts.
   - **Build dependencies.** When enabling `aws-lc-rs`, include `cmake` in the build image. The existing `Dockerfile` already installs `cmake` and `pkg-config`. Optionally include `clang` and `nasm` to accelerate assembly optimizations. `aws-lc-rs` supports `prebuilt-nasm` to reduce build dependencies.

### 6.2 Standalone Linux binaries and host requirements

The decision was to **exclude static custom OpenSSL builds and `vendored` packaging**. All artifacts would dynamically link the system `libssl3`.

1. **Minimum runtime.** Hosts and custom containers must provide **OpenSSL ≥ 3.5 LTS**. Examples at the time included Debian 13 `trixie`, Ubuntu 25.04+, Fedora 42+ and macOS Homebrew `openssl@3` ≥ 3.5. This allows distribution security updates, smaller binaries and explicit SBOM dependencies.
2. **Official images (M3).** Use `rust:1.98-trixie` and `debian:trixie-slim` to ship OpenSSL 3.5 LTS by default.
3. **Prevent silent downgrade.**
   - In production, check at startup with `--require-pqc` or `RGNIX_REQUIRE_PQC=1` that the host's `libssl3` supports `X25519MLKEM768`. Otherwise fail immediately.
   - On older hosts without `--require-pqc`, when `ssl_pqc on` (`Preferred`) is configured, H3/QUIC and Rust auxiliary clients still use `aws-lc-rs` for PQC. OpenSSL on H1/H2 removes unsupported groups, emits an explicit `WARN` and reports degraded capability through a Prometheus gauge planned for M4.

### 6.3 CI and release gates

- `.github/workflows/ci.yml`
  - Move the `artifact` job to `rust:1.98-trixie` with OpenSSL 3.5 LTS. Add a `scripts/validate_artifact.sh` check for `--require-pqc` at startup and real PQC handshakes on H1/H2/H3 and upstreams.
- `.github/workflows/release.yml`
  - Move `native` builds to `rust:1.98-trixie`. Before publishing the final container and tar.gz, require `image_smoke.py` to confirm that `rgnix --require-pqc` starts in the image and negotiates `X25519MLKEM768`.

---

## 7. Observability and diagnostics

### 7.1 Reading the negotiated group without allocation

- **OpenSSL (downstream H1/H2, upstreams and admission)**
  OpenSSL 3.2+ provides `SSL_get0_group_name(s: *mut SSL) -> *const c_char`. It returns a static string such as `"X25519MLKEM768"` or `"x25519"` in **O(1) with no heap allocation**. To keep builds linkable on OpenSSL 3.0.x hosts without a hard dependency on `SSL_get0_group_name`, resolve the function pointer once on Unix using `libc::dlsym(libc::RTLD_DEFAULT, c"SSL_get0_group_name")` in a `OnceLock`. OpenSSL 3.2+ including 3.5 returns the negotiated name. Older versions safely return `None`.
- **Rustls / QUIC (downstream H3)**
  `src/proxy/hyper/h3.rs:144` already downcasts handshake data to `quinn::crypto::rustls::HandshakeData`. Read its public `hello.negotiated_key_exchange_group` field (`rustls::NamedGroup`) and map it to a normalized `&'static str`.

### 7.2 Prometheus metrics (`src/telemetry.rs`)

1. **`rgnix_tls_handshakes_total`** (CounterVec)
   - Labels
     - `direction`: `downstream` | `upstream` | `admission`
     - `protocol`: `h1` | `h2` | `h3`
     - `tls_version`: `1.3` | `1.2`
     - Normalize `kx_group` against a fixed list (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM768`, `MLKEM1024`, `X25519`, `secp256r1`, `secp384r1`, `other`). This caps cardinality at nine values regardless of the client.
     - `pqc`: `true` | `false`
2. **`rgnix_tls_pqc_capable`** (IntGaugeVec)
   - The `engine` label accepts `openssl` or `rustls`. The gauge reads `1` or `0` so operators can spot cluster nodes running an outdated `libssl3`.

### 7.3 Access log variables and diagnostics

- **Access log variables** (`src/proxy/mod.rs` / `src/proxy/completion.rs`)
  - Cache the static fields on `ConnectionState` as `tls_protocol: Option<&'static str>`, `tls_cipher: Option<&'static str>` and `tls_group: Option<&'static str>`. The proposal estimated 24 bytes with no heap allocations.
  - Expose nginx-compatible variables `$ssl_protocol` (for example `TLSv1.3`), `$ssl_cipher` (for example `TLS_AES_256_GCM_SHA384`) and `$ssl_curve` (for example `X25519MLKEM768`).
- **Diagnostics endpoint `/diagnostics`** (`src/diagnostics.rs`)
  - Add a top-level `tls` field with the OpenSSL runtime version, rustls provider name, detected PQC groups and effective `tls_policy` for each listener and backend.

---

## 8. Performance, compatibility and risk mitigation

### 8.1 Estimated performance impact

| Phase | Expected cost | Projected impact and optimization for `rgnix` |
|---|---|---|
| **CPU per full handshake** | Estimated ML-KEM-768 generation, encapsulation and decapsulation cost of 20–50 µs, an order of magnitude faster than RSA-2048 signing. OpenSSL 3.5 and AWS-LC use SIMD with x86_64 AVX2 / ARM64 NEON assembly acceleration. | Only at initial TLS connection setup. The design expected close to 0% additional cost with keepalive, H2 multiplexing, upstream pooling and TLS 1.3 session resumption. |
| **Data-plane symmetric encryption and throughput** | Continue using `AES-256-GCM` / `AES-128-GCM` / `ChaCha20-Poly1305` after the handshake. | **No impact expected**. Preserve Linux kTLS (`SSL_OP_ENABLE_KTLS`) and `SocketSslStream` 16 KiB coalesced writes. |
| **Network traffic and RTT** | `X25519MLKEM768` adds about 1,184 B to the ClientHello key share and 1,088 B to ServerHello. A ClientHello of about 1.5–1.7 KB spans two TCP segments. | Expect one RTT for modern downstream browsers and clients. Upstream, use `*X25519MLKEM768:*X25519` with dual `key_share` to avoid an extra HRR round trip for classical peers. For H3, keep ECDSA certificate chains compact to avoid a second RTT under anti-amplification limits. |

### 8.2 Compatibility and operational risks

1. **Legacy clients without PQC or limited to TLS 1.2.** Default `Preferred` mode falls back to `X25519` / `P-256` / `P-384` over TLS 1.3 or TLS 1.2 without a client upgrade.
2. **Legacy middleboxes and firewalls.** Some older DPI or hardware firewalls may time out or reset connections when ClientHello spans two TCP segments.
   - **Mitigation.** Use `proxy_ssl_pqc off;` to limit the fallback to the affected `location` or `upstream` while keeping other traffic unchanged.
3. **Rollback within seconds.** Reload with `ssl_pqc off;`. After detecting the change, `prepared.rs::tls_key` would atomically rebuild `SslAcceptor` and `QuicServerConfig` for new connections while existing ones drain.
4. **Build time.** The proposed `aws-lc-rs` dependency adds an estimated 15–30 seconds of C and assembly compilation on a cold build. With `Swatinem/rust-cache@v2` already enabled in CI, incremental builds were expected to see little impact. Provide `cmake` and a C compiler in the build image.

---

## 9. Test and acceptance matrix

### 9.1 Unit and property tests (`cargo test`)

1. **`tls_policy` unit and property tests**
   - Cover alias parsing, default expansion for `Preferred` / `Required` / `Disabled` and rejection of conflicts such as `Required` with `X25519` or `Disabled` with `X25519MLKEM768`.
   - For `prepared.rs::tls_key` and `Transport::pool_key`, changing only `PqcMode` or the order of `groups` must change the hash key.
2. **Real loopback handshakes (OpenSSL and rustls)**
   - Downstream H1/H2 (OpenSSL)
     - For `Preferred` and a PQC client, assert `SSL_get0_group_name == "X25519MLKEM768"`.
     - For `Preferred` and a client limited to `X25519`, assert successful negotiation of `X25519`.
     - For `Required` and a client limited to `X25519`, assert handshake failure.
     - For `Disabled` and a PQC-capable client, assert negotiation of a classical group.
   - Downstream H3/QUIC (`quinn` + `rustls`) should exercise the same four cases and inspect `HandshakeData.negotiated_key_exchange_group`.
   - Upstream connections (OpenSSL `connector`)
     - Verify that a PQC upstream negotiates `X25519MLKEM768`.
     - With a classical upstream limited to `X25519`, verify one-RTT success without HRR.
   - Auxiliary client regressions should cover `reqwest` with custom CAs and PKCS#8 mTLS identities, OTLP, JWKS, active health checks and `kube` client construction.

### 9.2 End-to-end protocols and artifact acceptance (`scripts/hyper_protocols.py` and `scripts/validate_artifact.sh`)

- Start `rgnix --require-pqc` to verify that downgrades are rejected.
- Use `openssl s_client -tls1_3 -brief` to verify that H1/H2 and admission HTTPS ports report `Negotiated TLS1.3 group: X25519MLKEM768`.
- Use `quinn` or another H3+PQC test client to verify HTTP/3 negotiation of `X25519MLKEM768` on the UDP port.
- Check `/metrics` for `rgnix_tls_pqc_capable{engine="openssl"} == 1`, `rgnix_tls_pqc_capable{engine="rustls"} == 1` and `rgnix_tls_handshakes_total{kx_group="X25519MLKEM768",pqc="true"} >= 1`.
- Check that `/diagnostics` reports the runtime cryptographic library version and PQC policies for every listener and backend.

### 9.3 Performance regression benchmarks

Compare the before and after builds on Linux in OrbStack/Ubuntu or on bare metal.
- **Long-lived HTTPS throughput (H1/H2 keepalive).** Require less than 1% difference and verify that kTLS remains active.
- **New short-lived handshakes per second (TLS 1.3 `X25519MLKEM768` vs `X25519`).** Record a baseline and measure throughput recovery after enabling session resumption.
- **Upstream HTTPS proxy P99.** Verify that dual `key_share` eliminates the one-RTT HRR delay seen with a single `key_share` for classical upstreams.

---

## 10. Implementation roadmap and M1 + M2 checklist

### 10.1 Roadmap

| Milestone | Scope | Deliverables | Acceptance criteria |
|---|---|---|---|
| **M1 + M2 (first)** | Common Rust crypto stack, `TlsPolicy`, explicit OpenSSL settings and startup checks | See the **detailed checklist in section 10.2**. | Pass `cargo test --features http3`, `cargo clippy --features http3 --all-targets -- -D warnings` and real loopback PQC handshakes for all four OpenSSL and H3 cases. |
| **M3** | Builds, containers, CI and release changes | Move `Dockerfile` / `Dockerfile.release` and CI/release containers to `trixie` (dynamically linked OpenSSL 3.5 LTS). Add startup and handshake checks to `ci.yml` and `validate_artifact.sh` with `--require-pqc`. | Multi-architecture (`amd64`/`arm64`) images and binaries pass `image_smoke.py` and PQC handshakes in CI. |
| **M4** | Observability and diagnostics | Collect from `openssl_negotiated_group` and `HandshakeData`. Add Prometheus metrics, the `$ssl_curve` log variable and the `/diagnostics` TLS summary. | Integration tests for metrics, logs and diagnostics pass. Confirm no extra heap allocations. |
| **M5** | Benchmarks and user documentation | Compare TLS 1.3 PQC performance against nginx. Update `README`, `docs/compatibility.md`, `docs/metrics.md` and `docs/deployment.md`. | No throughput regression. Documentation and configuration examples complete and accurate. |

### 10.2 Proposed M1 + M2 file changes

| Module or file | Milestone | Proposed changes |
|---|---|---|
| `Cargo.toml` / `Cargo.lock` | M1 | Require `rustls` and enable `aws-lc-rs` + `prefer-post-quantum` + `tls12`. Add `rustls-native-certs = "0.8"`. Move `quinn` to `rustls-aws-lc-rs`, `reqwest` to `rustls-tls-native-roots-no-provider` and `kube` to `rustls-tls` + `aws-lc-rs`. |
| `src/tls_policy.rs` (new) and `src/lib.rs` | M1+M2 | Implement `PqcMode`, `KxGroup` and `TlsPolicy` with parsing, normalization, conflicts, cross-engine checks, TLS 1.3 minimum detection, OpenSSL server and client dual `key_share` formatting and `rustls_provider`. Include `CryptoCapabilities::detect()` for startup checks and one downgrade `WARN`, `init_crypto_provider()`, and `openssl_negotiated_group()` using `dlsym` for OpenSSL 3.0 compatibility. |
| `src/proxy/hyper/h3_tls.rs` and `src/proxy/hyper/prepared.rs` | M1+M2 | Move `h3_tls::config(snapshot, listener)` to `listener.tls_policy.rustls_provider()`. Use the `prepared.rs::tls_key` hash of `Listener` to rebuild `SslAcceptor` and `QuicServerConfig` automatically on reload. |
| `src/proxy/hyper/tls.rs` and `src/runtime/http.rs` | M2 | Have the downstream `acceptor`, upstream `connector` (dual `key_share` to avoid HRR) and admission HTTPS call `tls_policy.apply_openssl(&mut builder, is_client, caps)`. Preserve `SocketSslStream`, `SSL_OP_ENABLE_KTLS`, buffer reuse and 16 KiB vectored writes. |
| `src/model.rs` and `src/upstream.rs` | M2 | Give `Listener` and `Transport` a `tls_policy: TlsPolicy` field with `#[serde(default)]`. Include the policy in `Transport::pool_key()` by hashing `tls_policy`. In `Transport::client_builder()`, handle a nondefault `tls_policy` with `use_preconfigured_tls` so it matches the main data plane. |
| `src/config/mod.rs` and `src/ingress/policy.rs` | M2 | Add nginx directives `ssl_pqc`, `ssl_ecdh_curve`, `proxy_ssl_pqc` and `proxy_ssl_groups`, same-port consistency checks and `http3` cross-engine group validation. Add Ingress/Gateway annotations `rgnix.io/proxy-ssl-pqc` and `rgnix.io/proxy-ssl-groups` plus listener-level policy extensions. |
| `src/main.rs` and `src/runtime.rs` | M1+M2 | At the start of `main()` call `init_crypto_provider()`. Extend `runtime::Limits` with `--require-pqc` (`env = "RGNIX_REQUIRE_PQC"`). At `runtime::serve` startup run `CryptoCapabilities::detect().verify_require_pqc()`. Ensure all `reqwest` / `kube` construction paths (`runtime.rs`, `jwt.rs`, `otlp/config.rs`, `fleet.rs`, `script/artifact.rs`, `xdp/diagnostics.rs`, `ingress/`, `gateway/controller.rs`) call `init_crypto_provider()` idempotently. |
| Unit and loopback tests | M1+M2 | Cover policy, conflicts and simulated downgrades in `src/tls_policy.rs`, in `src/proxy/hyper/tls.rs` test four OpenSSL loopback cases and upstream dual `key_share` assertions, four Quinn H3 loopback cases in `src/proxy/hyper/h3_tls.rs`, and in `src/config/` test directive parsing, conflicts and reload sensitivity of `tls_key`. |

---

## 11. Phase 2 plans for post-quantum certificate signatures (ML-DSA)

As CAs (Let's Encrypt, internal PKI and cert-manager), browsers and clients adopt **ML-DSA-44 / ML-DSA-65 / ML-DSA-87 (NIST FIPS 204)** certificates, the proposal envisaged the following changes for `rgnix`.

1. **Underlying capabilities.** The proposal identified OpenSSL 3.5+ and `rustls 0.23.45` (`aws-lc-rs`'s `SUPPORTED_SIG_ALGS`) as supporting verification of `ML_DSA_44` / `ML_DSA_65` / `ML_DSA_87` signatures.
2. **Additional work for `rgnix`**
   - In `src/certificates.rs`, validate `X509::stack_from_pem`, `PKey::private_key_from_pem` and `leaf.public_key()?.public_eq(&key)` with ML-DSA key pairs.
   - In `src/proxy/hyper/h3_tls.rs`, confirm that ML-DSA PKCS#8 DER produced by `certificate.key.private_key_to_pkcs8()` loads correctly with `aws-lc-rs` `KeyProvider::load_private_key`.
   - **Dynamic dual certificates (ECDSA and ML-DSA).** Extend `TlsHost` to hold multiple certificates per domain, combining classical ECDSA and post-quantum ML-DSA. During the handshake, select a certificate using the client's `ClientHello` extension `signature_algorithms` for a backward-compatible migration.
   - **QUIC initial packet size.** ML-DSA-65 signatures (about 3.3 KB) and public keys (about 1.95 KB) could increase each certificate to about 5.5 KB. To limit HTTP/3 handshake latency, consider QUIC Retry tokens and address validation or certificate compression (RFC 8879 `compress_certificate`).

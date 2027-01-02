# Hybrid post-quantum TLS

rgnix uses a single unified **`rustls` + `aws-lc-rs`** TLS and cryptography stack statically linked into the binary with **zero OpenSSL (`libssl.so` / `libcrypto.so`) runtime dependency**. HTTP/1.1, HTTP/2, HTTP/3 (QUIC), HTTPS upstreams, mTLS, and built-in ACME all share the same cryptographic engine and support `X25519MLKEM768`, `SecP256r1MLKEM768`, and `SecP384r1MLKEM1024` natively. Post-quantum cryptography (PQC) here applies to TLS key exchange; existing RSA, ECDSA, and Ed25519 certificates work unchanged.

| Mode | Behavior |
| --- | --- |
| `on` (default) | Prefers `X25519MLKEM768` and `SecP256r1MLKEM768` while allowing peers that support only classical ECDHE. |
| `required` | Allows only groups with PQC (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) and requires TLS 1.3. Configuration fails if the configured curves contain no PQC group. The handshake fails if the peers have no common group. |
| `off` | Enables only classical key exchange groups. |

## Configuration

- Standalone deployments use `ssl_pqc` and `ssl_ecdh_curve` in `http` or `server`. Sites on the same TLS listening address must share a policy. For HTTPS upstreams, set `proxy_ssl_pqc` and `proxy_ssl_groups` in `http`, `server` or `location`.
- Ingress uses `rgnix.io/ssl-pqc` and `rgnix.io/ssl-groups` for the TLS listener and `rgnix.io/proxy-ssl-pqc` and `rgnix.io/proxy-ssl-groups` for HTTPS upstreams. With Gateway API, set listener policy in `Gateway` annotations and HTTPS upstream policy in `RoutePolicy.spec.upstream.sslPqc` / `sslGroups` or route annotations. The upstream policy still applies when combined with `BackendTLSPolicy`. Conflicting policies on one listener report `TLSPolicyConflict`. After the last listener policy annotation is removed, the next successful publication restores the startup defaults.
- Separate groups with colons. `auto` selects the defaults for the current mode. For example, `ssl_ecdh_curve X25519MLKEM768:X25519;` allows classical X25519 as a fallback for the hybrid group, and `ssl_ecdh_curve SecP384r1MLKEM1024:X25519;` works uniformly across HTTP/1.1, HTTP/2, and HTTP/3.
- Check local capabilities with `rgnix check --require-pqc -c FILE`. The `serve`, `ingress` and `gateway` commands also accept `--require-pqc`. Alternatively, use `RGNIX_REQUIRE_PQC` or set `tls.requirePqc=true` in Helm. To enforce PQC on connections, set `required` for the relevant listener or upstream.

As of v1.0.4, you can reload `ssl_pqc` and `ssl_ecdh_curve` independently if the listener settings stay the same. For a standalone deployment, run `rgnix check -c FILE` first, then send SIGHUP. Verify negotiation on a new connection. Existing connections do not renegotiate. Changing listening addresses or toggling TLS still requires a restart.

Check `rgnix_tls_pqc_capable{engine="rustls"}` for runtime PQC capability. Verify the negotiated group using the `kx_group` label of `rgnix_tls_handshakes_total` or the `$ssl_curve` access log variable. Review [Linux runtime dependencies](install-binary.md) before upgrading a bare-metal installation.

## Unified `rustls` data plane, session resumption and ACME leaf keys

- **Single `rustls` (`aws-lc-rs`) engine across all listeners:** TCP HTTP/1.1, HTTP/2, HTTP/3 (QUIC), mTLS, ACME `tls-alpn-01`, and `SecP384r1MLKEM1024` all execute on `rustls` without an OpenSSL fallback or shared-library dependency. Standard IANA and legacy OpenSSL cipher names configured via `ssl_ciphers` are mapped strictly to strong `rustls` AEAD cipher suites (weak/unknown ciphers fail closed).
- **SNI-isolated TLS 1.2 / 1.3 session resumption:** Single-host, multi-SNI, and HTTP/3 QUIC listeners enable per-SNI-isolated session resumption with automatic invalidation across certificate reloads, ACME live swaps, and CA rotations (mTLS listeners disable resumption/tickets to preserve strict per-handshake CA verification). `RGNIX_TLS_SESSION_CACHE_SIZE` (default `4096`, range `0..1048576`; `0` disables server-side session cache) and `RGNIX_TLS_SESSION_TICKETS` (default `2`, range `0..8`; `0` disables tickets) apply uniformly across TCP TLS and HTTP/3.
- **Standalone ACME leaf keys, private CA & renewal tuning:** Built-in RFC 8555 ACME v2 defaults to `ecdsa-p256` and supports `rgnix_acme_key_type ecdsa-p256 | ecdsa-p384 | rsa-2048 | rsa-4096;` along with `rgnix_acme_ca_certificate <pem>` (for Pebble/Smallstep/internal CAs), `rgnix_acme_check_interval`, `rgnix_acme_renew_before`, `rgnix_acme_poll_timeout`, `rgnix_acme_dns_propagation_delay`, and `rgnix_acme_dns_command_timeout`. ACME HTTP requests respect standard proxy env vars by default (`RGNIX_ACME_NO_PROXY=true` disables proxy) and honor server 429/503 `Retry-After` backoff.

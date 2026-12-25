# Hybrid post-quantum TLS

Official rgnix 1.0 Linux binaries and containers use Debian 13 and dynamically linked OpenSSL 3.5 LTS. HTTP/1.1 and HTTP/2 use OpenSSL for TLS. HTTP/3 uses rustls and AWS-LC. Post-quantum cryptography (PQC) here applies to TLS key exchange. You can keep existing RSA or ECDSA certificates.

| Mode | Behavior |
| --- | --- |
| `on` (default) | Prefers `X25519MLKEM768` and `SecP256r1MLKEM768` while allowing peers that support only classical ECDHE. |
| `required` | Allows only groups with PQC and requires TLS 1.3. Configuration fails if the library lacks the required groups. The handshake fails if the peers have no common group. |
| `off` | Enables only classical key exchange groups. |

## Configuration

- Standalone deployments use `ssl_pqc` and `ssl_ecdh_curve` in `http` or `server`. Sites on the same TLS listening address must share a policy. For HTTPS upstreams, set `proxy_ssl_pqc` and `proxy_ssl_groups` in `http`, `server` or `location`.
- Ingress uses `rgnix.io/ssl-pqc` and `rgnix.io/ssl-groups` for the TLS listener and `rgnix.io/proxy-ssl-pqc` and `rgnix.io/proxy-ssl-groups` for HTTPS upstreams. With Gateway API, set listener policy in `Gateway` annotations and HTTPS upstream policy in `RoutePolicy.spec.upstream.sslPqc` / `sslGroups` or route annotations. The upstream policy still applies when combined with `BackendTLSPolicy`. Conflicting policies on one listener report `TLSPolicyConflict`. After the last listener policy annotation is removed, the next successful publication restores the startup defaults.
- Separate groups with colons. `auto` selects the defaults for the current mode. For example, `ssl_ecdh_curve X25519MLKEM768:X25519;` allows classical X25519 as a fallback for the hybrid group.
- Check local capabilities with `rgnix check --require-pqc -c FILE`. The `serve`, `ingress` and `gateway` commands also accept `--require-pqc`. Alternatively, use `RGNIX_REQUIRE_PQC` or set `tls.requirePqc=true` in Helm. To enforce PQC on connections, set `required` for the relevant listener or upstream.

As of v1.0.4, you can reload `ssl_pqc` and `ssl_ecdh_curve` independently if the listener settings stay the same. For a standalone deployment, run `rgnix check -c FILE` first, then send SIGHUP. Verify negotiation on a new connection. Existing connections do not renegotiate. Changing listening addresses or toggling TLS still requires a restart.

Check `rgnix_tls_pqc_capable` for OpenSSL and rustls runtime support. Verify the negotiated group using the `kx_group` label of `rgnix_tls_handshakes_total` or the `$ssl_curve` access log variable. Review [Linux runtime dependencies](install-binary.md) before upgrading a bare-metal installation.

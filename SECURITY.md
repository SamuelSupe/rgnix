# Security Policy

## Supported Versions & Support Lifecycle

rgnix `v2.x` is Generally Available (GA). Security maintenance follows the support matrix below:

| Release Line | Security Fix Status | Notes |
| --- | --- | --- |
| `2.x` (GA) | Active security maintenance | Current `2.N` minor (e.g. `2.5.x`) and previous `2.(N-1)` minor receive security patch releases |
| `1.x` | Migration window | Upgrade to `2.5.0`; see [Upgrade Guide (2.0)](docs/upgrade-2.0.md) |
| `< 1.0` | End of life | Unsupported; upgrade to `2.5.0` |

## Reporting a Vulnerability

Report suspected security vulnerabilities privately through GitHub's **Private Vulnerability Reporting** (Security Advisories) on [SamuelSupe/rgnix](https://github.com/SamuelSupe/rgnix/security/advisories).

- **Do not** open a public GitHub issue with exploit details, credentials, private keys, or customer traffic.
- If private reporting is unavailable, open a minimal public issue requesting a private reporting channel without disclosing technical exploit details.
- Include the rgnix version or commit SHA, minimal configuration or Kubernetes manifests, affected trust boundary, isolated reproduction steps, and observed impact.

### Response Targets (SLA)

| Milestone | Target |
| --- | --- |
| Initial acknowledgement | Within **72 hours** |
| Triage & severity assessment (CVSS v3.1) | Within **7 calendar days** |
| Fix & coordinated disclosure embargo | Up to **90 days** (expedited for actively exploited Critical/High issues) |

## Security Boundaries & High-Priority Scope

The following surfaces are security-critical and prioritized as in-scope vulnerabilities:

1. **HTTP/1.1, HTTP/2, HTTP/3 Request Framing & Smuggling**: Host/authority mismatch, duplicate/conflicting `Content-Length`, `Transfer-Encoding` smuggling, header/hop-by-hop stripping, and static file path traversal/symlink escapes.
2. **TLS, mTLS, & Hybrid Post-Quantum Cryptography**: Unified pure `rustls + aws-lc-rs` stack (zero OpenSSL dynamic linkage), cross-SNI TLS 1.2/1.3 session resumption isolation (per-host/certificate-generation ticket keys and storage invalidation on cert/ACME/CA rotation), mTLS session-ticket suppression, `ssl_pqc required` downgrade protection, native `SecP384r1MLKEM1024` across H1/H2/H3, and upstream `BackendTLSPolicy` CA/SNI/PQC verification.
3. **Wasm & RGL Plugin Sandbox**: Fuel exhaustion bypass, host memory/allocation budget escapes, cross-request state leakage across pooled Wasm instances, `FastRequestPlan` vs Wasmtime semantic divergence, OCI/HTTPS artifact SSRF (RFC 1918/link-local/CGNAT/NAT64/localhost redirects), cross-origin credential leakage, and Ed25519 signature verification bypass.
4. **Kubernetes Multi-Tenant Isolation**: Gateway `allowedRoutes.namespaces.selector` fail-closed evaluation, `ReferenceGrant` cross-namespace scoping, `RoutePolicy` & `BackendTLSPolicy` precedence/preemption, controller-owned rollout annotation tampering, and Admin/Admission API TLS & RBAC boundaries.
5. **External Control Dependencies**: Envoy RateLimitService (RLS) TLS verification and bounded gRPC response framing (`Limited`), external auth cookie/header preservation, and OTLP/metrics cardinality bounds.
6. **Built-in Fast-Path WAF, Active Honeypot & `SecurityPolicy` CRD (`v2.1+`)**: SIMD prefilter false negatives (`>8 KiB` padding, duplicate headers, multipart/form/JSON/SQLi/XSS evasions), honeypot HTTP cache & `CONNECT`/`WebSocket` tunnel isolation, `locked: true` Gateway non-weakening invariants, HMAC-SHA256 UDP taint gossip authentication & flood DoS limits, stateless canary cookie forgery, forensic header/query secret redaction, and `rgnix defense` / MCP write & rollback guardrails.

### Explicit Non-Boundaries (Defense in Depth)

- **Wasm fuel and tenant budgets bound application CPU/memory work; they are not an OS-level hardware isolation boundary.** Deploy dedicated Gateway Pods/Deployments where strict process or kernel isolation between mutually untrusted tenants is required.
- Protect the Admin API with TLS (`--admin-tls-cert` / `--admin-tls-key` or Helm `admin.tlsSecret`) and least-privilege network policies/RBAC. Do not expose `/v1/*` or `/metrics` directly to untrusted networks.

## Supply-Chain & Artifact Verification

- **Rust Dependencies**: Enforced in CI via `cargo-deny` ([`deny.toml`](deny.toml)) checking RustSec advisories, yanked crates, SPDX license compliance, wildcard bans, and crates.io/vendored sources.
- **Container & Chart Scanning**: Automated Trivy vulnerability and Kubernetes/Helm misconfiguration scanning in CI.
- **Cryptographic Provenance**: Release container images are signed by digest with Sigstore `cosign` and include SPDX SBOM + SLSA build provenance attestations. Native tarballs and Helm charts ship with signed `SHA256SUMS` and GitHub artifact attestations; see [Release Engineering](docs/releases.md).

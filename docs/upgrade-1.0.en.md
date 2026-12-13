# Upgrade to rgnix 1.0 { #upgrade-to-1-0 }

Use this guide to plan compatibility checks, CRD migration and rollback when upgrading from `v0.7.x` or `v0.8.x` to `v0.9 / 1.0-rc` or `v1.0.0` GA.

## 1. Changes and compatibility

### Removals and stricter checks to review before upgrading

| Change | Previous behavior (`v0.7.0`) | New behavior (`v0.9 / 1.0`) | Action |
| --- | --- | --- | --- |
| `RoutePolicy` API version | Only `rgnix.io/v1alpha1` served | **`rgnix.io/v1beta1`** is the storage version. `v1alpha1` remains available with a deprecation warning | Install the dual-version CRD first, roll out controllers, then gradually change manifest `apiVersion` to `rgnix.io/v1beta1` |
| `ebpf_sockmap` directive | Accepted with no data plane effect | **Removed**. Configuration validation fails | Remove `ebpf_sockmap` lines from standalone configurations |
| Unstable `quinn` PQC feature | Relied on private `__rustls-post-quantum-test` | HTTP/3 hybrid post-quantum handshakes use a stable native `quinn-proto` wrapper (`h3_tls.rs`) | Keep existing configuration and use standard `--features http3,jemalloc` when rebuilding |
| Gateway `allowedRoutes.namespaces.selector` | Malformed JSON selectors could allow unintended matches | **Fails closed** on unknown fields, non-object `matchLabels`, non-string values and invalid or empty `matchExpressions` | Validate all Gateway listener namespace selectors against the Kubernetes `LabelSelector` schema |
| Resource conflicts (`BackendTLSPolicy`, routes and `Ingress`) | Drafts without `creationTimestamp` could take precedence over cluster resources | Sort by `(creationTimestamp is missing, creationTimestamp, namespace, name)`, preferring timestamped resources | No configuration changes. Only offline previews and synthetic objects are affected |
| Duplicate HTTP/3 `Content-Length` | No explicit check for conflicting headers | Rejects conflicting duplicates and non-numeric `Content-Length` values under RFC 9114 section 4.1.2 | Fix clients sending invalid duplicate values |
| Caching with `proxy_set_header` | Cached routes rewriting headers could take a simplified fast path | Uses the full cache path to isolate effective `Vary`, `Authorization` and `Cookie` values and enforce `inactive` expiry | No configuration changes |

### New production features

- **Native Admin API TLS and atomic certificate reloads.** Use `--admin-tls-cert` / `--admin-tls-key` or Helm `admin.tlsSecret`. Admin and `admission.tlsSecret` certificates have separate expiry metrics.
- **Per-SNI TLS 1.2 / 1.3 session resumption.** `client_hello_callback` and `SSL_set_session_id_context` prevent ticket and session reuse across SNI names. Enabling mTLS on any site disables resumption tickets globally.
- **Envoy RateLimitService (RLS) TLS and endpoint balancing.** Supports `https://` with ALPN `h2`, hybrid PQC and `caSecret`/`ca_file=`. Round-robin balancing covers comma-separated endpoints and headless Services with multiple A/AAAA records. Response body limits bound memory use.
- **Wasm OCI artifact delivery.** Supports up to three HTTPS redirects with cross-origin credential removal and private-address, NAT64 and DNS protections, `.dockerconfigjson` registry credentials, bounded memory and disk LRU caches, and custom private CAs.
- **Upstream PQC policies.** `BackendTLSPolicy` and `RoutePolicy` `spec.upstream` support `sslPqc` (`on`/`off`/`required`) and `sslGroups`.
- **Helm deployment options.** New settings include `admin.tlsSecret`, `podSecurityContext`, `topologySpreadConstraints`, Prometheus `ServiceMonitor` TLS configuration, and `artifacts.*` cache and private CA mounts.

---

## 2. Rolling upgrade without downtime in Kubernetes Gateway mode

### Step 1. Run preflight checks

1. Back up current `RoutePolicy` resources and check `status.ancestors` health.
   ```sh
   kubectl get routepolicies.rgnix.io -A -o yaml > backup-routepolicies.yaml
   kubectl get gateway,httproute,grpcroute,backendtlspolicy -A
   ```
2. For standalone deployments, validate offline with the new binary.
   ```sh
   rgnix check -c /etc/rgnix/rgnix.conf
   ```
   Resolve any reported errors, including occurrences of the removed `ebpf_sockmap` directive.

### Step 2. Upgrade the `RoutePolicy` CRD to serve both versions

Apply the dual-version CRD first. It stores `v1beta1` and keeps `served: true` for `v1alpha1` with a deprecation warning.

```sh
kubectl apply --server-side -f charts/rgnix/crds/rgnix.io_routepolicies.yaml
```

Verify that the CRD serves both versions.

```sh
kubectl get crd routepolicies.rgnix.io -o jsonpath='{.spec.versions[*].name}{"\n"}'
# Expected output: v1beta1 v1alpha1
```

> **During rollout**, if the controller starts before the CRD upgrade and cannot discover `v1beta1`, the new `rgnix gateway` falls back to watching `v1alpha1` and reporting status through that version.

### Step 3. Roll out the Helm release and data plane

To enable Admin API TLS and the artifact cache together, configure `values.yaml` first and then upgrade.

```sh
helm upgrade edge charts/rgnix \
  --namespace edge \
  --set mode=gateway \
  --set image.tag=<target-version> \
  --set admin.tlsSecret=rgnix-admin-tls \
  --set admission.enabled=true
```

Wait for the rollout to finish. With `reportReplicas: true` and a global admin token configured, use [`rgnix wait` to verify convergence](publication.md). Set `ADMIN_URL` to the full HTTPS admin URL, `TOKEN_FILE` to the token file path and `EXPECTED_SHA256` to the 64-digit hexadecimal configuration digest confirmed for this rollout. This example assumes at least two replicas.

```sh
kubectl -n edge rollout status deployment/edge
rgnix wait --admin-url "$ADMIN_URL" --token-file "$TOKEN_FILE" \
  --expected-sha256 "$EXPECTED_SHA256" --replicas 2 --timeout-seconds 60
```

### Step 4. Migrate `RoutePolicy` manifests to `rgnix.io/v1beta1`

The field structures are compatible (`conversion.strategy: None`). Migrate GitOps manifests in batches. Replace the old declaration

```yaml
apiVersion: rgnix.io/v1alpha1
kind: RoutePolicy
```

with the new API version.

```yaml
apiVersion: rgnix.io/v1beta1
kind: RoutePolicy
```

Use the admission preflight endpoint to validate before applying the change.

```sh
curl -fsS -X POST https://<admin-host>/v1/validate-gateway \
  -H 'Content-Type: application/json' \
  --data-binary @policy-v1beta1.json
```

`rgnix migrate ingress --emit-policy-crd` now emits `rgnix.io/v1beta1` by default.

---

## 3. Post-upgrade checklist

- [ ] **Control plane convergence.** Confirm `rgnix_config_degraded == 0` and no increase in `rgnix_reload_errors_total`.
- [ ] **Webhook.** Verify that Gateway `ValidatingWebhookConfiguration` includes `rgnix.io` rules for `[v1beta1, v1alpha1]` and rejects invalid `RoutePolicy` resources with `422`, such as enabling caching without `--cache-dir`.
- [ ] **Certificate metrics.** If both `admin.tlsSecret` and `admission.tlsSecret` are configured, check both independent certificate expiry metrics in Prometheus.
- [ ] **TLS / PQC metrics.** Check the distribution of hybrid key exchange groups and versions in `rgnix_tls_handshakes_total`.
- [ ] **Gateway API conformance.** Run `scripts/gateway_conformance.py` in staging to check for regressions. See the [Gateway API support matrix](gateway-conformance.md).

## 4. Rollback plan

1. **Roll back the controller image** with `helm rollback edge <revision>`. The dual-version CRD still serves `v1alpha1`, so the `v0.7.x` controller can resume watching existing `RoutePolicy` objects.
2. **Keep the CRD.** Running `kubectl delete crd routepolicies.rgnix.io` would delete every `RoutePolicy` instance in the cluster. Keep the dual-version CRD in place or restore manifests from backup.

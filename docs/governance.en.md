# Domain authorization, rollouts and administration

This guide covers domain authorization, canary releases and administrative permissions for Ingress and Gateway. Route and namespace limits apply per process by default. For upgrades from a Redis coordinator or quotas shared across replicas, see [Rate limits and migration](shared-rate-limits.md).

## Namespace and domain boundaries

Administrators can add `domains` to the policy supplied via `--tenant-policy-file`.

```json
{
  "default": {"max_inflight":64,"max_plugins":4},
  "namespaces": {},
  "domains": {
    "checkout.example.test": ["payments"],
    "*.shop.example.test": ["shop"],
    "shared.example.test": ["payments","shop"],
    "": ["platform"]
  }
}
```

When `domains` is present, every hostname requires an explicit grant. An empty object denies all domains. An empty string grants access to hostless routes and defaultBackend. Wildcards match one label. Overlapping grants must name identical namespace sets. Checks cover regular and exact paths and TLS names, including more specific nested paths. Only domains granted to multiple namespaces can be shared. Creation time, namespace and name still determine the winner of a route conflict.

Omitting `domains` keeps first-come, first-served ownership. The first accepted namespace owns the domain, and another namespace cannot claim it with a longer path. This permits an unintended first registration. Configure explicit grants for multi-tenant production deployments. Revoking a grant withdraws the affected routes even if the same Ingress also contains an invalid plugin update.

### Strict multi-tenant isolation profile (`profile: "strict"`)

For multi-tenant clusters where tenants do not trust one another, set `"profile": "strict"` inside `--tenant-policy-file`:

```json
{
  "profile": "strict",
  "domains": {
    "checkout.example.test": ["payments"],
    "catalog.example.test": ["shop"]
  },
  "namespaces": {
    "payments": { "max_routes": 32, "max_inflight": 64 },
    "shop": { "max_routes": 32, "allow_scripts": true }
  }
}
```

In `strict` mode, rgnix enforces three hard multi-tenant guardrails at load time and reconciliation:

1. **No catch-all `default` quota:** every authorized namespace must be explicitly registered in `namespaces`.
2. **Mandatory explicit `domains` grants:** first-come, first-served hostname claiming is disabled; routes outside an explicit domain grant are rejected.
3. **Scripts denied by default:** any namespace entry that omits `allow_scripts` defaults to `allow_scripts: false` rather than `true` (explicit opt-in required).

`/v1/config` reports `tenancy_profile` (`"shared"` or `"strict"`) and `trust_model` so audits can verify whether a deployment runs under explicit multi-tenant enrollment or shared-trust first-claim semantics.

### Least-privilege RBAC and Secret scoping

Helm `watchNamespaces: [payments, shop]` generates scoped Roles and RoleBindings and repeats the `--watch-namespace` argument. An empty list watches the entire cluster and prints a security warning in Helm `NOTES.txt`. To further restrict blast radius and Secret exposure in production:

- **`rbac.allowClusterWideWatch: false`:** fails `helm template` / `helm install` fast if `watchNamespaces` is empty, preventing accidental cluster-wide `ClusterRole` Secret grants.
- **`rbac.secretLabelSelector` / `--secret-label-selector` (`RGNIX_SECRET_LABEL_SELECTOR`):** restricts Kubernetes `Secret` watches (and Operator-propagated data-plane pods) to Secrets carrying a matching label selector (for example `rgnix.io/secret-usage=gateway`).
- **`rbac.allowedSecretNames: [tls-edge, jwt-jwks]`:** when paired with non-empty `watchNamespaces`, removes broad `secrets` rules from the namespace watch/data-plane `Role` and isolates Secret reads into a dedicated `*-secrets` `Role` granting only `verbs: ["get"]` on the listed `resourceNames`.

The publish Service and checkpoint namespaces need additional Service and ConfigMap watches. IngressClass is cluster-scoped. Create the namespaces first and roll out the deployment after changing the watch scope.

Request rates, aggregate namespace rates and concurrency quotas apply independently in each controller process. CPU, memory and global budgets are shared within a process. For hard isolation use separate Deployments, IngressClasses, namespace watch lists and Kubernetes requests/limits.

## Named administrators and live reloads

Use `--admin-users-file /etc/rgnix/users.json` or Helm `admin.usersSecret.name/key`.

```json
{"users":[
  {"name":"payments-observer","role":"reader","namespaces":["payments"],"token_sha256":"REPLACE_WITH_64_HEX_SHA256"},
  {"name":"platform-operator","role":"writer","token_sha256":"REPLACE_WITH_ANOTHER_64_HEX_SHA256"}
]}
```

Generate a random bearer token of at least 32 bytes. Store only its SHA-256 digest in this file and present the original token when calling the API. Identity names and token digests must each be unique. The file supports up to 1,024 identities and 1 MiB. Omitting `namespaces` grants global scope. An empty list grants no namespace access.

Readers can inspect routes, backends and certificates in their namespaces, explain and simulate requests, and run Ingress preflight checks. Writers can also control canary releases in those namespaces. Standalone file preflight and history rollback require a global writer. Listing history requires global scope. The legacy `--admin-token-file` and `--admin-read-token-file` retain global writer and reader access respectively and can coexist with named identities.

rgnix checks token/identity, tenant policy, metric provider, and platform plugin trust files once a second as **four independent control domains** (`auth`, `tenancy`, `metrics`, `plugin_trust`). Each domain validates and swaps atomically on its own lifecycle, so an invalid rollout metric provider, plugin trust policy, or tenant policy never blocks an urgent credential or identity revocation. Removing a file does not silently revoke access; to revoke identities or tokens immediately, remove users from `users`, submit `{"users":[]}`, add SHA-256 digests to `revoked_tokens_sha256` (which also overrides `--admin-token-file` and `--admin-read-token-file`), or set `"disabled": true` for an immediate administrative lockout (HTTP 503). For strict deployments requiring bounded credential staleness, configure `--admin-auth-max-stale-seconds` (`RGNIX_ADMIN_AUTH_MAX_STALE_SECONDS` or Helm `admin.authMaxStaleSeconds`; default `0` retains last-known-good for availability): if credential reloads fail continuously past that bound, `/v1/*` fails closed with HTTP 503 until the files recover. Projected Secrets and ConfigMaps take effect once Kubernetes updates the mounted files, with no restart required. In-flight requests retain the permissions accepted at admission. Subsequent requests use the updated permissions.

`/v1/config` returns the current `controls_sha256`, per-domain `controls` metadata (`auth`, `tenancy`, `metrics`, `plugin_trust` digests, generations, health, staleness, and fail-closed status), caller identity and the pass status and check age of `metric_gates` for visible rollouts. It omits provider URLs and credentials. `rgnix_control_reloads_total`, `rgnix_control_reload_errors_total`, `rgnix_control_domain_reloads_total{domain}`, `rgnix_control_domain_reload_errors_total{domain}`, `rgnix_control_auth_generation`, `rgnix_control_auth_healthy`, and `rgnix_control_auth_fail_closed` record reload and auth-state outcomes. Audits include the named actor, operation, version and result, excluding tokens, request bodies and provider credentials. An audit write failure prevents the administrative change from starting. `/healthz`, `/readyz` and `/metrics` rely on admin port network isolation and do not filter by user.

## Staged canaries and stable cohorts

Add `cohort`, `steps` and `metric_gates` to `rgnix.io/traffic-policy`.

```json
{
  "revision":"checkout-v3",
  "backends":[{"service":"stable:http","weight":90},{"service":"candidate:http","weight":10}],
  "cohort":"cookie:release-user",
  "rollback":{"fallback":"stable:http","min_requests":100,"error_percent":5,"window_seconds":60,"max_p95_ms":500},
  "steps":[
    {"weights":{"stable:http":90,"candidate:http":10},"duration_seconds":60,"min_requests":100,"approval":true},
    {"weights":{"stable:http":50,"candidate:http":50},"duration_seconds":120,"min_requests":100,"approval":true},
    {"weights":{"stable:http":0,"candidate:http":100},"duration_seconds":120,"min_requests":100,"approval":false}
  ],
  "metric_gates":["checkout-error-ratio"]
}
```

Each step must assign a weight to every Service in `backends`. Individual weights can be zero, but the sum must be positive. Configure up to 16 steps of 0–86,400 seconds each. `min_requests` defaults to 20 and accepts 0–10,000. Zero disables the sample count requirement. Staged rollouts require rollback configuration. Ordinary traffic splitting uses round-robin selection. Cohort keys include `header:NAME`, `cookie:NAME`, `jwt:CLAIM` and `ip`, falling back to the client IP if a value is missing. The revision, cohort value and fixed backend order produce consistent choices across replicas at the same stage.

RGL can override normal traffic selection. A locked rollback takes precedence over RGL, preventing a plugin from forcing traffic back to the failed candidate. Mirroring is independent. A mirror failure cannot trigger primary traffic rollback.

Local automatic rollback retains up to the latest 10,000 candidate samples within the time window. Reaching the error percentage threshold (`error_percent` / `errorPercent`, or high-precision `error_basis_points` / `errorBasisPoints`, 1–10,000 bps = 0.01%–100%) triggers rollback. `max_p95_ms` uses nearest-rank p95 and triggers only when the value strictly exceeds the threshold. With 20 samples, exactly one slow request (5%) leaves p95 within bounds. Both window and latency comparisons use actual elapsed time. In a 60-second window a sample from 60.1 seconds ago has expired. A latency of exactly 100 ms meets a 100 ms threshold, while 100.001 ms exceeds it.

Error and over-threshold counts update incrementally. Capacity eviction, expiry and stage changes remove the associated counts. Replica reports and diagnostics discard expired samples even without new traffic and read the stage and its statistics together.

About every 5 seconds, the Lease leader checks stage duration, health samples, approval and external metrics. Health samples come from fresh Pod Lease reports, so the leader need not receive candidate traffic itself. Missing, unready, stale or stage-mismatched reports pause advancement. Once all conditions pass, the leader persists `rgnix.io/rollout-state` and replicas adopt the weights via watches. The last stage becomes `promoted` after observation completes. Stage, pause and approval state survive restarts. Each replica accumulates raw samples in memory again after restarting. Only non-fallback requests completed in the current stage count. External providers supply additional business metrics. Label or status changes refresh the Ingress resource version used for writes. After a conflict, the next reconciliation rechecks the latest watched object before retrying.

```http
POST /v1/rollouts
Authorization: Bearer TOKEN
Content-Type: application/json

{"owner":"payments/checkout","revision":"checkout-v3","operation":"approve","stage":0}
```

Supported operations are `pause`, `resume`, `approve` and `rollback`. Approval requires the current stage. A stale revision, UID or stage returns 409. Pausing keeps the current weights. Resuming restarts the stage observation clock. A rollback permanently locks the revision. Start a new revision to resume rollout. Both automatic and manual updates use resourceVersion and reread the resource on conflict to preserve concurrent changes.

## External metric gates { #外部指标门禁 }

Administrators define named providers via `--rollout-metrics-file` or Helm `rolloutMetrics.secret.name/key`. Applications can reference only provider names and cannot supply arbitrary URLs.

```json
{"gates":{"checkout-error-ratio":{
  "url":"https://prometheus.example.test/api/v1/query?query=checkout_error_ratio",
  "pointer":"/data/result/0/value/1",
  "max":0.01,
  "bearer_token":"ADMIN_MANAGED_CREDENTIAL"
}}}
```

A JSON pointer selects a number or numeric string in an HTTP(S) response. Both `min` and `max` are inclusive. Configure up to 128 providers and 8 gates per rollout. Background checks run roughly every 5 seconds with a configurable timeout (default 2s), response limit (default 64 KiB), optional private CA bundle (`ca_file`), and concurrency of 8. Checks follow neither redirects nor environment proxy settings. Missing, timed-out, unparseable or more than 60-second-old results block advancement. Passing metrics still require aggregate replica health, sufficient observation time and approval. By default a failed gate only blocks advancement. Setting `metric_rollback` in the traffic policy directs traffic back to the stable backend after repeated business metric failures, even if candidate responses remain HTTP 200.

```json
{
  "metric_gates": ["checkout-error-ratio"],
  "metric_rollback": {"consecutive_failures":3,"failure_seconds":15,"unavailable":"pause"}
}
```

Configure a rollback fallback first. Metric rollback works with staged or ordinary traffic splitting. Both the failure count (1–120) and duration (0–3,600 seconds) must be met. Only distinct, fresh observations count. A successful observation, stage change or control configuration change resets the sequence. With the default `unavailable: pause`, provider errors and timeouts only block advancement. Use `rollback` to count unavailable observations as failures. Unknown providers and expired results cannot establish consecutive failures. A single gate reaching both thresholds triggers rollback. It takes effect locally first. rgnix verifies the UID, full policy and resourceVersion before persisting `rgnix.io/rolled-back-revision`. Other replicas converge via watches, with possible short-lived differences. The rollback survives restarts until a new revision starts. Gateway mode uses the same rules. Specify the resource kind in an administrative command to distinguish resources with the same name.

## Preflight checks and Kubernetes admission

`rgnix diff -c candidate.conf --against current.conf` compiles both configurations. It reports added, removed or modified routes and backends, certificate changes and whether listener changes require a restart.

In standalone mode, `POST /v1/validate` accepts `{"config_path":"/etc/rgnix/candidate.conf","expected_version":12}` and compiles the candidate without publishing it. A global writer specifies the local path. A changed base version returns 409. Retry the preflight against the new baseline. `POST /v1/validate-ingress` accepts a complete Ingress JSON object, builds an isolated candidate using current Services, endpoints, Secrets, plugins, quotas and domain policies, and returns valid/errors/warnings/diff without modifying any resource.

See also [Gateway preflight and admission](gateway-api.md#gateway-preflight-and-admission) and [replica publication status and wait checks](publication.md).

The simulator's `outbound` shows the final Service or backend, URI, redacted forwarding headers, canary status, mirror eligibility and deterministic sample selection. `io_executed:false` confirms that no application upstream was called. Simulation cannot predict network success or remote responses. It leaves live round-robin cursors, rate-limit counters and canary samples unchanged.

`POST /v1/simulate` permits two concurrent requests per process, including body reads and execution. Exhaustion returns 429. The JSON body limit is 1 MiB. A slow upload cannot extend the 5-second total read deadline. Timeouts return 408 and release the slot. Excessive or unavailable bodies return 413, invalid JSON returns 400, and normal role and namespace checks apply.

Optional Helm admission settings follow.

```yaml
watchNamespaces: [payments, shop]
admission:
  enabled: true
  tlsSecret: rgnix-admission-tls
  caBundle: BASE64_ENCODED_CA_PEM
  failurePolicy: Fail
```

The TLS Secret's SAN must cover `RELEASE-admission.NAMESPACE.svc`. The chart installs a dedicated TLS listener on 9443, Service and ValidatingWebhookConfiguration. This port does not expose the admin API. CREATE/UPDATE and `kubectl apply --dry-run=server` reuse the same preflight checks.

The chart uses Kubernetes 1.30+ CEL matchConditions to select the configured IngressClass or bound Gateway/parentRefs before calling the webhook. It checks oldObject as well. Scoped watches also set namespaceSelector. Unrelated resources skip the webhook even during an outage, while selected resources retain the Fail policy. Keep defaultIngressClass consistent with the default flag of the chart-managed IngressClass. Only the controller ServiceAccount can update rollout status annotations. Applications use the audited rollout API. DELETE operations remain available.

Every 2 seconds, rgnix checks the admission TLS files and swaps them together after checking key matching and certificate validity. Invalid updates preserve the previous certificate and increment a dedicated error metric. Project the Secret as a directory without subPath. For CA rotation, put both old and new CAs in caBundle, then update the TLS Secret. Remove the previous CA after confirming all replicas serve the new certificate. Because Kubernetes Secret projection is asynchronous, verify handshakes after updating the Secret.

Alternatively set `admission.certManagerCertificate` to the name of an existing cert-manager Certificate in the same namespace. cainjector manages caBundle and tlsSecret must still reference that certificate's Secret. Administrators manage CA issuance and cert-manager installation. See the Prometheus examples for certificate expiry and rejected update alerts.

## Application TLS and HTTPS redirects

When loading application certificates, rgnix checks leaf validity, private key matching and declared server_name/TLS hostnames. Single-label wildcards are supported. Expired or mismatched certificates fail to load. Certificates that expire at runtime stop serving new handshakes. Ingress Secret updates reload live. An invalid replacement cannot reuse an old grant to override a revocation.

`/v1/config` reports validity dates, name matching and whether certificates expire within 14 days. Prometheus exposes `rgnix_certificate_expiry_timestamp_seconds{listener,host}` and `rgnix_certificate_valid{listener,host}` for up to 2,048 configured certificate entries, using configured hostnames. External components such as cert-manager still handle issuance and renewal.

`rgnix.io/ssl-redirect: "true"` returns 308, preserving the path and query. Set `rgnix.io/https-port` to override the default target port of 443. CIDR restrictions run before redirects, followed by client certificate and application authentication. An HTTPS scheme reported by a trusted proxy avoids redirect loops with external TLS termination. Configure the trusted proxy range accordingly.

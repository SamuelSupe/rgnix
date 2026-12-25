# Configuration publication across replicas

Applies to Kubernetes Ingress and Gateway modes. Standalone mode does not report replicas.

## Gateway `RoutePolicy.status` convergence (recommended in v2.0)

In Kubernetes Gateway mode, `rgnix gateway` automatically publishes per-policy convergence and digest state directly into `RoutePolicy.status` (`readyReplicas`, `observedScriptDigest`, `observedParamsDigest`, `rollbackActive`, `rollbackReason`, and the `rgnix.io/Converged` condition).

For both `RoutePolicy` and `SecurityPolicy`, `readyReplicas` counts ready replicas that have confirmed the current publication. By default only the local successful publication can be confirmed. To wait for multiple replicas, enable `--report-replicas` on each controller or set `reportReplicas: true` in Helm. Each Pod UID counts once, even on dual-stack networks. The controller checks Lease heartbeats within 20 seconds and matches desired and observed inputs, active configuration and controls. With reporting enabled and no matching report, the count is zero and convergence is `Unknown`.

`rgnix rgl wait` checks the current generation. Removing a script or its parameters clears the corresponding digest. This example waits for at least two replicas.

```sh
rgnix rgl wait --k8s-namespace prod --route-policy query-exp \
  --expected-sha256 "$EXPECTED_SHA256" --replicas 2 --timeout-seconds 60
```

Or invoke the equivalent `rgnix_wait_ready` tool via `rgnix mcp`. See [Agent-Native Traffic Gateway](agent-gateway.md) for the full workflow.

## Fleet Lease reporting & `/v1/fleet`

Set `reportReplicas: true` in Helm or pass `--report-replicas` directly to the controller. Staged rollouts use these reports and enable them automatically as needed. The chart always grants Pod get/list and Lease get/list/create/update in the controller namespace. It requires no Pod write access.

The controller discovers replicas using the selector of `--publish-service namespace/name`. `POD_NAME` must identify the current Pod. Each Pod writes a separate Lease with digests of the configuration, control configuration and observed inputs, plus publication time, readiness and rejection status. Each Lease belongs to a Pod UID and Kubernetes removes it with the Pod. Different Services, IngressClasses or Gateway bindings form separate reporting groups. Ensure the publish Service selects only the intended workload.

```sh
curl --fail -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9090/v1/fleet
```

Only global readers and writers can access `GET /v1/fleet`. Namespace-scoped identities cannot inspect configuration status on replicas shared with other tenants. The response includes `target`, `replicas`, `converged`, `observed_at` and observation age. Each replica includes its Pod, node, publication time, rejection count and a `rejection` reason of up to 512 characters. Check resource status, Events and instance logs for full diagnostics. `version` is a process-local sequence number. Compare SHA-256 digests across replicas.

| State | Meaning |
|---|---|
| converged | Ready, inputs processed, active snapshot and control configuration match the target, no rejections |
| drifted | Inputs, active configuration or control configuration differ from the queried instance |
| rejected | A configuration or dependency was rejected. The last valid plugin may still be serving traffic |
| reconciling | The latest inputs are still being processed |
| unready | The Pod or local data plane is not ready |
| stale | The Lease heartbeat is more than 20 seconds behind or 5 seconds ahead |
| missing | A discovered Pod has no valid report for its UID |

Health takes precedence when classifying replicas. For example, an unready Pod reports `unready` first. Replicas write and read reports about every 5 seconds, with an 8-second API budget per round. Observations older than 20 seconds cannot return `converged: true`. Each group checks up to 256 matching Pods (including terminating records returned by the API) and 1,024 remaining Leases. Reaching a limit or failing to retrieve every API page fails the check. Partial lists cannot establish convergence. API or RBAC failures block the release check without disrupting existing traffic.

## Gate a deployment script

After publishing, get the expected digest from `/v1/config.sha256` or `/v1/fleet.target.active_sha256` on an instance confirmed to be running the new configuration. Then wait for all discovered active replicas to agree.

```sh
rgnix wait --admin-url http://127.0.0.1:9090 \
  --token-file /run/secrets/rgnix-admin-token \
  --expected-sha256 EXPECTED_64_HEX_SHA256 \
  --replicas 2 --timeout-seconds 90
```

On success, the command prints status JSON and exits with code 0. Rejected configurations, digest mismatches, too few replicas, stale heartbeats and timeouts prevent success. Authentication and connection errors immediately return a nonzero exit code. Keep tokens out of command-line arguments. HTTPS verifies the server certificate and follows neither redirects nor environment proxy settings.

Verify that the target digest corresponds to the submitted change. Reading a digest from an arbitrary old replica cannot establish a successful rollout. `--replicas` specifies a minimum. All additional active Pods must agree. Terminating and terminated Pods are excluded while previously accepted requests drain under their original snapshots. Service discovery does not provide the Deployment's desired replica count. Set a minimum to prevent a single surviving instance from reporting success.

This check observes consistency and waits for publication. **Publication is not atomic across replicas.** Multiple versions can coexist during watch propagation. External dependency changes, projected control files and invalid configurations can delay or prevent convergence. Existing recovery behavior still applies to bad configurations, and endpoint and resource revocations remain effective.

## Alerts

The [metrics reference](metrics.md) covers `rgnix_fleet_replicas` with fixed state labels, convergence, observation time and failure counters. The [example alerts](../examples/prometheus-alerts.yaml) cover prolonged divergence and expired heartbeats. Scrape each Pod separately. Polling a single ClusterIP can mix counters from different processes.

# Upgrade to rgnix 2.0 { #upgrade-to-2-0 }

Use this guide to upgrade smoothly from **rgnix v1.x** (`v1.0.0`–`v1.1.0`) to **rgnix v2.0.0** — the **Agent-Native Traffic Gateway for Kubernetes**.

## 1. Compatibility summary

| Area | v1.x behavior | v2.0.0 behavior | Action required |
| :--- | :--- | :--- | :--- |
| **`RoutePolicy` CRD (`rgnix.io/v1beta1`)** | Rollouts, JWT/ext-auth, rate limits, caching, retries, Wasm scripts | Backward-compatible schema extension adding `spec.traffic.mirrorGuard`, `maxExperimentTtl`, `experimentsDisabled`, `spec.script.strictNullCheck`, `onError`, `capabilities`, and `status` convergence/rollback fields | Apply the updated CRD before using v2.0 experiment features |
| **Gateway full-traffic staining** | Manual headers or tracing only | Automatically stains every Gateway request from Kubernetes `Service` labels (`rgnix.io/variant`, `app.kubernetes.io/version`, `rgnix.io/git-sha`) and strips client-spoofed `x-rgnix-*` headers/trailers and `baggage: rgnix.*` | Verify downstream services do not rely on client-supplied `x-rgnix-*` headers |
| **Standalone & Ingress deployments** | Hyper data plane, optional Linux `io_uring`, HTTP/3, Envoy RLS | Fully preserved | No config changes required |
| **Legacy `rgnix.io/v1alpha1`** | Dual-served with deprecation warning | Dual-served with deprecation warning | Migrate any remaining `v1alpha1` `RoutePolicy` manifests to `rgnix.io/v1beta1` |

---

## 2. Zero-downtime rolling upgrade in Kubernetes Gateway mode

### Step 1. Back up existing `RoutePolicy` resources

```sh
kubectl get routepolicies.rgnix.io -A -o yaml > backup-routepolicies.yaml
kubectl get gateway,httproute,grpcroute,backendtlspolicy -A
```

### Step 2. Apply the updated `RoutePolicy` CRD

```sh
kubectl apply --server-side -f charts/rgnix/crds/rgnix.io_routepolicies.yaml
```

Gateway API **v1.6.1 Standard CRDs** remain the pinned baseline (no change required if already installed).

### Step 3. Upgrade the Helm release to `2.0.0`

```sh
helm upgrade edge oci://ghcr.io/samuelsupe/rgnix/charts/rgnix \
  --version 2.0.0 -n edge \
  --reuse-values \
  --set image.tag=2.0.0

kubectl -n edge rollout status deployment/edge
```

### Step 4. Opt in to Agent-Native Traffic Experiments (optional)

1. Label your baseline and candidate Kubernetes `Service`s with `rgnix.io/variant`, `app.kubernetes.io/version`, and `rgnix.io/git-sha`.
2. Add candidate backends at `weight: 0` in your `HTTPRoute`.
3. Configure `RoutePolicy` with `capabilities.allowProxy: false`, `traffic.mirrorGuard`, `maxExperimentTtl`, and split ConfigMaps (`spec.script.configRef` for declarative `params.json`; optional `spec.script.configMapRef` for `route.rgl`).
4. Grant your Coding Agent write access **only** to the authorized split ConfigMap(s) and install the [`rgnix-traffic-experiment` AI Agent plugin](../.agents/plugins/rgnix-traffic-experiment/README.md).

See the complete runnable manifest in [`examples/agent-experiment-gateway.yaml`](../examples/agent-experiment-gateway.yaml) and the [Agent-Native Gateway guide](agent-gateway.md).

---

## 3. Post-upgrade checklist

- [ ] **Replica health & convergence:** Confirm `rgnix_config_degraded == 0` and verify `RoutePolicy.status` reports `Accepted=True`, `readyReplicas`, and `observedParamsDigest` / `observedScriptDigest`.
- [ ] **Single-channel K8s CLI/MCP check:** Run `rgnix rgl inspect --k8s-namespace <ns> --route <name>` to confirm backend aliases, Service labels, and capability guardrails.
- [ ] Confirm `rgnix_mirror_requests_total` and `rgnix_traffic_rollbacks_total` scrape successfully. If you opt into [detailed experiment metrics](metrics.md#experiment-metrics), verify primary and shadow outcomes by variant and check `rgnix_experiment_metrics_overflow_total` for omissions. Pair IDs and commit hashes stay out of metric labels.
- [ ] **Emergency kill switch drill:** Verify setting `"enabled": false` in `params.json` (or Gateway annotation `rgnix.io/experiments-disabled: "true"`) halts shadowing immediately while keeping primary traffic at 100%.

## 4. Rollback plan

1. Roll back the controller Deployment with `helm rollback edge <revision>` (or revert `image.tag` to `1.1.0`).
2. **Never run `kubectl delete crd routepolicies.rgnix.io`** — deleting the CRD removes all `RoutePolicy` resources across the cluster. Keep the backward-compatible `v1beta1` CRD installed.

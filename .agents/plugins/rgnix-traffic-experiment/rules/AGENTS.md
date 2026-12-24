# rgnix Traffic Experiment Guardrails

When operating production traffic experiments on Kubernetes Gateways managed by `rgnix`:

- Activate the `rgnix-traffic-experiment` skill before modifying any experiment ConfigMap, `params.json`, or `route.rgl`.
- Never modify `HTTPRoute`, `GRPCRoute`, `RoutePolicy`, `Gateway`, `Secret`, or `Service` resources directly; only patch the RBAC-authorized split ConfigMaps (`params.json` / `route.rgl`).
- Prefer scriptless declarative `params.json` rules over authoring `route.rgl` unless custom branching or complex logic is strictly required.
- Never apply experiment config changes without passing `rgnix_verify_rgl` (`ok: true`, `traps: 0`, `capability_violations: 0`) first.
- Always set explicit RFC3339 `expires_at` (within `maxExperimentTtl`) and `warmup_until` when `enabled: true`, and set `"enabled": false` immediately upon completion or anomaly.
- Never shift real user traffic via `route.proxy(...)` when `allowProxy: false`; progressive canary rollout belongs exclusively to the independent Release Controller.

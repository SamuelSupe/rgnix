---
name: rgnix-waf-defense
description: >-
  End-to-end SecOps SOP for rgnix built-in Fast-Path WAF, active honeypot/decoy deception,
  dual-scope TTL taint tracking, canary virtual patching, false-positive self-healing, and
  emergency untaint/unban via rgnix MCP & CLI.
---

# rgnix WAF & Active Honeypot SecOps SOP

You are operating the built-in L1 Fast-Path WAF + Active Honeypot subsystem of `rgnix` (`SecurityPolicy` CRD `rgnix.io/v1beta1` or standalone JSON/YAML policy).

---

## 1. Mandatory 6-Step SecOps Workflow

### Step 1: Inspect Live State & Recent Forensic Hits
Before proposing any change, gather ground truth:
1. Call `rgnix_defense_inspect` (`k8s_namespace` + `policy` or `file_path`) to inspect the current `mode`, `locked` flag, `taint_scope`, `sha256` digest, and effective merged Gateway+Route policy.
2. When investigating an active incident or suspected false positive, call:
   - `rgnix_defense_events` (`admin_url`, optional `route`, `action`, `ip`) to inspect recent redacted hits from the live in-memory forensic ring buffer.
   - `rgnix_defense_taint_list` (`admin_url`) to inspect top tainted/trapped/banned sources and multi-replica gossip peer count.

### Step 2: Author Minimal, Time-Bounded Rules or Exclusions
- **0-Day Virtual Patching (Canary First)**:
  - Add a `CustomRuleSpec` with `mode: "observe"`, `samplePercent: 25..100`, linear-time regex (no lookaround/backreferences), targeted fields (`path`, `query`, `header:<name>`, `arg:<name>`, `json:<ptr>`, `form:<name>`, `cookie:<name>`, `multipart:<name>`), and an explicit RFC3339 `expiresAt` (e.g. +7d..+30d).
  - Never disable existing OWASP rulesets or lower `paranoiaLevel` when adding a hot-patch.
- **False-Positive Self-Healing**:
  - Use the minimal `suggested_exclusions` returned by `rgnix_defense_verify` (`pathPrefix` + `target` + `ruleIds` + short `expiresAt`).
  - Never add broad `bypassCidrs` or disable `mode: enforce` to silence a single field FP.
- **Terrain-First Scaffolding, Active Deception & NAT Safety**:
  - Start from real routes (`HTTPRoute`/`GRPCRoute` or OpenAPI 3.x/Swagger 2.0) via `rgnix_defense_scaffold` to generate collision-free `SecurityPolicy` baselines, then audit AI-loop coverage (`read`/`reason`/`remember`/`act`/`report`/`stealth`) and stealth tell-words via `rgnix_defense_audit_coverage`.
  - Prefer built-in `deception.decoyPacks` (`cloud-creds`, `k8s-secrets`, `git-devops`, `cms-admin`, `api-swagger`, `ai-mcp`, `graphql-introspect`) with HMAC-signed `canaryCookie` tripwires and watermarked body credentials.
  - For authorized AI agents and security scanners, configure `kya.keys[].secretRef` (or `secretEnv`) and `scannerAllowlist.tokenSecretRefs` (or `tokenEnv`) instead of plaintext secrets; cross-namespace `Secret` references require a `ReferenceGrant`.
  - For carrier/corporate NAT egress ranges, configure `taint.noXdpBanCidrs` and/or composite `taint.keyMode` (`ip_ua`, `ip_header`, `cookie`) so attackers still divert to honeypot/tarpit without host-wide XDP collateral bans.

### Step 3: Pass the Verification Gate (Mandatory Before Any Write)
Call `rgnix_defense_verify` with:
- Single or multi-document YAML (`policy_yaml` / `file_path` — Gateway baseline + Route overrides + `ReferenceGrant` are cross-validated together automatically),
- Benign regression `corpus` AND `attacks` samples,
- `verify_cutoff: true` when enabling or changing deception/shadow-write rules (proves `observe` passes origin untouched, `enforce` cuts off trapped writes, cross-IP watermark replay is caught, and shared-NAT benign users suffer zero collateral).

**Hard gate — DO NOT apply unless ALL hold:**
- `ok == true` and `diagnostics` is empty
- `false_positives == 0` (if `> 0`, inspect `suggested_exclusions` and refine before re-verifying)
- `attacks_detected == attacks_checked`

### Step 4: Dry-Run, Apply with Optimistic CAS & Audit Reason
- Always pass `expected_sha256` from Step 1 and a concise, factual `reason` (e.g. `"cve-2026-1234-canary-rule"`).
- Run `dry_run: true` first to inspect `diff.is_downgrade` and `diff.downgrade_reasons`.
- Prefer atomic typed `rgnix_defense_patch` operations (`upsert_rule`, `add_exclusion`, `set_ruleset_mode`, `set_decoy_packs`) over full-document overwrites.

### Step 5: Wait for Multi-Replica Convergence
Call `rgnix_defense_wait` (`k8s_namespace`, `policy`, `expected_sha256`, `replicas`) and confirm `converged: true` before monitoring production behavior or promoting canary rules from `observe` to `enforce`.

### Step 6: Threat-Intel Export & Emergency Recovery (Untaint / Rollback)
- **Threat-Intelligence Export**: Call `rgnix_defense_export_intel` (`admin_url`, `format: json|txt|stix|cloudflare|aws-waf|crowdsec|xdp-cidr`, optional `min_level`/`min_score`) to export confirmed attackers for external WAFs/SIEMs.
- **Single False-Positive Customer IP or NAT Actor**: Call `rgnix_defense_taint_clear` (`admin_url`, `ip` and/or `disc`, `reason`) — immediately clears Gateway+Route taint entries, broadcasts UDP gossip clear to sibling replicas, and issues an asynchronous XDP `DELETE /v1/bans/<cidr>` unban when clearing a full IP. Use `disc` (from `rgnix_defense_taint_list`) under composite/cookie `keyMode` to untaint one actor behind a shared NAT without touching other NAT peers.
- **Bad Policy Rollout**: Call `rgnix_defense_rollback` (`to_sha256` or `emergency_observe: true` with `reason`) to restore the previous verified revision immediately.

---

## 2. Deterministic Self-Healing Table

| Error / Signal | Root Cause | Required Action |
| :--- | :--- | :--- |
| `DEFENSE_WRITE_DISABLED` | MCP server is in safe read-only mode | Present verified YAML/patch plan to human operator or run with `--enable-defense-write` |
| `DEFENSE_DOWNGRADE_FORBIDDEN` | Candidate lowers mode, rulesets, thresholds, `samplePercent`, `expiresAt`, or adds exclusions/`bypassCidrs` | Keep security posture monotonic, or request explicit human approval before setting `allow_downgrade: true` |
| `PolicyLocked` | Route `SecurityPolicy` attempts to weaken a `locked: true` Gateway baseline | Align Route policy with Gateway floor; never weaken locked Gateway rules |
| `RefNotPermitted` | Cross-namespace `honeypotBackendRef`, `mirrorBackendRef`, `kya.keys[].secretRef`, or `scannerAllowlist.tokenSecretRefs` lacks a `ReferenceGrant` | Ask platform admin to add a `ReferenceGrant` authorizing `rgnix.io/SecurityPolicy` |
| `DEFENSE_CONFLICT_RETRY` | Concurrent update changed policy SHA-256 | Re-run `rgnix_defense_inspect`, re-verify against fresh baseline, and retry |
| `RgnixDefenseXdpBanStorm` alert | Shared NAT egress IP triggered host-wide XDP ban | Immediately run `rgnix defense taint clear --ip <ip>`, then add NAT range to `taint.noXdpBanCidrs` |

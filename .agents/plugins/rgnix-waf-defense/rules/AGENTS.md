# rgnix WAF & Active Honeypot Defense Guardrails

When operating built-in Fast-Path WAF and active honeypot `SecurityPolicy` (`rgnix.io/v1beta1`) resources managed by `rgnix`:

- Activate the `rgnix-waf-defense` skill before modifying any `SecurityPolicy`, standalone defense policy file, or live taint entry.
- Always run `rgnix_defense_verify` (`ok == true`, `false_positives == 0`, `attacks_detected == attacks_checked`) before applying any change.
- Deploy new 0-day custom virtual-patch rules with `mode: "observe"`, bounded `samplePercent`, and an explicit RFC3339 `expiresAt` first; promote to `enforce` only after verifying zero false positives via `rgnix_defense_events`.
- Never weaken a `locked: true` Gateway baseline or bypass `DEFENSE_DOWNGRADE_FORBIDDEN` without explicit human SecOps approval and a recorded `reason`.
- For false-positive mitigation, apply the minimal `suggested_exclusions` (`pathPrefix` + `target` + `ruleIds` + short `expiresAt`) rather than disabling entire rulesets or switching the policy to `off`.
- Protect shared NAT / corporate egress ranges with `taint.noXdpBanCidrs` or composite `taint.keyMode` (`ip_ua` / `ip_header` / `cookie`) rather than blanket `bypassCidrs`.

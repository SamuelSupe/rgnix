# rgnix WAF & Active Honeypot Defense Plugin

SecOps agent bundle for operating `rgnix` built-in L1 Fast-Path WAF, active honeypot/decoy deception, dual-scope TTL taint tables, and L7-to-XDP dynamic bans.

- **Default MCP posture**: Read-only (`rgnix_defense_inspect`, `rgnix_defense_verify`, `rgnix_defense_wait`, `rgnix_defense_taint_list`, `rgnix_defense_events`, `rgnix_defense_scaffold`, `rgnix_defense_audit_coverage`, `rgnix_defense_export_intel`).
- **Opt-in SecOps write posture**: Launch `rgnix mcp --enable-defense-write` (optionally `--allowed-namespace <ns>` / `--allowed-defense-file <path>`) to enable guarded `rgnix_defense_apply`, `rgnix_defense_patch`, `rgnix_defense_rollback`, and `rgnix_defense_taint_clear`.

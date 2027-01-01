# rgnix Traffic Experiment Plugin

A self-contained AI Coding Agent plugin that bundles:

- **MCP Server (`rgnix mcp`)**: Exposes the 3 side-effect-free traffic experimentation tools (`rgnix_inspect_route`, `rgnix_verify_rgl`, `rgnix_wait_ready`) alongside built-in read-only WAF/defense inspection tools over single-channel Kubernetes API or offline manifests.
- **SOP Skill (`rgnix-traffic-experiment`)** guides the six-step traffic experimentation workflow. It covers declarative `params.json` rules, RBAC and capability limits, paired comparisons in your observability platform, and recovery from common errors.
- **Always-On Guardrail Rules (`rules/AGENTS.md`)**: Hard safety boundaries preventing accidental mutations of `HTTPRoute`/`RoutePolicy` or unverified ConfigMap edits.

## Prerequisites

1. `rgnix` binary (`v2.0.0+`) available on `PATH`.
2. Least-privilege Kubernetes `kubeconfig` (read-only on `HTTPRoute`, `RoutePolicy`, `Service`; write only to the route's authorized experiment `ConfigMap`s).

## Installation by Agent Platform

### Antigravity
- **Workspace auto-discovery**: Already located at `.agents/plugins/rgnix-traffic-experiment/` in this repository — automatically discovered when opening the `rgnix` workspace.
- **Global install**: Copy this directory to `~/.gemini/config/plugins/rgnix-traffic-experiment/` (or run `./scripts/package-plugin.sh` to build a portable archive).

### Claude Code
```bash
claude plugin add ./.agents/plugins/rgnix-traffic-experiment
```

### Cursor / Codex CLI
- Point MCP configuration at `.agents/plugins/rgnix-traffic-experiment/.mcp.json` (`command: "rgnix"`, `args: ["mcp"]`).
- Copy `skills/rgnix-traffic-experiment/SKILL.md` into your project or global skills directory (e.g., `.cursor/skills/` or `~/.codex/skills/`).

## Packaging a Release Bundle

```bash
./scripts/package-plugin.sh
# Produces dist/rgnix-traffic-experiment-plugin.tar.gz + .sha256
```

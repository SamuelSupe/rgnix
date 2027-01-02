#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/dist"
PLUGINS=("rgnix-traffic-experiment" "rgnix-waf-defense")

mkdir -p "${OUT_DIR}"

for PLUGIN_NAME in "${PLUGINS[@]}"; do
  PLUGIN_DIR="${ROOT_DIR}/.agents/plugins/${PLUGIN_NAME}"
  ARCHIVE="${OUT_DIR}/${PLUGIN_NAME}-plugin.tar.gz"

  echo "Validating plugin bundle at ${PLUGIN_DIR}..."
  python3 - "${PLUGIN_DIR}" "${PLUGIN_NAME}" "${ROOT_DIR}/Cargo.toml" <<'PY'
import json, pathlib, sys, tomllib

plugin_dir = pathlib.Path(sys.argv[1])
plugin_name = sys.argv[2]
cargo_version = tomllib.loads(pathlib.Path(sys.argv[3]).read_text())["package"]["version"]
required = [
    "plugin.json",
    "mcp_config.json",
    ".claude-plugin/plugin.json",
    ".mcp.json",
    "README.md",
    "assets/logo.svg",
    "rules/AGENTS.md",
    f"skills/{plugin_name}/SKILL.md",
]
for rel in required:
    p = plugin_dir / rel
    assert p.is_file(), f"missing required plugin file: {rel}"

# Strict Antigravity plugin.json schema validation (no unknown top-level keys).
allowed_keys = {
    "name", "displayName", "version", "description", "logo",
    "suggestedPrompts", "author", "homepage", "repository", "disabled",
}
manifest = json.loads((plugin_dir / "plugin.json").read_text())
unknown = set(manifest.keys()) - allowed_keys
assert not unknown, f"unknown top-level keys in plugin.json: {unknown}"
assert manifest["name"] == plugin_name
assert manifest["version"] == cargo_version, (
    f"plugin.json version {manifest['version']!r} != Cargo.toml {cargo_version!r}"
)
assert len(manifest.get("suggestedPrompts", [])) == 3
assert (plugin_dir / manifest["logo"]).is_file(), "logo path does not exist"

# Validate both MCP config files use `rgnix mcp`.
for mcp_file in ("mcp_config.json", ".mcp.json"):
    mcp = json.loads((plugin_dir / mcp_file).read_text())
    servers = mcp.get("mcpServers", {})
    assert "rgnix" in servers, f"{mcp_file} missing rgnix server key"
    srv = servers["rgnix"]
    assert srv["command"] == "rgnix" and srv["args"] == ["mcp"], f"unexpected command in {mcp_file}"

# Validate Claude Code plugin manifest.
cc = json.loads((plugin_dir / ".claude-plugin/plugin.json").read_text())
assert cc["name"] == plugin_name
assert cc["version"] == cargo_version, (
    f".claude-plugin/plugin.json version {cc['version']!r} != Cargo.toml {cargo_version!r}"
)

# Validate SKILL.md YAML frontmatter.
skill_text = (plugin_dir / f"skills/{plugin_name}/SKILL.md").read_text()
assert skill_text.startswith("---\n"), "SKILL.md must start with YAML frontmatter"
parts = skill_text.split("---\n", 2)
assert len(parts) == 3, "SKILL.md frontmatter not properly terminated"
assert f"name: {plugin_name}" in parts[1], "SKILL.md name mismatch"
assert "description:" in parts[1], "SKILL.md missing description"

# Validate rules/AGENTS.md has no frontmatter (Antigravity plugin rule contract).
rules_text = (plugin_dir / "rules/AGENTS.md").read_text()
assert not rules_text.startswith("---\n"), "rules/AGENTS.md must be plain markdown without frontmatter"

print(f"Plugin bundle {plugin_name} manifest, MCP configs, rules, and SKILL.md validated OK.")
PY

  ARCHIVE_NAME="${PLUGIN_NAME}-plugin.tar.gz"
  tar -czf "${ARCHIVE}" -C "${ROOT_DIR}/.agents/plugins" "${PLUGIN_NAME}"
  (cd "${OUT_DIR}" && sha256sum "${ARCHIVE_NAME}" > "${ARCHIVE_NAME}.sha256")
  echo "Packaged: ${ARCHIVE}"
  cat "${ARCHIVE}.sha256"
done

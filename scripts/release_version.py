#!/usr/bin/env python3
"""Keep release tags, package metadata, plugins, and chart images on the same version."""
import json
import os
import pathlib
import re
import sys
import tomllib

root = pathlib.Path(__file__).resolve().parents[1]
version = tomllib.loads((root / "Cargo.toml").read_text())["package"]["version"]
if not re.fullmatch(r"\d+\.\d+\.\d+(?:-[a-zA-Z0-9.-]+)?", version):
    raise SystemExit("invalid release version")
chart = (root / "charts/rgnix/Chart.yaml").read_text()
for key in ("version", "appVersion"):
    if not re.search(rf'^{key}: ["\']?{re.escape(version)}["\']?$', chart, re.M):
        raise SystemExit(f"Chart {key} must equal Cargo version {version}")
values = (root / "charts/rgnix/values.yaml").read_text()
if not re.search(rf'^  tag: ["\']?{re.escape(version)}["\']?$', values, re.M):
    raise SystemExit(f"Chart image tag must equal Cargo version {version}")
plugins_root = root / ".agents/plugins"
if plugins_root.is_dir():
    for plugin_dir in sorted(p for p in plugins_root.iterdir() if p.is_dir()):
        for rel in ("plugin.json", ".claude-plugin/plugin.json"):
            manifest_path = plugin_dir / rel
            if manifest_path.is_file():
                manifest_ver = json.loads(manifest_path.read_text()).get("version")
                if manifest_ver != version:
                    raise SystemExit(
                        f"{manifest_path.relative_to(root)} version {manifest_ver!r} must equal Cargo version {version!r}"
                    )
if os.environ.get("RELEASE_REF_TYPE") == "tag" and os.environ.get("RELEASE_REF") != "v" + version:
    raise SystemExit("release tag must match Cargo and Chart versions")
if sys.argv[1:2] == ["--prepare-chart"]:
    image, requested_version = sys.argv[2:]
    if requested_version != version or not re.fullmatch(
        r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::\d+)?/[a-z0-9_./-]+", image
    ):
        raise SystemExit("invalid chart image or version")
    path = root / "charts/rgnix/values.yaml"
    values = path.read_text()
    values, count = re.subn(r'(?m)^  repository: .+$', "  repository: " + image, values, count=1)
    if count != 1:
        raise SystemExit("chart image repository is missing")
    values = re.sub(r'(?m)^  tag: .+$', f'  tag: "{version}"', values, count=1)
    path.write_text(values)
elif sys.argv[1:2] == ["--notes"]:
    print((root / "docs/releases" / f"v{version}.md").read_text())
else:
    print(version)

#!/usr/bin/env python3
"""Run the upstream Gateway API v1.6.1 Conformance Suite against rgnix.

Installs pinned Gateway API v1.6.1 CRDs (verified by SHA-256) and
invokes the Go conformance runner in tests/gateway-conformance/, emitting a
standard Gateway API ConformanceReport YAML artifact.
"""
import argparse
import hashlib
import os
import pathlib
import subprocess
import tempfile
import urllib.request

GATEWAY_API_VERSION = "v1.6.1"
INSTALL_SHA256 = {
    "standard": "24d931f22abd8e40c973264319ead7cfa09d0fb7716b7ab1ee2ff174cb063a73",
    "experimental": "d7fa77650e4ef28fca0411536fcb5e237deb4d50301cfded3be49d9a1b7bbd02",
}


def run(cmd, *, cwd=None, env=None):
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, cwd=cwd, env=env, check=True)


def install_pinned_crds(context: str, channel: str):
    filename = f"{channel}-install.yaml"
    url = (
        f"https://github.com/kubernetes-sigs/gateway-api/releases/download/"
        f"{GATEWAY_API_VERSION}/{filename}"
    )
    expected = INSTALL_SHA256[channel]
    with tempfile.TemporaryDirectory() as tmp:
        manifest = pathlib.Path(tmp) / filename
        urllib.request.urlretrieve(url, manifest)
        digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
        if digest != expected:
            raise RuntimeError(
                f"Gateway API {GATEWAY_API_VERSION} {channel} SHA-256 mismatch: "
                f"expected {expected}, got {digest}"
            )
        kubectl = ["kubectl"]
        if context:
            kubectl += ["--context", context]
        run([*kubectl, "apply", "--server-side", "-f", str(manifest)])
        run([
            *kubectl, "wait", "--for=condition=Established", "--timeout=60s",
            *[
                f"crd/{kind}.gateway.networking.k8s.io"
                for kind in (
                    "gatewayclasses", "gateways", "httproutes", "grpcroutes",
                    "referencegrants", "backendtlspolicies",
                )
            ],
        ])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--context", default="", help="kubectl context (default: current context)")
    parser.add_argument("--gateway-class", default="rgnix", help="GatewayClass name")
    parser.add_argument(
        "--profiles",
        default="GATEWAY-HTTP,GATEWAY-GRPC",
        help="Comma-separated conformance profiles",
    )
    parser.add_argument(
        "--report-output",
        default=".local/gateway-conformance-report.yaml",
        help="Path to write the Gateway API YAML ConformanceReport",
    )
    parser.add_argument("--run-test", default="", help="Optional single conformance test name")
    parser.add_argument("--skip-tests", default="", help="Comma-separated test names to skip")
    parser.add_argument("--version", default="", help="Implementation version string for report")
    parser.add_argument(
        "--channel",
        choices=INSTALL_SHA256,
        default="standard",
        help="Gateway API CRD channel to install; use experimental for HTTPRoute retry",
    )
    parser.add_argument(
        "--skip-install-crds",
        action="store_true",
        help="Assume Gateway API v1.6.1 CRDs are already installed",
    )
    parser.add_argument(
        "--offline-check",
        action="store_true",
        help="Only run the offline profile & feature inventory unit test (no cluster required)",
    )
    args = parser.parse_args()

    repo_root = pathlib.Path(__file__).resolve().parents[1]
    suite_dir = repo_root / "tests" / "gateway-conformance"
    env = os.environ.copy()
    env.setdefault("GOTOOLCHAIN", "auto")
    if args.version:
        env["RGNIX_VERSION"] = args.version

    if args.offline_check:
        run(["go", "test", "-v", "-run", "TestRgnixConformanceProfileInventory", "."], cwd=suite_dir, env=env)
        return

    if not args.skip_install_crds:
        install_pinned_crds(args.context, args.channel)

    report_path = pathlib.Path(args.report_output)
    if not report_path.is_absolute():
        report_path = repo_root / report_path
    report_path.parent.mkdir(parents=True, exist_ok=True)

    env["RGNIX_GATEWAY_CONFORMANCE"] = "1"
    go_cmd = [
        "go",
        "test",
        "-v",
        # Deliberately unready Gateways must not block readiness checks in other tests.
        "-parallel=1",
        "-timeout",
        "30m",
        "-run",
        "TestGatewayAPIConformance",
        ".",
        f"-gateway-class={args.gateway_class}",
        f"-conformance-profiles={args.profiles}",
        f"-report-output={report_path}",
    ]
    if args.run_test:
        go_cmd.append(f"-run-test={args.run_test}")
    if args.skip_tests:
        go_cmd.append(f"-skip-tests={args.skip_tests}")
    if args.context:
        # Keep Go and kubectl on the same cluster without changing the caller's current context.
        with tempfile.NamedTemporaryFile(prefix="rgnix-conformance-kubeconfig-") as kubeconfig:
            subprocess.run(
                ["kubectl", "--context", args.context, "config", "view", "--raw", "--minify", "--flatten"],
                stdout=kubeconfig,
                check=True,
            )
            run([*go_cmd, f"-kubeconfig={kubeconfig.name}"], cwd=suite_dir, env=env)
    else:
        run(go_cmd, cwd=suite_dir, env=env)
    print(f"Conformance report written to {report_path}")


if __name__ == "__main__":
    main()

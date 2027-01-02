#!/usr/bin/env python3
"""Matched comparative benchmark: rgnix (plain / 8-ruleset WAF / full Active Deception)
vs NGINX and optional Envoy on Linux with wrk and pinned CPU sets."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from benchmark import affinity
from benchmark_compare import (
    REPORT_LUA,
    command_output,
    nginx_prelude,
    start,
    stop,
    tree_stats,
)
from integration import free_port, request, wait_for

SERVER_CPUS = "10,11"
ORIGIN_CPUS = "6,7,8,9"
CLIENT_CPUS = "0,1,2,3"
CLIENT_THREADS = 4

WAF_ONLY_POLICY = {
    "mode": "enforce",
    "taint": {"enabled": True, "scope": "gateway", "keyMode": "ip_ua", "ttl": "30m"},
    "waf": {
        "paranoiaLevel": 1,
        "rulesets": [
            "sqli",
            "xss",
            "path-traversal",
            "rce",
            "ssrf",
            "java-rce",
            "xxe-ssti",
            "scanner",
        ],
    },
}

WAF_AND_DECEPTION_POLICY = {
    "mode": "enforce",
    "taint": {
        "enabled": True,
        "scope": "gateway",
        "keyMode": "ip_ua",
        "ttl": "30m",
        "multiClassTrapThreshold": 2,
        "responseFeedback": {
            "enabled": True,
            "windowSecs": 60,
            "notFoundThreshold": 20,
            "authFailThreshold": 10,
            "validationErrorThreshold": 15,
            "taintPoints": 10,
        },
    },
    "waf": {
        "paranoiaLevel": 1,
        "rulesets": [
            "sqli",
            "xss",
            "path-traversal",
            "rce",
            "ssrf",
            "java-rce",
            "xxe-ssti",
            "scanner",
        ],
    },
    "deception": {
        "persona": {
            "domain": "acme.internal",
            "cloudProvider": "aws",
        },
        "decoyPacks": [
            "cloud-creds",
            "k8s-secrets",
            "git-devops",
            "cms-admin",
            "api-swagger",
            "ai-mcp",
            "graphql-introspect",
        ],
        "watermarkCredentials": True,
        "labyrinth": {
            "enabled": True,
            "paths": ["/api/v1/internal/audit"],
            "pageSize": 5,
            "maxPages": 10,
        },
        "shadowWrites": [
            {
                "name": "shadow-items",
                "matchPaths": ["/api/v1/shadow/*"],
                "methods": ["POST", "PUT", "DELETE"],
                "persistFields": ["name", "status"],
                "allowGetReadback": True,
            }
        ],
        "responseBreadcrumbs": [
            {
                "name": "docs-breadcrumb",
                "matchPaths": ["/api/v1/docs"],
                "targetPath": "/api/v1/internal/audit?page=1",
                "rel": "service-desc",
                "statusCodes": [200],
            }
        ],
    },
}


def envoy_config(listen_port: int, origin_port: int) -> str:
    return f"""static_resources:
  listeners:
  - name: http_listener
    address:
      socket_address:
        address: 127.0.0.1
        port_value: {listen_port}
    filter_chains:
    - filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: ingress_http
          use_remote_address: false
          http_protocol_options: {{}}
          route_config:
            name: local_route
            virtual_hosts:
            - name: backend
              domains: ["*"]
              routes:
              - match: {{ path: "/return" }}
                direct_response:
                  status: 200
                  body: {{ inline_string: "ok" }}
              - match: {{ prefix: "/" }}
                route:
                  cluster: origin_cluster
                  timeout: 5s
          http_filters:
          - name: envoy.filters.http.router
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
  clusters:
  - name: origin_cluster
    type: STATIC
    connect_timeout: 5s
    lb_policy: ROUND_ROBIN
    circuit_breakers:
      thresholds:
      - max_connections: 1024
        max_pending_requests: 1024
        max_requests: 1024
    load_assignment:
      cluster_name: origin_cluster
      endpoints:
      - lb_endpoints:
        - endpoint:
            address:
              socket_address:
                address: 127.0.0.1
                port_value: {origin_port}
"""


def run_wrk(url: str, lua_path: Path, seconds: int, concurrency: int) -> dict:
    cmd = [
        *affinity(CLIENT_CPUS),
        "wrk",
        f"-t{CLIENT_THREADS}",
        f"-c{concurrency}",
        f"-d{seconds}s",
        "-H",
        "Host: localhost",
        "-s",
        str(lua_path),
        url,
    ]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=True)
    for line in proc.stdout.splitlines():
        if line.startswith("BENCH_RESULT "):
            res = json.loads(line.split(" ", 1)[1])
            res["rps"] = res["requests"] / max(res["seconds"], 1e-6)
            res["errors"] = (
                res["connect_errors"]
                + res["read_errors"]
                + res["write_errors"]
                + res["status_errors"]
                + res["timeout_errors"]
            )
            return res
    raise RuntimeError(f"wrk output missing BENCH_RESULT:\n{proc.stdout}")


def wait_http(port: int, path: str, timeout: float = 15.0):
    deadline = time.monotonic() + timeout
    last_err = None
    while time.monotonic() < deadline:
        try:
            st, _, _ = request(port, path, headers={"Host": "localhost"})
            if st == 200:
                return
            last_err = f"status={st}"
        except Exception as exc:
            last_err = str(exc)
        time.sleep(0.05)
    raise RuntimeError(f"127.0.0.1:{port}{path} not ready within {timeout}s ({last_err})")


def safe_tree_stats(pid: int | None) -> dict | None:
    if pid is None:
        return None
    try:
        return tree_stats(pid)
    except Exception:
        return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rgnix", type=Path, required=True)
    parser.add_argument("--nginx", type=Path, default=Path("/usr/sbin/nginx"))
    parser.add_argument("--envoy-image", default="", help="Optional Docker image (e.g. envoyproxy/envoy:v1.33-latest)")
    parser.add_argument("--seconds", type=int, default=5)
    parser.add_argument("--warmup", type=int, default=2)
    parser.add_argument("--rounds", type=int, default=2)
    parser.add_argument("--concurrency", type=int, default=64)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    rgnix = args.rgnix.resolve()
    nginx = args.nginx.resolve()
    use_envoy = bool(args.envoy_image)

    with tempfile.TemporaryDirectory(prefix="rgnix-def-bench-", dir="/dev/shm" if Path("/dev/shm").is_dir() else None) as td:
        work = Path(td)
        os.chmod(work, 0o755)
        data = work / "data"
        data.mkdir(mode=0o755)
        os.chmod(data, 0o755)
        (data / "proxy1").write_bytes(b"x" * 1024)
        (data / "proxy16").write_bytes(b"x" * 16384)

        lua_get = work / "get.lua"
        lua_get.write_text(REPORT_LUA)
        lua_mcp = work / "mcp.lua"
        lua_mcp.write_text(
            'wrk.method = "POST"\n'
            'wrk.headers["Host"] = "localhost"\n'
            'wrk.headers["Content-Type"] = "application/json"\n'
            'wrk.body = \'{"jsonrpc":"2.0","id":1,"method":"tools/list"}\'\n'
            + REPORT_LUA
        )

        waf_json = work / "waf.json"
        waf_json.write_text(json.dumps(WAF_ONLY_POLICY, indent=2))
        dec_json = work / "waf-deception.json"
        dec_json.write_text(json.dumps(WAF_AND_DECEPTION_POLICY, indent=2))
        synth_pol = json.loads(json.dumps(WAF_AND_DECEPTION_POLICY))
        synth_pol["taint"]["banScore"] = 0
        synth_pol["taint"]["trapScore"] = 100000
        synth_json = work / "waf-deception-synth.json"
        synth_json.write_text(json.dumps(synth_pol, indent=2))

        origin_port = free_port()
        origin_dir = work / "origin"
        origin_dir.mkdir()
        os.chmod(origin_dir, 0o777)
        origin_conf = origin_dir / "nginx.conf"
        origin_conf.write_text(
            nginx_prelude(origin_dir, 4)
            + f"""
            server {{
              listen 127.0.0.1:{origin_port} reuseport;
              root {data};
              location = /__status {{ stub_status; }}
            }}
            }}
            """
        )
        origin = start([*affinity(ORIGIN_CPUS), str(nginx), "-p", str(origin_dir), "-c", str(origin_conf)], work / "origin.log")
        wait_http(origin_port, "/proxy1")

        def launch_frontend(kind: str):
            port = free_port()
            admin = free_port()
            fdir = work / f"run-{kind}-{port}"
            fdir.mkdir(mode=0o755)
            os.chmod(fdir, 0o777)
            if kind.startswith("rgnix"):
                pol_line = ""
                if kind == "rgnix-waf":
                    pol_line = f"rgnix_defense_policy {waf_json};"
                elif kind == "rgnix-waf-deception":
                    pol_line = f"rgnix_defense_policy {dec_json};"
                elif kind == "rgnix-deception-synth":
                    pol_line = f"rgnix_defense_policy {synth_json};"
                conf = fdir / "rgnix.conf"
                conf.write_text(
                    f"""events {{}}
http {{
  access_log off;
  keepalive_timeout 60s;
  upstream origin {{ server 127.0.0.1:{origin_port}; }}
  proxy_http_version 1.1;
  proxy_set_header Host localhost;
  proxy_buffering off;
  proxy_request_buffering off;
  server {{
    listen 127.0.0.1:{port};
    {pol_line}
    location = /return {{ return 200 "ok"; }}
    location / {{ proxy_pass http://origin; }}
  }}
}}
"""
                )
                proc = start(
                    [
                        *affinity(SERVER_CPUS),
                        str(rgnix),
                        "serve",
                        "-c",
                        str(conf),
                        "--threads",
                        "2",
                        "--admin",
                        f"127.0.0.1:{admin}",
                    ],
                    fdir / "frontend.log",
                    transport="hyper",
                )
                try:
                    wait_http(admin, "/readyz")
                except Exception:
                    log_txt = (fdir / "frontend.log").read_text(errors="replace")
                    raise RuntimeError(f"{kind} failed to become ready:\n{log_txt}")
                return ("proc", proc, port, proc.pid)
            elif kind == "nginx-plain":
                conf = fdir / "nginx.conf"
                conf.write_text(
                    nginx_prelude(fdir, 2)
                    + f"""
                    upstream origin {{
                      server 127.0.0.1:{origin_port};
                      keepalive 128;
                      keepalive_requests 1000000;
                      keepalive_timeout 60s;
                    }}
                    server {{
                      listen 127.0.0.1:{port} reuseport;
                      location = /return {{ return 200 "ok"; }}
                      location / {{
                        proxy_http_version 1.1;
                        proxy_set_header Host localhost;
                        proxy_set_header Connection "";
                        proxy_buffering off;
                        proxy_request_buffering off;
                        proxy_pass http://origin;
                      }}
                    }}
                    }}
                    """
                )
                proc = start(
                    [*affinity(SERVER_CPUS), str(nginx), "-p", str(fdir), "-c", str(conf)],
                    fdir / "frontend.log",
                )
                wait_http(port, "/return")
                return ("proc", proc, port, proc.pid)
            elif kind == "envoy-plain":
                conf = fdir / "envoy.yaml"
                conf.write_text(envoy_config(port, origin_port))
                cname = f"rgnix-bench-envoy-{os.getpid()}-{port}"
                subprocess.run(
                    [
                        "docker",
                        "run",
                        "-d",
                        "--rm",
                        "--name",
                        cname,
                        "--network",
                        "host",
                        "--cpuset-cpus",
                        SERVER_CPUS,
                        "-v",
                        f"{conf}:/etc/envoy/envoy.yaml:ro",
                        args.envoy_image,
                        "envoy",
                        "-c",
                        "/etc/envoy/envoy.yaml",
                        "--concurrency",
                        "2",
                        "--log-level",
                        "error",
                    ],
                    check=True,
                    stdout=subprocess.DEVNULL,
                )
                wait_http(port, "/return")
                pid_str = command_output(["docker", "inspect", "--format", "{{.State.Pid}}", cname])
                return ("docker", cname, port, int(pid_str))
            raise ValueError(kind)

        def stop_frontend(handle):
            mode, obj, _, _ = handle
            if mode == "proc":
                stop(obj)
            else:
                subprocess.run(["docker", "rm", "-f", obj], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        def verify_frontend(kind: str, port: int):
            st, _, body = request(port, "/return", headers={"Host": "localhost"})
            assert st == 200 and body == b"ok", (kind, st, body)
            st2, _, body2 = request(port, "/proxy1", headers={"Host": "localhost"})
            assert st2 == 200 and len(body2) == 1024, (kind, st2, len(body2))
            if kind in ("rgnix-waf", "rgnix-waf-deception", "rgnix-deception-synth"):
                # Verify real SQLi enforcement returns 403 (using distinct UA so clean wrk UA stays un-tainted)
                st_atk, _, _ = request(
                    port,
                    "/proxy1?id=1%20UNION%20SELECT%20username,password%20FROM%20users--",
                    headers={"Host": "localhost", "User-Agent": "atk-verify-probe"},
                )
                assert st_atk == 403, f"{kind} must block SQLi with 403, got {st_atk}"
            if kind in ("rgnix-waf-deception", "rgnix-deception-synth"):
                # Verify synthetic decoy + watermarked credential & MCP JSON-RPC synthesis
                st_env, hdr_env, body_env = request(
                    port,
                    "/.env",
                    headers={"Host": "localhost", "User-Agent": "decoy-verify-probe"},
                )
                assert st_env == 200 and b"AWS_SECRET_ACCESS_KEY=rgt_" in body_env, (st_env, body_env[:120])
                assert "sid_ctx=" in hdr_env.get("set-cookie", ""), hdr_env
                st_mcp, _, body_mcp = request(
                    port,
                    "/mcp",
                    method="POST",
                    body=b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}',
                    headers={
                        "Host": "localhost",
                        "Content-Type": "application/json",
                        "User-Agent": "mcp-verify-probe",
                    },
                )
                assert st_mcp == 200 and b'"tools"' in body_mcp, (st_mcp, body_mcp[:160])
                st_lab, _, body_lab = request(
                    port,
                    "/api/v1/internal/audit?page=1",
                    headers={"Host": "localhost", "User-Agent": "lab-verify-probe"},
                )
                assert st_lab == 200 and b'"next_cursor"' in body_lab, (st_lab, body_lab[:160])

        base_frontends = ["rgnix-plain", "rgnix-waf", "rgnix-waf-deception", "nginx-plain"]
        if use_envoy:
            base_frontends.append("envoy-plain")

        scenarios = [
            ("return-2b", "/return", lua_get, base_frontends),
            ("stream-1k", "/proxy1", lua_get, base_frontends),
            (
                "stream-16k",
                "/proxy16",
                lua_get,
                ["rgnix-plain", "nginx-plain"] + (["envoy-plain"] if use_envoy else []),
            ),
            ("decoy-mcp-trap", "/mcp", lua_mcp, ["rgnix-deception-synth"]),
            ("decoy-labyrinth", "/api/v1/internal/audit?page=1", lua_get, ["rgnix-deception-synth"]),
        ]

        windows = []
        try:
            for sc_name, path, lua, frontends in scenarios:
                for rd in range(args.rounds):
                    order = list(frontends) if rd % 2 == 0 else list(reversed(frontends))
                    for kind in order:
                        handle = launch_frontend(kind)
                        try:
                            port, pid = handle[2], handle[3]
                            verify_frontend(kind, port)
                            url = f"http://127.0.0.1:{port}{path}"
                            # Warmup
                            run_wrk(url, lua, args.warmup, args.concurrency)
                            before = safe_tree_stats(pid)
                            res = run_wrk(url, lua, args.seconds, args.concurrency)
                            after = safe_tree_stats(pid)
                            cpu_us = None
                            pss_mib = None
                            if before and after and res["requests"] > 0:
                                cpu_s = max(0.0, after["cpu_seconds"] - before["cpu_seconds"])
                                cpu_us = (cpu_s * 1e6) / res["requests"]
                                pss_mib = after["pss_kib"] / 1024.0
                            row = {
                                "scenario": sc_name,
                                "round": rd + 1,
                                "frontend": kind,
                                "rps": round(res["rps"], 1),
                                "p50_ms": round(res["p50_ms"], 3),
                                "p99_ms": round(res["p99_ms"], 3),
                                "errors": res["errors"],
                                "cpu_us_per_req": round(cpu_us, 2) if cpu_us is not None else None,
                                "pss_mib": round(pss_mib, 2) if pss_mib is not None else None,
                                "requests": res["requests"],
                            }
                            windows.append(row)
                            print(json.dumps(row), flush=True)
                        finally:
                            stop_frontend(handle)
        finally:
            stop(origin)

        summary = {}
        for sc_name, _, _, frontends in scenarios:
            summary[sc_name] = {}
            for kind in frontends:
                rows = [w for w in windows if w["scenario"] == sc_name and w["frontend"] == kind]
                cpus = [r["cpu_us_per_req"] for r in rows if r["cpu_us_per_req"] is not None]
                psss = [r["pss_mib"] for r in rows if r["pss_mib"] is not None]
                summary[sc_name][kind] = {
                    "median_rps": round(statistics.median(r["rps"] for r in rows), 1),
                    "median_p50_ms": round(statistics.median(r["p50_ms"] for r in rows), 3),
                    "median_p99_ms": round(statistics.median(r["p99_ms"] for r in rows), 3),
                    "total_errors": sum(r["errors"] for r in rows),
                    "median_cpu_us": round(statistics.median(cpus), 2) if cpus else None,
                    "peak_pss_mib": round(max(psss), 2) if psss else None,
                }

        report = {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "kernel": command_output(["uname", "-a"]),
            "rgnix_version": command_output([str(rgnix), "--version"]),
            "rgnix_sha256": hashlib.sha256(rgnix.read_bytes()).hexdigest(),
            "nginx_version": command_output([str(nginx), "-v"]),
            "envoy_image": args.envoy_image or None,
            "envoy_version": (
                command_output(["docker", "run", "--rm", args.envoy_image, "--version"])
                if use_envoy
                else None
            ),
            "settings": {
                "seconds": args.seconds,
                "warmup": args.warmup,
                "rounds": args.rounds,
                "concurrency": args.concurrency,
                "server_cpus": SERVER_CPUS,
                "origin_cpus": ORIGIN_CPUS,
                "client_cpus": CLIENT_CPUS,
                "workers": 2,
            },
            "summary": summary,
            "windows": windows,
        }
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n")
        print(f"Wrote benchmark report to {args.output}", flush=True)


if __name__ == "__main__":
    main()

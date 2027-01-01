#!/usr/bin/env python3
"""End-to-end stability suite for the rgnix v2.0 Agent-Native Traffic Gateway.

Exercises live processes against a local mock Kubernetes API server, real HTTP
backends (V1 baseline + V2/V3 shadow candidates with fault injection), and a
local OTLP receiver:
  1. Single-channel K8s API `rgnix rgl inspect`, `rgnix rgl verify`, `rgnix wait`,
     and stdio JSON-RPC 2.0 `rgnix mcp` server (positive + negative security gates).
  2. Live `rgnix gateway` full-traffic automatic Service-label staining (even when
     experiments are disabled / bypassing RGL) + client spoofed header/baggage stripping.
  3. P2 scriptless declarative `params.json` multi-candidate shadow mirroring with
     `warmup_until`, `expires_at`, `json_eq`, `MirrorGuard` (`allowHeaders`,
     `replaceHeaderFromSecret`, `allowedMethods`, `allowedPathPrefixes`,
     `X-Rgnix-Mirror-ReadOnly`), anti-self-mirror loop protection, and `RoutePolicy.status`
     convergence via `rgnix_wait_ready`.
  4. Concurrent load stress under slow/500 shadow backend fault injection, mid-flight
     hot reload (warmup -> post-warmup -> RGL mode), Prometheus primary/canary/shadow
     counters, histograms, gauges, drops and low-cardinality audit,
     OTLP trace/log attribute verification, and instant kill switches (`enabled: false`
     and Gateway annotation `rgnix.io/experiments-disabled: "true"`).
"""

import base64
import concurrent.futures
import copy
import datetime as dt
import http.client
import http.server
import json
import os
from pathlib import Path
import queue
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlsplit

BINARY = str(Path(sys.argv[1]).resolve())
RESULTS = []


def check(name, condition, detail=""):
    if not condition:
        msg = f"{name}: {detail}" if detail else name
        raise AssertionError(msg)
    RESULTS.append(name)
    print(f"PASS {name}", flush=True)


def wait_for(predicate, timeout=15.0, interval=0.05, label="condition"):
    deadline = time.monotonic() + timeout
    last_err = None
    while time.monotonic() < deadline:
        try:
            val = predicate()
            if val:
                return val
        except Exception as exc:
            last_err = exc
        time.sleep(interval)
    raise AssertionError(f"timed out waiting for {label} (last_err={last_err})")


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def rfc3339_offset(seconds):
    ts = dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=seconds)
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ")


class RecorderBackend:
    """Real HTTP/1.1 backend recording headers/bodies with optional fault injection."""

    def __init__(self, name):
        self.name = name
        self.lock = threading.Lock()
        self.records = []
        self.delay_secs = 0.0
        self.status_code = 200
        self.release_response = threading.Event()
        self.release_response.set()
        backend = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_):
                pass

            def handle_any(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length > 0 else b""
                headers = {k.lower(): v for k, v in self.headers.items()}
                with backend.lock:
                    delay = backend.delay_secs
                    status = backend.status_code
                    backend.records.append(
                        {
                            "method": self.command,
                            "path": self.path,
                            "headers": headers,
                            "body": body.decode("utf-8", errors="replace"),
                            "ts": time.monotonic(),
                        }
                    )
                backend.release_response.wait(timeout=10)
                if delay > 0:
                    time.sleep(delay)
                payload = json.dumps(
                    {
                        "backend": backend.name,
                        "variant": headers.get("x-rgnix-variant"),
                        "pair_id": headers.get("x-rgnix-pair-id"),
                        "traffic_type": headers.get("x-rgnix-traffic-type"),
                        "warmup": headers.get("x-rgnix-warmup"),
                    }
                ).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                try:
                    self.wfile.write(payload)
                except OSError:
                    pass

            do_GET = handle_any
            do_POST = handle_any
            do_DELETE = handle_any
            do_PUT = handle_any

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def clear(self):
        with self.lock:
            self.records.clear()

    def snapshot(self):
        with self.lock:
            return list(self.records)

    def set_fault(self, delay_secs=0.0, status_code=200):
        with self.lock:
            self.delay_secs = delay_secs
            self.status_code = status_code

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)


class OtlpReceiver:
    """Minimal OTLP HTTP receiver capturing raw protobuf exports for traces & logs."""

    def __init__(self):
        self.lock = threading.Lock()
        self.payloads = []
        recv = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length > 0 else b""
                with recv.lock:
                    recv.payloads.append((self.path, body))
                self.send_response(200)
                self.send_header("Content-Type", "application/x-protobuf")
                self.send_header("Content-Length", "0")
                self.end_headers()

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def combined_bytes(self, path_prefix=None):
        with self.lock:
            return b"".join(
                body
                for path, body in self.payloads
                if path_prefix is None or path.startswith(path_prefix)
            )

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)


class MockKubeApi:
    """In-memory Kubernetes API server supporting LIST, WATCH, GET, PATCH/PUT status & leases."""

    RESOURCES = {
        "namespaces": ("v1", "Namespace", False),
        "services": ("v1", "Service", True),
        "secrets": ("v1", "Secret", True),
        "configmaps": ("v1", "ConfigMap", True),
        "events": ("v1", "Event", True),
        "endpointslices": ("discovery.k8s.io/v1", "EndpointSlice", True),
        "leases": ("coordination.k8s.io/v1", "Lease", True),
        "gatewayclasses": ("gateway.networking.k8s.io/v1", "GatewayClass", False),
        "gateways": ("gateway.networking.k8s.io/v1", "Gateway", True),
        "httproutes": ("gateway.networking.k8s.io/v1", "HTTPRoute", True),
        "grpcroutes": ("gateway.networking.k8s.io/v1", "GRPCRoute", True),
        "referencegrants": ("gateway.networking.k8s.io/v1", "ReferenceGrant", True),
        "backendtlspolicies": ("gateway.networking.k8s.io/v1", "BackendTLSPolicy", True),
        "routepolicies": ("rgnix.io/v1beta1", "RoutePolicy", True),
        "securitypolicies": ("rgnix.io/v1beta1", "SecurityPolicy", True),
    }

    def __init__(self):
        self.lock = threading.RLock()
        self.objects = {plural: {} for plural in self.RESOURCES}
        self.watchers = []
        self.revision = 0
        self.stopped = threading.Event()
        api = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_):
                pass

            def send_json(self, obj, status=200):
                raw = json.dumps(obj).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                try:
                    self.wfile.write(raw)
                except OSError:
                    pass

            def parse_path(self):
                parts = [p for p in urlsplit(self.path).path.split("/") if p]
                # /api/v1/... or /apis/<group>/<version>/...
                if parts[:2] == ["api", "v1"]:
                    rest = parts[2:]
                elif len(parts) >= 3 and parts[0] == "apis":
                    rest = parts[3:]
                else:
                    return None, None, None, None
                ns = ""
                if len(rest) >= 2 and rest[0] == "namespaces":
                    ns = rest[1]
                    rest = rest[2:]
                if not rest:
                    return None, None, None, None
                plural = rest[0]
                name = rest[1] if len(rest) >= 2 else None
                sub = rest[2] if len(rest) >= 3 else None
                return plural, ns, name, sub

            def do_GET(self):
                plural, ns, name, _sub = self.parse_path()
                if plural not in api.RESOURCES:
                    self.send_json({"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "NotFound", "code": 404, "message": "not found"}, 404)
                    return
                query = parse_qs(urlsplit(self.path).query)
                if query.get("watch", ["false"])[0].lower() in ("1", "true"):
                    q = queue.Queue()
                    with api.lock:
                        api.watchers.append((plural, ns, q))
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Transfer-Encoding", "chunked")
                    self.end_headers()
                    try:
                        while not api.stopped.is_set():
                            try:
                                event = q.get(timeout=0.3)
                            except queue.Empty:
                                continue
                            line = (json.dumps(event) + "\n").encode()
                            chunk = f"{len(line):x}\r\n".encode() + line + b"\r\n"
                            self.wfile.write(chunk)
                            self.wfile.flush()
                    except OSError:
                        pass
                    finally:
                        with api.lock:
                            try:
                                api.watchers.remove((plural, ns, q))
                            except ValueError:
                                pass
                    return

                with api.lock:
                    if name is not None:
                        obj = api.objects[plural].get((ns, name))
                        if obj is None:
                            self.send_json({"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "NotFound", "code": 404, "message": f"{plural}/{name} not found"}, 404)
                            return
                        self.send_json(copy.deepcopy(obj))
                        return
                    items = [
                        copy.deepcopy(obj)
                        for (obj_ns, _obj_name), obj in api.objects[plural].items()
                        if not ns or obj_ns == ns
                    ]
                    ver, singular, _namespaced = api.RESOURCES[plural]
                    self.send_json(
                        {
                            "apiVersion": ver,
                            "kind": singular + "List",
                            "metadata": {"resourceVersion": str(api.revision)},
                            "items": items,
                        }
                    )

            def read_body(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length > 0 else b"{}"
                return json.loads(raw.decode() or "{}")

            def do_POST(self):
                plural, ns, _name, _sub = self.parse_path()
                body = self.read_body()
                if plural not in api.RESOURCES:
                    self.send_json({"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "NotFound", "code": 404, "message": "not found"}, 404)
                    return
                name = body.get("metadata", {}).get("name") or f"gen-{time.time_ns()}"
                obj = api.upsert(plural, name, body, namespace=ns)
                self.send_json(obj, 201)

            def do_PUT(self):
                plural, ns, name, sub = self.parse_path()
                body = self.read_body()
                if plural not in api.RESOURCES or name is None:
                    self.send_json({"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "NotFound", "code": 404, "message": "not found"}, 404)
                    return
                if sub == "status":
                    obj = api.update_status(plural, name, ns, body.get("status", {}))
                    if obj is None:
                        self.send_json({"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "NotFound", "code": 404, "message": "not found"}, 404)
                        return
                    self.send_json(obj)
                    return
                obj = api.upsert(plural, name, body, namespace=ns)
                self.send_json(obj)

            def do_PATCH(self):
                plural, ns, name, sub = self.parse_path()
                body = self.read_body()
                if plural not in api.RESOURCES or name is None:
                    self.send_json({"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "NotFound", "code": 404, "message": "not found"}, 404)
                    return
                if sub == "status":
                    obj = api.update_status(plural, name, ns, body.get("status", {}))
                    if obj is None:
                        self.send_json({"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "NotFound", "code": 404, "message": "not found"}, 404)
                        return
                    self.send_json(obj)
                    return
                with api.lock:
                    existing = copy.deepcopy(api.objects[plural].get((ns, name), {}))
                    merged = deep_merge(existing, body)
                    if plural == "securitypolicies" and "spec" in body:
                        # The CLI is the sole spec owner in this fixture. Server-side
                        # apply removes omitted fields and preserves the old status.
                        merged["spec"] = body["spec"]
                        generation = existing.get("metadata", {}).get("generation", 0)
                        merged["metadata"]["generation"] = generation + int(existing.get("spec") != body["spec"])
                        if "dryRun" in parse_qs(urlsplit(self.path).query):
                            self.send_json(merged)
                            return
                obj = api.upsert(plural, name, merged, namespace=ns)
                self.send_json(obj)

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def upsert(self, plural, name, body, namespace=""):
        with self.lock:
            self.revision += 1
            ver, singular, namespaced = self.RESOURCES[plural]
            ns = namespace if namespaced else ""
            prev = self.objects[plural].get((ns, name))
            obj = copy.deepcopy(body)
            obj["apiVersion"] = ver
            obj["kind"] = singular
            meta = obj.setdefault("metadata", {})
            meta["name"] = name
            if namespaced:
                meta["namespace"] = ns
            meta["resourceVersion"] = str(self.revision)
            meta.setdefault("uid", prev["metadata"]["uid"] if prev else f"uid-{plural}-{name}")
            meta.setdefault("creationTimestamp", "2026-12-24T00:00:00Z")
            self.objects[plural][(ns, name)] = obj
            ev_type = "MODIFIED" if prev else "ADDED"
            event = {"type": ev_type, "object": copy.deepcopy(obj)}
            for w_plural, w_ns, q in list(self.watchers):
                if w_plural == plural and (not w_ns or w_ns == ns):
                    q.put(event)
            return copy.deepcopy(obj)

    def update_status(self, plural, name, namespace, status_patch):
        with self.lock:
            prev = self.objects[plural].get((namespace, name))
            if prev is None:
                return None
            self.revision += 1
            obj = copy.deepcopy(prev)
            obj["metadata"]["resourceVersion"] = str(self.revision)
            obj["status"] = deep_merge(obj.get("status", {}), status_patch)
            self.objects[plural][(namespace, name)] = obj
            return copy.deepcopy(obj)

    def get(self, plural, name, namespace=""):
        with self.lock:
            obj = self.objects[plural].get((namespace, name))
            return copy.deepcopy(obj) if obj else None

    def write_kubeconfig(self, path: Path):
        path.write_text(
            json.dumps(
                {
                    "apiVersion": "v1",
                    "kind": "Config",
                    "clusters": [
                        {
                            "name": "mock",
                            "cluster": {"server": f"http://127.0.0.1:{self.port}"},
                        }
                    ],
                    "contexts": [
                        {"name": "mock", "context": {"cluster": "mock", "user": "agent"}}
                    ],
                    "current-context": "mock",
                    "users": [{"name": "agent", "user": {"token": "mock-token"}}],
                }
            )
        )

    def close(self):
        self.stopped.set()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)


def deep_merge(base, patch):
    out = copy.deepcopy(base)
    for k, v in patch.items():
        if v is None:
            out.pop(k, None)
        elif isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


class McpClient:
    """Live stdio JSON-RPC 2.0 client against `rgnix mcp`."""

    def __init__(self, env):
        self.proc = subprocess.Popen(
            [BINARY, "mcp"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            text=True,
            bufsize=1,
        )
        self.next_id = 1

    def call(self, method, params=None):
        req_id = self.next_id
        self.next_id += 1
        req = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            req["params"] = params
        self.proc.stdin.write(json.dumps(req) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        assert line, f"EOF from rgnix mcp (stderr={self.proc.stderr.read()})"
        return json.loads(line)

    def call_tool(self, name, arguments):
        resp = self.call("tools/call", {"name": name, "arguments": arguments})
        assert "result" in resp, f"MCP error for {name}: {resp}"
        res = resp["result"]
        text = res["content"][0]["text"]
        return res.get("isError", False), json.loads(text) if text.startswith("{") else text

    def send_raw(self, raw_line):
        self.proc.stdin.write(raw_line + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        assert line, "EOF after raw line"
        return json.loads(line)

    def close(self):
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=3)


def http_req(port, method, path, headers=None, body=None, timeout=5.0):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        return resp.status, dict(resp.getheaders()), resp.read()
    finally:
        conn.close()


def experiment_samples(port, experiment_id):
    """Index the single-route fixture by exact labels, regardless of exporter label order."""
    status, _, body = http_req(port, "GET", "/metrics")
    if status != 200:
        raise AssertionError(f"metrics returned {status}")
    samples = {}
    for name, raw, value in re.findall(r'^rgnix_experiment_(\w+)\{(.+)\} (\S+)$', body.decode(), re.M):
        labels = dict(re.findall(r'(\w+)="([^"]*)"', raw))
        if labels.pop("experiment_id", None) != experiment_id:
            continue
        route = labels.pop("route", "")
        key = (name, frozenset(labels.items()))
        if not route.startswith("observability/query-node") or key in samples:
            raise AssertionError(f"unexpected or duplicate experiment series {name}{{{raw}}}")
        samples[key] = float(value)
    return samples


def check_experiment_metrics(name, port, experiment_id, expected):
    # Shadow deliveries finish independently of the client response and of each other.
    def matches():
        samples = experiment_samples(port, experiment_id)
        for metric, labels, target in expected:
            actual = samples.get((metric, frozenset(labels.items())))
            if actual is None or not (target(actual) if callable(target) else actual == target):
                raise AssertionError(f"{experiment_id}: {metric} {labels} expected {target}, got {actual}")
        return True

    check(name, wait_for(matches, timeout=5, label=name))


def main():
    v1 = RecorderBackend("query-v1")
    v2 = RecorderBackend("query-v2")
    v3 = RecorderBackend("query-v3")
    otlp = OtlpReceiver()
    k8s = MockKubeApi()
    gw_proc = None
    mcp = None
    tmp_ctx = tempfile.TemporaryDirectory(prefix="rgnix-agent-gw-e2e-")
    root = Path(tmp_ctx.name)

    try:
        kubeconfig = root / "kubeconfig.json"
        k8s.write_kubeconfig(kubeconfig)
        env = {k: v for k, v in os.environ.items() if not k.startswith("RGNIX_EXPERIMENT_METRICS_")}
        env["KUBECONFIG"] = str(kubeconfig)
        env["RGNIX_EXPERIMENT_METRICS"] = "true"
        # Every ID change below must reclaim the only slot and accept the next experiment.
        env["RGNIX_EXPERIMENT_METRICS_MAX_ACTIVE_EXPERIMENTS"] = "1"
        env["OTEL_EXPORTER_OTLP_ENDPOINT"] = f"http://127.0.0.1:{otlp.port}"
        env["OTEL_SERVICE_NAME"] = "rgnix-e2e-gateway"
        env["OTEL_TRACES_SAMPLER"] = "always_on"

        # Seed Kubernetes resources: GatewayClass, Gateway, Namespaces, Services (with labels),
        # EndpointSlices, Secret (for replaceHeaderFromSecret), HTTPRoute (V1=100, V2=0, V3=0),
        # RoutePolicy (allowProxy=false, MirrorGuard allowHeaders/allowedMethods/allowedPathPrefixes),
        # split ConfigMaps (params + rgl).
        for ns in ("edge", "observability"):
            k8s.upsert("namespaces", ns, {"metadata": {"labels": {"kubernetes.io/metadata.name": ns}}})
        k8s.upsert("gatewayclasses", "rgnix", {"spec": {"controllerName": "rgnix.io/gateway-controller"}})
        k8s.upsert(
            "gateways",
            "edge",
            {
                "spec": {
                    "gatewayClassName": "rgnix",
                    "listeners": [
                        {
                            "name": "http",
                            "protocol": "HTTP",
                            "port": 80,
                            "allowedRoutes": {"namespaces": {"from": "All"}},
                        }
                    ],
                }
            },
            namespace="edge",
        )
        k8s.upsert(
            "services",
            "edge",
            {
                "spec": {"type": "ClusterIP", "clusterIP": "127.0.0.1", "ports": [{"name": "http", "port": 80}]},
                "status": {"loadBalancer": {"ingress": [{"ip": "127.0.0.1"}]}},
            },
            namespace="edge",
        )

        backends = [
            ("query-v1", v1.port, "baseline", "v1.59.1", "4f38c28"),
            ("query-v2", v2.port, "candidate-v2", "v1.59.2-opt1", "a82b37f"),
            ("query-v3", v3.port, "candidate-v3", "v1.59.2-opt2", "9c12e4b"),
        ]
        for svc_name, port, variant, version, sha in backends:
            k8s.upsert(
                "services",
                svc_name,
                {
                    "metadata": {
                        "labels": {
                            "rgnix.io/variant": variant,
                            "app.kubernetes.io/version": version,
                            "rgnix.io/git-sha": sha,
                        }
                    },
                    "spec": {"ports": [{"name": "http", "port": 8080, "targetPort": port, "protocol": "TCP"}]},
                },
                namespace="observability",
            )
            k8s.upsert(
                "endpointslices",
                f"{svc_name}-ep",
                {
                    "metadata": {"labels": {"kubernetes.io/service-name": svc_name}},
                    "addressType": "IPv4",
                    "ports": [{"name": "http", "port": port, "protocol": "TCP"}],
                    "endpoints": [{"addresses": ["127.0.0.1"], "conditions": {"ready": True}}],
                },
                namespace="observability",
            )

        k8s.upsert(
            "secrets",
            "observability-readonly-sa",
            {
                "type": "Opaque",
                "data": {
                    "bearer_token": base64.b64encode(b"Bearer observability-readonly-mirror-token").decode()
                },
            },
            namespace="observability",
        )

        k8s.upsert(
            "httproutes",
            "query-node",
            {
                "spec": {
                    "parentRefs": [{"name": "edge", "namespace": "edge"}],
                    "hostnames": ["query.observability.test"],
                    "rules": [
                        {
                            "matches": [{"path": {"type": "PathPrefix", "value": "/api/v1/"}}],
                            "backendRefs": [
                                {"name": "query-v1", "port": 8080, "weight": 100},
                                {"name": "query-v2", "port": 8080, "weight": 0},
                                {"name": "query-v3", "port": 8080, "weight": 0},
                            ],
                        }
                    ],
                }
            },
            namespace="observability",
        )

        rgl_script = """
function on_request()
    if not req.body_complete() then
        return route.pass()
    end
    if req.json_string_or("/query_type", "") ~= "dql_readonly" then
        return route.pass()
    end
    if config.get_or("mode", "off") == "rgl_shadow" then
        if backend.healthy("query-v2:8080") then
            route.add_mirror("query-v2:8080")
        end
        exp.set_reason("rgl_readonly_shadow")
    end
    return route.pass()
end
""".strip()

        k8s.upsert(
            "configmaps",
            "query-scheduler-rgl",
            {"data": {"route.rgl": rgl_script}},
            namespace="observability",
        )
        k8s.upsert(
            "configmaps",
            "query-scheduler-params",
            {
                "data": {
                    "params.json": json.dumps(
                        {
                            "enabled": False,
                            "experiment_id": "exp-e2e-200",
                            "mode": "off",
                        }
                    )
                }
            },
            namespace="observability",
        )

        k8s.upsert(
            "routepolicies",
            "query-node-policy",
            {
                "metadata": {"generation": 1},
                "spec": {
                    "targetRefs": [
                        {
                            "group": "gateway.networking.k8s.io",
                            "kind": "HTTPRoute",
                            "name": "query-node",
                        }
                    ],
                    "body": {"mode": "full", "maxSize": "256k"},
                    "traffic": {
                        "revision": "exp-e2e-200",
                        "forceTraceSample": True,
                        "maxExperimentTtl": "2h",
                        "backends": [
                            {"service": "query-v1:8080", "weight": 100},
                            {"service": "query-v2:8080", "weight": 0},
                            {"service": "query-v3:8080", "weight": 0},
                        ],
                        "mirrorGuard": {
                            "maxQps": 500,
                            "maxConcurrency": 32,
                            "budgetScope": "cluster",
                            "maxBodyBytes": 1024,
                            "timeout": "400ms",
                            "newTraceId": False,
                            "allowSelfMirror": False,
                            "allowHeaders": ["content-type", "accept", "x-workspace-uuid"],
                            "allowedMethods": ["POST"],
                            "allowedPathPrefixes": ["/api/v1/query"],
                            "replaceHeaderFromSecret": {
                                "header": "authorization",
                                "secretRef": "observability-readonly-sa",
                                "key": "bearer_token",
                            },
                        },
                    },
                    "script": {
                        "configMapRef": "query-scheduler-rgl",
                        "key": "route.rgl",
                        "configRef": {
                            "configMapRef": "query-scheduler-params",
                            "key": "params.json",
                        },
                        "strictNullCheck": True,
                        "onError": "failOpen",
                        "capabilities": {
                            "allowReply": False,
                            "allowPathRewrite": False,
                            "allowProxy": False,
                            "allowMirror": True,
                            "maxMirrorsPerRequest": 2,
                            "protectedHeaders": ["authorization", "cookie", "host"],
                        },
                        "fuel": 100000,
                    },
                }
            },
            namespace="observability",
        )

        # Start live `rgnix gateway` connected to mock Kubernetes API.
        http_port = free_port()
        https_port = free_port()
        admin_port = free_port()
        gw_log = open(root / "gateway.log", "w+")
        gw_proc = subprocess.Popen(
            [
                BINARY,
                "gateway",
                "--gateway",
                "edge/edge",
                "--publish-service",
                "edge/edge",
                "--http-listen",
                f"127.0.0.1:{http_port}",
                "--https-listen",
                f"127.0.0.1:{https_port}",
                "--http-port",
                "80",
                "--https-port",
                "443",
                "--admin",
                f"127.0.0.1:{admin_port}",
                "--threads",
                "2",
            ],
            env=env,
            stdout=gw_log,
            stderr=gw_log,
        )

        def gateway_ready():
            if gw_proc.poll() is not None:
                raise RuntimeError(f"rgnix gateway exited early: {(root / 'gateway.log').read_text()}")
            status, _, body = http_req(
                http_port,
                "POST",
                "/api/v1/query",
                headers={"Host": "query.observability.test", "Content-Type": "application/json"},
                body=b'{"query_type":"dql_readonly"}',
            )
            return status == 200 and b"query-v1" in body

        wait_for(gateway_ready, timeout=20.0, label="rgnix gateway readiness")
        check("gateway_boot_and_baseline_routing", True)

        # Scenario 1: Auto-staining when enabled=false + anti-spoofing header/baggage scrubbing.
        v1.clear()
        v2.clear()
        v3.clear()
        status, _, _body = http_req(
            http_port,
            "POST",
            "/api/v1/query",
            headers={
                "Host": "query.observability.test",
                "Content-Type": "application/json",
                "Authorization": "Bearer user-prod-secret",
                "Cookie": "sid=user-secret",
                "X-Workspace-Uuid": "ws-alpha",
                "X-Rgnix-Variant": "spoofed-evil",
                "X-Rgnix-Traffic-Type": "shadow",
                "X-Rgnix-Pair-Id": "fake-pair",
                "Baggage": "user_keep=ok, rgnix.variant=spoofed, rgnix.exp.id=fake",
            },
            body=b'{"query_type":"dql_readonly"}',
        )
        check("baseline_request_status_200", status == 200, f"got {status}")
        v1_recs = v1.snapshot()
        check("baseline_only_hits_v1_when_disabled", len(v1_recs) == 1 and len(v2.snapshot()) == 0 and len(v3.snapshot()) == 0)
        h1 = v1_recs[0]["headers"]
        check(
            "auto_staining_headers_without_rgl",
            h1.get("x-rgnix-traffic-type") == "primary"
            and h1.get("x-rgnix-variant") == "baseline"
            and h1.get("x-rgnix-service-version") == "v1.59.1"
            and "x-rgnix-exp-id" not in h1,
            f"headers={h1}",
        )
        bag = h1.get("baggage", "")
        check(
            "baggage_scrubs_spoofed_rgnix_and_preserves_user",
            "user_keep=ok" in bag and "spoofed" not in bag and "rgnix.variant=baseline" in bag,
            f"baggage={bag}",
        )
        check("primary_keeps_user_auth_and_cookie", h1.get("authorization") == "Bearer user-prod-secret" and h1.get("cookie") == "sid=user-secret")

        # Wait for controller to report RoutePolicy.status
        def policy_accepted():
            rp = k8s.get("routepolicies", "query-node-policy", namespace="observability")
            st = (rp or {}).get("status", {})
            return st.get("readyReplicas", 0) >= 1 and bool(st.get("observedParamsDigest"))

        wait_for(policy_accepted, timeout=15.0, label="RoutePolicy.status reported")
        check("routepolicy_status_reported_by_controller", True)

        # Scenario 2: Single-channel K8s CLI `rgnix rgl inspect` + live `rgnix mcp` gates.
        cli_inspect = subprocess.run(
            [BINARY, "rgl", "inspect", "--k8s-namespace", "observability", "--route", "query-node"],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        check("cli_rgl_inspect_k8s_single_channel", cli_inspect.returncode == 0, cli_inspect.stderr)
        contract_cli = json.loads(cli_inspect.stdout)
        aliases = sorted(b["alias"] for b in contract_cli["allowed_backends"])
        check(
            "inspect_includes_weight0_candidates_and_metadata",
            aliases == ["query-v1:8080", "query-v2:8080", "query-v3:8080"]
            and contract_cli["capabilities"]["allowProxy"] is False
            and contract_cli["capabilities"]["allowMirror"] is True
            and contract_cli["max_experiment_ttl_secs"] == 7200
            and contract_cli["declarative_params_supported"] is True,
            f"contract={contract_cli}",
        )

        mcp = McpClient(env)
        init_res = mcp.call("initialize", {"protocolVersion": "2024-11-05", "capabilities": {}})
        check("mcp_initialize", init_res["result"]["serverInfo"]["name"] == "rgnix-mcp", f"got {init_res}")
        tools_res = mcp.call("tools/list")
        tool_names = [t["name"] for t in tools_res["result"]["tools"]]
        expected_ro_tools = [
            "rgnix_inspect_route",
            "rgnix_verify_rgl",
            "rgnix_wait_ready",
            "rgnix_defense_inspect",
            "rgnix_defense_verify",
            "rgnix_defense_wait",
            "rgnix_defense_taint_list",
            "rgnix_defense_events",
            "rgnix_defense_scaffold",
            "rgnix_defense_audit_coverage",
            "rgnix_defense_export_intel",
        ]
        check("mcp_tools_list_readonly_11", tool_names == expected_ro_tools, f"got {tool_names}")

        # Verify malformed JSON resilience (returns -32700 and stays alive).
        bad_res = mcp.send_raw("{not valid json")
        check("mcp_malformed_json_recovers", bad_res.get("error", {}).get("code") == -32700, f"got {bad_res}")

        is_err, contract = mcp.call_tool(
            "rgnix_inspect_route",
            {"k8s_namespace": "observability", "route": "query-node"},
        )
        check("mcp_inspect_route_k8s", not is_err and contract["route"].endswith("query-node"), f"is_err={is_err}, contract={contract}")

        # Negative security gates via MCP `rgnix_verify_rgl`
        exp_ts = rfc3339_offset(1800)
        warmup_ts = rfc3339_offset(120)

        # (a) Missing expires_at
        _, rep_no_ttl = mcp.call_tool(
            "rgnix_verify_rgl",
            {
                "contract": contract,
                "params": {
                    "enabled": True,
                    "experiment_id": "exp-e2e-200",
                    "rules": [{"name": "m", "mirror_bps": 10000, "mirrors": ["query-v2:8080"]}],
                },
            },
        )
        check(
            "mcp_verify_rejects_missing_ttl",
            rep_no_ttl["ok"] is False and any(d["error_code"] == "RGL_TTL_REQUIRED" for d in rep_no_ttl["diagnostics"]),
            f"rep={rep_no_ttl}",
        )

        # (b) allowProxy=false violation in declarative params & RGL
        _, rep_proxy_decl = mcp.call_tool(
            "rgnix_verify_rgl",
            {
                "contract": contract,
                "params": {
                    "enabled": True,
                    "expires_at": exp_ts,
                    "rules": [{"name": "hijack", "proxy": "query-v2:8080"}],
                },
            },
        )
        check(
            "mcp_verify_rejects_declarative_proxy_when_forbidden",
            rep_proxy_decl["ok"] is False and any(d["error_code"] == "RGL_CAPABILITY_FORBIDDEN" for d in rep_proxy_decl["diagnostics"]),
            f"rep={rep_proxy_decl}",
        )

        _, rep_proxy_rgl = mcp.call_tool(
            "rgnix_verify_rgl",
            {
                "contract": contract,
                "strict": True,
                "source": 'function on_request() return route.proxy("query-v2:8080") end',
                "params": {"enabled": True, "expires_at": exp_ts},
            },
        )
        check(
            "mcp_verify_rejects_rgl_proxy_when_forbidden",
            rep_proxy_rgl["ok"] is False and any(d["error_code"] == "RGL_CAPABILITY_FORBIDDEN" for d in rep_proxy_rgl["diagnostics"]),
            f"rep={rep_proxy_rgl}",
        )

        # (c) strictNullCheck violation
        _, rep_null = mcp.call_tool(
            "rgnix_verify_rgl",
            {
                "contract": contract,
                "strict": True,
                "source": 'function on_request() local x = req.header("x-id") .. "-tag" return route.pass() end',
                "params": {"enabled": True, "expires_at": exp_ts},
            },
        )
        check(
            "mcp_verify_rejects_null_unsafe_rgl",
            rep_null["ok"] is False and any(d["error_code"] == "RGL_NULLABLE_USE" for d in rep_null["diagnostics"]),
            f"rep={rep_null}",
        )

        # (d) warmup_until > expires_at rejected
        _, rep_bad_warmup = mcp.call_tool(
            "rgnix_verify_rgl",
            {
                "contract": contract,
                "params": {
                    "enabled": True,
                    "expires_at": rfc3339_offset(600),
                    "warmup_until": rfc3339_offset(1200),
                    "rules": [{"name": "m", "mirror_bps": 10000, "mirrors": ["query-v2:8080"]}],
                },
            },
        )
        check(
            "mcp_verify_rejects_warmup_after_expires",
            rep_bad_warmup["ok"] is False and any(d["error_code"] == "RGL_INVALID_PARAMS" for d in rep_bad_warmup["diagnostics"]),
            f"rep={rep_bad_warmup}",
        )

        # Positive gate: P2 scriptless declarative `params.json` with 100 fuzz cases + corpus diff
        decl_params = {
            "enabled": True,
            "expires_at": exp_ts,
            "warmup_until": warmup_ts,
            "experiment_id": "exp-e2e-200",
            "rules": [
                {
                    "name": "dql-readonly-dual-shadow",
                    "match": {
                        "methods": ["POST"],
                        "path_prefix": "/api/v1/query",
                        "json_eq": {"/query_type": "dql_readonly"},
                    },
                    "sampling": "request",
                    "mirror_bps": 10000,
                    "mirrors": ["query-v2:8080", "query-v3:8080"],
                    "require_healthy": True,
                    "reason": "decl_dual_shadow",
                }
            ],
        }
        is_err, rep_decl = mcp.call_tool(
            "rgnix_verify_rgl",
            {
                "contract": contract,
                "params": decl_params,
                "before_params": {"enabled": False},
                "fuzz_cases": 100,
                "corpus": [
                    {
                        "method": "POST",
                        "path": "/api/v1/query",
                        "body": '{"query_type":"dql_readonly"}',
                    },
                    {
                        "method": "POST",
                        "path": "/api/v1/query",
                        "body": '{"query_type":"mutation_write"}',
                    },
                ],
            },
        )
        check(
            "mcp_verify_declarative_params_ok",
            not is_err
            and rep_decl["ok"] is True
            and rep_decl["wasm_bytes"] == 0
            and rep_decl["fuzz"]["traps"] == 0
            and rep_decl["fuzz"]["capability_violations"] == 0
            and rep_decl["diff"]["changed"] == 1
            and bool(rep_decl["sha256"]),
            f"rep={rep_decl}",
        )
        expected_decl_digest = rep_decl["sha256"]

        # Scenario 3: Patch split params ConfigMap -> wait for convergence via RoutePolicy.status!
        k8s.upsert(
            "configmaps",
            "query-scheduler-params",
            {"data": {"params.json": json.dumps(decl_params)}},
            namespace="observability",
        )
        is_err, wait_res = mcp.call_tool(
            "rgnix_wait_ready",
            {
                "k8s_namespace": "observability",
                "route_policy": "query-node-policy",
                "expected_sha256": expected_decl_digest,
                "replicas": 1,
                "timeout_seconds": 20,
            },
        )
        check("mcp_wait_ready_k8s_status_converged", not is_err and wait_res.get("converged") is True, f"wait_res={wait_res}")

        # Also check CLI `rgnix rgl wait --k8s-namespace`
        cli_wait = subprocess.run(
            [
                BINARY,
                "rgl",
                "wait",
                "--k8s-namespace",
                "observability",
                "--route-policy",
                "query-node-policy",
                "--expected-sha256",
                expected_decl_digest,
                "--replicas",
                "1",
                "--timeout-seconds",
                "10",
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        check("cli_wait_k8s_single_channel", cli_wait.returncode == 0, cli_wait.stderr)

        # Verify live declarative dual-shadow mirroring + MirrorGuard + warmup staining!
        v1.clear()
        v2.clear()
        v3.clear()
        v3.set_fault(status_code=500)
        query = b'{"query_type":"dql_readonly","sql":"SELECT 1"}'
        status, _, body = http_req(
            http_port,
            "POST",
            "/api/v1/query",
            headers={
                "Host": "query.observability.test",
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Authorization": "Bearer super-secret-prod-jwt",
                "Cookie": "session=must-be-stripped",
                "X-Custom-Drop": "not-in-allowlist",
                "X-Workspace-Uuid": "ws-42",
            },
            body=query,
        )
        check("declarative_primary_200", status == 200)
        wait_for(lambda: len(v2.snapshot()) == 1 and len(v3.snapshot()) == 1, timeout=5.0, label="dual shadow delivery")

        p1 = v1.snapshot()[0]["headers"]
        s2 = v2.snapshot()[0]["headers"]
        s3 = v3.snapshot()[0]["headers"]
        pair_id = p1.get("x-rgnix-pair-id")
        check("pair_id_matches_across_primary_v2_v3", bool(pair_id) and s2.get("x-rgnix-pair-id") == pair_id and s3.get("x-rgnix-pair-id") == pair_id, f"p1={pair_id}, s2={s2.get('x-rgnix-pair-id')}, s3={s3.get('x-rgnix-pair-id')}")
        check("warmup_stained_during_warmup_window", p1.get("x-rgnix-warmup") == "true" and s2.get("x-rgnix-warmup") == "true" and s3.get("x-rgnix-warmup") == "true")
        check(
            "shadow_variants_and_versions_stained",
            p1.get("x-rgnix-exp-id") == "exp-e2e-200"
            and s2.get("x-rgnix-exp-id") == "exp-e2e-200"
            and s3.get("x-rgnix-exp-id") == "exp-e2e-200"
            and s2.get("x-rgnix-traffic-type") == "shadow"
            and s2.get("x-rgnix-variant") == "candidate-v2"
            and s2.get("x-rgnix-service-version") == "v1.59.2-opt1"
            and s3.get("x-rgnix-traffic-type") == "shadow"
            and s3.get("x-rgnix-variant") == "candidate-v3"
            and s3.get("x-rgnix-service-version") == "v1.59.2-opt2",
            f"p1={p1}, s2={s2}, s3={s3}",
        )
        mirror_hop = s2.get("x-rgnix-mirror-hop")
        check(
            "mirrorguard_allowheaders_and_secret_replacement",
            s2.get("authorization") == "Bearer observability-readonly-mirror-token"
            and "cookie" not in s2
            and "x-custom-drop" not in s2
            and s2.get("x-workspace-uuid") == "ws-42"
            and s2.get("x-rgnix-mirror-readonly") == "true"
            and s2.get("x-rgnix-mirror") == "true"
            and bool(mirror_hop),
            f"s2={s2}",
        )
        check("shadow_receives_exact_request_body", v2.snapshot()[0]["body"] == '{"query_type":"dql_readonly","sql":"SELECT 1"}')

        # A quick HTTP 500 is a delivered shadow, distinct from the timeout in scenario 4.
        primary = dict(variant="baseline", traffic_type="primary", warmup="true")
        shadow2 = dict(variant="candidate-v2", traffic_type="shadow", warmup="true")
        shadow3 = dict(variant="candidate-v3", traffic_type="shadow", warmup="true")
        expected = [("active", {}, 1)]
        for labels, result in [(primary, "2xx"), (shadow2, "2xx"), (shadow3, "5xx")]:
            expected.extend([
                ("requests_total", dict(labels, status_class=result), 1),
                ("request_duration_seconds_count", labels, 1),
                ("request_duration_seconds_bucket", dict(labels, le="+Inf"), 1),
                ("request_bytes_total", labels, len(query)),
                ("inflight", labels, 0),
            ])
        check_experiment_metrics("experiment_primary_and_dual_shadow_http_results", admin_port,
                                 decl_params["experiment_id"], expected)
        v3.set_fault()

        # The request is within the primary body limit but exceeds both mirrors' limits.
        large_query = json.dumps({"query_type": "dql_readonly", "padding": "x" * 1500}).encode()
        st, _, _ = http_req(http_port, "POST", "/api/v1/query",
                            headers={"Host": "query.observability.test", "Content-Type": "application/json"},
                            body=large_query)
        check_experiment_metrics("experiment_body_limit_drops_per_candidate", admin_port,
                                 decl_params["experiment_id"], [
            ("mirror_dropped_total", dict(shadow2, reason="body_limit"), 1),
            ("mirror_dropped_total", dict(shadow3, reason="body_limit"), 1),
            ("request_bytes_total", primary, len(query) + len(large_query)),
            ("request_duration_seconds_count", shadow2, 1),
            ("request_duration_seconds_count", shadow3, 1),
        ])
        check("experiment_drop_does_not_affect_primary", st == 200 and len(v2.snapshot()) == len(v3.snapshot()) == 1)

        # Untrusted client spoofing `X-Rgnix-Mirror: true` (without valid process hop token)
        # must have the header stripped before reaching primary and must NOT suppress mirroring.
        v1.clear()
        v2.clear()
        v3.clear()
        st, _, _ = http_req(
            http_port,
            "POST",
            "/api/v1/query",
            headers={"Host": "query.observability.test", "Content-Type": "application/json", "X-Rgnix-Mirror": "true"},
            body=b'{"query_type":"dql_readonly"}',
        )
        wait_for(
            lambda: len(v2.snapshot()) >= 1 and len(v3.snapshot()) >= 1,
            timeout=5.0,
            label="spoofed X-Rgnix-Mirror does not suppress mirroring",
        )
        v1_spoof_hdrs = v1.snapshot()[0]["headers"]
        check(
            "spoofed_mirror_header_stripped_and_does_not_suppress_mirror",
            st == 200
            and "x-rgnix-mirror" not in v1_spoof_hdrs
            and "x-rgnix-mirror-hop" not in v1_spoof_hdrs
            and len(v2.snapshot()) == 1
            and len(v3.snapshot()) == 1,
            f"st={st}, v1_hdrs={v1_spoof_hdrs}, v2={len(v2.snapshot())}, v3={len(v3.snapshot())}",
        )

        # Non-matching JSON, disallowed method, disallowed path, and genuine anti-self-mirror loop checks
        v1.clear()
        v2.clear()
        v3.clear()
        for method, path, hdrs, payload in [
            ("POST", "/api/v1/query", {"Host": "query.observability.test", "Content-Type": "application/json"}, b'{"query_type":"write_mutation"}'),
            ("DELETE", "/api/v1/query", {"Host": "query.observability.test"}, b""),
            ("POST", "/api/v1/other", {"Host": "query.observability.test", "Content-Type": "application/json"}, b'{"query_type":"dql_readonly"}'),
            ("POST", "/api/v1/query", {"Host": "query.observability.test", "Content-Type": "application/json", "X-Rgnix-Mirror": "true", "X-Rgnix-Mirror-Hop": mirror_hop}, b'{"query_type":"dql_readonly"}'),
        ]:
            st, _, _ = http_req(http_port, method, path, headers=hdrs, body=payload)
            check(f"guard_primary_succeeds_{method}_{path}", st == 200)
        time.sleep(0.3)
        check("guards_block_mutation_method_path_and_self_mirror", len(v1.snapshot()) == 4 and len(v2.snapshot()) == 0 and len(v3.snapshot()) == 0, f"v1={len(v1.snapshot())}, v2={len(v2.snapshot())}, v3={len(v3.snapshot())}")

        # Scenario 4: Fault injection on V3 (1.5s stall + 500) + 120 concurrent requests + live hot reload!
        v3.set_fault(delay_secs=1.5, status_code=500)
        # First update params with warmup_until in the past so post-warmup requests omit X-Rgnix-Warmup
        post_warmup_params = copy.deepcopy(decl_params)
        post_warmup_params["warmup_until"] = rfc3339_offset(-60)
        k8s.upsert(
            "configmaps",
            "query-scheduler-params",
            {"data": {"params.json": json.dumps(post_warmup_params)}},
            namespace="observability",
        )
        # Wait until a probe request has no x-rgnix-warmup header
        def post_warmup_active():
            v1.clear()
            st, _, _ = http_req(
                http_port,
                "POST",
                "/api/v1/query",
                headers={"Host": "query.observability.test", "Content-Type": "application/json"},
                body=b'{"query_type":"dql_readonly"}',
            )
            recs = v1.snapshot()
            return st == 200 and recs and "x-rgnix-warmup" not in recs[-1]["headers"]

        wait_for(post_warmup_active, timeout=10.0, label="post-warmup reload")
        check("post_warmup_removes_warmup_stain", True)

        v1.clear()
        v2.clear()
        v3.clear()
        latencies = []
        errors = []
        stress_count = 120

        def send_one(idx):
            t0 = time.monotonic()
            st, _, body = http_req(
                http_port,
                "POST",
                "/api/v1/query",
                headers={
                    "Host": "query.observability.test",
                    "Content-Type": "application/json",
                    "X-Workspace-Uuid": f"ws-{idx % 10}",
                },
                body=b'{"query_type":"dql_readonly"}',
                timeout=3.0,
            )
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            if st != 200 or b"query-v1" not in body:
                return (False, elapsed_ms, f"idx={idx} status={st}")
            return (True, elapsed_ms, None)

        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
            futs = [pool.submit(send_one, i) for i in range(stress_count)]
            for fut in concurrent.futures.as_completed(futs):
                ok, ms, err = fut.result()
                latencies.append(ms)
                if not ok:
                    errors.append(err)

        latencies.sort()
        p99 = latencies[int(len(latencies) * 0.99)]
        check("concurrent_stress_zero_primary_errors", len(errors) == 0, f"errors={errors[:5]}")
        check("shadow_stall_never_blocks_primary_p99", p99 < 350.0, f"primary p99={p99:.1f}ms (v3 stalled 1500ms)")
        wait_for(lambda: len(v2.snapshot()) >= 10, timeout=5.0, label="v2 healthy shadows under v3 fault")
        check("v2_receives_shadows_despite_v3_faults", len(v2.snapshot()) >= 10, f"v2={len(v2.snapshot())}")
        v3.set_fault(delay_secs=0.0, status_code=200)
        # Wait past mirrorGuard.timeout (400ms) so timed-out v3 tasks release all semaphore permits,
        # then verify zero permit leaks by sending 5 fresh requests and expecting all 5 shadows on v2 & v3.
        time.sleep(0.7)
        v2.clear()
        v3.clear()
        for _ in range(5):
            st, _, _ = http_req(
                http_port,
                "POST",
                "/api/v1/query",
                headers={"Host": "query.observability.test", "Content-Type": "application/json"},
                body=b'{"query_type":"dql_readonly"}',
            )
            check("post_fault_recovery_primary_200", st == 200)
        wait_for(lambda: len(v2.snapshot()) == 5 and len(v3.snapshot()) == 5, timeout=5.0, label="zero permit leak after shadow timeout storm")
        check("mirror_permits_fully_recovered_after_timeout_storm", True)
        check_experiment_metrics("experiment_post_warmup_timeout_and_gauge_recovery", admin_port,
                                 decl_params["experiment_id"], [
            ("requests_total", dict(primary, warmup="false", status_class="2xx"), lambda n: n >= stress_count),
            ("requests_total", dict(shadow3, warmup="false", status_class="timeout"), lambda n: n > 0),
            ("requests_total", dict(shadow3, warmup="false", status_class="2xx"), lambda n: n >= 5),
            *(("inflight", dict(labels, warmup="false"), 0) for labels in (primary, shadow2, shadow3)),
        ])

        # Switch live from declarative rules to RGL mode (remove `rules`, set `mode: rgl_shadow`)
        rgl_params = {
            "enabled": True,
            "expires_at": exp_ts,
            "experiment_id": "exp-e2e-rgl",
            "mode": "rgl_shadow",
        }
        k8s.upsert(
            "configmaps",
            "query-scheduler-params",
            {"data": {"params.json": json.dumps(rgl_params)}},
            namespace="observability",
        )
        def rgl_mode_active():
            v2.clear()
            v3.clear()
            st, _, _ = http_req(
                http_port,
                "POST",
                "/api/v1/query",
                headers={"Host": "query.observability.test", "Content-Type": "application/json"},
                body=b'{"query_type":"dql_readonly"}',
            )
            time.sleep(0.15)
            return st == 200 and len(v2.snapshot()) == 1 and len(v3.snapshot()) == 0

        wait_for(rgl_mode_active, timeout=10.0, label="live switch declarative -> RGL")
        check("live_switch_declarative_to_rgl_mode", True)
        check_experiment_metrics("experiment_new_id_after_configmap_change", admin_port,
                                 rgl_params["experiment_id"], [
            ("active", {}, 1),
            ("requests_total", dict(primary, warmup="false", status_class="2xx"), lambda n: n > 0),
            ("requests_total", dict(shadow2, warmup="false", status_class="2xx"), lambda n: n > 0),
        ])
        check("experiment_retired_id_pruned", wait_for(
            lambda: not experiment_samples(admin_port, decl_params["experiment_id"]), label="old experiment retired"))

        # Check Prometheus `/metrics` low-cardinality invariant + mirror metrics
        m_status, _, m_body = http_req(admin_port, "GET", "/metrics")
        metrics_text = m_body.decode("utf-8", errors="replace")
        check("prometheus_metrics_200", m_status == 200)
        check("prometheus_has_mirror_results_metric", "rgnix_mirror_requests_total" in metrics_text)
        check(
            "prometheus_strict_low_cardinality_no_pair_id_or_commit",
            all(field not in metrics_text for field in ("pair_id=", "git_commit=", "trace_id=", "agent_task_id=",
                                                       "a82b37f", "spoofed-evil", "fake-pair", pair_id)),
        )

        # Check OTLP receiver got real experiment attributes (traces / logs)
        wait_for(
            lambda: b"rgnix.exp.id" in otlp.combined_bytes() and b"rgnix.pair_id" in otlp.combined_bytes(),
            timeout=10.0,
            label="OTLP trace/log experiment attributes",
        )
        otlp_blob = otlp.combined_bytes()
        check(
            "otlp_exports_experiment_staining_attributes",
            b"rgnix.exp.id" in otlp_blob
            and b"exp-e2e-200" in otlp_blob
            and b"rgnix.variant" in otlp_blob
            and b"rgnix.pair_id" in otlp_blob
            and b"rgnix.traffic_type" in otlp_blob,
        )

        # Scenario 5a: Emergency Stop via params.json `enabled: false`
        k8s.upsert(
            "configmaps",
            "query-scheduler-params",
            {"data": {"params.json": json.dumps({"enabled": False, "experiment_id": rgl_params["experiment_id"], "mode": "rgl_shadow"})}},
            namespace="observability",
        )
        def stop_effective():
            v2.clear()
            st, _, _ = http_req(
                http_port,
                "POST",
                "/api/v1/query",
                headers={"Host": "query.observability.test", "Content-Type": "application/json"},
                body=b'{"query_type":"dql_readonly"}',
            )
            time.sleep(0.15)
            return st == 200 and len(v2.snapshot()) == 0

        wait_for(stop_effective, timeout=10.0, label="params enabled=false kill switch")
        check("emergency_stop_params_enabled_false", True)
        check("experiment_disabled_id_pruned", wait_for(
            lambda: not experiment_samples(admin_port, rgl_params["experiment_id"]), label="disabled experiment retired"))

        # Scenario 5b: Re-enable params.json, then verify Platform Kill Switch on Gateway annotation overrides it!
        k8s.upsert(
            "configmaps",
            "query-scheduler-params",
            {"data": {"params.json": json.dumps(rgl_params)}},
            namespace="observability",
        )
        wait_for(rgl_mode_active, timeout=10.0, label="re-enable before platform kill switch")

        gw_obj = k8s.get("gateways", "edge", namespace="edge")
        gw_obj.setdefault("metadata", {}).setdefault("annotations", {})["rgnix.io/experiments-disabled"] = "true"
        k8s.upsert("gateways", "edge", gw_obj, namespace="edge")
        wait_for(stop_effective, timeout=10.0, label="Gateway annotation kill switch")
        check("platform_kill_switch_overrides_enabled_true", True)

        # Preserve the old status across the spec edit, as the API server does.
        rp = k8s.get("routepolicies", "query-node-policy", namespace="observability")
        old_digest = rp["status"]["observedScriptDigest"]
        assert rp["status"]["observedParamsDigest"]
        rp["metadata"]["generation"] = 2
        del rp["spec"]["script"]
        k8s.upsert("routepolicies", "query-node-policy", rp, namespace="observability")

        def scriptless_converged(generation):
            status = k8s.get("routepolicies", "query-node-policy", namespace="observability")["status"]
            return (any(c["type"] == "rgnix.io/Converged" and c["status"] == "True"
                        and c["observedGeneration"] == generation for c in status["ancestors"][0]["conditions"])
                    and "observedScriptDigest" not in status and "observedParamsDigest" not in status)

        wait_for(lambda: scriptless_converged(2), timeout=12, label="removed script and params cleared from status")
        stale_wait = subprocess.run(
            [BINARY, "rgl", "wait", "--k8s-namespace", "observability", "--route-policy",
             "query-node-policy", "--expected-sha256", old_digest, "--timeout-seconds", "1"],
            env=env, capture_output=True, text=True, timeout=6,
        )
        check("removed_script_no_longer_converges", stale_wait.returncode != 0
              and "timed out" in stale_wait.stderr, stale_wait.stderr)

        for family, address in [("IPv4", "127.0.0.1"), ("IPv6", "::1")]:
            k8s.upsert("endpointslices", "edge-" + family.lower(), {
                "metadata": {"labels": {"kubernetes.io/service-name": "edge"}},
                "addressType": family, "ports": [{"port": 80}],
                "endpoints": [{"addresses": [address], "conditions": {"ready": True},
                               "targetRef": {"kind": "Pod", "uid": "one-dual-stack-pod"}}],
            }, namespace="edge")

        def apply_defense(ref):
            manifest = root / "defense.json"
            manifest.write_text(json.dumps({
                "apiVersion": "rgnix.io/v1beta1", "kind": "SecurityPolicy",
                "metadata": {"namespace": "observability", "name": "query-defense"},
                "spec": {"targetRefs": [{"group": "gateway.networking.k8s.io",
                                         "kind": "HTTPRoute", "name": "query-node"}],
                         "mode": "observe", "deception": {"honeypotBackendRef": ref}},
            }))
            return subprocess.run(
                [BINARY, "defense", "apply", "--file", str(manifest), "--wait",
                 "--replicas", "1", "--timeout-seconds", "8"],
                env=env, capture_output=True, text=True, timeout=14,
            )

        rejected = apply_defense({"namespace": "observability", "name": "missing", "port": 8080})
        check("defense_wait_rejects_unresolved_service",
              rejected.returncode != 0 and "rejected" in rejected.stderr, rejected.stderr)
        applied = apply_defense({"name": "query-v1", "port": 8080})
        check("defense_wait_recovers_with_implicit_namespace", applied.returncode == 0 and gateway_ready(), applied.stderr)
        result = json.loads(applied.stdout)
        convergence = result["convergence"]
        check("defense_wait_confirms_declaration_and_single_dual_stack_pod",
              convergence["ready_replicas"] == 1 and
              convergence["observed_declared_digest"] == result["apply"]["new_sha256"]
              and convergence["observed_declared_digest"] != convergence["observed_defense_digest"])

        # Move live traffic to V2 without any script. Hold one response to observe
        # a nonzero gauge deterministically, then verify one completion and release.
        rp = k8s.get("routepolicies", "query-node-policy", namespace="observability")
        rp["metadata"]["generation"] = 3
        rp["spec"]["traffic"].update(
            # maxExperimentTtl still applies after removing the params ConfigMap.
            revision="rev-canary", experimentId="exp-canary", expiresAt=exp_ts,
            backends=[{"service": "query-v1:8080", "weight": 0}, {"service": "query-v2:8080", "weight": 100}],
            # Without a fallback, the highest-weight backend is the baseline.
            rollback={"fallback": "query-v1:8080", "minRequests": 100, "errorPercent": 50, "windowSeconds": 60},
        )
        k8s.upsert("routepolicies", "query-node-policy", rp, namespace="observability")
        gw_obj["metadata"]["annotations"].pop("rgnix.io/experiments-disabled")
        k8s.upsert("gateways", "edge", gw_obj, namespace="edge")
        canary = dict(variant="candidate-v2", traffic_type="canary", warmup="false")

        def canary_request():
            return http_req(http_port, "POST", "/api/v1/query", body=query, timeout=10,
                            headers={"Host": "query.observability.test", "Content-Type": "application/json"})

        def canary_ready():
            status, _, body = canary_request()
            if status != 200:
                route = k8s.get("httproutes", "query-node", namespace="observability")
                raise AssertionError(f"canary HTTP {status}, route status: {route.get('status')}")
            response = json.loads(body)
            return response["backend"] == "query-v2" and response["traffic_type"] == "canary"

        wait_for(canary_ready, label="live V2 canary")
        v2.set_fault(status_code=503)
        v2.release_response.clear()
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(canary_request)
            try:
                check_experiment_metrics("experiment_live_canary_inflight", admin_port, "exp-canary",
                                         [("inflight", canary, 1)])
            finally:
                v2.release_response.set()
            check("experiment_canary_delivers_candidate_result", pending.result()[0] == 503)
        check_experiment_metrics("experiment_canary_status_and_release", admin_port, "exp-canary", [
            ("requests_total", dict(canary, status_class="5xx"), 1),
            ("inflight", canary, 0),
        ])

        # Reset the downstream connection while the backend is holding headers.
        # The dispatch future is dropped instead of returning an HTTP response.
        v2.set_fault()
        v2.release_response.clear()
        client = http.client.HTTPConnection("127.0.0.1", http_port, timeout=5)
        before_abort = len(v2.snapshot())
        try:
            client.request("POST", "/api/v1/query", body=query,
                           headers={"Host": "query.observability.test", "Content-Type": "application/json"})
            wait_for(lambda: len(v2.snapshot()) > before_abort, timeout=5, label="canary waiting for headers")
            client.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            client.close()
            check_experiment_metrics("experiment_cancelled_canary_released_once", admin_port, "exp-canary", [
                ("requests_total", dict(canary, status_class="cancelled"), 1),
                ("inflight", canary, 0),
            ])
        finally:
            client.close()
            v2.release_response.set()

        # Distinguish a real HTTP 503 from failure to select any ready endpoint.
        ep = k8s.get("endpointslices", "query-v2-ep", namespace="observability")
        ep["endpoints"] = []
        k8s.upsert("endpointslices", "query-v2-ep", ep, namespace="observability")
        wait_for(lambda: canary_request()[0] == 503, label="no ready V2 endpoint")
        check_experiment_metrics("experiment_canary_no_ready_endpoint", admin_port, "exp-canary", [
            ("requests_total", dict(canary, status_class="5xx"), 1),
            ("requests_total", dict(canary, status_class="error"), 1),
            ("inflight", canary, 0),
        ])

        # Scenario 6: Verify `rgnix_wait_ready` fails fast when RoutePolicy.status reports AutoRollbackActive.
        # Readiness ignores stale status. Let the controller publish the canary generation
        # before stopping it so it cannot overwrite the synthetic rollback below.
        wait_for(lambda: scriptless_converged(3), label="canary RoutePolicy status")
        gw_proc.terminate()
        try:
            gw_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            gw_proc.kill()
            gw_proc.wait(timeout=3)
        gw_proc = None

        k8s.update_status(
            "routepolicies",
            "query-node-policy",
            "observability",
            {
                "rollbackActive": True,
                "rollbackReason": "candidate error rate 12.4% exceeded 5%",
            },
        )
        is_err, rb_res = mcp.call_tool(
            "rgnix_wait_ready",
            {
                "k8s_namespace": "observability",
                "route_policy": "query-node-policy",
                "expected_sha256": "deadbeef",
                "replicas": 1,
                "timeout_seconds": 5,
            },
        )
        check(
            "mcp_wait_ready_fails_fast_on_auto_rollback",
            is_err and "auto-rollback" in str(rb_res).lower(),
            f"is_err={is_err}, res={rb_res}",
        )

        print(f"\nALL {len(RESULTS)} AGENT-NATIVE GATEWAY E2E STABILITY CHECKS PASSED!", flush=True)
    except Exception:
        log_path = root / "gateway.log"
        if log_path.exists():
            print("\n=== GATEWAY LOG ===", file=sys.stderr)
            print(log_path.read_text()[-8000:], file=sys.stderr, flush=True)
        raise
    finally:
        if mcp is not None:
            mcp.close()
        if gw_proc is not None:
            gw_proc.terminate()
            try:
                gw_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                gw_proc.kill()
                gw_proc.wait(timeout=3)
        k8s.close()
        otlp.close()
        v1.close()
        v2.close()
        v3.close()
        tmp_ctx.cleanup()


if __name__ == "__main__":
    main()

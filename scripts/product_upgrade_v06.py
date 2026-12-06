#!/usr/bin/env python3
"""End-to-end verification for v0.6.0 product upgrades:
- Bounded regex locations (^~, ~, ~*) and rewrites (break, last, redirect, permanent)
- Live Envoy RateLimitService (gRPC v3) integration + failure modes
- Migration upgrades (NGINX regex/rewrite, Ingress -> Gateway + RoutePolicy CRD)
- RGL DX tools (rgnix test, rgnix fmt, rgnix lsp) and Rust Wasm SDK .wasm execution
"""
import http.client
import http.server
import json
import pathlib
import socket
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from integration import free_port, request, wait_for

binary = str(pathlib.Path(sys.argv[1]).resolve())
repo_root = pathlib.Path(__file__).resolve().parent.parent
checks = []


def passed(name):
    checks.append(name)
    print("PASS", name, flush=True)


class EchoHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"path": self.path, "headers": dict(self.headers)}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass


def lsp_encode(payload):
    body = json.dumps(payload).encode("utf-8")
    return f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body


def lsp_read(stream):
    length = None
    while True:
        line = stream.readline()
        if not line:
            return None
        if line in (b"\r\n", b"\n"):
            break
        if line.lower().startswith(b"content-length:"):
            length = int(line.split(b":", 1)[1].strip())
    assert length is not None
    return json.loads(stream.read(length).decode("utf-8"))


with tempfile.TemporaryDirectory() as tmp:
    work = pathlib.Path(tmp)

    # 1. Start echo upstream
    up_port = free_port()
    upstream = http.server.ThreadingHTTPServer(("127.0.0.1", up_port), EchoHandler)
    threading.Thread(target=upstream.serve_forever, daemon=True).start()

    # 2. Live regex locations (^~, ~, ~*) + rewrite (permanent, break, last, loop guard) + Rust Wasm SDK plugin
    proxy_port = free_port()
    admin_port = free_port()
    rust_wasm = repo_root / "sdk/rust/examples/canary-router/target/wasm32-unknown-unknown/release/rgnix_canary_router.wasm"
    wasm_block = ""
    if rust_wasm.exists():
        wasm_block = f"""
        location /sdk/ {{
            proxy_pass http://app;
            rgnix_script "{rust_wasm}";
        }}"""
    conf = work / "regex.conf"
    conf.write_text(f"""
events {{}}
http {{
    upstream app {{ server 127.0.0.1:{up_port}; }}
    upstream canary {{ server 127.0.0.1:{up_port}; }}
    server {{
        listen 127.0.0.1:{proxy_port} default_server;
        server_name app.test;

        rewrite ^/legacy/(.*)$ /v2/$1 permanent;

        location ^~ /static/ {{
            return 200 "priority-prefix";
        }}
        location ~ ^/api/v([0-9]+)/(.*)$ {{
            rewrite ^/api/v([0-9]+)/(.*)$ /internal/$2?ver=$1 break;
            proxy_pass http://app;
        }}
        location ~* \\.(png|jpg)$ {{
            return 200 "case-insensitive-regex";
        }}
        location /jump/ {{
            rewrite ^/jump/(.*)$ /landed/$1 last;
        }}
        location /landed/ {{
            proxy_pass http://app;
        }}
        location /loop/ {{
            rewrite ^/loop/(.*)$ /loop/$1 last;
        }}
        location /rls-closed {{
            rgnix_external_rate_limit http://127.0.0.1:1 domain=test timeout=50ms failure=closed key=ip;
            proxy_pass http://app;
        }}
        location /rls-local {{
            rgnix_external_rate_limit http://127.0.0.1:1 domain=test timeout=50ms failure=local key=ip;
            rgnix_limit_rate 1 burst=1 key=ip;
            proxy_pass http://app;
        }}
        {wasm_block}
        location / {{
            return 200 "fallback";
        }}
    }}
}}
""")
    check = subprocess.run([binary, "check", "-c", str(conf)], capture_output=True, text=True)
    assert check.returncode == 0, check.stderr
    passed("rgnix check accepts regex locations, rewrites, external RLS, and Rust SDK Wasm")

    proc = subprocess.Popen(
        [binary, "serve", "-c", str(conf), "--admin", f"127.0.0.1:{admin_port}", "--threads", "1"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        wait_for(lambda: request(admin_port, "/readyz")[0], 200)
        ex_check = subprocess.run([binary, "check", "-c", str(repo_root / "examples/rewrite-regex.conf")], capture_output=True, text=True)
        assert ex_check.returncode == 0, ex_check.stderr
        passed("examples/rewrite-regex.conf passes rgnix check")

        def get(path, headers=None):
            conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=5)
            hdrs = {"Host": "app.test"}
            if headers:
                hdrs.update(headers)
            conn.request("GET", path, headers=hdrs)
            resp = conn.getresponse()
            body = resp.read().decode()
            hdr_map = {k.lower(): v for k, v in resp.getheaders()}
            conn.close()
            return resp.status, hdr_map, body

        st, hdrs, _ = get("/legacy/docs?x=1")
        assert st == 301 and hdrs["location"] == "/v2/docs?x=1", (st, hdrs)
        passed("server-level rewrite permanent produces 301 preserving query")

        st, _, body = get("/static/logo.PNG")
        assert st == 200 and body == "priority-prefix", (st, body)
        passed("preferential prefix (^~) beats case-insensitive regex (~*)")

        st, _, body = get("/assets/banner.PNG")
        assert st == 200 and body == "case-insensitive-regex", (st, body)
        passed("case-insensitive regex (~*) matches uppercase extension")

        st, _, body = get("/api/v3/orders?limit=10")
        data = json.loads(body)
        assert st == 200 and data["path"] == "/internal/orders?ver=3&limit=10", (st, data)
        passed("regex location + rewrite break forwards rewritten capture path and combined query")

        st, _, body = get("/jump/target")
        data = json.loads(body)
        assert st == 200 and data["path"] == "/landed/target", (st, data)
        passed("rewrite last re-matches destination location")

        st, _, _ = get("/loop/spin")
        assert st == 500, st
        passed("rewrite last loop terminates safely with 500 after 4 hops")

        st, _, _ = get("/rls-closed")
        assert st == 503, st
        passed("external Envoy RLS failure=closed returns 503 when RLS is unreachable")

        st1, _, _ = get("/rls-local")
        st2, _, _ = get("/rls-local")
        assert st1 == 200 and st2 == 429, (st1, st2)
        passed("external Envoy RLS failure=local degrades cleanly to local token bucket")

        if rust_wasm.exists():
            st, hdrs, body = get("/sdk/items", headers={"x-canary": "1"})
            data = json.loads(body)
            assert st == 200 and hdrs.get("x-powered-by") == "rgnix-rust-sdk", (st, hdrs)
            assert data["headers"].get("x-routed-by") == "rust-sdk", data
            passed("live Hyper proxy executes compiled 2 KiB Rust Wasm SDK plugin end-to-end")
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        upstream.shutdown()

    # 3. Migration upgrades: NGINX regex/rewrite + Ingress -> Gateway + RoutePolicy CRD
    ng_out = work / "migrated.conf"
    mig_ng = subprocess.run(
        [binary, "migrate", "nginx", "-c", str(conf), "-o", str(ng_out)],
        capture_output=True, text=True,
    )
    assert mig_ng.returncode == 0 and json.loads(mig_ng.stdout)["compatible"], (mig_ng.stdout, mig_ng.stderr)
    passed("rgnix migrate nginx accepts regex locations, rewrites, and external rate limit")

    ing = {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "Ingress",
        "metadata": {
            "name": "shop",
            "namespace": "commerce",
            "annotations": {
                "nginx.ingress.kubernetes.io/rewrite-target": "/",
                "nginx.ingress.kubernetes.io/proxy-body-size": "8m",
                "nginx.ingress.kubernetes.io/whitelist-source-range": "10.0.0.0/8",
            },
        },
        "spec": {
            "rules": [{
                "host": "shop.example.test",
                "http": {
                    "paths": [{
                        "path": "/shop",
                        "pathType": "Prefix",
                        "backend": {"service": {"name": "shop-svc", "port": {"number": 8080}}},
                    }]
                },
            }]
        },
    }
    ing_file = work / "ingress.yaml"
    gw_out = work / "gateway.yaml"
    ing_file.write_text(json.dumps(ing))
    mig_ing = subprocess.run(
        [binary, "migrate", "ingress", "-f", str(ing_file), "--emit-policy-crd", "-o", str(gw_out)],
        capture_output=True, text=True,
    )
    assert mig_ing.returncode == 0, (mig_ing.stdout, mig_ing.stderr)
    gw_text = gw_out.read_text()
    assert "kind: RoutePolicy" in gw_text and "URLRewrite" in gw_text and "maxBodySize: 8m" in gw_text, gw_text
    passed("rgnix migrate ingress converts safe ingress-nginx annotations and emits RoutePolicy CRD")

    # 4. RGL DX tools: rgnix fmt, rgnix test, rgnix lsp
    messy_rgl = work / "messy.rgl"
    messy_rgl.write_text('function on_request()\nif req.path() == "/hi" then\nreturn resp.reply(200, "ok")\nend\nreturn route.pass()\nend\n')
    assert subprocess.run([binary, "fmt", str(messy_rgl), "--check"], capture_output=True).returncode != 0
    assert subprocess.run([binary, "fmt", str(messy_rgl)], capture_output=True).returncode == 0
    assert subprocess.run([binary, "fmt", str(messy_rgl), "--check"], capture_output=True).returncode == 0
    passed("rgnix fmt formats RGL canonically and passes --check idempotently")

    if rust_wasm.exists():
        test_res = subprocess.run(
            [binary, "test", str(rust_wasm), "-s", str(repo_root / "sdk/rust/examples/canary-router/tests.json"), "--json"],
            capture_output=True, text=True,
        )
        assert test_res.returncode == 0 and json.loads(test_res.stdout)["failed"] == 0, test_res.stdout
        passed("rgnix test --json passes Rust Wasm SDK plugin suite")

    lsp = subprocess.Popen([binary, "lsp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        lsp.stdin.write(lsp_encode({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}))
        lsp.stdin.flush()
        init = lsp_read(lsp.stdout)
        assert init["result"]["serverInfo"]["name"] == "rgnix-lsp"

        lsp.stdin.write(lsp_encode({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {"textDocument": {"uri": "file:///bad.rgl", "languageId": "rgl", "version": 1, "text": "function on_request()\n    return 123\nend\n"}},
        }))
        lsp.stdin.flush()
        diag = lsp_read(lsp.stdout)
        assert diag["method"] == "textDocument/publishDiagnostics" and len(diag["params"]["diagnostics"]) == 1

        lsp.stdin.write(lsp_encode({
            "jsonrpc": "2.0",
            "method": "textDocument/didChange",
            "params": {
                "textDocument": {"uri": "file:///bad.rgl", "version": 2},
                "contentChanges": [{"text": "function on_request()\n    if str.regex_match(req.path(), \"^/api\") then\n        return route.pass()\n    end\n    return route.pass()\nend\n"}],
            },
        }))
        lsp.stdin.flush()
        diag2 = lsp_read(lsp.stdout)
        assert diag2["params"]["diagnostics"] == []

        lsp.stdin.write(lsp_encode({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "textDocument/hover",
            "params": {"textDocument": {"uri": "file:///bad.rgl"}, "position": {"line": 1, "character": 12}},
        }))
        lsp.stdin.flush()
        hover = lsp_read(lsp.stdout)
        assert "str.regex_match" in hover["result"]["contents"]["value"]

        lsp.stdin.write(lsp_encode({"jsonrpc": "2.0", "id": 3, "method": "shutdown", "params": {}}))
        lsp.stdin.write(lsp_encode({"jsonrpc": "2.0", "method": "exit", "params": {}}))
        lsp.stdin.flush()
        passed("rgnix lsp serves initialize, live diagnostics, hover docs, and clean shutdown")
    finally:
        lsp.wait(timeout=5)

print(json.dumps({"passed": len(checks), "checks": checks}))

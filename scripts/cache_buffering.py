#!/usr/bin/env python3
"""Proxy cache/buffering wire regressions, optionally against the local NGINX binary."""
import argparse
import collections
import concurrent.futures
import contextlib
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import signal
import ssl
import gzip
import socket
import subprocess
import tempfile
import threading
import time
from urllib.parse import urlsplit

from integration import certificate, free_ports

# HTTP Date has second precision. A response crossing a second boundary can
# already have an apparent age of one second when the cache stores it.
SHORT_TTL = 2


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    counts = collections.Counter()
    failed = set()
    finished = {}
    vary_field = None
    pin_vary_field = None
    lock = threading.Lock()

    def log_message(self, *_):
        pass

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        path = urlsplit(self.path).path
        uploaded = self.rfile.read(int(self.headers.get("Content-Length", "0"))) if self.command == "GET" else b""
        with self.lock:
            self.counts[self.path] += 1
            count = self.counts[self.path]
        if path.startswith("/buffer/"):
            self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 8192)
            self.send_response(200)
            self.send_header("Content-Length", str(8 * 1024 * 1024))
            if "override" in path:
                self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
            try:
                for _ in range(128):
                    self.wfile.write(b"b" * 65536)
                self.wfile.flush()
                self.finished[self.path].set()
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        if path in ["/lock", "/lock-refresh", "/lock-refresh-stale"]:
            time.sleep(0.2)
        if path == "/lock-timeout":
            time.sleep(0.35)
        if path == "/stale-error" and path in self.failed:
            self.close_connection = True
            return
        status = 503 if path in self.failed else 200
        body = f"{self.path}|{count}|{self.headers.get('Accept-Language', '')}|{self.headers.get('Authorization', '')}|{self.headers.get('Cookie', '')}".encode() + b"|" + uploaded
        if path == "/edited" and self.headers.get("Range") == "bytes=0-2":
            status, body = 206, body[:3]
        if path == "/compressed":
            body = b"z" * (128 * 1024)
        if path in ["/cache-pin", "/cache-timeout"]:
            body = bytes([64 + count % 26]) * (8 * 1024 * 1024)
        if path in ["/empty", "/empty-accel"]:
            body = b""
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body) + (100 if path == "/truncated" else 0)))
        if path == "/vary":
            self.send_header("Vary", "Accept-Language")
        if path == "/vary-change":
            # Slow-reader cases can outlive the default TTL before the restart check.
            self.send_header("Cache-Control", "max-age=3600")
            if self.vary_field:
                self.send_header("Vary", self.vary_field)
        if path == "/cache-pin" and self.pin_vary_field:
            self.send_header("Vary", self.pin_vary_field)
        if path == "/vary-star":
            self.send_header("Vary", "*")
        if path == "/set-cookie":
            self.send_header("Set-Cookie", "session=private")
        if path in ["/private", "/no-store", "/no-cache"]:
            self.send_header("Cache-Control", path[1:])
        if path in ["/expiry", "/stale", "/stale-error"]:
            self.send_header("Cache-Control", f"max-age={SHORT_TTL}")
        if path in ["/lock-refresh", "/lock-refresh-stale"]:
            self.send_header("Cache-Control", f"max-age={SHORT_TTL}" if count == 1 else "max-age=60")
        if path == "/no-cache-header":
            self.send_header("X-No-Cache", "1")
        if path in ["/accel-zero", "/empty-accel"]:
            self.send_header("X-Accel-Expires", "0")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
            self.wfile.flush()
        if path == "/truncated":
            self.close_connection = True

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", "0")))
        self.do_GET()


def fetch(address, path, headers=None, method="GET", body=None, tls=False):
    connection = http.client.HTTPSConnection("127.0.0.1", address, timeout=10, context=ssl._create_unverified_context()) if tls else http.client.HTTPConnection("127.0.0.1", address, timeout=10)
    with contextlib.closing(connection) as client:
        client.request(method, path, body=body, headers={"Host": "cache.test", **(headers or {})})
        response = client.getresponse()
        return response.status, {k.lower(): v for k, v in response.getheaders()}, response.read()


def wait_ready(address, process):
    until = time.monotonic() + 15
    while time.monotonic() < until:
        if process.poll() is not None:
            raise AssertionError(f"proxy exited {process.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", address), timeout=0.1):
                return
        except OSError:
            time.sleep(0.03)
    raise AssertionError("proxy did not listen")


def h2_requests(address, path):
    from h2.config import H2Configuration
    from h2.connection import H2Connection
    from h2.events import DataReceived, ResponseReceived, StreamEnded
    results = []
    with socket.create_connection(("127.0.0.1", address), timeout=5) as sock:
        connection = H2Connection(config=H2Configuration(client_side=True, header_encoding="utf-8"))
        connection.initiate_connection()
        sock.sendall(connection.data_to_send())
        for stream in [1, 3]:
            connection.send_headers(stream, [(":method", "GET"), (":scheme", "http"), (":authority", "cache.test"), (":path", path)], end_stream=True)
            sock.sendall(connection.data_to_send())
            headers, body, ended = {}, bytearray(), False
            while not ended:
                data = sock.recv(65536)
                assert data, "HTTP/2 connection closed before response"
                for event in connection.receive_data(data):
                    if isinstance(event, ResponseReceived) and event.stream_id == stream:
                        headers = dict(event.headers)
                    if isinstance(event, DataReceived):
                        connection.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                        if event.stream_id == stream:
                            body.extend(event.data)
                    if isinstance(event, StreamEnded) and event.stream_id == stream:
                        ended = True
                outgoing = connection.data_to_send()
                if outgoing:
                    sock.sendall(outgoing)
            results.append((headers, bytes(body)))
    return results


async def h3_requests(address):
    import asyncio
    import ssl
    from aioquic.asyncio import connect, QuicConnectionProtocol
    from aioquic.h3.connection import H3Connection
    from aioquic.h3.events import DataReceived, HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration

    class Client(QuicConnectionProtocol):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.http = H3Connection(self._quic)
            self.pending = {}

        def quic_event_received(self, event):
            for item in self.http.handle_event(event):
                if isinstance(item, (HeadersReceived, DataReceived)) and item.stream_id in self.pending:
                    future, headers, body = self.pending[item.stream_id]
                    if isinstance(item, HeadersReceived):
                        headers.update((k.decode(), v.decode()) for k, v in item.headers)
                    else:
                        body.extend(item.data)
                    if item.stream_ended and not future.done():
                        future.set_result((headers, bytes(body)))
            # aioquic 1.3 may omit its HTTP end event for FIN after a GREASE frame.
            if getattr(event, "end_stream", False) and event.stream_id in self.pending:
                future, headers, body = self.pending[event.stream_id]
                if headers and not future.done():
                    future.set_result((headers, bytes(body)))

        async def get(self, data=None):
            stream = self._quic.get_next_available_stream_id()
            future = asyncio.get_running_loop().create_future()
            self.pending[stream] = (future, {}, bytearray())
            headers = [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"cache.test"), (b":path", b"/h3-cache")]
            if data is not None:
                headers.append((b"content-length", str(len(data)).encode()))
            self.http.send_headers(stream, headers, end_stream=data is None)
            if data is not None:
                self.http.send_data(stream, data, end_stream=True)
            self.transmit()
            try:
                return await asyncio.wait_for(future, 5)
            finally:
                self.pending.pop(stream, None)

    configuration = QuicConfiguration(is_client=True, alpn_protocols=["h3"], server_name="cache.test", verify_mode=ssl.CERT_NONE)
    async with connect("127.0.0.1", address, configuration=configuration, create_protocol=Client) as client:
        return [await client.get(), await client.get(), await client.get(b"hello"), await client.get()]


def run(binary, nginx, output, http3=False):
    results = []
    def check(name, condition):
        if not condition:
            raise AssertionError(name)
        results.append({"name": name, "passed": True})
        print(f"PASS {name}", flush=True)

    with tempfile.TemporaryDirectory(prefix="rgnix-cache-qa-") as temporary:
        root = Path(temporary)
        address, admin, tls_address, h2_address = free_ports(4)
        if not nginx:
            h2_address = address
        tls_server = ""
        if http3:
            certificate(root, 1, names=("cache.test", "localhost"))
            tls_server = f"""server {{
                listen 127.0.0.1:{tls_address} ssl; server_name cache.test;
                ssl_certificate {root}/cert.pem; ssl_certificate_key {root}/key.pem;
                http2 on; http3 on; proxy_cache qa; proxy_cache_valid 200 1m;
                add_header X-Cache $upstream_cache_status always;
                location / {{ proxy_pass http://127.0.0.1:UPSTREAM; }}
            }}"""
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin)
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        upstream = server.server_address[1]
        tls_server = tls_server.replace("UPSTREAM", str(upstream))
        cache, spool = root / "cache", root / "spool"
        spool.mkdir()
        config = root / "nginx.conf"
        config.write_text(f"""
{'pid ' + str(root / 'nginx.pid') + '; error_log stderr warn;' if nginx else ''}
events {{}}
http {{
    access_log off;
    proxy_cache_path cache levels=1:2 keys_zone=qa:1m max_size=64m inactive=10m use_temp_path=off;
    proxy_temp_path spool;
    proxy_buffers 4 4k;
    proxy_max_temp_file_size 16m;
    upstream catalog_pool {{ server 127.0.0.1:{upstream}; }}
    server {{
        listen 127.0.0.1:{address}; server_name cache.test;
        {'listen 127.0.0.1:' + str(h2_address) + ' http2;' if nginx else 'http2 on;'}
        proxy_cache qa;
        proxy_cache_key "$scheme$host$request_uri";
        proxy_cache_valid 200 1m;
        proxy_cache_lock on;
        proxy_cache_bypass $http_x_bypass $http_authorization $http_cookie $http_range $http_if_none_match;
        proxy_no_cache $upstream_http_x_no_cache $http_x_no_store $http_authorization $http_cookie $http_range $http_if_none_match;
        add_header X-Cache $upstream_cache_status always;
        location / {{ proxy_pass http://127.0.0.1:{upstream}; }}
        location /edited {{
            proxy_pass http://127.0.0.1:{upstream};
            proxy_set_header Range $http_x_slice;
            proxy_set_header Cache-Control $http_x_cache_directive;
        }}
        location /read-item {{
            proxy_pass http://127.0.0.1:{upstream}/item;
            proxy_set_header Host catalog.test;
            proxy_cache_key "$scheme$proxy_host$request_uri";
        }}
        location /write-item {{
            proxy_pass http://127.0.0.1:{upstream}/item;
            proxy_set_header Host catalog.test;
            proxy_cache off;
        }}
        location /read-default {{ proxy_pass http://127.0.0.1:{upstream}/default-item; }}
        location /write-default {{ proxy_pass http://127.0.0.1:{upstream}/default-item; proxy_cache off; }}
        location /read-empty {{ proxy_pass http://catalog_pool/empty-host; proxy_set_header Host $http_x_target; }}
        location /write-empty {{ proxy_pass http://catalog_pool/empty-host; proxy_set_header Host ""; proxy_cache off; }}
        location /cache-timeout {{ proxy_pass http://127.0.0.1:{upstream}; send_timeout 200ms; }}
        location /compressed {{ proxy_pass http://127.0.0.1:{upstream}; gzip on; gzip_min_length 1; gzip_types text/plain; }}
        location /unbuffered-cache {{ proxy_pass http://127.0.0.1:{upstream}; proxy_buffering off; }}
        location /stale {{ proxy_pass http://127.0.0.1:{upstream}; proxy_cache_use_stale error timeout http_503; }}
        location /lock-refresh-stale {{ proxy_pass http://127.0.0.1:{upstream}; proxy_cache_use_stale error timeout http_503; }}
        location /lock-timeout {{ proxy_pass http://127.0.0.1:{upstream}; proxy_cache_lock_timeout 50ms; }}
        location /buffer/on {{ proxy_pass http://127.0.0.1:{upstream}; proxy_cache off; proxy_buffering on; }}
        location /buffer/off {{ proxy_pass http://127.0.0.1:{upstream}; proxy_cache off; proxy_buffering off; }}
        location /buffer/cap {{ proxy_pass http://127.0.0.1:{upstream}; proxy_cache off; proxy_buffering on; proxy_max_temp_file_size 64k; }}
        location /buffer/override {{ proxy_pass http://127.0.0.1:{upstream}; proxy_cache off; proxy_buffering on; }}
    }}
    {tls_server}
}}
""")
        log = open(root / "proxy.log", "wb")
        def start():
            args = [binary, "-p", str(root), "-c", str(config), "-g", "daemon off;"] if nginx else [binary, "serve", "-c", str(config), "--admin", f"127.0.0.1:{admin}", "--threads", "2", "--upstream-max-fails", "0", "--engine", "hyper"]
            process = subprocess.Popen(args, stdout=log, stderr=log)
            wait_ready(address, process)
            return process
        def stop(process):
            process.send_signal(signal.SIGTERM)
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        process = None
        try:
            if not nginx:
                validation = subprocess.run([binary, "check", "-c", str(config)], capture_output=True)
                check("configuration check validates directives without creating cache storage", validation.returncode == 0 and not cache.exists())
            process = start()
            def counter(name, result=None):
                text = fetch(admin, "/metrics")[2].decode()
                return sum(float(line.split()[-1]) for line in text.splitlines() if (line.startswith(name + "{") or line.startswith(name + " ")) and (result is None or f'result="{result}"' in line))
            first = fetch(address, "/basic")
            if not nginx:
                time.sleep(0.05)
                backend_before = counter("rgnix_backend_requests_total")
            second = fetch(address, "/basic")
            if not nginx:
                time.sleep(0.05)
                check("cache hits do not count as upstream requests", counter("rgnix_backend_requests_total") == backend_before)
            check("complete response MISS then HIT without another origin request", first[1]["x-cache"] == "MISS" and second[1]["x-cache"] == "HIT" and first[2] == second[2] and Origin.counts["/basic"] == 1)
            if not nginx:
                original = fetch(address, "/read-item")
                cached = fetch(address, "/read-item")
                write = fetch(address, "/write-item", method="POST", body=b"update")
                refreshed = fetch(address, "/read-item")
                check("uncached writes invalidate the same rewritten upstream Host and URI",
                      cached[1]["x-cache"] == "HIT" and cached[2] == original[2]
                      and write[0] == 200 and refreshed[1]["x-cache"] == "MISS"
                      and refreshed[2] != original[2] and Origin.counts["/item"] == 3)
                original = fetch(address, "/read-default", {"Host": "read.test"})
                cached = fetch(address, "/read-default", {"Host": "read.test"})
                write = fetch(address, "/write-default", {"Host": "write.test"}, method="POST", body=b"update")
                refreshed = fetch(address, "/read-default", {"Host": "read.test"})
                check("default upstream Host invalidates across distinct client hosts and custom cache keys",
                      cached[1]["x-cache"] == "HIT" and cached[2] == original[2]
                      and write[0] == 200 and refreshed[1]["x-cache"] == "MISS"
                      and refreshed[2] != original[2] and Origin.counts["/default-item"] == 3)
                original = fetch(address, "/read-empty", {"Host": "read.test"})
                cached = fetch(address, "/read-empty", {"Host": "read.test"})
                separate = {"Host": "other.test", "X-Target": "catalog_pool"}
                other = fetch(address, "/read-empty", separate)
                write = fetch(address, "/write-empty", {"Host": "write.test"}, method="POST", body=b"update")
                refreshed = fetch(address, "/read-empty", {"Host": "read.test"})
                untouched = fetch(address, "/read-empty", separate)
                check("empty Host edits invalidate by transport authority and preserve other upstream hosts",
                      cached[1]["x-cache"] == "HIT" and cached[2] == original[2]
                      and write[0] == 200 and refreshed[1]["x-cache"] == "MISS" and refreshed[2] != original[2]
                      and untouched[1]["x-cache"] == "HIT" and untouched[2] == other[2])
            h2_results = h2_requests(h2_address, "/h2-cache")
            check("HTTP/2 cache fill and hit preserve stream responses", h2_results[0][0]["x-cache"] == "MISS" and h2_results[1][0]["x-cache"] == "HIT" and h2_results[0][1] == h2_results[1][1])
            check("HTTP/1 and HTTP/2 share complete cache representations", fetch(address, "/h2-cache")[1]["x-cache"] == "HIT")
            if http3:
                import asyncio
                h3_results = asyncio.run(h3_requests(tls_address))
                check("HTTP/3 cache fill and hit preserve QUIC stream responses", h3_results[0][0]["x-cache"] == "MISS" and h3_results[1][0]["x-cache"] == "HIT" and h3_results[0][1] == h3_results[1][1])
                check("HTTP/3 GET bodies bypass cache and preserve the first inspected frame", h3_results[2][0]["x-cache"] == "BYPASS" and h3_results[2][1].endswith(b"|hello") and h3_results[3][1] == h3_results[0][1])
                secure = fetch(tls_address, "/h3-cache", tls=True)
                check("TLS HTTP/1 cache hits use the streamed transport and preserve bytes", secure[1]["x-cache"] == "HIT" and secure[2] == h3_results[0][1])
            encoded = fetch(address, "/compressed", {"Accept-Encoding": "gzip"})
            plain = fetch(address, "/compressed")
            check("compressed cache fills preserve the uncompressed representation for later hits", encoded[1].get("content-encoding") == "gzip" and gzip.decompress(encoded[2]) == b"z" * (128 * 1024) and plain[1]["x-cache"] == "HIT" and plain[2] == b"z" * (128 * 1024))
            encoded_hit = fetch(address, "/compressed", {"Accept-Encoding": "gzip"})
            check("compression remains active on cache hits", encoded_hit[1]["x-cache"] == "HIT" and gzip.decompress(encoded_hit[2]) == plain[2])
            plain_after = fetch(address, "/compressed")
            check("per-request compression edits do not mutate shared cached headers", "content-encoding" not in plain_after[1] and plain_after[2] == plain[2])
            if not nginx:
                pinned = fetch(address, "/cache-pin")
                slow = http.client.HTTPConnection("127.0.0.1", address, timeout=10)
                slow.connect()
                slow.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
                slow.request("GET", "/cache-pin", headers={"Host": "cache.test"})
                slow_response = slow.getresponse()
                check("large cache hit exposes only the stored body length", slow_response.getheader("X-Cache") == "HIT" and int(slow_response.getheader("Content-Length")) == len(pinned[2]))
                replacement = fetch(address, "/cache-pin", {"X-Bypass": "1"})
                still_pinned = fetch(address, "/cache-pin")
                check("slow cache readers keep their file pinned through transport delivery", replacement[2] != pinned[2] and still_pinned[2] == pinned[2])
                slow_response.close()
                slow.close()
                time.sleep(0.15)
                replacement = fetch(address, "/cache-pin", {"X-Bypass": "1"})
                check("cancelled cache delivery releases its file for replacement", fetch(address, "/cache-pin")[2] == replacement[2])
                pinned_generic = replacement[2]
                slow = http.client.HTTPConnection("127.0.0.1", address, timeout=10)
                slow.connect()
                slow.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
                slow.request("GET", "/cache-pin", headers={"Host": "cache.test"})
                slow_response = slow.getresponse()
                Origin.pin_vary_field = "Accept-Language"
                fetch(address, "/cache-pin", {"X-Bypass": "1", "Accept-Language": "en"})
                foreign = fetch(address, "/cache-pin", {"Accept-Language": "fr"})
                check("a changed Vary selector stops matching while its old file is pinned", foreign[1]["x-cache"] == "MISS" and foreign[2] != pinned_generic)
                slow_response.close()
                slow.close()
                time.sleep(0.15)
                changed = fetch(address, "/cache-pin", {"X-Bypass": "1", "Accept-Language": "en"})
                check("the changed Vary representation publishes after the old delivery is cancelled", fetch(address, "/cache-pin", {"Accept-Language": "en"})[2] == changed[2])
            if not nginx:
                timed = fetch(address, "/cache-timeout")
                stalled = http.client.HTTPConnection("127.0.0.1", address, timeout=10)
                stalled.connect()
                stalled.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
                stalled.request("GET", "/cache-timeout", headers={"Host": "cache.test"})
                paused = stalled.getresponse()
                check("cached slow delivery starts with the complete cached representation", paused.getheader("X-Cache") == "HIT" and int(paused.getheader("Content-Length")) == len(timed[2]))
                time.sleep(0.7)
                updated = fetch(address, "/cache-timeout", {"X-Bypass": "1"})
                check("cached send timeout releases the reader without client cancellation", updated[2] != timed[2] and fetch(address, "/cache-timeout")[2] == updated[2])
                paused.close()
                stalled.close()
            if not nginx:
                body_request = fetch(address, "/get-body", method="GET", body=b"hello")
                check("HTTP/1 GET bodies bypass cache without losing upload data", body_request[1]["x-cache"] == "BYPASS" and body_request[2].endswith(b"|hello"))
            for path in ["/empty"]:
                a, b = fetch(address, path), fetch(address, path)
                check(f"{path} complete representation is cached", a[1]["x-cache"] == "MISS" and b[1]["x-cache"] == "HIT" and a[2] == b[2])
            a, b = fetch(address, "/unbuffered-cache"), fetch(address, "/unbuffered-cache")
            check("proxy_buffering off streams without publishing new cache entries", a[1]["x-cache"] == "MISS" and b[1]["x-cache"] == "MISS" and a[2] != b[2])
            a = fetch(address, "/bypass-store", {"X-Bypass": "1"})
            b = fetch(address, "/bypass-store")
            check("proxy_cache_bypass skips lookup but still permits storage", a[1]["x-cache"] == "BYPASS" and b[1]["x-cache"] == "HIT" and a[2] == b[2])
            head = fetch(address, "/basic", method="HEAD")
            check("HEAD reuses a GET representation without sending a body", head[1]["x-cache"] == "HIT" and head[2] == b"" and int(head[1]["content-length"]) == len(first[2]))
            fetch(address, "/basic?q=1")
            check("query strings have independent cache keys", Origin.counts["/basic?q=1"] == 1 and fetch(address, "/basic?q=1")[1]["x-cache"] == "HIT")
            for language in ["en", "fr", "en", "fr"]:
                response = fetch(address, "/vary", {"Accept-Language": language})
                check(f"Vary keeps {language} representation isolated at attempt {Origin.counts['/vary']}", f"|{language}|".encode() in response[2])
            check("Vary variants each fetch once", Origin.counts["/vary"] == 2)
            fetch(address, "/vary-change")
            Origin.vary_field = "Accept-Language"
            changed = fetch(address, "/vary-change", {"X-Bypass": "1", "Accept-Language": "en"})
            current = fetch(address, "/vary-change", {"Accept-Language": "en"})
            check("a changed Vary field replaces an older generic representation", current[2] == changed[2] and current[1]["x-cache"] == "HIT")
            french = fetch(address, "/vary-change", {"Accept-Language": "fr"})
            check("the new Vary schema isolates requests not matched by the new variant", french[2] != changed[2] and b"|fr|" in french[2])
            Origin.vary_field = None
            generic = fetch(address, "/vary-change", {"X-Bypass": "1"})
            check("removing Vary retires all prior language variants", all(fetch(address, "/vary-change", {"Accept-Language": language})[2] == generic[2] for language in ["en", "fr"]))
            for path in ["/private", "/no-store", "/no-cache", "/set-cookie", "/vary-star", "/no-cache-header", "/accel-zero", "/empty-accel"]:
                a, b = fetch(address, path), fetch(address, path)
                check(f"{path} response is never published to shared cache", Origin.counts[path] == 2 and b[1]["x-cache"] != "HIT" and "x-accel-expires" not in b[1])
            for key, value in [("Authorization", "Bearer secret"), ("Cookie", "session=secret"), ("Range", "bytes=0-2"), ("If-None-Match", '"etag"')]:
                response = fetch(address, "/basic", {key: value})
                check(f"{key} request bypasses shared representation", response[1]["x-cache"] == "BYPASS")
            if not nginx:
                check("bypassed private requests do not replace public entry", fetch(address, "/basic")[2] == first[2])
                full = fetch(address, "/edited")
                partial = fetch(address, "/edited", {"X-Slice": "bytes=0-2"})
                check("a rewritten Range reaches the origin on a warm cache",
                      partial[0] == 206 and partial[1]["x-cache"] == "BYPASS" and partial[2] == full[2][:3])
                bypass = fetch(address, "/edited", {"X-Cache-Directive": "no-store"})
                check("a rewritten no-store bypasses reads and writes",
                      bypass[1]["x-cache"] == "BYPASS" and bypass[2] != full[2] and fetch(address, "/edited")[2] == full[2])
            for _ in range(2):
                fetch(address, "/request-no-store", {"X-No-Store": "1"})
            check("proxy_no_cache request expression prevents publication", Origin.counts["/request-no-store"] == 2)
            with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
                responses = list(pool.map(lambda _: fetch(address, "/lock"), range(12)))
            check("cache lock coalesces concurrent misses across workers", Origin.counts["/lock"] == 1 and len({r[2] for r in responses}) == 1)

            def prime_and_expire(path):
                initial = fetch(address, path)
                cached = fetch(address, path)
                assert initial[0] == 200 and cached[1]["x-cache"] == "HIT" and cached[2] == initial[2], path
                # NGINX treats the entire expiry second as fresh.
                time.sleep(SHORT_TTL + (1.1 if nginx else 0.1))
                return initial

            for path in ["/lock-refresh", "/lock-refresh-stale"]:
                prime_and_expire(path)
                refresh_started = time.monotonic()
                with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
                    responses = list(pool.map(lambda _: fetch(address, path), range(12)))
                refresh_seconds = time.monotonic() - refresh_started
                latest = fetch(address, path)
                if nginx:
                    check(f"{path} publishes a complete refreshed representation", latest[1]["x-cache"] == "HIT" and latest[2] in [r[2] for r in responses] and all(r[0] == 200 for r in responses))
                else:
                    check(f"{path} coalesces expired refreshes without waiters pinning the old entry", Origin.counts[path] == 2 and len({r[2] for r in responses}) == 1 and latest[1]["x-cache"] == "HIT")
                results[-1].update(origin_requests=Origin.counts[path], distinct_responses=len({r[2] for r in responses}), refresh_seconds=refresh_seconds)
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                responses = list(pool.map(lambda _: fetch(address, "/lock-timeout"), range(4)))
            check("lock timeout allows bounded waiting and publishes only the lock owner", Origin.counts["/lock-timeout"] > 1 and b"|1|" in fetch(address, "/lock-timeout")[2])
            initial = prime_and_expire("/expiry")
            expired = fetch(address, "/expiry")
            check("origin freshness overrides proxy_cache_valid and expired content is replaced", expired[1]["x-cache"] == "EXPIRED" and initial[2] != expired[2])
            stale = prime_and_expire("/stale")
            Origin.failed.add("/stale")
            errors_before = counter("rgnix_backend_requests_total", "error") if not nginx else 0
            check("configured upstream status failure serves a complete stale representation", fetch(address, "/stale")[2] == stale[2])
            if not nginx:
                time.sleep(0.05)
                check("stale HTTP success retains the upstream error outcome", counter("rgnix_backend_requests_total", "error") > errors_before)
            stale_error = prime_and_expire("/stale-error")
            Origin.failed.add("/stale-error")
            errors_before = counter("rgnix_upstream_errors_total") if not nginx else 0
            check("transport failure can serve configured stale content", fetch(address, "/stale-error")[2] == stale_error[2])
            if not nginx:
                time.sleep(0.05)
                check("stale transport fallback retains passive failure accounting", counter("rgnix_upstream_errors_total") > errors_before)
            for _ in range(2):
                try:
                    fetch(address, "/truncated")
                except (http.client.IncompleteRead, ConnectionError, OSError):
                    pass
            check("truncated upstream responses never enter the cache", Origin.counts["/truncated"] == 2)
            for mode in ["on", "off", "cap", "override"]:
                path = f"/buffer/{mode}"
                done = threading.Event()
                Origin.finished[path] = done
                client = http.client.HTTPConnection("127.0.0.1", address, timeout=20)
                client.connect()
                client.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
                client.request("GET", path, headers={"Host": "cache.test"})
                response = client.getresponse()
                # The buffered path must finish while the client still holds its body.
                completed = done.wait(10.0 if mode == "on" else 1.0)
                check(f"{mode} buffering controls whether slow client holds upstream", completed == (mode == "on"))
                client.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024 * 1024)
                data = response.read()
                check(f"{mode} buffered transfer preserves every byte", len(data) == 8 * 1024 * 1024 and hashlib.sha256(data).digest() == hashlib.sha256(b"b" * len(data)).digest())
                client.close()
            until = time.monotonic() + 2
            while list(spool.iterdir()) and time.monotonic() < until:
                time.sleep(0.02)
            check("temporary response spools are released after delivery", not list(spool.iterdir()))
            before = fetch(address, "/restart")
            stop(process)
            process = start()
            restored = fetch(address, "/restart")
            if nginx and restored[1].get("x-cache") != "HIT":
                time.sleep(1)
                restored = fetch(address, "/restart")
            check("complete disk cache survives a process restart", restored[1]["x-cache"] == "HIT" and restored[2] == before[2])
            restored_variants = [fetch(address, "/vary-change", {"Accept-Language": language}) for language in ["en", "fr"]]
            check("the latest Vary schema survives restart", all(headers["x-cache"] == "HIT" and body == generic[2] for _, headers, body in restored_variants))
            os.kill(process.pid, signal.SIGHUP)
            time.sleep(0.3)
            check("unchanged cache zone survives configuration reload", fetch(address, "/restart")[2] == before[2])
        except Exception:
            log.flush()
            print((root / "proxy.log").read_text(errors="replace")[-12000:], flush=True)
            raise
        finally:
            if process is not None and process.poll() is None:
                stop(process)
            server.shutdown()
            log.close()
            if output:
                Path(output).write_text(json.dumps({"engine": "nginx" if nginx else "rgnix-hyper", "checks": results, "passed": len(results)}, indent=2) + "\n")
    return len(results)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("--nginx", action="store_true")
    parser.add_argument("--output")
    parser.add_argument("--http3", action="store_true")
    args = parser.parse_args()
    print(f"{run(str(Path(args.binary).resolve()), args.nginx, args.output, args.http3)} checks passed", flush=True)

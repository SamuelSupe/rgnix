#!/usr/bin/env python3
"""Real-socket upload buffering and retry regressions; optional NGINX reference."""
import argparse
import asyncio
import collections
import contextlib
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import signal
import socket
import socketserver
import subprocess
import struct
import tempfile
import threading
import time

from integration import check, free_port, request, wait_for, RESULTS, certificate, metric_value
from hyper_protocols import H2Echo


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    records = collections.defaultdict(list)
    seen = collections.Counter()
    lock = threading.Lock()
    held = threading.Event()
    release = threading.Event()
    cache_deadline_failed = False

    def log_message(self, *_):
        pass

    def do_GET(self):
        role = self.server.role
        with self.lock:
            self.seen[self.path] += 1
        body, trailers = bytearray(), {}
        try:
            if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
                while True:
                    line = self.rfile.readline()
                    if not line:
                        return
                    size = int(line.split(b";", 1)[0], 16)
                    if not size:
                        while (line := self.rfile.readline()) not in [b"\r\n", b""]:
                            key, value = line.decode().split(":", 1)
                            trailers[key.lower()] = value.strip()
                        break
                    body.extend(self.rfile.read(size))
                    assert self.rfile.read(2) == b"\r\n"
            else:
                body.extend(self.rfile.read(int(self.headers.get("Content-Length", "0"))))
            record = {"role": role, "length": len(body), "sha256": hashlib.sha256(body).hexdigest(), "trailers": trailers, "expect": self.headers.get("Expect")}
            with self.lock:
                self.records[self.path].append(record)
            if self.path == "/hold":
                self.held.set()
                self.release.wait(5)
            if self.path in ("/window", "/deadline", "/after-upload", "/after-stream"):
                time.sleep(.14)
            if role == "bad" and self.path in ["/read-timeout", "/timeout-off"]:
                time.sleep(.25)
            if self.path == "/cache-deadline" and self.cache_deadline_failed:
                time.sleep(.14)
            if role == "bad" and self.path in ["/fault", "/stream-fault"]:
                self.close_connection = True
                return
            if role == "bad" and self.path == "/invalid":
                self.wfile.write(b"HTTP/1.1 200 OK\r\nX-Bad: before\x00after\r\n\r\n")
                self.wfile.flush()
                self.close_connection = True
                return
            status = 503 if role == "bad" and self.path != "/truncated" else 200
            if role == "bad" and self.path.startswith("/http-"):
                status = int(self.path[6:])
            if self.path == "/cache-deadline":
                status = 503 if self.cache_deadline_failed else 200
            if role == "bad" and self.path == "/hints":
                self.wfile.write(b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n")
                self.wfile.flush()
            encoded = json.dumps(record).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded) + (100 if self.path == "/truncated" and role == "bad" else 0)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(encoded)
                self.wfile.flush()
            if self.path == "/truncated" and role == "bad":
                self.close_connection = True
        except (OSError, ValueError):
            self.close_connection = True

    do_POST = do_PUT = do_PATCH = do_CUSTOM = do_GET


def raw_upload(port, path, length, initial=b"", extra=b""):
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    sock.sendall(f"PUT {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {length}\r\nConnection: close\r\n".encode() + extra + b"\r\n" + initial)
    return sock


def raw_response(sock):
    response = http.client.HTTPResponse(sock)
    response.begin()
    return response.status, response.read()


def spool_sizes(pid, directory):
    sizes = []
    for path in Path(f"/proc/{pid}/fd").iterdir():
        try:
            if str(directory) in os.readlink(path):
                sizes.append(path.stat().st_size)
        except FileNotFoundError:
            pass
    return sizes


def h2_upload(port, path, body, end_stream=True):
    from h2.config import H2Configuration
    from h2.connection import H2Connection
    from h2.events import DataReceived, ResponseReceived, StreamEnded
    connection = H2Connection(H2Configuration(client_side=True, header_encoding="utf-8"))
    connection.initiate_connection()
    connection.send_headers(1, [(":method", "PUT"), (":scheme", "http"), (":authority", "localhost"), (":path", path)])
    for offset in range(0, len(body), 16384):
        connection.send_data(1, body[offset:offset + 16384], end_stream=end_stream and offset + 16384 >= len(body))
    with socket.create_connection(("127.0.0.1", port), timeout=5 if end_stream else 2) as sock:
        sock.sendall(connection.data_to_send())
        status, received, ended = 0, bytearray(), False
        while not ended:
            data = sock.recv(65536)
            assert data, "H2 response ended early"
            for event in connection.receive_data(data):
                if isinstance(event, ResponseReceived):
                    status = int(dict(event.headers)[":status"])
                if isinstance(event, DataReceived):
                    received.extend(event.data)
                    connection.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                if isinstance(event, StreamEnded):
                    ended = True
            outgoing = connection.data_to_send()
            if outgoing:
                sock.sendall(outgoing)
        return status, bytes(received)


async def h3_upload(port, body, path=b"/h3", end_stream=True, fixed_length=False):
    import ssl
    from aioquic.asyncio import connect, QuicConnectionProtocol
    from aioquic.h3.connection import H3Connection
    from aioquic.h3.events import DataReceived, HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration
    class Client(QuicConnectionProtocol):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.http = H3Connection(self._quic)
            self.done = asyncio.get_running_loop().create_future()
            self.status, self.body = 0, bytearray()
        def quic_event_received(self, event):
            for item in self.http.handle_event(event):
                if isinstance(item, HeadersReceived):
                    self.status = int(dict(item.headers).get(b":status", self.status))
                if isinstance(item, DataReceived):
                    self.body.extend(item.data)
                if isinstance(item, (HeadersReceived, DataReceived)) and item.stream_ended and not self.done.done():
                    self.done.set_result((self.status, bytes(self.body)))
            # aioquic can omit an HTTP end event for FIN after a GREASE frame.
            if getattr(event, "end_stream", False) and getattr(event, "stream_id", None) == 0 and self.status and not self.done.done():
                self.done.set_result((self.status, bytes(self.body)))
    configuration = QuicConfiguration(is_client=True, alpn_protocols=["h3"], server_name="localhost", verify_mode=ssl.CERT_NONE)
    async with connect("127.0.0.1", port, configuration=configuration, create_protocol=Client) as client:
        stream = client._quic.get_next_available_stream_id()
        headers = [(b":method", b"PUT"), (b":scheme", b"https"), (b":authority", b"localhost"), (b":path", path)]
        if fixed_length:
            headers.append((b"content-length", str(len(body)).encode()))
        client.http.send_headers(stream, headers)
        client.http.send_data(stream, body, end_stream=end_stream)
        client.transmit()
        return await asyncio.wait_for(client.done, 10 if end_stream else 2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--nginx", action="store_true")
    parser.add_argument("--http3", action="store_true")
    parser.add_argument("--fixture", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    servers, process = [], None
    with tempfile.TemporaryDirectory(prefix="rgnix-request-qa-") as temporary:
        root = Path(temporary)
        spool = root / "spool"
        spool.mkdir()
        for role in ["bad", "bad", "good"]:
            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin)
            server.role, server.daemon_threads = role, True
            threading.Thread(target=server.serve_forever, daemon=True).start()
            servers.append(server)
        h2 = socketserver.ThreadingTCPServer(("127.0.0.1", 0), H2Echo)
        h2.daemon_threads = True
        threading.Thread(target=h2.serve_forever, daemon=True).start()
        servers.append(h2)
        bad, bad2, good = [s.server_address[1] for s in servers[:3]]
        port, admin, tls, cleartext_h2_port, dead = [free_port() for _ in range(5)]
        cases = {
            "default": ([dead, good], "", "GET"),
            "fault": ([bad, good], "", "GET"),
            "status": ([bad, good], "proxy_next_upstream http_503;", "GET"),
            "single-503": ([bad], "proxy_next_upstream http_503;", "GET"),
            "off": ([bad, good], "proxy_next_upstream off;", "GET"),
            "one": ([bad, good], "proxy_next_upstream http_503; proxy_next_upstream_tries 1;", "GET"),
            "limit": ([bad, bad2, good], "proxy_next_upstream http_503; proxy_next_upstream_tries 2;", "GET"),
            "window": ([bad, bad2, good], "proxy_next_upstream http_503; proxy_next_upstream_timeout 200ms;", "GET"),
            "post": ([bad, good], "proxy_next_upstream http_503;", "POST"),
            "patch": ([bad, good], "proxy_next_upstream http_503;", "PATCH"),
            "explicit": ([bad, good], "proxy_next_upstream http_503 non_idempotent;", "POST"),
            "put": ([bad, good], "proxy_next_upstream http_503;", "PUT"),
            "stream-connect": ([dead, good], "proxy_request_buffering off;", "POST"),
            "stream-fault": ([bad, good], "proxy_request_buffering off;", "PUT"),
            "invalid": ([bad, good], "proxy_next_upstream invalid_header;", "GET"),
            "read-timeout": ([bad, good], "proxy_read_timeout 60ms;", "GET"),
            "timeout-off": ([bad, good], "proxy_read_timeout 60ms; proxy_next_upstream error;", "GET"),
            "custom": ([bad, good], "proxy_next_upstream http_503;", "CUSTOM"),
            "truncated": ([bad, good], "proxy_next_upstream error timeout http_503;", "GET"),
            "hints": ([bad, good], "proxy_next_upstream http_503;", "GET"),
            "h2": ([bad, good], "proxy_next_upstream http_503;", "PUT"),
            "h3": ([bad, good], "proxy_next_upstream http_503;", "PUT"),
            "h2-upstream": ([dead, h2.server_address[1]], "proxy_http_version 2;", "PUT"),
            "large": ([good], "", "PUT"),
            "cancel": ([good], "", "PUT"),
            "hold": ([good], "", "PUT"),
            "idle": ([good], "client_body_timeout 120ms;", "PUT"),
            "chunked": ([good], "", "PUT"),
            "expect": ([good], "", "PUT"),
            "streaming": ([good], "proxy_request_buffering off;", "PUT"),
            "deadline": ([bad, bad2, good], "proxy_next_upstream http_503;", "GET"),
            "cache-deadline": ([bad, bad2, good], "proxy_next_upstream http_503; proxy_cache qa; proxy_cache_valid 200 1s; proxy_cache_use_stale error timeout http_503;", "GET"),
        }
        if not args.nginx:
            total = "rgnix_client_body_total_timeout 100ms; client_body_timeout 5s;"
            cases.update({
                "total": ([good], total, "POST"),
                "stream-total": ([good], total + " proxy_request_buffering off;", "POST"),
                "after-upload": ([good], total, "POST"),
                "after-stream": ([good], total + " proxy_request_buffering off;", "POST"),
                "quota": ([good], "", "POST"),
            })
        codes = [500, 502, 503, 504, 403, 404, 429]
        cases.update({f"http-{code}": ([bad, good], f"proxy_next_upstream http_{code};", "GET") for code in codes})
        groups, locations = [], []
        for name, (ports, options, _) in cases.items():
            if args.nginx and name == "h2-upstream":
                continue
            extra = "rgnix_max_inflight 1;" if not args.nginx else ""
            groups.append(f"upstream qa_{name.replace('-', '_')} {{ " + " ".join(f"server 127.0.0.1:{p} weight={100 if i < len(ports) - 1 else 1};" for i, p in enumerate(ports)) + extra + " }")
            locations.append(f"location = /{name} {{ proxy_pass http://qa_{name.replace('-', '_')}; {options} }}")
        content = " ".join(locations)
        cleartext_http2 = ""
        if not args.nginx:
            cleartext_http2 = f"server {{ listen 127.0.0.1:{cleartext_h2_port}; http2 on; {content} }}"
        secure = ""
        if args.http3:
            certificate(root, 1, names=("localhost",))
            secure = f"server {{ listen 127.0.0.1:{tls} ssl; server_name localhost; ssl_certificate {root}/cert.pem; ssl_certificate_key {root}/key.pem; http2 on; http3 on; {content} }}"
        config = root / "proxy.conf"
        config.write_text(f"""{'pid ' + str(root / 'nginx.pid') + '; error_log stderr warn;' if args.nginx else ''}
events {{}} http {{ access_log off; client_max_body_size 128k; client_body_buffer_size 2k; client_body_temp_path {spool}; proxy_http_version 1.1;
proxy_cache_path {root}/cache keys_zone=qa:1m max_size=1m use_temp_path=off;
{''.join(groups)} server {{ listen 127.0.0.1:{port}; location = /ready {{ return 200 ok; }} {content} }} {cleartext_http2} {secure} }}""")
        log = open(root / "proxy.log", "wb")
        command = [str(args.binary.resolve()), "-p", str(root), "-c", str(config), "-g", "daemon off;"] if args.nginx else [str(args.binary.resolve()), "serve", "-c", str(config), "--engine", "hyper", "--threads", "2", "--admin", f"127.0.0.1:{admin}", "--max-upload-temp-bytes", "64k", "--upstream-max-fails", "0"]
        def start(command):
            result = subprocess.Popen(command, stdout=log, stderr=log)
            wait_for(lambda: request(port, "/ready")[0], 200)
            return result
        try:
            if not args.nginx:
                invalid = subprocess.run([str(args.binary.resolve()), "check", "-c", str(config)], capture_output=True)
                check("Hyper validates upload and retry configuration", invalid.returncode == 0)
            process = start(command)
            payload = bytes(range(251)) * 128
            sha = hashlib.sha256(payload).hexdigest()
            for name in ["default", "fault", "status", "off", "one", "limit", "window", "post", "patch", "explicit", "put", "stream-connect", "stream-fault", "invalid", "read-timeout", "timeout-off", "custom"] + [f"http-{code}" for code in codes]:
                if args.nginx and name == "custom":
                    continue
                method = cases[name][2]
                if name == "explicit" and not args.nginx:
                    before_bytes = metric_value(request(admin, "/metrics")[2].decode(), "rgnix_request_body_bytes_total")
                try:
                    status, _, body = request(port, "/" + name, method, body=payload if method != "GET" else None)
                except (http.client.IncompleteRead, ConnectionError):
                    status, body = 502, b""
                expected = 200 if name.startswith("http-") or name in ["default", "fault", "status", "explicit", "put", "stream-connect", "invalid", "read-timeout"] else 502 if name == "stream-fault" else 504 if name == "timeout-off" else 503
                if status != expected:
                    print({"case": name, "status": status, "expected": expected, "origins": Origin.records["/" + name]}, flush=True)
                check(f"/{name} applies bounded and method-safe retry policy", status == expected)
                records = Origin.records["/" + name]
                if name not in ["default", "stream-connect"]:
                    wanted = 1 if name in ["off", "one", "post", "patch", "stream-fault", "timeout-off", "custom"] else 2
                    check(f"/{name} attempts each selected endpoint at most once", len(records) == wanted)
                if method != "GET" and status == 200:
                    check(f"/{name} preserves the full upload across attempts", json.loads(body)["sha256"] == sha and all(r["sha256"] == sha for r in records))
                if name == "explicit" and not args.nginx:
                    wait_for(lambda: metric_value(request(admin, "/metrics")[2].decode(), "rgnix_request_body_bytes_total"), before_bytes + len(payload))
                    check("retry replay does not count client bytes twice", True)
            before = len(Origin.records["/truncated"])
            with contextlib.suppress(http.client.IncompleteRead, ConnectionError):
                request(port, "/truncated")
            check("an incomplete response body is never retried after final headers", len(Origin.records["/truncated"]) == before + 1 and Origin.records["/truncated"][-1]["role"] == "bad")
            if not args.nginx:
                with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                    sock.sendall(b"GET /hints HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    data = bytearray()
                    while block := sock.recv(65536): data.extend(block)
                check("forwarded early hints prevent retrying a different response", b"103 Early Hints" in data and b"503" in data and len(Origin.records["/hints"]) == 1)
            with raw_upload(port, "/large", len(payload), payload[:8192]) as sock:
                if not args.nginx:
                    wait_for(lambda: bool(spool_sizes(process.pid, spool)))
                    check("large pending uploads use an anonymous temporary file", not list(spool.iterdir()))
                time.sleep(.03)
                check("buffering does not contact the origin before the upload completes", Origin.seen["/large"] == 0)
                sock.sendall(payload[8192:])
                status, body = raw_response(sock)
                check("disk-buffered uploads preserve every byte", status == 200 and json.loads(body)["sha256"] == sha)
            with raw_upload(port, "/streaming", len(payload), payload[:100]) as sock:
                wait_for(lambda: Origin.seen["/streaming"] > 0)
                check("proxy_request_buffering off starts forwarding before upload EOF", True)
                sock.sendall(payload[100:])
                check("streamed uploads preserve the body", json.loads(raw_response(sock)[1])["sha256"] == sha)
            if not args.nginx:
                seen = Origin.seen["/large"]
                with raw_upload(port, "/large", len(payload), payload[:100],
                                b"Content-Type: Application/GRPC+proto; charset=utf-8\r\n") as sock:
                    wait_for(lambda: Origin.seen["/large"] > seen)
                    sock.sendall(payload[100:])
                    check("mixed-case gRPC stays streaming on a buffered route and preserves the body",
                          json.loads(raw_response(sock)[1])["sha256"] == sha)
            with raw_upload(port, "/idle", len(payload), b"x") as sock:
                try:
                    status = raw_response(sock)[0]
                except http.client.RemoteDisconnected:
                    status = 0
                check("buffered idle uploads stop without contacting an origin", status in ([0, 408] if args.nginx else [408]) and Origin.seen["/idle"] == 0)
            with raw_upload(port, "/large", 256 * 1024) as sock:
                check("Content-Length limits reject oversized buffered uploads", raw_response(sock)[0] == 413)
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.sendall(b"PUT /chunked HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nTrailer: X-Checksum\r\nConnection: close\r\n\r\n3\r\none\r\n3\r\ntwo\r\n0\r\nX-Checksum: complete\r\n\r\n")
                status, body = raw_response(sock)
                record = json.loads(body)
                check("chunked uploads buffer and forward their decoded bytes", status == 200 and record["sha256"] == hashlib.sha256(b"onetwo").hexdigest())
                if not args.nginx:
                    check("buffering preserves request trailers", record["trailers"] == {"x-checksum": "complete"})
            with raw_upload(port, "/expect", len(payload), extra=b"Expect: 100-continue\r\n") as sock:
                interim = sock.recv(1024)
                check("buffering sends 100 Continue before waiting for the upload", b"100 Continue" in interim)
                sock.sendall(payload)
                status, body = raw_response(sock)
                check("buffered forwarding does not ask the origin for another 100 Continue", status == 200 and json.loads(body)["expect"] is None)
            if not args.nginx:
                for path in ("/total", "/stream-total"):
                    with raw_upload(port, path, len(payload), payload[:8192]) as sock:
                        sock.settimeout(2)  # The configured five-second idle timer cannot satisfy this check.
                        check(f"{path} upload deadline returns 408", raw_response(sock)[0] == 408)
                check("the timed-out buffered upload never reaches the origin", not Origin.seen["/total"])
                for path in ("/after-upload", "/after-stream"):
                    status, _, data = request(port, path, "POST", body=payload)
                    check(f"{path} can finish after the upload deadline once the body is received",
                          status == 200 and json.loads(data)["sha256"] == sha)

                limit = 64 * 1024
                half = b"q" * (limit // 2)
                with raw_upload(port, "/cancel", limit, half):
                    wait_for(lambda: spool_sizes(process.pid, spool), [len(half)])
                    check("two routes can use the exact shared upload byte quota",
                          request(port, "/quota", "POST", body=half)[0] == 200)
                    seen = Origin.seen["/quota"]
                    status, headers, _ = request(port, "/quota", "POST", body=half + b"x")
                    check("one extra spool byte across routes is rejected before contacting the origin",
                          status == 503 and headers.get("retry-after") == "1" and Origin.seen["/quota"] == seen)
                    metrics = request(admin, "/metrics")[2].decode()
                    check("spool admission records a local rejection without a failed backend request",
                          metric_value(metrics, "rgnix_rejected_requests_total", budget="upload_temp_bytes") == 1 and
                          metric_value(metrics, "rgnix_backend_requests_total", backend="http://qa_quota", result="error") == 0)
                wait_for(lambda: spool_sizes(process.pid, spool), [])
                check("cancelling a partial upload restores the full quota for another route",
                      request(port, "/quota", "POST", body=half * 2)[0] == 200)

                sock = raw_upload(port, "/cancel", len(payload), payload[:8192])
                wait_for(lambda: bool(spool_sizes(process.pid, spool)))
                sock.close()
                wait_for(lambda: spool_sizes(process.pid, spool), [])
                check("cancelled partial uploads release their spool without contacting an origin", Origin.seen["/cancel"] == 0)
                sock = raw_upload(port, "/hold", len(payload), payload)
                assert Origin.held.wait(2)
                check("a completed upload keeps its spool reservation while awaiting the origin",
                      request(port, "/quota", "POST", body=b"x" * (limit - len(payload) + 1))[0] == 503)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                sock.close()
                try:
                    wait_for(lambda: spool_sizes(process.pid, spool), [], timeout=2)
                    check("a client reset releases a completed upload while its origin is still blocked",
                          not Origin.release.is_set() and request(port, "/quota", "POST", body=half * 2)[0] == 200)
                finally:
                    Origin.release.set()
                status, _ = h2_upload(cleartext_h2_port, "/total", payload, end_stream=False)
                check("HTTP/2 enforces the route upload deadline before forwarding", status == 408 and not Origin.seen["/total"])
                status, body = h2_upload(cleartext_h2_port, "/h2", payload)
                check("HTTP/2 buffered uploads retry with the complete body", status == 200 and json.loads(body)["sha256"] == sha and len(Origin.records["/h2"]) == 2)
                status, _, body = request(port, "/h2-upstream", "PUT", body=payload)
                check("HTTP/2 upstream connect failover preserves uploads", status == 200 and body == payload)
                if args.http3:
                    status, _ = asyncio.run(h3_upload(tls, payload, path=b"/total", end_stream=False))
                    check("HTTP/3 enforces the route upload deadline before forwarding", status == 408 and not Origin.seen["/total"])
                    for data in (payload, b""):
                        status, body = asyncio.run(h3_upload(tls, data, path=b"/after-stream", fixed_length=True))
                        check(f"HTTP/3 fixed-length streaming of {len(data)} bytes ends the upload clock before the response",
                              status == 200 and json.loads(body)["sha256"] == hashlib.sha256(data).hexdigest())
                    status, body = asyncio.run(h3_upload(tls, payload))
                    check("HTTP/3 buffered uploads retry with the complete body", status == 200 and json.loads(body)["sha256"] == sha and len(Origin.records["/h3"]) == 2)
            process.terminate()
            process.wait(timeout=10)
            process = None
            if args.fixture and not args.nginx:
                for deadline in ["--request-ms", "--backend-ms"]:
                    Origin.records["/deadline"].clear()
                    fixture = [str(args.fixture.resolve()), "--config", str(config), "--admin", f"127.0.0.1:{admin}", deadline, "200", "--upstream-max-fails", "0"]
                    process = start(fixture)
                    started = time.monotonic()
                    result = request(port, "/deadline")
                    elapsed = time.monotonic() - started
                    check(f"{deadline} retains one absolute deadline across retry attempts", result[0] == 504 and .15 < elapsed < .65 and len(Origin.records["/deadline"]) <= 2)
                    if deadline == "--request-ms":
                        with raw_upload(port, "/cancel", len(payload), payload[:8192]) as sock:
                            check("the Gateway request deadline also bounds buffering before origin selection", raw_response(sock)[0] == 504 and Origin.seen["/cancel"] == 0)
                        wait_for(lambda: spool_sizes(process.pid, spool), [])
                    else:
                        check("the Gateway cache fixture publishes a complete representation", request(port, "/cache-deadline")[0] == 200)
                        time.sleep(1.2)
                        Origin.cache_deadline_failed = True
                        check("stale fallback cannot replace an expired Gateway backend deadline", request(port, "/cache-deadline")[0] == 504)
                    process.terminate(); process.wait(timeout=10); process = None
            if not args.nginx:
                process = start(command[:-1] + ["1"])
                check("a retried HTTP 503 marks its failed endpoint while delivering the healthy response", request(port, "/status")[0] == 200 and metric_value(request(admin, "/metrics")[2].decode(), "rgnix_upstream_ejections_total") == 1)
                status = request(port, "/single-503")[0]
                # Endpoint accounting runs on completion and can follow the client's final read.
                wait_for(lambda: metric_value(request(admin, "/metrics")[2].decode(), "rgnix_upstream_ejections_total"), 2)
                check("a single-peer fast path counts configured HTTP 503 as an endpoint failure", status == 503)
                check("HTTP 403 retry does not eject an otherwise healthy endpoint", request(port, "/http-403")[0] == 200 and metric_value(request(admin, "/metrics")[2].decode(), "rgnix_upstream_ejections_total") == 2)
        except Exception:
            log.flush()
            print((root / "proxy.log").read_text(errors="replace")[-10000:], flush=True)
            raise
        finally:
            Origin.release.set()
            if process and process.poll() is None:
                process.terminate(); process.wait(timeout=10)
            for server in servers:
                server.shutdown(); server.server_close()
            log.close()
            if args.output:
                args.output.write_text(json.dumps({"engine": "nginx" if args.nginx else "rgnix-hyper", "passed": len(RESULTS), "checks": RESULTS, "origin_records": dict(Origin.records)}, indent=2) + "\n")
    print(f"{len(RESULTS)} checks passed", flush=True)


if __name__ == "__main__":
    main()

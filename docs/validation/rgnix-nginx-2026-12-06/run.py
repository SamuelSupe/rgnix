#!/usr/bin/env python3
"""Matched local rgnix/NGINX benchmark. Run on the OrbStack Linux guest."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import ssl
import sys
from types import SimpleNamespace

PROFILES = [
    ("stream-1k", "/proxy1", 1024, 64, False),
    ("stream-1k", "/proxy1", 1024, 256, False),
    ("stream-16k", "/proxy16", 16384, 64, False),
    ("stream-16k", "/proxy16", 16384, 256, False),
    ("buffered-16k", "/buffer16", 16384, 64, False),
    ("static-16k", "/static16", 16384, 64, False),
    ("tls-stream-1k", "/proxy1", 1024, 64, True),
    ("cache-hit-1k", "/cache1", 1024, 64, False),
]
ENGINES = ["rgnix", "nginx"]
SERVER_CPUS = "10,11"
ORIGIN_CPUS = "6,7,8,9"
LOAD = SimpleNamespace(wrk="wrk", client_threads=4, client_cpus="0,1,2,3",
                       connection_close=False)


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True, help="rgnix source snapshot")
    parser.add_argument("--rgnix", type=Path, required=True)
    parser.add_argument("--nginx", type=Path, default=Path("/usr/sbin/nginx"))
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--seconds", type=int, default=8)
    parser.add_argument("--warmup", type=int, default=2)
    parser.add_argument("--smoke", action="store_true", help="one one-second window per engine and profile")
    args = parser.parse_args()

    sys.path.insert(0, str(args.source.resolve() / "scripts"))
    from benchmark_compare import (REPORT_LUA, command_output, measure, nginx_prelude,
                                   start, stop)
    from integration import certificate, free_port, request, wait_for

    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=False)
    out = work / "windows.json"
    data = work / "data"
    data.mkdir()
    for name, size in [("proxy1", 1024), ("proxy16", 16384), ("buffer16", 16384),
                       ("static16", 16384), ("cache1", 1024)]:
        (data / name).write_bytes(b"x" * size)
    certificate(work, 1, names=("localhost",))
    lua = work / "report.lua"
    lua.write_text(REPORT_LUA)
    ports = {}
    for key in ["origin", "http", "tls", "admin"]:
        port = free_port()
        while port in ports.values():
            port = free_port()
        ports[key] = port
    origin_dir = work / "origin"
    origin_dir.mkdir()
    origin_config = origin_dir / "nginx.conf"
    origin_config.write_text(nginx_prelude(origin_dir, 4) + f"""
    server {{
      listen 127.0.0.1:{ports['origin']} reuseport;
      root {data};
      add_header X-Origin bench always;
      location = /__status {{ stub_status; }}
    }}
    }}
    """)
    rgnix, nginx = args.rgnix.resolve(), args.nginx.resolve()
    binaries = {
        name: {"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
               "version": command_output([str(path), flag])}
        for name, path, flag in [("rgnix", rgnix, "--version"), ("nginx", nginx, "-V")]
    }
    results = {
        "started_at": now(), "settings": {
            "seconds": 1 if args.smoke else args.seconds, "warmup": 1 if args.smoke else args.warmup,
            "rounds": 1 if args.smoke else 2, "server_cpus": SERVER_CPUS, "origin_cpus": ORIGIN_CPUS,
            "client": vars(LOAD), "server_workers": 2, "origin_workers": 4,
            "thresholds_pct": {"rps_aa_and_cv": 10, "p99_aa_and_cv": 20},
        }, "profiles": PROFILES, "binaries": binaries, "ports": ports,
        "os": Path("/etc/os-release").read_text(), "kernel": command_output(["uname", "-a"]),
        "lscpu": command_output(["lscpu"]), "wrk": command_output(["wrk", "--version"], accepted=(0, 1)).splitlines()[0],
        "configs": {"origin": origin_config.read_text()}, "origin_baselines": [], "windows": [], "failures": [],
    }

    def save():
        temp = out.with_suffix(".tmp")
        temp.write_text(json.dumps(results, indent=2) + "\n")
        temp.replace(out)

    def exact(port, path, size, tls=False, cache=None, via_origin=False):
        status, headers, body = request(port, path, tls=tls, headers={"Host": "localhost"})
        assert status == 200 and body == b"x" * size, (status, len(body), size, path)
        if cache is not None:
            assert headers.get("x-cache") == cache, (headers, cache)
        if via_origin:
            assert headers.get("x-origin") == "bench", headers
        return {"status": status, "bytes": len(body), "cache": headers.get("x-cache"),
                "origin": headers.get("x-origin")}

    def origin_count():
        status, _, body = request(ports["origin"], "/__status")
        assert status == 200
        return int(body.splitlines()[2].split()[2])

    def config_for(engine, directory, profile, tls):
        is_rgnix = engine == "rgnix"
        header = ("events {}\nhttp {\naccess_log off;\nkeepalive_timeout 60s;\n" if is_rgnix
                  else nginx_prelude(directory, 2))
        keepalive = "" if is_rgnix else "keepalive 128; keepalive_requests 1000000; keepalive_timeout 60s;"
        reuseport = "" if is_rgnix else " reuseport"
        clear_connection = "" if is_rgnix else 'proxy_set_header Connection "";'
        port = ports["tls"] if tls else ports["http"]
        tls_config = (f"ssl_certificate {work}/cert.pem; ssl_certificate_key {work}/key.pem;"
                      if tls else "")
        cache_zone = (f"proxy_cache_path {directory}/cache keys_zone=bench:10m "
                      "max_size=64m inactive=1h use_temp_path=off;"
                      if profile == "cache-hit-1k" else "")
        cache_route = """
          location = /cache1 {
            proxy_buffering on;
            proxy_buffers 8 4k;
            proxy_cache bench;
            proxy_cache_valid 200 1h;
            add_header X-Cache $upstream_cache_status always;
            proxy_pass http://backend;
          }
        """ if cache_zone else ""
        return header + f"""
        upstream backend {{ server 127.0.0.1:{ports['origin']}; {keepalive} }}
        proxy_http_version 1.1;
        proxy_set_header Host localhost;
        {clear_connection}
        proxy_connect_timeout 5s;
        proxy_read_timeout 5s;
        proxy_send_timeout 5s;
        proxy_request_buffering off;
        proxy_next_upstream off;
        proxy_buffering off;
        {cache_zone}
        server {{
          listen 127.0.0.1:{port}{" ssl" if tls else ""}{reuseport};
          server_name localhost;
          {tls_config}
          root {data};
          location = /static16 {{ }}
          location = /proxy1 {{ proxy_pass http://backend; }}
          location = /proxy16 {{ proxy_pass http://backend; }}
          location = /buffer16 {{
            proxy_buffering on;
            proxy_buffers 8 4k;
            proxy_pass http://backend;
          }}
          {cache_route}
        }}
        }}
        """

    origin_command = ["taskset", "-c", ORIGIN_CPUS, str(nginx), "-p", str(origin_dir),
                      "-c", str(origin_config), "-g", "daemon off;"]
    results["origin_command"] = origin_command
    origin = start(origin_command, origin_dir / "process.log")
    try:
        wait_for(lambda: request(ports["origin"], "/__status")[0], 200)
        seconds, warmup = results["settings"]["seconds"], results["settings"]["warmup"]
        for path, size in [("/proxy1", 1024), ("/proxy16", 16384)]:
            exact(ports["origin"], path, size, via_origin=True)
            url = f"http://127.0.0.1:{ports['origin']}{path}"
            warm = measure(LOAD, url, lua, 256, warmup, origin, origin)
            run = measure(LOAD, url, lua, 256, seconds, origin, origin)
            results["origin_baselines"].append({"path": path, "bytes": size, "concurrency": 256,
                                                 "warmup": warm, "run": run})
            save()
            assert not warm["errors"] and not run["errors"] and run["requests"], run
            print(f"origin {path} {run['rps']:.0f} req/s", flush=True)

        for round_index in range(results["settings"]["rounds"]):
            profiles = PROFILES if round_index == 0 else list(reversed(PROFILES))
            order = ENGINES if round_index == 0 else list(reversed(ENGINES))
            engines = order if args.smoke else order + list(reversed(order))
            for profile, path, size, concurrency, tls in profiles:
                for slot, engine in enumerate(engines, 1):
                    key = f"{round_index + 1}-{profile}-c{concurrency}-{slot}-{engine}"
                    directory = work / key
                    directory.mkdir()
                    config = directory / "nginx.conf"
                    config.write_text(config_for(engine, directory, profile, tls))
                    results["configs"][key] = config.read_text()
                    is_rgnix = engine == "rgnix"
                    if is_rgnix:
                        command = [str(rgnix), "serve", "-c", str(config), "--engine", "hyper",
                                   "--threads", "2", "--admin", f"127.0.0.1:{ports['admin']}",
                                   "--max-inflight", "4096", "--max-plugin-instances", "512",
                                   "--upstream-keepalive-pool-size", "128", "--shutdown-grace-seconds", "0",
                                   "--shutdown-timeout-seconds", "5", "--hyper-max-handshakes", "4096",
                                   "--hyper-max-handshakes-per-ip", "4096", "--hyper-max-connections-per-ip", "16384"]
                    else:
                        command = [str(nginx), "-p", str(directory), "-c", str(config), "-g", "daemon off;"]
                    command = ["taskset", "-c", SERVER_CPUS, *command]
                    sample = {"key": key, "round": round_index + 1, "slot": slot, "engine": engine,
                              "profile": profile, "concurrency": concurrency, "body_bytes": size,
                              "command": command, "started_at": now()}
                    results["windows"].append(sample)
                    process = start(command, directory / "process.log", "hyper" if is_rgnix else None)
                    try:
                        port = ports["tls" if tls else "http"]
                        ready_port = ports["admin"] if is_rgnix else port
                        ready_path = "/readyz" if is_rgnix else "/static16"
                        wait_for(lambda: request(ready_port, ready_path, tls=tls and not is_rgnix)[0],
                                 200, timeout=10)
                        cache = profile == "cache-hit-1k"
                        via_origin = profile != "static-16k"
                        if cache:
                            sample["fill"] = exact(port, path, size, cache="MISS", via_origin=True)
                        sample["preflight"] = exact(port, path, size, tls=tls, cache="HIT" if cache else None,
                                                    via_origin=via_origin)
                        if tls:
                            import socket
                            with socket.create_connection(("127.0.0.1", port)) as sock:
                                with ssl._create_unverified_context().wrap_socket(sock, server_hostname="localhost") as conn:
                                    sample["tls"] = {"version": conn.version(), "cipher": conn.cipher()}
                        url = f"{'https' if tls else 'http'}://127.0.0.1:{port}{path}"
                        metrics = ports["admin"] if is_rgnix else None
                        sample["warmup"] = measure(LOAD, url, lua, concurrency, warmup, process, origin, metrics)
                        count_before = origin_count()
                        sample["run"] = run = measure(LOAD, url, lua, concurrency, seconds, process, origin, metrics)
                        sample["origin_requests"] = origin_count() - count_before - 1
                        sample["postflight"] = exact(port, path, size, tls=tls, cache="HIT" if cache else None,
                                                     via_origin=via_origin)
                        if cache or not via_origin:
                            assert sample["origin_requests"] == 0, sample["origin_requests"]
                        assert run["requests"] and sample["warmup"]["requests"]
                        assert not run["errors"] and not sample["warmup"]["errors"], "wrk errors"
                        print(f"{key}: {run['rps']:.0f} req/s p99 {run['p99_ms']:.3f} ms "
                              f"CPU {run['server_cpu_cores']:.2f} origin {sample['origin_requests']}", flush=True)
                    except Exception as exc:
                        sample["failure"] = repr(exc)
                        print(f"{key}: {exc!r}", flush=True)
                        results["failures"].append(key)
                    finally:
                        stop(process)
                        sample["completed_at"] = now()
                        save()
        results["completed_at"] = now()
    finally:
        stop(origin)
        save()
    return bool(results["failures"])


if __name__ == "__main__":
    sys.exit(main())

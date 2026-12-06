#!/usr/bin/env python3
"""Paired cache/buffer benchmarks using the existing wrk/CPU measurement helpers."""
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import statistics
import subprocess
import time
from types import SimpleNamespace

from benchmark_compare import measure, start, stop, REPORT_LUA
from integration import free_port, request, wait_for


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--seconds", type=int, default=5)
    parser.add_argument("--rounds", type=int, default=4)
    parser.add_argument("--concurrency", type=int, default=32)
    parser.add_argument("--cases", nargs="+", choices=["cache-1k", "cache-1m", "buffer-1m", "fill-1k", "fill-1m"])
    parser.add_argument("--syscalls", action="store_true", help="fixed request count under strace; not a throughput measurement")
    args = parser.parse_args()
    if min(args.seconds, args.rounds) < 1 or args.concurrency < 2:
        parser.error("seconds/rounds must be positive and concurrency at least 2")
    if not set(range(6)) <= os.sched_getaffinity(0):
        parser.error("this fixture requires Linux CPUs 0..5")
    work = args.work_dir.resolve()
    work.mkdir(parents=True, exist_ok=False)
    ports = {key: free_port() for key in ["origin", "http", "admin"]}
    files = work / "files"
    files.mkdir()
    sizes = {name: size for name, size in {"cache-1k": 1024, "cache-1m": 1024 * 1024, "buffer-1m": 1024 * 1024, "fill-1k": 1024, "fill-1m": 1024 * 1024}.items() if not args.cases or name in args.cases}
    cache_status = {name: "HIT" if name.startswith("cache-") else "BYPASS" if name.startswith("fill-") else None for name in sizes}
    for name, size in sizes.items():
        (files / name).write_bytes(b"x" * size)
    origin_conf = work / "origin.conf"
    origin_conf.write_text(f"pid {work}/origin.pid; error_log stderr warn; events {{}} http {{ access_log off; server {{ listen 127.0.0.1:{ports['origin']}; root {files}; }} }}")
    config = work / "proxy.conf"
    config.write_text(f"""events {{}} http {{ access_log off;
        proxy_cache_path {work}/cache keys_zone=qa:10m max_size=64m inactive=1h use_temp_path=off;
        server {{ listen 127.0.0.1:{ports['http']}; server_name localhost;
        proxy_cache qa; proxy_cache_valid 200 1h; add_header X-Cache $upstream_cache_status always;
        location = /buffer-1m {{ proxy_cache off; proxy_buffers 2 1k; proxy_pass http://127.0.0.1:{ports['origin']}; }}
        location /fill- {{ proxy_cache_bypass 1; proxy_pass http://127.0.0.1:{ports['origin']}; }}
        location / {{ proxy_pass http://127.0.0.1:{ports['origin']}; }} }} }}""")
    binaries = {name: str(path.resolve()) for name, path in [("baseline", args.baseline), ("candidate", args.candidate)]}
    settings = SimpleNamespace(wrk="wrk", client_threads=2, client_cpus="2,3", connection_close=False)
    result = {"binaries": {name: {"path": path, "sha256": hashlib.sha256(Path(path).read_bytes()).hexdigest()} for name, path in binaries.items()},
              "settings": {"seconds": args.seconds, "rounds": args.rounds, "concurrency": args.concurrency, "server_cpus": "0,1", "client_cpus": "2,3", "origin_cpus": "4,5", "syscalls": args.syscalls, "hyper_max_handshakes": 4096, "hyper_max_handshakes_per_ip": 4096, "hyper_max_connections_per_ip": 16384}, "records": []}
    origin = server = None
    try:
        origin = start(["taskset", "-c", "4,5", "/usr/sbin/nginx", "-p", str(work), "-c", str(origin_conf), "-g", "daemon off;"], work / "origin.log")
        wait_for(lambda: request(ports["origin"], "/" + next(iter(sizes)))[0], 200)
        # Baseline, control (same executable), candidate; alternate the order to expose drift.
        runs = [(round_index, engine) for round_index in range(args.rounds) for engine in (["baseline", "control", "candidate"] if round_index % 2 == 0 else ["candidate", "control", "baseline"])]
        for round_index, engine in runs:
            binary = binaries["baseline" if engine == "control" else engine]
            command = ["taskset", "-c", "0,1", binary, "serve", "-c", str(config), "--engine", "hyper", "--threads", "2", "--admin", f"127.0.0.1:{ports['admin']}", "--shutdown-grace-seconds", "0", "--hyper-max-handshakes", "4096", "--hyper-max-handshakes-per-ip", "4096", "--hyper-max-connections-per-ip", "16384"]
            trace = work / f"trace-{round_index}-{engine}.txt"
            if args.syscalls and not (work / "cache").exists():
                seed = start(command, work / "seed.log", "hyper")
                try:
                    wait_for(lambda: request(ports["admin"], "/readyz")[0], 200)
                    for case in sizes:
                        assert request(ports["http"], "/" + case)[0] == 200
                finally:
                    stop(seed)
            if args.syscalls:
                command = ["strace", "-f", "-c", "-o", str(trace), *command]
            server = start(command, work / f"server-{round_index}-{engine}.log", "hyper")
            wait_for(lambda: request(ports["admin"], "/readyz")[0], 200)
            for case, size in sizes.items():
                first = request(ports["http"], "/" + case)
                status, headers, body = request(ports["http"], "/" + case)
                expected_cache = cache_status[case]
                assert status == 200 and (expected_cache is None or headers.get("x-cache") == expected_cache) and body == b"x" * size
                if args.syscalls:
                    before = time.monotonic()
                    connection = http.client.HTTPConnection("127.0.0.1", ports["http"], timeout=10)
                    for _ in range(100):
                        connection.request("GET", "/" + case, headers={"Host": "localhost"})
                        response = connection.getresponse()
                        assert response.status == 200 and (expected_cache is None or response.getheader("X-Cache") == expected_cache) and response.read() == b"x" * size
                    connection.close()
                    sample = {"requests": 100, "seconds": time.monotonic() - before}
                else:
                    lua = work / f"{case}.lua"
                    lua.write_text(f'''local threads = {{}}
bad, checked = 0, 0
function setup(thread)
 threads[#threads + 1] = thread
end
function response(status, headers, body)
 checked = checked + 1
 if status ~= 200 or #body ~= {size} or {str(expected_cache is not None).lower()} and (headers["X-Cache"] or headers["x-cache"]) ~= {json.dumps(expected_cache) if expected_cache else 'nil'} then bad = bad + 1 end
end
''' + REPORT_LUA.replace('  local e = summary.errors', '  local bad, checked = 0, 0\n  for _, thread in ipairs(threads) do bad = bad + thread:get("bad"); checked = checked + thread:get("checked") end\n  local e = summary.errors').replace('"p50_ms"', '"bad":%d,"checked":%d,"p50_ms"').replace('latency:percentile(50)', 'bad, checked, latency:percentile(50)'))
                    warmup = measure(settings, f"http://127.0.0.1:{ports['http']}/{case}", lua, args.concurrency, 2, server, origin)
                    result.setdefault("warmups", []).append({"engine": engine, "case": case, **warmup})
                    (work / "results.json").write_text(json.dumps(result, indent=2) + "\n")
                    assert warmup["errors"] == 0 and warmup["bad"] == 0 and warmup["checked"] == warmup["requests"], warmup
                    sample = measure(settings, f"http://127.0.0.1:{ports['http']}/{case}", lua, args.concurrency, args.seconds, server, origin)
                    assert sample["errors"] == 0 and sample["bad"] == 0 and sample["checked"] == sample["requests"], sample
                result["records"].append({"round": round_index, "engine": engine, "case": case, **sample})
                (work / "results.json").write_text(json.dumps(result, indent=2) + "\n")
                if args.syscalls:
                    print(f"{round_index + 1} {engine} {case}: {sample['requests']} validated requests under strace", flush=True)
                else:
                    print(f"{round_index + 1} {engine} {case}: {sample['rps']:.1f} req/s", flush=True)
            if args.syscalls:
                import signal
                os.killpg(server.pid, signal.SIGTERM)
                server.wait(timeout=20)
            else:
                stop(server)
            server = None
        if not args.syscalls:
            result["summary"] = {}
            for case in sizes:
                medians = {engine: {key: statistics.median(record[key] for record in result["records"] if record["engine"] == engine and record["case"] == case) for key in ["rps", "p99_ms", "server_cpu_us_per_request", "peak_pss_kib"]} for engine in ["baseline", "control", "candidate"]}
                calibration = abs(medians["control"]["rps"] / medians["baseline"]["rps"] - 1)
                result["summary"][case] = {"medians": medians, "aa_rps_difference": calibration, "aa_passed": calibration <= .05, "candidate_rps_change": medians["candidate"]["rps"] / medians["baseline"]["rps"] - 1, "candidate_cpu_change": medians["candidate"]["server_cpu_us_per_request"] / medians["baseline"]["server_cpu_us_per_request"] - 1}
        (work / "results.json").write_text(json.dumps(result, indent=2) + "\n")
    finally:
        if server and args.syscalls:
            import signal
            os.killpg(server.pid, signal.SIGTERM)
            server.wait(timeout=20)
        else:
            stop(server)
        stop(origin)


if __name__ == "__main__":
    main()

            import statistics
            shared = Path(os.environ['RGNIX_TLS_PERF_CERTS'])
            # Match key material, protocol and CPU placement across all artifacts.
            os.sched_setaffinity(0, {2, 3})
            for task in Path(f'/proc/{processes[0].pid}/task').iterdir():
                try: os.sched_setaffinity(int(task.name), {0, 1})
                except ProcessLookupError: pass
            context = ssl._create_unverified_context()
            context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_2
            body = json.dumps({'request': {'uid': 'fixed-work', 'kind': {'group': 'networking.k8s.io', 'kind': 'Ingress'}, 'operation': 'DELETE'}}).encode()
            wire = b'POST /admission/ingress HTTP/1.1\r\nHost: admission.test\r\nConnection: close\r\nContent-Length: ' + str(len(body)).encode() + b'\r\n\r\n' + body
            fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert((shared/'cert.pem').read_text())).hexdigest()
            def exchange():
                with context.wrap_socket(socket.create_connection(('127.0.0.1', admission_port), timeout=5), server_hostname='admission.test') as connection:
                    assert not connection.session_reused
                    assert hashlib.sha256(connection.getpeercert(binary_form=True)).hexdigest() == fingerprint
                    connection.sendall(wire)
                    response = http.client.HTTPResponse(connection)
                    response.begin()
                    received = json.loads(response.read())
                    assert response.status == 200 and received['response']['uid'] == 'fixed-work' and received['response']['allowed']
            def cpu():
                fields = Path(f'/proc/{processes[0].pid}/stat').read_text().split()
                return (int(fields[13]) + int(fields[14])) / os.sysconf('SC_CLK_TCK')
            for _ in range(100): exchange()
            started, before_cpu = time.perf_counter(), cpu()
            latencies = []
            count = int(os.environ.get('RGNIX_TLS_PERF_REQUESTS', '4000'))
            for _ in range(count):
                at = time.perf_counter(); exchange(); latencies.append(time.perf_counter() - at)
            duration, consumed = time.perf_counter() - started, cpu() - before_cpu
            result = {'binary': binary, 'binary_sha256': hashlib.sha256(Path(binary).read_bytes()).hexdigest(), 'requests': count, 'errors': 0, 'tls': 'TLS1.2 full handshake; fixed RSA key; no resumption', 'certificate_sha256': fingerprint, 'server_cpus': [0, 1], 'client_cpus': [2, 3], 'wall_seconds': duration, 'server_cpu_seconds': consumed, 'server_cpu_us_per_request': consumed * 1e6 / count, 'latency_p50_ms': statistics.median(latencies) * 1000, 'latency_p99_ms': sorted(latencies)[int(len(latencies)*.99)-1]*1000}
            Path(os.environ['RGNIX_TLS_PERF_OUTPUT']).write_text(json.dumps(result, indent=2)+'\n')
            print(json.dumps(result), flush=True)
            return

# v0.6.0 validation scope

The stability retest before merging the Hyper-only changes started from `9fd41d0` and used a local debug build with the `http3` feature on Linux amd64 with Rust 1.98.0. Kubernetes fault injection used a local mock API and the same resources for both engines. For evidence about released artifacts, see the [tagged release workflow](https://github.com/SamuelSupe/rgnix/actions/workflows/release.yml?query=branch%3Av0.6.0).

| Scenario | Local result |
| --- | --- |
| Controller publication I/O failure | The replica became unready, refused new requests and resumed publication without a restart once writes recovered. |
| Gateway publication Service returned 503, timed out on read or was deleted | Addresses survived transient failures, refreshed after recovery and were removed after confirmed deletion. |
| Slow Gateway status requests and Lease loss | At most eight status requests ran concurrently. Losing the Lease stopped queued requests from starting. |
| Stalled Ingress canary progress writes | Endpoint withdrawal and new route publication fell from about 3.05 seconds to 0.16 seconds. Progress persisted once the API recovered. |
| Duplicate HTTP/3 SNI names | The handshake used the first configured certificate, as on other transports. |

The retest passed 41 Rust tests and 61 Ingress regressions. Both Hyper and Pingora were tested for configuration changes during stalled canary initialization and progress writes. Earlier protocol regressions passed 77 Hyper checks, including HTTP/3 session resumption, certificate rotation and duplicate SNI names.

Local microbenchmarks covered two isolated operations. With 2,000 Services, 8,000 EndpointSlices and 1,000 references, median resource matching time fell from about 192 ms to 1.3 ms, including one index build. With 1,000 SNI entries, median lookup time fell from about 26.2 µs to 81 ns. These measurements cover lookups only. See [Performance history](performance.md) for test conditions, limitations and historical data.

## Local NGINX comparison { #nginx-benchmark }

On December 6, 2026, the local Hyper snapshot `731637e` and NGINX 1.28.0 ran in the same OrbStack Linux arm64 guest. Each used two workers. The test alternated the order across eight scenarios. The 64 measured windows handled 64,717,279 requests with zero wrk errors. The table lists medians across four windows per server.

| Scenario | Connections | rgnix req/s | NGINX req/s | rgnix P99 ms | NGINX P99 ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 KiB streaming proxy | 64 | 122,171 | 143,042 | 1.331 | 2.106 |
| 1 KiB streaming proxy | 256 | 90,160 | 125,189 | 7.375 | 4.046 |
| 16 KiB streaming proxy | 64 | 111,293 | 89,023 | 1.381 | 1.554 |
| 16 KiB streaming proxy | 256 | 97,740 | 88,448 | 5.031 | 4.902 |
| 16 KiB buffered proxy | 64 | 80,960 | 107,220 | 1.892 | 1.500 |
| 16 KiB static file | 64 | 121,070 | 292,920 | 3.183 | 0.466 |
| 1 KiB TLS streaming proxy | 64 | 91,711 | 100,556 | 1.732 | 1.662 |
| 1 KiB warm cache hit | 64 | 132,672 | 194,127 | 4.425 | 1.157 |

No scenario met both the preset A/A difference and CV limits for throughput and P99 together. The numbers describe this local snapshot. Final release binaries, fixed arrival rates and production capacity need separate measurements.

## Acceptance limits

On a real cluster, follow [Production readiness](production-readiness.md) to record the candidate image digest, traffic mix, error rate, P99, RSS, file descriptors and dropped logs. Multi-node kind on one host can validate Kubernetes behavior. Production capacity, physical failure domains and 24-hour stability each need independent evidence.

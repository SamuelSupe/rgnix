# rgnix documentation

rgnix is a Rust HTTP server, reverse proxy, and Kubernetes Ingress and Gateway API controller. It supports a documented NGINX configuration subset and compiles RGL routing scripts when configuration loads.

**v1.0.4** fixes stalls at the rate limiter’s key limit and separates default cache entries by upstream Host. If your configuration only sets compression levels, add `gzip on;` or `brotli on;` to keep compression enabled. [v1.0.4 release notes](../releases/v1.0.4.md) · [Install and verify](../install-binary.md) · [Upgrade to 1.0](../upgrade-1.0.md)

## Get started

| Task | Guide |
| --- | --- |
| Install and verify a Linux binary | [Install and verify](../install-binary.md#verify-and-run) (Chinese, with shell commands) |
| Build from source, run the standalone example, or install the Gateway chart | [English quickstart](https://github.com/SamuelSupe/rgnix#quick-start) |
| Move an existing NGINX or Ingress configuration | [Migration](../migration.md) · [NGINX compatibility](../compatibility.md) (Chinese) |
| Deploy a Gateway and attach routes | [Gateway API](../gateway-api.md) |
| Add programmable routing or body inspection | [RGL](../rgl.md) · [Request body inspection](../request-body.md) (Chinese) |
| Track configuration publication and traffic | [Replica publication](../publication.md) · [Metrics](../metrics.md) · [OTLP](../otlp.md) (Chinese) |
| Verify an archive, chart, or image | [Release engineering](../releases.md) |

The [v1.0.0 release workflow](https://github.com/SamuelSupe/rgnix/actions/runs/48023519503) records the native binary, security, MSRV, and multi-node Kubernetes Gateway gates. The [production acceptance guide](../production-readiness.md) (Chinese) covers capacity, sustained load and failure recovery in your deployment.

# rgnix documentation

rgnix is a Rust HTTP server, reverse proxy, and Kubernetes Ingress and Gateway API controller. It supports a documented NGINX configuration subset and compiles RGL routing scripts when configuration loads.

**Version 0.7.0 Preview** adds Wasm plugin ABI v2, hybrid post-quantum TLS and XDP ABI 3. [Release notes](../releases/v0.7.0.md) · [简体中文](../index.md)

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

The [v0.7.0 release workflow](https://github.com/SamuelSupe/rgnix/actions/runs/47884499175) records the native binary and Kubernetes gates. The [production acceptance guide](../production-readiness.md) (Chinese) covers capacity, sustained load and failure recovery in your deployment.

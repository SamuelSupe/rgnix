# rgnix documentation

rgnix is a Rust HTTP server, reverse proxy, and Kubernetes Ingress and Gateway API controller. It supports a documented NGINX configuration subset and compiles RGL routing scripts when configuration loads.

**Version 0.6.0 Preview** uses Hyper, adds disk-backed proxy caching and bounded buffering, and improves Kubernetes controller recovery. Request-rate limits apply per process. [Release notes](../releases/v0.6.0.md) · [简体中文](../index.md)

## Get started

| Task | Guide |
| --- | --- |
| Install and verify a Linux binary | [Linux installation](../install-binary.md) |
| Run the example, build from source, or install the Ingress chart | [English quickstart](https://github.com/SamuelSupe/rgnix#quick-start) |
| Move an existing NGINX or Ingress configuration | [Migration](../migration.md) · [NGINX compatibility](../compatibility.md) |
| Deploy a Gateway and attach routes | [Gateway API](../gateway-api.md) |
| Add programmable routing or body inspection | [RGL](../rgl.md) · [Request body inspection](../request-body.md) |
| Track configuration publication and traffic | [Replica publication](../publication.md) · [Metrics](../metrics.md) · [OTLP](../otlp.md) |
| Verify an archive, chart, or image | [Release engineering](../releases.md) |

The [production acceptance guide](../production-readiness.md) covers deployment-specific evidence for capacity, long-running workloads, and physical fault domains. [v0.6.0 validation scope](../validation-release-0.6.0.md)

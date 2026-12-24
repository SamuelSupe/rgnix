# Distributed tracing and log correlation

`serve`, `ingress` and `gateway` can export access logs and trace spans together over OTLP. A request creates a server span, and each actual backend call creates a client span. External authentication and dispatched traffic mirrors have separate client spans. The incoming W3C `traceparent` determines the trace ID and parent span. Forwarded requests carry the current client span's `traceparent` and any valid `tracestate`.

External Envoy rate-limit calls also produce a separate `rate_limit` client span.

## Enabling logs and spans together

```sh
export OTEL_SERVICE_NAME=rgnix-edge
export OTEL_RESOURCE_ATTRIBUTES='deployment.environment.name=production,service.namespace=edge'

rgnix serve -c nginx.conf \
  --otlp-logs-endpoint http://collector:4318/v1/logs \
  --otlp-traces-endpoint http://collector:4318/v1/traces \
  --trace-sample-ratio 0.1
```

The endpoints accept the standard `ExportLogsServiceRequest` and `ExportTraceServiceRequest` protobuf messages respectively. rgnix pushes via **OTLP/HTTP protobuf**, while Prometheus still scrapes `/metrics`. Configure the full receiver URLs. rgnix opens no OTLP receiver port. Use a Collector to forward to gRPC or vendor-specific protocols.

The two signals use separate bounded background queues. Requests never wait synchronously for the telemetry platform. Logs and traces may arrive at different times. Correlate them by ID.

| Setting | Default and behavior |
|---|---|
| `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` / `--otlp-traces-endpoint` | Full traces URL. CLI takes precedence. |
| `RGNIX_TRACE_SAMPLE_RATIO` / `--trace-sample-ratio` | 0.1, range 0..1. Applies only to root requests without a valid parent context. |
| `OTEL_TRACES_EXPORTER` | An explicit traces endpoint enables export. `none` disables it. `otlp` enables it with a generic endpoint. |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | Generic base URL. Adds `/v1/traces` when tracing is enabled. Setting this alone leaves tracing off. |
| `OTEL_EXPORTER_OTLP_TRACES_HEADERS` | Comma-separated `key=value` pairs, such as `Authorization=Bearer%20TOKEN` |
| `OTEL_EXPORTER_OTLP_TRACES_CERTIFICATE` | Additional trusted PEM CA file. Hostname verification remains enabled. |
| `OTEL_EXPORTER_OTLP_TRACES_PROTOCOL` | `http/protobuf`. Other protocols prevent startup. |
| `OTEL_EXPORTER_OTLP_TRACES_TIMEOUT` | 5000 ms, range 1..30000. Total batch export budget, including retry delays. |
| `OTEL_BSP_MAX_QUEUE_SIZE` | 2048 spans, range 1..16384 |
| `OTEL_BSP_MAX_EXPORT_BATCH_SIZE` | 256 spans, range 1..512, at most the queue capacity |
| `OTEL_BSP_SCHEDULE_DELAY` | 1000 ms, range 1..60000. Wait starts with the first span. |
| `OTEL_SDK_DISABLED=true` | Disables OTLP logs and traces. Local logging follows its own configuration. |

Trace-specific HEADERS/CERTIFICATE/PROTOCOL/TIMEOUT settings override the corresponding generic OTLP variables individually. Header sets do not merge. `OTEL_SERVICE_NAME` and `OTEL_RESOURCE_ATTRIBUTES` apply to both logs and traces. Authentication, TLS, retry behavior and persistence limits match the [log exporter](otlp.md). Restart to change exporter parameters. SIGHUP leaves exporters in place.

## Parent spans and propagation

```text
Caller span
└─ rgnix server span                ← span_id in this access log
   ├─ auth client span              → external authentication service
   ├─ proxy client span             → application backend or next rgnix
   │  └─ next server span
   └─ mirror client span            → mirror backend
```

- A request chain shares one trace ID. Each enabled server or client span has a distinct nonzero span ID. Each authentication retry creates a new child span. Asynchronous mirror calls can finish after the server span.
- A valid parent's sampled bit takes precedence. Incoming `01` samples even at a local ratio of 0. Incoming `00` skips span export even at a ratio of 1. Unsampled requests still create and propagate context, and access logs can record their IDs and `trace_sampled=false`.
- Missing, invalid or duplicate `traceparent`, zero IDs and invalid hex create a new root context and remove orphaned `tracestate`. Version `00` requires the exact specified length. Future versions are parsed for known fields under compatibility rules, and downstream output uses version `00`.
- Multiple `tracestate` headers merge in order. An invalid member, duplicate key or more than 32 members discards the state while keeping the valid parent. Propagation is capped at 512 bytes. To fit the limit, rgnix removes whole members larger than 128 bytes first, then whole members from the end. Vendor values are never truncated.
- With tracing enabled, rgnix injects the final context after configured and RGL header changes so spans match the actual outgoing request. With tracing off, rgnix creates no proxy span and preserves existing forwarding behavior for primary proxy requests. A valid incoming parent can still correlate access logs.
- rgnix does not inject a response `traceparent` or automatically generate or parse `baggage`, B3 or proprietary Jaeger propagation headers. Ordinary header forwarding rules still apply.

Try sending this request to the proxy.

```sh
curl -H 'Host: example.test' \
  -H 'traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01' \
  -H 'tracestate: example=release7' \
  http://127.0.0.1:8080/
```

The receiver's server span should continue trace `4bf92f3577b34da6a3ce929d0e0e4736` with parent ID `00f067aa0ba902b7`. The backend receives the same trace ID, a fresh client span ID and `example=release7`. An uninstrumented backend can receive these headers but needs its own SDK to create application spans.

## Log contents

Local combined and JSON access logs include the following correlation fields and support [file rotation](log-rotation.md).

| Field | Meaning |
|---|---|
| `trace_id` | 32 lowercase hexadecimal digits |
| `span_id` | Proxy server span ID, or the valid incoming parent ID if tracing is off |
| `parent_span_id` | Parent of the proxy server span. `-` for root requests or when tracing is off. |
| `upstream_span_id` | Primary backend client span ID, or `-` if absent |
| `trace_sampled` | Sampling decision as a JSON boolean |

```nginx
http {
    access_log /var/log/rgnix/access.log json;
    rgnix_log_rotation size=100m interval=1d keep=7 gzip=on;
    # Add your upstream/server/location configuration and create a writable directory first.
}
```

If you use a `rgnix_log_fields` or Ingress `rgnix.io/log-fields` allowlist, add the new fields you want to keep. Error logs for failed requests also include `trace_id` and `span_id`.

OTLP LogRecord uses native `trace_id`, `span_id` and sampling flags, plus `rgnix.parent_span_id` and `rgnix.upstream.span_id` attributes. `access_log off` disables access logs while independently enabled traces continue. OTLP traces carry full spans. Local access logs store the correlation fields above.

## Span fields and runtime limits

Spans include start and end times in nanoseconds, kind, parent ID, `trace_state`, parent context remote flags, status, request method, response status and configured route and backend identifiers. The server's `http.route` and span name use the configured route pattern. The client `rgnix.upstream.role` is `proxy`, `auth` or `mirror`. Unknown HTTP methods are recorded as `_OTHER` with `http.request.method_original` preserved.

HTTP 5xx and transport errors set ERROR. HTTP 4xx sets UNSET for the server and ERROR for the client that received the status. Nonzero gRPC status sets ERROR. `error.type` uses bounded categories or status codes. Underlying error text is excluded. Healthy requests use UNSET. The management port, background health checks and Kubernetes controller API requests do not produce these application spans.

Spans exclude bodies, queries, Cookie, Authorization and arbitrary application headers. The exception is `tracestate`, which propagates and exports explicitly. Callers should keep sensitive data out of vendor state. Long-lived requests export their span at completion. Open SSE and WebSocket connections have no completed span yet.

Limits are 16 KiB per encoded span, 1 MiB per batch and 64 KiB per response. A full queue drops new spans. Export failures never block application requests. Each exporter gets up to five seconds to flush at shutdown. Queues are in memory and either signal can be lost independently. Use a Collector for disk buffering.

`/metrics` exposes `rgnix_otlp_traces_exported_total`, `dropped_total{reason}`, `export_errors_total`, `retries_total`, `partial_success_total` and `pending`. The last five also use the `rgnix_otlp_traces_` prefix. Check the accepted count first, then search the platform by trace ID. The SaaS platform controls indexing, queries and retention.

## Kubernetes / Helm { #ingress-helm }

```yaml
otlpLogs:
  endpoint: https://collector.observability.svc:4318/v1/logs
  serviceName: rgnix-ingress
  resourceAttributes: deployment.environment.name=production
  headersSecret:
    name: otlp-auth
    key: headers
  caConfigMap:
    name: otlp-ca
    key: ca.crt
otlpTraces:
  endpoint: https://collector.observability.svc:4318/v1/traces
  sampleRatio: 0.1
  headersSecret:
    name: otlp-auth
    key: headers
  caConfigMap:
    name: otlp-ca
    key: ca.crt
```

Keep the Secret and ConfigMap in the controller namespace. Omit the relevant entries for system-trusted certificates or when authentication is unnecessary. Both signals share `otlpLogs.serviceName/resourceAttributes` and automatically include Pod and namespace resource attributes. Both replicas export independently of Lease leadership. Set the Ingress annotation `rgnix.io/log-format: json` for JSON access logs on stdout.

## Experiment Baggage & Paired Sampling (v2.0)

When `RoutePolicy.spec.experiment` is active on a Gateway route, rgnix strips any client-supplied `x-rgnix-*` headers and `rgnix.*` baggage entries, injects trusted W3C `baggage` (`rgnix.exp.id`, `rgnix.variant`, `rgnix.traffic_type`, `rgnix.pair_id`, `rgnix.warmup`, etc.) alongside upstream `x-rgnix-*` headers, and propagates a shared `rgnix.pair_id` across both the baseline and shadow requests. When `forceTraceSample: true` is enabled on a shadowed request, rgnix sets the W3C `traceparent` sampled flag (`01`) so baseline and shadow spans are captured together for paired comparison. See [Agent-Native Traffic Gateway](agent-gateway.md).

See [W3C Trace Context](https://www.w3.org/TR/trace-context/), [OTLP](https://opentelemetry.io/docs/specs/otlp/) and [HTTP span status conventions](https://opentelemetry.io/docs/specs/semconv/http/http-spans/).

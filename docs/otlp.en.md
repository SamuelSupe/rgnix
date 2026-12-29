# OTLP access logs

`serve`, `ingress` and `gateway` can send access logs to an OpenTelemetry Collector or third-party platform supporting **OTLP/HTTP protobuf**. Export is off by default. Existing file and stdout logging continues.

## Standalone service

```sh
export OTEL_SERVICE_NAME=rgnix-edge
export OTEL_RESOURCE_ATTRIBUTES='deployment.environment.name=production,service.namespace=edge'
export OTEL_EXPORTER_OTLP_LOGS_ENDPOINT='https://YOUR_PLATFORM/v1/logs'
# Supply authentication through the environment or a Secret as required by the platform.
export OTEL_EXPORTER_OTLP_LOGS_HEADERS='Authorization=Bearer%20YOUR_TOKEN'

rgnix serve -c nginx.conf
```

You can also pass `--otlp-logs-endpoint http://127.0.0.1:4318/v1/logs`. This **full log URL** is used as supplied, including custom paths and query parameters. CLI values override environment variables. Error output omits endpoint URLs, authentication headers and collector response bodies.

With a generic `OTEL_EXPORTER_OTLP_ENDPOINT=http://collector:4318/tenant`, rgnix appends `/v1/logs` to form `/tenant/v1/logs`. The log-specific endpoint takes precedence. Without an endpoint, rgnix starts no export thread.

Log-specific `OTEL_EXPORTER_OTLP_LOGS_HEADERS`, `_PROTOCOL`, `_TIMEOUT` and `_CERTIFICATE` override their generic `OTEL_EXPORTER_OTLP_*` counterparts individually. Header sets do not merge. Supply comma-separated `key=value` pairs. Escape spaces, commas and equals signs as `%20`, `%2C` and `%3D`. Ordinary HTTP authentication headers such as Bearer, Basic and platform API keys are supported. You cannot override Host, Content-Length or transfer encoding fields.

HTTPS verifies the hostname and system CA chain by default. To trust a private CA, set `OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE=/path/ca-bundle.pem` to add the PEM certificates. Verification cannot be skipped, and redirects are never followed automatically. The exporter connects directly without reading HTTP_PROXY or HTTPS_PROXY. Use a Collector for a network proxy, gRPC, compression, mTLS, vendor-specific authentication or multiple destinations.

## Kubernetes / Helm

```yaml
# values-otlp.yaml
otlpLogs:
  endpoint: https://YOUR_PLATFORM/v1/logs
  serviceName: rgnix-ingress
  resourceAttributes: deployment.environment.name=production,service.namespace=edge
  headersSecret:
    name: otlp-auth
    key: headers
  # Optional PEM CA from a ConfigMap in the same namespace.
  caConfigMap:
    name: ""
    key: ca.crt
```

Create a Secret named `otlp-auth` in the controller namespace with the header string above in its `headers` key. Use a secret manager to keep tokens out of Helm values and command arguments. Install your newly built image with the following command.

```sh
helm upgrade --install rgnix charts/rgnix \
  --namespace rgnix-system --create-namespace \
  --set image.repository=YOUR_REGISTRY/rgnix \
  --set image.tag=YOUR_BUILD_TAG \
  -f values-otlp.yaml
```

The chart adds `k8s.namespace.name` and `k8s.pod.name` automatically. Each replica exports its own requests regardless of Lease leadership. Custom deployments can set the environment variables below directly. Restart Pods after changes to exporter settings, authentication, CAs or Secret-backed environment variables. In standalone mode, SIGHUP reloads routes, the `access_log` switch and [local rotation policy](log-rotation.md) while leaving the OTLP exporter in place.

## Fields and controls

rgnix creates an OTLP LogRecord when a request completes. The Resource contains `service.name` (default `rgnix`), `service.version` and custom attributes. The InstrumentationScope is `rgnix.access`. The timestamp is the completion time in Unix nanoseconds, and the Body is always `HTTP access`.

| Log attribute | Meaning |
|---|---|
| `http.request.method` | Original request method |
| `url.path` / `url.scheme` | Original path without query and HTTP/HTTPS scheme |
| `server.address` / `client.address` | Request hostname and directly connected client IP. X-Forwarded-For is untrusted. |
| `network.protocol.name` / `.version` | HTTP and the client protocol version |
| `http.response.status_code` / `.body.size` | Status code and response body bytes sent |
| `rgnix.request.duration_ms` | Milliseconds from request context creation to completion |
| `rgnix.route.id` | Matched configuration route ID |
| `rgnix.upstream.name` / `.address` | Selected backend and actual connection address. Omitted for local responses. |
| `rgnix.config.version` / `.sha256` | Configuration version and digest held by this request |
| `rgnix.error.source` | upstream/downstream/internal on transport or processing errors |
| `rgnix.parent_span_id` / `rgnix.upstream.span_id` | Parent and primary backend client span IDs when tracing is enabled. Omitted if the corresponding span is absent. |

Successful requests use INFO, HTTP 4xx uses WARN, and HTTP 5xx or processing errors use ERROR. Export covers the same requests as local access logging, including pre-routing rejections and unmatched requests under the http-level policy. It excludes the dedicated management port. `access_log off` disables both local and OTLP logs for that route and follows the usual inheritance rules. In standalone mode, use `access_log /dev/null;` for OTLP alone.

A valid W3C traceparent provides trace_id/span_id correlation. With OTLP traces explicitly enabled, logs refer to the proxy server span and backend requests carry the client span context and valid tracestate. Without a valid parent, rgnix creates a new root trace. Native LogRecord trace_id/span_id/flags support log and trace correlation on the platform. Trace export has its own sampling policy and bounded queue. Turning off access logs leaves traces enabled. See [Trace and log correlation](tracing.md).

OTLP logs exclude request and response bodies, queries, arbitrary HTTP headers, Cookie, Authorization, Referer and User-Agent. Paths and IP addresses may still contain application data. Strings are truncated at UTF-8 boundaries to 4,096 bytes for paths and 1,024 bytes for other fields. Truncation affects only the log.

## Buffering, failures and shutdown

| Environment variable | Default | Range and behavior |
|---|---:|---|
| `OTEL_SERVICE_NAME` | rgnix | Up to 1,024 bytes. Overrides service.name in the resource. |
| `OTEL_RESOURCE_ATTRIBUTES` | Empty | Comma-separated key=value pairs, up to 32 entries, 16 KiB of total input and 1,024 bytes per value |
| `OTEL_EXPORTER_OTLP_LOGS_PROTOCOL` | http/protobuf | Other protocols prevent startup |
| `OTEL_EXPORTER_OTLP_LOGS_TIMEOUT` | 5000 | **Total budget** for one batch, including retry delays, 1–30000 ms |
| `OTEL_BLRP_MAX_QUEUE_SIZE` | 2048 | 1–16384 records. Drops new records on overflow. |
| `OTEL_BLRP_MAX_EXPORT_BATCH_SIZE` | 256 | 1–512 records, at most the queue capacity |
| `OTEL_BLRP_SCHEDULE_DELAY` | 1000 | Maximum wait from the first record in a batch, 1–60000 ms |
| `OTEL_LOGS_EXPORTER` | otlp if an endpoint is configured | none disables export |
| `OTEL_SDK_DISABLED` | false | true disables OTLP log and trace export |

Enable the log and trace exporters independently or together. Each has its own queue. Prometheus metrics are available at `/metrics`. Only the documented subset of OpenTelemetry SDK environment variables is supported.

Request threads construct bounded records and try to enqueue them without waiting for the network. A dedicated thread sends batches. Limits are 16 KiB per encoded record, 1 MiB per batch and 64 KiB per response. Queue capacity is a record count. Rust object overhead is additional. Collector outages leave health and readiness unchanged.

Network errors and HTTP 429/502/503/504 trigger up to two retries with exponential backoff and jitter, respecting Retry-After and the total budget. Other statuses, invalid responses and partial successes are never retried. Partially rejected records count separately as drops. Permanent errors such as authentication failures discard the current batch but later batches are still attempted. Lost acknowledgments can cause duplicate logs.

After SIGTERM and request draining, the process allows up to **5 seconds** to flush the export queue. At timeout, the remaining records count as drops. SIGKILL, crashes, full queues and sustained export failures can lose logs. Delivery is best-effort and memory-buffered. For durable storage or prolonged disconnections, use a Collector with a persistent queue.

When enabled, `/metrics` exposes these metrics without request path labels.

| Metric | Meaning |
|---|---|
| `rgnix_otlp_logs_exported_total` | Records the collector acknowledged as accepted |
| `rgnix_otlp_logs_dropped_total{reason}` | queue_full / export_failed / remote_rejected / shutdown / record_too_large |
| `rgnix_otlp_logs_export_errors_total` | Failed attempts and total budget timeouts |
| `rgnix_otlp_logs_retries_total` | Retries actually attempted |
| `rgnix_otlp_logs_partial_success_total` | Partial-success responses or responses with warnings |
| `rgnix_otlp_logs_pending` | Records queued or being sent |

## Agent-Native Experiment Attributes (v2.0)

Configure Gateway experiments through `RoutePolicy.spec.traffic`. With OTLP logging enabled, the gateway adds available attributes to primary and canary access records, including `rgnix.exp.id`, `rgnix.variant`, `rgnix.traffic_type`, `rgnix.pair_id`, `rgnix.service.version`, `rgnix.warmup`, `rgnix.agent.task_id` and `rgnix.git.commit`. Use `rgnix.pair_id` to join [shadow spans](tracing.md) or downstream logs. Optional [Prometheus experiment metrics](metrics.md#experiment-metrics) provide aggregate outcomes by variant and exclude pair IDs.

## Checking the integration

The platform endpoint must accept OTLP **logs**. A traces or metrics URL or ordinary JSON log API will not work. Check that `rgnix_otlp_logs_exported_total` increases, then search by `service.name` on the platform. The count confirms receiver acceptance. The platform controls subsequent processing, retention and indexing.

See [OTLP HTTP requests and responses](https://opentelemetry.io/docs/specs/otlp/#otlphttp) and [exporter environment variables and URL rules](https://opentelemetry.io/docs/specs/otel/protocol/exporter/).

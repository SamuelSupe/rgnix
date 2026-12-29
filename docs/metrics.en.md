# Operational metrics

The optional [XDP administrator process](xdp.md#metrics-and-otlp-packet-events) exposes kernel pass/drop counts, rule packets and bytes, observe mode, rate budgets and contention, state capacity, publication convergence and OTLP output metrics at its own `127.0.0.1:9191/metrics` endpoint. These metrics are unavailable on port 9090 of the HTTP process.

Standalone, Ingress and Gateway modes expose Prometheus `/metrics` on the management port. The chart provides a separate scrape Service, an optional ServiceMonitor and [sample alert rules](../examples/prometheus-alerts.yaml).

## Setup

Standalone mode serves `/metrics` at `127.0.0.1:9090` by default. Change the address with `--admin`. The following example runs Prometheus on the same host with the repository's [prometheus-alerts.yaml](../examples/prometheus-alerts.yaml) rule file.

```yaml
global:
  scrape_interval: 30s
  evaluation_interval: 30s
rule_files:
  - /etc/prometheus/rgnix-alerts.yaml
scrape_configs:
  - job_name: rgnix
    static_configs:
      - targets: ["127.0.0.1:9090"]
```

By default Helm creates a `<release>-metrics` ClusterIP Service with port 9090 targeting the Pod's management port. The application LoadBalancer Service still serves only HTTP/HTTPS. If you already use Prometheus Operator, enable the ServiceMonitor as follows.

```sh
helm upgrade --install rgnix charts/rgnix -n rgnix --create-namespace \
  --set image.repository=YOUR_REGISTRY/rgnix --set image.tag=YOUR_BUILD \
  --set metrics.serviceMonitor.enabled=true \
  --set metrics.serviceMonitor.labels.release=YOUR_PROMETHEUS_RELEASE
```

Match `labels` to Prometheus `serviceMonitorSelector` and make sure `serviceMonitorNamespaceSelector` includes this namespace. The default scrape interval is 30s with a 10s timeout. Configure them with `metrics.serviceMonitor.interval/scrapeTimeout`. The timeout cannot exceed the interval. Install the Operator and ServiceMonitor CRD before deploying the chart. See the [ServiceMonitor API](https://prometheus-operator.dev/docs/api-reference/api/#servicemonitor).

Without the Operator, use Prometheus Kubernetes service discovery to scrape each Pod.

```yaml
scrape_configs:
  - job_name: rgnix
    kubernetes_sd_configs:
      - role: endpoints
        namespaces:
          names: [rgnix]
    relabel_configs:
      - source_labels: [__meta_kubernetes_service_label_app_kubernetes_io_name, __meta_kubernetes_service_label_app_kubernetes_io_component, __meta_kubernetes_endpoint_port_name]
        action: keep
        regex: rgnix;metrics;metrics
      - source_labels: [__meta_kubernetes_namespace]
        target_label: namespace
      - source_labels: [__meta_kubernetes_pod_name]
        target_label: pod
```

The Prometheus ServiceAccount needs `get/list/watch` for Services, Endpoints and Pods in the namespace. Avoid scraping a multi-replica Service ClusterIP as one static target. Load balancing would mix different Pods' counters. Setting `metrics.enabled=false` disables the metrics Service but leaves the process's `/metrics` endpoint active.

Metrics and health endpoints require no token. `/v1/*` still checks administrator credentials. Restrict access to management and collection networks because the metrics Service targets the same management listener. To forward metrics elsewhere, use the OpenTelemetry Collector Prometheus receiver. The built-in OTLP exporter pushes only logs and traces.

## Metric catalog

Check `rgnix_tls_pqc_capable{engine}` for hybrid key exchange support in runtime TLS libraries. Use `rgnix_tls_handshakes_total{direction,protocol,tls_version,kx_group,pqc}` for actual completed handshakes. See [Hybrid post-quantum TLS](tls-pqc.md).

Counters reset on process restart. Use `rate()` or `increase()`. Gauges show current values. Histograms provide `_bucket`, `_sum` and `_count`. Aggregate buckets before calculating quantiles across replicas. The table lists the main operational metrics. Series for optional features appear when enabled or after an event.

| Scope | Metric | Meaning and labels |
|---|---|---|
| Replica publication | `rgnix_fleet_reporting_active`, `rgnix_fleet_converged`, `rgnix_fleet_observation_healthy`, `rgnix_fleet_observed_timestamp_seconds`, `rgnix_fleet_errors_total` | Automatic with reportReplicas or staged rollouts. Use reporting_active and the timestamp to distinguish observation errors from stale data. |
| Replica distribution | `rgnix_fleet_replicas{state}` | Seven states only, converged/drifted/rejected/reconciling/unready/stale/missing. No Pod names, raw paths or configuration digests as labels. |
| Instance | `rgnix_build_info{version,mode,arch,os}` | Always 1. `mode` is standalone/ingress/gateway. |
| Engine | `rgnix_engine_info{engine}` | Active engine hyper, always 1 |
| Availability | `rgnix_healthy`, `rgnix_ready` | Correspond to `/healthz` and `/readyz`. 1 means healthy or ready. Use Prometheus `up` for unreachable scrape targets. |
| Traffic | `rgnix_requests_total{status}`, `rgnix_request_seconds` | Completed requests and full request duration |
| Routing | `rgnix_route_requests_total{route,status_class}`, `rgnix_route_request_seconds{route}` | Per configured route. Excludes raw client paths. |
| gRPC | `rgnix_grpc_requests_total{route,grpc_status}` | RPC completion status |
| Bytes | `rgnix_request_body_bytes_total`, `rgnix_response_body_bytes_total` | Actual downstream body bytes read and sent, accounted for at request completion. Excludes HTTP headers and TLS overhead. Responses count after compression. |
| Failures | `rgnix_request_failures_total{source,reason}` | Proxy errors, including failures after response headers. `source` is upstream/downstream/internal. See the fixed reasons below. |
| Upstream results | `rgnix_backend_requests_total{backend,result}`, `rgnix_upstream_errors_total` | Outcomes by configured backend and total upstream errors |
| Connection acquisition | `rgnix_upstream_connect_seconds{backend,reused}` | Time to acquire a successful upstream connection, including connect/TLS or pool reuse. `reused=true/false`. The histogram excludes failed connections. |
| Response headers | `rgnix_upstream_header_seconds{backend}` | Time from upstream selection to final response headers, including body upload. Skips interim 100/103 responses and counts 101 once. |
| Upstream duration | `rgnix_upstream_request_seconds{backend}` | From upstream selection to request completion, including streaming, downstream backpressure and failures |
| Endpoints | `rgnix_backend_endpoints{backend,state}` | Total, eligible, passively ejected and actively unready endpoints. `state=total/eligible/ejected/unready`. The last two may overlap. |
| Backend utilization | `rgnix_backend_inflight{backend}`, `rgnix_backend_inflight_limit{backend}` | Requests holding a backend lease and concurrency limit. A limit of 0 means unlimited. |
| DNS | `rgnix_backend_dns_age_seconds{backend}` | Seconds since the last successful DNS resolution, including initial configuration. No series for IP upstreams. |
| Failure isolation | `rgnix_upstream_ejections_total` | Endpoint ejections after consecutive transport failures |
| Process budgets | `rgnix_budget_in_use{budget}`, `rgnix_budget_limit{budget}` | Current usage and capacity for `budget=inflight/plugin/mirror/simulation`. Request slots differ from TCP connection counts. |
| Rejections | `rgnix_rejected_requests_total{budget}` | Rejections due to request, plugin, route rate/concurrency or upload temporary file quotas. Disk usage uses `budget="upload_temp_bytes"`. |
| Tenant budgets | `rgnix_namespace_budget_in_use{tenant_namespace,resource}`, `rgnix_namespace_budget_limit{tenant_namespace,resource}` | Per-process namespace request/plugin/auth/mirror usage and quotas, including tenant state retained by active snapshots |
| Tenant rejections | `rgnix_namespace_rejections_total{namespace,resource}` | Namespace request/rate/plugin/auth/mirror quota rejections. The namespace label is retained. Prometheus renames it to exported_namespace if the scrape target has the same label. |
| Limiters | `rgnix_limiter_entries{tenant_namespace}`, `rgnix_limiter_capacity{tenant_namespace}` | Allocated rate/concurrency limiter keys and capacity. Standalone uses `_standalone`. |
| Plugins | `rgnix_plugin_calls_total`, `rgnix_plugin_errors_total`, `rgnix_plugin_seconds` | Hook executions, traps/invalid decisions and duration. The request phase includes instantiation. |
| Body routing | `rgnix_body_inspection_seconds{mode,result}`, `rgnix_body_inspected_bytes_total{mode}` | Full/prefix read-ahead duration, outcome and bytes successfully supplied to plugins. `result=complete/truncated/timeout/too_large/error`. |
| Snapshot | `rgnix_config_version`, `rgnix_config_info{sha256}`, `rgnix_config_resources{kind}` | Process version, current content digest and counts of listeners, hosts, routes, backends, certificates and scripted routes |
| Updates | `rgnix_reloads_total`, `rgnix_reload_errors_total`, `rgnix_config_last_success_timestamp_seconds` | Publications, rejected updates and Unix time of last publication. Standalone startup also sets the success timestamp. |
| Update duration | `rgnix_config_update_seconds{source,result}` | Time to reload a file on SIGHUP or rebuild and publish Ingress. `source=file/ingress` and `result=success/error`. Excludes administrator rollbacks and offline preflight. |
| Configuration diagnostics | `rgnix_config_diagnostics` | Current Ingress diagnostic count. Publishing valid changes while retaining old routes counts as success. Watch this and reload_errors. |
| Control policies | `rgnix_control_reloads_total`, `rgnix_control_reload_errors_total`, `rgnix_control_domain_reloads_total{domain}`, `rgnix_control_domain_reload_errors_total{domain}`, `rgnix_control_auth_generation`, `rgnix_control_auth_healthy`, `rgnix_control_auth_fail_closed` | Independent per-domain (`auth`/`tenancy`/`metrics`) reload outcomes plus management auth generation, health and bounded-staleness/disable fail-closed state |
| Operator health | `rgnix_operator_live`, `rgnix_operator_ready`, `rgnix_operator_leader`, `rgnix_operator_watch_healthy`, `rgnix_operator_queue_depth`, `rgnix_operator_reconcile_success_total`, `rgnix_operator_reconcile_errors_total`, `rgnix_operator_lease_attempts_total{result}` | Multi-Gateway Operator liveness, watch-sync readiness (distinct from leadership), Lease leadership, queue depth and reconciliation outcomes on `/metrics` |
| Recovery | `rgnix_checkpoint_healthy`, `rgnix_checkpoint_errors_total` | Latest persistence health and cumulative failures |
| Watches | `rgnix_ingress_watch_streams{kind,state}` | Configured, initially synchronized and recently healthy watches. `state=configured/synchronized/healthy`. Counts can exceed 1 across namespaces. |
| Watch events | `rgnix_ingress_watch_events_total{kind,event}`, `rgnix_ingress_watch_errors_total{kind}` | Counts of apply/delete/init/init_apply/init_done events and watch errors |
| Watch timestamp | `rgnix_ingress_watch_last_event_timestamp_seconds{kind}` | Last successful event, **not a heartbeat**. Quiet clusters can go a long time between events. |
| Controller resources | `rgnix_ingress_cached_resources{kind}`, `rgnix_ingress_selected_resources` | Resources in the watch cache before dependency filtering and number of Ingresses for the selected class |
| Leader election | `rgnix_ingress_leader`, `rgnix_ingress_lease_attempts_total{result}` | Whether the last confirmed local Lease remains valid. Results are acquired/contended/error/timeout. Observation only. Lease authorization checks still apply. |
| Status updates | `rgnix_report_errors_total` | Event/status API failures or timeouts |
| Rollouts | `rgnix_rollout_stage{owner}`, `rgnix_rollout_state{owner,state}` | Zero-based current stage of an Ingress or Gateway Route, plus paused/promoted/rolled_back/approval_pending flags. Gateway owner includes the resource kind prefix. |
| Rollbacks | `rgnix_traffic_rollbacks_total`, `rgnix_mirror_requests_total{result}` | Automatic rollback count and mirror results |
| External metric gates | `rgnix_metric_gate_passed{gate}`, `rgnix_metric_gate_checked_timestamp_seconds{gate}` | Gate result for the current control configuration and last check time. Unchecked gates read 0. A pass expires after 60 seconds. |
| Certificates | `rgnix_certificate_expiry_timestamp_seconds{listener,host}`, `rgnix_certificate_valid{listener,host}` | TLS certificate expiry and time and hostname validation results |
| Label capacity | `rgnix_metric_labels`, `rgnix_metric_label_limit`, `rgnix_metric_label_overflow_total{kind}`, `rgnix_metrics_omitted{kind}` | Historical label usage and limit, observations merged into overflow and objects omitted from current state |
| Linux process | `process_cpu_seconds_total`, `process_resident_memory_bytes`, `process_virtual_memory_bytes`, `process_open_fds`, `process_max_fds`, `process_threads`, `process_start_time_seconds` | Process CPU seconds, RSS and virtual memory, file descriptors, threads and start time from `/proc`. Linux only. |
| Logs and OTLP | `rgnix_*logs_dropped_total`, `rgnix_log_*`, `rgnix_otlp_*` | Queues, rotation, export retries, failures and drops. See [File logs](log-rotation.md#缓冲终止与观测), [OTLP logs](otlp.md) and [tracing](tracing.md). |
| WAF & Active Honeypot | `rgnix_defense_evaluations_total{route,mode,action}`, `rgnix_defense_rule_hits_total{route,ruleset,severity}`, `rgnix_defense_eval_seconds`, `rgnix_defense_taint_entries{scope}`, `rgnix_defense_taint_evictions_total{scope}`, `rgnix_defense_tarpit_active`, `rgnix_defense_tarpit_overflow_total`, `rgnix_defense_honeypot_fallback_total{fallback}`, `rgnix_defense_xdp_bans_total{reason}`, `rgnix_defense_forensic_dropped_total`, `rgnix_defense_gossip_packets_total{direction,result}`, `rgnix_defense_response_feedback_total{route,trigger}` | Built-in Fast-Path WAF & Active Honeypot telemetry (strictly low-cardinality; never exposes raw IPs, paths, or payloads as labels). Ships with Helm `metrics.defensePrometheusRule` and a [Grafana dashboard](../charts/rgnix/dashboards/defense-waf-honeypot.json). See [Built-in WAF & Active Honeypot](waf-honeypot.md). |

`reason` is limited to `connect_timeout/tls_timeout/read_timeout/write_timeout/read/write/closed/request_timeout/body_limit/http_status/other`. These categories describe proxy errors. For application 4xx and 5xx responses, check HTTP status metrics. A client may disconnect after receiving 200 headers, so status alone can miss failures.

Latency and request counts are recorded when each request or stage completes. For active SSE and WebSocket connections, check budget usage. Unrecorded traffic is not necessarily zero. Process CPU and RSS do not describe container quotas. Use cluster metrics such as kube-state-metrics and cAdvisor for container limits, OOM events and restarts.

## Cardinality and scrape behavior

Historical route, backend and namespace counters share a limit of 2,048 configured identities. Additional identities merge into `_overflow` and increment the overflow counter. Paths, query parameters, client IPs, header values, bodies, tokens and error strings never become labels. Configured hosts, namespaces and owners can still appear in their respective operational metrics.

Current backend, tenant, rollout, and certificate metrics default to the `--max-metric-labels` ceiling (and can be overridden independently via `RGNIX_TELEMETRY_RUNTIME_MAX_OBJECTS`, `128..65536`), with excess objects recorded in `rgnix_metrics_omitted{kind}` (including `kind="certificates"`). External gate configuration allows up to 128 entries. Each scrape reads a current snapshot. Deleted backends and rollouts disappear immediately. Configuration updates also retire counters for removed routes, backends and experiments. Old requests or rollout history may retain tenant state. Metric families are sampled independently, so small timing differences can occur under changing load.

Scraping starts no DNS queries, health checks or Kubernetes API requests and leaves routes, endpoint health and rollout stages unchanged. Concurrent scrapes use separate current-state samples so they cannot clear each other's GaugeVec. Cardinality limits bound process memory. For long-term Prometheus storage, also configure target labels, retention and sample budgets. See [Prometheus instrumentation practices](https://prometheus.io/docs/practices/instrumentation/).

`backend` is the resolved configuration key, such as `app`, `http://app` or a key with a TLS policy digest. Multiple aliases can share backend state. Correlate request and health metrics by key. Summing endpoints or in-flight requests across aliases can overcount physical resources. Namespace budget metrics appear only for tenants with configured namespace quotas.

## Queries and alerts

```promql
# Completed requests per second
sum(rate(rgnix_requests_total[5m]))

# P95 seconds per route across replicas
histogram_quantile(0.95, sum by (le, route) (rate(rgnix_route_request_seconds_bucket[5m])))

# Fraction of in-flight request capacity used per Pod or process
rgnix_budget_in_use{budget="inflight"} / rgnix_budget_limit{budget="inflight"}

# Pool reuse ratio among successful connection acquisitions per backend
sum by (job, instance, backend) (rate(rgnix_upstream_connect_seconds_count{reused="true"}[5m]))
/ sum by (job, instance, backend) (rate(rgnix_upstream_connect_seconds_count[5m]))

# CPU seconds per second. A value of 1 means one full core on average.
rate(process_cpu_seconds_total{job="rgnix"}[5m])

# Days until the earliest certificate expiry
(min(rgnix_certificate_expiry_timestamp_seconds) - time()) / 86400
```

[Sample alert rules](../examples/prometheus-alerts.yaml) cover readiness failures, 5xx ratio, budget pressure, empty backends, rejected updates, watch failures, certificate expiry, dropped logs and omitted metrics. Adjust thresholds for your SLOs, rollout windows and certificate lifetimes. Add a scrape failure alert such as `up{job="rgnix"} == 0`. An old last-watch-event timestamp alone does not indicate a controller failure.

```sh
promtool check rules examples/prometheus-alerts.yaml
curl -fsS http://127.0.0.1:9090/metrics | promtool check metrics
```

## Admission and drain lifecycle metrics

Admission TLS exposes `rgnix_admission_certificate_expiry_timestamp_seconds`, `rgnix_admission_certificate_valid`, and `rgnix_admission_certificate_reload_errors_total`. Use these for certificate expiry and rejected-update alerts. `rgnix_draining` becomes 1 when irreversible connection draining begins. `rgnix_fleet_reporting_active` is 1 when reporting is requested or required by staged rollouts. Use it to suppress replica observation alerts when reporting is disabled.

## Experimental Hyper connection budgets

All builds register these metrics. Only Hyper application listeners report connections. Management ports have separate budgets. Native service heartbeats cover both application and control services.

| Metric | Meaning |
|---|---|
| `rgnix_hyper_connections` | Current connections, including handshakes, idle keepalive connections and WebSockets |
| `rgnix_hyper_connection_rejections_total` | New connections closed by any admission limit |
| `rgnix_hyper_pending_connections` | Connections handshaking or waiting for the first TCP request headers |
| `rgnix_hyper_admission_rejections_total{reason}` | Admission rejections for the fixed reasons `process/ip/listener/handshake/handshake_ip` |
| `rgnix_hyper_accept_errors_total{reason}` | TCP accept errors. `resources/transient` triggers a retry with backoff. `fatal` exits the host process. |
| `rgnix_hyper_tls_handshake_errors_total` | Downstream TLS handshake failures |
| `rgnix_runtime_service_healthy{service}` | Whether the native service reactor heartbeat updated within its deadline. Every registered service must be healthy for health and readiness to pass. |
| `rgnix_runtime_service_heartbeat_age_seconds{service}` | Age of each native service's last heartbeat. Startup configuration limits the service names. |
| `rgnix_runtime_wakeup_lag_seconds{service}` | Wakeup latency histogram sampled only with `--hyper-wakeup-probe` on Hyper. `reference` is a dedicated thread. Other labels identify registered native services. The 1 ms diagnostic sampling adds overhead and cannot measure request duration or prove a host pause. |

Upstream acquisitions still use `rgnix_upstream_connect_seconds{backend,reused}`, including the actual pool reuse flag. See the [Hyper data plane](hyper-experimental.md).


Hot request, route and upstream counters and histograms use bounded producer shards. Hyper
assigns distinct IDs across worker threads on all H1/H2 listeners. The HTTP/3 runtime has a separate
range and returns IDs on thread exit so replacement blocking threads do not collide. Control services
do not write these application metrics or consume extra shards. Each listener still allows 1–256 workers, but total shards are no longer capped at 256.
Control tasks use automatic mapping. Operations within shards remain atomic. Scrapes
merge counters, histogram counts and sums, and cumulative buckets with identical labels. This adds no worker
label or delayed flush. Global and per-route latency and the acquisition distribution for reused connections
are preserved. Scrapes across metrics already lack global atomicity. Sharding increases internal storage and
scrape work with the number of listeners and runtime threads. No hardware HITM or stable throughput benefit has been established.

For ordinary Hyper H1 requests, rgnix records when final headers arrive. This timestamp determines
response header duration and idle expiry for completed connections. Header latency excludes subsequent pool return work.
Streaming responses start the idle timer when the body actually completes. All precise timeout rules stay the same.

## Experiment and mirror metrics { #experiment-metrics }

Detailed metrics are off by default (`metrics.experiments.enabled=false`). The existing `rgnix_experiment_requests_total{route,variant,traffic_type,status_class}` counts primary and canary requests on Gateway routes with version metadata. Enable detailed metrics to include individual shadow candidates and compare them with live traffic. Add these settings to your Helm values or set `RGNIX_EXPERIMENT_METRICS=true` on the gateway process and restart it. This switch controls telemetry only. Configure mirroring separately in the [experiment guide](agent-gateway.md).

```yaml
metrics:
  experiments:
    enabled: true
    includeExperimentId: true
    includeVariant: true
    includeTrafficType: true
    includeWarmup: true
    maxActiveExperiments: 100
    maxSeriesGroups: 512
```

The common labels are `route`, `experiment_id`, `variant` (Service label `rgnix.io/variant`, falling back to the Service name), `traffic_type` (`primary`, `canary`, `shadow`) and `warmup` (`true`, `false`). All four `include*` options default to `true`. Set one to `false` to omit that dimension and aggregate its values. The corresponding environment variables use the prefix `RGNIX_EXPERIMENT_METRICS_` with `INCLUDE_EXPERIMENT_ID`, `INCLUDE_VARIANT`, `INCLUDE_TRAFFIC_TYPE` or `INCLUDE_WARMUP`.

Use a stable experiment ID of 1–128 bytes without control characters. The gateway takes it from `params.json` (`experiment_id`) or `RoutePolicy.spec.traffic.experimentId`, which defaults to the policy revision. Request IDs, pair IDs, task IDs and commit hashes stay out of metric labels.

Once enabled, the existing request counter includes shadows. For live traffic totals, keep the `traffic_type` label and filter on `{traffic_type=~"primary|canary"}`. With ID labels enabled, ordinary live requests keep their count under `experiment_id=""`. With `includeExperimentId: false`, the counter covers only experiments with an ID. Detailed metrics cover Gateway upstream requests with a valid experiment ID. Cache hits, local responses before upstream selection, raw CONNECT tunnels and forensic traffic are excluded.

| Metric | Meaning |
|---|---|
| `rgnix_experiment_requests_total` | Common labels plus `status_class`. A live upstream request counts once across retries. Each dispatched shadow counts independently. HTTP 500 counts as `5xx`. An unavailable endpoint or a transport failure counts as `error`. Upstream timeouts use `timeout`. Live requests cancelled while awaiting response headers use `cancelled`. |
| `rgnix_experiment_request_duration_seconds` | Histogram with common labels. Time from endpoint selection to response headers, failure or cancellation, excluding response body transfer. |
| `rgnix_experiment_request_bytes_total` | Common labels. Request body bytes read by the end of the timed interval for live traffic or submitted after redaction for shadows. |
| `rgnix_experiment_inflight` | Common labels. Current upstream requests awaiting headers or failure. |
| `rgnix_experiment_mirror_dropped_total` | Common labels plus `reason` (`budget`, `body_limit`, `policy`, `protocol`, `loop`, `redaction`, `cancelled`). Counts drops per candidate. Sampling exclusions and forensic traffic are excluded. |
| `rgnix_experiment_active` | Gauge by `route` and optional `experiment_id`. Reads 1 while active and 0 after expiry or rollback. The next configuration publication removes inactive experiments. |
| `rgnix_experiment_metrics_overflow_total{reason}` | Counts invalid IDs (`invalid_id`) and excess experiments or routes (`experiments`, `routes`) at configuration publication, and observations exceeding the group limit (`groups`) at request time. The gateway continues processing traffic. |

The per-process defaults are 100 experiment IDs (`MAX_ACTIVE_EXPERIMENTS`, range 1–1024) and 512 distinct combinations of common labels (`MAX_SERIES_GROUPS`, range 1–4096), both using the same environment prefix. The latter also caps the number of experiment routes. With the default labels, a route with one baseline and two shadow versions needs six groups across warm-up and measured traffic. Each combination can emit several status classes, drop reasons and histogram buckets. The gateway retires old series on configuration changes. Prometheus retains the historical samples according to its own retention policy. When the limit is reached, existing groups continue counting and observations for new groups are skipped. The dashboard shows cumulative overflow and mirror drops by reason. These totals may fall after a restart, a replica change or experiment retirement.

Import the [AutoLoop Grafana dashboard](../charts/rgnix/dashboards/autoloop-experiments.json) and select an experiment and route. The default **Measured** filter excludes warmup requests when the `warmup` label is enabled. Set filters for any disabled dimensions to **All**. These PromQL examples use all four optional dimensions and exclude warmup traffic. Replace the example ID with your own. The first query shows requests per second by outcome. The second shows p95 in seconds.

```promql
sum by (route, variant, traffic_type, status_class) (
  rate(rgnix_experiment_requests_total{experiment_id="observability-query-opt-001",warmup="false"}[5m])
)
```

```promql
histogram_quantile(0.95, sum by (le, route, variant, traffic_type) (
  rate(rgnix_experiment_request_duration_seconds_bucket{experiment_id="observability-query-opt-001",warmup="false"}[5m])
))
```

For a request-by-request comparison, join spans on `rgnix.pair_id`. Primary counts can include requests outside the mirror sample. The existing operational metrics remain available independently of the detailed metrics switch.

| Metric | Meaning |
|---|---|
| `rgnix_mirror_requests_total{result}` | Aggregate delivery outcomes. `sent` includes any HTTP response, even 500. `error` includes timeouts. `skipped` and `budget_dropped` record exclusions and budget limits. |
| `rgnix_budget_in_use{budget="mirror"}` / `rgnix_budget_limit{budget="mirror"}` | Active in-flight shadow requests versus process mirror concurrency cap |
| `rgnix_namespace_budget_in_use{resource="mirror"}` / `rgnix_namespace_rejections_total{resource="mirror"}` | Per-namespace mirror concurrency usage and quota rejections |
| `rgnix_plugin_calls_total`, `rgnix_plugin_errors_total`, `rgnix_plugin_seconds` | RGL hook evaluations, traps/capability violations, and execution latency (zero Wasm calls when using scriptless declarative `params.json` or `enabled: false`) |
| `rgnix_traffic_rollbacks_total` | Automatic metric-triggered traffic rollbacks surfaced in `RoutePolicy.status.rollbackActive` |

## Linux `io_uring` metrics { #linux-io-uring-metrics }

All builds register these metrics. When built without the `io-uring` feature, on non-Linux platforms, or after a runtime probe fallback, the enabled gauges read `0` with a `reason` label explaining why. See [Hyper HTTP data plane — Linux `io_uring` async I/O](hyper-experimental.md#linux-io-uring) for configuration options.

| Metric | Type | Meaning |
|---|---|---|
| `rgnix_io_uring_enabled{reason}` | Gauge | Whether `io_uring` async file I/O is active on data-plane workers (`1` = enabled, `0` = fallback/off) |
| `rgnix_io_uring_net_enabled{reason}` | Gauge | Whether experimental `io_uring` network I/O is active (`1` = enabled, `0` = fallback/off) |
| `rgnix_io_uring_submissions_total` | Counter | Total `io_uring` submission queue entries (SQEs) submitted |
| `rgnix_io_uring_completions_total` | Counter | Total `io_uring` completion queue entries (CQEs) reaped |
| `rgnix_io_uring_cancelled_ops_total` | Counter | Total in-flight `io_uring` operations cancelled on `Future` drop |
| `rgnix_io_uring_errors_total` | Counter | Total `io_uring` operations completing with an OS error |
| `rgnix_io_uring_accepts_total` | Counter | Total TCP connections accepted via `io_uring` multishot `accept` |
| `rgnix_io_uring_recv_bytes_total` | Counter | Total bytes received via `io_uring` network `recv`/`recv_multi` |
| `rgnix_io_uring_send_bytes_total` | Counter | Total bytes transmitted via `io_uring` network `send`/`send_zc` |
| `rgnix_io_uring_send_zc_total` | Counter | Total zero-copy `send_zc` operations submitted on `io_uring` sockets |
| `rgnix_io_uring_buf_ring_enobufs_total` | Counter | Total times the `io_uring` provided buffer ring was temporarily exhausted (`ENOBUFS`) |

## Gossip Rate-Limit & Configuration Freshness Metrics (v2.3.1)

| Metric | Type | Meaning |
|---|---|---|
| `rgnix_ratelimit_gossip_packets_total{direction,result}` | Counter | Authenticated `RGL1` rate-limit gossip packets sent/received (`ok`, `error`, `invalid`, `replay`), separated from WAF taint `rgnix_defense_gossip_packets_total` |
| `rgnix_gossip_peers_configured` | Gauge | Total remote gossip peers currently configured or discovered via Kubernetes EndpointSlice |
| `rgnix_gossip_peers_healthy` | Gauge | Configured gossip peers with authenticated packets received within the liveness TTL (default 15s) |
| `rgnix_gossip_last_rx_timestamp_seconds` | Gauge | Unix timestamp of the latest authenticated gossip packet received from any peer |
| `rgnix_ratelimit_gossip_degraded` | Gauge | `1` when gossip rate limiting is active with configured peers but `0` peers are healthy (degraded to local enforcement) |
| `rgnix_gateway_target_generation` | Gauge | Latest Kubernetes `Gateway` `metadata.generation` observed by this controller replica |
| `rgnix_gateway_acknowledged_generation` | Gauge | Latest Kubernetes `Gateway` generation compiled and published into this replica's active snapshot |
| `rgnix_control_watch_unhealthy_seconds{kind}` | Gauge | Continuous seconds each Kubernetes resource watch stream (e.g. `SecurityPolicy`, `Gateway`, `HTTPRoute`, `Secret`) has been unhealthy |
| `rgnix_config_fresh` | Gauge | `1` when all critical Kubernetes watches are synchronized and healthy, `0` when any critical watch is unsynced or unhealthy |
| `rgnix_stale_policy_rejections_total` | Counter | Requests rejected with HTTP `503` by opt-in `SecurityPolicy.spec.freshness` (`onStale: failClosed`) after exceeding `maxStaleSeconds` |

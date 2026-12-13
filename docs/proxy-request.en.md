# Request body buffering and safe retries

Standalone file configuration buffers request bodies by default and tries other upstream addresses after eligible transport errors and timeouts. Kubernetes Ingress and Gateway routes stream requests by default with no automatic retries. Ingress supports annotations such as `rgnix.io/proxy-request-buffering` and `rgnix.io/proxy-next-upstream`. Gateway routes support the same annotations or [RoutePolicy](route-policy.md) `spec.request`. Native retries are available if the installed HTTPRoute CRD includes `rules[].retry`. The Gateway API v1.6.1 standard CRD omits this field. For disk buffering, give the controller a writable directory with `--upload-temp-dir` or Helm `storage.uploadTemp.enabled=true`.

```nginx
http {
    client_max_body_size 32m;
    client_body_buffer_size 16k;
    client_body_temp_path /var/cache/rgnix/uploads;
    upstream app {
        server 127.0.0.1:9001;
        server 127.0.0.1:9002;
    }
    server {
        listen 8080;
        location /uploads/ {
            proxy_pass http://app;
            proxy_request_buffering on;
            client_body_timeout 10s;
            rgnix_client_body_total_timeout 30s;
            proxy_next_upstream error timeout http_502 http_503 http_504;
            proxy_next_upstream_tries 2;
            proxy_next_upstream_timeout 3s;
        }
        location /stream/ {
            proxy_pass http://app;
            proxy_request_buffering off;
            proxy_next_upstream off;
        }
    }
}
```

See [request-buffering.conf](../examples/request-buffering.conf) for a runnable configuration. Request bodies use a directory separate from the response buffer's `proxy_temp_path`. Provide writable paths in containers.

## Directives and inheritance

All directives support http/server/location. Inner scopes inherit unset values. A retry condition list replaces the outer list in full.

| Directive | Defaults and limits |
|---|---|
| `proxy_request_buffering on\|off` | Defaults to on in file mode. Waits for the entire body before selecting and connecting to an upstream. Off streams immediately. |
| `client_body_buffer_size SIZE` | Default 16 KiB, range 0..64 MiB. When the logical memory threshold is exceeded, the entire body moves to a temporary file. The current frame, file I/O and replay buffers use additional memory, so RSS can be higher. |
| `rgnix_client_body_total_timeout TIME` | Absolute per-route deadline for receiving the entire body. Default 0 (off), range 0 to 24h. An inner scope can set 0 to disable an inherited deadline. |
| `client_body_temp_path PATH` | Defaults to the system temporary directory. Fixed directory relative to the main configuration directory, created on demand. Variables and NGINX directory levels are unsupported. |
| `proxy_next_upstream CONDITIONS...` | Defaults to error timeout. Also supports invalid_header, http_500/502/503/504/403/404/429, non_idempotent and off. Use off alone. |
| `proxy_next_upstream_tries N` | Default 0 adds no limit. Range 0..1024, including the first attempt. This directive never retries the same address for a request. The initial endpoint count and a maximum of 1,024 also bound total attempts. |
| `proxy_next_upstream_timeout TIME` | Default 0 adds no limit. Use ms/s/m or bare seconds. Bounds the window for starting further attempts, measured from first endpoint selection without resetting between attempts. |

As in NGINX, `proxy_next_upstream_timeout` leaves ongoing connect/read/write timeouts in force. An attempt started inside the window can finish under its own timeout. Absolute Gateway request/backendRequest deadlines cover all attempts and response delivery without renewal on retry. The extra retry window only limits the attempt phase. It adds no delivery deadline for a successful response body.

## Buffering and protocols

- Authentication, route budgets and request plugins run first. Then the proxy receives the entire request body before using application upstream resources for a slow upload. Frames read ahead for RGL prefix/full inspection rejoin the same body. Client byte quotas and metrics count them once.
- `client_max_body_size` still limits the full decoded body. The default is 1 MiB. Zero removes the size limit. The instance-level `--max-upload-temp-bytes` separately limits total body bytes in all in-flight request temporary files.
- Chunked requests are forwarded as complete bodies after buffering. Actual request trailers are preserved using upstream framing that permits them. The downstream protocol handles 100 Continue while reading the body. The original Expect header is removed before forwarding.
- Anonymous temporary files leave no named files on Unix. Cancellation, client reset, timeout and completion release them. Creation, write and replay errors stop retries. File I/O runs on blocking workers. Each replay uses an independent logical offset so old and new attempts cannot interfere with each other's reads.
- HTTP/1, HTTP/2 and optional HTTP/3 share this implementation, with HTTP/1, HTTPS and HTTP/2 or h2c upstreams. gRPC media types are recognized case-insensitively. For example, `Application/GRPC+proto` keeps streaming to avoid blocking bidirectional calls. WebSocket and CONNECT bypass full request buffering and the HTTP retry loop.
- Each request prepares upstream headers, path, authentication and plugin decisions once. Retries do not rerun plugins. Response hooks process only the final selected response. Mirroring remains best-effort and runs only for the initial send, even when the primary request retries.

## Upload deadlines and total temporary file usage

In the `/uploads/` example, either 10 seconds without a body read or 30 seconds of total body reception returns **408**. The total timer starts when body handling begins after authentication and admission. It covers RGL read-ahead and subsequent reads. New data never resets it. Once the body arrives, file replay, upstream processing and response delivery use separate deadlines. The initial body of an h2c Upgrade uses the matched route's deadline before switching protocols. The total deadline also applies to streaming uploads, where the upstream may already have received part of the body. After response commitment, a timeout aborts the body still in transit. CONNECT tunnels use separate read and write timeouts.

For a 256 MiB process quota, run `rgnix serve -c examples/request-buffering.conf --max-upload-temp-bytes 256m`. The flag accepts bytes or k/m/g suffixes and defaults to 0 (unlimited). All workers, routes, temporary directories and requests still active across reloads share the quota. Small in-memory requests consume none. The first disk spill charges the full prefix, and each append reserves the added bytes in advance. Insufficient quota immediately returns **503** with `Retry-After: 1`. The buffered request never reaches the application upstream and does not count as a backend or canary failure. Check `rgnix_rejected_requests_total{budget="upload_temp_bytes"}` for rejections. On cancellation, timeout, write failure or normal completion, the last holder to close the file releases its quota. Replays of the same file count only once. The quota measures logical lengths of anonymous files. Response buffers, filesystem metadata and other processes use separate space.

Ingress and Gateway support the annotation `rgnix.io/client-body-total-timeout: "30s"`. Gateway RoutePolicy also supports `spec.timeouts.clientBodyTotal: 30s`. Controllers accept the same `--max-upload-temp-bytes` flag, exposed in Helm as `storage.uploadTemp.maxBytes`.

## Retry safety

1. Switching is possible only before accepting and delivering a final response. A truncated body or timeout after accepting a successful response never triggers a retry. Forwarding a 102 or 103 informational response also stops switching as a precaution.
2. GET/HEAD/OPTIONS/PUT/DELETE/TRACE can be replayed by default. POST/PATCH/LOCK and unknown extension methods cannot retry once the request may have been sent. A connection failure before sending still permits a switch. Explicit `non_idempotent` permits replay of non-idempotent requests. Your application must tolerate duplicate execution. The proxy does not infer application semantics from Idempotency-Key.
3. With buffering disabled, a request can switch only before consuming any body or trailers. Selecting the next endpoint transfers read ownership immediately, leaving body data arriving during backoff for the next attempt. Once stream consumption begins, even `non_idempotent` cannot enable replay.
4. Concurrency permits transfer within one backend group. Untried healthy addresses have priority, and switching works even at a concurrency limit of 1. Only a native `HTTPRoute.rules[].retry` triggered by response status may reuse a previously tried healthy address when no alternative exists. File directives, annotations, RoutePolicy and transport retries all require an untried address. Retries never cross canary versions or Gateway backendRefs.
5. Transport errors, timeouts and invalid upstream headers count as endpoint failures. Explicit HTTP 500/502/503/504/429 conditions in file directives, annotations or RoutePolicy also count. HTTP 403/404 do not. Native `HTTPRoute` retry codes alone never eject an endpoint. Logical request and canary statistics count once. Upstream timing and transport errors preserve each failed attempt, while tracing keeps one logical upstream span.
6. Client disconnects, oversized bodies, client read timeouts and local request file errors never trigger retries. Exhausting the Gateway deadline returns 504 within a bounded delivery budget. A STALE cache response cannot bypass the deadline.

Configuration differences include a portable 16 KiB memory default, a 1,024-attempt cap, conservative treatment of unknown methods and no directory-level parameters for `client_body_temp_path`. Retries run within the lifetime of one request. A process restart cannot resume it, and duplicate requests are never deduplicated automatically.

## Validation

See the [historical validation report](archive/validations/validation-request-buffering-retry-2026-10-26.md) for the original OrbStack builds, regression results and coverage.

```sh
cargo test --locked --features http3 --lib
cargo build --locked --features http3 --example gateway_deadlines
python3 scripts/request_buffering.py target/debug/rgnix --http3 \
  --fixture target/debug/examples/gateway_deadlines --output results.json
python3 scripts/request_buffering.py /usr/sbin/nginx --nginx --output nginx-results.json
```

For HTTP/2 and HTTP/3 dependencies, use `scripts/requirements-protocols.txt`. The NGINX comparison covers shared behavior only. NGINX 1.28.0 can close the connection on a body idle timeout, while rgnix returns 408. Request trailers, unknown methods, resource budgets and Gateway deadlines have separate rgnix checks. Default buffering and failover change disk use, memory, throughput and tail latency. Earlier capacity tests cannot qualify this version.

See the NGINX documentation on [proxy retries](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_next_upstream) and [request body buffering](https://nginx.org/en/docs/http/ngx_http_core_module.html#client_body_buffer_size).

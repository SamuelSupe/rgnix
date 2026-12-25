# Route by request body

Body-based routing works in standalone file, Ingress and Gateway modes. After matching a route, rgnix reads the configured portion of the body before running `on_request()` and selecting an upstream. Inspection is off by default and applies only to routes with a plugin. Any HTTP method carrying a body is eligible. Plugins have read-only access to the body.

## Full JSON

```nginx
location /api/ {
    proxy_pass http://app;
    rgnix_script body-json.rgl;
    rgnix_request_body full 64k;
    rgnix_request_body_timeout 2s;
}
```

```lua
function on_request()
    if req.json_string("/tenant") == "vip" then
        return route.proxy("canary")
    end
    return route.pass()
end
```

`full 64k` waits for the entire body. If it exceeds 64 KiB, rgnix returns **413** without connecting to the upstream. JSON Pointer supports nested objects, array indices and `~0` and `~1` escapes, for example `/items/0/model`. Only string fields return a value. Missing fields, other types, invalid JSON and invalid pointers return `nil`. For duplicate object keys, the last value wins.

The plugin sees raw HTTP entity bytes without chunk boundaries. rgnix does not infer parsing from Content-Type, decompress Content-Encoding or parse multipart/form-data or form fields. Check `req.header("content-type")` in the plugin if needed.

## Prefixes and truncation

```nginx
location /ingest/ {
    proxy_pass http://app;
    client_max_body_size 20m;
    rgnix_script body-prefix.rgl;
    rgnix_request_body prefix 4k;
    rgnix_request_body_timeout 2s;
}
```

```lua
function on_request()
    if req.body_contains("route=vip;") then
        return route.proxy("canary")
    end
    return route.pass()
end
```

`prefix 4k` exposes up to the first 4,096 bytes and runs the plugin immediately once the prefix is available. If the body ends sooner, the plugin sees it all. `req.body_contains` searches for a UTF-8 pattern byte by byte, so binary data and incomplete UTF-8 characters do not interrupt the search. Bytes past the prefix are invisible. A pattern spanning the cutoff cannot match.

**Truncation affects only the plugin view. The upstream receives the entire body, unchanged and in order.** Reading ahead does not send the same bytes twice. In file mode, Hyper can buffer the complete body after inspection and retry replayable requests according to the [request policy](proxy-request.md). `client_max_body_size` still limits the whole request. If a later chunk exceeds that limit after forwarding starts, the transfer stops, but upstream side effects cannot be undone.

`req.body_complete()` means rgnix has confirmed receipt of the entire body. `req.body_truncated()` means inspection is enabled and more content may follow. When a chunked or HTTP/2 stream pauses exactly at the limit without an end marker, rgnix treats the view as truncated instead of waiting for another byte or end frame. Both flags are false when inspection is off.

**`req.json_string()` returns `nil` on a truncated view**, even if the prefix appears to contain a complete JSON object. Use `req.body_contains` or `req.body` for partial content and full mode for reliable JSON field access.

## API and limits

| API | Contract |
|---|---|
| `req.body()` | Optional UTF-8 string. Returns `nil` if disabled or invalid UTF-8, including a truncated multibyte character. An inspected empty body returns `""` |
| `req.body_len()` | Visible bytes, or 0 if disabled |
| `req.body_complete()` | Inspection enabled and entire body confirmed |
| `req.body_truncated()` | Inspection enabled and completeness unconfirmed |
| `req.body_contains(pattern)` | Searches visible bytes for a pattern up to 8 KiB. Returns false if disabled. An empty pattern matches when enabled |
| `req.json_string(pointer)` | String field from complete JSON. Pointers over 1,024 bytes or 32 levels cause plugin failure |

`rgnix_request_body off;` / `full SIZE;` / `prefix SIZE;` are valid in HTTP, server and location contexts. Inner settings override outer settings. The default is off. Specify SIZE explicitly, from **1 byte to 256 KiB**, in bytes or with k/m/g units. `rgnix_request_body_timeout TIME;` is inherited independently and defaults to **5s**. Use a positive value up to 60s. This deadline covers the whole read-ahead phase. A trickle of bytes cannot extend it. Expiry returns **408**. To limit the rest of the upload as well, configure [`rgnix_client_body_total_timeout`](proxy-request.md) for a single deadline across both phases.

Inspection reserves a plugin concurrency slot before reading and returns 503 when none is available. Plugin reads and parsing stay in bounded memory. Later Hyper proxy buffering may use disk. Set `proxy_request_buffering off` for streaming. The forwarding buffer holds up to SIZE + 64 KiB to handle one transport read crossing the prefix boundary. The plugin sees at most SIZE. The view, string copies and temporary JSON decoding count toward a 1 MiB host budget per request. Scans and JSON queries also charge fuel based on input length. JSON queries traverse borrowed subtrees without building a complete dynamic object. Save and reuse results, as repeated reads or parsing can exhaust the budget and return 500. `on_response()` can read the same view without reading further from the client.

rgnix acknowledges `Expect: 100-continue` before inspection and removes the handled Expect header before forwarding. HTTP/1.1 (including chunked), HTTP/2 and optional HTTP/3 use the same read-ahead policy. Requests keep their original configuration snapshot during inspection. Reloads affect subsequent requests.

The WAF and RGL or declarative rules share one read, with a separate view for each policy. Even when the WAF reads the body, `off` disables the plugin view and `prefix` limits its length. Exceeding any active `full` limit returns **413**. Skipped paths and media types (including `application/grpc` by default) trigger no WAF read-ahead. For bidirectional streaming, also disable plugin read-ahead and request buffering.

## Kubernetes Ingress

```yaml
metadata:
  annotations:
    rgnix.io/script: routes/main.rgl
    rgnix.io/request-body: "prefix 4k"
    rgnix.io/request-body-timeout: "2s"
```

You can also use `"full 64k"` or `"off"`. Limits and defaults match file configuration. A script using `route.proxy("canary:http")` must reference a Service declared as a backend of the current Ingress.

rgnix checkpoints the read mode and timeout with the source and route definition, then publishes them atomically. Annotation-only changes trigger updates. If the script or read policy is invalid, rgnix keeps the previous valid combination. New replicas can also recover it. EndpointSlice revocation and Ingress deletion still take effect immediately.

Gateway routes can use the corresponding annotations or [RoutePolicy plugin settings](route-policy.md#wasm-plugin-delivery). See [body-routing.conf](../examples/body-routing.conf) for a complete standalone example.

# Proxy response caching and buffering

Proxy caching and buffering support downstream HTTP/1.1, HTTP/2 and optional HTTP/3. Caching is off by default. Standalone file mode buffers responses by default. Ingress and Gateway stream them by default.

```nginx
http {
    proxy_cache_path /var/cache/rgnix/api levels=1:2 keys_zone=api:10m
                     max_size=1g inactive=10m use_temp_path=off;
    proxy_temp_path /var/cache/rgnix/temp;
    proxy_buffers 8 4k;
    proxy_max_temp_file_size 64m;

    server {
        listen 8080;
        location /api/ {
            proxy_pass http://127.0.0.1:9001;
            proxy_cache api;
            proxy_cache_key "$scheme$host$request_uri";
            proxy_cache_valid 200 302 30s;
            proxy_cache_valid 404 5s;
            proxy_cache_lock on;
            proxy_cache_lock_timeout 5s;
            proxy_cache_bypass $http_x_refresh;
            proxy_no_cache $upstream_http_x_private;
            proxy_cache_use_stale error timeout http_502 http_503 http_504;
            add_header X-Cache $upstream_cache_status always;
        }
        location /events/ {
            proxy_pass http://127.0.0.1:9001;
            proxy_buffering off;
        }
    }
}
```

Give the service user write access to the directories. Mount dedicated writable volumes in containers. One rgnix process exclusively owns each cache directory. Its workers share the index, cache fill locks and disk budget. Use a different directory per Pod. The cache provides neither a distributed quota nor cluster-shared state.

## Configuration and inheritance

`proxy_cache_path` is available only in `http`. All other directives below support http/server/location and inherit outer values unless overridden. Unsupported parameters cause configuration errors.

| Directive | Supported values and defaults |
|---|---|
| `proxy_buffering on\|off` | Default on. The upstream can override it with `X-Accel-Buffering: yes/no`. Headers go out without waiting for the full response. |
| `proxy_buffers NUMBER SIZE` | Default 8 4k. Use 2..1024 buffers of 1k..1m each, with a total memory budget up to 64m. |
| `proxy_max_temp_file_size SIZE` | Default 1g, range 0..1g. Zero disables response temporary files. At the limit, backpressure resumes and larger responses can still stream. |
| `proxy_temp_path PATH` | Fixed directory. Defaults to the system temporary directory. Directory level parameters are unsupported. |
| `proxy_cache_path PATH keys_zone=NAME:SIZE ...` | Supports `levels`, `max_size`, `inactive` and `use_temp_path=off`. Zone names and paths must each be unique. Defaults are max_size=1g and inactive=10m. Use 8k..256m for keys_zone and at least 128k for max_size. |
| `proxy_cache NAME\|off` | Default off. Use a fixed zone name. |
| `proxy_cache_key TEMPLATE` | Defaults to `$scheme$proxy_host$request_uri` with upstream Host and URI handling described below. Custom templates support request variables and may expand to at most 8 KiB. |
| `proxy_cache_valid [STATUS ...\|any] TIME` | No default lifetime. Omitting status applies to 200, 301 and 302. Supports ms/s/m/h/d. An inner declaration replaces the whole inherited set. Multiple declarations at one level merge. |
| `proxy_cache_bypass VALUE...` | Skip reads if any value is nonempty and unequal to `0`. The response can still populate the cache. |
| `proxy_no_cache VALUE...` | Same truth rules. Prevents writes while allowing existing cache reads. Also accepts `$upstream_http_NAME` response variables. Replaces inherited conditions as a group and merges declarations at the same level. |
| `proxy_cache_lock on\|off` | Default off. When enabled, one request at a time fills a primary key. Other requests wait and then look up the relevant Vary variant again. |
| `proxy_cache_lock_timeout TIME` | Default 5s, range 0..60s. On timeout, fetch directly from the upstream without publishing a cache entry. |
| `proxy_cache_use_stale ...\|off` | Default off. Supports error, timeout, http_500/502/503/504/403/404/429. Fallback is available only before sending response headers. |

`keys_zone` bounds the in-process index by serialized metadata size plus fixed overhead. Its format differs from NGINX shared memory. `max_size` covers committed files and reservations for concurrent fills. Each fill reserves 64 KiB of metadata and an 8-byte trailer upfront, so objects close to the zone limit may skip caching. Active readers pin files and keep them charged to the disk budget. Replacement waits while a version has readers. Under pressure, the cache evicts unpinned files by least recent access. Expired entries are available for explicit stale fallback only within the inactive period. Physical deletion occurs under capacity pressure and during restart scans. Index operations scan a bounded number of entries. Large-zone throughput remains unqualified.

Cache files use SHA-256 names and an rgnix-specific format incompatible with NGINX cache files. `levels` determines only the directory layout. Fills always happen inside the owning cache directory, so `use_temp_path=on` is rejected. A SIGHUP reload reuses zones at the same path. Changes to `max_size`, the `keys_zone` capacity and `inactive` take effect when publication succeeds. Shrinking a zone may evict entries. A rejected configuration leaves the active zone's limits and entries unchanged. Changes to `levels` still require a restart. On restart, rgnix scans files, validates metadata and complete lengths, removes abandoned fill files and reapplies capacity limits. Inactivity after restart uses file modification time because runtime access times are not continuously persisted.

## Hostnames and cache keys

The default template looks up entries by scheme, proxy target and rewritten request URI. Since v1.0.4, the key also includes the lowercased upstream Host when it differs from the proxy target, such as a hostname preserved by Gateway, set through `URLRewrite` or forwarded by `proxy_set_header Host $host;`. For example, if `a.example.com` and `b.example.com` reach `/catalog` on one Service while keeping their respective hostnames, each gets its own upstream fetch and cache entry. Such requests may miss on the first access after upgrading.

With other custom templates, rgnix expands only the variables you specify. Include `$host` as in the example above if content varies by incoming domain. When multiple backends share a zone, also keep `$proxy_host` to distinguish proxy targets.

Read and write routes can use different frontend domains or paths. For example, suppose GET `/read-item` and POST `/write-item` both forward to `catalog.test/item` on the same backend. A successful write invalidates the corresponding cached GET even if the write route sets `proxy_cache off;`. The next read fetches from the upstream again. A write returning 4xx or 5xx keeps the existing cache entry.

For a reverse proxy without a Host override, the invalidation index uses the outgoing `$proxy_host`. When `proxy_set_header Host` expands to an empty value, the transport supplies the final upstream endpoint address as the Host and the index uses that address. Older entries may use the incoming domain instead. Disk metadata stores only digests, so upgrades cannot reliably identify those entries. When custom cache keys and different frontend domains lead to writes on the same resource, use an empty directory for the affected zone on upgrade to avoid serving old entries.

## Behavior and safety limits

Immutable file generations prevent concurrent updates from combining old headers with a new body. An older pending upstream request cannot republish superseded content even after a newer fill has been evicted. During runtime, memory and file hits across workers share the latest access timestamp for each variant. `inactive` starts from that last access.

The cache stores only complete GET responses. HEAD can read a cached GET. A HEAD miss goes directly to the upstream without filling the cache. POST, GET with a body, upgrades and tunnels skip caching. If either the original or rewritten upstream request includes Range, conditional headers, Authorization, Cookie or request no-cache/no-store, rgnix bypasses both reads and writes. Routes with JWT, external authentication or client certificates also bypass caching without requiring extra bypass/no_cache directives.

Responses with `Set-Cookie`, `Cache-Control: private/no-store/no-cache`, `Vary: *`, status 206/204/304, SSE, gRPC or declared or actual trailers are never published. Other Vary fields select separate variants using values after hop-by-hop header removal and request header rewriting. If a complete new response changes or removes the Vary fields, incompatible old rules under that primary key stop matching immediately. If an old file is still in transit, rgnix removes its on-disk metadata to prevent recovery on restart, retains the body for in-flight readers and defers publication of the new version. The file stays charged to disk until its final reader releases it.

Origin Cache-Control s-maxage takes precedence over max-age, followed by Expires. Remaining freshness uses the greater of Age and the age inferred from Date. Expires accounts for Age even without Date. X-Accel-Expires sets a lifetime directly, and `X-Accel-Expires: 0` disables caching. Enabling proxy_cache alone never gives a response an indefinite lifetime.

Authentication, access control, tenant and request budgets and request plugins run before cache lookup. Response plugins, add_header and compression still run per request on a hit. The cache stores the raw upstream response so gzip and Brotli cannot contaminate hits for other encodings. A HIT counts as neither an upstream request nor a canary success sample. STALE retains upstream failure statistics and transport fault isolation. A hit does not need an eligible endpoint and sends no request to the primary or mirror backend.

`$upstream_cache_status` supports MISS, HIT, BYPASS, EXPIRED and STALE and can be used in add_header. HIT and STALE include a calculated Age. Cached headers are parsed at fill or recovery. Each request modifies a clone so processing such as compression leaves shared headers intact. X-Accel-Buffering and X-Accel-Expires control headers are stripped before delivery. The example uses an explicit variation on the NGINX default key. Ensure responses sharing a key are safe to share and the origin declares Vary correctly.

On Linux, cleartext HTTP/1.1 GET hits and STALE deliveries use sendfile when compression is unconfigured. Only the body length goes over the network. The metadata trailer stays on disk. Reader protection lasts through transfer completion or cancellation. TLS, HTTP/2, HTTP/3 and compressed routes continue to stream.

Buffering reads ahead into a bounded memory queue. When memory runs low, data spills to a limited temporary file, then backpressure resumes. Disk reads and writes use blocks of at most 64 KiB. The last block fits the remaining temporary file allowance. These blocks are independent of the proxy_buffers memory block size. Queue descriptors, the current upstream frame and the read block being delivered also consume memory, so proxy_buffers cannot cap process RSS. Disabling buffering or receiving X-Accel-Buffering: no preserves streaming and skips new fills. Existing entries remain readable. WebSocket and CONNECT keep their separate tunnel paths.

Each cache fill uses up to 64 KiB of additional write buffering to combine small upstream frames. Publication waits for the complete body, metadata and trailer. Waiting for a fill lock or fetching from the origin leaves expired files unpinned so waiters cannot prevent refreshes. Only a request that needs stale fallback looks up and pins an available representation again. Files evicted in the meantime are unavailable for fallback.

On Unix, response temporary files are unlinked immediately after creating separate read and write handles, so even forced termination leaves none behind. Cancellation or timeout stops the reader and releases temporary files, fill reservations and locks. Incomplete responses never become hits. Cache write failures abandon the fill and continue forwarding. Response buffer temporary file I/O failures terminate that response. Upstream idle timeouts and absolute Gateway deadlines still apply. Waiting on the cache or queue never resets an absolute deadline, and stale fallback cannot bypass the Gateway total deadline.

## Kubernetes configuration and validation { #本轮范围 }

See [Request policy](proxy-request.md) for disk buffering of request bodies and safe retries. After configuring `--cache-dir` on the controller (Helm `storage.cache.enabled=true`), Ingress can enable disk caching with `rgnix.io/proxy-cache-*` annotations. Gateway routes can use these annotations or [RoutePolicy](route-policy.md) `spec.cache`. With buffering explicitly enabled, routes with a cache volume can create temporary files on that volume. Routes without one use bounded memory and backpressure. Unsupported response features include proxy_buffer_size header sizing, proxy_busy_buffers_size, proxy_temp_file_write_size, background refresh, 304 revalidation, purge, min_uses, POST caching, automatic HEAD-to-GET conversion, slice caching, stale-if-error/stale-while-revalidate headers and NGINX cache file compatibility.

Run the validation scripts with the following commands.

```sh
cargo test --locked --features http3 --lib
python3 scripts/cache_buffering.py target/debug/rgnix --http3 --output results.json
# Local NGINX comparison using the test's isolated configuration and upstream.
python3 scripts/cache_buffering.py /usr/sbin/nginx --nginx --output nginx-results.json
```

See `scripts/requirements-protocols.txt` for HTTP/3 dependencies. The NGINX comparison covers the shared HTTP/1 and HTTP/2 subset. rgnix-specific conservative bypasses, configuration checks and HTTP/3 tests are recorded separately. These checks do not establish performance parity, 24-hour stability or multi-Pod cache qualification.

See the [NGINX proxy module](https://nginx.org/en/docs/http/ngx_http_proxy_module.html).

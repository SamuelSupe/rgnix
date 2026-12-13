# NGINX configuration compatibility

This page describes NGINX-style configuration in rgnix 1.0. H/S/L mean `http`, `server` and `location`. Inherited values apply when the inner context omits a setting. Unknown directives, unsupported arguments and invalid contexts fail validation. Lexical and context errors include the source file, line and column. Loading errors for plugins, certificates and other files also identify the relevant paths.

## Structure and routing

| Directive | Context and arguments | Semantics and limitations |
|---|---|---|
| `include` | Any level, one path or glob | Expands in path order relative to the main configuration directory. Empty glob matches are allowed, missing literal files fail. Maximum depth 32, cycles rejected, 4 MiB per file |
| `events {}` | main, no arguments | Empty block only. Process and event settings such as worker_connections are unsupported |
| `http {}` | main, no arguments | Exactly one, with at least one server |
| `server {}` | H, no arguments | One or more. No stream or mail support |
| `upstream NAME {}` | H, one name | Requires at least one server. Supports least_conn, ip_hash and rgnix scheduling extensions. No zone or keepalive |
| upstream `server ADDRESS [weight=N]` | upstream, 1–2 arguments | Default port 80, weight 1, range 1..65535. IPv4/IPv6 and DNS refreshed by TTL. No backup, down or max_fails |
| `listen PORT\|IP:PORT [ssl] [default_server] [proxy_protocol]` | S | Default `0.0.0.0:80`. Use `[::]:8080` for IPv6. PROXY requires trusted CIDRs. No hostnames, Unix sockets, reuseport or legacy `listen ... http2` |
| `server_name NAME...` | S | Case-insensitive exact names, leading `*.` wildcards and `_`. NGINX-style wildcards can span multiple labels. No regex, trailing wildcard or special `.example.com` semantics |
| `location PATH {}` / `= PATH` / `^~ PATH` / `~ PAT` / `~* PAT` | S | Exact (`=`) wins, then find the longest prefix. If it uses `^~`, skip regexes. Otherwise evaluate Rust `regex` patterns (`~`/`~*`, up to 512 bytes) in declaration order and fall back to the longest ordinary prefix. No nested or named `@` locations |
| `rewrite PAT REPL [last\|break\|redirect\|permanent]` | S/L | Up to 16 per block. Rust `regex` with `$1..$9` captures and query string rules. `last` allows up to four internal rematches to prevent loops. `redirect`/`permanent` return 302/301 |

Servers sharing an address must agree on TLS and http2 settings. The first server on a listener is the default unless one declares `default_server`. Duplicate defaults fail validation. For duplicate server_name entries on a listener, the first definition wins. Exact hosts take precedence over the longest wildcard suffix. Unmatched locations use the server's implicit `/` route.

Matching uses a UTF-8 path after percent decoding, merging repeated `/` and resolving `.` and `..`. Invalid encoding, NUL, backslashes and paths escaping the root return 400. The v0.1 implementation excludes arbitrary non-UTF-8 path bytes accepted by NGINX.

HTTP/1.1 requires exactly one valid nonempty Host. Missing, repeated or invalid values return 400 before routing, including on absolute URI requests. HTTP/2 and HTTP/3 support `:authority`. HTTP/1.0 can omit Host. Valid unconfigured names still select the default virtual host. Before routing, rgnix rejects hostname or port conflicts between an absolute URI or `:authority` and Host, keeping routing, authentication and upstream Host consistent. Hyper's HTTP/1 and HTTP/2 checks ignore ASCII case but require matching port representations. Conflicts return 400. HTTP/3 rejects inconsistent fields at the protocol layer with `H3_MESSAGE_ERROR`. NGINX uses the absolute URI target and ignores a different Host. Raw CONNECT targets are still checked against the configured backend. Their Host is never forwarded as an upstream HTTP header.

## Proxying

| Directive | Context and arguments | Defaults, inheritance and differences |
|---|---|---|
| `proxy_pass URL` | L, one fixed http/https URL | Named upstreams and addresses, optional URI. Variables, credentials, fragments and URL queries are rejected. Change the query with RGL `req.set_query` |
| `proxy_set_header NAME VALUE` | H/S/L, 2 arguments | Any local entry replaces the entire inherited set. An empty value removes a header. Host defaults to the upstream authority. Hyper reuses connections automatically, unlike NGINX's default `Connection: close` |
| `proxy_connect_timeout TIME` | H/S/L, 1 argument | 60s, inherited |
| `proxy_read_timeout TIME` | H/S/L, 1 argument | 60s, inherited. Upstream read idle timeout |
| `proxy_send_timeout TIME` | H/S/L, 1 argument | 60s, inherited. Upstream write idle timeout |
| `client_header_timeout TIME` | H/S, 1 argument | 60s, inherited. Before routing, uses the listener's default virtual host. Hyper H1 enforces a total deadline. H2 applies total deadlines to the preface, fragmented frame headers and HEADERS/CONTINUATION, closing the connection on timeout. H3 limits total header parsing time per request |
| `client_body_timeout TIME` | H/S/L, 1 argument | 60s, inherited. Downstream body read idle timeout independent of upstream timeouts |
| `rgnix_client_body_total_timeout TIME` | H/S/L, 1 argument | Inherited. Overall body reception deadline, 0 (default) disables, maximum 24h. Returns 408 on expiry |
| `send_timeout TIME` | H/S/L, 1 argument | 60s, inherited. Downstream response write idle timeout |
| `rgnix_connect on/off` | H/S/L, 1 argument | Off by default, inherited. Hyper only. Allows CONNECT to the selected configured backend or endpoint. A target mismatch returns 403 |
| `http3 on/off` | H/S, 1 argument | Off by default, inherited. Requires the `http3` build feature, included in official releases. Enables UDP on the TLS listener's port. See the Hyper guide |
| `proxy_http_version 1.1\|2\|auto` | H/S/L, 1 argument | Default 1.1. Version 2 uses TLS ALPN H2 or cleartext prior-knowledge h2c. Auto negotiates H2/H1 over TLS only |
| `proxy_ssl_name NAME` | H/S/L, 1 argument | Fixed SNI and verification name, defaulting to URL host or upstream name. No variables |
| `proxy_ssl_trusted_certificate FILE` | H/S/L, 1 argument | Inherited custom PEM CA. Default system roots. Separate pools per CA and protocol |
| `proxy_ssl_verify on` / `proxy_ssl_server_name on` | H/S/L, 1 argument | Always enabled. Off is rejected |
| `client_max_body_size SIZE` | H/S/L, 1 argument | 1 MiB, inherited. Zero removes the limit. Bytes and case-insensitive k/m/g suffixes accepted. Limits HTTP bodies, excluding cumulative WebSocket traffic after upgrade |
| `keepalive_timeout TIME` | H/S/L, 1 argument | 75s, inherited. Zero disables downstream keepalive. Only tunes connections the protocol allows reusing, never overrides parser restrictions. Applies to idle upstream connections. No second header_timeout argument. Fractional downstream seconds round up |

TIME is a nonnegative integer with optional `ms`, `s` or `m` suffixes. The default unit is seconds. `proxy_pass https://group` uses the group name for SNI and verification unless overridden with `proxy_ssl_name`. Direct URLs use their hostnames. CA and hostname verification are always enabled. Configure a CA file or use OpenSSL's `SSL_CERT_FILE`.

Before sending response headers, upstream connection, TLS handshake and read/write timeouts return 504. Other upstream transport errors return 502. Once a streaming response starts, its status cannot change and the transfer terminates on error.

The following examples use location `/api/` and request `/api/a%20b?x=1`.

| Configuration or plugin | Upstream URI |
|---|---|
| `proxy_pass http://app;` | `/api/a%20b?x=1` preserves original escaping |
| `proxy_pass http://app/base/;` | `/base/a%20b?x=1` replaces the matched normalized path prefix |
| `proxy_pass http://app/base;` | `/basea%20b?x=1` with no inserted `/` |
| `req.set_path("/new path")` | `/new%20path?x=1` overrides the final path without rematching locations |
| `req.set_query("q=2")` | If the path is unchanged and proxy_pass has no URI, retain raw path escapes, repeated slashes and dot segments. Set the query to `q=2` or clear it with an empty string |

A proxy location ending in `/` returns 301 for the corresponding path without the trailing slash, using that location's response headers and keepalive settings. An exact location can override this behavior. Relative Location, redirect body and Server header bytes may differ from NGINX. Differential checks compare status, Location path/query, body and relevant headers.

File-mode Hyper fully buffers requests by default and permits upstream failover within [request policy limits](proxy-request.md). Resource-generated routes retain streaming defaults. Hyper supports configurable in-memory and disk response buffering and proxy disk caching. See [Caching and buffering](proxy-cache.md). WebSocket preserves required upgrade headers. SSE avoids full-response aggregation. Client TLS ALPN supports HTTP/2. Upstreams support H1, H2 and h2c, including bidirectional gRPC streams and trailers. Downstream HTTP/3 requires the `http3` build feature. See [Hyper data plane](hyper-experimental.md) for H2 WebSocket, h2c Upgrade and restricted CONNECT. Weighted round-robin is the default. Other options include least active requests, hashing, sticky cookies, active HTTP health checks and passive failure isolation. Retries target only untried addresses in the same backend group. No retries occur after consuming body bytes with buffering off or after accepting a final response.

HTTP/1.1 requests carrying both Transfer-Encoding and Content-Length follow explicit framing checks and connection closure rules. Accepted chunked requests lose the conflicting Content-Length and close after the response. Ordinary chunked requests can reuse the connection. HTTP/1.0 closes unless keep-alive was explicitly requested.

Hyper implements `proxy_request_buffering`, `client_body_buffer_size`, `client_body_temp_path`, `proxy_next_upstream`, `proxy_next_upstream_tries` and `proxy_next_upstream_timeout` in H/S/L with inheritance. See the [full request contract](proxy-request.md).

## Static files, responses and logs

| Directive | Context and arguments | Defaults, inheritance and differences |
|---|---|---|
| `root PATH` | H/S/L, one fixed directory | Defaults to `html` under the main configuration directory, inherited. No variables. Explicit root clears inherited alias |
| `alias PATH` | L, one fixed path | Replaces the matched prefix with a directory or exact file, retaining directory capability boundaries |
| `try_files CANDIDATE... FALLBACK` | H/S/L, 2–8 arguments | Candidates are `$uri`, `$uri/` or fixed absolute paths. Last item is a fixed path or `=400..599`. No internal location rematch |
| `gzip on\|off` / `brotli on\|off` | H/S/L | Off by default. Streaming compression respects Accept-Encoding quality values. See the traffic policies guide for full restrictions |
| `gzip_comp_level N` / `brotli_comp_level N` | H/S/L, 1 argument | 1..9. Levels are independent of enablement. Setting a level alone leaves compression disabled. Default enabled levels are 1 and 4 respectively |
| `gzip_min_length SIZE` / `gzip_types MIME...` | H/S/L | Default 1,024 bytes. The MIME list replaces the inherited set and always includes text/html. Applies to both gzip and Brotli |
| `index NAME...` | H/S/L, nonempty filename list | `index.html`, replaces the full set. No index URI containing `/`, internal redirects or autoindex listings |
| `types { MIME EXT...; }` | H/S/L | Default html/css/js. Inner settings replace the entire table. Empty tables allowed. Prefer including an explicit MIME table |
| `default_type MIME` | H/S/L, 1 argument | `application/octet-stream`, inherited. NGINX defaults to `text/plain` |
| `return STATUS [TEXT]` | S/L, 1–2 arguments | STATUS 200..599. First return at a level ends processing even with proxy_pass. Server-level return precedes location matching, body size checks and plugins, using server response headers. Text supports variables. Nonempty text on 3xx sets Location. No body for 204/304. No 444 or status-free URL shorthand |
| `add_header NAME VALUE [always]` | H/S/L, 2–3 arguments | Any local entry replaces the inherited set. Otherwise inherited. Always includes proxy-generated errors. Without always, applies only to 200/201/204/206/301/302/303/304/307/308 |
| `access_log PATH [combined]` / `access_log off` | H/S/L | Defaults to `/dev/stdout`, inherited. UTC combined plus route/backend/upstream/config fields. No custom log_format or NGINX buffer/gzip arguments. A bounded background queue drops and counts records on overflow or file I/O failure |
| `error_log PATH [LEVEL]` | **H only** | Defaults to stderr controlled by `RUST_LOG`. Explicit directives default to error and accept error/warn/info/debug. No per-level error_log or syslog |
| `rgnix_log_rotation off` or `size=N interval=TIME keep=N gzip=on\|off` | **H only** | Off by default. Requires size or interval when enabled. Defaults to keep 7 and gzip off. Global for regular file logs. SIGHUP updates and USR1 reopens files. [rgnix extension details](log-rotation.md) |

Static files support GET/HEAD only. Supported features include MIME, ETag, Last-Modified, If-Match, If-None-Match, If-Modified-Since, If-Unmodified-Since, If-Range and a single byte Range. Repeated If-Match or If-None-Match lines combine all tags. Multiple ranges or multiple Range fields return the full file. Timestamps before 1970 or after 9999 suppress Last-Modified and date conditions. ETag conditions still work.

A directory without an index returns 403. A missing file returns 404. There are no directory listings. Files open through `cap-std` directory capabilities, preventing symlinks from escaping root. This is stricter than the NGINX default.

`If-Range` allows resuming only with a matching strong ETag. Files can be replaced within a second, so a date matching Last-Modified still returns the whole file (200). NGINX 1.28.0 returns partial content (206) for an equal date.

Only regular files are served. FIFOs, devices, sockets and other special files return 403. Directory indexes follow the same rules. rgnix checks file type before opening, uses a nonblocking open to handle replacement with a FIFO and rechecks the actual type afterward. Relative symlinks to regular files inside root work normally.

Static paths are percent-decoded once. Literal `%` characters in filenames do not start a second escape. Directory and proxy prefix 301 responses adding a slash re-encode the path and preserve original query escapes. Directory redirects use any script-modified static path or query.

ETag includes file length and high-resolution modification time. Its format differs from NGINX. Logs use UTC, with the combined username field fixed to `-`. JWT claims do not populate it. Access logs include unmatched and pre-routing rejections on the data plane and exclude admin port requests. See the related guides for optional OTLP logs, traces and local rotation.

## TLS, plugins and variables

| Directive | Context and arguments | Defaults, inheritance and differences |
|---|---|---|
| `ssl_certificate FILE` | H/S | Inherited PEM chain, leaf first, paired with a private key. One pair per server. Multiple SNI servers supported |
| `ssl_certificate_key FILE` | H/S | Inherited PEM private key. Checked against the certificate at load time |
| `http2 on\|off` | H/S | Off by default. When enabled, TLS listeners negotiate H2 by ALPN and cleartext listeners accept prior knowledge and h2c Upgrade |
| `ssl_client_certificate FILE` | H/S | Inherited PEM client CA. Reloads live and revalidates subsequent requests on existing TLS connections |
| `ssl_verify_client on\|optional\|off` | H/S | Off by default. On requires a verified client certificate. Optional validates any presented certificate |
| `rgnix_script FILE.rgl\|FILE.wasm` | S/L | None by default. Inner settings override inherited values. One plugin per route. rgnix extension |
| `rgnix_request_body off\|full SIZE\|prefix SIZE` | H/S/L | Off by default, inner overrides. SIZE ranges from 1 byte to 256 KiB. Applies only to routes with plugins. Full returns 413 on overflow. Prefix truncates the decision view while forwarding the entire body. rgnix extension |
| `rgnix_request_body_timeout TIME` | H/S/L | Default 5s, independently inherited. Positive, up to 60s. Total read-ahead timeout returns 408. rgnix extension |

Minimum TLS version 1.2. Unsupported features include ssl_protocols, cipher suite selection, OCSP and dynamic certificate path variables. New handshakes use the current SNI certificate snapshot. Client CA policy is validated against each new request's snapshot. Ingress rejects handshakes without a matching certificate.

When a script selects an upstream by name, the group keeps the HTTP/HTTPS protocol used in `proxy_pass`. HTTPS still validates certificates and hostnames. Unreferenced groups default to HTTP. Configurations with plugins must use different names for groups using different protocols. See [RGL backend selection](rgl.md).

Variables work in `proxy_set_header`, `add_header`, `return` and supported cache key and condition directives.

| Variable | Value |
|---|---|
| `$host` / `$http_host` | Normalized request hostname, falling back to the selected server's first server_name / raw Host header, empty if absent |
| `$scheme` | `http` or `https` |
| `$request_uri` | Original path and query |
| `$uri` / `$args` | Normalized or plugin-modified path and query |
| `$request_method` / `$remote_addr` | Request method / client IP resolved by the trusted proxy policy, defaulting to the direct peer |
| `$realip_remote_addr` | Original socket peer IP |
| `$upstream_cache_status` | Hyper proxy cache MISS/HIT/BYPASS/EXPIRED/STALE, empty when disabled |
| `$proxy_host` | Upstream authority during proxy request header expansion |
| `$proxy_add_x_forwarded_for` | Original X-Forwarded-For plus the resolved client IP |
| `$http_NAME` | Case-insensitive request header with `_` converted to `-`. Empty string if missing |

The `${...}` syntax, variable assignment and dynamic proxy_pass are unsupported. Configure workers via the CLI. There are no worker/master/daemon/pid directives, `map/if`, stream, mail or third-party modules. External Envoy RateLimitService limits use `rgnix_external_rate_limit`. See [RoutePolicy and external rate limiting](route-policy.md). Both standalone file mode and Kubernetes support [cache and buffering directives](proxy-cache.md).

The trusted proxy directives `set_real_ip_from`, `real_ip_header` and `real_ip_recursive` and CIDR `allow/deny` work in H/S/L. JWT, external authentication and limits also inherit with overrides in H/S/L. Configure `least_conn`, `ip_hash`, `rgnix_balance`, `rgnix_max_inflight` and `rgnix_health_check` in upstream. For ranges, defaults, group inheritance, NGINX differences and corresponding Ingress annotations, see [Traffic policies, authentication, scheduling and diagnostics](product-features.md).

References include [NGINX proxy_pass](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_pass) and [HTTP core](https://nginx.org/en/docs/http/ngx_http_core_module.html). Behavior comparisons use NGINX 1.28.0. See the [validation record](archive/validations/validation-semantics.md) for evidence.

## Platform policy additions

rgnix supports `proxy_ssl_certificate` / `proxy_ssl_certificate_key`, `access_log PATH json` and `rgnix_log_query/client/referer/redact/fields`. Combined output still works with sensitive query parameters redacted by default. Upstream TLS verification stays on. Namespace governance, canaries, mirroring, automatic rollback and admin history are rgnix extensions. See [Platform policies](platform-policies.md).

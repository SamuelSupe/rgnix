# RGL v1 language and host ABI

RGL also has a separate [`on_xdp()` packet filtering entry point](xdp.md). It uses a restricted language subset that Clang compiles to eBPF and an administrator process loads into the Linux kernel. The HTTP/Wasm ABI below does not apply to XDP. Tenant `rgnix_script` directives cannot attach XDP policies.

RGL is a small statically typed routing language with Lua-like syntax and a `.rgl` file extension. A lexer and recursive descent/Pratt parser build an AST. After type inference, `wasm-encoder` emits Wasm and Wasmtime compiles it to machine code with Cranelift at load time. No source parsing, AST interpretation or module compilation occurs on the request path.

A process reuses compiled modules by SHA-256 content digest. Machine code does not persist across processes. Ingress saves the last valid source and route definition in the controller namespace and recompiles it after restart. Before publishing, rgnix validates Wasm, allowed imports, memory, instantiation and entry signatures. The same isolation limits apply to `.wasm` and `.rgl`. rgnix never loads serialized native code caches. It caches up to 128 failed compilation digests to avoid recompiling the same invalid plugin after endpoint changes.

## Syntax and types

```lua
-- Line comment. Parameter and return types are inferred from call sites.
function allowed(header)
    return header ~= nil and str.starts_with(header, "Bearer ")
end

function on_request()
    local token = req.header("authorization")
    if not allowed(token) then
        return resp.reply(401, "missing bearer token")
    elseif req.method() == "POST" then
        req.set_header("x-method", "write")
    else
        req.set_header("x-method", "read")
    end
    local count = 0
    while count < 3 do
        count = count + 1
    end
    return route.pass()
end
```

RGL supports top-level functions, `local NAME = EXPR`, assignment, `if/elseif/else/end`, `while/do/end`, function calls and `return`. Functions, branches and loop blocks establish scopes. Locals may shadow outer variables. Source files can contain up to 256 KiB and 65,536 tokens. Block nesting, call depth and branches per if statement are each limited to 64. Combined expression AST and compiler traversal depth is limited to 128, including flat operator chains. The CLI and live reloads use the same 8 MiB compiler thread stack. Type checking and compilation cover the entry points and all reachable functions.

| Type or operation | Semantics |
|---|---|
| Integer | Signed decimal i64 with `+ - * / %` and comparisons. Addition, subtraction and multiplication wrap using Wasm two's complement. Division truncates toward zero. Division by zero and division overflow trap |
| Boolean | `true/false` and short-circuit `and/or/not`. Conditions require booleans. No Lua-style truthiness |
| String | UTF-8, single or double quotes, `\n \r \t \\ \" \'` escapes, `..` concatenation. No implicit number-to-string conversion |
| Nullable string | Missing request or response headers, unavailable body text and missing JSON string fields yield `nil`. Test with `== nil` or `~= nil`. `local x = nil` fails type inference. You can assign nil to an existing string variable |
| Action | Result of `route.pass/proxy` or `resp.reply`, used only for request routing |
| Void | No return value. `on_response` must return nothing |

Functions are monomorphic. Each call site must use the same parameter types. Ordinary value-returning functions must return the same type on every path. `on_request` may implicitly pass. RGL has no floating point, dynamic tables, arrays, closures, mutable globals, module system, recursion, coroutines, for/break or Lua standard library.

## Request API

After matching a route, rgnix calls `on_request()`. In the table, `string?` denotes a nullable string.

| API | Return value or effect |
|---|---|
| `req.method()` | Method string |
| `req.path()` | Decoded, normalized request path or the new path staged by this hook |
| `req.query()` | Original or modified query without `?` |
| `req.host()` | Lowercase host component of the request authority, without the port |
| `req.remote_addr()` | Client IP resolved by the trusted proxy policy. Forwarded headers are untrusted by default |
| `req.header(name)` | `string?`. Case-insensitive name. Includes changes staged by this hook |
| `req.body()` / `req.body_len()` | Visible body as UTF-8 (nil if disabled or invalid UTF-8) / byte count |
| `req.body_complete()` / `req.body_truncated()` | View confirmed complete / possibly missing trailing bytes. Both false if disabled |
| `req.body_contains(pattern)` | Searches visible bytes, including non-UTF-8 bodies. Pattern limit 8 KiB |
| `req.json_string(pointer)` | String field from complete JSON. Missing or non-string fields and invalid or truncated JSON return nil |
| `req.json_int(pointer, fallback)` | Integer representable as i64 from complete JSON. Returns fallback for missing fields, non-integers or invalid or truncated JSON. No string or float conversion |
| `req.json_bool(pointer, fallback)` | Boolean field from complete JSON or the boolean fallback |
| `req.arg(name)` | First matching query parameter, form-decoded including `+`, or nil. Reads the plugin-modified query |
| `req.arg_or(name, default)` | Same as `req.arg(name)`, returning non-nil `default` when missing |
| `req.header_or(name, default)` | Same as `req.header(name)`, returning non-nil `default` when missing |
| `req.json_string_or(pointer, default)` | Same as `req.json_string(pointer)`, returning non-nil `default` when missing, non-string, or truncated |
| `req.cookie(name)` | First raw value for this cookie name or nil. Reads the plugin-modified Cookie header |
| `req.claim(name)` | Verified scalar JWT claim after authentication, or nil. Numbers and booleans become strings. Objects and arrays are hidden |
| `config.get(key)` / `config.get_or(key, default)` | Reads scalar parameters from `RoutePolicy` `params.json` (`spec.script.configRef` / `spec.script.config`) so tuning requires zero recompilation |
| `config.int(key, fallback)` | Reads an integer parameter from `params.json`, returning `fallback` when missing or invalid |
| `backend.healthy(backend)` | Checks whether a declared backend currently has healthy, non-saturated endpoints |
| `cohort.bucket(key, salt, buckets)` | Deterministic SHA-256 `Full64` bucketing returning an integer in `[0, buckets)` |
| `route.add_mirror(backend)` | Stages an asynchronous shadow mirror target (up to 4 per request), composable with `route.pass()` / `route.proxy()` |
| `exp.set_reason(reason)` | Attaches a low-cardinality scheduling reason tag to OTLP Traces and Access Logs |
| `req.set_path(path)` | Decoded absolute path without query, up to 8 KiB. Preserves literal `%` and path-encodes it on forwarding and directory redirects. Does not rematch locations |
| `req.set_query(query)` | Raw query up to 8 KiB. The caller handles escaping. An empty string clears the query. If the path is unchanged and proxy_pass has no URI, raw path bytes pass through without renormalization |
| `req.set_header(name, value)` | Sets a valid HTTP request header, value up to 8 KiB |
| `req.remove_header(name)` | Removes a request header |
| `route.pass()` | Action 0, keep the matched route's original action |
| `route.proxy(backend)` | Action 1, select an allowed backend and its transport. Name up to 512 bytes. Preserves the original URI unless explicitly rewritten |
| `resp.reply(status, body)` | Action 2, respond directly. Status 200..599, body up to 64 KiB. Defaults to `text/plain; charset=utf-8` |

Evaluate conditions before calling `return route.pass()`, `return route.proxy("app")` or `return resp.reply(403, "denied")`. Call a decision API at most once per request hook. A second call fails the entire hook with 500 even when both actions have the same type. ABI v1's 0/1/2 identify only action categories. They cannot distinguish two Proxy or Reply actions, so you cannot compute multiple candidate actions and then choose one. Without a decision call, the hook can implicitly pass. After calling one, return the corresponding action.

Standalone plugins can select configured upstream names. Once all locations are loaded, each name binds to its `proxy_pass` protocol regardless of declaration order. HTTPS-only upstreams selected by a script retain TLS and certificate and hostname verification. Upstreams without any `proxy_pass` reference default to HTTP. With plugins configured, using the same upstream name for both HTTP and HTTPS fails loading. Use distinct names per protocol. Ingress plugins can select only same-namespace `Service:port` entries **declared by the current Ingress**, such as `app:http` or `app:80`.

Plugins cannot modify transport state headers Connection, Transfer-Encoding, Content-Length, Upgrade, Trailer, TE, Keep-Alive or Proxy-Connection. They cannot create arbitrary network backends outside the configuration. The header string view exposes one value per repeated name and hides non-text values. Hyper retains original HTTP header semantics during transport.

## Response API

The optional `on_response()` hook runs before writing headers for upstream, static or direct responses. It shares the request's private Wasm instance with the request hook. It cannot change the request, select a backend or send a replacement response.

| API | Return value or effect |
|---|---|
| `resp.status()` | Original response status as an integer |
| `resp.header(name)` | `string?` including configured add_header values and staged changes |
| `resp.set_header(name, value)` | Sets a response header under the same limits as request headers |
| `resp.remove_header(name)` | Removes a response header |

Enable body inspection explicitly with `rgnix_request_body full SIZE` or `prefix SIZE`, up to 256 KiB. It is off by default. rgnix reads ahead before the request hook. The response hook can read the same view without further client reads. Truncation affects only the plugin view. The complete request body is forwarded unchanged. Plugins cannot modify request bodies or read or modify response bodies. See [Body routing, limits and Ingress annotations](request-body.md). Protocol parse failures and errors generated before routing or plugin execution may skip the response hook.

String functions include `str.concat(a,b)`, `str.eq(a,b)` (allows nil comparisons), `str.starts_with(a,b)`, `str.ends_with(a,b)`, `str.contains(a,b)`, `str.len(a)` (UTF-8 bytes), `str.lower(a)` (ASCII lowercase), `str.trim(a)`, `str.int_to_str(n)` and `str.hash(a)` (the first 8 SHA-256 bytes as a big-endian integer with the sign bit cleared, stable across processes). `str.regex_match(text, pattern)` and `str.regex_replace(text, pattern, replacement)` use Rust `regex` with length and compilation size limits and charge fuel by input length. Check for nil first, as passing nil to string operations other than equality traps. A hash cannot serve as a signature or authenticate a caller. Use [JWT or external authentication policies](product-features.md#jwt外部认证及客户端证书).

### Developer tools and Rust Wasm SDK

Since v0.7.0, the Rust SDK offers a separate [Wasm ABI v2](../sdk/rust/README.md#wasm-abi-v2) with plugin configuration, phase context and host telemetry. RGL still compiles to `rgnix_v1`.

- **`rgnix test <plugin.rgl|plugin.wasm> -s <tests.json> [--json]`** runs offline unit tests for both `.rgl` and standard `.wasm` plugins.
- **`rgnix rgl inspect --k8s-namespace <ns> --route <name> | --manifest <yaml>`** exports the machine-readable route contract (allowed backends including `weight: 0` candidates, Service labels, capabilities, `body_mode`, `max_experiment_ttl_secs`, RGL builtin table, and live `RoutePolicy.status`).
- **`rgnix rgl verify [route.rgl] [--contract <json>] [--params <json>] [--fuzz 100]`** executes the unified Agent verification gate for either scriptless declarative `params.json` rules or RGL scripts (`--strict` static null-safety emitting `RGL_NULLABLE_USE`, capability/backend/header checks emitting `RGL_CAPABILITY_FORBIDDEN` / `RGL_PROTECTED_HEADER` / `RGL_UNKNOWN_BACKEND`, TTL/warmup checks, unit tests, 100-case fuzzing + fuel audit, and corpus decision diff).
- **`rgnix rgl wait --k8s-namespace <ns> --route-policy <name> --expected-sha256 <sha>`** waits for multi-replica convergence purely through `RoutePolicy.status`, failing fast on rejection or auto-rollback.
- **`rgnix mcp`** runs a built-in zero-dependency stdio JSON-RPC 2.0 MCP server exposing `rgnix_inspect_route`, `rgnix_verify_rgl`, and `rgnix_wait_ready`.
- **`rgnix fmt <file.rgl> [--check]`** formats RGL code.
- **`rgnix lsp` and the [VS Code extension](../editors/vscode-rgl/)** use a built-in JSON-RPC language server for live compiler diagnostics, built-in API completion, hover documentation and formatting.
- **[Official Rust Wasm SDK](../sdk/rust/README.md)** provides the `#![no_std]` `rgnix-sdk` crate to write and compile v1 or v2 plugins. In v1, `str.read(handle, ptr, cap)` copies a string handle's data into plugin linear memory.

Typed JSON getters also require complete, valid JSON. A truncated prefix cannot qualify as a complete document. Query, cookie and hash scans charge fuel based on input length. See [typed-body.rgl](../examples/typed-body.rgl). Use `rgnix simulate` to run routing and plugins offline.

## Isolation and atomic commits

| Limit | Default |
|---|---|
| Wasm fuel per hook | 100,000 plus a charge of 100 per host call |
| Request body access | Disabled. Scans and JSON queries cost 1 extra fuel per 32 bytes per pass. JSON temporary storage and the view count against host data |
| Wasm linear memory | 8 MiB, at most one memory and no tables |
| Wasm stack | 256 KiB |
| Host data | 1 MiB cumulative per request, including request and response metadata, handle strings and staged changes |
| Single literal, concatenation result or direct response body | 64 KiB |
| Wasm input | 2 MiB |
| Wasm compilation budget | Up to 1,024 types/functions/globals and 64 imports. Up to 64 parameters and one result per signature. Up to 64 KiB of code and 4,096 locals per function, 16,384 locals per module, 50,000 instructions and 128 nested control levels |
| Plugin instances per process | 32 by default, adjustable via `--max-plugin-instances`. Excess requests return 503 |

Each request gets its own Store and instance with no mutable state shared between requests. `on_response` gets fresh fuel but shares the request's host data budget. Allocations count cumulatively, even when repeatedly overwriting a single header. The start function at instantiation is subject to fuel and memory limits. Its routing changes do not carry into the request.

Only the final response, including WebSocket 101, invokes the response hook. Interim 100/103 responses cannot consume it. Scripts with `on_response` release the instance and slot after processing final response headers. Scripts with only `on_request` release both immediately after that hook, without waiting for the upstream. Long streams remain subject to process request concurrency limits. Plugin call and duration metrics count only executed hooks. Server-level return directives run before route plugins. Put direct responses that need plugins inside locations.

The host stages changes until the whole hook succeeds. Invalid headers, out-of-bounds memory access, nil misuse, exceeded limits, Wasm traps and unauthorized backend choices return 500. Partial changes from a failed hook never reach the upstream. Once a streaming request reaches the upstream, its external effects cannot be undone and rgnix never automatically replays it. A failed response hook cannot undo a successful request hook or upstream work.

A configuration compilation or instantiation failure prevents publication of the candidate snapshot. Standalone mode retains the previous snapshot in full. On an Ingress plugin syntax error, rgnix retains that Ingress's last valid module and route definition, including declared backends. Service and endpoint changes, Ingress deletion, Class selection and TLS changes still take effect immediately. Removing a ConfigMap disables the affected route. Removing a TLS Secret revokes new TLS handshakes for the host. Valid updates resume publication of new route definitions.

## `rgnix_v1` ABI

Wasm using ABI v1 can import only the supported functions from `rgnix_v1` listed here, including the compiler's private literal helpers. WASI, filesystem, network, time and process APIs are unavailable. Other modules, incorrect signatures or extra memories or tables cause load failure.

- All host arguments and return values are Wasm `i64`. Void returns 0.
- Export `on_request: () -> i64` and optionally `on_response: () -> i64`. Modules importing `literal` must export `memory`.
- Strings use opaque `i64` handles. Zero means nil, positive values refer to request-private strings, and negative values refer to the current module's read-only constants. Never perform arithmetic on handles or retain them across requests.
- `literal(pointer: i64, byte_length: i64) -> i64` copies UTF-8 bytes from memory and returns a string handle. The host checks bounds and budgets.
- `constant(offset: i64, byte_length: i64) -> i64` references read-only UTF-8 bytes in `rgnix.constants` with the same host checks. It requires no memory export.
- Bool uses 0/1 and Int uses i64. The request entry point returns 0/1/2 matching the host's staged Pass/Proxy/Reply decision.
- Compiled output includes a `rgnix.abi` custom section containing `1`. Versioned import names and function signatures determine compatibility independently of this hint.

Portable `.wasm` is CPU-independent and incurs compilation cost at startup. rgnix neither emits nor loads native caches requiring unsafe Wasmtime deserialization. See [Wasmtime Module documentation](https://docs.wasmtime.dev/api/wasmtime/struct.Module.html).

`serve`, `ingress` and `gateway` use a Wasmtime memory pool sized to `--max-plugin-instances` plus three slots for two simulators and one serial compilation check. Each execution still gets a separate Store and instance. Wasmtime resets memory, globals and memory size before reuse. Request data and script state are never reused. The 8 MiB per-instance cap remains. On Linux, used slots retain at most 64 KiB of reusable resident memory each and reclaim larger allocations on release. Virtual address space reservations differ from actual RSS. Fuel, host data and namespace quotas still apply.

RGL imports only host functions actually called, reducing instantiation state. The host uses typed `i64` arguments to avoid allocating an argument array per call. Existing `.wasm` keeps the same `rgnix_v1` ABI and limits. Rerun `rgnix compile` to remove unused imports from older artifacts. Directly mounted `.rgl` files use the current compiler at load time.

### Read-only string constants

Newly compiled RGL places UTF-8 literals in a `rgnix.constants` Wasm custom section of up to 8 MiB. `rgnix_v1.constant(offset, length)` returns opaque handles to the module's read-only data without allocating writable linear memory for literals. Checks still cover bounds, UTF-8 boundaries, the 64 KiB literal limit, host budget and host call fuel. Mutable strings belong to one request, with an independent Store and instance per request.

The compiler generates this host call internally, leaving `constant` available as an ordinary source function name. Existing `.wasm` using `rgnix_v1.literal` and exported linear memory remains supported. Per-request global and memory resets and memory limits are unchanged. Modules importing `literal` must export `memory`.

Artifacts using the new import require v0.5.0 or later. Older servers reject unknown imports. For mixed versions, use `.wasm` produced by the oldest deployed compiler or upgrade servers before publishing new artifacts. When deploying RGL source directly, each server compiles it locally.

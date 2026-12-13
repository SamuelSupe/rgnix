# Migrating to Hyper

Since v0.6.0, rgnix uses Hyper for application HTTP traffic, the management API and admission webhooks, and native Tokio for background tasks and signal-driven draining. This release removed the Pingora engine, proxy callbacks, process host adapter and all Pingora Cargo dependencies. Previously released binaries are unaffected.

## Migrating configuration

- Both standard builds and `cargo build --no-default-features` include Hyper. The `hyper-experimental` Cargo feature is no longer needed. Enable HTTP/3 with `--features http3`. On GNU/Linux, jemalloc remains a separate option.
- You can omit the engine. Existing deployments can keep `--engine hyper` or `RGNIX_ENGINE=hyper`. The CLI rejects any other engine during argument parsing.
- Remove the old `--experimental-hyper` argument and `RGNIX_EXPERIMENTAL_HYPER` environment variable. The variable no longer affects runtime selection.
- In Helm, omit `engine` or set it to `hyper`. Move connection and handshake limits and `http3` to `hyper.*`, remove `experimentalHyper` and check the merged values. Legacy fields override matching `hyper.*` fields, and `experimentalHyper.enabled=false` causes chart rendering to fail. Use the chart with the matching image version.

```sh
cargo build --release --locked --features http3
./target/release/rgnix check -c examples/request-buffering.conf
./target/release/rgnix serve -c examples/request-buffering.conf
```

## Preserved behavior

Routing, RGL, TLS/mTLS, HTTP/2 and HTTP/3, WebSocket, CONNECT, compression, tenant budgets, caching, request buffering and safe retries all retain the same Hyper request policy. Defaults for buffering and retries still differ between file-based and resource-generated routes. See [Request policy](proxy-request.md).

The management and admission endpoints use HTTP/1, close connections after responding and have separate connection budgets from application traffic. Each allows 128 concurrent connections, with 5 seconds each for TLS handshakes and reading headers, and 30 seconds for the entire control connection. JSON bodies retain a 1 MiB limit and a total deadline of 5 seconds. New admission connections use the latest accepted certificate. An invalid rotation keeps the last valid certificate.

The admission listener reuses a base OpenSSL context and creates a separate SSL object with the current certificate for each connection. Session caching and TLS 1.3 tickets are disabled so resuming an old session cannot restore a revoked identity. Like the data plane, control-plane TLS isolates the error queue by clearing thread-local cryptographic errors before every asynchronous handshake and I/O poll.

gzip and Brotli use the streaming encoders in flate2 and brotli directly. Regression tests cover stream completion, Content-Length adjustment, Vary merging and ETag weakening. Request error categories and metrics are unchanged. Background services retain their metric and thread name prefixes to keep monitoring labels stable.

Empty nonfinal DATA frames produce no extra compressed output. When the end of the body is known, the encoder includes the compression trailer in the last encoding step, avoiding an extra flush and poll. Unknown-length streams and trailers still finish on the actual end event.

Historical validation reports retain their Pingora descriptions and comparison commands as records of past versions. The current source supports only Hyper. See [Hyper migration validation](archive/validations/validation-hyper-only-2026-10-26.md).

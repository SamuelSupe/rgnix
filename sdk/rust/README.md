# rgnix Rust Wasm SDK (`rgnix-sdk`)

Write `rgnix` routing and response plugins in `#![no_std]` Rust. The example below targets the `rgnix_v1` sandbox, with 100k fuel, 8 MiB memory, a 1 MiB host budget and no WASI, network or filesystem imports.

## Quick start

```sh
rustup target add wasm32-unknown-unknown
cd sdk/rust/examples/canary-router
cargo build --target wasm32-unknown-unknown --release
```

Test the compiled `.wasm` offline with `rgnix test`:

```sh
rgnix test target/wasm32-unknown-unknown/release/rgnix_canary_router.wasm -s tests.json
```

Mount the `.wasm` directly in `rgnix`:

```nginx
location /api/ {
    proxy_pass http://app;
    rgnix_script target/wasm32-unknown-unknown/release/rgnix_canary_router.wasm;
}
```

## Constraints

`rgnix` enforces strict Wasm sandboxing (`src/script/budget.rs`):
- `#![no_std]` with `panic = "abort"` (no WASI imports, no function tables)
- Single 32-bit linear memory (`<= 8 MiB`)
- Only imports from the `rgnix_v1` ABI module
- Exported `on_request() -> i64` and optional `on_response() -> i64` (handled automatically by `rgnix_sdk::export_plugin!`)

## Wasm ABI v2

Enable the SDK's `v2` feature and use `rgnix_sdk::export_v2!` to export the hooks. The SDK's `v2` module provides typed request and response APIs, header mutation, bounded request-body reads, configuration lookup, request-to-response context, and host logging and metric calls. The host detects the ABI in the compiled module.

Deploy the compiled `.wasm` in standalone mode with `rgnix_script` and configure it with `rgnix_script_config`, `rgnix_script_metrics` and `rgnix_script_fuel`. For Gateway delivery, see [RoutePolicy](../../docs/route-policy.md#wasm-plugin-delivery). Upgrade all servers running a shared policy to v0.7.0 before switching its plugin to v2.

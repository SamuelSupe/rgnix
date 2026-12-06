# rgnix Rust Wasm SDK (`rgnix-sdk`)

Write `rgnix` routing and response plugins in standard Rust without learning RGL, while keeping the exact same `rgnix_v1` per-request Wasm sandbox (100k fuel, 8 MiB memory, 1 MiB host budget, zero WASI/network/filesystem imports).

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

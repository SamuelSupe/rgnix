# Vendored Hyper and HTTP/3 patches

The original licenses and upstream notices remain in each dependency directory.
The root Cargo.lock pins the build. Pingora is no longer a build or runtime dependency.

## Hyper client

`hyper-util/` is a direct vendored path dependency used by rgnix's Hyper runtime.
It is not a global crates.io override: reqwest and kube retain their registry copy.
The HTTP/1-only client keeps requests boxed through checkout and retry state, then
moves the request into the existing Hyper dispatcher. Automatic retries remain off.
See [patch provenance and tradeoffs](hyper-util/RGNIX.md) and the
[measured validation](../docs/archive/validations/validation-hyper-prepared-2026-09-28.md).

`hyper/` is also an isolated path dependency, based on crates.io 1.11.1.
With `rgnix-full-body`, a complete fixed-length client response of at most 8 KiB
already in the read buffer uses a single `Bytes` body instead of a channel.
It uses the original decoder, never waits for more bytes to qualify, and keeps
all other bodies on the existing streaming path. rgnix also hardens HTTP/1.1
and HTTP/2 framing in `hyper/` (rejecting `Transfer-Encoding` + `Content-Length`
combinations, unsupported upstream `Transfer-Encoding`, comma-separated or
conflicting `Content-Length`, ensuring `Connection: close` supersedes
`keep-alive`, and isolating malformed H2 `CONNECT` stream resets). See its
[patch contract](hyper/RGNIX.md) and
[allocation, framing and streaming checks](../docs/archive/validations/validation-nginx-aligned-2026-09-28.md).

## HTTP/3 Extended CONNECT

`h3/` is based on crates.io h3 0.0.8 (MIT; original license retained).
The root lockfile pins it, including h3-quinn's copy through a crates.io override.
`ext::Protocol` accepts valid protocol tokens and preserves their value, including
`websocket` and unknown tokens, rather than rejecting them before request routing.
Unknown protocols therefore receive the RFC 9220 application response (501).
The protocol value is now `Clone` rather than `Copy`; pseudo-header construction
clones it. rgnix also adds bounded frame/GREASE/control-stream/QPACK decoding
caps, truncated `DATA` frame EOF detection, empty-`DATA` and unknown-frame
limits, and `RequestResolver` stream-accounting cleanup on early FIN or timeout.
Retain H3 WebSocket-to-H1/H2, unknown-protocol and sibling-stream tests on upgrades.

The bounded Hyper informational queue also exposes a transport-adapter channel
and receiver, so HTTP/3 can forward the same 102/103 responses before final headers.
Its four-response/64 KiB limits and closed-sender contract are unchanged.

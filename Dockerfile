FROM rust:1.100.1-trixie AS build
ARG TARGETARCH
ARG CARGO_FEATURES="http3,jemalloc,io-uring"
RUN apt-get update && apt-get install -y --no-install-recommends cmake pkg-config clang \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock build.rs ./
COPY vendor ./vendor
COPY src ./src
RUN --mount=type=secret,id=build_ca \
    --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,id=rgnix-target-${TARGETARCH},target=/src/target \
    if [ -f /run/secrets/build_ca ]; then export CARGO_HTTP_CAINFO=/run/secrets/build_ca; fi; \
    RGNIX_XDP_REQUIRE_BUILTIN=1 cargo clean --release -p rgnix && RGNIX_XDP_REQUIRE_BUILTIN=1 cargo build --release --locked --features "$CARGO_FEATURES" --bin rgnix -j 2 \
    && cp /src/target/release/rgnix /rgnix

FROM debian:trixie-slim AS runtime
RUN apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10101 --no-create-home rgnix
COPY --from=build /rgnix /usr/local/bin/rgnix
USER 10101:10101
EXPOSE 8080 8443 9090
EXPOSE 8443/udp
STOPSIGNAL SIGTERM
ENTRYPOINT ["rgnix"]

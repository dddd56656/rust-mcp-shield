# Multi-stage container build for rust-mcp-shield.
# Default builds the zero-dependency `shield-cli` binary (no crates.io download needed).
# Pass `--build-arg ENABLE_GATEWAY=1` on an online host to also compile `shield-gateway`
# (axum 0.8.9 / tower 0.5.3 / aho-corasick 1.1.5 / optional rmcp 3.12.1).

FROM rust:1.85-slim AS builder

ARG ENABLE_GATEWAY=0
WORKDIR /src

COPY Cargo.toml LICENSE ./
COPY data ./data
COPY crates/shield-core ./crates/shield-core
COPY crates/shield-cli ./crates/shield-cli
COPY crates/shield-gateway ./crates/shield-gateway

RUN cargo test --workspace --offline && \
    cargo build --release -p shield-cli --offline

RUN if [ "$ENABLE_GATEWAY" = "1" ]; then \
        cargo build --release --manifest-path crates/shield-gateway/Cargo.toml --features http-proxy; \
    fi

FROM debian:12-slim AS runtime

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates && \
    rm -rf /var/lib/apt/lists/* && \
    useradd --system --uid 10001 --no-create-home shield

COPY --from=builder /src/target/release/shield-cli /usr/local/bin/shield-cli
COPY --from=builder /src/data /opt/rust-mcp-shield/data

USER shield
WORKDIR /opt/rust-mcp-shield
ENTRYPOINT ["/usr/local/bin/shield-cli"]
CMD ["demo"]

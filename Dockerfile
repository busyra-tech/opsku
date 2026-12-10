# syntax=docker/dockerfile:1.7

FROM rust:1-bookworm AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked --bin opsku-core --bin opsku-agent --bin opsku-mcp \
    && mkdir -p /out \
    && cp target/release/opsku-core target/release/opsku-agent target/release/opsku-mcp /out/

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home opsku \
    && mkdir -p /data && chown -R opsku:opsku /data

WORKDIR /data
COPY --from=builder --chown=opsku:opsku /out/opsku-core /usr/local/bin/opsku-core
USER opsku

ENV DATABASE_URL=sqlite:///data/opsku.db?mode=rwc
ENV OPSKU_BIND_ADDR=0.0.0.0:8090
ENV OPSKU_ALLOW_PUBLIC_BIND=true
EXPOSE 8090

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8090/api/v1/health || exit 1

ENTRYPOINT ["/usr/local/bin/opsku-core"]

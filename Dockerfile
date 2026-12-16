ARG RUST_IMAGE=rust:1-bookworm

FROM ${RUST_IMAGE} AS builder
WORKDIR /src

COPY Cargo.toml Cargo.lock ./
COPY .cargo ./.cargo
COPY crates ./crates

ARG NZBRUSH_BUILD_COMMIT
RUN cargo build --release --locked -p nzbrush-cli --bin nzbrush \
    && strip /src/target/release/nzbrush

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates tzdata \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /data

COPY --from=builder /src/target/release/nzbrush /usr/local/bin/nzbrush
COPY docker/entrypoint.sh /usr/local/bin/nzbrush-entrypoint
RUN chmod 0755 /usr/local/bin/nzbrush-entrypoint

LABEL org.opencontainers.image.title="NZBrush" \
      org.opencontainers.image.description="Self-contained Rust NZB downloader" \
      org.opencontainers.image.source="https://github.com/nzbrush/nzbrush" \
      org.opencontainers.image.licenses="MIT"

ENV RUST_LOG=info
EXPOSE 8080
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/nzbrush", "healthcheck", "--url", "http://127.0.0.1:8080/healthz"]

ENTRYPOINT ["/usr/local/bin/nzbrush-entrypoint"]
CMD ["--data-dir", "/data", "serve", "--host", "0.0.0.0", "--port", "8080"]

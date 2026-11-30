# bu-server image. Multi-stage: build with the Rust toolchain, run on slim Debian as UID 10001.
FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release -p bu-server && cp target/release/bu-server /bu-server

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home /app betweenus \
    && mkdir -p /app /data/media /data/logs && chown -R 10001:10001 /app /data
COPY --from=build /bu-server /usr/local/bin/bu-server
USER 10001
WORKDIR /app
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s --retries=5 CMD curl -fsS http://127.0.0.1:8080/readyz || exit 1
CMD ["bu-server"]

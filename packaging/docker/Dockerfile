# Headless Limnium daemon container image (#305).
#
# Build (from the repository root):
#   docker build -f packaging/docker/Dockerfile -t limnium/limnium:local .
#
# The image carries the `limnium` CLI and `limniumd` daemon only (no
# GPUI app). State lives in the `/vault` volume; no telemetry, network
# listeners bind explicitly via `limnium serve --bind` or daemon config.
# All third-party crates are pure Rust; the runtime image is a slim
# Debian base with only CA certificates.

FROM rust:1.85-bookworm AS builder
WORKDIR /src
ARG SOURCE_DATE_EPOCH=0
ENV SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH} \
    CARGO_TERM_COLOR=never
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY limnium-core limnium-core
COPY limnium-cli limnium-cli
COPY limnium-app/Cargo.toml limnium-app/Cargo.toml
# Build only the CLI/daemon package (the GUI crate is never compiled).
RUN cargo build --release --locked -p limnium-cli --bins

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /vault --shell /usr/sbin/nologin limnium \
    && install -d -o limnium -g limnium -m 0750 /vault /etc/limnium
COPY --from=builder /src/target/release/limnium /usr/local/bin/limnium
COPY --from=builder /src/target/release/limniumd /usr/local/bin/limniumd
COPY packaging/docker/entrypoint.sh /usr/local/bin/limnium-entrypoint
RUN chmod 0755 /usr/local/bin/limnium-entrypoint
USER limnium
ENV LIMNIUM_VAULT=/vault
VOLUME ["/vault"]
EXPOSE 7878
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["limnium", "status", "--json"]
ENTRYPOINT ["/usr/local/bin/limnium-entrypoint"]
CMD ["limniumd", "run"]

# syntax=docker/dockerfile:1

FROM rust:1-bookworm AS builder
WORKDIR /app

# Cache dependency compilation separately from application sources.
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src \
    && echo 'fn main() {}' > src/main.rs \
    && cargo build --release --locked \
    && rm -rf src target/release/email-proxy target/release/email-proxy.d target/release/deps/email_proxy* target/release/.fingerprint/email-proxy-*

COPY src ./src
COPY static ./static
RUN touch src/main.rs && cargo build --release --locked

FROM debian:bookworm-slim AS runtime

RUN groupadd --system --gid 10001 email-proxy \
    && useradd --system --uid 10001 --gid email-proxy --home /data --shell /usr/sbin/nologin email-proxy \
    && install -d -m 0700 -o email-proxy -g email-proxy /data

COPY --from=builder /app/target/release/email-proxy /usr/local/bin/email-proxy

USER email-proxy
WORKDIR /data

# Non-privileged SMTP port inside the container; publish as 25:2525 on the host.
# HTTP binds 0.0.0.0 inside the container so host port publishing (127.0.0.1:18025:18025)
# and sibling reverse-proxy containers can reach it.
#
# These three variables override the same keys in a mounted config.toml, because
# environment variables beat file values. Omitting them from compose.yml does not
# cancel them; set them in compose's environment: if the container needs other
# values.
ENV SMTP_BIND=0.0.0.0:2525 \
    HTTP_BIND=0.0.0.0:18025 \
    DATA_DIR=/data

VOLUME ["/data"]
EXPOSE 2525 18025

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/email-proxy", "--healthcheck"]

ENTRYPOINT ["/usr/local/bin/email-proxy"]

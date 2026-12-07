# ---- build ----
FROM rust:1-bookworm AS build
WORKDIR /src
# Cache dependencies separately from the source.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo "fn main() {}" > src/main.rs \
 && cargo build --release --locked \
 && rm -rf src target/release/deps/open_certify*
COPY src ./src
RUN touch src/main.rs && cargo build --release --locked

# ---- run ----
FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home /data certify \
 && mkdir -p /data && chown certify /data
COPY --from=build /src/target/release/open-certify /usr/local/bin/open-certify
COPY programs.example.json /etc/open-certify/programs.example.json

USER certify
ENV DATA_DIR=/data \
    PORT=8080 \
    RUST_LOG=info
VOLUME /data
EXPOSE 8080
CMD ["open-certify"]

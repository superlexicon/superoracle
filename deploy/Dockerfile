FROM rust:1.82-bookworm AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --bin superoracle

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
RUN useradd -r -s /usr/sbin/nologin superoracle && mkdir -p /var/lib/superoracle /etc/superoracle && chown -R superoracle:superoracle /var/lib/superoracle
COPY --from=builder /build/target/release/superoracle /usr/local/bin/superoracle
USER superoracle
EXPOSE 9088
ENTRYPOINT ["/usr/local/bin/superoracle"]
CMD ["run", "--banking-config", "/etc/superoracle/config.json", "--listen", "0.0.0.0:9088"]

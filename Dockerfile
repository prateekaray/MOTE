# Multi-stage lean build for Mote Testnet-0 (v0.2.0-testnet)
# Uses zero external crates.io dependencies — builds 100% offline.

FROM rust:1.86-slim-bookworm AS builder
WORKDIR /usr/src/mote

COPY Cargo.toml Cargo.lock ./
COPY kernel ./kernel
COPY prover ./prover
COPY consensus ./consensus
COPY network ./network
COPY storage ./storage
COPY rpc ./rpc
COPY cli ./cli
COPY wasm ./wasm
COPY invariants ./invariants

RUN cargo build --locked --release --bin mote

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates && rm -rf /var/lib/apt/lists/*
RUN useradd --system --no-create-home --shell /usr/sbin/nologin -u 10001 mote

COPY --from=builder --chmod=0555 /usr/src/mote/target/release/mote /usr/local/bin/mote
COPY --chmod=0444 testnet/genesis.json /etc/mote/genesis.json
COPY --chmod=0444 invariants /opt/mote/invariants

RUN mkdir -p /data && chown -R mote:mote /data
USER mote
WORKDIR /data

# QUIC / P2P port (UDP 9000) and JSON-RPC / WebSocket port (TCP 8545)
EXPOSE 9000/udp 9000/tcp 8545/tcp

ENTRYPOINT ["mote"]
CMD ["node", "--genesis", "/etc/mote/genesis.json", "--listen", "/ip4/127.0.0.1/tcp/9000", "--rpc-host", "127.0.0.1", "--rpc-port", "8545", "--data-dir", "/data"]

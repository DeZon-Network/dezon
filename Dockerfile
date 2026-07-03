# syntax=docker/dockerfile:1
#
# Multi-stage build for the Dezon workspace.
# Produces a single slim runtime image containing both binaries:
#   - dezon-node   (multi-chain node: P2P + HTTP API + RAG)
#   - dezon-wallet (keygen / staking / bridging / Clony launch CLI)
#
# Uses cargo-chef to cache compiled dependencies so that source-only
# changes only rebuild the workspace crates, not the whole dep graph.
#
# Build:  docker compose build       (or)      docker build -t dezon:dev .
# Run:    docker compose up

############################
# Stage 1: planner (cargo-chef recipe)
############################
FROM rust:1-bookworm AS planner

# Native build prerequisites:
#   - build-essential / clang : C/C++ toolchain for blst and RocksDB
#   - capnproto               : capnp compiler used by dezon-p2p/build.rs
#   - librocksdb-dev          : RocksDB headers + lib
#   - libssl-dev / pkg-config : TLS for reqwest
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        clang \
        capnproto \
        librocksdb-dev \
        libssl-dev \
        pkg-config \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN cargo install cargo-chef --locked --version ^0.1

WORKDIR /app
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

############################
# Stage 2: builder (compile dependencies, then the workspace)
############################
FROM rust:1-bookworm AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        clang \
        capnproto \
        librocksdb-dev \
        libssl-dev \
        pkg-config \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN cargo install cargo-chef --locked --version ^0.1

WORKDIR /app
# 1. Cook the dependency layer first (cached across source edits).
COPY --from=planner /app/recipe.json recipe.json
RUN cargo chef cook --release --recipe-path recipe.json

# 2. Build the actual workspace.
COPY . .
RUN cargo build --release --locked \
    && cp target/release/dezon-node  /tmp/dezon-node \
    && cp target/release/dezon-wallet /tmp/dezon-wallet

############################
# Stage 3: runtime (slim image, only what's needed to run)
############################
FROM debian:bookworm-slim AS runtime

# Runtime native libs:
#   - librocksdb-dev : RocksDB shared lib (dezon-core uses it via the rocksdb crate)
#   - libssl3        : TLS for reqwest
#   - ca-certificates: HTTPS to Qdrant / LLM endpoints
# librocksdb-dev (not just -8.x) is used to guarantee a shared-lib version match
# with the builder stage.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        libssl3 \
        librocksdb-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Binaries
COPY --from=builder /tmp/dezon-node  /usr/local/bin/dezon-node
COPY --from=builder /tmp/dezon-wallet /usr/local/bin/dezon-wallet

# Entrypoint: assembles `dezon-node start` from env vars (node role, ports,
# bootstrap peer), but passes through explicit `dezon-node ...` /
# `dezon-wallet ...` invocations for one-off commands.
COPY docker/entrypoint.sh /usr/local/bin/docker-entrypoint.sh

# Knowledge base (used by `dezon-node index-kb` and as a default --kb-dir).
COPY kb/ /app/kb/

# No CMD: the entrypoint defaults to `dezon-node start` when no command is
# supplied, while `docker compose run node dezon-wallet ...` still works.
ENTRYPOINT ["docker-entrypoint.sh"]

# P2P listen port (default --port) and HTTP API port (default --api-port).
EXPOSE 7000 8000

# Persisted per-node data lives under /data (RocksDB chain state + node key).
VOLUME ["/data"]


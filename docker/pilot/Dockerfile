# The lab never includes a wallet, deployment manifest or reusable SSH key.
ARG VALIDATOR_SOURCE=build
FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    CARGO_PROFILE_DEV_DEBUG=0 cargo build --locked -p dezon-beta \
    && cp target/debug/dezon-beta /usr/local/bin/dezon-beta

FROM scratch AS prebuilt
COPY target/aarch64-unknown-linux-gnu/debug/dezon-beta /usr/local/bin/dezon-beta

FROM ${VALIDATOR_SOURCE} AS binary

FROM debian:bookworm-slim AS runtime
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    openssh-server openssh-client python3 libssl3 ca-certificates util-linux \
    && rm -f /etc/ssh/ssh_host_* \
    && useradd --create-home --shell /bin/sh pilot \
    && mkdir -p /run/sshd /home/pilot/.local/bin /opt/pilot \
    && chown -R pilot:pilot /home/pilot/.local \
    && ln -s /usr/local/bin/dezon-beta /home/pilot/.local/bin/dezon-beta
COPY --from=binary /usr/local/bin/dezon-beta /usr/local/bin/
COPY scripts/beta_cluster.py docker/pilot/entrypoint.sh docker/pilot/validator.sh docker/pilot/probe.py /opt/pilot/
WORKDIR /opt/pilot
ENV PYTHONDONTWRITEBYTECODE=1
ENTRYPOINT ["/bin/sh", "/opt/pilot/entrypoint.sh"]

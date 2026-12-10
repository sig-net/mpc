# mpc-stack OCI image: a single-container local MPC stack for development
# and CI (the fakenet replacement). The foreground process is
# `mpc-stack up`; it spawns the NEAR sandbox, `mpc-node` processes, the
# Solana validator, Redis, and Anvil as child processes. Only the
# `--midnight` preset still needs a Docker daemon (see README).
#
# Build for the host architecture, or with buildx for multi-arch:
#   docker buildx build --platform linux/amd64,linux/arm64 \
#     -f docker/mpc-stack.Dockerfile -t ghcr.io/sig-net/mpc-stack:dev .
#
# The `mpc-node` inside is built with `test-feature,debug-page` — exactly
# `just build test-node` — because the harness drives it with test-only
# flags (for example the Midnight artifact directories). It is a
# development node; never deploy this image as a production node (use
# the root Dockerfile for that).

# Redis and Anvil binaries are copied out of their pinned container
# images and run as child processes. Keep the digests in sync with the
# images `mpc-stack` containers.rs pins for Docker mode.
FROM redis:7.4.12-bookworm@sha256:2e3eb11462c4e3759e6972678dd051d150ff54b1e60714b3c33b701260172a90 AS redis-bin
FROM ghcr.io/foundry-rs/foundry:v1.10.0@sha256:03ca6dc0accb53b6f67278b5a1c70bef984d5a2a2bcb197298c3b6f3b929c798 AS foundry-bin

# Solana test validator (Agave), pinned to the version in
# scripts/setup-deps.sh. The upstream installer detects the host arch.
FROM debian:bookworm-20261123-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS solana-builder
ARG SOLANA_VERSION=4.2.2
RUN apt-get update \
    && apt-get install --assume-yes --no-install-recommends ca-certificates curl bzip2 xz-utils \
    && rm -rf /var/lib/apt/lists/* \
    && curl -sSfL "https://release.anza.xyz/v${SOLANA_VERSION}/install" | sh

# Pinned NEAR sandbox binary. Keep NEAR_SANDBOX_VERSION in sync with
# SANDBOX_VERSION in chain-signatures/primitives/src/lib.rs (the publish
# workflow passes it as a build arg read from that constant).
FROM debian:bookworm-20261123-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS near-sandbox-builder
ARG NEAR_SANDBOX_VERSION=2.13.1
RUN apt-get update \
    && apt-get install --assume-yes --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && case "$(uname -m)" in \
         x86_64) platform=Linux-x86_64 ;; \
         aarch64) platform=Linux-aarch64 ;; \
         *) echo "unsupported arch $(uname -m)" >&2; exit 1 ;; \
       esac \
    && mkdir -p /tmp/sandbox /out \
    && curl -fsSL "https://s3-us-west-1.amazonaws.com/build.nearprotocol.com/nearcore/${platform}/${NEAR_SANDBOX_VERSION}/near-sandbox.tar.gz" \
       | tar -xz -C /tmp/sandbox \
    && find /tmp/sandbox -name near-sandbox -type f -exec cp {} /out/near-sandbox \; \
    && chmod +x /out/near-sandbox

# Midnight devtools: `npm ci` plus the compiled real-stack contracts,
# laid out at the same absolute path the harness derives from
# CARGO_MANIFEST_DIR at runtime (see devtools_package_dir in midnight.rs).
FROM node:22-bookworm-slim AS midnight-builder
RUN apt-get update \
    && apt-get install --assume-yes --no-install-recommends python3 make g++ \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src/chain-signatures/midnight-devtools
COPY chain-signatures/midnight-devtools ./
RUN npm ci \
    && npm run compile:real-stack-caller \
    && npm run compile:real-stack-vault \
    && npm run typecheck:real-stack

FROM rust:1.100.0-bookworm@sha256:75d26c23c24cc6ea1cdabf0714a6bff8fd7bf3248716043fd7ae86dac7f41b94 AS rust-builder
ARG GIT_COMMIT_HASH
ENV GIT_COMMIT_HASH=$GIT_COMMIT_HASH
WORKDIR /src
COPY chain-signatures/ ./chain-signatures
COPY integration-tests/ ./integration-tests
COPY mpc-stack/ ./mpc-stack
COPY signet-primitives/ ./signet-primitives
COPY signet-crypto/ ./signet-crypto
COPY Cargo.toml Cargo.lock build-contract.sh ./
RUN rustup target add wasm32-unknown-unknown \
    && cargo install cargo-near --locked
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked --package mpc-node --features test-feature,debug-page \
    && cargo build --release --locked --package mpc-stack \
    && ./build-contract.sh \
    && mkdir -p /out \
    && cp target/release/mpc-node target/release/mpc-stack /out/ \
    && cp target/wasm32-unknown-unknown/release/mpc_contract.wasm /out/

FROM debian:bookworm-20261123-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS runtime
LABEL org.opencontainers.image.source="https://github.com/sig-net/mpc" \
      org.opencontainers.image.description="Local MPC cluster and chain sandboxes (mpc-stack up/status/down) for development and CI" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"
# procps provides the `kill` binary status/down signaling uses;
# libstdc++6 is for the copied Node.js binary (Midnight TS driver).
RUN apt-get update \
    && apt-get install --assume-yes --no-install-recommends ca-certificates libstdc++6 procps tini \
    && rm -rf /var/lib/apt/lists/*

COPY --from=redis-bin /usr/local/bin/redis-server /usr/local/bin/redis-server
COPY --from=foundry-bin /usr/local/bin/anvil /usr/local/bin/anvil
COPY --from=solana-builder /root/.local/share/solana/install/active_release /opt/solana
COPY --from=near-sandbox-builder /out/near-sandbox /opt/near-sandbox/near-sandbox
COPY --from=midnight-builder /usr/local/bin/node /usr/local/bin/node
COPY --from=midnight-builder /src/chain-signatures/midnight-devtools /src/chain-signatures/midnight-devtools
COPY --from=rust-builder /out/mpc-node /opt/mpc-stack/target/release/mpc-node
COPY --from=rust-builder /out/mpc-stack /usr/local/bin/mpc-stack
COPY --from=rust-builder /out/mpc_contract.wasm /opt/mpc-stack/target/wasm32-unknown-unknown/release/mpc_contract.wasm
# The Solana deploy reads this fixture by a path relative to the working
# directory; WORKDIR below makes it resolve.
COPY integration-tests/fixtures/solana/chain_signatures.so /opt/mpc-stack/integration-tests/fixtures/solana/chain_signatures.so

ENV CARGO_TARGET_DIR=/opt/mpc-stack/target \
    NEAR_SANDBOX_BIN_PATH=/opt/near-sandbox/near-sandbox \
    MPC_STACK_SIDECAR_MODE=process \
    MPC_STACK_IN_CONTAINER=1 \
    DOCKER_HOST=unix:///var/run/docker.sock \
    PATH=/opt/solana/bin:$PATH

WORKDIR /opt/mpc-stack
# State file and detached log live here; mount a volume to keep or share them.
VOLUME ["/opt/mpc-stack/target/mpc-stack"]
# `status` fails until the ready state is written, so this turns healthy
# exactly when `up` finishes spawning and stockpiling.
HEALTHCHECK --interval=10s --timeout=5s --start-period=120s --retries=3 \
    CMD ["mpc-stack", "status"]

ENTRYPOINT ["tini", "--", "mpc-stack"]
CMD ["up", "--preset", "minimal"]

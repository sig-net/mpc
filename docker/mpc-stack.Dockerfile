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
# scripts/setup-deps.sh (the publish workflow passes SOLANA_VERSION read
# from there; the hash below is for the default version and must change
# with it). Agave publishes no linux-aarch64 build, so on arm64 this
# stage installs an empty bin/ and the solana preset is unavailable in
# that image (see the README limitations).
FROM debian:bookworm-20261123-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS solana-builder
ARG SOLANA_VERSION=4.2.2
RUN apt-get update \
    && apt-get install --assume-yes --no-install-recommends ca-certificates curl bzip2 \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /out/solana/bin \
    && case "$(uname -m)" in \
         x86_64) \
           curl -fsSL --retry 4 -o /tmp/solana.tar.bz2 \
             "https://release.anza.xyz/v${SOLANA_VERSION}/solana-release-x86_64-unknown-linux-gnu.tar.bz2" \
           && echo "5fc8684f7430038105fde953d4308ed56addf627f658daa61709f345448247ee  /tmp/solana.tar.bz2" | sha256sum -c \
           && tar -xjf /tmp/solana.tar.bz2 -C /tmp \
           && cp -r /tmp/solana-release/. /out/solana/ ;; \
         aarch64) \
           echo "no linux-aarch64 Agave build for v${SOLANA_VERSION}; solana preset unavailable in this image" \
             > /out/solana/UNAVAILABLE.txt ;; \
         *) echo "unsupported arch $(uname -m)" >&2; exit 1 ;; \
       esac

# Pinned NEAR sandbox binary. Keep NEAR_SANDBOX_VERSION in sync with
# SANDBOX_VERSION in chain-signatures/primitives/src/lib.rs (the publish
# workflow passes it as a build arg read from that constant), and the
# per-arch sha256 hashes below with the version.
FROM debian:bookworm-20261123-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS near-sandbox-builder
ARG NEAR_SANDBOX_VERSION=2.13.1
RUN apt-get update \
    && apt-get install --assume-yes --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && case "$(uname -m)" in \
         x86_64) platform=Linux-x86_64; sha=2a572f744046a41f3be4680555009960283e477a9e4227a0ac31d5512893ca26 ;; \
         aarch64) platform=Linux-aarch64; sha=87aadfe3b907bef04563de7a6f6e7b9e03cb4a0fd18103b83ce3645c49a0ed9b ;; \
         *) echo "unsupported arch $(uname -m)" >&2; exit 1 ;; \
       esac \
    && mkdir -p /tmp/sandbox /out \
    && curl -fsSL "https://s3-us-west-1.amazonaws.com/build.nearprotocol.com/nearcore/${platform}/${NEAR_SANDBOX_VERSION}/near-sandbox.tar.gz" -o /tmp/near-sandbox.tar.gz \
    && echo "${sha}  /tmp/near-sandbox.tar.gz" | sha256sum -c \
    && tar -xzf /tmp/near-sandbox.tar.gz -C /tmp/sandbox \
    && find /tmp/sandbox -name near-sandbox -type f -exec cp {} /out/near-sandbox \; \
    && chmod +x /out/near-sandbox

# Midnight devtools: `npm ci` plus the compiled real-stack contracts,
# laid out at the same absolute path the harness derives from
# CARGO_MANIFEST_DIR at runtime (see devtools_package_dir in midnight.rs).
# Node is pinned to the version .github/workflows/test-chain-midnight*.yml
# use.
FROM node:22.23.5-bookworm-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb AS midnight-builder
RUN apt-get update \
    && apt-get install --assume-yes --no-install-recommends ca-certificates curl python3 make g++ unzip xz-utils \
    && rm -rf /var/lib/apt/lists/*
# Compact compiler (launcher + compactc), pinned and checksum-verified
# exactly as in .github/workflows/test-chain-midnight.yml; keep the
# versions and hashes in sync. COMPACTC_VERSION is passed by the publish
# workflow from scripts/setup-deps.sh.
ARG COMPACT_LAUNCHER_VERSION=0.5.3
ARG COMPACTC_VERSION=0.36.0
RUN curl --proto '=https' --tlsv1.2 -LsSf --retry 4 -o /tmp/compact-installer.sh \
      "https://github.com/midnightntwrk/compact/releases/download/compact-v${COMPACT_LAUNCHER_VERSION}/compact-installer.sh" \
    && echo "5ad9c8f53dd09c39ebd4290dc47d1742d36b01ad65859eed41e7658ac65bdff8  /tmp/compact-installer.sh" | sha256sum -c \
    && sh /tmp/compact-installer.sh \
    && case "$(uname -m)" in \
         x86_64) triple=x86_64-unknown-linux-musl; sha=7017b6121ebb9d53a562984bca616d143ef84fc7ee18b4da6c3a0a6615cb5e97 ;; \
         aarch64) triple=aarch64-unknown-linux-musl; sha=87740ca24c7f99fc2200fd398c57ddfaa55eb60f6bdcf971869b0b543a7722ad ;; \
         *) echo "unsupported arch $(uname -m)" >&2; exit 1 ;; \
       esac \
    && compactc_dir="$HOME/.compact/versions/${COMPACTC_VERSION}/${triple}" \
    && mkdir -p "$compactc_dir" "$HOME/.compact/bin" \
    && curl -fsSL --retry 4 -o /tmp/compactc.zip \
         "https://github.com/LFDT-Minokawa/compact/releases/download/compactc-v${COMPACTC_VERSION}/compactc_v${COMPACTC_VERSION}_${triple}.zip" \
    && echo "${sha}  /tmp/compactc.zip" | sha256sum -c \
    && unzip -qo /tmp/compactc.zip -d "$compactc_dir" \
    && ln -sfn "$compactc_dir"/* "$HOME/.compact/bin/"
ENV PATH=/root/.compact/bin:/root/.local/bin:$PATH
WORKDIR /src/chain-signatures/midnight-devtools
COPY chain-signatures/midnight-devtools ./
RUN npm ci \
    && npm run compile:real-stack-caller \
    && npm run compile:real-stack-vault \
    && npm run compile:real-stack-tron-vault \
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
COPY Cargo.toml Cargo.lock ./
RUN rustup target add wasm32-unknown-unknown
# The contract build is build-contract.sh's cargo-near invocation
# (`non-reproducible-wasm --no-abi` with these RUSTFLAGS) spelled out:
# cargo-near itself needs native libraries (libudev) and minutes to
# install, for the same plain cargo build underneath.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked --package mpc-node --features test-feature,debug-page \
    && cargo build --release --locked --package mpc-stack \
    && RUSTFLAGS="--cfg near -C link-arg=--allow-undefined" \
       cargo build --release --locked \
         --manifest-path chain-signatures/contract/Cargo.toml \
         --target wasm32-unknown-unknown \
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
COPY --from=solana-builder /out/solana /opt/solana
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

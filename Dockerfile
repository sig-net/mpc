# Only redis-server is copied into the runtime stage, so the Redis image must be
# built on the same Debian release.
FROM redis:7.4.12-bookworm@sha256:2e3eb11462c4e3759e6972678dd051d150ff54b1e60714b3c33b701260172a90 AS redis-bin

# What the Midnight publisher proves with: the responder's packaged keys and IR, the
# KZG parameters its circuits and the DUST spend need, and the DUST spend's keys. The
# node fetches a missing file at runtime, so baking them in keeps proving offline.
FROM debian:bookworm-20261123-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS midnight-artifacts
RUN apt-get update && apt-get install --assume-yes --no-install-recommends ca-certificates curl
WORKDIR /tmp/midnight
RUN curl -fsSL --retry 4 -o responder.tgz \
      https://registry.npmjs.org/@sig-net/midnight-responder/-/midnight-responder-0.26.0-rc.7.tgz \
    && echo "5ad53684e1a77978e2ca71a4776f3d3ad6281a6c9a19dc2bd16e8940bf9b3cb7  responder.tgz" | sha256sum -c \
    && tar -xzf responder.tgz \
    && mkdir -p /out/signet-responder/keys /out/signet-responder/zkir /out/zk-params/dust/10 \
    && for circuit in respond respondBidirectional; do \
         cp "package/dist/managed/keys/$circuit.prover" "package/dist/managed/keys/$circuit.verifier" /out/signet-responder/keys/ \
         && cp "package/dist/managed/zkir/$circuit.bzkir" /out/signet-responder/zkir/; \
       done \
    && for file in bls_midnight_2p10 bls_midnight_2p11 bls_midnight_2p13 dust/10/spend.prover dust/10/spend.verifier dust/10/spend.bzkir; do \
         curl -fsSL --retry 4 -o "/out/zk-params/$file" "https://srs.midnight.network/$file"; \
       done \
    && cd /out/zk-params \
    && printf '%s\n' \
      "46b2290933cbed4c378889e4ba971f1a92888331ffb09466acd4ff61a1e2cb42  bls_midnight_2p10" \
      "9901589d7956ff58be0d85569b2f455b77b58c3758026ffb5bbe4807000b96d1  bls_midnight_2p11" \
      "d3324910969c4cc54143b8045b649e5c3a4bd5fb7b8f85fe1b770f640ce1c803  bls_midnight_2p13" \
      "3dff9f54add761350ad02621a425d67fe3d656c8145fef8ef147870489ffdc81  dust/10/spend.prover" \
      "d15a1295780549f534287a39c938005e1faa3232be21861573bd0cdb148949cb  dust/10/spend.verifier" \
      "d211cacb22391b9db60f945787d98c16d344cbb4790246132117084c080399c1  dust/10/spend.bzkir" \
      | sha256sum -c

FROM rust:1.100.0-bookworm@sha256:75d26c23c24cc6ea1cdabf0714a6bff8fd7bf3248716043fd7ae86dac7f41b94 AS node-builder
RUN rustc --version --verbose
WORKDIR /usr/src/app
ARG GIT_COMMIT_HASH
ENV GIT_COMMIT_HASH=$GIT_COMMIT_HASH
ARG BUILD_TIMESTAMP
ENV BUILD_TIMESTAMP=$BUILD_TIMESTAMP
# Automatic platform arg: BuildKit (the default builder since Docker 23)
# populates TARGETARCH for every build, so even a plain `docker build` on
# an amd64 host produces the v3 binary below. Only the legacy builder
# (DOCKER_BUILDKIT=0) leaves it empty and falls back to the generic baseline.
ARG TARGETARCH
COPY chain-signatures/ ./chain-signatures
COPY integration-tests/ ./integration-tests
COPY signet-primitives/ ./signet-primitives
COPY signet-crypto/ ./signet-crypto
COPY Cargo.toml .
COPY Cargo.lock .
# `--profile prod` is the deployment profile (fat LTO, codegen-units=1,
# stripped; see the root Cargo.toml). The `target-cpu` is set
# here rather than in .cargo/config.toml so only the deployed image gets it.
#
# x86-64-v3 (AVX2, BMI1/2, FMA — every x86 server CPU since Haswell/Zen)
# rather than `native`: the builder (a GitHub Actions runner) is not the
# runtime (a GCP node), so `native` could emit instructions the node lacks
# and SIGILL (see doc/release-profiles.md). arm64 keeps the generic
# baseline, which already includes NEON.
#
# The node is built with profile-guided optimisation: first build the PGO
# trainer example instrumented and run it (it exercises the node's hot
# paths offline — see chain-signatures/node/examples/pgo_trainer.rs), merge
# the counters with llvm-profdata, then rebuild `mpc-node` with
# `-C profile-use`. This roughly doubles builder time versus a plain
# `--profile prod` build; that is the accepted cost of the shipped binary.
RUN rustup component add llvm-tools
RUN mkdir -p /usr/src/app/pgo-data \
    && case "${TARGETARCH:-}" in \
         amd64) export RUSTFLAGS="-C target-cpu=x86-64-v3" ;; \
       esac \
    && export RUSTFLAGS="$RUSTFLAGS -C profile-generate=/usr/src/app/pgo-data" \
    && cargo build --profile prod --locked --package mpc-node --example pgo_trainer \
    && /usr/src/app/target/prod/examples/pgo_trainer \
    && "$(rustc --print sysroot)"/lib/rustlib/*/bin/llvm-profdata merge \
         -o /usr/src/app/merged.profdata /usr/src/app/pgo-data/*.profraw \
    && export RUSTFLAGS="-C profile-use=/usr/src/app/merged.profdata" \
    && case "${TARGETARCH:-}" in \
         amd64) export RUSTFLAGS="-C target-cpu=x86-64-v3 $RUSTFLAGS" ;; \
       esac \
    && cargo build --profile prod --locked --package mpc-node

FROM debian:bookworm-20261123-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS runtime
RUN apt-get update && apt-get install --assume-yes libssl-dev ca-certificates curl

RUN update-ca-certificates

COPY --from=redis-bin /usr/local/bin/redis-server /usr/local/bin/redis-server
COPY --from=node-builder /usr/src/app/target/prod/mpc-node /usr/local/bin/mpc-node
COPY chain-signatures/node/redis.conf /etc/redis/redis.conf
# The paths PublisherConfig defaults to.
COPY --from=midnight-artifacts /out/signet-responder /usr/local/share/midnight/signet-responder
COPY --from=midnight-artifacts /out/zk-params /usr/local/share/midnight/zk-params

# Create a script to start both Redis and the Rust app
RUN echo "#!/bin/bash\nredis-server /etc/redis/redis.conf &\nexec env RUST_LOG=${RUST_LOG:-mpc=debug} mpc-node start" > /start.sh \
    && chmod +x /start.sh

WORKDIR /usr/local/bin

# Mitigates memory growth until #1760: glibc's default arenas kept ~2 GB of
# freed memory and got nodes OOM-killed; 4 arenas cut memory ~3x.
ENV MALLOC_ARENA_MAX=4

# Start Redis and the Rust application
ENTRYPOINT [ "/start.sh" ]

# syntax=docker/dockerfile:1.7
#
# One Dockerfile for all Limen server images. Pick one with --target:
#   . deploy/compose/.env    # RUST_IMAGE and DISTROLESS_IMAGE, which the Dockerfile has no default for
#   docker build -f deploy/docker/Dockerfile --target control-plane -t limen-control-plane \
#     --build-arg RUST_IMAGE --build-arg DISTROLESS_IMAGE .
#
# The builder stage is shared, so building all three compiles once.

# The base images come from deploy/compose/.env (RUST_IMAGE, DISTROLESS_IMAGE) and have no
# default here: Compose passes them, and so do CI and the release (--build-arg), so there is
# one place to change them. rust-toolchain.toml pins the same Rust version (scripts/check-versions.sh
# checks it).
ARG RUST_IMAGE
ARG DISTROLESS_IMAGE

FROM ${RUST_IMAGE} AS builder
RUN apt-get update \
 && apt-get install -y --no-install-recommends protobuf-compiler cmake \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
# The target cache is shared by every build on this Docker host. Cargo decides
# what is stale from file timestamps, so builds of different checkouts (git
# worktrees, branches) sharing one cache can leave it believing old sources
# are current, and silently produce a binary of the wrong code. A stack that
# builds next to others sets LIMEN_BUILD_CACHE to its own name (the demo
# stacks do).
ARG LIMEN_BUILD_CACHE=limen-target
# rust-toolchain.toml pins the same version as the base image.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target,id=${LIMEN_BUILD_CACHE} \
    cargo build --release --locked \
      --bin limen-control-plane --bin limen-spool-adopt --bin limen-proxy --bin limen-worker --bin limen --bin fake-datadog --bin fake-ci-issuer --bin fake-clouds \
 && mkdir -p /out /state/ca /state/ca-public /state/audit /state/spool /state/recordings /state/proxy /state/worker /state/db-secrets /state/db-tls \
 && cp target/release/limen-control-plane target/release/limen-spool-adopt target/release/limen-proxy target/release/limen-worker target/release/limen target/release/fake-datadog target/release/fake-ci-issuer target/release/fake-clouds /out/

# Distroless: no shell, no package manager, runs as uid 65532.
FROM ${DISTROLESS_IMAGE} AS runtime-base
# State directories owned by the runtime user, so named volumes mounted
# here inherit that ownership.
COPY --from=builder --chown=nonroot:nonroot /state /var/lib/limen
WORKDIR /var/lib/limen
USER nonroot:nonroot

FROM runtime-base AS control-plane
COPY --from=builder /out/limen-control-plane /usr/local/bin/limen-control-plane
COPY --from=builder /out/limen-spool-adopt /usr/local/bin/limen-spool-adopt
EXPOSE 3080 3081
ENTRYPOINT ["/usr/local/bin/limen-control-plane"]

FROM runtime-base AS proxy
COPY --from=builder /out/limen-proxy /usr/local/bin/limen-proxy
EXPOSE 3443 3444
ENTRYPOINT ["/usr/local/bin/limen-proxy"]

FROM runtime-base AS worker
COPY --from=builder /out/limen-worker /usr/local/bin/limen-worker
EXPOSE 3090
ENTRYPOINT ["/usr/local/bin/limen-worker"]

# The CLI, for running in CI or in the compose network.
FROM runtime-base AS cli
COPY --from=builder /out/limen /usr/local/bin/limen
ENTRYPOINT ["/usr/local/bin/limen"]

# Development only: a stand-in for a CI platform's OIDC issuer (ADR-0019). It
# mints any token on request.
FROM runtime-base AS fake-ci-issuer
COPY --from=builder /out/fake-ci-issuer /usr/local/bin/fake-ci-issuer
EXPOSE 8130
ENTRYPOINT ["/usr/local/bin/fake-ci-issuer"]

# Development only: a fake Datadog Logs intake for the local stack.
FROM runtime-base AS fake-datadog
COPY --from=builder /out/fake-datadog /usr/local/bin/fake-datadog
EXPOSE 8126
ENTRYPOINT ["/usr/local/bin/fake-datadog"]

# Development only: a Google Cloud and Azure stand-in for discovery (ADR-0057).
# It gives a token to anyone who asks.
FROM runtime-base AS fake-clouds
COPY --from=builder /out/fake-clouds /usr/local/bin/fake-clouds
EXPOSE 8140
ENTRYPOINT ["/usr/local/bin/fake-clouds"]

# syntax=docker/dockerfile:1

FROM rust:1-alpine AS builder
RUN apk add --no-cache gcc musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --locked -p diffguard-cli

FROM scratch AS prebuilt
ARG TARGETARCH
COPY dist/linux-${TARGETARCH}/diffguard /diffguard
ENV HOME=/home/diffguard
USER 65532:65532
ENTRYPOINT ["/diffguard"]

FROM scratch AS runtime
COPY --from=builder /src/target/release/diffguard /diffguard
ENV HOME=/home/diffguard
USER 65532:65532
ENTRYPOINT ["/diffguard"]

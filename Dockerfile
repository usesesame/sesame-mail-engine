FROM --platform=$BUILDPLATFORM docker.io/lukemathwalker/cargo-chef:latest-rust-slim-trixie@sha256:3f738fc5769f300a57a09a4541475e0c65e1f0cdae1918ddc03e12723382fc66 AS chef
WORKDIR /build

FROM --platform=$BUILDPLATFORM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path /recipe.json

FROM --platform=$BUILDPLATFORM chef AS builder
ARG TARGETPLATFORM
RUN case "${TARGETPLATFORM}" in \
    "linux/arm64") echo "aarch64-unknown-linux-gnu" > /target.txt && echo "-C linker=aarch64-linux-gnu-gcc" > /flags.txt ;; \
    "linux/amd64") echo "x86_64-unknown-linux-gnu" > /target.txt && echo "-C linker=x86_64-linux-gnu-gcc" > /flags.txt ;; \
    *) exit 1 ;; \
    esac
RUN export DEBIAN_FRONTEND=noninteractive && \
    apt-get update && \
    apt-get install -yq --no-install-recommends build-essential libclang-19-dev \
    g++-aarch64-linux-gnu binutils-aarch64-linux-gnu \
    g++-x86-64-linux-gnu binutils-x86-64-linux-gnu
RUN rustup target add "$(cat /target.txt)"
COPY --from=planner /recipe.json /recipe.json
RUN RUSTFLAGS="$(cat /flags.txt)" cargo chef cook --target "$(cat /target.txt)" --release --no-default-features --features "sqlite postgres rocks s3 keep" --recipe-path /recipe.json
COPY . .
RUN RUSTFLAGS="$(cat /flags.txt)" cargo build --target "$(cat /target.txt)" --release -p stalwart --no-default-features --features "sqlite postgres rocks s3 keep" && \
    install -D "target/$(cat /target.txt)/release/stalwart" /output/stalwart && \
    rm -rf target

FROM docker.io/debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN export DEBIAN_FRONTEND=noninteractive && \
    apt-get update && \
    apt-get install -yq --no-install-recommends ca-certificates curl libcap2-bin && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd -r -g 2000 stalwart && \
    useradd -r -u 2000 -g 2000 -s /usr/sbin/nologin -M stalwart && \
    mkdir -p /etc/stalwart /var/lib/stalwart /var/log/sesame-mail && \
    chown stalwart:stalwart /etc/stalwart /var/lib/stalwart /var/log/sesame-mail
COPY --from=builder --chmod=0755 /output/stalwart /usr/local/bin/stalwart
COPY resources/spam-filter/ /usr/share/sesame-mail/spam-filter/
RUN echo "206c77a5092ea887d27dee286d9c32029ef128594fe84e342e9b197644b03032  /usr/share/sesame-mail/spam-filter/spam-filter-rules.json.gz" | sha256sum -c -
RUN setcap 'cap_net_bind_service=+ep' /usr/local/bin/stalwart
USER stalwart
WORKDIR /var/lib/stalwart
VOLUME ["/etc/stalwart", "/var/lib/stalwart", "/var/log/sesame-mail"]
EXPOSE	443 25 110 587 465 143 993 995 4190 8080
ENV STALWART_HEALTHCHECK_URL=https://127.0.0.1:443/healthz/ready
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD case "$STALWART_RECOVERY_MODE" in \
        1|[Tt][Rr][Uu][Ee]) \
            port=$(printf '%s' "$STALWART_RECOVERY_MODE_PORT" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//;s/^+\([0-9]\)/\1/'); \
            case "$port" in *[!0-9]*) exit 1 ;; esac; \
            curl -fsS "http://127.0.0.1:${port:-8080}/healthz/live" ;; \
        *) curl -fsSk "$STALWART_HEALTHCHECK_URL" ;; \
        esac || exit 1
ENTRYPOINT ["/usr/local/bin/stalwart"]
CMD ["--config", "/etc/stalwart/config.json"]

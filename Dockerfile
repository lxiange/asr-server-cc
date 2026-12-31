FROM debian:bookworm-slim AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    bash \
    binutils \
    ca-certificates \
    curl \
    make \
    && rm -rf /var/lib/apt/lists/*

RUN curl -fsSL https://ftlc.sh | bash
ENV PATH="/root/.ftlc/bin:${PATH}"

WORKDIR /app
COPY Makefile LICENSE NOTICE ./
COPY src ./src
COPY tests ./tests
COPY third_party ./third_party

RUN make all test && mkdir -p /data

FROM scratch

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /data /data
COPY --from=builder /app/build/vk-server /vk-server

ENV HOST=0.0.0.0 \
    PORT=8000 \
    DEFAULT_MODEL=wetype \
    DATA_DIR=/data \
    VOICEKEY_FAST=1

EXPOSE 8000
VOLUME ["/data"]

ENTRYPOINT ["/vk-server"]

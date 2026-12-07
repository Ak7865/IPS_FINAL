FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    bash \
    curl \
    sqlite3 \
    ca-certificates \
    procps \
    net-tools \
    iproute2 \
    tzdata \
    tar \
    gzip \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Give the self-contained package to the container appliance
COPY krap3-package.tar.gz /opt/krap3-package.tar.gz

# Extract krap3 binary to /usr/local/bin for global CLI access (krap3 status, krap3 stop, etc.)
RUN tar -xzf /opt/krap3-package.tar.gz -C /tmp ./krap3 \
    && mv /tmp/krap3 /usr/local/bin/krap3 \
    && chmod +x /usr/local/bin/krap3

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

ENV PATH="/app/blockchain/bin:/app:${PATH}"
ENV KRAP3_HOME="/app"

# Ports: UI:3000, API:8080, Orderer:7050, Peer:7051, CC:7052, Ops:9444
EXPOSE 3000 8080 7050 7051 7052 9444

ENTRYPOINT ["/entrypoint.sh"]

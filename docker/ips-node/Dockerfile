FROM golang:1.26.4 AS ips-fabric-chaincode-build

WORKDIR /src
COPY docker/ips-node/fabric/chaincode/go.mod docker/ips-node/fabric/chaincode/go.sum ./
RUN go mod download
COPY docker/ips-node/fabric/chaincode/*.go ./
ARG TARGETARCH=amd64
RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} go build -trimpath -buildvcs=false \
    -o /ips-fabric-chaincode-server .

FROM golang:1.27.2 AS krap3-source-build
WORKDIR /src/krap3
COPY teammate/krap3-docker/krap3/go.mod teammate/krap3-docker/krap3/go.sum ./
RUN go mod download
COPY teammate/krap3-docker/krap3/*.go ./
ARG TARGETARCH=amd64
RUN --mount=type=cache,target=/root/.cache/go-build go test -v -timeout 90s ./...
RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=1 GOOS=linux GOARCH=${TARGETARCH} go build -trimpath -buildvcs=false \
    -o /krap3-integrated .

FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    bash \
    ca-certificates \
    curl \
    iproute2 \
    iptables \
    procps \
    passwd \
    gpg-agent \
    software-properties-common \
    python3-minimal \
    tar \
    gzip \
    libgomp1 \
    sqlite3 \
    tzdata \
    && add-apt-repository -y ppa:oisf/suricata-stable \
    && apt-get update \
    && apt-get install -y --no-install-recommends suricata=1:8.0.8-0ubuntu2 \
    && apt-get purge -y --auto-remove software-properties-common gpg-agent \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Reuse the checked-in KRAP3 Linux binary and its existing Fabric assets.
COPY teammate/krap3-docker/krap3/krap3 /app/krap3
COPY --from=krap3-source-build /krap3-integrated /app/krap3-integrated
COPY teammate/krap3-docker/krap3/blockchain/bin/ /app/blockchain/bin/
COPY teammate/krap3-docker/krap3/blockchain/scripts/ /app/blockchain/scripts/
COPY teammate/krap3-docker/krap3/blockchain/data/core.yaml /usr/local/share/ips-node/fabric/core.yaml
COPY teammate/krap3-docker/krap3/web/ /app/web/
COPY k-ra3p-unified-ui/index.html /usr/local/share/ips-unified-ui/index.html
COPY --from=ips-fabric-chaincode-build /ips-fabric-chaincode-server /usr/local/bin/ips-fabric-chaincode-server
COPY docker/ips-node/entrypoint.sh /usr/local/bin/ips-node-entrypoint
COPY docker/ips-node/unified_ui_proxy.py /usr/local/bin/ips-unified-ui-proxy.py
COPY docker/ips-node/auth_gateway.py /usr/local/bin/ips-auth-gateway.py
COPY docker/ips-node/fabric/bootstrap.py /usr/local/bin/ips-fabric-bootstrap.py
COPY docker/ips-node/fabric/fabric_client.py /usr/local/bin/fabric_client.py
COPY docker/ips-node/fabric/ccaas_builder/ /opt/hyperledger/ccaas_builder/
COPY docker/ips-node/suricata/eve_collector.py /usr/local/bin/ips-suricata-collector.py
COPY docker/ips-node/suricata/flow_gate.py /usr/local/bin/flow_gate.py
COPY docker/ips-node/suricata/configure_rules.py /usr/local/bin/configure_suricata_rules.py
COPY docker/ips-node/suricata/rule_lifecycle.py /usr/local/bin/rule_lifecycle.py
COPY docker/ips-node/suricata/ai_rule_deployer.py /usr/local/bin/ai_rule_deployer.py
COPY docker/ips-node/suricata/rule_sync.py /usr/local/bin/rule_sync.py
COPY docker/ips-node/suricata/phase3-probe.rules /usr/local/share/ips-node/suricata/phase3-probe.rules
RUN if ! getent group suricata >/dev/null; then groupadd --system suricata; fi \
    && if ! getent passwd suricata >/dev/null; then useradd --system --gid suricata --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin suricata; fi \
    && chmod +x /app/krap3 /app/krap3-integrated /app/blockchain/bin/* /app/blockchain/scripts/*.sh /usr/local/bin/ips-node-entrypoint \
       /usr/local/bin/ips-auth-gateway.py \
       /usr/local/bin/ips-fabric-bootstrap.py /usr/local/bin/ips-fabric-chaincode-server \
       /opt/hyperledger/ccaas_builder/bin/* \
    && sed -i 's/\r$//' /app/blockchain/scripts/*.sh \
    && mkdir -p /app/database /app/blockchain/data /etc/ips-node \
       /var/lib/ips-node/suricata/config /var/lib/ips-node/suricata/rules \
       /var/log/suricata /run/suricata

ENV PATH="/app/blockchain/bin:/app:${PATH}" \
    KRAP3_HOME="/app"

EXPOSE 3000 3001 8080 7050 7051 7052 8091 8095 9444

ENTRYPOINT ["/usr/local/bin/ips-node-entrypoint"]

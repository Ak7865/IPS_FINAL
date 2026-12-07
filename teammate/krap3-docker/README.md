# KRAP3 Dockerized Multi-Node Blockchain Network

This folder contains a fully containerized, distributed deployment of the **KRAP3 Blockchain Appliance** and the **Network Discovery Registry Server** connected via a shared Docker bridge network (`krap-net`).

Each KRAP3 node runs as a self-contained appliance deployed from an autonomous distribution package (`krap3-package.tar.gz`). All databases, crypto identities, and blockchain ledgers are stored **strictly inside each container's internal filesystem** without host directory mounts.

---

## Architecture & Packaging

```
                               ┌────────────────────────────────┐
                               │      discovery Container       │
                               │    Port 8090 (Discovery Hub)   │
                               └───────────────▲────────────────┘
                                               │
                    Docker Bridge Network: krap-net (Container DNS)
                             │                                  │
            ┌────────────────┴───────────────┐  ┌───────────────┴────────────────┐
            │     krap3-org1 Container       │  │      krap3-org2 Container      │
            │  ----------------------------  │  │  ----------------------------  │
            │  • Package:    /opt/krap3-     │  │  • Package:    /opt/krap3-     │
            │                package.tar.gz  │  │                package.tar.gz  │
            │  • Expanded:   /app/           │  │  • Expanded:   /app/           │
            │  • Internal DB:/app/database/  │  │  • Internal DB:/app/database/  │
            │  • Ledgers:    /app/blockchain/│  │  • Ledgers:    /app/blockchain/│
            │  • Web Portal: Port 3001:3000  │  │  • Web Portal: Port 3002:3000  │
            │  • REST API:   Port 8081:8080  │  │  • REST API:   Port 8082:8080  │
            │  • Fabric Peer:Port 7051:7051  │  │  • Fabric Peer:Port 8051:7051  │
            │  • Orderer:    Port 7050:7050  │  │  • Orderer:    Port 8050:7050  │
            └────────────────────────────────┘  └────────────────────────────────┘
```

---

## Appliance Package Distribution

The distribution package `krap3-package.tar.gz` bundles:
- `krap3`: Core appliance executable & daemon
- `web/`: Vanilla HTML5/JS monitoring dashboard
- `blockchain/bin/`: Hyperledger Fabric binaries (`peer`, `orderer`, `cryptogen`, `configtxgen`, `configtxlator`, `osnadmin`)
- `blockchain/data/`: `core.yaml` and `orderer.yaml` configuration templates
- `blockchain/scripts/`: `start.sh` and `stop.sh` lifecycle automation

On container boot:
1. `entrypoint.sh` / `krap3 start` checks if `/app` is expanded.
2. If missing, it automatically extracts `/opt/krap3-package.tar.gz` into `/app`.
3. Organization data and SQLite database (`krap3.db`) are created internally inside `/app/database/`.
4. Blockchain nodes (Orderer, Peer) start and write ledgers to internal storage `/app/blockchain/data/`.
5. Global CLI command `krap3` is accessible inside the container (`krap3 status`, `krap3 stop`, `krap3 reset`).

---

## Quick Start

### 1. Build Package & Start Network
```bash
./start.sh
```
This compiles `krap3`, packs `krap3-package.tar.gz`, builds the Docker images, and boots all 3 containers in detached mode.

### 2. Access the Web Dashboards
- **Discovery Registry Hub**: [http://localhost:8090](http://localhost:8090)
  - Real-time heartbeat tracking of all nodes and channel topology.
- **Org1 Portal (Admin)**: [http://localhost:3001](http://localhost:3001) (API: `8081`)
- **Org2 Portal (Consortium Candidate)**: [http://localhost:3002](http://localhost:3002) (API: `8082`)

### 3. Check Network & Node Status
```bash
# Docker container status:
./status.sh

# Detailed internal appliance status:
./status.sh --detail

# Or run krap3 CLI directly inside a container:
docker compose exec krap3-org1 krap3 status
docker compose exec krap3-org2 krap3 status
```

### 4. Stop Network
```bash
./stop.sh
```

---

## Real-Life Channel Consensus & Joining Test

1. **Create Channel (Org1)**:
   - On `http://localhost:3001`, enter `defense-channel` and click **Create & Publish**.
   - Org1 creates the channel and registers as channel admin in Discovery.
2. **Request to Join (Org2)**:
   - On `http://localhost:3002`, click **Refresh Discovery**.
   - Click **Request Join (Consensus)** on `defense-channel`.
3. **Consensus Approval (Org1)**:
   - Org1 sees the incoming join request under **Pending Channel Join Requests**.
   - Org1 clicks **[Approve]**.
4. **Channel Membership & Event Sync**:
   - Org2 detects the consensus approval, joins the channel, and begins synchronizing security events and Suricata rules in real-time.

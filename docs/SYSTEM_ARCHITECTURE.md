# System Architecture — Decentralized Adaptive IPS (`IPS-Final`)

## Overview

`IPS-Final` integrates Docker-based logical IPS nodes (`node-a`, `node-b`, `node-c`, expandable via `config/nodes.json`), **Suricata 8.0.8** (signature detection and live rule lifecycle), **CICFlowMeter** (`cicflowmeter-python` flow feature extraction), an **ensemble ML scorer** (Random Forest + XGBoost, experimental), **Hyperledger Fabric** (`ipsnodechannel` / `ipsledger` via the teammate KRAP3 Go appliance), **cross-node signed rule synchronization**, and the **unified KRAP3 + IPS Sensor web UI**.

> **Deployment Note:** All Docker containers in the `ips-final` Compose project are **logical IPS nodes** running on a shared host Docker bridge network (`ips-node-bridge`), not physically separate hardware machines. Each node has its own container identity, KRAP3 Fabric Peer and Orderer, SQLite state, Suricata sensor, collector/scorer API, and host port mappings.

---

## High-Level Component Diagram

```text
  Attack Simulator EXE / Teammate Bot (Host, loopbacked to victim host port)
          │
          │ HTTP / TCP lab traffic
          ▼  (e.g., 127.0.0.1:18091 -> node-a:8095 Lab Victim HTTP server)
  ┌─────────────────────────────────────────────────────────────────────────┐
  │ Logical IPS Node Container (e.g., ips-final-node-a-1)                   │
  │                                                                         │
  │  Suricata 8.0.8 (--af-packet=eth0) ──► /var/log/suricata/eve.json       │
  │        │                                        │                       │
  │        │ Unix socket reload                     ▼                       │
  │        │                             eve_collector.py (:8091)           │
  │        │                              ├─► SQLite (/var/lib/ips-node/..) │
  │        │                              ├─► Fabric CCAAS Client ──► Peer/Orderer (ipsnodechannel)
  │        │                              └─► Signed Peer Outbox (:8091 /peer/v1/rule-updates)
  │        │                                        ▲                       │
  │  CICFlowMeter Sidecar (network_mode: service:<node>)                    │
  │        └──► POST /api/v1/captured-flows ────────┘                       │
  │                                  │                                      │
  │                                  ▼                                      │
  │                       Per-Node ML Scorer (RF + XGBoost)                 │
  │                                                                         │
  │  Unified UI Proxy (:3001) + Auth Gateway (:8080) + KRAP3 API (:8081)    │
  └─────────────────────────────────────────────────────────────────────────┘
          ▲
          │ Shared Discovery Service (ips-final-discovery-1 :8090)
          │ Shared Bridge Network (ips-node-bridge)
          ▼
  ┌─────────────────────────────────────────────────────────────────────────┐
  │ Peer Logical IPS Nodes (ips-final-node-b-1, ips-final-node-c-1, ...)   │
  └─────────────────────────────────────────────────────────────────────────┘
```

---

## Logical Node Services & Host Port Mapping

Configured in `config/nodes.json` (`compose_project: ips-final`):

| Service | Container | Unified UI (`3001`) | Auth Gateway (`8080`) | Collector / ML (`8091`) | Lab Victim (`8095`) | Organization ID |
| --- | --- | --- | --- | --- | --- | --- |
| `discovery` | `ips-final-discovery-1` | — | — | — | — | Discovery service (`:8090` internal) |
| `node-a` | `ips-final-node-a-1` | `127.0.0.1:13001` | `127.0.0.1:18081` | `127.0.0.1:18083` | `127.0.0.1:18091` | `NodeA` |
| `node-b` | `ips-final-node-b-1` | `127.0.0.1:13002` | `127.0.0.1:18082` | `127.0.0.1:18084` | `127.0.0.1:18092` | `NodeB` |
| `node-c` | `ips-final-node-c-1` | `127.0.0.1:13003` | `127.0.0.1:18085` | `127.0.0.1:18086` | `127.0.0.1:18093` | `NodeC` |

Each `node-*` also runs an attached `<node>-flowmeter` container (`ips-final-cicflowmeter:latest`) sharing the node's network namespace (`network_mode: service:<node>`) so it captures traffic directly on `eth0`.

Additional nodes (`node-d`, etc.) are defined in `config/nodes.json` (`additional_nodes`) and enabled via `.\scripts\ips-nodes.ps1 configure -Count <N>`.

---

## Dynamic Node Roles

No node is hardcoded as attacker or victim. Each node exposes runtime role state (`GET` / `POST /collector/api/v1/role`) stored in SQLite (`node_runtime_state`):
- `ips` — standard detection + Fabric node (default from `IPS_NODE_ROLE`)
- `victim` — acts as the lab target receiving test traffic on port `8095` while monitored by its Suricata and CICFlowMeter stack
- `observer` — passive monitoring node receiving mesh ledger / rule sync updates
- `attacker` — logical designation when coordinating lab tests

The local HTTP Lab Victim handler listens inside every node on port `8095` (mapped to `18091`/`18092`/`18093` on loopback `127.0.0.1`) so any node can safely act as a victim target for `IPS_Attack_Simulator.exe` or teammate bots without touching external hosts.

---

## Preserved Assets vs. Integrated Extensions

- **Preserved Teammate KRAP3 & Discovery:** `teammate/krap3-docker/` retains original Go code, Fabric binaries/scripts, certificates/DB setup, and `krap3/web/index.html`, extended cleanly via integrated Go auth routes (`/api/auth/*`, `/_internal/session`) compiled into `/app/krap3-integrated`.
- **Preserved Teammate Bots:** `teammate/bot/` contains unmodified bot sources, invoked through bounded lab wrapper `scripts/run-teammate-bot.py`.
- **Preserved ML Models:** `ml/models/binary/` and `ml/models/multiclass/` store immutable Random Forest and XGBoost artifacts (`FEATURE_COMPATIBILITY = "NOT_VERIFIED"`).
- **Preserved Original Attack Simulator EXE:** `attack_simulator/dist/IPS_Attack_Simulator.exe` is untouched; a separately built Docker-lab build lives in `attack_simulator/docker-lab-build/artifact/IPS_Attack_Simulator.exe`.
- **Preserved Auth & Channel Consensus:** Single KRAP3 email authentication system (`auth_gateway.py` + KRAP3 SQLite + multi-org channel approval quorum) fronted by `unified_ui_proxy.py` (`k-ra3p-unified-ui/index.html`) with Origin + CSRF protection.

---

## Hyperledger Fabric Architecture

Each node runs a local KRAP3 Fabric Peer and Orderer paired with a custom Go CCAAS (`ipsledger`) installed on channel `ipsnodechannel` during entrypoint startup (`docker/ips-node/fabric/bootstrap.py`).
- High-frequency flows and local caches stay in SQLite (`/app/database/suricata_alerts.sqlite3`).
- Security detection records, rule proposals/applications, rollbacks, and imported peer rule acknowledgements are submitted to `ipsledger`, returning genuine Fabric transaction IDs stored in `fabric_submissions` and verifiable from the ledger via `/collector/api/v1/fabric/records?verify=1`.

---

## Current Operational Boundaries

1. **Detection-Only Suricata Mode:** Suricata monitors `eth0` via `--af-packet` (`alert` action). Packet dropping / iptables blocking is **not** enabled.
2. **ML Experimental Status:** `FEATURE_COMPATIBILITY` is explicitly `"NOT_VERIFIED"` against the CICIDS2017 feature extraction pipeline; ML decisions are labeled `SCORED_EXPERIMENTAL`.
3. **Rule Lifecycle Default State:** Live dynamic rule insertion/rollback (`SURICATA_RULE_LIFECYCLE_ENABLED`) and automated peer outbox transmission (`IPS_PEER_OUTBOX_ENABLED`) default to `false` unless explicitly enabled for controlled rule lifecycle / sync operations.

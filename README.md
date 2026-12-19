# IPS-Final — Decentralized, Adaptive Intrusion Prevention System

A final-year engineering project integrating Dockerized multi-node **Intrusion Prevention & Detection Nodes**, **Suricata 8.0.8** (signature inspection + live rule lifecycle), **CICFlowMeter** (`cicflowmeter-python` flow feature extractor), an **Ensemble Machine Learning Scorer** (Random Forest + XGBoost trained on CIC-IDS2017), **Hyperledger Fabric v2.5.16** (tamper-evident audit ledger & peer channel governance via KRAP3), **Ed25519/HMAC-signed cross-node rule synchronization**, and a **Unified Web Management Dashboard**.

> **Status:** **Complete & Verified** for the integrated multi-node Docker lab (`node-a`, `node-b`, `node-c` under Compose project `ips-final`, expandable via `config/nodes.json`). See **[Disclosed Boundaries & Honest Claims](#12-disclosed-boundaries--honest-claims)** for alert-only Suricata mode and experimental ML calibration notes.

---

## Table of Contents

1. [Copyright & Contributors](#1-copyright--contributors)
2. [Overall Architecture & Workflow Diagrams](#2-overall-architecture--workflow-diagrams)
3. [How the Project Works (End-to-End Mechanics)](#3-how-the-project-works-end-to-end-mechanics)
4. [Machine Learning Pipeline, Metrics & Generated Figures](#4-machine-learning-pipeline-metrics--generated-figures)
5. [Technology Stack & Dependencies](#5-technology-stack--dependencies)
6. [Complete API Documentation](#6-complete-api-documentation)
7. [Repository Layout](#7-repository-layout)
8. [Setup, Configuration & Operations Guide](#8-setup-configuration--operations-guide)
9. [Attack Simulation & Demo Inputs (`Suricata` vs `ML`)](#9-attack-simulation--demo-inputs-suricata-vs-ml)
10. [Restarting, Recreating & Resetting Clean State](#10-restarting-recreating--resetting-clean-state)
11. [Verification & Test Evidence](#11-verification--test-evidence)
12. [Disclosed Boundaries & Honest Claims](#12-disclosed-boundaries--honest-claims)

---

## 1. Copyright & Contributors

**Copyright (c) 2026 IPS-Final Project Authors. All rights reserved.**

| Contributor | GitHub | Scope & Attribution |
| --- | --- | --- |
| **@Ak7865** | [`@Ak7865`](https://github.com/Ak7865) | Machine Learning models & CIC-IDS2017 preprocessing/training/evaluation/benchmarking pipeline (`src/`, `ml/`), dual-stage Suricata + CICFlowMeter + ML detection engine (`docker/ips-node/suricata/`, `integration/`), security hardening (node-scoped session/CSRF auth gateway, Ed25519/HMAC signed rule sync, replay/fail-closed controls), Docker multi-node orchestration & PowerShell automation (`scripts/`, `compose.ips-nodes.yml`), Docker-lab Windows attack simulator (`attack_simulator/docker-lab-build/`), Unified UI enhancements (`k-ra3p-unified-ui/`), test suite (`tests/`), and end-to-end integration of the entire project. |
| **@leo-v16** | [`@leo-v16`](https://github.com/leo-v16) | Hyperledger Fabric implementation (`v2.5.16` peer/orderer/chaincode infrastructure) and KRAP3 decentralized Fabric node & discovery appliance (`teammate/krap3-docker/`, pinned upstream [`leo-v16/krap3-docker`](https://github.com/leo-v16/krap3-docker) base commit `f845ccd`). |
| **@ParthaPKalita** | [`@ParthaPKalita`](https://github.com/ParthaPKalita) | Attack simulation bots & test cases (`teammate/bot/attackSimulator/`), implementing DDoS, DoS, Brute Force, SQL Injection, Data Hijacking / Malware simulation, and baseline traffic generators. |

---

## 2. Overall Architecture & Workflow Diagrams

> Visual PDF workflow diagrams prepared for project reporting are also checked into [`docs/Overall_Workflow.pdf`](docs/Overall_Workflow.pdf) and [`docs/ML Workflow.pdf`](docs/ML%20Workflow.pdf).

### 2.1 High-Level Multi-Node Topology

```mermaid
flowchart LR
    Sim["Attack Simulator GUI / CLI / Bots\n(Host Loopback 127.0.0.1:18091-18093)"]
    Op["Operator Browser\n(127.0.0.1:13001-13003)"]

    subgraph Node["Logical IPS Node Container (ips-final-node-*)"]
        direction TB
        Victim["Lab Victim HTTP (:8095)"]
        Suricata["Suricata 8.0.8\n(--af-packet=eth0)"]
        Eve["eve_collector.py (:8091)\nFlow Gate + Fabric Client + Peer Sync"]
        Gateway["Auth Gateway (:8080)\n& Unified UI Proxy (:3001)"]
        Krap3["KRAP3 API (:8081)\nFabric Peer (:7051) + Orderer (:7050)\nCCAAS ipsledger (ipsnodechannel)"]
        SQLite[("Node SQLite\nsuricata_alerts.sqlite3\nkrap3.db")]

        Suricata -->|"eve.json\n(alert + closed flow)"| Eve
        Eve <--> SQLite
        Eve <--> Krap3
        Gateway <--> Krap3
    end

    subgraph Sidecar["Attached Sidecar (*-flowmeter, network_mode: service:node)"]
        CFM["cicflowmeter-python\n(eth0 packet capture)"]
        MLScorer["ML Flow Scorer (:8092)\nRF + XGBoost (CIC-IDS2017)"]
        CFM -->|"POST /api/v1/captured-flows"| Eve
        Eve <-->|"POST /api/v1/score-flow"| MLScorer
    end

    Disc["Shared Discovery Service\n(ips-final-discovery-1 :8090)"]
    Peers["Peer Logical Nodes\n(node-b, node-c, node-d, ...)"]

    Sim --> Victim
    Op --> Gateway
    Krap3 <-->|"Channel Auth, Consensus &\nMesh Event Relay"| Disc
    Eve <-->|"Signed Rule Updates\n(HMAC + Ed25519)"| Peers
    Disc <--> Peers
```

### 2.2 Two-Stage Detection, Consensus & Cross-Node Sync Workflow

```mermaid
sequenceDiagram
    autonumber
    participant T as Lab Traffic (Host -> eth0:8095)
    participant S as Suricata 8.0.8
    participant C as CICFlowMeter Sidecar
    participant G as eve_collector.py (Flow Gate)
    participant M as Per-Node ML Scorer (:8092)
    participant F as Hyperledger Fabric (ipsledger)
    participant Mesh as KRAP3 Channel Mesh (Peer Nodes)

    T->>S: Live HTTP/TCP packets
    T->>C: Same packet stream on shared eth0
    C->>G: POST /api/v1/captured-flows (11 CIC flow features)

    alt Stage 1: Suricata Signature Match (SQLi / Brute Force / DoS)
        S->>G: eve.json alert + closed flow
        G->>G: Match alert_matched -> SUPPRESSED for ML
        G->>F: Commit DETECTION_EVENT (SURICATA)
        F-->>G: Committed Fabric TxID
        G->>Mesh: Broadcast INTRUSION_DETECTION (Detected By: Suricata)
    else Stage 2: Unmatched by Suricata (Zero-Day / ML Anomaly)
        S->>G: eve.json closed flow (tcp.closed=5s, alerted=false)
        G->>M: POST /api/v1/score-flow
        M-->>G: RF + XGBoost probabilities (Attack if p >= 0.5)
        alt Ensemble Prediction == Attack
            G->>F: Commit DETECTION_EVENT (ML_MODEL)
            F-->>G: Committed Fabric TxID
            G->>Mesh: Broadcast INTRUSION_DETECTION (Detected By: ML)
        end
    end
```

---

## 3. How the Project Works (End-to-End Mechanics)

1. **Isolated Logical Nodes on One Host (`compose.ips-nodes.yml`, `config/nodes.json`):**
   - Each IPS node (`node-a`, `node-b`, `node-c`, expandable via `.\scripts\ips-nodes.ps1 configure -Count N`) runs its own **Suricata 8.0.8**, **EVE Collector**, **Auth Gateway**, **Unified UI Proxy**, **KRAP3 Go API**, **Hyperledger Fabric Peer + Orderer + `ipsledger` CCAAS chaincode**, and an attached **`*-flowmeter` sidecar** (`network_mode: service:<node>`) capturing packets directly on `eth0`.
   - Every container runs `iptables` rules (`IPS_KRAP3_API_GUARD`) locking the raw KRAP3 API (`:8081`) and ML scorer (`:8092`) strictly to loopback (`127.0.0.1`) so external callers can only enter through the authenticated Auth Gateway (`:8080`) and Unified UI Proxy (`:3001`).

2. **Bootstrap, Node-Scoped Sessions & Unanimous Multi-Node Consensus:**
   - **Founder Bootstrap:** Only the founder node (`node-a`, `IPS_ALLOW_BOOTSTRAP=true`) accepts a one-time `auth-bootstrap/node-a.token` to initialize the first `NodeA` channel admin account and create `ips-lab-channel`.
   - **Unanimous Peer Onboarding:** Every joining node (`node-b`, `node-c`, `node-d`, ...) registers against an **Approval Channel** (`PENDING` status). Account activation and channel admission require **unanimous approval from every currently approved channel organization** (`1/1` -> `2/2` -> `3/3` -> ...). Newly admitted nodes automatically become voting admins for future joiners.
   - **Per-Node Cookie Isolation:** Because all dashboards run on `127.0.0.1` across ports `13001`–`13003`, [auth_gateway.py](docker/ips-node/auth_gateway.py) scopes session and CSRF cookie names per `NODE_ID` (`ips_session_node_a` / `ips_csrf_node_a`, `ips_session_node_b` / `ips_csrf_node_b`, etc.), allowing simultaneous multi-node browser sessions without cross-tab logouts.

3. **Two-Stage Hybrid Detection (Suricata First, ML Second):**
   - **Stage 1 (`Suricata 8.0.8`):** Inspects HTTP/TCP packets live on `eth0` against [phase3-probe.rules](docker/ips-node/suricata/phase3-probe.rules) (`SID 99000001`–`99000021`: HTTP probes, SQLi, Brute Force, and DoS/DDoS rate thresholds). Suricata entries are persisted to `suricata_alerts` and tagged `SURICATA` (**`Detected By: Suricata`**).
   - **Stage 2 (`CICFlowMeter + Flow Gate + RF/XGBoost`):** Every bidirectional flow extracted by `cicflowmeter-python` is queued in `observed_flow_decisions`. Once Suricata emits its closed-flow record (`tcp.closed: 5s` tuned in [entrypoint.sh](docker/ips-node/entrypoint.sh)), [flow_gate.py](docker/ips-node/suricata/flow_gate.py) correlates the 5-tuple & time interval:
     - If Suricata already alerted (`ALERT_MATCHED`), ML is **suppressed** (`SUPPRESSED`) to prevent duplicate alerts.
     - If Suricata did not alert (`INSPECTED_NO_ALERT`), `eve_collector.py` sends the 11 flow features to the node-local **RF + XGBoost Soft-Voting Ensemble** (`ml_status: SCORED_EXPERIMENTAL`). Flows scoring `ensemble_probability >= 0.5` (`ATTACK`) are written as `ML_MODEL` detections (**`Detected By: ML`**).

4. **Hyperledger Fabric Audit & Cross-Node Mesh Broadcast:**
   - Every Suricata alert, ML anomaly detection, candidate rule proposal/application, rollback, and peer import ACK is queued in `fabric_submissions` and submitted via [fabric_client.py](docker/ips-node/fabric/fabric_client.py) to the Go chaincode **`ipsledger`** on channel **`ipsnodechannel`**, recording immutable transaction IDs (`transaction_id`) verifiable with live state readback (`?verify=1`).
   - Committed detection events are forwarded through the KRAP3 discovery/mesh relay (`/api/channels/events`) so **every node** on `ips-lab-channel` displays attacks occurring on any peer under **Shared Channel Security Alerts (All Nodes via KRAP3 Mesh)** and **Ledger Events**.

5. **Adaptive Candidate Rule Proposal & Signed Peer Sync:**
   - Operators can click **Propose** on any Suricata alert or ML detection (`POST /collector/api/v1/rules/propose`) to generate a deterministic, syntax-safe Suricata rule (`SID >= 9100000`).
   - When lifecycle and peer sync are enabled (`SURICATA_RULE_LIFECYCLE_ENABLED=true`, `IPS_PEER_OUTBOX_ENABLED=true`), rules are fail-closed validated via `suricata -T`, hot-reloaded over Unix socket, committed to Fabric, and distributed to peers using **Ed25519 signatures + transport HMAC + anti-replay sequence counters** ([rule_sync.py](docker/ips-node/suricata/rule_sync.py)).

---

## 4. Machine Learning Pipeline, Metrics & Generated Figures

### 4.1 Training Dataset & Feature Contract
- **Dataset:** CIC-IDS2017 (conflict-free preprocessed splits created by [`src/preprocessing/`](src/preprocessing/))
  - Binary split: **2,211,962** training records / **552,991** test records
  - Multiclass split: **2,211,941** training records / **552,985** test records (8 classes: `Normal`, `DoS/DDoS`, `PortScan`, `Brute Force`, `Web Attack`, `Botnet`, `Infiltration`, `OTHER_RARE`)
- **11 Deployment Features** (adapted cleanly in [feature_adapter.py](integration/windows_ml_service/feature_adapter.py)):
  `Destination Port`, `Flow Duration` (seconds $\times 10^6 \rightarrow \mu\text{s}$), `Total Fwd Packets`, `Total Backward Packets`, `Total Length of Fwd Packets`, `Total Length of Bwd Packets`, `Flow Bytes/s`, `Flow Packets/s`, `Fwd Packets/s`, `Bwd Packets/s`, `Down/Up Ratio`.

### 4.2 Verified Binary Classification Benchmark (`552,991` Test Records)

Source metrics: [`ml/reports/binary/`](ml/reports/binary/)

| Model | File | Accuracy | Attack Precision | Attack Recall | Attack F1 | FPR | Latency (ms/flow) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Random Forest** (`n_estimators=50, max_depth=12`) | `binary_random_forest.joblib` | 99.72% | 99.15% | 99.29% | 99.22% | 0.19% | 0.0049 |
| **XGBoost** (`n_estimators=200, max_depth=8`) | `binary_xgboost.json` | 99.79% | 99.41% | 99.43% | 99.42% | 0.13% | 0.0035 |
| **Soft-Voting Ensemble** (`0.5 RF + 0.5 XGB, thr=0.5`) | Ensemble Runtime | **99.78%** | **99.37%** | **99.43%** | **99.40%** | **0.14%** | **0.0073** |

- **Ensemble Attack-Category Recall (`552,991` records):** `DoS/DDoS`: **99.89%**, `PortScan`: **99.99%**, `Brute Force`: **99.17%**, `Botnet`: **65.60%**, `Web Attack`: **11.39%**, `Infiltration`: **100.00%** (support=6).

### 4.3 Verified Multiclass Classification Benchmark (`552,985` Test Records, 8 Classes)

Source metrics: [`ml/reports/multiclass/model_selection/multiclass_model_selection_report.md`](ml/reports/multiclass/model_selection/multiclass_model_selection_report.md)

| Metric | Random Forest | XGBoost |
| --- | ---: | ---: |
| **Accuracy** | 98.48% | **99.81%** |
| **Macro Precision** | 75.50% | **98.61%** |
| **Macro Recall** | **97.77%** | 76.55% |
| **Macro F1** | 77.47% | **81.49%** |
| **Weighted F1** | 99.06% | **99.78%** |
| **Standardized Inference Latency (ms/flow)** | **0.0058** | 0.0127 |
| **Standardized Throughput (flows/s)** | **172,252.42** | 78,915.30 |

### 4.4 Generated Figures Gallery (`ml/reports/`)

#### Binary Classification & Ensemble Figures
| Performance Metrics | Confusion Matrix | Attack Category Analysis | Inference Comparison |
| :---: | :---: | :---: | :---: |
| ![Binary Ensemble Metrics](ml/reports/binary/ensemble/figures/ensemble_performance_metrics.png) | ![Binary Ensemble CM](ml/reports/binary/ensemble/figures/ensemble_confusion_matrix.png) | ![Binary Ensemble Attack Analysis](ml/reports/binary/ensemble/figures/ensemble_attack_category_analysis.png) | ![Binary Model Inference](ml/reports/binary/ensemble/figures/ensemble_model_inference_comparison.png) |

#### Multiclass Comparison & Inference Benchmark Figures
| Overall Model Comparison | Per-Class F1 Comparison | Per-Class Recall Comparison | Throughput Benchmark |
| :---: | :---: | :---: | :---: |
| ![Multiclass Overall](ml/reports/multiclass/figures/comparison/overall_performance_comparison.png) | ![Multiclass F1](ml/reports/multiclass/figures/comparison/per_class_f1-score_comparison.png) | ![Multiclass Recall](ml/reports/multiclass/figures/comparison/per_class_recall_comparison.png) | ![Multiclass Throughput](ml/reports/multiclass/inference_benchmark/figures/multiclass_inference_throughput_comparison.png) |

<details>
<summary>Complete List of Generated Figure Images Pushed in Repository (41 PNGs)</summary>

- **Binary Ensemble & Combined (`ml/reports/binary/`):**
  - `ml/reports/binary/ensemble/figures/ensemble_attack_category_analysis.png`
  - `ml/reports/binary/ensemble/figures/ensemble_confusion_matrix.png`
  - `ml/reports/binary/ensemble/figures/ensemble_model_inference_comparison.png`
  - `ml/reports/binary/ensemble/figures/ensemble_performance_metrics.png`
  - `ml/reports/binary/figures/attack_category_analysis.png`
  - `ml/reports/binary/figures/confusion_matrix.png`
  - `ml/reports/binary/figures/performance_metrics.png`
  - `ml/reports/binary/figures/training_inference_time.png`
- **Binary Individual Models:**
  - `ml/reports/binary/random_forest/figures/random_forest_attack_category_analysis.png`
  - `ml/reports/binary/random_forest/figures/random_forest_confusion_matrix.png`
  - `ml/reports/binary/random_forest/figures/random_forest_performance_metrics.png`
  - `ml/reports/binary/random_forest/figures/random_forest_training_inference_time.png`
  - `ml/reports/binary/xgboost/figures/xgboost_attack_category_analysis.png`
  - `ml/reports/binary/xgboost/figures/xgboost_confusion_matrix.png`
  - `ml/reports/binary/xgboost/figures/xgboost_performance_metrics.png`
  - `ml/reports/binary/xgboost/figures/xgboost_training_inference_time.png`
- **Multiclass Comparison & Benchmarks (`ml/reports/multiclass/`):**
  - `ml/reports/multiclass/figures/comparison/attack_category_recall_comparison.png`
  - `ml/reports/multiclass/figures/comparison/inference_throughput_comparison.png`
  - `ml/reports/multiclass/figures/comparison/inference_time_comparison.png`
  - `ml/reports/multiclass/figures/comparison/overall_performance_comparison.png`
  - `ml/reports/multiclass/figures/comparison/per_class_f1-score_comparison.png`
  - `ml/reports/multiclass/figures/comparison/per_class_precision_comparison.png`
  - `ml/reports/multiclass/figures/comparison/per_class_recall_comparison.png`
  - `ml/reports/multiclass/figures/comparison/training_time_comparison.png`
  - `ml/reports/multiclass/inference_benchmark/figures/multiclass_inference_latency_comparison.png`
  - `ml/reports/multiclass/inference_benchmark/figures/multiclass_inference_throughput_comparison.png`
  - `ml/reports/multiclass/inference_benchmark/figures/multiclass_inference_time_comparison.png`
- **Multiclass Per-Model Plots:**
  - `ml/reports/multiclass/figures/random_forest/random_forest_confusion_matrix.png`
  - `ml/reports/multiclass/figures/random_forest/random_forest_inference_performance.png`
  - `ml/reports/multiclass/figures/random_forest/random_forest_performance_metrics.png`
  - `ml/reports/multiclass/figures/random_forest/random_forest_per_class_f1-score.png`
  - `ml/reports/multiclass/figures/random_forest/random_forest_per_class_precision.png`
  - `ml/reports/multiclass/figures/random_forest/random_forest_per_class_recall.png`
  - `ml/reports/multiclass/figures/random_forest/random_forest_training_inference_time.png`
  - `ml/reports/multiclass/figures/xgboost/xgboost_confusion_matrix.png`
  - `ml/reports/multiclass/figures/xgboost/xgboost_inference_performance.png`
  - `ml/reports/multiclass/figures/xgboost/xgboost_performance_metrics.png`
  - `ml/reports/multiclass/figures/xgboost/xgboost_per_class_f1-score.png`
  - `ml/reports/multiclass/figures/xgboost/xgboost_per_class_precision.png`
  - `ml/reports/multiclass/figures/xgboost/xgboost_per_class_recall.png`
  - `ml/reports/multiclass/figures/xgboost/xgboost_training_inference_time.png`

</details>

---

## 5. Technology Stack & Dependencies

| Layer | Technologies & Versions | Manifest / Source |
| --- | --- | --- |
| **Packet Inspection (IDS/IPS)** | Suricata `1:8.0.8-0ubuntu2` (`--af-packet=eth0`, `suricatasc`, `suricata -T`), Ubuntu `22.04` | [`docker/ips-node/Dockerfile`](docker/ips-node/Dockerfile) |
| **Flow Feature Extraction** | Python `3.12+`, `cicflowmeter==0.4.2`, `scapy>=2.5.0`, `numpy>=1.26.2`, `scipy>=1.11.4`, `requests>=2.31.0`, `libpcap0.8` | [`cicflowmeter-python/pyproject.toml`](cicflowmeter-python/pyproject.toml) |
| **ML Inference & Training** | `scikit-learn`, `xgboost-cpu==3.4.1`, `pandas`, `numpy`, `joblib` | [`integration/requirements-runtime.txt`](integration/requirements-runtime.txt), [`src/`](src/) |
| **Blockchain & Node Backend** | Hyperledger Fabric `v2.5.16` (`peer`, `orderer`, `configtxgen`, `cryptogen`, `osnadmin`), Go `1.26.4` & `1.27.2`, `fabric-chaincode-go`, `github.com/mattn/go-sqlite3 v1.14.53`, SQLite | [`docker/ips-node/fabric/chaincode/go.mod`](docker/ips-node/fabric/chaincode/go.mod), [`teammate/krap3-docker/krap3/go.mod`](teammate/krap3-docker/krap3/go.mod) |
| **Security Gateway & Crypto** | Python 3 stdlib HTTP servers (`auth_gateway.py`, `unified_ui_proxy.py`), PBKDF2-HMAC-SHA256, `HttpOnly` SameSite cookies, CSRF tokens, Ed25519/HMAC peer signing (`openssl` / OpenSSH / Python crypto helpers) | [`docker/ips-node/`](docker/ips-node/) |
| **Web Dashboards** | Unified Single-Page Dashboard (`k-ra3p-unified-ui/index.html`) + Legacy Next.js Panel (`next 14.2.15`, `react 18.3.1`, `lucide-react 0.441.0`, `typescript 5.5.4`) | [`k-ra3p-unified-ui/index.html`](k-ra3p-unified-ui/index.html), [`k-ra3p-ui/k-ra3p-ui/package.json`](k-ra3p-ui/k-ra3p-ui/package.json) |
| **Attack Simulator (Windows)** | `customtkinter==6.0.0`, `requests==2.34.2`, `pillow==13.0.0`, `pyinstaller==6.22.3` | [`attack_simulator/docker-lab-build/requirements-build.lock.txt`](attack_simulator/docker-lab-build/requirements-build.lock.txt) |
| **Orchestration & Host Tools** | Docker Engine + Docker Compose v2, Windows PowerShell `5.1+`, `iptables` / `iproute2` | [`compose.ips-nodes.yml`](compose.ips-nodes.yml), [`scripts/`](scripts/) |

---

## 6. Complete API Documentation

All browser and operator requests enter through each node's **Unified UI Proxy (`:3001`)** mapped on `127.0.0.1:13001` (`node-a`), `127.0.0.1:13002` (`node-b`), and `127.0.0.1:13003` (`node-c`). Full details are also in [`docs/API_DOCUMENTATION.md`](docs/API_DOCUMENTATION.md).

### 6.1 Authentication, Consensus & KRAP3 Endpoints (`auth_gateway.py` / `krap3`)

| Method | Endpoint | Auth | Purpose |
| --- | --- | --- | --- |
| `GET` | `/healthz` | Public | Auth gateway + KRAP3 backend readiness check |
| `GET` | `/api/auth/context` | Public | Returns `nodeId`, `orgName`, `bootstrapAllowed`, `csrfCookieName` |
| `GET` | `/api/auth/channels` | Public | Lists available KRAP3 channels & admin org counts |
| `GET` | `/api/auth/me` | Cookie Session | Validates session and returns user profile, `adminChannels`, `csrfToken` |
| `GET` | `/api/auth/pending` | Cookie Session | Pending email registration requests for admin organizations |
| `POST` | `/api/auth/register` | Public (+Origin) | Register operator email (`bootstrapToken` on `node-a`, or `channelName` -> `PENDING`) |
| `POST` | `/api/auth/login` | Public (+Origin) | Verify PBKDF2 password; sets `ips_session_<node_id>` (`HttpOnly`) & `ips_csrf_<node_id>` |
| `POST` | `/api/auth/approve` | Admin + CSRF | Vote `APPROVE` / `REJECT` on pending account registration |
| `POST` | `/api/auth/logout` | Session + CSRF | Revokes session in SQLite and expires node cookies |
| `GET` | `/api/status` | Session | Local peer (`7051`), orderer (`7050`), org, discovery health |
| `GET` | `/api/discovery/networks` | Session | Lists network channels and member organizations |
| `GET` | `/api/events` | Session | Security events from local DB & cross-node KRAP3 mesh (includes `detectionSource`) |
| `POST` | `/api/channels/create` | Admin + CSRF | Create & register new channel (`ips-lab-channel`) |
| `POST` | `/api/channels/join-requests` | Session + CSRF | Submit join request for a peer node to join a channel |
| `GET` | `/api/channels/admin/requests` | Admin Session | View pending channel join requests requiring unanimous votes |
| `POST` | `/api/channels/admin/vote` | Admin + CSRF | Vote `APPROVE` / `REJECT` on a node channel join request |
| `GET` | `/api/ledger/events` / `/api/ledger/history` | Session | Live SSE & historical ledger events (`SECURITY_EVENT`, `RULE_UPDATE`, `CHANNEL_UPDATE`) |

### 6.2 Collector, Suricata, ML & Hyperledger Fabric Endpoints (`/collector/*` -> `:8091`)

| Method | Proxy Path | Auth | Behavior |
| --- | --- | --- | --- |
| `GET` | `/collector/healthz` | Public | Returns collector status, `ml_scorer` (`ready`/`unavailable`), `ml_load_error` |
| `GET` | `/collector/api/v1/alerts` | Session | Returns unified node alerts (`SURICATA` + `ML_MODEL`), sorted newest first with `detected_by` (`Suricata` / `ML`) |
| `GET` | `/collector/api/v1/flows` | Session | Persisted Suricata/CICFlowMeter flow records |
| `GET` | `/collector/api/v1/ml-decisions` | Session | `observed_flow_decisions` rows (`PENDING`, `ALERT_MATCHED`, `SCORED_EXPERIMENTAL`) |
| `GET` | `/collector/api/v1/inspection` | Session | Single-flow inspection gate lookup (`?flow_id=...`) |
| `GET` | `/collector/api/v1/role` | Session | Returns dynamic node role (`ips`, `victim`, `observer`, `attacker`) & victim port |
| `POST` | `/collector/api/v1/role` | Session + CSRF | Updates node role in SQLite |
| `GET` | `/collector/api/v1/rules/status` | Session | Suricata rule counts and lifecycle enablement |
| `GET` | `/collector/api/v1/rules/proposals` | Session | Candidate rules generated from alerts/ML decisions |
| `POST` | `/collector/api/v1/rules/propose` | Session + CSRF | Propose bounded alert-only Suricata rule from `SURICATA_ALERT` or `ML_DETECTION` |
| `POST` | `/collector/api/v1/rules/apply` | Session + CSRF + `X-Rule-Approval` | `suricata -T` validation, Unix-socket reload, Fabric commit (`RULE_APPLIED`) |
| `POST` | `/collector/api/v1/rules/rollback` | Session + CSRF + `X-Rule-Approval` | Restore baseline rules, reload Suricata, commit `RULE_ROLLED_BACK` |
| `GET` | `/collector/api/v1/fabric/status` | Session | Live `ipsnodechannel` / `ipsledger` readiness & ledger height |
| `GET` | `/collector/api/v1/fabric/submissions` | Session | Fabric submission queue (`PENDING` / `COMMITTED`) with `transaction_id` |
| `GET` | `/collector/api/v1/fabric/records` | Session | Query chaincode record (`?record_id=...&verify=1` checks ledger hash & integrity) |
| `GET` | `/collector/api/v1/peer-updates` | Session | Inbound `received` and outbound `outbox` signed cross-node rule updates |
| `POST` | `/collector/api/v1/peer-updates/approve` | Session + CSRF | Approve & apply verified `PENDING_APPROVAL` peer rule update + Fabric ACK |

### 6.3 Internal, Signed Peer & Lab Victim Endpoints

- **Sidecar Ingest (`127.0.0.1:8091` only):** `POST /api/v1/captured-flows`
- **Per-Node ML Scorer (`127.0.0.1:8092` only):** `GET /healthz`, `POST /api/v1/score-flow`
- **Signed Peer Sync (`:8091` on `ips-node-bridge`):** `POST /peer/v1/rule-updates` (HMAC + Ed25519 + replay sequence protected)
- **Discovery Channel Mesh Relay (`discovery:8090` internal):** `/api/networks`, `/api/auth/requests*`, `/api/channels/*`
- **Lab Victim HTTP (`:8095` -> Host `18091`–`18093`):** `/`, `/healthz`, `/api/Challenges`, `/api/Products`, `/api/Users`, `/phase3-probe`, `/rest/user/login`, and `/api/BulkExport` (`POST` bulk payload endpoint for un-signatured ML anomaly testing)

---

## 7. Repository Layout

```text
IPS-Final/
├── attack_simulator/
│   ├── config/, gui/, modules/                # Original simulator sources
│   └── docker-lab-build/                      # Docker-lab GUI/CLI simulator source, spec & PS build script
├── cicflowmeter-python/                       # Fixed & unit-tested CICFlowMeter v0.4.2 package + tests
├── config/
│   ├── nodes.json                             # Logical nodes registry & host port assignments
│   └── ips-nodes.generated.yml                # Generated multi-node Compose overlay
├── docker/
│   ├── cicflowmeter/Dockerfile                # Flow extractor + ML scorer sidecar image
│   └── ips-node/                              # Node image (Suricata, Auth Gateway, UI Proxy, Collector, Fabric CCAAS)
├── docs/                                      # Architecture, API, Detection Workflow, ML/Suricata PDFs & Guides
├── integration/
│   ├── flow_scoring_service.py                # Loopback :8092 ML HTTP microservice adapter
│   └── windows_ml_service/                    # RF + XGBoost feature adapter & runtime loader
├── k-ra3p-unified-ui/index.html               # Unified KRAP3 + IPS Sensor single-page dashboard
├── k-ra3p-ui/                                 # Original Next.js dashboard source
├── ml/
│   ├── models/binary/ & multiclass/           # Preserved trained Random Forest (.joblib) & XGBoost (.json) artifacts
│   └── reports/                               # Experimental evaluation metrics JSON/MD + 41 generated PNG figures
├── scripts/                                   # PowerShell cluster lifecycle, Fabric check, shortcut & attack scripts
├── shortcuts/                                 # Generated Windows .lnk launchers (All Nodes + Per-Node + Clean Reset)
├── src/                                       # Offline CIC-IDS2017 preprocessing, training, evaluation & figure scripts
├── teammate/
│   ├── bot/attackSimulator/                   # Preserved @ParthaPKalita attack bots (DDoS, SQLi, Malware, Baseline)
│   └── krap3-docker/                          # Preserved @leo-v16 KRAP3 + Fabric implementation & integrated Go auth/mesh
├── tests/                                     # 100 unit & integration tests (Auth, Flow Gate, Rules, Sync, Pipeline)
├── compose.ips-nodes.yml                      # Base Compose definition (discovery, node-a, node-b, node-a/b-flowmeter)
└── FINAL_TEST_REPORT.md                       # Verified end-to-end test evidence
```

---

## 8. Setup, Configuration & Operations Guide

### Prerequisites
- Windows 10/11 with **Docker Desktop** (Linux containers mode), **Python 3.12+**, and **PowerShell 5.1+**
- Clone repository and change into `IPS-Final`:

```powershell
git clone https://github.com/Ak7865/IPS_FINAL.git
cd IPS_FINAL
```

### Build Lab Attack Simulator Executable *(Optional on Windows)*
```powershell
python -m venv .venv
.\.venv\Scripts\pip install -r .\attack_simulator\docker-lab-build\requirements-build.lock.txt
powershell -ExecutionPolicy Bypass -File .\attack_simulator\docker-lab-build\build-docker-lab-exe.ps1
powershell -ExecutionPolicy Bypass -File .\scripts\create-project-shortcuts.ps1
```

### Start the Multi-Node Stack
```powershell
# Builds/starts discovery, node-a, node-b, node-c (+ *-flowmeter sidecars) & prepares local secrets/
.\scripts\start-all.ps1

# Check container health, endpoints & ML scorer readiness
.\scripts\status.ps1

# Verify Hyperledger Fabric channels & chaincode block heights
.\scripts\start-fabric.ps1
```

### Logical Nodes & Host Ports (`ips-final`)

| Node | Org | Unified UI | Auth Gateway | Collector / ML | Lab Victim |
| --- | --- | --- | --- | --- | --- |
| `node-a` | `NodeA` | `http://127.0.0.1:13001` | `http://127.0.0.1:18081` | `http://127.0.0.1:18083` | `http://127.0.0.1:18091` |
| `node-b` | `NodeB` | `http://127.0.0.1:13002` | `http://127.0.0.1:18082` | `http://127.0.0.1:18084` | `http://127.0.0.1:18092` |
| `node-c` | `NodeC` | `http://127.0.0.1:13003` | `http://127.0.0.1:18085` | `http://127.0.0.1:18086` | `http://127.0.0.1:18093` |

### First-Time UI Onboarding & Consensus Steps
1. **Bootstrap `node-a` (`http://127.0.0.1:13001/`):** Copy the auto-generated token in `secrets/auth-bootstrap/node-a.token`, register `NodeA`, sign in, and create channel `ips-lab-channel`.
2. **Register Peers (`node-b` `:13002`, `node-c` `:13003`):** Register with the node's own organization (`NodeB` / `NodeC`) selecting `ips-lab-channel` (`PENDING`).
3. **Unanimous Account & Join Approval:** Approve `NodeB` from `NodeA` (`1/1`); after `NodeB` joins `ips-lab-channel` via **Request Join (Consensus)** + unanimous vote, approve `NodeC` from **both `NodeA` and `NodeB`** (`2/2`).

---

## 9. Attack Simulation & Demo Inputs (`Suricata` vs `ML`)

Launch the GUI via **`shortcuts\IPS Attack Simulator (GUI).lnk`** (or `.\scripts\run-attack.ps1 -Gui`):

| Verification Target | Mode | Victim Preset | Exact Inputs | Dashboard Behavior (`IPS Sensor` tab) |
| --- | --- | --- | --- | --- |
| **Benign Baseline** | `Normal Traffic` | `node-a (127.0.0.1:18091)` | Duration `10`, Rate `1.0` | `0` Suricata alerts; flows scored **`NORMAL`** |
| **Suricata SQLi** | `SQL Injection` | `node-b (127.0.0.1:18092)` | Duration `8`, Rate `2.0` | Immediate alerts (`Detected By: Suricata`) + Fabric commit + mesh alert on all nodes |
| **Suricata Brute Force** | `Brute Force` | `node-b (127.0.0.1:18092)` | Duration `50`, Rate `2.0`, Max attempts `12` (`1–20`), Delay `2.0` | Suricata brute-force alert (`SID 99000020`) after `>= 5` attempts (`Detected By: Suricata`) |
| **Suricata DoS/DDoS** | `DoS / High-Volume` | `node-a (127.0.0.1:18091)` | Duration `15` (max `120`), Rate `5.0` (max `15.0`) | Suricata DoS probe alert (`SID 99000021`, `Detected By: Suricata`) |
| **ML-Only Zero-Day** | `Zero-Day / ML Anomaly` | `node-b (127.0.0.1:18092)` | Duration `6`–`10`, Rate `1.0` | Sends 65 KB `POST /api/BulkExport` payloads matching **0** Suricata signatures; after ~5–15s (`tcp.closed=5`), CICFlowMeter + RF/XGBoost flag **`ATTACK`**, commit `ml-detection-*` to Fabric, and show **`Detected By: ML`** across all nodes |

Headless CLI examples:
```powershell
.\scripts\run-attack.ps1 -VictimNode node-b -Mode ml_anomaly -Duration 6 -Rate 1
.\scripts\run-attack.ps1 -VictimNode node-c -Mode sqli -Duration 8 -Rate 2
python .\scripts\run-teammate-bot.py --bot ddos --target http://127.0.0.1:18091 --duration 5 --rate 1
```

---

## 10. Restarting, Recreating & Resetting Clean State

- **Restart / Recreate Nodes** (preserves registered accounts and ledgers):
  ```powershell
  .\scripts\restart-node.ps1 -Node node-b
  .\scripts\restart-node.ps1 -Recreate
  ```
- **Clean Reset of Databases & Local Ledger** (erases ONLY `ips-final` containers, SQLite DBs, and Fabric volumes — prompts for confirmation `RESET ips-final`):
  ```powershell
  .\scripts\reset-project-state.ps1
  # Or double-click: shortcuts\IPS Clean Database & Ledger.lnk
  ```

---

## 11. Verification & Test Evidence

- **Python Integration & Security Unit Suite:** `python -m unittest discover -s tests` — **100 tests passing (`OK`)** covering auth/CSRF/session isolation, flow-gate correlation, Suricata lifecycle (`suricata -T` + rollback), signed peer sync (Ed25519 + HMAC + replay), and collector `/api/v1/alerts` labeling (`Suricata` vs `ML`).
- **CICFlowMeter Test Suite:** `pytest cicflowmeter-python/tests` — **78 passed**.
- **KRAP3 Go Auth & Consensus Tests:** `go test ./...` inside `teammate/krap3-docker/krap3` & `discovery` — **PASS**.
- **Live End-to-End Evidence:** Multi-node boot, unanimous channel onboarding (`1/1` -> `2/2` -> `3/3`), real Fabric `ipsledger` TxID readback (`?verify=1`), signed cross-node rule sync, Suricata detections, and live CICFlowMeter + RF/XGBoost ML detections replicated across `node-a`, `node-b`, and `node-c` (detailed in [FINAL_TEST_REPORT.md](FINAL_TEST_REPORT.md)).

---

## 12. Disclosed Boundaries & Honest Claims

1. **Logical Multi-Node Emulation:** Nodes `node-a`, `node-b`, `node-c` run as separate logical containers over Docker bridge network `ips-node-bridge` on one host.
2. **Detection-Only Suricata Mode:** Suricata inspects traffic in non-blocking `--af-packet=eth0` (`alert` action) mode; live kernel packet dropping / firewall blocking is **not** claimed.
3. **Experimental Live ML Status:** Live CICFlowMeter feature alignment with CIC-IDS2017 remains explicitly marked `feature_compatibility: "NOT_VERIFIED"` and `ml_status: "SCORED_EXPERIMENTAL"`.
4. **Authorized Lab Constraints:** The attack simulator enforces loopback/RFC1918 and lab victim port restrictions (`18091`–`18096`, `8095`, `28085`), `1–120s` duration, `0.05–15.0 req/s` rate, and `1–20` brute-force attempts.

---

## 13. Phase 2 Extension — Distributed AI-Powered IPS

Phase 2 is implemented additively on branch **`phase-2`** (branched from verified Phase 1 commit `4432ad8cdb5c48db4d836e5a217f805d9545e5cb`), keeping all Phase 1 services, original ML models, Hyperledger Fabric/KRAP3 code, attacker `.exe`, and teammate work intact.

Full architecture, workflow diagram, API table, Ollama setup, ML retraining command, Docker commands, and troubleshooting live in **[`docs/phase2/PHASE2_ARCHITECTURE.md`](docs/phase2/PHASE2_ARCHITECTURE.md)**.

### Key Phase 2 Additions
- **Shared AI Engine (`ai/`, `docker/ai-engine/`, port `18098`):** FastAPI service sharing host Ollama (`OLLAMA_BASE_URL=http://host.docker.internal:11434`, default model `lfm3:1.7b`, ref `b36a103fe2f8`).
- **System 1 + System 2 + LangGraph (`ai/agents/`, `ai/langgraph/workflow.py`):** Real `StateGraph` coordinating alert collection, deduplication, System 1 indicator triage, grounded Suricata rule generation (`SID 9500000–9899999`), static/safety validation, skeptical System 2 verification with non-overridable safety gates, unanimous consensus submission, and consensus-gated deployment.
- **Unanimous Consensus & Audit (`ai/consensus/manager.py`, `docker/ips-node/fabric/chaincode/main.go`):** All configured participating nodes must approve the exact `(rule_id, version, rule_hash)`. Single `REJECT` blocks deployment; offline/missing nodes never shrink the approval threshold. Added Fabric chaincode record types `RULE_VOTE`, `RULE_CONSENSUS`, and `RULE_REVOKED`.
- **Fail-Closed Suricata Deployment (`docker/ips-node/suricata/ai_rule_deployer.py`, `entrypoint.sh`):** Writes approved rules to separate `ips-ai-generated.rules`, validates with `suricata -T`, reloads via `suricatasc`, verifies loaded count, and rolls back automatically on failure. Defaults to alert-only (`SURICATA_IPS_MODE=ids`, `SURICATA_ALLOW_DROP_RULES=false`); opt-in `inline` (`NFQUEUE`) mode is available for isolated lab tests.
- **Reproducible ML Retraining (`src/training/train_phase2_improved.py`, `src/evaluation/evaluate_phase2.py`):** Data-quality & leakage checks, tuned RF + XGBoost, validation F1 threshold tuning, safe `ml/models/phase2/` promotion, and 7 real PNG evaluation charts written to `ml/evaluation/latest/`.
- **Unified Dashboard Tab (`k-ra3p-unified-ui/index.html`):** Added **`AI IPS Rules`** tab backed strictly by live `/ai/*` and `/collector/*` APIs.
- **Sanitized Config Template:** Added [`.env.example`](.env.example).

### Honest Phase 2 Pending Items
- **Ollama `lfm3:1.7b`:** Host Ollama `v0.17.1` returned HTTP `412` on `ollama pull lfm3:1.7b` (upgrade Ollama to a newer version and run `ollama pull lfm3:1.7b`). Live LangGraph + System 1/2 execution was verified against installed `qwen2.5:1.5b-instruct-q4_K_M` via env override without changing the repo default `lfm3:1.7b`.
- **CIC-IDS2017 Retraining:** Real CSV splits are not present on this host; `train_phase2_improved.py` and `evaluate_phase2.py` are verified end-to-end on isolated temporary data, and real retraining will run once the dataset path is provided.
- **Live Inline Blocking (`NFQUEUE`):** Opt-in inline mode is implemented in `entrypoint.sh` and `AiRuleDeployer`, but live packet blocking has not yet been executed in an active inline container run.

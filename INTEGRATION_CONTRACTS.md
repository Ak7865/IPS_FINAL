# Integration Contracts

This document distinguishes inspected interfaces from target contracts. Target contracts are requirements for later phases; they are not claims that those routes or behaviors already exist.

## KRAP3 and node API

**Current:** `integration/windows_ml_service/server.py` is a central Python API with health, stats, event, node, blocked-IP, and rule query routes; authenticated ingest routes are `/suricata` and `/flow`. The existing admin panel proxies API requests through its Next.js route. KRAP3 has a separate Go API and discovery service in `krap3-docker/`.

**Target:** each Compose node has a node-local API/control process and database. The collector implements Suricata, flow, ML-decision, rule-lifecycle, peer-intake, and local Fabric status/record routes. The broader operator console, test registry, and end-to-end peer apply/commit workflow remain incomplete.

## Suricata

**Current:** `integration/node_a_suricata/eve_forwarder.py` forwards Suricata EVE alerts to the central API and remains unchanged. The separate Phase 3 Docker node image pins Suricata `1:8.0.8-0ubuntu2`, captures on each node's `eth0` using AF_PACKET, and writes EVE `alert` and `flow` records to a per-node volume. Its collector stores raw EVE evidence and indexed fields in node-local SQLite. Runtime results are recorded in `TEST_RESULTS.md`.

**Target:** every node observes its own actual traffic with Suricata first. Its alert collector persists the real EVE alert, rule SID/signature, source/destination tuple, timestamp, and matching test ID when available. Rule status comes from syntax validation, reload, and active verification in that same node.

**Verified collector routes:** GET /healthz, /api/v1/alerts, /api/v1/flows, /api/v1/inspection, /api/v1/captured-flows, /api/v1/ml-decisions, rule lifecycle routes, and local Fabric status/record routes listen on the node collector. The public inspection lookup uses Suricata flow_id; the internal gate correlates CICFlowMeter records to completed EVE flows by normalized tuple and overlapping time. Test-registry correlation remains incomplete.

## Existing ML service

**Runtime and dependencies:** `integration/windows_ml_service/server.py` is reused by `integration/flow_scoring_service.py`. `integration/requirements-runtime.txt` includes `joblib`, `numpy`, `pandas`, `xgboost-cpu==3.4.1`, `scikit-learn`, and `requests`. The node-local scorer runs in a Python 3.12 CICFlowMeter sidecar; model artifacts are copied unchanged.

**Current route/schema:** `POST /flow` accepts flow fields from the service's source schema, including `flow_duration`, `tot_fwd_pkts`, `tot_bwd_pkts`, `totlen_fwd_pkts`, `totlen_bwd_pkts`, `flow_byts_s`, `flow_pkts_s`, `fwd_pkts_s`, `bwd_pkts_s`, `down_up_ratio`, destination port, endpoints, and protocol. Its model columns and path mappings are recorded in `PROJECT_INVENTORY.md`. `/suricata` accepts forwarded Suricata alert records. Responses distinguish precedence, benign, and ML attack event states and include event/prediction evidence for ML events.

**Target:** call the existing model only after the victim confirms Suricata inspected the relevant observed flow and no matching alert was processed. Preserve model artifact relative paths and hashes. Keep ML service settings configurable through environment variables. Live model/feature compatibility remains unverified.

**Current limitation:** the GUI simulator's `report_flow_to_ml` helper sends fixed per-category feature profiles directly to the central `/flow` API after simulations. These profiles are not extracted from the actual observed packets and cannot qualify as the target fallback path.

## Attacker executable and teammate bots

**Current main app:** `attack_simulator/app.py`, `modules/simulators.py`, and `config/simulator_config.json`. The Windows PyInstaller executable is at `attack_simulator/dist/IPS_Attack_Simulator.exe`; preserve its baseline hash in `PROJECT_INVENTORY.md`. Main GUI modes include normal, SQLi, brute force, and controlled HTTP DoS. Its ML reporting path currently sends hand-authored features. No test-ID reporting contract was found.

**Teammate A:** repository URL, pin, language/dependency instructions, and license status are recorded in `PROJECT_INVENTORY.md`. Local scripts are under `tools/teammate-idsProject/attackSimulator/`. Keep this source isolated and review the dirty worktree before integrating it. Its README describes HTTP test outputs, not IPS detections.

**Target:** operator chooses an authorized isolated lab victim IP, category, and bounded settings; each run gets a unique test ID and start/stop/status/result record. The reporting event includes test ID, source application/node, selected victim, and category. The EXE remains a Windows host application; Linux-container execution is unverified.

## Fabric and ledger events

**Current:** the Python ML rule generator labels blockchain_sync as a stub, and the ML API reports Fabric submission pending. The teammate KRAP3 Go project is pinned to f845ccd8d68795ef82dd878b318bd4b9b480f133; its source and provenance review are in TEAMMATE_FABRIC_REVIEW.md. Separately, the IPS workspace has IPS-owned CCAAS chaincode, per-node bootstrap, a real commit client, readback, and a durable local collector queue. This IPS adapter has verified commits on isolated nodes; it does not change teammate source or resolve its license/binary-provenance gate.

**Resolved:** repository URL, branch main, and pinned commit; the IPS-owned adapter also has isolated local transaction evidence. **Still required for teammate integration/redistribution:** license or written permission, bundled binary provenance/licenses, pinned versions, review of its topology and identity configuration, and a reproducible build/test path. **Still required for P9:** connect real local receipts to the outbox and finish receiver apply/commit acknowledgement and reconnect sync.

**Target ledger record:** node ID, event/update ID, category if applicable, SID/revision if applicable, rule hash, origin, version, timestamp, and the actual Fabric transaction ID/status. Each node writes to its own ledger. A JSONL append or HTTP 200 is not a Fabric transaction.

## Rule-update synchronization

**Current:** P9 has an opt-in signed manifest receiver with transport authentication, signature/content checks, replay/idempotency/version persistence, gap queueing, and staged rule syntax validation. A durable outbound queue retries per peer with bounded backoff and requires authenticated receiver rule/ledger success. The IPS-owned local Fabric client can produce commit receipts on isolated nodes, but no runtime caller connects those receipts to the outbox. The receiver remains pending-only and does not install or locally commit incoming data. KRAP3 code also contains application-level channel/mesh event-streaming logic that requires review.

## Authentication policy and ownership

The selected policy is email accounts linked to organizations with approval by configured channel-admin consensus. Additive auth storage and internal routes now exist in the teammate KRAP3 Go source, with discovery routes that snapshot channel admins and accept one token-authenticated vote per admin organization. The gateway targets those KRAP3 routes; the separate registry prototype is no longer in active Compose. Discovery compiles from source, while the KRAP3 build, auth unit tests, discovery vote tests, runtime flow, and browser checks remain pending. Auth request/vote state is currently in discovery memory, so restart persistence is an open limitation and P2 is not accepted yet.

**Target message fields:** schema version, unique update ID, origin node/organization, monotonic version, creation/expiry, SID/revision, exact rule or content reference, SHA-256 hash, signature, key ID, and policy tags. Receiver validates trust/signature, content hash, version, expiry, replay/duplicate status, local Suricata syntax, and local policy before applying.

**Target acknowledgement:** peer reports success only after local rule active verification and a successful local Fabric transaction with the returned transaction ID. Origin stores per-peer result and retries/reconciles offline peers. Signature failure, invalid rule, duplicate/replay, Fabric failure, and reload/verification rollback all fail closed and remain visible.

**Phase 7 intake/outbox implementation:** the collector accepts authenticated Ed25519 manifests when an operator provisions a peer trust file. It persists replay/version state and validates incoming rule syntax without installing. Accepted rules remain PENDING_APPROVAL; detection events remain PENDING_LEDGER. The outbox accepts a signed manifest tied to a caller-supplied COMMITTED receipt, persists per-peer attempts, and retries. It marks a peer SYNCED only for an authenticated response with matching update/node IDs, active rule status, committed Fabric status, and a nonempty receiver transaction ID. IPS-owned local commit receipts have been verified, but the runtime does not call the enqueue hook and the receiver cannot produce that ACK yet.

## Existing contracts needing correction or confirmation

- API.md documents implemented collector routes and proposed operator contracts. Peer intake is implemented in a disabled-by-default/pending-only state; the broader operator and test-control API is not complete.
- `ARCHITECTURE.md` contains target design notes; Phase 0 found the running code is still central and the KRAP3 Compose experiment is a separate topology.
- The root README and simulator docs describe ML reporting after an attack scenario. Source shows the simulator provides synthetic category profiles; update those claims only in a later approved phase with test evidence.
- The root README also describes Fabric-mediated auto-sync and active Suricata rules across all nodes. Current source inspection found placeholder or application-level paths; those statements are not implementation evidence.
- The current API requires token hashes for all three fixed IDs `NODE_A`, `NODE_B`, and `NODE_C` before accepting `/flow` or `/suricata`; this needs redesign for configurable N nodes.

## Phase 1 selected component boundaries

### Node-local authority

The KRAP3 node API owns test state, event/rule status, peer acknowledgements, and the SQLite operational store for that node. Its SQLite file and its Fabric data are separate persistent volumes. Keep the existing central JSONL data available for import/export while migrating; do not attach it as a shared live store. The existing Next.js admin panel remains the operator console and proxies/aggregates node APIs. Each KRAP3 node dashboard/API remains available locally.

### InspectionGate -> ML scorer

`InspectionGate` accepts an actual flow record only when its capture source is the victim node and Suricata inspection is complete. Its internal decision is one of `ALERT_MATCHED`, `INSPECTED_NO_ALERT`, or `INSPECTION_INCOMPLETE`. Only `INSPECTED_NO_ALERT` may call the local ML scorer. `ALERT_MATCHED` persists EVE evidence and suppresses ML for that correlated flow. `INSPECTION_INCOMPLETE` is retained as a sensor state and produces no detection claim.

The node-local runtime now correlates measured CICFlowMeter records to completed Suricata EVE flows by direction-independent 5-tuple and overlapping time window. A unique no-alert flow calls the loopback scorer; an alert-matched flow is stored as `SUPPRESSED`; missing, ambiguous, or unhealthy inspection does not call the scorer. Runtime evidence is recorded in `TEST_RESULTS.md`. General test-registry correlation remains future work.

The correlation tuple uses source/destination IP, ports, protocol, direction-normalized key, and observation interval; include the registered test ID when known. Deduplicate by node, flow identity, and alert SID. Do not infer inspection completion from caller-supplied flow fields. The exact Suricata EVE event fields/configuration are pinned to the selected image in Phase 3.

The scorer receives the measured CFM record and the existing model input schema documented above. Its adapter calls only `score_flow()` and returns prediction data to the node collector; it does not write a central event or install a rule. Package only the adapter, existing inference source, declared runtime dependencies, and the existing `ml/models/` files. The fixed simulator profiles are excluded from this path. Keep model feature compatibility `NOT_VERIFIED` and results experimental until captured-flow parity evidence exists.

### Safe rule state machine

`CANDIDATE -> POLICY_PENDING|APPROVED -> VALIDATED -> INSTALLED -> RELOADED -> ACTIVE_VERIFIED -> LOCAL_LEDGER_COMMITTED -> PUBLISHED -> PEER_ACKNOWLEDGED`.

Each transition carries update/test/event IDs and records the result locally. Reject SID conflicts and invalid syntax. Preserve a prior rules snapshot; atomically replace the candidate set; reload and query active Suricata state. On failure, restore the prior set and reload it; mark the node degraded if rollback itself fails. Never use `ACTIVE` from a database row as active-engine proof.

### Ledger adapter

The application boundary is record_detection(event), record_applied_rule(manifest, rule_state), and record_imported_update(manifest, rule_state). Each returns a typed result equivalent to {status: COMMITTED|FAILED, transaction_id?: string, error?: structured_error}. The IPS-owned adapter uses an actual Fabric commit receipt and chaincode readback; transaction IDs must never be derived from event bytes, timestamps, or UUIDs. Keep event/update ID, rule hash, and transaction ID separate.

The checked-in KRAP3 HTTP ingest path derives a tx-<sha256> string from the raw event and persists it in SQLite; channel/rule routes also produce synthetic timestamp-based IDs. Those identifiers are not evidence of Fabric submission. The teammate source review found standalone peer/orderer startup, but no channel create/join, chaincode lifecycle, transaction invocation, or commit response. The separate IPS-owned CCAAS chaincode/bootstrap/client has since verified local commit and readback on isolated validation nodes. This does not resolve teammate licensing or convert KRAP3 synthetic IDs into Fabric transaction IDs. Keep the peer outbox disabled until a reviewed receiver apply/commit ACK path is connected.

### Test control and role attribution

The Windows EXE is the operator client. It sends a test request to the selected source node's control endpoint (or sends host-origin traffic when explicitly selected). The node test agent starts/stops reviewed, bounded bot processes. A run record includes a server-generated unique test ID, source application/node, victim node/IP/port, category, bounds, start/end, and status. Victim events carry the same test ID through registered tuple/time correlation. Stop is idempotent; status reports evidence, not merely process launch.

The API validates targets against the isolated lab allowlist and rate/duration caps on the server side. No node has a permanent attack/victim/observer setting. A packet observer sees only traffic routed or mirrored to it; all peers can observe the signed event/update stream.

## Phase 1 node API proposal

The concrete proposed routes are in `API.md`. They are versioned node-local contracts, not existing endpoints. Legacy routes remain available through a compatibility adapter until the existing UI migration is verified. Peer sync completion is determined by receiver processing acknowledgement and local ledger result, never by request delivery.

## Phase 2 runtime contract (verified 2026-11-30)

- Compose file: `compose.ips-nodes.yml`; node build context is the repository root and Dockerfile is `docker/ips-node/Dockerfile`.
- Reused assets: checked-in Linux/amd64 `krap3-docker/krap3/krap3`, Fabric binaries/scripts, and KRAP3 web UI. The original KRAP3 candidate files and package script are not modified.
- Node environment: unique `NODE_ID`, `ORG_ID`, `ORG_NAME`, plus internal `API_PORT=8080`, `UI_PORT=3000`, and `DISCOVERY_URL=http://discovery:8090`. The entrypoint validates and persists identity metadata. The existing Fabric startup implementation uses `ORG_NAME`; `ORG_ID` is currently metadata only.
- Node-local mounts: `/app/database`, `/app/blockchain/data`, `/etc/ips-node`, `/var/lib/ips-node/suricata/config`, and `/var/lib/ips-node/suricata/rules`, each backed by a node-specific named volume.
- Health check: `GET /api/status` must report organization registration and local peer/orderer process status. This is not a Fabric ledger commit or chaincode health contract.
- Host access is loopback-only by default. Node-to-node API access uses Compose DNS names over the dedicated bridge. Discovery is shared infrastructure, not an IPS node or a fixed network role.
- At the Phase 2 checkpoint, the KRAP3 API reported the organization name and peer/orderer process flags; transaction results from KRAP3 itself were unverified. The earlier per-node process and bridge probes did not test channel, chaincode, or ledger behavior. Later IPS-owned local ledger evidence is recorded in the P8/P9 addendum below.
- In Phase 2, the Suricata config/rule mounts were reserved. Phase 3 uses the separate EVE volume and config/rule mounts with the installed sensor.

## Phase 3 runtime contract (verified 2026-12-01)

- The Dockerfile installs Suricata `1:8.0.8-0ubuntu2` from the OISF stable PPA. Each node starts AF_PACKET capture on `SURICATA_INTERFACE` (default `eth0`) after `suricata -T` succeeds.
- EVE `alert` and `flow` records are written under `/var/log/suricata`, backed by separate named volumes. The collector persists records into `/app/database/suricata_alerts.sqlite3` and serves read-only routes on port 8091.
- `ALERT_MATCHED` requires a persisted alert with the queried Suricata `flow_id`; `INSPECTED_NO_ALERT` requires a persisted EVE flow record with `flow.end`; otherwise the route returns `INSPECTION_INCOMPLETE` (also returned when capture health fails).
- The explicit HTTP probe rule (SID `99000001`) has action `allowed`; it proves packet-to-EVE-to-SQLite delivery only. It does not verify attack detection or blocking.
- The main node health check verifies KRAP3 API/process state plus Suricata process and collector capture readiness. This readiness does not independently prove visibility of traffic not routed to that node.
- The InspectionGate now correlates local CFM features to closed EVE flows and gates the existing scorer. Test IDs are attached when available in EVE metadata or HTTP query parameters; the general test registry remains unimplemented. Rule manager, Fabric transaction, and peer sync integrations remain unverified.

## Phase 4 runtime adapter (integration verified; feature parity open)

- Each node has a `node-*-flowmeter` service sharing the node network namespace. It runs CICFlowMeter and a loopback-only scorer on port 8092 using Python 3.12 and `xgboost-cpu==3.4.1`, matching the saved XGBoost JSON format version.
- `POST /api/v1/captured-flows` is accepted by the node collector from the local sidecar and persists measured flow features idempotently. The worker waits for a unique completed Suricata flow and suppresses inference when an alert matches.
- The node collector calls the sidecar's internal `POST /api/v1/score-flow`, which invokes only the existing `server.py::score_flow()` function. The sidecar does not start the central API or write to the shared JSONL event file.
- Build, health, a benign no-alert scoring call, and a matching alert suppression were verified. CICFlowMeter/model feature parity is still `NOT_VERIFIED`; the scoring output remains experimental and is not an attack-detection result.


## Master prompt frontend and port boundary (2026-12-01)

The original Next.js panel uses a Next route handler as a same-origin proxy to the legacy Python API; its sign-in state is browser-local demo auth, and several page datasets are static samples. An IPS-owned clone now exports under `/ips-ui` and calls supported KRAP3 `/api/status`, `/api/events`, and `/api/rules` reads directly; unsupported actions fail closed. Its `/portal` route embeds KRAP3's original `web/index.html`, which the Go server also serves at `/`, and the portal reverse-proxies `/api/*` to the Go API. No separate teammate UI was found. The clone is packaged in `ips-lab-node:ui-phase5-portal-check`, but runtime route/API validation remains open. `PORTS.md` records current host/internal bindings and the absence of a dedicated victim service. The configurable port file is planning data until the node generator consumes it.


## Phase 5 operator rollback status (2026-12-01)

The collector exposes approval-gated POST /api/v1/rules/rollback for the latest ACTIVE_VERIFIED apply. It rejects an unverified journal, active rule-file drift, unhealthy capture, and missing approval. Rollback must pass local syntax validation and active ruleset verification. Twenty lifecycle, two HTTP-handler, and four managed-rule-config tests pass. One alert-only rule was live-applied/reloaded and operator-rolled back on node-a; counts returned 1?2?1 with zero failures. The route stays disabled by default.


## Phase 5 live Suricata reload correction (2026-12-01)

Suricata 8.0.8 returned NOK for socket rule reload while its live process was started with -S. The node entrypoint now loads the managed rule through suricata.yaml and does not pass -S to the live process. The actual ruleset-reload-rules command was then verified against the unchanged baseline; a subsequent temporary alert-only rule was installed, verified, and rolled back with active counts 1?2?1. See TEST_RESULTS.md.

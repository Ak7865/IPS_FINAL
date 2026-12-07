# Phase 3–4 Docker IPS Nodes

This Compose file adds a two-node runtime without modifying the existing `krap3-docker/` prototype. The node image reuses its checked-in Linux/amd64 KRAP3 executable, Fabric binaries/scripts, and web UI, and installs pinned Suricata 8.0.8 from the OISF stable PPA. Each node captures traffic delivered to its `eth0`, writes EVE data to its own persistent volume, and runs a local collector that stores alert and flow records in node-local SQLite. A per-node sidecar runs CICFlowMeter and the existing ML scorer in Python 3.12. The root `.dockerignore` allowlists the required build inputs. The copied Fabric shell scripts are normalized to LF inside the image because the source scripts are CRLF encoded; source files remain unchanged.

## Start the lab

From the repository root, use the PowerShell startup script so per-node auth credentials and one-time bootstrap tokens are prepared before Compose starts:

```powershell
.\scripts\start-ips.ps1
```

The node API and UI ports bind to loopback by default:

| Service | UI | API |
| --- | ---: | ---: |
| node-a | `http://127.0.0.1:13001` | `http://127.0.0.1:18081` (auth gateway) |
| node-b | `http://127.0.0.1:13002` | `http://127.0.0.1:18082` (auth gateway) |
| discovery/auth registry | Internal only | No host port |

Override node host ports with `NODE_A_UI_PORT`, `NODE_A_API_PORT`, `NODE_B_UI_PORT`, and `NODE_B_API_PORT`.

The first email account for each node requires the operator bootstrap token at `secrets/auth-bootstrap/<node-id>.token`. See `RUNNING_THE_PROJECT.md` for first-account setup. Regular accounts are approved by configured channel-admin organization consensus.

The discovery container is shared registry infrastructure expected by the existing KRAP3 startup code. It is not an IPS node and does not assign attacker, victim, or observer roles.

## Node identity and storage

Each node has `NODE_ID`, `ORG_ID`, and `ORG_NAME`. The entrypoint validates and persists the values in its own identity volume. The current KRAP3 Fabric startup script uses `ORG_NAME` to derive its local peer/orderer organization name; `ORG_ID` is metadata for the node integration boundary and is not yet consumed by the Fabric CLI.

Each node has distinct named volumes for its SQLite database, Fabric data/ledger, node identity, Suricata configuration, Suricata rules, and Suricata EVE output. The node image starts Suricata with AF_PACKET on `eth0`, validates the configuration before start, and starts the collector only after EVE output appears. A health check requires the KRAP3 API, Suricata main process, collector API, and capture-readiness checks.

The KRAP3 status API still reports process-level readiness. The collector's `GET /api/v1/fabric/status` reports ready only after local Fabric bootstrap verifies the participation channel, peer join, committed chaincode definition, and chaincode `Ping`. Compose health requires both checks. Ready status does not prove that a later transaction succeeded, that another node synchronized, or that traffic was blocked.

## Add a node

Add another service instance to `compose.ips-nodes.yml` using the shared `x-ips-node` template. Assign a unique `NODE_ID`, `ORG_ID`, `ORG_NAME`, loopback UI/API/collector host ports, and a new set of six node-specific volume names. Do not use `docker compose --scale` for this service: replicas would inherit duplicate identities and volume bindings. No attacker/victim/observer role is configured on a node.

The Docker bridge creates logical lab devices. It does not create separate physical LAN devices; each sensor sees traffic delivered to its own interface. Traffic addressed to another node requires routing or mirroring to be visible there.

## EVE and inspection API

The collector listens on port `8091`, published on loopback as `18083` for node-a and `18084` for node-b. Protected reads require an approved email session; the unified UI forwards the session cookie. Health checks are public, `/api/v1/captured-flows` accepts only localhost sidecar traffic, and `/peer/v1/rule-updates` uses Ed25519/HMAC authentication.

- `GET /healthz` reports Suricata/capture/database readiness plus `ml_scorer` and `ml_load_error` status.
- `GET /api/v1/alerts?test_id=<id>` returns persisted alert records, including raw EVE JSON.
- `GET /api/v1/flows?limit=50` returns persisted Suricata flow records. Add `flow_id=<id>` to filter.
- `GET /api/v1/inspection?flow_id=<id>` returns `ALERT_MATCHED`, `INSPECTED_NO_ALERT`, or `INSPECTION_INCOMPLETE` based on local persisted EVE records.
- `POST /api/v1/captured-flows` accepts CICFlowMeter records from the local sidecar and stores them idempotently.
- `GET /api/v1/ml-decisions?limit=50&outcome=<value>` returns the local correlation/scoring outcome and prediction response.
- `GET /api/v1/rules/status` reports disabled state or the active ruleset loaded/failed counts.
- `POST /api/v1/rules/apply` accepts one explicitly approved **alert-only** rule. It is disabled by default. Enabling it requires per-node environment values `NODE_A_SURICATA_RULE_LIFECYCLE_ENABLED=true`, `NODE_A_SURICATA_RULE_APPROVAL_TOKEN`, and `NODE_A_SURICATA_RULE_APPROVER` (use the corresponding `NODE_B_...` values for node-b). Keep the token in an untracked secret environment file; do not put it in source, command history, or logs. The approval token must be at least 32 characters.

The apply route requires `X-Rule-Approval` to match the configured token and the JSON body to include the configured `approved_by`, an `approval_ref`, and one rule. It only accepts `alert` rules using the reserved local SID range 9000000–9999999. It runs `suricata -T` against a staged full rules file, writes atomically, performs the blocking `ruleset-reload-rules` command, and verifies the loaded-rule count increased by one with zero failures. Failed activation or verification restores the previous file and requires a verified rollback. SQLite records the approval reference, rule hash, outcome, and active counts; rule content and tokens are not logged. The route is disabled in the current Compose configuration. A controlled node-a alert-only apply/reload/operator-rollback was verified on 2026-12-01; see `TEST_RESULTS.md`. Rules are not generated automatically from experimental ML scores.

The local SID `99000001` rule raises an alert with action `allowed`; it is a narrow pipeline probe, not an attack detector and not a blocking rule. Check `TEST_RESULTS.md` for observed examples and claim limits.

Example PowerShell probe for node-a:

```powershell
curl.exe -i "http://127.0.0.1:13001/phase3-probe?ips_test_id=P3-MY-UNIQUE-ID"
```

Wait for the probe response, then query `/api/v1/alerts?test_id=P3-MY-UNIQUE-ID` on port `18083`. Use the returned `flow_id` to query `/api/v1/inspection?flow_id=<flow-id>`. For node-b, use ports `13002` and `18084`. Issue each command only after reviewing the previous command output.

The internal InspectionGate correlates measured CICFlowMeter features with closed Suricata EVE flows by normalized bidirectional tuple and overlapping time. A unique `INSPECTED_NO_ALERT` flow may call the loopback scorer on port 8092. A matching alert is stored as `ALERT_MATCHED` / `SUPPRESSED`; missing, ambiguous, or unhealthy inspection fails closed. Test IDs are extracted from EVE metadata or HTTP query parameters when present; general test-registry correlation remains unimplemented.

The node collector exposes `POST /api/v1/captured-flows` on port 8091 to the local sidecar. The scorer's `GET /healthz` and `POST /api/v1/score-flow` bind to loopback port 8092 inside that sidecar's shared network namespace and are not published to the host. The adapter calls only the existing pure `server.py::score_flow()` function. Results remain `SCORED_EXPERIMENTAL` with feature compatibility `NOT_VERIFIED`; no attack detection, rule update, Fabric commit, synchronization, or blocking is implied.

## Local Fabric record path

The node image includes IPS-owned Go CCAAS chaincode plus per-node bootstrap and transaction code. Bootstrap starts the local orderer/peer from the existing bundled Fabric tools, joins the participation channel, installs/approves/commits `ipsledger`, and requires a successful `Ping` before health reports Fabric ready. Each node uses its own `/app/blockchain/data` volume and organization identity.

Suricata alerts are summarized into a durable SQLite submission queue. The worker submits the record through the local chaincode, requires one valid Fabric `COMMITTED` event receipt, then reads the exact record back and checks its Fabric-assigned transaction ID. Verified rule apply/rollback results also enqueue local ledger records. The chaincode accepts `DETECTION_EVENT`, `RULE_APPLIED`, `RULE_IMPORTED`, and `RULE_ROLLED_BACK` records; it validates payload hashes and assigns transaction IDs from Fabric's `GetTxID()`.

- `GET /api/v1/fabric/status` reports local bootstrap readiness and queue counts.
- `GET /api/v1/fabric/records?record_id=<id>` reports queue status and the actual transaction ID when committed.
- `ledger_height` in this status response is the height observed at bootstrap, not a live counter.

An isolated two-node validation confirmed a benign Suricata probe alert reached the receiving node's local ledger, was read back with its Fabric transaction ID, and returned the same transaction ID on an idempotent retry. This does not imply signed cross-node synchronization. The peer outbox remains disabled and unwired; incoming peer updates stay pending until receiver-side approval, local rule verification, and a local ledger commit are connected. The local chaincode/orchestration is IPS-owned and is not the teammate repository implementation. The teammate license/provenance gate remains open; do not redistribute its bundled binaries without authorization.


## Peer update intake (Phase 7 partial)

`POST /peer/v1/rule-updates` on collector port 8091 verifies an Ed25519 manifest signature and a separate HMAC transport header, checks expiry/content hash/origin/version, persists replay nonces, deduplicates update IDs, and queues version gaps. Incoming rules are checked with `suricata -T` against a staged copy of the local ruleset. A valid rule remains `PENDING_APPROVAL`; a valid detection event remains `PENDING_LEDGER`. Responses always say `synced:false`, `NOT_APPLIED`, and `NOT_COMMITTED` because the reviewed Fabric commit adapter is not available.

Peer intake is off by default. To provision trust, create the node-specific trust directory under `/etc/ips-node/peers/` in that node's identity volume, place each peer's Ed25519 public key and 32-byte-or-longer HMAC key there, and write a trust JSON based on `integration/config/peer-trust.example.json`. An optional `endpoint` must resolve to the trusted peer's Compose service name and collector route. Set the node's `IPS_PEER_TRUST_FILE` to that path. Restrict HMAC key files to owner-only permissions (`0600` on Linux). Do not copy a private signing key into another node's trust directory. Compose and collector rebuilds do not provision keys or enable sync automatically.

The origin outbox is disabled unless `IPS_PEER_OUTBOX_ENABLED=true` and the node's own Ed25519 public key and key ID are configured. A reviewed Fabric adapter must call `enqueue_committed_peer_update(manifest, fabric_receipt)` after receiving its real local `COMMITTED` result. The manifest must carry the same `origin_fabric_transaction_id`, and its signature is verified against the configured local public key. The outbox persists one state per peer, retries with capped exponential backoff, and marks a peer `SYNCED` only after an HMAC-authenticated HTTP 200 response reports the matching update and peer IDs, `ACTIVE_VERIFIED` for a rule, `COMMITTED`, and a nonempty receiver transaction ID. Transport delivery and pending responses stay unsynced. Expired entries become `EXPIRED_NEEDS_REISSUE`; an adapter/operator must issue a fresh signed version. The current receiver only queues pending updates, and no Fabric adapter calls this hook, so the outbox is not active in the current runtime.

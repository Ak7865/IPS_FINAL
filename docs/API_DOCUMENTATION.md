# API Documentation (`IPS-Final`)

All browser/operator traffic reaches a node through the **Unified UI Proxy** on `http://127.0.0.1:<ui_host_port>` (`13001` for `node-a`, `13002` for `node-b`, `13003` for `node-c`).

---

## Security & Session Model

- **Authentication:** Unauthenticated requests to `/api/*` (except `/api/auth/login`, `/api/auth/register`, `/api/auth/me`) and `/collector/*` fail closed with `401`.
- **Session Cookies & CSRF:** Login via `/api/auth/login` issues per-node cookies (`ips_session_<node_id>` as `HttpOnly` and `ips_csrf_<node_id>`, e.g., `ips_session_node_a` / `ips_csrf_node_a`) so concurrent browser sessions across `127.0.0.1:13001`, `:13002`, and `:13003` never overwrite each other. State-changing `POST` routes require matching `X-CSRF-Token` header and same-origin `Origin`/`Referer`.
- **Channel Consensus:** New non-bootstrap registrations start in `PENDING` state until approved by channel admin quorum via `/api/auth/approve` (`2/2` for 2 nodes, `3/3` for 3 nodes).

---

## Authentication Endpoints (Unified UI Proxy -> `auth_gateway.py`)

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/healthz` | Public | Proxy / gateway liveness check |
| `GET` | `/api/auth/me` | Session/Public | Current authenticated user, organization, and CSRF token |
| `GET` | `/api/auth/context` | Session | Current node ID, role, channel ID, and quorum info |
| `GET` | `/api/auth/channels` | Session | Available KRAP3 channels and consensus membership |
| `GET` | `/api/auth/pending` | Session | Pending registration / approval requests across channel peers |
| `POST` | `/api/auth/register` | Public | Register a new email operator account (enters `PENDING` quorum approval) |
| `POST` | `/api/auth/login` | Public | Authenticate email + password, set node-scoped `ips_session_<node_id>` and `ips_csrf_<node_id>` cookies |
| `POST` | `/api/auth/approve` | Admin Session + CSRF | Cast approval/rejection vote for a pending user (`email`, `decision`) |
| `POST` | `/api/auth/logout` | Session + CSRF | Terminate session |

---

## IPS Sensor, Collector & Fabric Endpoints (`/collector/*` Proxy -> `eve_collector.py`)

All `/collector/*` browser/operator endpoints are proxied through `:3001` -> `:8091` with session + CSRF enforcement on `POST`.

### Read Endpoints (`GET`)

| Proxy Path | Query Params | Description |
| --- | --- | --- |
| `/collector/healthz` | — | Collector health status |
| `/collector/api/v1/alerts` | `limit` | Recent Suricata alerts stored in SQLite |
| `/collector/api/v1/flows` | `limit` | Observed bidirectional flows from Suricata/CICFlowMeter |
| `/collector/api/v1/inspection` | `limit` | Combined inspection summary (alerts, flows, suppression, ML stats) |
| `/collector/api/v1/ml-decisions` | `limit` | Flow decisions from ML scorer (`SCORED_EXPERIMENTAL`, `SUPPRESSED_BY_SURICATA_ALERT`) |
| `/collector/api/v1/role` | — | Current node runtime role (`ips`, `victim`, `observer`, `attacker`) and lab victim port (`8095`) |
| `/collector/api/v1/rules/status` | — | Suricata loaded/failed rule counts and lifecycle status |
| `/collector/api/v1/rules/proposals` | — | Candidate Suricata rules generated from alerts or ML decisions |
| `/collector/api/v1/fabric/status` | — | Hyperledger Fabric readiness, channel (`ipsnodechannel`), chaincode (`ipsledger`), ledger height |
| `/collector/api/v1/fabric/submissions` | `limit` (1-200) | Outbox/ledger submission statuses and real Fabric `transaction_id` values |
| `/collector/api/v1/fabric/records` | `record_id`, `verify=1` | Queries Fabric `ipsledger` state; `verify=1` verifies live ledger readback (`ledger_verified: true`) |
| `/collector/api/v1/peer-updates` | — | Inbound `received` and outbound `outbox` signed cross-node rule updates |

### Write / Control Endpoints (`POST`, Session + CSRF Required)

| Proxy Path | Additional Header | Request Body | Behavior |
| --- | --- | --- | --- |
| `/collector/api/v1/role` | `X-CSRF-Token` | `{"role": "victim"}` | Updates node runtime role (`ips`, `victim`, `observer`, `attacker`) in SQLite |
| `/collector/api/v1/rules/propose` | `X-CSRF-Token` | `{"evidence_type": "SURICATA_ALERT", "evidence_id": "..."}` | Generates candidate Suricata rule proposal (`PROPOSED`) |
| `/collector/api/v1/rules/apply` | `X-CSRF-Token`, `X-Rule-Approval` | `{"rule": "...", "approved_by": "...", "approval_ref": "..."}` | Validates via `suricata -T`, reloads Suricata, commits `RULE_APPLIED` to Fabric, queues signed peer update if enabled |
| `/collector/api/v1/rules/rollback` | `X-CSRF-Token`, `X-Rule-Approval` | `{"update_id": "...", "approved_by": "...", "approval_ref": "..."}` | Rolls back applied rule, reloads Suricata, commits `RULE_ROLLED_BACK` to Fabric |
| `/collector/api/v1/peer-updates/approve` | `X-CSRF-Token` | `{"update_id": "..."}` | Operator approval applying a verified `PENDING_APPROVAL` peer rule update locally and committing `RULE_IMPORTED` to Fabric |

---

## Internal Container-to-Container Endpoints (Port `8091`)

- `POST /api/v1/captured-flows` — Used by the attached `*-flowmeter` container (`network_mode: service:<node>`) to submit extracted bidirectional flow records for Suricata-first suppression and ML scoring.
- `POST /peer/v1/rule-updates` — Used between IPS nodes on `ips-node-bridge` for signed peer rule synchronization. Requires valid HMAC transport authentication, Ed25519 signature from `trust.json`, monotonic sequence check, and non-replayed `update_id`.

---

## Lab Victim HTTP Surface (Port `8095` -> Host `18091` / `18092` / `18093`)

Safe loopback lab responder handled by `eve_collector.py` (`LabVictimHandler`):
- `GET` / `POST` on `/`, `/healthz`, `/api/Challenges`, `/api/Products`, `/api/Users`, `/phase3-probe`, `/rest/user/login`, and `/api/BulkExport` (`POST` payload probe used by bounded ML anomaly testing without matching Suricata rules)
- Used only by bounded simulator/bot traffic inside the isolated lab so Suricata and CICFlowMeter observe real TCP/HTTP packets across `eth0`.

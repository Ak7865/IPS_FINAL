# Detection, Rule Lifecycle & Cross-Node Sync Workflow

## 1. Two-Stage Detection Pipeline (Suricata First, ML Second)

```text
Network Packet on eth0 (Docker Node Interface)
   ├──► Suricata 8.0.8 (--af-packet=eth0)
   │       └─ Alert match (e.g., SID 99000010 / 99000011 SQLi probes)
   │             └─ /var/log/suricata/eve.json
   │                   └─ eve_collector.py
   │                         ├─ Persists alert + suricata_flow_id in SQLite
   │                         └─ Submits detection metadata to Hyperledger Fabric (ipsledger)
   │
   └──► CICFlowMeter Sidecar (cicflowmeter-python)
           └─ Extracts bidirectional flow features
                 └─ POST /api/v1/captured-flows -> eve_collector.py
                       ├─ Gate check: Does Suricata already alert on this suricata_flow_id / 5-tuple?
                       │     ├─ YES -> Status PROCESSED, Outcome SUPPRESSED_BY_SURICATA_ALERT (no duplicate ML event)
                       │     └─ NO  -> Scores flow with per-node ML service (RF + XGBoost)
                       │                └─ ml_status: SCORED_EXPERIMENTAL (feature_compatibility: NOT_VERIFIED)
                       └─ Persists outcome in observed_flow_decisions (SQLite)
```

---

## 2. Suricata Alerting Rules (`phase3-probe.rules`)

Lab probe rules loaded into `/var/lib/ips-node/suricata/rules/phase3-probe.rules`:
- `SID 99000001` — TCP lab probe (`/phase3-probe`)
- `SID 99000010` — HTTP/TCP SQLi `UNION SELECT` probe on lab victim port
- `SID 99000011` — HTTP/TCP SQLi `OR 1=1` probe on lab victim port
- `SID 99000012` — HTTP/TCP SQLi `'1'='1` probe on lab victim port
- `SID 99000020` — HTTP Brute Force login probe (`POST /rest/user/login`, threshold `5` in `30s` by source IP)
- `SID 99000021` — HTTP DoS/DDoS high-rate probe (`GET /api/Challenges`, threshold `10` in `10s` by destination)

All alerts remain non-blocking (`alert` action).

---

## 3. Adaptive Candidate Rule Proposal & Lifecycle

Operators can derive candidate rules directly from real observed alerts or ML flow decisions:
1. **Propose Candidate Rule (`POST /collector/api/v1/rules/propose`)**:
   - Generates a bounded alert-only Suricata rule (`SID >= 9100000`), computes `rule_sha256`, and records it with status `PROPOSED` in SQLite (`rule_proposals`).
2. **Apply & Reload (`POST /collector/api/v1/rules/apply`)** *(requires `SURICATA_RULE_LIFECYCLE_ENABLED=true` and `X-Rule-Approval` header)*:
   - Fail-closed syntax validation with `suricata -T` before writing to managed ruleset.
   - Atomically appends rule and triggers live `suricatasc` `ruleset-reload-nonblocking`.
   - Verifies loaded/failed rule counts (`ACTIVE_VERIFIED`); automatically rolls back if validation or reload fails.
   - Commits rule version + hash (`RULE_APPLIED`) to Hyperledger Fabric (`ipsledger`).
3. **Rollback (`POST /collector/api/v1/rules/rollback`)**:
   - Restores prior rule baseline, reloads Suricata via Unix socket, and records `RULE_ROLLED_BACK` on Fabric.

---

## 4. Signed Cross-Node Peer Synchronization (`rule_sync.py`)

When peer trust (`/etc/ips-node/peers/trust.json`), Ed25519 signing keys, and `IPS_PEER_OUTBOX_ENABLED=true` are configured:
1. Origin node commits rule change to `ipsledger` and enqueues signed envelope (Ed25519 signature + transport HMAC + anti-replay sequence/nonce + `origin_fabric_transaction_id`).
2. Origin delivers signed update to trusted peers (`POST /peer/v1/rule-updates`).
3. Receiving node verifies HMAC, Ed25519 signature, truststore membership, rule validation, and replay protection:
   - Fail-closed rejection on invalid signature, untrusted peer, or replay.
   - If `IPS_PEER_AUTO_APPLY_TRUSTED=true` (or via manual operator `POST /collector/api/v1/peer-updates/approve`), receiver validates with `suricata -T`, reloads Suricata, commits `RULE_IMPORTED` to Fabric (producing `receiver_fabric_transaction_id`), and marks both receiver and origin outbox `SYNCED`.

---

## 5. Ledger Audit & Readback Integrity

Every detection submission and rule lifecycle event persisted to Fabric stores `transaction_id`, `record_id`, and `status` in SQLite `fabric_submissions`.
Calling `/collector/api/v1/fabric/records?record_id=...&verify=1` queries live `ipsledger` chaincode state and compares the returned `record_hash` / payload against local state (`ledger_verified: true`).

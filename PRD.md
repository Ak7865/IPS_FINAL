# PRD — KRAP3 Adaptive IPS Docker MVP

## Goal
Demonstrate a two-node Docker IPS lab with real traffic detection, the existing ML service, validated Suricata rules, and signed rule-update exchange.

## Attacks to demonstrate
DoS, DDoS, brute force, and SQL injection (SQLi), using the existing attacker application `.exe` only against the authorized isolated lab target.

## Components
- Each Docker container is one logical IPS node; multiple processes run inside each node container.
- Each node has KRAP3 API/dashboard, Suricata, local rule manager, sync agent, database, and its own independent Hyperledger Fabric network/ledger.
- Existing ML service/model must be preserved and integrated, not replaced or retrained.
- Teammate's GitHub code must be reviewed, pinned to a commit, license-checked, and integrated without overwriting the original.
- Preserve attacker `.exe` and source; record version and SHA-256.

## Requirements
1. Start node-a and node-b with unique NODE_ID/ORG_ID and separate persistent volumes.
2. Use a Docker bridge for initial inter-node traffic.
3. Persist actual Suricata alerts.
4. Suricata-alerted flow: persist and skip ML for that same flow.
5. Non-alerted flow: send documented flow features to existing ML service.
6. Rule lifecycle: candidate → validate → approve → atomic install → reload → verify → record → sync.
7. Receiver verifies signed manifest, origin, hash, version, replay status, policy, and local Suricata syntax before applying.
8. Each node records its own local/imported update in its own Fabric ledger. No shared/merged ledger.
9. UI distinguishes detected, validated, applied, synced, and blocked. “Blocked” requires independent enforcement evidence.

## Acceptance
Two healthy nodes; events persisted; four attack categories have test evidence; duplicate ML submission avoided; invalid rules fail closed; one approved rule update is verified and exchanged; each node records it locally.

## Non-goals
Public internet deployment, automatic unreviewed blocking, replacing ML model, merging Fabric ledgers, or claiming alerts equal prevention.

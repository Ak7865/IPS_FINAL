# Implementation Plan

1. **Inventory:** isolate workspace; record KRAP3, ML endpoint/schema/model hashes, teammate repo URL/commit/license, attacker EXE version/SHA-256. Back up before edits.
2. **Compose:** build one node image; start node-a/node-b with unique IDs, separate volumes, bridge network, health checks.
3. **Detection:** verify Suricata capture; persist real alerts; prevent duplicate ML submission; send only documented features for non-alerted flows to existing ML.
4. **Rules:** implement validation, approval, atomic install, reload, active verification, rollback. No automatic ML rule deployment.
5. **Fabric:** verify separate Fabric network/ledger inside each node.
6. **Sync:** signed/versioned manifest; verify trust/hash/version/replay/policy/local syntax; apply safely; record import in receiving node's own ledger; test reconnect reconciliation.
7. **Attack evidence:** use attacker `.exe` on authorized lab target for DoS, DDoS, brute force, SQLi. Record test ID, time, target, expected/observed detection, rule/sync status, evidence, and whether blocking was independently verified.
8. **Presentation:** clean startup; show node health, four attack events, one rule lifecycle, one signed sync, and each node's local ledger. State limitations honestly.

**Deadline priority:** two healthy nodes → real Suricata events → ML integration → four attack evidence records → one validated rule → one signed sync → extra features.

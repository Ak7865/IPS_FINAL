# Final Integration & Verification Report (`IPS-Final`)

**Workspace:** `c:\Users\ah076\OneDrive\Desktop\IPS-Final`  
**Compose Project:** `ips-final` (`node-a`, `node-b`, `node-c` + attached `*-flowmeter` sidecars + `discovery`)  

---

## 1. Preserved Original Deliverables (SHA-256)

| Artifact | Purpose | SHA-256 |
| --- | --- | --- |
| `attack_simulator/dist/IPS_Attack_Simulator.exe` | Original preserved simulator EXE (untouched) | `5F9EBE0B9B39A16699B085B83348FF31BE0A7430CFB0C11173AB10A25E46151D` |
| `attack_simulator/docker-lab-build/artifact/IPS_Attack_Simulator.exe` | Rebuilt Docker-lab simulator EXE (`--headless` + lab victim presets) | `EA7B899193A6EBBA3ECA6821846FB16DA688FBDA289352EBC0D20BDC95544B6B` |
| `ml/models/binary/binary_random_forest.joblib` | Preserved original binary Random Forest model | `F506314FE8237A63CE25358413F634B6F03BDF4CF1AFF008E306C881FC92E8D2` |
| `ml/models/binary/binary_xgboost.json` | Preserved original binary XGBoost model | `DE7567FF0F6426DC54827885EB17DBE7CCDAB5AA4994F03D906C9402C7188D31` |

Original teammate KRAP3 Go/Fabric code (`teammate/krap3-docker/`), UI (`krap3/web/index.html`), and teammate bot scripts (`teammate/bot/attackSimulator/`) were preserved without destructive modification.

---

## 2. Live End-to-End Verification Results

### A. Multi-Node Stack & PowerShell Management
- **3-Node Healthy Boot (`.\scripts\start-all.ps1`):** `ips-final-discovery-1`, `ips-final-node-a-1`, `ips-final-node-b-1`, `ips-final-node-c-1`, and all three `*-flowmeter` containers booted cleanly (`Command exited with code 0`).
- **Node Start/Stop (`start-node.ps1` / `stop-node.ps1`) & Isolation:** Verified targeted per-node start/stop and clean project scoping under `-p ips-final`.
- **Docker-Lab Simulator EXE (`IPS_Attack_Simulator.exe`):** Headless CLI execution and `.\scripts\run-attack.ps1 -VictimNode node-b -Mode sqli` completed cleanly (`exit code 0`).

### B. Security Gateway, Authentication & Consensus (`Tests C & J`)
- Unauthenticated `/api/*` and `/collector/*` browser requests failed closed (`PASS`).
- Operator registration, multi-node channel admin consensus approval, login session/CSRF gating, rejection, and logout verified live (`PASS`).

### C. Dynamic Node Roles & Two-Stage Detection + Fabric Readback (`Tests D, E, F, H`)
- **Dynamic Roles:** Live role switching (`POST /collector/api/v1/role`) across `victim` / `observer` / `ips` verified (`PASS`).
- **Suricata + Real Fabric Transaction & Readback:**
  - Bounded SQLi simulation against `node-b` (`127.0.0.1:18092` -> `172.22.0.1:8095`) triggered **6 live Suricata alerts** on `node-b`, including `IPS Lab SQLi UNION SELECT probe` (`SID 99000010`) and `IPS Lab SQLi OR 1=1 probe` (`SID 99000011`).
  - Verified live Hyperledger Fabric ledger readback (`GET /collector/api/v1/fabric/records?...&verify=1`):
    - Record ID: `detection-f34d3a533c1009aea4b791cdd1b7de3987cd40fc822bc03d2e97eb3873739e99`
    - Fabric TxID: `3c12dc3bae6f5d957323c40a2dd9ed08d8ee3901ac4d562dc8a35dd1e271cdf2`
    - `fabric_ledger_verified: true`
- **Candidate Rule Proposal:** `POST /collector/api/v1/rules/propose` generated bounded alert proposal `SID 9103413` (`status: "PROPOSED"`, `proposal_id: "8bcf2ed1aecbdd48331abea8ba64837148a6a03bd47d1eb989c8b1e3fece74ee"`).
- **CICFlowMeter + Per-Node ML Scoring:**
  - Headless simulator `normal` traffic + bounded `teammate/bot/attackSimulator/Ddos.py` wrapper completed cleanly (`bot_ddos_completed: true`).
  - `node-a` recorded `50` Suricata flows and `50` ML flow decisions, including `7` `SCORED_EXPERIMENTAL` decisions (`feature_compatibility: "NOT_VERIFIED"`).

### D. Rule Lifecycle & Signed Cross-Node Sync (`Tests G & I`)
- Enabled temporary lab override with Ed25519 signing keys and shared transport HMAC between `node-a` and `node-b`:
  - **Origin Apply & Fabric Commit (`node-a`):** `SID 9000777` validated via `suricata -T`, reloaded via Unix socket (`apply_status: "ACTIVE_VERIFIED"`), and committed to `ipsledger` (`origin_fabric_tx_id: "5b4d8461b1a49a54450c857e9d721041af46fba1dafb9599d9273f37224d26a0"`).
  - **Cross-Node Signed Sync & Receiver Fabric ACK (`node-b`):** Receiver verified HMAC + Ed25519 + replay sequence, validated rule, reloaded Suricata (`loaded_rules: 4 -> 5`, `failed_rules: 0`, `sid_9000777_active_on_node_b: true`), committed `RULE_IMPORTED` (`receiver_fabric_tx_id: "8ba9b971d84aac310e64b8f208fb93652a4daeae788739edce0aa0dc6d62b7af"`), and updated outbox/receiver status to `"SYNCED"`.
  - **Rollback Verification (`node-a`):** `POST /collector/api/v1/rules/rollback` restored baseline rules (`rollback_status: "ROLLED_BACK"`, `rollback_verified: true`).
  - Restored default disabled lifecycle/outbox configuration afterward (`SURICATA_RULE_LIFECYCLE_ENABLED=false`).

---

## 3. Unit, Regression & Cluster Health Suites (Latest Observed Runs)

- **IPS-Final Python Suite (`python -m unittest discover -s tests`):** `Ran 98 tests in 33.480s - OK` (0 failures, 0 skips).
- **CICFlowMeter Suite (`pytest cicflowmeter-python\tests -q`):** `78 passed in 27.13s`.
- **Live Stack & Fabric Verification (`.\scripts\status.ps1` & `.\scripts\start-fabric.ps1`):**
  - `ips-final-discovery-1`: healthy
  - `node-a`: healthy, `node-a-flowmeter` Up, `Suricata collector=ready; ML scorer=ready`, `channel=ipsnodechannel chaincode=ipsledger ready=True height=5`
  - `node-b`: healthy, `node-b-flowmeter` Up, `Suricata collector=ready; ML scorer=ready`, `channel=ipsnodechannel chaincode=ipsledger ready=True height=10`
  - `node-c`: healthy, `node-c-flowmeter` Up, `Suricata collector=ready; ML scorer=ready`, `channel=ipsnodechannel chaincode=ipsledger ready=True height=3`

---

## 4. Disclosed Limitations & Non-Claims

1. **Logical Multi-Node Topology:** Docker containers `node-a`, `node-b`, and `node-c` simulate distinct organizations on one Windows host over Docker bridge network `ips-node-bridge`; they are not separate physical machines.
2. **Detection-Only Suricata (No Packet Blocking):** Suricata runs in non-blocking IDS inspection mode (`--af-packet=eth0`). Live traffic dropping or firewall blocking is **not** claimed.
3. **Experimental ML Output:** Live CICFlowMeter feature alignment with CICIDS2017 remains `"NOT_VERIFIED"`; all ML scores carry `ml_status: "SCORED_EXPERIMENTAL"`.
4. **No Suricata->ML Suppression Observed on `node-b` During E2E Script Run:** During the short SQLi burst in `run_e2e_tests.py`, `node_b_ml_suppression_count` read `0` (before `node-b-flowmeter` flushed an inactive flow timeout covering those packets); Suricata->ML suppression logic is covered by unit tests in `tests/test_flow_gate.py`.

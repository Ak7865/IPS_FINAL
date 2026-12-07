# Known Issues and Blockers

**As of:** 2026-12-01. Phase 3's scorer boundary and Phase 4 experimental scoring evidence are recorded in `TEST_RESULTS.md`; remaining issues are listed below.

## Resolved in Phase 3

1. **Per-node Suricata capture and EVE persistence.** The new node image pins Suricata 8.0.8, captures on each node's `eth0`, and persists actual alert and completed-flow EVE records in node-local SQLite. The existing external forwarder remains separate and unchanged.
2. **InspectionGate-to-scorer boundary.** The collector joins measured CFM flows to closed Suricata EVE flows; only a unique `INSPECTED_NO_ALERT` outcome invokes the loopback scorer. An alert-matched flow is persisted as `SUPPRESSED`; incomplete or ambiguous inspection fails closed.

## Remaining integration blockers

1. **Simulator ML inputs are synthetic.** `attack_simulator/modules/simulators.py` posts hand-authored category feature profiles directly to `/flow`. These values are not actual extracted features for the traffic sent to the target. They cannot be reported as observed-traffic detection evidence.
3. **Former hard-coded credential in simulator source.** The source assignment was removed and the legacy report now requires `NODE_TOKEN` from the environment. The preserved Windows `.exe` was not modified and may retain its original embedded value. Rotate/revoke the old credential through its owner; no external rotation was performed here.
4. **ML feature parity is not yet fully verified.** The model training scripts use the 11 selected CIC-IDS2017 CSV columns directly. Phase 4 now preserves the observed destination port, uses transport payload totals for the forward/backward length and Flow Bytes/s model inputs, recalculates packet rates from counts/duration, and matches the source CSV's integer Down/Up Ratio. The full raw CSV scan confirmed that ratio encoding for 2,830,743 rows. A published reproducibility analysis reports that the original `_ISCX.csv` generator was an earlier CICFlowMeter version absent from available source; UNB says it has no file-level CSV/PCAP mapping. Exact parity requires independent training-pipeline provenance or an explicitly reviewed substitute baseline. Keep scores experimental.
5. **Single central API/storage.** Existing API writes a shared JSONL event file and blocked-IP JSON on the host. Node-local persistence, data isolation, and per-node API instances remain unimplemented in that path.
6. **Three fixed node credentials.** Current `/flow` and `/suricata` handling requires token hashes for `NODE_A`, `NODE_B`, and `NODE_C`; this conflicts with a configurable two-node-first N-node design.
7. **Rule lifecycle is verified only for one controlled alert-only rule.** The node collector has a disabled-by-default, approval-gated lifecycle with staged syntax validation, atomic replace, blocking reload, active count/failure check, audit, and rollback. Twenty lifecycle, two handler, and four rule-config tests passed. A live node-a apply/reload/operator rollback returned counts 1→2→1 with zero failed rules. This does not establish automatic rule generation, peer activation, Fabric recording, or blocking. The separate legacy helper still uses append/truncate operations and must not be used for rule changes.

8. **Fabric completion is unproven.** The Python `blockchain_sync` is a stub and API health reports submission pending. JSONL is not a ledger transaction.
9. **Fabric teammate provenance is absent.** Local `krap3-docker/` has no remote URL, pinned commit, or license. Its README describes shared-channel behavior; independent Fabric networks and ledger records for every node require verification. No chaincode source was found.
10. **Original prototype still lacks named volumes.** `krap3-docker/docker-compose.yml` has no volume declarations and its README places state inside container filesystems. The new `compose.ips-nodes.yml` has distinct per-node database, Fabric, identity, Suricata config/rule, and EVE volumes; the database and EVE volumes are populated by the current runtime, while the other scopes are reserved for later phases.
11. **Runtime role behavior is not implemented.** The new node services set identities only and do not set attacker/victim/observer roles, but test dispatch and role attribution remain future work. Adding a node currently requires a service stanza with unique ports and volumes; `docker compose --scale` would duplicate identity configuration.
12. **Docker package build needs review.** `krap3-docker/build-package.sh` recursively removes its generated `dist` directory. Do not invoke it until the exact deletion target is reviewed and a verified backup exists.
13. **KRAP3 transaction IDs need verification.** The inspected Go ingest endpoint computes a `tx-<sha256(rawBody)>` string and persists it in SQLite before returning it as `blockchain_tx_id`; the mesh creates timestamp-derived IDs such as `tx-sync-*`. These are application identifiers. No actual Fabric commit response was established in those paths.
14. **KRAP3 rule import bypasses the required lifecycle.** Inspected sync paths insert missing rules into SQLite and regenerate the local rules file without a demonstrated signature check, Suricata syntax test, reload/active verification, or rollback. Reuse needs a guarded adapter or remediation after source/license review.
15. **Container observer visibility is limited by bridge topology.** Each node's sensor observes traffic delivered to its own `eth0`. A peer receives event/update manifests; packet observation of another node's traffic needs explicit routing/mirroring.
16. **Legacy documentation overstates behavior.** `README.md` describes Fabric auto-sync and newly generated rules becoming active across all nodes; the Python Fabric hook is explicitly a stub, and the local KRAP3 HTTP path does not show a Fabric commit response. Treat README/Kali demo steps as historical prototype instructions until each claim has current test evidence.
17. **Fabric integration is process-level only in Phase 2.** Each node starts its own checked-in peer/orderer processes and stores their files under distinct volumes. No channel, chaincode, committed transaction, teammate implementation, or real transaction ID was exercised.
18. **Original Fabric shell scripts are CRLF encoded.** Their copied image versions are normalized to LF; this fixed the generated config filename and allowed both node peers/orderers to start. The source files in `krap3-docker/` remain unchanged.

## Phase 3/4 gate and scorer limits

- The local probe rule (SID `99000001`) is a narrow HTTP alert signature with action `allowed`; it is not an attack rule and does not block.
- CFM-to-EVE correlation uses normalized bidirectional transport tuples and overlapping time windows; general test-registry correlation is still not implemented. The collector extracts a test ID from EVE metadata or HTTP query parameters when present.
- Collector health checks the Suricata process, configured interface existence, EVE file, and SQLite availability. It does not independently prove capture of every possible traffic path.
- CICFlowMeter feature compatibility with the model's exact training generator remains `NOT_VERIFIED`. ML outputs are `SCORED_EXPERIMENTAL`, not validated detection results.
- The feature adapter's four unit tests passed. After rollout, both nodes and scorer health checks were ready, and one fresh benign flow reached the updated scorer. Ten pre-refresh no-alert rows lacking the new payload fields remain `SCORER_ERROR` / `RuntimeError` in node-a's persistent database; no cleanup was performed.
- Twenty-three no-alert rows were recorded as `SCORER_ERROR` during the scorer sidecar's first startup race, before the worker readiness retry fix. The persistent rows remain for audit; subsequent fresh scoring and alert suppression passed.

## Teammate and attack application risks

- Attacker bot submodule `tools/teammate-idsProject` is dirty, and the parent repo has no `.gitmodules` mapping for that gitlink. Local branch is `main`, pinned `HEAD` is `cca1219ddaf278b94a353f4eac82e8083d53ef6c`, and local changes must remain intact.
- The pinned bot repo has no `LICENSE` or `requirements.txt`; its README documents `requests`. License approval is unresolved before code redistribution/integration.
- Main simulator has controlled DoS, SQLi, brute force, and normal modes. DDoS source appears only in the separate teammate bot directory; no DDoS integration or bounded end-to-end evidence exists.
- The main attacker source has no observed unique test ID/reporting contract to the monitoring API. Correlation and test outcome tracking remain required.
- The `.exe` is a Windows PyInstaller artifact. No Linux-container execution path was established. Preserve the original executable and use a Windows host integration boundary.

## Workspace state

- Several source files and runtime event data were modified before this phase. See `PROJECT_INVENTORY.md` for the baseline list. Do not discard or overwrite them.
- `.env` and `.env.local` presence was checked without reading values. Keep secret values out of all tracker files.
- Root `tests/` now contains the flow-gate and feature-profile tests; CICFlowMeter tests remain under its tool subtree.


## Earlier Phase 5-9 implementation checkpoint (2026-12-01; later live rule evidence supersedes the Phase 5 status below)

- At this checkpoint Phase 5 had 15 isolated lifecycle tests and candidate-only validation; live Suricata update/reload evidence was added later and is summarized in issue 7 above.
- Phase 6 remains process-only; there is no verified local Fabric submission response or real transaction ID.
- Phase 7 receiver is disabled unless a per-node trust file is provisioned and keeps accepted rules/events pending. A durable outbound retry outbox is implemented and tested but disabled; it has no caller until a Fabric adapter supplies a real commit receipt. The receiver does not install incoming rules or write Fabric, so it cannot yet return a valid commit-backed ACK or mark an update synchronized.
- The source-embedded simulator API credential was removed from `attack_simulator/modules/simulators.py`; `NODE_TOKEN` must be configured externally. The original `.exe` is unchanged. Rotate/revoke the former credential through its owner; no external rotation was performed here.
- Phase 8 bot integration is blocked by teammate license/provenance and the absence of an authorized victim service plus a reviewed bounded dispatch/result contract.
- Phase 9 attack tests were not run. No target app, detection outcome, blocking evidence, Fabric commit, or end-to-end peer sync is claimed.

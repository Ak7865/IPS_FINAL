# Test Results

## Phase 0 — 2026-11-30

- **Result:** Inventory/documentation review only. No application test, unit test, build, Docker command, Suricata command, model inference, GUI launch, or attack traffic was run.
- **Evidence:** Read repository docs/source/config/manifests and inspected Git status, file paths, artifact metadata, and SHA-256 hashes. See `PROJECT_INVENTORY.md`.
- **Claim boundary:** This provides no evidence that the UI, API, models, Suricata, Fabric, Docker, attack simulator, rule lifecycle, or peer synchronization works at runtime.

## Phase 1 — 2026-11-30

- **Result:** Architecture and interface review only. Updated target design, API proposal, component boundaries, and decision records from inspected docs/source.
- **Evidence:** Current central API flow/alert behavior, KRAP3 SQLite and HTTP/SSE paths, local `blockchain_tx_id` derivation, Compose topology, model feature schema, attacker source, and teammate bot metadata were inspected and documented.
- **Runtime verification:** None. No tests, model inference, Docker build/start, Suricata packet capture, Fabric transaction, peer sync, or attack traffic was run.

## Existing repository test report (inherited, not revalidated)

`docs/TEST_REPORT.md` contains repository-authored test notes. It marks several source-level checks verified and lists live Suricata EVE forwarding, live CICFlowMeter-to-ML, browser UI, desktop GUI, and EXE launch as unverified or requiring live lab/desktop execution. Its commands/results were not re-run during Phases 0–2. Consult that file directly before interpreting its claims.

## Phase 2 — 2026-11-30

- **Environment:** Docker 29.0.1; Docker Compose v2.40.3-desktop.1; Docker Desktop server available.
- **Compose validation:** `docker compose -p ips-phase2 -f compose.ips-nodes.yml config --quiet` — exit 0.
- **Image build:** `docker compose -p ips-phase2 -f compose.ips-nodes.yml build` — exit 0; `ips-lab-node:phase2` and `ips-lab-discovery:phase2` built.
- **Build context:** root `.dockerignore` allowlists the new node wrapper plus the existing KRAP3 binary, Fabric binaries/scripts, and web UI. Model files, attacker executables, local environment files, and unrelated source are excluded from the node build context. Rebuild with the allowlist — exit 0.
- **Startup/final health:** `docker compose -p ips-phase2 -f compose.ips-nodes.yml up -d` — exit 0. `docker compose -p ips-phase2 -f compose.ips-nodes.yml ps --format "{{.Name}} {{.Service}} {{.State}} {{.Health}}"` reported discovery, node-a, and node-b as `running healthy`. Published node API/UI and discovery ports were bound to `127.0.0.1`.
- **Node status:** `docker exec ips-phase2-node-a-1 curl -fsS http://127.0.0.1:8080/api/status` and the equivalent node-b command returned the expected `orgName` (`NodeA`/`NodeB`), `registered:true`, `ordererRunning:true`, and `peerRunning:true`.
- **Dashboard:** `docker exec ips-phase2-node-a-1 curl -fsSI http://127.0.0.1:3000/` and the equivalent node-b command both returned HTTP 200.
- **Bridge:** `docker exec ips-phase2-node-a-1 curl -fsS http://node-b:8080/api/status` and `docker exec ips-phase2-node-b-1 curl -fsS http://node-a:8080/api/status` both returned HTTP success and the other node's status.
- **Identity/storage:** `docker exec ips-phase2-node-a-1 cat /etc/ips-node/identity.json` and node-b returned distinct identities (`node-a`/`org-node-a`, `node-b`/`org-node-b`). `docker inspect ips-phase2-node-a-1 ips-phase2-node-b-1 --format '{{.Name}} {{range .Mounts}}{{.Name}}={{.Destination}};{{end}}'` showed five distinct named volumes per node for database, Fabric data, identity, Suricata config, and Suricata rules. SQLite queries `docker exec ips-phase2-node-a-1 sqlite3 /app/database/krap3.db 'select org_name from organizations'` and the node-b equivalent returned only `NodeA` and only `NodeB`, respectively. Peer files existed under each node's separate Fabric volume.
- **Lifecycle:** `docker compose -p ips-phase2 -f compose.ips-nodes.yml stop --timeout 30 node-a` — exit 0. `docker inspect ips-phase2-node-a-1 --format '{{.State.Status}} exit={{.State.ExitCode}} oom={{.State.OOMKilled}} restart={{.RestartCount}}'` reported `exited`, exit code 0, and no OOM. Logs showed the KRAP3 shutdown handler. `docker compose -p ips-phase2 -f compose.ips-nodes.yml start node-a` — exit 0; node-a returned healthy with peer/orderer flags true using its persisted volumes.
- **Protected artifacts:** PowerShell `Get-FileHash -Algorithm SHA256` compared all five model artifacts and both attacker executables against `PROJECT_INVENTORY.md`; all seven hashes matched the Phase 0 baseline.
- **Startup defect/fix:** The initial runtime created a `crypto-config.yaml` filename with a trailing carriage return because the existing Fabric shell scripts are CRLF encoded. `cryptogen` could not open the expected path. The Dockerfile now strips CR from copied scripts inside the image. Both node peers/orderers started afterward; original `krap3-docker/` scripts were not edited.
- **Whitespace check:** `git diff --check` returned nonzero for new blank lines at EOF in the pre-existing modified `tools/cicflowmeter-python/src/cicflowmeter/flow_session.py` and `tools/cicflowmeter-python/tests/test_flow_session_packet_accounting.py`, with line-ending warnings for pre-existing dirty files. These files were not changed in Phase 2.
- **Claim boundary:** Phase 2 verifies image build, process readiness, API communication, distinct persistent mounts/database rows, and graceful stop/restart. It does not verify a Fabric channel, chaincode, transaction commit/ID, Suricata capture, EVE alert, ML inference, attack category, rule lifecycle, synchronization, or blocking. The Suricata volumes remain empty placeholders.

## Phase 3 — 2026-11-30

- **Sensor version/build:** Rebuilt the node image from Ubuntu 22.04 with Suricata `1:8.0.8-0ubuntu2` from the OISF stable PPA. The pin and package source are documented in `DECISIONS.md`; OISF's release notes identify 8.0.8 as a security release. This is an image build dependency, not a runtime package update. Sources: [Suricata 8.0.8 release](https://suricata.io/2026/10/29/suricata-8-0-8-released/) and [official Ubuntu installation guide](https://docs.suricata.io/en/suricata-8.0.5/install/ubuntu.html).
- **Compose/image:** `docker compose -p ips-phase2 -f compose.ips-nodes.yml config --quiet` and the Phase 3 image build completed successfully. The existing Compose project name was retained so its named volumes and node state remained attached.
- **Startup health:** node-a and node-b reported `running healthy`. Their health checks require the KRAP3 status API, the Suricata main process, and the collector's capture-readiness route. Suricata started with AF_PACKET on each container's `eth0`; the EVE `alert` and `flow` outputs write to each node's own persistent EVE volume.
- **Alert path on both nodes:** Sent a benign HTTP request to the explicit `/phase3-probe` path on each node with IDs `P3-GATE-NODE-A-20261130-01` and `P3-GATE-NODE-B-20261130-01`. Queried each node's local `/api/v1/alerts?test_id=...` and `/api/v1/inspection?flow_id=...`. Each returned a persisted real EVE alert with SID `99000001`, matching test ID, flow ID, `in_iface=eth0`, and `pkt_src=wire/pcap`; the gate returned `ALERT_MATCHED`. The alert action was `allowed`; the rule is alert-only.
- **No-alert path:** Queried node-a for Suricata flow `1522097517221579`. Its persisted EVE flow record had a populated `flow.end`, state `closed`, and no matching alert, so the gate returned `INSPECTED_NO_ALERT`. The observed EVE record's `flow.reason` was `shutdown`; this demonstrates the completed-flow branch, not an attack or a specific benign-request classification.
- **Incomplete path:** Queried node-a with `flow_id=unknown-flow`; with capture healthy and no processed closed-flow record, the gate returned `INSPECTION_INCOMPLETE` and did not claim detection.
- **Storage/routes:** Actual Suricata EVE alert and flow records are persisted in node-local SQLite. Read-only routes are `/api/v1/alerts`, `/api/v1/flows`, and `/api/v1/inspection`; `/healthz` reports capture readiness. No caller-supplied flow fields can create an inspection-complete result.
- **Claim boundary at this checkpoint:** On 2026-11-30, the node did not contain or call the ML scorer, so integrated suppression was still pending then. That historical status was superseded by the 2026-12-01 gate-to-scorer integration evidence below. No attack traffic, attack-category detection, rule install/reload, Fabric transaction, synchronization, or packet blocking was tested.

## Evidence still pending

For later phases, record exact command/date, node/test ID, traffic observation, ML response, rule validation/active status, actual Fabric transaction result/ID, peer acknowledgements, and independent blocking evidence. Do not report success from process launch or HTTP delivery alone.

## Phase 3/4 gate-to-scorer integration — 2026-12-01

- **Build and configuration:** `docker compose -p ips-phase2 -f compose.ips-nodes.yml build` completed for the node, CICFlowMeter/scorer, and discovery images. `docker compose -p ips-phase2 -f compose.ips-nodes.yml config -q` returned exit 0. The scorer uses Python 3.12 with `xgboost-cpu==3.4.1` in the flowmeter sidecar; the node's Suricata image remains Ubuntu 22.04 with Suricata `1:8.0.8-0ubuntu2`.
- **Source checks:** `python -m unittest discover -s tests -p test_flow_gate.py` passed 7 tests, including alert suppression, unhealthy capture, ambiguous matches, and Suricata's compact `+0000` timestamp format. AST syntax checks passed for `eve_collector.py`, `flow_gate.py`, and `flow_scoring_service.py`.
- **Runtime health:** `docker compose ... up -d` completed under the existing `ips-phase2` project. Node-a and node-b both returned `status=ready` and `ml_scorer=ready`; each loopback scorer returned model API version `1.0` and `feature_compatibility=NOT_VERIFIED`.
- **Benign no-alert flow:** `curl.exe http://127.0.0.1:13001/` returned HTTP 200. Its measured CFM record correlated with closed Suricata flow `798381001834214`. The persisted decision is `INSPECTED_NO_ALERT` / `SCORED_EXPERIMENTAL`; the existing model returned `Normal` with ensemble probability about `0.0259`. This proves the scorer was invoked, not that model output is accurate or validated detection.
- **Alert suppression:** `curl.exe http://127.0.0.1:13001/phase3-probe?ips_test_id=PHASE3_RESUME_20261201` returned HTTP 404 from the app, while Suricata recorded the expected alert-only SID `99000001`, action `allowed`, flow `839700368714043`, and the test ID. The gate persisted `ALERT_MATCHED` / `SUPPRESSED`; no ML score was attached to that decision.
- **Startup evidence:** Before the scorer-readiness retry was added, 23 queued rows were recorded as `SCORER_ERROR` during sidecar startup. They remain in the persistent node database; no cleanup was performed. The worker now keeps no-alert rows pending while the scorer is unavailable. Fresh post-fix flows above succeeded.
- **Claim boundary at the Phase 3 integration checkpoint:** The model artifacts and `server.py` had not been changed by that checkpoint. The subsequent Phase 4 update changes only scorer feature mapping and adds payload totals. CICFlowMeter/model feature parity remains `NOT_VERIFIED`, so predictions stay experimental. No attack traffic, attack-category detection, candidate rule generation/install/reload, Fabric transaction, peer synchronization, or packet blocking was tested.

## Phase 4 feature-contract audit — 2026-12-01

- **Training contract:** The existing preprocessing and training scripts select the same 11 CIC-IDS2017 columns and pass their numeric values to the models without scaling. The raw dataset includes eight feature CSVs; no corresponding PCAP files or exact generator commit are present in the local dataset tree. The official dataset page identifies CICFlowMeter as the feature generator, and the upstream CICFlowMeter V4 source accumulates payload bytes for packet-length and flow-byte features.
- **Generator provenance limit:** A published CIC-IDS2017 reproducibility analysis reports that the original CSV files use the `_ISCX.csv` suffix associated with an earlier CICFlowMeter version that is absent from available source, making exact reproduction from PCAPs impossible with the available versions. UNB's dataset FAQ also says it does not have file-level information linking the CSV and PCAP files. This is an upstream provenance gap, not evidence that the current adapter has exact parity.
- **Feature mapping update:** Added directional transport-payload byte totals to the measured CFM flow record while preserving the existing network-layer counters. The model adapter now keeps the observed destination port, converts duration seconds to microseconds, derives packet/byte rates from measured counts and duration, uses payload totals for the three byte inputs, and rejects nonpositive duration.
- **Ratio evidence:** A read-only scan of all 2,830,743 rows in the eight raw CIC-IDS2017 CSVs found zero mismatches between `Down/Up Ratio` and integer `Total Backward Packets // Total Fwd Packets` (zero when the forward count is zero). 46,802 rows had forward=2/backward=1, and all stored ratios were 0.
- **Unit/syntax checks:** `python -m unittest discover -s tests -p test_feature_profile.py` passed 4 tests. Python compilation passed for the feature adapter, existing scorer, scoring service, and CICFlowMeter `flow.py`.
- **Image/scorer check:** `docker compose -p ips-phase2 -f compose.ips-nodes.yml build` completed successfully. An ephemeral `ips-lab-cicflowmeter:phase3` container loaded the existing models, retained port 3000 in the model row, used payload byte totals, and completed a scorer call. The updated flowmeter sidecars were then rolled out with `docker compose -p ips-phase2 -f compose.ips-nodes.yml up -d node-a-flowmeter node-b-flowmeter`; Compose also recreated discovery and both node containers through dependencies. Named volumes were retained.
- **Post-rollout runtime check:** Discovery and both nodes returned healthy, and both node health routes reported `ml_scorer=ready`. A benign `Invoke-WebRequest` to `http://127.0.0.1:13001/?ips_test_id=PHASE4_FEATURE_ADAPTER_20261201_01` returned HTTP 200. Node-a persisted record `857e68f7534592521b79ada6e826bb8e57ea9e843b524fd314364906c4756941`, correlated to Suricata flow `286070632768033`, with destination port 3000 and payload totals forward=208/backward=38912. It reached `INSPECTED_NO_ALERT` / `SCORED_EXPERIMENTAL`; the model returned `Normal` (ensemble probability about `0.008137`). The query test ID was not propagated. This verifies a fresh scorer invocation through the updated path, not model accuracy or detection.
- **Legacy rows:** A review of the latest 500 node-a decisions found ten pre-refresh no-alert rows with no new payload fields and `SCORER_ERROR` / `RuntimeError`. They predate the rollout and remain in the persistent database. They are distinct from the 23 earlier scorer-startup race rows documented above. No rows were deleted.
- **Whitespace check:** `git diff --check` reports existing trailing blank lines at EOF in the previously modified `flow_session.py` and `test_flow_session_packet_accounting.py`; those unrelated dirty files were left unchanged.
- **Claim boundary:** This is evidence for field mapping and model invocation, not packet-level parity or detection accuracy. Recover independent training-pipeline provenance or review an explicitly accepted substitute baseline before claiming parity. Keep `feature_compatibility=NOT_VERIFIED` and scores `SCORED_EXPERIMENTAL`.

**References:** [CIC-IDS2017 dataset page](https://www.unb.ca/cic/datasets/ids-2017.html), [UNB dataset FAQ](https://www.unb.ca/cic/datasets/), [CIC-IDS2017 reproducibility analysis](https://www.scitepress.org/Papers/2022/107740/107740.pdf), [CICFlowMeter V4 `BasicFlow.java`](https://github.com/ahlashkari/CICFlowMeter/blob/master/src/main/java/cic/cs/unb/ca/jnetpcap/BasicFlow.java), [CICFlowMeter V4 `FlowGenerator.java`](https://github.com/ahlashkari/CICFlowMeter/blob/master/src/main/java/cic/cs/unb/ca/jnetpcap/FlowGenerator.java).

## Phase 5 rule-lifecycle implementation audit — 2026-12-01

- **Policy boundary:** Added a node-local API with `GET /api/v1/rules/status` and `POST /api/v1/rules/apply`. Application remains disabled by default. Enabling it requires a per-node 32-character minimum approval token and configured operator identity. Only one `alert` rule with a SID in 9000000–9999999 is accepted; model output does not create rules automatically.
- **Fail-closed update path:** The manager validates the full staged rules file with the pinned Suricata binary, writes by same-directory atomic replacement, requests blocking `ruleset-reload-rules`, and requires loaded count +1 with zero failed rules. Any failure restores the original file and verifies the original ruleset count. SQLite records approval reference, rule hash, status, and counts without storing the rule or token.
- **Offline evidence:** `python -m unittest discover -s tests -p test_rule_lifecycle.py` passed 15 cases covering SID policy, invalid rules, candidate-only staging without mutation, idempotency, authorization, active-state failure, reload rollback, and rollback failure. The latest full root suite passed 42 tests; Compose config validation passed and the updated node image built.
- **Runtime check:** Node-a Suricata 8.0.8 previously reported one loaded rule, zero failed rules, and an empty failed-rules list. The updated Phase 7 image was imported in an isolated container, then node-a/node-b and both flowmeter sidecars were recreated; all returned healthy. No live rule was installed and no rule volume was changed.
- **Claim boundary:** Unit tests use injected Suricata callbacks; active reload/rollback against the running engine remains unverified. The manager is not enabled in the current Compose stack. `suricata -T`, blocking reload, `ruleset-stats`, and `ruleset-failed-rules` are documented Suricata 8.0.8 commands.

**References:** [Suricata 8.0.8 socket-control commands](https://docs.suricata.io/en/suricata-8.0.8/manpages/suricatasc.html), [Suricata 8.0.6 rule-reload guide](https://docs.suricata.io/en/suricata-8.0.6/rule-management/rule-reload.html).


## Phase 5 continuation and Phase 7 receiver - 2026-12-01

- `.venv\Scripts\python.exe -m unittest discover -s tests -p test_rule_lifecycle.py` - **15 passed**. Includes candidate-only staged validation with no installation/reload, apply authorization, invalid rules, SID conflicts, verified rollback after failed apply, and fail-closed active-state checks.
- `.venv\Scripts\python.exe -m unittest discover -s tests -p test_rule_sync.py` - **15 passed**. Uses generated Ed25519 test keys and OpenSSL 3 to verify signatures; covers transport HMAC failure/replay, signature rejection, hash mismatch, duplicate idempotency, invalid rules, expiry, detection-event queueing, origin-version conflict, and version-gap recovery after reconnect.
- No trusted peer keys were provisioned. Node containers were recreated to deploy the new disabled route; peer intake remains disabled. No rule was installed, no Fabric transaction was submitted, no attack traffic was sent, and no synchronization or blocking result is claimed.
- Phase 8 source change only: simulator API token now comes from `NODE_TOKEN`; the legacy synthetic-profile report is skipped when the variable is empty. No GUI or `.exe` was launched.


## Phase 5-9 rollout verification - 2026-12-01

- Full root suite: `.venv\Scripts\python.exe -m unittest discover -s tests` - **42 passed**. Python compile checks passed for the collector, lifecycle, peer receiver, simulator source, and new tests. `docker compose ... config --quiet` passed. The updated node image built and a network-isolated import smoke test passed.
- Recreated node-a, node-b, and both CICFlowMeter sidecars so the built collector code became active. All five Compose services reported running; both collector health routes reported `ready` and `ml_scorer: ready`. Named volumes were preserved.
- Both `/api/v1/rules/status` routes reported `enabled:false`, `status:disabled`. A no-body peer intake probe returned HTTP 503 `peer_sync_disabled`, confirming that no trust keys were provisioned and no update was accepted.
- No live rule was installed or reloaded. No peer keys, outbound sync, Fabric transaction, attack traffic, or blocking path was activated or tested.


## Master prompt P1 port-plan validation - 2026-12-01

- `docker compose -p ips-phase2 -f compose.ips-nodes.yml config --quiet` passed. A Python comparison of `config/ports.json` against `docker compose ... config --format json` matched the seven published discovery/node bindings and confirmed every host binding is `127.0.0.1` with no duplicate published port.
- Internal Fabric ports are not published; Suricata uses AF_PACKET on `eth0` with EVE in a node-local volume; the scorer is internal to each shared node/flowmeter namespace. No dedicated test-service port exists.
- This phase changed documentation/configuration data only. No UI, runtime source, volumes, or containers were changed.

## Master prompt P2/P3 continuation - 2026-12-01

- **P2 inventory:** Added UI_MIGRATION_INVENTORY.md after inspecting the Next.js routes, styles/components, localStorage demo auth, API proxy, KRAP3 node portal, discovery UI, and the teammate IDS repository. No separate teammate HTML/CSS/JavaScript UI was found in the inspected source tree. Static export is feasible only after replacing the request-time API proxy and handling the catch-all route. The existing Next panel expects legacy Python endpoints that the Docker KRAP3 API does not expose.
- **P2 validation boundary:** No static export was built and no browser interaction test was run. The original Next.js source, KRAP3 source HTML, build copy, and discovery page remain unchanged.
- **P3 generator:** scripts/ips-nodes.ps1 configure -Count 4 generated node-c and node-d with unique IDs/orgs, loopback ports 13003/18085/18086 and 13004/18087/18088, six unique named volumes per node, and one flowmeter sidecar per node. docker compose -p ips-phase2 -f compose.ips-nodes.yml -f config/ips-nodes.generated.yml config --quiet returned exit 0 for the four-node overlay.
- **P3 node-c attempt:** node-c and its flowmeter service definitions were created without application-source edits. Node-c used NODE_ID node-c, ORG_ID org-node-c, ORG_NAME NodeC, and the unique loopback bindings above. Its collector returned status=ready and the peer process was up; KRAP3 reported registered=true, peerRunning=true, ordererRunning=false. The orderer log rejected the generated certificate because its validity start time was in the future, so the node healthcheck did not pass and the flowmeter dependency did not start.
- **P3 safe removal:** scripts/ips-nodes.ps1 remove -Node node-c removed the node-c containers and restored the default two-node configuration. All six node-c volumes remain: ips-phase2_node-c-database, ips-phase2_node-c-fabric-ledger, ips-phase2_node-c-identity, ips-phase2_node-c-suricata-config, ips-phase2_node-c-suricata-rules, and ips-phase2_node-c-suricata-eve. Node-a/node-b and discovery remained healthy. No volume deletion or cleanup was run.
- **Claim boundary:** P3 generator/Compose validation passed, but full node-c health acceptance did not. No static UI acceptance, ledger transaction, peer synchronization, attack test, or blocking result is claimed.

## Master prompt P11 shortcuts/runbook - 2026-12-01

- PowerShell parser validation passed for scripts/ips-nodes.ps1, start-ips.ps1, stop-ips.ps1, status-ips.ps1, and start-ml.ps1.
- scripts/status-ips.ps1 returned exit 0. It reported discovery healthy, node-a/node-b healthy on their loopback ports, collector status ready, and ML scorer ready on both nodes.
- scripts/start-ips.ps1 returned exit 0 after checking Docker Engine 29.0.1. Compose reused existing services, both nodes passed their healthchecks, and the shortcut printed UI/API/collector URLs. No duplicate services were created.
- scripts/start-ml.ps1 returned exit 0. It reused each node's existing flowmeter/scorer service; both scorers reported ready.
- scripts/stop-ips.ps1 was not run because the active stack was left available. Its implementation calls the safe ips-nodes stop action, which uses Compose stop without down, rm, or volume deletion. The single-node stop path was exercised during safe node-c removal and its volumes remained.


## Phase 5 successful-install rollback implementation - 2026-12-01

- Added `POST /api/v1/rules/rollback`, using the existing approval token and configured operator identity. It only restores the latest `ACTIVE_VERIFIED` update journal, checks file hash/current active count, validates the saved ruleset, atomically restores, reloads, and verifies the prior rule count. The journal is limited to one previous snapshot per node.
- `.venv\Scripts\python.exe -m unittest discover -s tests -p test_rule_lifecycle.py` - **20 passed**. Coverage includes successful operator rollback, same-reference idempotent retry, unauthorized request, external file drift, reload failure with roll-forward, and rejection of an unverified journal.
- `.venv\Scripts\python.exe -m unittest discover -s tests -p test_rule_routes.py` - **2 passed**. A local HTTP server exercised apply followed by rollback and confirmed rollback fails closed when the manager is disabled.
- `py_compile` passed for the collector, lifecycle, and both test files. These tests use injected callbacks and temporary files. No live Suricata rule was installed, reloaded, or removed; no rule-manager setting or trust key was enabled in Compose.


## Phase 5 live Suricata apply and operator rollback - 2026-12-01

- The previous image started Suricata with -S. Live socket reload returned NOK: Live rule reload not possible if -s or -S option used at runtime. The rule-file YAML path also pointed to a missing /etc/suricata/rules/suricata.rules.
- Backed up node-a and node-b YAML before updating the managed rule path. Both saved backups have SHA-256 0d4bf9b17d5c34dab9f55a646417a883eaa43d03f2a13e88cad8f7a51a7a8511. No prior backup was overwritten.
- Updated the entrypoint to align default-rule-path/rule-files with the managed node-local rules file and start the live engine without -S. The no-change live ruleset-reload-rules call returned OK; active stats remained one loaded, zero failed.
- With a temporary process-scoped random approval token, node-a accepted an alert-only rule with SID 9900002. Apply returned ACTIVE_VERIFIED and active counts went 1 to 2. POST /api/v1/rules/rollback returned ROLLED_BACK; counts went 2 to 1, failed count stayed zero, and the test SID was absent from the active file.
- Apply update ID: fded86ad502410bdd80ee5e0e882687cc8f8f4a8c953f3e8c8e6c4791dec0571. Rollback audit ID: d5184de9f9e3a933504e34b3d84f406e535bfe72d2ca11cc408c3a876db31dcb. Approval reference: PHASE5_RUNTIME_ROLLBACK_FINAL_20261201.
- Two earlier ROLLBACK_FAILED audit rows are retained from attempts before the -S fix. Their final rule file was restored to baseline and node-a was restarted; the corrected final run independently verified live rollback. A first invalid SID was rejected before mutation.
- Temporary process environment was removed, node-a returned healthy with lifecycle disabled, and both nodes/scorers reported ready. No attack traffic was generated.
- At this checkpoint the root suite had 53 passes. The later P9 outbox continuation raised the latest full-suite count to 58. Compose config and node image build passed. The Windows EXE hash remained unchanged; it was not launched.
- Full project acceptance remains NOT ACCEPTED. See FINAL_TEST_REPORT.md.


## Phase 7 durable origin outbox — 2026-12-01

- Added `RuleSyncOutbox` with one durable delivery record per peer, bounded exponential retry, idempotent enqueue, expiry/reissue state, and local SQLite status.
- Enqueue rejects missing/non-`COMMITTED` Fabric receipts and requires the receipt's transaction ID to match the signed manifest's `origin_fabric_transaction_id`. The sender verifies the manifest with the configured local Ed25519 public key.
- Peer endpoints are optional trust-file fields constrained to the matching trusted peer hostname, collector route, and port. Compose keeps outbox activation false by default; the main runtime worker is only started when operators explicitly configure the local key ID/public-key path and enable it.
- Receiver responses include HMAC authentication over HTTP status, request nonce, timestamp, and response body. The outbox only marks `SYNCED` when the response is authenticated, IDs match, receiver status is `SYNCED`, a rule is `ACTIVE_VERIFIED` when applicable, Fabric status is `COMMITTED`, and a receiver transaction ID is present.
- `.venv\Scripts\python.exe -m unittest discover -s tests -p test_rule_sync.py -v` — **20 passed**. Added offline/reconnect retry, persisted state, pending-response, forged ACK, expiry, receipt mismatch, and endpoint restriction cases.
- `.venv\Scripts\python.exe -m unittest discover -s tests` — **58 passed**. Python compilation passed for the collector, sync module, and sync tests. Compose config validation passed. `docker compose -p ips-phase2 -f compose.ips-nodes.yml build node-a node-b` passed.
- The updated image was built, but running nodes were not recreated. No trust keys were provisioned, no outbox row was enqueued or delivered, no actual Fabric receipt was available, and no live peer synchronization is claimed. The current receiver remains pending-only; its apply/commit adapter is still required.

## P8/P9 isolated Fabric verification (2026-12-01)

This later isolated validation supersedes earlier checkpoint statements that no Fabric transaction had been run. It verifies an IPS-owned local ledger path only; it does not establish teammate-code integration or cross-node synchronization.

- Built ips-lab-node:fabric-test18 with IPS-owned Go CCAAS chaincode, per-node Fabric bootstrap, chaincode lifecycle handling, commit-receipt validation, ledger readback, and a durable collector submission queue. The teammate checkout was not modified.
- Fresh isolated node-validation5 and node-validation6 containers used separate Fabric ledger volumes. Both reported Fabric v2.5.16, channel ipsnodechannel, chaincode ipsledger, and ready status.
- Node-validation5 committed a safe synthetic record. Its Fabric transaction ID was a6eefcae97c4bb55223f7f3756ecdb1be33cf882c226d559c17be4a8be616435; an idempotent retry returned the same ID.
- Sent one benign HTTP probe from node-validation5 to node-validation6 /phase3-probe with test ID SAFE_FABRIC_PIPELINE_NODE6_20261201. Node-validation6 observed and persisted a real Suricata EVE alert on eth0 (pkt_src=wire/pcap, SID 99000001, flow 1309052769105064, action allowed). The collector committed the derived record; chaincode readback matched it, and an idempotent retry returned transaction ID 67cc431ed808870f07f65173996014bbd1db0696415be14856277db9882d6b26. Ledger height was 4.
- Latest verification: 84 root Python tests passed, Go chaincode tests passed, docker compose -f compose.ips-nodes.yml config --quiet passed, and the image build passed.
- The validation stack and named volumes remain available. Default node-a/node-b containers were not recreated. No attack traffic, rule blocking, cross-node update, signed sync, receiver commit ACK, cleanup, commit, or push was performed.
- Teammate license and bundled-binary provenance remain unresolved. The IPS-owned adapter is separate from the teammate source and does not authorize redistribution of teammate artifacts.
## P2 static UI build verification - 2026-12-01

- Created the IPS-owned `k-ra3p-static-ui/` clone; original Next.js source and KRAP3 assets remain unchanged. The clone exports 14 application routes plus the not-found page under `/ips-ui` and maps supported read calls to KRAP3 `/api/status`, `/api/events`, and `/api/rules`.
- Block/unblock, node approval/rejection, event clearing, users, and API-key operations are shown as unavailable and fail closed without sending mutation requests. Login remains local demo auth. The `/portal` sidebar route embeds the original KRAP3 portal so its registration/discovery/channel/ledger workflows are reachable within the panel shell; the source portal remains unchanged.
- Updated the clone to Next.js 15.5.29 and PostCSS 8.5.23. `npm audit` found zero vulnerabilities. `npm run build` passed and exported all 14 application routes plus the not-found page. The generated `/portal.txt` route data contains the KRAP3 iframe reference; the static HTML remains behind the client-side demo-auth shell.
- `docker build --progress plain -t ips-lab-node:ui-phase5-portal-check -f docker/ips-node/Dockerfile .` passed. The build stage's npm audit found zero vulnerabilities; static page compilation/export passed; the Dockerfile copied `/src/out/` to `/app/web/ips-ui/` and created extensionless aliases for `.html` pages. Root `.dockerignore` now excludes cloned host `node_modules`, `.next`, `out`, `.env*`, and `*.tsbuildinfo`.
- A disposable-container runtime route/API check was rejected by execution policy (`docker run ...` blocked by policy); no alternate container launch was attempted. The image was built but not started, and default node-a/node-b remain unchanged. Live route, asset, API, and browser interaction evidence is not available; P2 remains partial.

## IPS-owned email authentication layer - 2026-12-01

- Implemented email accounts linked to each node organization. A per-node, one-time bootstrap token creates the first approved local account. Subsequent accounts remain pending until every configured channel-admin organization votes; one rejection is terminal. The shared auth registry stores scrypt password hashes, expiring/revocable sessions, votes, and audit rows in the persistent `ips-auth-data` volume.
- The API gateway disables legacy `/api/login` and `/api/register` paths with HTTP 410, validates sessions on protected KRAP3 routes, applies same-origin and CSRF checks to writes, and checks admin-org authority for channel votes. Raw KRAP3 API access on 8081 is not published and is restricted to loopback. Collector protected reads require the same server session; peer signature/HMAC intake and localhost-only flow ingest keep their separate trust checks.
- `.venv\Scripts\python.exe -m unittest discover -s tests -p test_auth_registry.py -v` - **4 passed**. Coverage includes bootstrap single-use, org binding, unanimous consensus, duplicate-vote rejection, non-admin rejection, terminal rejection, session validation, and logout.
- `.venv\Scripts\python.exe -m unittest discover -s tests -p test_auth_gateway.py -v` - **2 passed**. Mocked HTTP coverage includes anonymous denial, bootstrap organization setup, email login cookies, authenticated KRAP3 proxying, CSRF enforcement, logout revocation, and legacy route denial.
- Earlier auth checkpoint: **90 passed** after adapting collector route tests to supply a valid session. The latest full suite, run with the repository's documented `.venv\Scripts\python.exe`, passed **92 tests**, including the four feature-profile tests. Signature, replay, idempotency, version-gap reconnect, rollback, and failure-closed cases passed.
- Auth approvals/audit are durable in the SQLite auth service but are not Fabric transactions. No auth request was sent to the default running nodes. The updated image has not been deployed or browser-tested; no containers were launched or recreated. Overall acceptance remains incomplete.

## Latest continuation verification (2026-12-01)

- Focused authentication suite: `python -m unittest discover -s tests -p "test_auth*.py"` - **7 passed**. Changed auth, gateway, collector, and sync Python modules compiled successfully.
- Latest full unittest run: `.venv\Scripts\python.exe -m unittest discover -s tests` - **92 tests passed**. The repository environment provided Scapy 2.8.0; the feature-profile module ran successfully.
- `docker compose -f compose.ips-nodes.yml -f config/ips-nodes.generated.yml config --quiet` and `git diff --check` passed.
- Built `ips-lab-auth-registry:phase1`, image ID `sha256:087c51ddd1961cf49e168b86a139e30ac6ce5b250e63eefdbb10d77f6cfd8be4`. The latest node image rebuild failed because Ubuntu archive connections timed out while fetching packages. The updated node image was not produced, started, or deployed.
- Corrected the default Compose token mounts after review found node-a had node-b's token, node-b had the whole token directory, and the registry had only node-a's token. Resolved Compose now mounts the complete internal-token directory read-only to the registry and only each node's own token file to that node; both node files exist. This configuration check does not replace a runtime auth test.
- Preservation check: both original attacker executables and all five model artifacts still match their recorded SHA-256 baselines in `PROJECT_INVENTORY.md`. The teammate nested checkout still has its previously recorded dirty `database.go` and backup/binary files; no teammate file was changed in this continuation.
- No containers were started, no default services were changed, and no attack traffic or cleanup deletion was performed. Runtime/browser acceptance and overall project completion remain open.

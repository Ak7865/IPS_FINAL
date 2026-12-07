# Handoff

**Date:** 2026-12-01 (Asia/Kolkata)  
**Current branch:** `codex/phase-0-inventory`  
**Current phase:** The selected email identity and channel-admin consensus policy has a separate IPS auth-registry/gateway prototype with 7 passing mocked tests. The authoritative integration prompt requires extending KRAP3's existing backend and disallows a separate auth system, so this prototype is not accepted integration. KRAP3 currently exposes organization/password setup only. The documented root `.venv` full suite passes 92 tests. The auth-registry image built, while the latest node image rebuild failed on Ubuntu package-feed timeouts. No updated images were deployed or browser-tested. P7 rule lifecycle is live-verified for one controlled alert-only rule. P8 IPS-owned Fabric commits/readback are verified on isolated ledgers; teammate Fabric integration remains gated by source/license/transaction contract. P9 signed cross-node apply/commit synchronization remains incomplete. P10/P12 attack work remains blocked on an approved target and bounded dispatch path. P3 node-c acceptance is also open.

## Git delivery diagnosis

- The parent IPS branch `codex/phase-0-inventory` has no configured upstream and does not yet exist on `origin`; `master` tracks `origin/master`. A push dry run using `--set-upstream origin codex/phase-0-inventory` succeeded and reported that it would create the branch, so the current credentials appear able to create it. No actual push was made because the workspace changes are still uncommitted and no final changeset has been selected.
- The nested teammate checkout is on `main` tracking `origin/main` at the same commit, but contains modified/untracked local files. No push was attempted from that repository.
- For the parent branch, after reviewing and committing the intended files, the explicit upstream remedy is `git push --set-upstream origin codex/phase-0-inventory`. This diagnosis does not establish permission to push to the teammate repository or its protected `main` branch.

## Completed

- Phases 0–2 inventory, contracts, and two-node runtime are recorded in `PROJECT_INVENTORY.md`, `ARCHITECTURE.md`, `INTEGRATION_CONTRACTS.md`, and `API.md`.
- Phase 3 Suricata AF_PACKET capture, EVE persistence, CFM tuple/time correlation, and InspectionGate outcomes are implemented on both nodes.
- Phase 3 scorer boundary is runtime-verified: a benign root flow correlated with Suricata flow `798381001834214` and received `SCORED_EXPERIMENTAL`; probe test `PHASE3_RESUME_20261201` matched SID `99000001`, flow `839700368714043`, and persisted `SUPPRESSED` without scoring.
- The flowmeter sidecar uses Python 3.12 and the CPU-only XGBoost 3.4.1 package, matching the saved model format. The adapter reuses `integration/windows_ml_service/server.py::score_flow()` and does not call event writing or rule generation.
- Both node and scorer health checks are ready. The gate tests pass 7 cases; Compose validation and image builds passed. Evidence is in `TEST_RESULTS.md`.
- Phase 4 feature mapping is deployed. After Compose refreshed discovery and both nodes through the dependency graph, one benign port-3000 flow correlated to Suricata and reached `SCORED_EXPERIMENTAL` through the updated adapter. The query test ID was not propagated.
- P7 now has 20 lifecycle tests, 2 HTTP-handler tests, and 4 managed-rule-config tests passing. A temporary alert-only SID 9900002 was live-applied and verified on node-a, then operator-rolled back; counts changed 1?2?1 with zero failed rules. Rule management was disabled again. No attack traffic was generated.
- P9 has a durable per-peer outbox, capped backoff, authenticated response checks, and expiry/reissue states. At that earlier checkpoint, 84 root tests, Go chaincode tests, Compose config, and the node image build passed. The outbox is disabled by default and has no runtime caller; no peer sync was performed.

## Current auth status

- The IPS auth prototype links email accounts to configured organizations and requires all configured channel-admin organizations to approve later registrations. Its accounts, sessions, votes, and audit records are in a shared SQLite volume, not Fabric. It remains separate from teammate KRAP3 auth and is not accepted as the final integration under the latest authoritative prompt.
- `docker/ips-auth/` hosts the shared registry; `docker/ips-node/auth_gateway.py` gates KRAP3 API access, disables legacy registration/login routes, and enforces CSRF/origin checks. Collector protected reads also require the session.
- Current verification: 7 auth-prototype tests and all 92 root tests passed using the documented `.venv`. Compose config, Python compilation, and `git diff --check` passed. Node-specific auth token mounts now match each node ID in resolved Compose output. The auth-registry image built; the updated node image did not build because Ubuntu package downloads timed out. Runtime/browser behavior and default-node redeployment remain unverified.

## Protected state and limitations

- The five model artifacts, attacker `.exe`, dirty CICFlowMeter source/tests, runtime JSONL, KRAP3 candidate, and dirty teammate submodule were preserved. `server.py` has a scoped Phase 4 feature-mapping update; its pre-existing user edits remain intact. Model hashes are recorded in `PROJECT_INVENTORY.md`.
- The shared worktree contains pre-existing changes; do not reset, clean, stash, or overwrite those files. Tracker edits and new adapter/container files are separate from those protected sources.
- Exact packet-level model feature compatibility remains `NOT_VERIFIED`; scores must stay experimental and must not be reported as attack detection. The feature adapter now follows the training CSV's observed destination-port and ratio semantics and uses payload totals for byte features. Ten pre-refresh no-alert rows without those payload fields and 23 earlier scorer-startup race rows remain as `SCORER_ERROR` in node-a's persistent database; they were retained rather than deleted.
- One live rule update/reload/rollback was verified as described above. Later isolated validation verified local Fabric commits and readback; no peer synchronization, attack test, or blocking test was run. Fabric process health alone does not prove a transaction. The inherited docs/TEST_REPORT.md remains unvalidated.

## Exact next action

Deploy the current images only through the reviewed operator workflow when runtime execution is permitted, then verify bootstrap, sessions, UI routes, collector authorization, and KRAP3 proxy behavior without replacing default node data. Connect verified Fabric receipts to the signed outbox only after receiver approval, safe rule application/rollback, local Fabric commit, authenticated ACK, and reconnect synchronization are implemented. Keep peer trust disabled until those paths are tested. Resolve teammate license/binary provenance and diagnose the node-c certificate failure. Obtain an owner-approved victim service and bounded test-ID dispatch contract before EXE or attack-category testing.
## Phase 5-9 continuation

- **Objective:** Start the requested Phase 5-9 work without weakening fail-closed behavior or modifying protected artifacts.
- **Inspected/changed:** Added `rule_sync.py`, collector intake routing, Ed25519/HMAC trust loading, durable replay/version/idempotency state, staged Suricata candidate validation, tests, and protocol documentation. Updated the attacker simulator source to use `NODE_TOKEN` from the environment and return without posting when absent.
- **Protected at that rollout checkpoint:** No rule was installed and no trust keys were provisioned; node-a/node-b and both flowmeter sidecars were recreated after the image build to deploy disabled routes, with named volumes preserved. A later controlled rule test is documented below and in `TEST_RESULTS.md`. KRAP3 candidate, model files, Windows `.exe`, teammate source, and runtime evidence were left intact.
- **Verification at that earlier checkpoint:** Full root suite had 53 passes; Python compile, Bash syntax, Compose config, and node image build passed. Start shortcut recreated the updated nodes and both nodes/scorers returned healthy. The later P9 continuation raised the latest full-suite count to 58; final rule status remains disabled on both nodes.
- **Blockers at this earlier checkpoint:** P6 lacked reviewed channel/chaincode and provenance. The durable retry/ACK client has since been added, but it remains unwired; receiver application and Fabric commit are still blocked. P8 lacks bot license/provenance and a reviewed bounded dispatch/target/test registry. P9 attack tests lack an authorized victim service and integrated evidence path. P4 feature parity is still unverified.
- **Next action at that earlier checkpoint:** Obtain the teammate Fabric repo URL/branch/license and channel/chaincode transaction contract. Then implement the local ledger adapter and connect its actual receipt to the outbox. Keep attacker integration/end-to-end tests blocked until a reviewed, bounded victim/dispatch contract exists.

## Reattached master prompt: Phase 5–9 status (2026-12-01)

- **Phase 5 — Rule lifecycle:** Complete for the tested alert-only apply/reload/operator-rollback path. The feature remains disabled by default; automatic ML rule generation, peer rule activation, and blocking are not verified.
- **Phase 6 — Teammate Fabric:** The repository and pinned commit have been reviewed; no license or actual chaincode transaction path was found. Integration and independent ledger transaction verification remain blocked on the exact owner inputs in `TEAMMATE_FABRIC_REVIEW.md`.
- **Phase 7 — Cross-node synchronization:** Inbound signature, HMAC, replay, idempotency, version-gap recovery, and staged syntax checks are implemented and tested. A durable outbound retry outbox is also implemented and tested, but no Fabric adapter calls it; receiver rule application and commit-backed peer ACK remain incomplete.
- **Phase 8 — Attacker application/bots:** The original Windows executable and dirty teammate checkout remain preserved. Integration is blocked by missing teammate bot license/provenance and a reviewed target/dispatch/test-ID contract.
- **Phase 9 — End-to-end tests:** Not run. No authorized victim app and integrated evidence path are available; no attack traffic, attack detection, or blocking result is claimed.

## P9 outbox continuation (2026-12-01)

- Added a durable SQLite outbox with per-peer attempts, capped exponential backoff, offline retry, and `EXPIRED_NEEDS_REISSUE` state. Enqueue requires a signed local manifest whose origin transaction reference matches a caller-supplied `COMMITTED` Fabric adapter receipt.
- Added HMAC-authenticated response headers. The sender marks `SYNCED` only for HTTP 200 with matching node/update IDs, active local rule state (for rules), committed Fabric status, and a nonempty receiver transaction ID. The current receiver only returns authenticated pending statuses, so it cannot yet satisfy the ACK contract.
- Compose keeps the outbox disabled by default. No peer keys were provisioned, no outbox row was sent, and the active node services were not recreated.
- Focused sync suite: 20 passed. Full root suite: 58 passed. Python compile, Compose config validation, and node image build passed. No live synchronization or Fabric transaction is claimed.


## Master prompt P0-P1 rebaseline (2026-12-01)

- **P0:** Existing inventory extended with Next.js routes/proxy/demo-auth, available HTML files, node/ML/Fabric ports, parent/nested Git boundaries, branch/remote/upstream, and dirty state. The existing branch is not a backup copy of dirty edits; no reset or cleanup was done.
- **P1:** Added `PORTS.md` and `config/ports.json`; Compose config matched all seven host bindings (all loopback). Compose remains the runtime source until P3 consumes the port map.

## P2/P3 update (2026-12-01)

- **P2:** Inventory and static export clone are complete; all 14 app routes plus the not-found page build, including a panel route embedding the original KRAP3 portal. The test Docker image packages the output. Read-only API mapping and explicit unsupported states are in place. Runtime route/API/browser checks remain open; see UI_MIGRATION_INVENTORY.md.
- **P3:** Added node config and PowerShell generator/manager. Four configured nodes produced unique identities and loopback ports; Compose validation passed. A node-c container started without source edits, but it did not meet the full health gate because the Fabric orderer rejected its generated certificate as not yet valid. Removed the node-c containers through the safe command; all six named volumes were retained. Node-a/node-b remain healthy.

## P11 startup shortcuts and runbook (2026-12-01)

- Added PowerShell start/stop/status and node-local ML shortcuts plus RUNNING_THE_PROJECT.md. All five PowerShell scripts passed parser checks.
- The status shortcut reported healthy node-a/node-b and ready Suricata collectors/scorers. The start shortcut checked Docker Engine 29.0.1, waited for both nodes to become healthy, and printed loopback URLs. The ML shortcut reused the existing flowmeter/scorer services and both scorers reported ready.
- The all-services stop shortcut was reviewed but not run to keep the active stack available. It calls Compose stop and keeps all named volumes.
- **Verification:** `docker compose -p ips-phase2 -f compose.ips-nodes.yml config --quiet` passed; port-map/Compose comparison passed. No application source, UI, containers, or persistent data changed in P1.
- **Next at this checkpoint:** Begin P2 UI migration. The later P2 static UI build verification below supersedes this checkpoint; the static clone, embedded KRAP3 portal route, and Docker image now build, while live route/API checks remain open.
- **Broader blockers:** P8 Fabric source/transaction contract, P9 outbound sync/ACK, P10 bot/license/target/test registry, P11 shortcuts, P12 authorized target tests, and P13 final acceptance remain open.


## P7 live verification addendum (2026-12-01)

- Suricata 8.0.8 refused ruleset-reload-rules while started with -S; its socket returned NOK: Live rule reload not possible if -s or -S option used at runtime. The entrypoint now loads managed rules through the YAML list instead.
- The node-a and node-b pre-change YAML files were backed up under runtime-backups/ and both matched SHA-256 0d4bf9b17d5c34dab9f55a646417a883eaa43d03f2a13e88cad8f7a51a7a8511.
- Live node-a test returned ACTIVE_VERIFIED (1?2 rules) and ROLLED_BACK (2?1); zero failed rules; temporary SID 9900002 absent; manager disabled again. Audit IDs and records are in TEST_RESULTS.md.

## Latest P8/P9 continuation

Two isolated validation nodes with separate ledger volumes ran Fabric v2.5.16, channel ipsnodechannel, and chaincode ipsledger. Node-validation5 committed a safe synthetic record with transaction ID a6eefcae97c4bb55223f7f3756ecdb1be33cf882c226d559c17be4a8be616435. A benign probe from node-validation5 to node-validation6 produced a real Suricata alert (test ID SAFE_FABRIC_PIPELINE_NODE6_20261201, SID 99000001, flow 1309052769105064); node-validation6 committed the derived record, verified chaincode readback, and returned the same transaction ID on idempotent retry (67cc431ed808870f07f65173996014bbd1db0696415be14856277db9882d6b26). Ledger height reached 4.

That P8/P9 checkpoint recorded 84 Python tests, Go chaincode tests, Compose config validation, and image build passing. Validation containers and volumes are retained. Default node-a/node-b were not redeployed. No cross-node sync, attack, or blocking was tested; full project acceptance is incomplete.

Latest: the auth source passes mocked-flow and root unit tests; actual Docker/browser acceptance remains open. Keep peer trust disabled. A dedicated victim service, reviewed dispatch contract, full attacker validation, teammate license/provenance, receiver-side sync application/commit ACK, and node-c certificate diagnosis remain open.

## P2 static UI build verification (2026-12-01)

- The IPS-owned clone builds with Next.js 15.5.29 and PostCSS 8.5.23; npm audit reports zero vulnerabilities. The original Next.js source remains untouched.
- All 14 app routes plus the not-found page export under `/ips-ui`, including `/portal`, which embeds the existing KRAP3 page. The Docker image copies them into `/app/web/ips-ui/` and creates extensionless HTML aliases for KRAP3's exact-file handler. Root `.dockerignore` excludes host dependency/build outputs and `.env*` from the image context.
- `ips-lab-node:ui-phase5-portal-check` built successfully. Default node-a/node-b were not recreated. The UI's live API, route, asset, and browser interactions are unverified.
- A proposed disposable-container route/API runtime check was rejected by execution policy (`docker run ...` was blocked by policy). No alternate container launch was attempted.

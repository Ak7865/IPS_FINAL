# Project Status

**Current phase:** The selected auth policy is email accounts linked to organizations, approved by configured channel-admin consensus. A separate IPS auth-registry/gateway prototype passes 7 focused mocked tests, but it is not accepted integration: the authoritative teammate prompt requires extending KRAP3's existing backend and forbids a second auth system. Actual KRAP3 has organization/password setup only; the required backend change remains open. The documented root `.venv` full suite now passes all 92 tests. The auth-registry image built; the node image rebuild failed on Ubuntu package-feed timeouts. Runtime/browser acceptance remains open.
**Overall progress:** Historical P0-P9 evidence below remains as recorded. The latest work adds auth/session/CSRF protection, bootstrap credentials, updated UI controls, and current port/runbook documentation. Default nodes were not redeployed; no attack traffic or cleanup deletions occurred. Final acceptance is incomplete.
**Updated:** 2026-12-01 (Asia/Kolkata)

## Git delivery

- Parent project branch `codex/phase-0-inventory` has no upstream and is absent from `origin`; `master` tracks `origin/master`. A `git push --dry-run --set-upstream origin codex/phase-0-inventory` returned a successful new-branch dry run, indicating current credentials can likely create the feature branch. No actual push was made: workspace changes remain uncommitted and no final changeset has been selected.
- The nested teammate repo's HEAD matches `origin/main`, but its working tree has local modifications and untracked files that remain preserved. No push was attempted from it.
- `docker compose -f krap3-docker/docker-compose.yml config --quiet` passed. This parses the teammate Compose file only; its images and services were not built or started.

## Completed

- Completed repository inventory, architecture/contracts, and the two-node Compose skeleton while preserving the existing KRAP3 candidate, model artifacts, attacker executable, teammate source, and pre-existing dirty files.
- Installed pinned Suricata 8.0.8 on both nodes, persisted real alert/flow EVE records locally, and verified the three gate outcomes.
- Added a local CICFlowMeter feature ingest path and correlates measured flows to closed Suricata EVE flows by normalized bidirectional tuple and time window.
- Added a per-node loopback scorer service in the Python 3.12 flowmeter sidecar. It imports the existing `server.py` and calls only its pure `score_flow()` function; no central event write, rule generation, Fabric call, or blocking action is invoked.
- The gate suppresses scoring when a matching Suricata alert exists and invokes the scorer only for a unique `INSPECTED_NO_ALERT` match. Missing, ambiguous, or unhealthy inspection evidence fails closed.
- Verified benign flow scoring and alert suppression on node-a. Both nodes and scorer sidecars report healthy.

## In progress

- Recover provenance for the CICFlowMeter build used to generate the model's CIC-IDS2017 training CSVs, then validate the selected feature fields against that build. A published reproducibility study reports that the original `_ISCX.csv` generator was an earlier version absent from available source; UNB also says it has no file-level CSV/PCAP mapping. The exact-build comparison is unresolved without separate training-pipeline provenance. Keep output `SCORED_EXPERIMENTAL` with `feature_compatibility: NOT_VERIFIED` and do not call it attack detection.
- The scorer mapping now preserves the observed destination port, uses transport-payload byte totals, derives rates from counts/duration, reproduces the integer Down/Up Ratio in the training CSVs, and rejects zero-duration flows. Existing network-byte fields remain intact.
- A full read-only scan of the eight raw CIC-IDS2017 feature CSVs found 2,830,743 rows and zero differences from `floor(Total Backward Packets / Total Fwd Packets)` (or zero when no forward packets). This confirms the training data's ratio encoding, not packet-level parity for the other fields.

## Remaining issues

- The original simulator still sends hand-authored feature profiles to the legacy central `/flow` API; those are not evidence from observed packets.
- P7 has a disabled-by-default, operator-approved alert-only rule manager with staged validation, atomic replacement, reload, active checks, audit, failed-update rollback, and successful-install operator rollback. Twenty lifecycle, two HTTP-handler, and four rule-config cases pass; one live node-a apply/reload/rollback returned ACTIVE_VERIFIED then ROLLED_BACK with counts 1?2?1 and zero failures. The local Fabric adapter now supplies real committed records, but no caller connects its receipts to the signed peer outbox; receiver rules remain pending, with no peer apply/commit ACK or synchronization claim.
- The attacker bot submodule remains dirty and lacks a reviewed license at its pinned source. Preserve it pending provenance/license review.
- The former simulator source credential was removed and the legacy report now requires `NODE_TOKEN` from the environment. The preserved `.exe` was not modified and may still contain its original credential; rotate/revoke the old value through its owner.
- Early startup decisions recorded as `SCORER_ERROR` before the scorer-readiness retry fix remain in node-a's persistent database. They are retained as evidence and were not cleaned; fresh post-fix flows scored successfully.

## Verification

- `docker compose -p ips-phase2 -f compose.ips-nodes.yml build` completed successfully; Compose config validation passed.
- `python -m unittest discover -s tests -p test_flow_gate.py` passed 7 tests; AST syntax checks passed for the collector, gate, and scorer adapter.
- Both nodes reported `status=ready` and `ml_scorer=ready`. Node-a's benign root flow correlated to Suricata flow `798381001834214` and returned `SCORED_EXPERIMENTAL`; the explicit probe matched SID `99000001`, flow `839700368714043`, and returned `ALERT_MATCHED` / `SUPPRESSED` with test ID `PHASE3_RESUME_20261201`.
- At the Phase 3 checkpoint, no attack traffic, attack-category detection, rule update/reload, Fabric transaction, peer synchronization, or blocking test had been run. The later live P7 rule apply/reload/rollback evidence is recorded below and in `TEST_RESULTS.md`; the other limits remain.
- The inherited `docs/TEST_REPORT.md` was not revalidated.
- Phase 4 feature-adapter tests passed 4 cases; the Compose build completed and the dependency graph was refreshed. Discovery and both nodes returned healthy, with `ml_scorer=ready` on both nodes. A post-refresh benign flow was persisted as `INSPECTED_NO_ALERT` / `SCORED_EXPERIMENTAL` and invoked the updated scorer; see `TEST_RESULTS.md` for its record and flow IDs.
- Ten pre-refresh no-alert rows without the new payload fields remain `SCORER_ERROR` in node-a's database. They are retained separately from the 23 earlier scorer-startup race rows; neither set was cleaned.
- Earlier Phase 5/7 and 42/53/58-test results remain historical checkpoints. At the subsequent isolated Fabric checkpoint, 84 Python tests passed along with Python compile, Compose config, Docker node image build, and Go chaincode tests. The default node-a/node-b containers were not recreated; their 11-hour-running containers remained on image digest `c9274b731902…`. Fresh isolated validation nodes were used for Fabric work, with separate network identities and ledger volumes. The earlier live node-a alert-only rule was applied, verified, rolled back, and removed from active state; rule management returned to disabled mode.

## Next exact task

1. Verify bootstrap, sessions, UI routes, collector authorization, and KRAP3 proxy behavior through the reviewed operator workflow when runtime execution is permitted. Keep the default node volumes protected.
2. Complete receiver-side approval, safe rule apply/rollback, local Fabric commit, authenticated ACK, and outbox wiring before claiming signed peer synchronization.
3. Resolve teammate license/binary provenance and diagnose the node-c certificate validity failure.
4. Provide a dedicated owner-approved isolated victim on `127.0.0.1:28085` and reviewed bounded dispatch/test-ID contract before launching the preserved simulator or running attack categories.
5. Keep cleanup candidates for exact-path review. Preserve both original EXEs, KRAP3/Fabric source and binaries, ML files, runtime backups, and the teammate working tree.


## Phase 5-9 continuation (2026-12-01)

- P7 now includes read-only staged candidate validation and a disabled-by-default approval-gated operator rollback route. A controlled live node-a alert-only apply/reload/rollback passed; no attack traffic was sent.
- P8 IPS-owned CCAAS adapter now has a verified local commit/readback path on isolated ledgers. The teammate remote/commit are reviewed, but its source has no license file or channel/chaincode transaction path; see TEAMMATE_FABRIC_REVIEW.md.
- P9 has an opt-in HMAC-authenticated Ed25519 receiver and a durable origin outbox. Local alert records can be committed to the local ledger. The outbox retries per peer with bounded backoff and requires authenticated peer evidence of active rule state plus an actual receiver Fabric commit before marking SYNCED; it remains disabled and has no runtime caller. The current receiver still returns pending, not applied or committed.
- Phase 8: the simulator source now reads `NODE_TOKEN` from the environment and sends no legacy synthetic-profile request when it is unset. The original Windows EXE and teammate bot source were not modified. Bot integration remains blocked by missing license/provenance and no reviewed target/dispatch/result contract.
- Phase 9 attack-category tests were not run. The Compose lab has no authorized victim application or safe bounded bot dispatch path. No attack or blocking result is claimed. Local ledger commit evidence is recorded above; no peer synchronization result is claimed.

## P8/P9 isolated ledger verification (2026-12-01)

- Added IPS-owned CCAAS chaincode (`Record`, `GetRecord`, `Ping`), per-node Fabric bootstrap, real commit receipt validation, ledger readback, and a durable collector submission queue. Teammate source files and dirty state were preserved; the missing license/permission gate remains.
- Fresh isolated containers node-validation5 and node-validation6 used separate Fabric data volumes. Both reported local Fabric `v2.5.16`, channel `ipsnodechannel`, chaincode `ipsledger`, and ready status. Node-validation5 committed a safe synthetic record (transaction ID `a6eefcae97c4bb55223f7f3756ecdb1be33cf882c226d559c17be4a8be616435`) and an idempotent retry returned that same stored ID.
- From node-validation5, sent one benign HTTP request to node-validation6's `/phase3-probe` with test ID `SAFE_FABRIC_PIPELINE_NODE6_20261201`. Node-validation6 persisted Suricata alert SID `99000001`, flow `1309052769105064`, on `eth0`, action `allowed`, `pkt_src=wire/pcap`; its collector worker committed the EVE-derived record with transaction ID `67cc431ed808870f07f65173996014bbd1db0696415be14856277db9882d6b26`. Chaincode readback matched the persisted event and an idempotent retry returned the same transaction ID. Its ledger height reached 4.
- This verifies local per-node commits and one local alert-to-ledger path. It does not verify sync between the two validation nodes, imported-update commit acknowledgements, attack detection, or blocking. No default node-a/node-b containers were restarted or altered.
- Latest verification: 84 Python tests passed, Go chaincode tests passed, `docker compose -f compose.ips-nodes.yml config --quiet` passed, and `ips-lab-node:fabric-test18` built. The isolated validation containers and named volumes are retained; no cleanup or volume deletion was run.


### Latest rollout check

At the last runtime rollout, node-a/node-b and both flowmeter sidecars returned ready with scorer health ready. Rule lifecycle was disabled and peer intake returned `peer_sync_disabled` because trust keys were absent. The subsequent outbox code was built and tested but not deployed to the running stack; no synchronization was performed.


## Master prompt rebaseline and P1 completion (2026-12-01)

- Mapped prior verified work into the expanded P0-P13 order; P0 inventory and P1 architecture/integration/port planning are complete. `PROJECT_PLAN.md` and `AGENT_TASKS.md` now show the new order while retaining the prior plan as history.
- Added `PORTS.md` and `config/ports.json`. Compose-resolved values matched seven current published bindings; all are loopback-only. Fabric ports remain unpublished, the scorer is namespace-local, and no victim/test-service port exists.
- Added the expanded UI/Git inventory to `PROJECT_INVENTORY.md`: Next.js proxy and demo-auth boundaries are documented; no independent teammate HTML folder/owner was identified. The nested attacker repository URL/branch/upstream and dirty-file state are recorded without modification.
- **Last verified check:** full root suite had 42 passing tests before this documentation-only phase; P1 port comparison and Compose validation passed.
- **Next phase:** P2 static UI conversion and teammate UI merge. Preserve the existing Next.js and KRAP3 HTML sources and establish the teammate UI provenance before merging.

## P2/P3 continuation (2026-12-01)

- Completed UI_MIGRATION_INVENTORY.md before frontend edits. It confirms the Next.js proxy and localStorage auth, records each route's API contract, maps the KRAP3 and discovery pages, and notes that no teammate-owned HTML UI was found.
- At this checkpoint no export build or UI interaction test had been run. The later P2 static UI follow-up records the successful clone export and Docker build; live runtime interactions remain unverified because the original Next UI's legacy API schema does not match the deployed KRAP3 Go API.
- Added config/nodes.json and scripts/ips-nodes.ps1. configure -Count 4 generated distinct node-c/node-d identities and loopback host ports; Compose validation passed. The script's remove action stopped and removed only node containers, retaining named volumes.
- Node-c started with unique runtime identity and ports without application source edits. Its Suricata collector and Fabric peer came up, but the KRAP3 status reported ordererRunning=false; the Fabric orderer log rejected a generated certificate as not yet valid. The required full health gate failed, so P3 node-c acceptance remains incomplete. The node-c containers were removed; its six named volumes remain for diagnosis.
- At the P2/P3 node-c diagnostic checkpoint, node-a/node-b and discovery remained healthy; no rule installation, attack traffic, Fabric transaction, or peer synchronization was performed. Later rule-lifecycle evidence is recorded in the P7 continuation below.

## P2 static UI follow-up (2026-12-01)

- Created the IPS-owned `k-ra3p-static-ui/` clone and left the original Next.js source and KRAP3 portal unchanged. The clone exports 14 application routes plus the not-found page under `/ips-ui`; supported reads use the KRAP3 status, events, and rules endpoints. Unsupported block, approval, user, and key operations are shown as unavailable and send no mutation request. Login remains browser-local demo auth. A sidebar route embeds the unchanged KRAP3 portal at `/portal`.
- Pinned the clone to Next.js 15.5.29 and PostCSS 8.5.23; `npm audit` reports zero vulnerabilities. This does not update the untouched original Next.js 14.2.15 project.
- Built `ips-lab-node:ui-phase5-check` and the latest `ips-lab-node:ui-phase5-portal-check`. The Linux Docker build passed npm audit, static page compilation/export, and copied the static files into `/app/web/ips-ui/` with extensionless aliases for KRAP3's exact-file server.
- Root `.dockerignore` excludes the clone's host `node_modules`, `.next`, `out`, `.env*`, and TypeScript build-info from the context. Default node-a/node-b remain on their existing image and were not restarted.
- P2 remains partial: the attempted isolated runtime route/API check was rejected by execution policy. The KRAP3 registration/discovery/channel/ledger workflows are embedded under the panel navigation but remain a separate original application. Do not claim live UI interactions or full P2 acceptance.

## Authoritative teammate UI/auth continuation (2026-12-01)

- Rebased the current Docker UI on a copy of `krap3-docker/krap3/web/index.html`; added a read-only IPS Sensor tab and collector GET allowlist. Original teammate UI and Next.js source remain unchanged. The old Next.js static demo is retained but excluded from the current image.
- Built `ips-lab-node:ui-auth-review-check` (image ID `sha256:941d3fb347d6ab81fd5a3a1ab21f65d115f3e20a97a98f342569fd7df76c8047`). Default node-a/node-b remain on `c9274b731902`; rebuilt UI runtime/browser checks remain unverified.
- Auth source review confirms organization/password login, a client-only `sessionStorage` display marker, an unused sessions-table schema, no email user accounts or pending-user approval, and no global backend auth middleware. Channel-admin consensus is organization-name based and does not establish human-user authorization. See `AUTHENTICATION_INTEGRATION_REVIEW.md`.
- Full acceptance remains blocked until the teammate identity and approver policy is defined and implemented server-side, followed by isolated auth and UI runtime tests. No registration/auth mutation was sent to the running node.
- Rechecked original KRAP3 HTML and both original executable hashes; the separate bounded EXE build artifact is preserved and not launched. No cleanup deletions or attack traffic occurred.

## P11 startup shortcuts and runbook (2026-12-01)

- Added scripts/start-ips.ps1, stop-ips.ps1, status-ips.ps1, start-ml.ps1, and RUNNING_THE_PROJECT.md. The scripts use the existing node Compose services; the ML shortcut starts the current per-node flowmeter/scorer sidecars rather than a duplicate central service.
- PowerShell parser checks passed for all five scripts. status-ips.ps1 reported both nodes and Suricata collectors ready, with both model scorers ready.
- start-ips.ps1 checked Docker Engine 29.0.1, brought up the already-running Compose services without creating duplicates, waited for healthy node status, and printed the loopback URLs.
- start-ml.ps1 reused the same existing services; both node-local scorers reported ready. stop-ips.ps1 was reviewed but not executed so the active stack remains available; it calls Compose stop and does not remove containers or volumes.


## P7 live rule lifecycle result (2026-12-01)

A temporary process-scoped approval token was used only on node-a for an alert-only rule matching one exact URI. The first run exposed two issues: an out-of-range SID was rejected before mutation, and Suricata refused live reload when started with -S. Hash-verified pre-change node YAML backups are in runtime-backups/. YAML now points to the managed node rules file and live startup no longer passes -S. The corrected run returned ACTIVE_VERIFIED, then ROLLED_BACK; active count changed 1?2?1, failures stayed 0, and SID 9900002 is absent from the active rule file. Two earlier ROLLBACK_FAILED audit records are retained. The manager was disabled again and both nodes/scorers returned ready. No attack traffic was generated.

## Authentication policy prototype (not accepted integration, 2026-12-01)

- Implemented the selected policy as a separate IPS prototype without changing teammate source: email/password accounts linked to each node organization; a per-node one-time bootstrap token creates the first approved account; later accounts require one vote from every configured channel-admin organization, with rejection terminal. This does not satisfy the authoritative requirement to extend the teammate backend and is not accepted for the final stack.
- Added `docker/ips-auth/auth_registry.py` for scrypt password storage, expiring/revocable sessions, CSRF validation, login rate limiting, org-linked accounts, consensus votes, and audit rows in the shared persistent SQLite volume. Added `docker/ips-node/auth_gateway.py` to gate KRAP3 APIs, disable legacy organization/password routes, enforce same-origin/CSRF checks for writes, and verify channel-admin authority before join votes. Raw KRAP3 API port 8081 is not published and is restricted to loopback; host API ports terminate on gateway port 8080.
- Unified UI prototype uses server email sessions and provides bootstrap and approval controls. Collector data reads require the same session; signed peer intake keeps independent Ed25519/HMAC checks; flowmeter ingest remains localhost-only. Rewire this flow into the teammate KRAP3 backend before claiming auth acceptance.
- Fixed a DB path default-argument bug found during testing and updated collector route tests to use an authenticated session.
- Verification: all 7 focused auth tests and the full root suite pass (92 tests using `.venv\Scripts\python.exe`). Compose configuration, Python compilation, and `git diff --check` pass. `ips-lab-auth-registry:phase1` built with image ID `sha256:087c51ddd1961cf49e168b86a139e30ac6ce5b250e63eefdbb10d77f6cfd8be4`; the latest node image rebuild failed fetching Ubuntu packages. No containers were started. Auth account/vote/audit records are stored in SQLite, not Fabric.
- Runtime/browser verification remains open. No containers were launched or recreated; default nodes still use their previous image. Overall acceptance remains incomplete for teammate-backend auth integration, node-c health, model feature parity, teammate license/integration, receiver/outbox wiring, EXE/victim setup, and bounded end-to-end attack tests.

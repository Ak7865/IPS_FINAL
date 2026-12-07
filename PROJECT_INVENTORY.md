# Project Inventory

**Snapshot date:** 2026-11-30 (Asia/Kolkata)  
**Scope:** Phase 0 read-only inspection of the existing workspace. No application source, model, executable, teammate source, runtime event, or build artifact was changed. No test, build, Docker, Suricata, or attack command was run.

## Repository and preservation state

- Workspace: `D:\IPS-Lab\Shared\IPS-Project`
- Branch created for this documentation phase: `codex/phase-0-inventory`
- The branch points to the same pre-change `master` commit. The pre-existing edits remain in the shared working tree, unstaged and uncommitted; the branch reference itself is not a backup copy of those edits.
- The checkout was already dirty before Phase 0. Existing modified tracked files: `integration/windows_ml_service/server.py`, `runtime/events/hyperledger_events.jsonl`, four files under `tools/cicflowmeter-python/src/cicflowmeter/`, two CICFlowMeter tests, and the `tools/teammate-idsProject` gitlink. Existing untracked files and directories included project notes, `krap3-docker/`, generated inventory, and CICFlowMeter tests. These were left intact and unstaged.
- No stash, reset, cleanup, or commit was performed.
- Root guidance is in `AGENTS.md`. Existing project documentation includes `README.md`, `PRD.md`, `DESIGN.md`, `ARCHITECTURE.md`, `IMPLEMENTATION_PLAN.md`, `API.md`, `DATABASE.md`, `PROMPT_WORKFLOW.md`, and `docs/`.

## Component map

| Component | Location and entry points | Current evidence and state |
| --- | --- | --- |
| Admin panel | `k-ra3p-ui/k-ra3p-ui/`; Next.js app routes under `app/`, proxy at `app/api/ips/[...path]/route.ts`, helpers under `lib/` | Next.js 14.2.15, React 18.3.1, TypeScript 5.5.4. Scripts: `npm run dev`, `npm run build`, `npm start`. Pages include dashboard, alerts, blocked IPs, rules, nodes, traffic, audit, reports, users, and API keys. `.env.local`, `node_modules/`, and `.next/` were present; configuration values were not read. Runtime UI behavior was not tested. |
| Existing IPS/ML API | `integration/windows_ml_service/server.py` | Python `http.server` API; run instructions use `.venv\Scripts\python.exe integration\windows_ml_service\server.py`. Environment settings include `IPS_PROJECT_ROOT`, `IPS_API_HOST`, `IPS_API_PORT`, `IPS_EVENT_DIR`, `IPS_NODE_ID`, `IPS_ORG_ID`, `IPS_ORG_NAME`, and `IPS_MODEL_VERSION`. The API currently acts as a central service. |
| Existing ML artifacts | `ml/models/` | Binary Random Forest and XGBoost artifacts, multiclass Random Forest and XGBoost artifacts, and XGBoost label encoder are loaded from fixed relative paths by `server.py`. No training or model modification occurred. |
| ML training/evaluation | `src/preprocessing/`, `src/training/`, `src/evaluation/`; reports in `ml/reports/` | Source scripts and generated evaluation JSON/figures are present. Dataset directories `datasets/raw`, `interim`, `processed`, and `splits` exist and are git-ignored. Dataset contents were not inspected. |
| Suricata integration | `integration/node_a_suricata/`, `integration/node_b_suricata/`, `integration/node_c_suricata/`; forwarder at `integration/node_a_suricata/eve_forwarder.py` | Startup scripts and EVE alert forwarding source are present. Existing integration documentation describes Suricata as external on Linux/Kali. No project-owned node `suricata.yaml` or `.rules` file appeared in the source/config search. Forwarder presence does not establish packet capture or detection. |
| Existing Windows attacker app | `attack_simulator/` | Python/CustomTkinter GUI (`app.py`), GUI widgets, simulation modules, config JSON, PyInstaller spec and build script. Config defines normal traffic, SQLi, brute force, and controlled DoS. Defaults restrict targets to listed private ranges/loopback and cap durations/rates. Source includes start/stop/pause and logging controls. No distributed DDoS mode is present in this GUI source. |
| Attacker executables | `attack_simulator/dist/IPS_Attack_Simulator.exe` and `IPS_Attack_Simulator_old.exe` | Both ignored Windows PE executables are present. Preserve both. Current file metadata did not contain ProductName/FileVersion. SHA-256: current executable `5F9EBE0B9B39A16699B085B83348FF31BE0A7430CFB0C11173AB10A25E46151D`; old copy `D1BD7B8CE46FF6D69B921F8EF4C4998727948FA7A2387A82786D74D9CA6A2BB9`. They were hashed, not launched. |
| Teammate A attacker bots | Gitlink path `tools/teammate-idsProject/` | Details are in “Teammate A” below. The local worktree is dirty and must be preserved. It is separate from the main simulator integration. |
| Additional traffic bot | `integration/bots/traffic_bot.py` | Source describes bounded normal, SQLi-shaped, login-guessing, and low-rate HTTP load traffic; README says its load mode is capped and is not a DDoS simulator. It is not a replacement for observed network flow features. |
| Flow feature extraction | `tools/cicflowmeter-python/` | CICFlowMeter source, lockfile, config, tests, and prior backup directories are present. `pyproject.toml` requires Python >=3.12 and declares NumPy, SciPy, Scapy, and Requests. Main modified files were already dirty at inspection. Existing integration docs flag live feature compatibility as unverified. |
| Docker/KRAP3 experiment | `krap3-docker/` | Untracked local Compose experiment. It has `discovery`, `krap3-org1`, and `krap3-org2`; uses bridge network `krap-net`; publishes dashboard/API and Fabric ports. It bundles KRAP3 Go source, Fabric CLI binaries/templates/scripts, and a discovery service. Details and gaps are below. |
| Event and database persistence | `runtime/events/hyperledger_events.jsonl`; KRAP3 database path in `krap3-docker/krap3/` | Existing ML API appends JSONL events and stores blocked IP state in `runtime/blocked_ips.json`. This is shared central API storage, not a database per logical IPS node. KRAP3 source initializes SQLite at `/app/database/krap3.db`; Docker README describes internal filesystem storage, with no volume mounts in Compose. |
| Existing tests | `tools/cicflowmeter-python/tests/`; `docs/TEST_REPORT.md` | CICFlowMeter tests exist. Root `tests/` has no files. The existing report lists live Suricata EVE forwarding, live flow capture/ML, browser UI, desktop GUI, and EXE launch as unverified or requiring a live lab/desktop. No tests were run during this inventory. |

## Existing API and ML contract, as inspected

Current GET routes include `/health`, `/api/health`, `/api/stats`, `/api/events`, `/api/nodes`, `/api/blocked`, and `/api/rules`. Current POST routes include node-authenticated `/flow` and `/suricata`, plus admin routes in `server.py` for blocking, unblocking, node approval/rejection, and demo clearing. The existing `/api/health` response reports blockchain submission as pending.

The model service loads artifacts from `ml/models/`. Its 11 model input columns are `Destination Port`, `Flow Duration`, `Total Fwd Packets`, `Total Backward Packets`, `Total Length of Fwd Packets`, `Total Length of Bwd Packets`, `Flow Bytes/s`, `Flow Packets/s`, `Fwd Packets/s`, `Bwd Packets/s`, and `Down/Up Ratio`. API flow keys are snake-case equivalents plus source/destination addresses, ports, and protocol. The service returns statuses including `suricata_precedence`, `benign_no_event`, and `attack_event_written`; ML attack evidence includes an event ID, prediction ID, ensemble/model outputs, and `feature_compatibility`.

`integration/requirements-runtime.txt` lists `joblib`, `numpy`, `pandas`, `xgboost`, `scikit-learn`, and `requests`. `integration/README.md` and the service label live CICFlowMeter/model feature compatibility `NOT_VERIFIED`. Docker support for this service has not been built.

## Existing build and run instructions (read, not run)

- Windows combined API + panel: `START_ALL_WINDOWS.bat`; API-only: `START_IPS_SERVER.bat`; panel-only: `START_ADMIN_PANEL.bat`. The scripts point to `.venv\Scripts\python.exe` and the Next.js app directory.
- Simulator source: `python attack_simulator\app.py`; existing executable: `attack_simulator\dist\IPS_Attack_Simulator.exe`. The documented build is `pyinstaller simulator.spec --clean --noconfirm` from `attack_simulator/`; its clean build mode can remove generated outputs, so review and back up first.
- Linux node documentation starts Suricata with `suricata -c /etc/suricata/suricata.yaml -i eth1`, then starts the EVE forwarder with its configured API URL/token. Those node config paths are external assumptions.
- KRAP3 Docker experiment: `krap3-docker/start.sh` builds the KRAP3 package and runs Compose. Its package script removes the generated `krap3-docker/dist/` directory; neither script was run.
- CICFlowMeter package declares `pytest` in its development dependency group, but no repository-level test command was documented. `npm run build` and `go build` are declared/implied by package files; neither was run.

## Teammate A — attacker bot repository

- Repository: [ParthaPKalita/idsProject](https://github.com/ParthaPKalita/idsProject)
- Pinned source snapshot: [cca1219ddaf278b94a353f4eac82e8083d53ef6c](https://github.com/ParthaPKalita/idsProject/tree/cca1219ddaf278b94a353f4eac82e8083d53ef6c)
- Parent gitlink SHA and local checkout `HEAD`: `cca1219ddaf278b94a353f4eac82e8083d53ef6c`; branch `main`.
- Local submodule worktree has modified `Ddos.py`, `Sql_injection_bot.py`, and `baseline.py`, plus three untracked `.original`/`before-stress-test` files. Do not reset or overwrite these changes.
- License: no `LICENSE` file exists in the local checkout; the pinned GitHub contents request for `LICENSE` returned 404. Treat licensing as unresolved before redistribution/integration.
- Runtime: Python 3.8+ and `requests` according to the pinned README. No `requirements.txt` was present at that commit. README setup uses `python -m pip install requests`.
- Build/test: Python scripts; README describes running `attackSimulator/Sql_injection_bot.py` and `attackSimulator/malwareSimulator.py`. The README says results record HTTP status/latency and do not establish IDS detection. No formal build or test command is documented.
- Integration point: currently separate under `tools/teammate-idsProject/attackSimulator/`; no connection to the main Windows simulator workflow was established in Phase 0.

## Teammate B — Fabric/KRAP3 material

- The local `krap3-docker/` nested Git root matches `https://github.com/leo-v16/krap3-docker` at `main`, commit `f845ccd8d68795ef82dd878b318bd4b9b480f133`. The parent workspace treats it as an untracked nested repository, not a submodule. Review details are in `TEAMMATE_FABRIC_REVIEW.md`.
- The nested working tree already contains a modified `krap3/database.go` and three untracked backup/artifact files. They remain untouched. The commit is unsigned; no license/notice file or written integration permission was found.
- Compose starts discovery plus two fixed organization services. The package script has a destructive `rm -rf dist/` step and compiles to the existing tracked `krap3/krap3` binary before packaging. It was reviewed but not run; neither were startup or test commands.
- Go modules declare Go `1.27.2`; KRAP3 uses `github.com/mattn/go-sqlite3 v1.14.53` with CGO enabled, while discovery declares no module dependencies. The script downloads Fabric v2.5.16 sample configs if absent, but versions of bundled Fabric binaries remain unverified. No chaincode source, transaction client, or automated tests were found.
- Source starts standalone peer/orderer processes. It does not create/join a channel or deploy/invoke chaincode. API and mesh identifiers are application-generated; discovery consensus is held in process-memory maps, and event/rule exchange uses HTTP/SSE. Therefore the README's Fabric transaction/synchronization claims are not confirmed by source.
- The repository URL/commit are resolved, but licensing, actual Fabric transactions, the independent-ledger contract, and secure commit-backed sync remain blockers. No source was copied or changed.

## Source, generated, ignored, and runtime data

- Source: Python service/simulator/CICFlowMeter, TypeScript/Next.js UI, Go KRAP3/discovery code, shell and batch scripts, tests, and configuration templates.
- Model assets to preserve: five files under `ml/models/` (hashes below). They are runtime inputs, not disposable build output.
- Generated outputs present: `.venv/`, frontend `node_modules/` and `.next/`, `ml/reports/` figures/JSON, `attack_simulator/dist/*.exe`, and KRAP3 compiled binaries/build tree. Their presence is not proof that the build is currently reproducible.
- Runtime/stateful files: modified `runtime/events/hyperledger_events.jsonl`; it was not read for contents or changed. Ignore rules cover secrets such as the local ML `.env` and tokens. Presence of configuration files was checked without reading secret values.
- `project_source_inventory.txt` already exists as an untracked path inventory and includes generated frontend output; it was left unchanged. This Markdown inventory separates source and generated state at a higher level.

## Preserved ML model SHA-256 baseline

| File | SHA-256 |
| --- | --- |
| `ml/models/binary/binary_random_forest.joblib` | `F506314FE8237A63CE25358413F634B6F03BDF4CF1AFF008E306C881FC92E8D2` |
| `ml/models/binary/binary_xgboost.json` | `DE7567FF0F6426DC54827885EB17DBE7CCDAB5AA4994F03D906C9402C7188D31` |
| `ml/models/multiclass/multiclass_random_forest.joblib` | `F7B27F8F3E6EF84391A37028F9763B9CD6440BE141FFCA3B188896EB327A0CF0` |
| `ml/models/multiclass/multiclass_xgboost.json` | `B946FC1783E81D8B86B3FA077C6509956B91261A33E7128AF5CDAB2E980CD3CE` |
| `ml/models/multiclass/multiclass_xgboost_label_encoder.joblib` | `50B2906AD64E567F30CB5FAED42FEBAE2A3B31DABBF880CE7DF0E7F5483F7219` |

These hashes are the Phase 0 baseline only. Recompute before and after future model-container packaging to confirm preservation.


## Master prompt supplemental inventory (2026-12-01)

### Frontend and static UI inputs

- The Next.js application is `k-ra3p-ui/k-ra3p-ui/`: Next.js 14.2.15, React 18.3.1, TypeScript 5.5.4; scripts are `npm run dev`, `npm run build`, and `npm start`. Source routes include `/`, `/login`, dashboard, alerts, blocked IPs, rules, network nodes, traffic, audit, vulnerabilities, reports, users, and API keys, plus an app catch-all route.
- The Next.js client calls relative `/api/ips/*`; `app/api/ips/[...path]/route.ts` proxies those calls to the legacy Python API selected by `IPS_API_URL` (default `http://192.168.56.1:8765`). The current `next.config.js` does not enable static export. The proxy route is a server handler, so a static conversion must replace it with a documented browser-to-backend call or another explicit backend path. No export or UI runtime test was performed during this inventory update.
- `lib/auth.ts` labels authentication as demo auth and stores account/session data in browser `localStorage`; it is not backed by the Python API. `lib/pages.ts` contains hard-coded sample rows and counters for several pages. The migration must preserve the routes and clearly distinguish live API data from demo/unsupported views.
- The checked-in HTML files are `krap3-docker/krap3/web/index.html` (served by KRAP3's Go `ui.go`), `krap3-docker/krap3/build/web/index.html` (build output), and `krap3-docker/discovery/web/discovery.html`. No separately identified teammate HTML/CSS/JS UI folder was found. The KRAP3 and discovery HTML sources are in the pinned nested checkout; preserve them because the repository has no license and their relationship to the unified UI remains unresolved.
- KRAP3's `ui.go` serves `/` from `KRAP3_HOME/web/index.html`, serves existing files below `/`, and reverse-proxies `/api/*` to its local API. This static server is the current node UI path; the Next.js panel is a separate legacy host UI. A feature/page mapping and backend compatibility review are required before replacing either source.

### Port and node configuration inventory

- Current port assignments and interface semantics are in `PORTS.md` and `config/ports.json`. The current Compose file still owns runtime defaults; the JSON map is not consumed by a generator yet.
- Compose currently defines only `node-a` and `node-b`. It has no node-spec generator and has not started `node-c`. Host UI/API/collector ports are loopback-bound; Fabric ports are not host-published; the scorer uses port 8092 inside each node/flowmeter shared namespace.
- No dedicated victim/test-service container or port is configured. Do not designate the KRAP3 UI/API ports as an attack target without reviewing and adding an isolated target service.

### Git/repository boundaries

- Parent repository root: this project checkout, branch `codex/phase-0-inventory`, remote `origin` at `https://github.com/Ak7865/Intrusion-Detection-System-Intrusion-Prevention-System.git`; the worktree contains pre-existing dirty and untracked state. The branch points to the pre-change `master` commit and is not a snapshot of uncommitted work.
- Teammate attacker repository is the nested Git root `tools/teammate-idsProject/`, remote `origin` at `https://github.com/ParthaPKalita/idsProject.git`, branch/upstream `main`/`origin/main`, current HEAD `cca1219ddaf278b94a353f4eac82e8083d53ef6c`. Its current worktree has modified `Ddos.py`, `Sql_injection_bot.py`, and `baseline.py`, plus three untracked backup copies; all are preserved. No `LICENSE` or `requirements.txt` was found in the earlier inventory.
- `krap3-docker/` is a nested Git root at the verified teammate remote/commit above; it is not configured as a parent submodule. Do not push, merge, or copy teammate source until license/permission and actual Fabric transaction behavior are resolved. No push attempt has been made and no push error is available to diagnose.

### Recovery boundary

The existing branch isolates the current task from `master`, but the checkout remains dirty and the branch does not back up the pre-existing uncommitted edits. No destructive cleanup, reset, or broad staging was performed. A clean backup of all user/runtime/generated data has not been created; preserve current workspace state and avoid destructive cleanup.

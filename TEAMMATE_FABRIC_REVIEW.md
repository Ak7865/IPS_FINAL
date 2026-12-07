# Teammate KRAP3/Fabric Repository Review

**Reviewed:** 2026-12-01 (Asia/Kolkata)  
**Repository:** https://github.com/leo-v16/krap3-docker  
**Pinned source:** `main` at `f845ccd8d68795ef82dd878b318bd4b9b480f133` (`First Commit`)  
**Local path:** `krap3-docker/`

## Repository and working-tree state

- `krap3-docker/` is a nested Git repository inside the IPS workspace, not a submodule. Its `origin` fetch/push URL is the GitHub URL above; current branch/upstream are `main` / `origin/main`. Local HEAD matches the reviewed remote `main` commit.
- The commit is unsigned and is the only commit in this checkout. The public repository tree and local tracked tree contain no `LICENSE`, `LICENCE`, `COPYING`, or `NOTICE` file. No separate written integration permission is recorded in the workspace.
- The nested checkout already has local changes: modified `krap3/database.go`; untracked `krap3/api.go.before-ips-session.bak`, `krap3/database.go.before-ips-session.bak`, and `krap3/krap3.updated`. Preserve these files and the existing tracked `krap3/krap3` binary.
- This review did not modify files under `krap3-docker/`, stage or commit either Git repository, or push to GitHub. Push permission/error status is therefore untested.

## License, dependencies, and build/test instructions

- No repository license was found. The binary bundle also lacks an inventory of upstream versions/licenses. Treat redistribution/integration permission as unresolved until the repository owner supplies a license or written permission and the binary notices are identified.
- `krap3/go.mod` declares Go `1.27.2` and `github.com/mattn/go-sqlite3 v1.14.53`; the package script sets `CGO_ENABLED=1`. `discovery/go.mod` declares Go `1.27.2` and no module dependencies. The container definitions use `ubuntu:22.04` and `alpine:3.20`.
- `krap3/blockchain/scripts/start.sh` downloads Fabric sample configuration from tag `v2.5.16` when templates are absent. This does not establish the version of the bundled Fabric executables, which remains unverified.
- The README startup path is `./start.sh`, with `./status.sh` and `./stop.sh` for operations. `start.sh` runs `build-package.sh` if `krap3/krap3-package.tar.gz` is absent. The build script runs `go build -o krap3`, deletes `dist/`, creates the package, and copies the package into the Docker build context. `krap3/krap3` is an existing tracked binary, so running this script would overwrite it; the script was reviewed but not run. `dist/` is currently absent.
- No test files or documented automated test command were found in the tracked repository. `docker compose -f krap3-docker/docker-compose.yml config --quiet` passed, which validates Compose syntax only. No build, test, container startup, or runtime command was run during this review.

## Implemented behavior found in source

- The Fabric startup script creates organization certificates with `cryptogen`, starts one orderer and one peer, and downloads configuration templates if missing. It does not create/join a channel, install/approve/commit chaincode, or submit/evaluate a chaincode transaction. No chaincode source or Fabric SDK dependency was found.
- The Go API generates strings such as `tx-<sha256>`, `tx-rule-*`, and `tx-join-ch-*` and returns/publishes them as transaction identifiers. These are application-generated identifiers, not Fabric transaction responses. `/api/ledger/events` is the in-process event hub's SSE stream; `/api/ledger/broadcast` and the mesh relay application events over HTTP.
- The discovery service stores nodes, networks, and join requests in process-memory maps. Its HTTP approval flow does not write Fabric channel configuration. The API also has a fallback that marks a channel join approved if the discovery service is unavailable.
- The Go peer mesh uses unauthenticated HTTP/SSE and directly imports events/rules; it does not implement the IPS project's signed manifest, replay/version checks, local rule-activation verification, or commit-backed receiver acknowledgment.
- The repository README describes a shared channel and real-time rule/event synchronization. Source inspection shows application-level discovery/HTTP behavior and generated IDs, not a verified shared Fabric channel or committed cross-node state. The standalone Compose definition has no data volumes despite the prompt's persistence requirement.

## Integration decision and remaining gate

**Review complete; Fabric integration remains blocked.** The repository URL, branch, commit, local match, dependency declarations, and build/start instructions are now recorded. The missing license/permission and absent channel/chaincode transaction path prevent treating this project as the required Fabric implementation. Its claimed discovery consensus and mesh are not substitutes for Fabric commits, and its shared-channel README flow also needs reconciliation with the IPS requirement for independent per-node ledgers.

Before integration, obtain from the repository owner:

1. A repository license or explicit written permission, plus provenance/licenses for bundled Fabric binaries.
2. Pinned Fabric executable versions and a reproducible dependency/build/test procedure that does not overwrite preserved artifacts.
3. The actual channel/ledger topology, channel creation/join procedure, chaincode source and lifecycle, identity/TLS configuration, and transaction functions.
4. A real submission result contract that returns the Fabric transaction ID and commit status, including explicit failure behavior.
5. Evidence that each IPS node records locally and independently, followed by the application-level signed sync/apply/commit-ack behavior required by the master prompt.

Until these items are supplied or implemented by the teammate, keep the IPS Fabric adapter as an explicit interface, leave the P9 outbox disabled, and do not report ledger commits or peer synchronization. Continue independent tasks that do not depend on these missing contracts.

## IPS-owned local Fabric adapter status (2026-12-01)

The teammate repository remains unchanged and still has no chaincode transaction path. To continue independent work, the IPS workspace now contains an IPS-owned Go CCAAS chaincode, per-node Fabric participation/channel bootstrap, lifecycle install/approve/commit, a real-receipt client, and a durable collector-to-ledger queue. It uses the Fabric CLI/orderer/peer assets already present in the local KRAP3 bundle; it is not a rewrite of, or evidence for, the teammate's application-level mesh.

An isolated validation confirmed Fabric v2.5.16 and `ipsledger` on separate node-validation5 and node-validation6 ledgers. On node-validation6, a benign HTTP probe generated an actual Suricata EVE alert with test ID `SAFE_FABRIC_PIPELINE_NODE6_20261201`, SID `99000001`, and flow `1309052769105064`. The node collector committed the derived record; chaincode readback matched the saved record and an idempotent retry returned transaction ID `67cc431ed808870f07f65173996014bbd1db0696415be14856277db9882d6b26`. Node-validation5 independently committed a safe synthetic validation record with transaction ID `a6eefcae97c4bb55223f7f3756ecdb1be33cf882c226d559c17be4a8be616435`.

These results verify the IPS-owned local ledger path on isolated validation nodes. They do not resolve teammate license or binary provenance, do not authorize redistribution, and do not verify cross-node signed rule synchronization. The active default node-a/node-b containers were not recreated. Keep the P9 peer outbox disabled until the receiver's approval/apply/local-commit path returns a verified commit ACK and two-node reconnect synchronization is tested.

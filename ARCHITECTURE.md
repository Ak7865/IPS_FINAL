# Architecture

## Agreed topology
One Docker container per logical IPS node; multiple processes inside each container. Two nodes first, then scale to N. Each node has unique NODE_ID/ORG_ID and isolated persistent storage.

## Node processes
KRAP3 dashboard/API, Suricata, local rule manager, sync agent, node-local DB, and independent Fabric peer/orderer/identity components as feasible. Each node has its own Fabric network and ledger.

## Detection path
Actual traffic → node Suricata. If Suricata alerts, persist the alert and do not send the same flow to ML. Otherwise extract the existing ML service's documented features and submit them. Persist ML response. Rule generation/deployment from ML remains disabled unless explicitly reviewed.

## Rule application
Back up current rules; validate syntax with `suricata -T` and policy; write atomically; reload; verify active; rollback on failure. Require approval according to local policy.

## Cross-Fabric sync
Fabric ledgers are independent. A custom application protocol sends signed, versioned rule manifests. Receiver checks signature/trust, origin, hash, version, expiry, replay/duplicate, policy, and local syntax; then applies under local policy and records the imported update in its own Fabric. Fabric does not automatically merge ledgers.

## Network and ML
Start with Docker bridge; bridge containers are logical devices, not separate physical LAN devices. The current host/Kali prototype uses ML at 192.168.56.1:8765. The target runs the existing scorer locally per node behind that node's inspection gate.

## GitHub teammate code and attacker EXE
Inspect repository URL, license, commit SHA, dependencies, tests, and integration boundary. Use branch/fork/isolated copy. Preserve original source and binary. Record attacker executable name/version/SHA-256 and run only against authorized lab targets.

## MVP
Two healthy nodes, actual Suricata events, existing ML path, four attack demos, safe rule validation/application, one signed update exchange, and local Fabric records.

## Phase 0 inventory notes (2026-11-30)

This file records the target design. The repository inventory and current implementation status are in [PROJECT_INVENTORY.md](PROJECT_INVENTORY.md) and [PROJECT_STATUS.md](PROJECT_STATUS.md). The target has not been implemented or runtime-verified.

### Current implementation observations

- The existing IPS API is a Windows-hosted Python service with a shared JSONL event file. The Compose experiment under `krap3-docker/` is separate from the existing IPS API and UI.
- `krap3-docker/docker-compose.yml` starts a discovery service and two fixed Org1/Org2 KRAP3 services. Its README describes joining a shared Fabric channel. Phase 1 resolves this conflict: the target keeps each node on its own Fabric network and carries updates over the signed application protocol; the shared-channel topology is not used for target ledger isolation.
- The attack simulator source currently submits category-specific, hand-authored CICFlowMeter feature profiles to the central `/flow` route. The current path cannot serve as evidence that those features came from the traffic Suricata inspected.
- Suricata EVE forwarding scripts exist for the legacy central service. Phase 0 found no node-ready config or rule set; Phase 3 adds a separate per-node Suricata runtime and local collector without changing the legacy forwarder.
- The existing rule generator contains a prototype append/reload path and a blockchain stub. The full validation, approval, atomic install, active verification, and rollback lifecycle remains a target requirement.
- The KRAP3 Go prototype has an application-level event-stream and peer-mesh implementation. The source does not establish the required signed/versioned rule manifest protocol or prove a local Fabric transaction for every imported rule.

### Node role and network constraints

Node roles are per-test behavior. Every node can receive traffic and act as the victim for that traffic, and every node can originate or receive an update. Compose bridge addresses represent logical lab nodes; they do not create separate physical LAN devices. The deployment must keep node identity, database, Suricata configuration/rules, and Fabric ledger storage independent.

The Docker node proposal must retain Suricata as the first inspection engine. ML may score only actual observed flow features after the victim's Suricata inspected the relevant traffic and no matching alert was processed. A direct `/flow` call alone is no proof of inspection.

### Remaining implementation inputs

- Obtain and review the Fabric teammate's canonical repository URL, pinned commit, license, Fabric version, chaincode, identities, and transaction API. The current local KRAP3 tree is a candidate codebase, not verified teammate provenance.
- Implement each node's local Fabric transaction adapter and per-peer signed update acknowledgement under the Phase 1 contract below.
- The node-local InspectionGate correlates measured CICFlowMeter features to completed Suricata EVE flows by normalized bidirectional tuple and time window. General test-registry correlation remains future work.
- Confirm the actual runtime feature profile and model compatibility using captured flows and the existing model artifacts.

## Phase 1 target baseline (documentation decision, 2026-11-30)

This is the target architecture for implementation phases. Current README and Kali/Windows run guides describe the existing prototype. The target below does not describe implemented or tested behavior.

### Node template and dynamic roles

Use one Compose service definition per logical node, all built from the same node image. Start with configured `node-a` and `node-b`; each gets unique `NODE_ID`, `ORG_ID`, API ports, peer trust configuration, and separate volumes for operational data, Suricata rules/logs, and its own Fabric network/ledger. Add nodes from a node-spec configuration that generates explicit service instances. No configuration field permanently assigns attacker, victim, or observer roles.

Each node template contains a KRAP3 node API/dashboard and operational store, Suricata and EVE collector, actual-flow extractor and inspection gate, the existing ML scorer, safe rule manager, Fabric adapter/network processes, synchronization agent, health/logging, and a lab-only test agent. A supervisor starts and stops these processes together. Readiness reports component states separately.

The Windows attacker executable remains a Windows-host operator application. It selects target, category, bounds, and test ID; it may dispatch an authorized run to a selected node's test agent. The node agent is the runtime attacker for that test and uses reviewed teammate bot code. The executable itself is not copied into or launched from Linux. A host-origin run remains attributable to the application. Any node may be selected as a test source in a later run and may receive traffic in another run.

On a Docker bridge, a node's Suricata observes traffic delivered to that node's interface. Other nodes receive detection/update events through the peer protocol. Passive packet observation of traffic addressed to another node requires explicit routing or packet mirroring; the default bridge does not imply that visibility.

### Suricata-first inspection gate

For a victim node, the sequence is:

```text
test source -> victim service/interface -> victim Suricata -> EVE + observed flow
  -> inspection gate
     -> ALERT_MATCHED: persist Suricata alert; skip ML for that flow
     -> INSPECTED_NO_ALERT: submit actual measured features to local ML scorer
     -> INSPECTION_INCOMPLETE: persist status; do not call ML or claim detection
```

The gate correlates actual Suricata and flow-extractor output by normalized bidirectional 5-tuple and time window, then marks inspection complete only after the flow is closed or the configured observation window expires with capture health confirmed. Attach a test ID when the test registry can correlate it. A `/flow` request by itself never proves inspection. Missing capture, incomplete correlation, or unhealthy Suricata fails closed to `INSPECTION_INCOMPLETE`.

For a Suricata alert, persist the real EVE record, signature/SID, tuple, and test ID if known; write the local Fabric event and publish a signed detection-event manifest. Do not send that flow to ML. For a non-alerted inspected flow, use the existing 11-feature model schema. An ML attack creates a rule candidate only; local policy, SID conflict, syntax validation against the node's Suricata version, atomic install, reload, active verification, and rollback must finish before the update is reported as applied. Detection, validation, application, synchronization, and blocking are separate states.

### Local data and ML boundary

The KRAP3 SQLite database is the candidate per-node operational store for events, tests, rules, peer acknowledgements, and current component status, with an independent named volume for every node. Keep the Fabric ledger on its own volume. Preserve the current JSONL event file as legacy import/export evidence during migration; never use a shared JSONL path for node state.

The ML runtime is built from `integration/windows_ml_service/`, `integration/requirements-runtime.txt`, and only the required files under `ml/models/`. Do not bring `src/`, `datasets/`, or `ml/reports/` into its image. Run one scorer per node with the existing artifact relative paths and environment configuration. Make the node inspection gate the only caller. Move operational persistence to the node-local store while preserving current model loading and input/output schema through a narrow adapter.

### Independent Fabric and application-level synchronization

Each node owns its Fabric identities, peer/orderer, local channel/chaincode instance, and ledger volume. A two-node demo therefore has two local Fabric networks; they do not join a shared Fabric channel. This satisfies local record independence but provides no Fabric consensus across nodes. Cross-node agreement comes from the signed application protocol and per-peer acknowledgements.

Do not label a content hash, timestamp-derived string, event ID, or local database key a Fabric transaction ID. The local adapter returns the actual peer/orderer submission result and transaction ID or a failure. If the teammate implementation cannot provide that interface, Phase 6 retains a documented adapter boundary and reports Fabric unavailable.

After an origin commits its local detection or applied-rule event, it publishes a signed, versioned manifest. Use distinct manifest types `DETECTION_EVENT` (evidence only) and `RULE_UPDATE` (rule content and hash). A receiver verifies schema, trusted origin/key, signature, hash, version, expiry, and durable duplicate/replay status. For `RULE_UPDATE`, it then applies local policy and the complete rule lifecycle, commits the imported result to its own Fabric ledger, and returns an acknowledgement containing its real local transaction ID and rule state. An update is synchronized only after that acknowledgement. Offline peers reconcile from their last accepted origin/version.

The initial Compose peer registry is configuration-driven. Node IDs and public trust keys are unique; private signing keys and Fabric credentials are node-specific secrets. Peer registration never assigns runtime attacker/victim/observer roles.

### Prevention status

An alert rule or installed rule does not prove traffic was blocked. The first acceptance path verifies detection and safe rule activation. Blocking remains `NOT_VERIFIED` until the selected inline/drop enforcement path is configured for the container network and a separate bounded lab check confirms packets are prevented from reaching the victim service.

### Phase 1 implementation boundary

This baseline resolves the shared-channel conflict by selecting independent local Fabric networks and app-level synchronization. The untracked KRAP3 prototype remains preserved as a candidate. Its HTTP/SSE mesh and generated transaction-like IDs do not meet the signature, ledger-commit, rule-validation, and acknowledgement contract. Review its owner/license/source provenance before selecting code for reuse. No application, Compose, model, or attacker file was changed in Phase 1.

## Phase 2 runtime skeleton (verified 2026-11-30)

`compose.ips-nodes.yml` and `docker/ips-node/` add two services, `node-a` and `node-b`, using the checked-in Linux/amd64 KRAP3 executable and selected existing Fabric assets. The root `.dockerignore` allowlists only the node wrapper and files required for the image, excluding unrelated project files and local configuration. The earlier `krap3-docker/docker-compose.yml`, source, and package script remain untouched. The node API/UI host ports bind to loopback; nodes and the existing discovery registry use a dedicated Compose bridge. The registry is shared infrastructure, not a node role.

Each node has unique `NODE_ID`, `ORG_ID`, and `ORG_NAME`, plus five distinct named volumes for the SQLite database, Fabric data/ledger, identity metadata, reserved Suricata configuration, and reserved Suricata rules. The existing KRAP3 script derives its generated Fabric organization identity from `ORG_NAME`; `ORG_ID` is recorded in node metadata but is not yet consumed by that script. No permanent attacker/victim/observer role is configured.

The copied Fabric scripts are converted from CRLF to LF only in the Docker image. Runtime checks verified each node's API, peer process, orderer process, local identity and database, peer reachability across the bridge, and a graceful stop/restart. This is process and storage evidence, not proof of committed Fabric transactions, channel/chaincode behavior, or teammate Fabric integration.

At the end of Phase 2, Suricata had not been installed, and the strict health check covered only the KRAP3 API and peer/orderer processes. Phase 2 did not verify packet inspection, ML fallback, rule changes, attack traffic, or peer synchronization. Docker bridge containers remain logical devices rather than separate physical LAN devices; another node requires explicit routing or mirroring to inspect a peer's traffic.

## Phase 3 sensor and inspection gate (verified 2026-12-01)

The separate node image installs pinned Suricata `1:8.0.8-0ubuntu2` from the OISF stable PPA. It validates configuration/rules before startup, captures on each node's `eth0` using AF_PACKET, and writes EVE output to a separate persistent volume per node. The EVE collector tails those files and persists actual `alert` and `flow` records in a node-local SQLite database. The image's health check now also requires the Suricata main process and collector capture-readiness endpoint.

The collector exposes read-only `/api/v1/alerts`, `/api/v1/flows`, and `/api/v1/inspection` routes on port 8091. Inspection is keyed by Suricata `flow_id`: a persisted matching alert returns `ALERT_MATCHED`; a completed EVE flow with no matching alert returns `INSPECTED_NO_ALERT`; a missing/unclosed flow or unhealthy capture returns `INSPECTION_INCOMPLETE`. The HTTP probe rule uses SID `99000001`, action `allowed`, and only verifies the capture/EVE/persistence path. Test IDs are extracted from EVE metadata or HTTP query parameters when present.

The collector accepts measured CICFlowMeter flows, correlates each against a unique completed Suricata flow by tuple and time, and invokes the Python 3.12 loopback scorer only for `INSPECTED_NO_ALERT`. A matching alert is persisted as `ALERT_MATCHED` / `SUPPRESSED`; missing, ambiguous, or unhealthy inspection fails closed. Runtime evidence verifies one benign score and one alert suppression. Feature parity remains `NOT_VERIFIED`, so scores are experimental and are not validated attack detections. Test-registry correlation, rule validation/reload/rollback, Fabric transactions, peer synchronization, and packet blocking remain unimplemented or unverified. Detailed evidence is in `TEST_RESULTS.md` and operating instructions are in `docker/ips-node/README.md`.

To add a node, add a Compose service instance with a unique identity, loopback ports, and new per-node volume names. Compose replicas are not used because they would duplicate the configured identity and volume mapping. Operational instructions and this boundary are in `docker/ips-node/README.md`.

## IPS authentication prototype (not accepted integration; runtime open)

The IPS node image keeps the original checked-in KRAP3 executable and separately compiles the teammate Go source as `/app/krap3-integrated`. The integrated API owns per-node email accounts and sessions in its SQLite database; the per-node gateway on port 8080 proxies auth requests to its loopback-only API on port 8081. Discovery snapshots configured channel-admin organizations and records unanimous account approval using per-node tokens. The separate registry prototype remains in source but is removed from active Compose. Discovery source compiled; KRAP3 source compilation and Go auth tests remain pending. Discovery auth requests/votes are in memory and are not Fabric transactions; runtime/browser verification remains open.

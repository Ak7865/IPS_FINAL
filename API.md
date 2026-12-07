# API Contract (implemented routes and proposed contracts)

Use JSON, authenticated operator/peer routes, correlation IDs, node IDs, UTC timestamps, and structured errors. Do not invent ML routes or feature fields; inspect the actual ML service.

## Operator routes
- `GET /api/health`
- `GET /api/nodes`
- `GET /api/events?node_id=&category=&since=&limit=`
- `GET /api/events/{event_id}`
- `GET /api/rules`
- `POST /api/rules/{id}/validate`
- `POST /api/rules/{id}/approve`
- `POST /api/rules/{id}/apply`
- `POST /api/rules/{id}/rollback`
- `GET /api/sync/status`
- `GET /api/tests`

## Peer routes
- `GET /peer/v1/health`
- `GET /peer/v1/manifest?after_version=`
- `POST /peer/v1/rule-updates` (signed manifest; verify before queue/apply)
- `GET /peer/v1/rule-updates/{id}`

## Manifest
schema_version, update_id, origin_node_id/org_id, version, created_at, expires_at, SID/revision, content_hash, rule content/reference, signature, signing_key_id, policy_tags.

## Status meaning
Detected = sensor/model alert. Applied = active rule verified. Synced = peer completed processing. Blocked = independently verified enforcement only.

## Phase 3 Suricata collector routes (implemented)

These read-only routes run on each node's collector port `8091` and use node-local SQLite records. They are separate from the proposed operator and peer API routes below.

- `GET /healthz` — collector, database, Suricata process, configured interface, EVE-file readiness, and ML scorer status (`ml_scorer`, `ml_load_error`). Scorer readiness is reported separately from sensor readiness.
- `GET /api/v1/alerts?test_id=<id>&limit=50` — persisted alert fields and raw EVE event; `test_id` is optional.
- `GET /api/v1/flows?flow_id=<id>&limit=50` — persisted flow fields and raw EVE event; both query parameters are optional.
- `GET /api/v1/inspection?flow_id=<id>` — `ALERT_MATCHED`, `INSPECTED_NO_ALERT`, or `INSPECTION_INCOMPLETE`, computed from the node's persisted Suricata EVE records.
- `POST /api/v1/captured-flows` — accepts measured CICFlowMeter flow records from the local sidecar only; validates and persists records idempotently.
- `GET /api/v1/ml-decisions?limit=50&outcome=<value>` — read-only node-local gate and scorer outcomes, including score response where available.
- `GET /api/v1/rules/status` — reports rule lifecycle disabled/ready state and active Suricata ruleset counts.
- `POST /api/v1/rules/apply` — disabled-by-default, approval-gated install for one alert-only local rule; validates, atomically writes, reloads, verifies, and rolls back on failure.

The measured CFM event includes additive `totlen_fwd_payload_bytes` and `totlen_bwd_payload_bytes` counters. These transport-payload totals feed the model's forward/backward packet-length and Flow Bytes/s inputs; existing network-layer byte fields remain available. The internal InspectionGate correlates CFM features to completed Suricata EVE flows by direction-independent tuple and overlapping time window. It requires one unique match and healthy capture. A matching alert suppresses scoring; only `INSPECTED_NO_ALERT` invokes the local scorer. Missing, ambiguous, or unhealthy inspection fails closed. Test IDs are extracted from EVE metadata or HTTP query parameters when present; general test-registry correlation is still unimplemented.

Rule application requires the per-node `SURICATA_RULE_LIFECYCLE_ENABLED`, `SURICATA_RULE_APPROVAL_TOKEN`, and `SURICATA_RULE_APPROVER` environment settings. `POST /api/v1/rules/apply` uses the `X-Rule-Approval` header and a JSON body containing `rule`, `approved_by`, and `approval_ref`. The configured identity and token must both match. Only `alert` actions and SIDs in 9000000–9999999 are accepted. Validation uses the pinned node Suricata binary. A blocking socket reload and zero-failure, one-rule-count increase are required; otherwise the previous rule file is restored and rollback is verified. The route remains disabled by default; ML output does not automatically create rules.

The scorer runs on loopback port `8092` inside the per-node CICFlowMeter sidecar's shared network namespace. Its `GET /healthz` and `POST /api/v1/score-flow` routes are internal and are not published to the host. The scoring adapter calls only the existing pure `server.py::score_flow()` function. Results are labeled `SCORED_EXPERIMENTAL` while feature compatibility remains `NOT_VERIFIED`; this is not a detection or blocking result.

## Phase 5 operator rollback route (live verified for one alert-only test rule)

Unit and local HTTP-handler tests pass. A controlled node-a apply/reload/rollback was live verified (active counts 1?2?1; zero failures); rule management was then returned to disabled mode.

## Phase 7 peer intake (implemented; processing remains pending)

- `POST /peer/v1/rule-updates` is served by the node-local collector on port 8091. It is disabled when the configured peer trust file is absent or contains no peers.
- The request body is a schema-version-1 `RULE_UPDATE` or `DETECTION_EVENT` manifest signed with Ed25519. Transport authentication uses a per-peer HMAC key and fresh timestamp/nonce headers (`X-Peer-Id`, `X-Peer-Timestamp`, `X-Peer-Nonce`, `X-Peer-Auth`). Trust keys are provisioned as files under the configured trust directory; no key is generated or logged by the service.
- The Ed25519 signature is base64 over UTF-8 canonical JSON of all manifest fields except `signature` (sorted keys, compact separators, UTF-8 characters preserved). `X-Peer-Auth` is lowercase hex HMAC-SHA-256 over `timestamp + LF + nonce + LF + lowercase_sha256(raw_request_body)`. The transport timestamp is Unix seconds; nonce is 32-128 hex characters. Transport nonces are persisted before manifest parsing, so an authenticated malformed request cannot reuse its nonce.
- The receiver checks peer identity, signature key ID, signature, content SHA-256, UTC expiry/TTL, update ID, per-origin monotonic version, replay nonce, idempotency, alert-only SID/revision structure, and Suricata syntax for incoming rules. A version gap is persisted as `QUEUED_GAP` and promoted once the missing contiguous update arrives.
- Valid rule updates return `PENDING_APPROVAL`; detection events return `PENDING_LEDGER`. The response always sets `synced: false`, `local_rule_status: NOT_APPLIED`, `fabric_status: NOT_COMMITTED`, and `fabric_transaction_id: null`. This route does not install a rule, submit a Fabric transaction, or acknowledge synchronization.
- Node operators must provision `IPS_PEER_TRUST_FILE` entries containing `peer_id`, `org_id`, `key_id`, a relative Ed25519 public-key path, and a relative HMAC transport-key path. HMAC files must be at least 32 bytes and mode 0600 on Linux. Compose defaults to a missing trust file, so peer sync stays disabled.

## Phase 7 origin outbox (implemented library; disabled and not wired to Fabric)

- `enqueue_committed_peer_update(manifest, fabric_receipt)` is an in-process integration hook for a reviewed Fabric adapter. It rejects receipts without `status: COMMITTED`, verifies the local Ed25519 signature, and requires the receipt transaction ID to equal `origin_fabric_transaction_id` in the signed manifest.
- The durable outbox records one delivery per configured peer, retries with capped exponential backoff, and stops expired manifests as `EXPIRED_NEEDS_REISSUE`. It records the origin and receiver Fabric transaction IDs separately.
- The receiver response is authenticated over HTTP status, request nonce, timestamp, and response body. The outbox marks `SYNCED` only when the peer returns HTTP 200 with the matching IDs, `synced: true`, local rule `ACTIVE_VERIFIED` when applicable, Fabric `COMMITTED`, and a nonempty receiver transaction ID.
- Configure optional peer endpoint values in the trust file and set IPS_PEER_OUTBOX_ENABLED, IPS_PEER_SIGNING_PUBLIC_KEY_FILE, and IPS_PEER_SIGNING_KEY_ID to enable the worker. Compose defaults the worker to off. The IPS-owned local Fabric client currently has no runtime caller to the enqueue hook, and the receiver returns pending states; no live outbox delivery or peer sync is claimed.

## P8/P9 local Fabric record API (implemented; isolated path verified)

These node-local collector routes expose the IPS-owned local Fabric adapter. They report local node state and do not expose peer synchronization.

- GET /api/v1/fabric/status — reports local bootstrap readiness, Fabric version, channel/chaincode readiness, and the bootstrap ledger-height snapshot. A ready response does not mean a new record was committed.
- GET /api/v1/fabric/records?record_id=<id> — returns the local submission queue state and, when committed, the actual Fabric transaction ID and attempt/error fields for the requested record.
- Suricata alert summaries and verified rule lifecycle events enter the durable local queue. The worker marks a row committed only after validating a Fabric CLI commit receipt and confirming chaincode readback. Repeated record IDs are idempotent.
- In isolated validation, a benign Suricata EVE alert was committed and read back on its own ledger. The outbox remains disabled and has no caller; accepted peer records remain pending until receiver apply and local commit are implemented.

## Email authentication in KRAP3 source (integration verification pending)

Host API ports `18081` and `18082` terminate on the per-node auth gateway at container port `8080`. The integrated KRAP3 Go API listens internally on `8081`; it is not published and node firewall rules restrict it to loopback. Discovery (`8090`) is internal-only Compose infrastructure. The separate auth-registry prototype is not an active service.

- `GET /api/auth/context` and `GET /api/auth/channels` expose the node's linked organization and configured channel choices for registration.
- `POST /api/auth/register` accepts `{email,password,organizationName,channelName?,bootstrapToken?}`. A valid unused per-node bootstrap token creates the first approved account. Normal registration requires a valid channel and creates a `PENDING` account.
- `POST /api/auth/login` accepts `{email,password}` and sets `ips_session` (HttpOnly) plus `ips_csrf` cookies. Passwords use PBKDF2-HMAC-SHA256; sessions and CSRF hashes are stored server-side in the node KRAP3 SQLite database with an eight-hour expiry.
- `GET /api/auth/me` validates the cookie session; `GET /api/auth/pending` returns requests for channels where the linked organization is a configured admin.
- `POST /api/auth/approve` accepts `{email,channelName,action}` and requires an approved admin session plus CSRF/origin validation. One vote per configured admin organization is accepted; all configured organizations must approve, and any rejection is terminal.
- `POST /api/auth/logout` validates the session and CSRF token, revokes the server-side session, and expires both cookies.
- All other `/api/*` methods require an approved session. Writes require same-origin and CSRF. Legacy `POST /api/register` and `/api/login` return 410. `/kr3` redirects to the unified page.
- Direct collector API reads also validate the session, apart from health checks. The signed `/peer/v1/rule-updates` path retains independent signature/transport authentication. `/api/v1/captured-flows` accepts only loopback sidecar ingest.

Auth storage and internal account/session routes are implemented in additive KRAP3 Go source (`krap3-docker/krap3/auth.go`). Discovery routes (`krap3-docker/discovery/auth.go`) snapshot the configured admin organizations and enforce one token-authenticated vote per organization; any rejection is terminal. Bootstrap and internal node tokens are mounted read-only per node. Discovery source compilation passed into a separate check image. KRAP3 compilation, Go auth tests, running Docker behavior, and browser acceptance remain unverified. Discovery auth requests and votes are currently in memory, and auth approvals are not Fabric transactions.

## Phase 1 node-local route proposal (not implemented)

Each node serves its own API on the Docker bridge. The existing Next.js panel aggregates these node APIs. All operator routes require operator authentication; all peer routes require authenticated transport plus manifest signature verification. Use UTC timestamps, `node_id`, correlation IDs, structured failures, and idempotency keys. Do not expose signing keys or Fabric credentials through these routes.

### Health and read-only views

- `GET /api/v1/health` — liveness/readiness by component: local DB, Suricata capture/engine, ML scorer/model load, Fabric peer/orderer, and sync agent.
- `GET /api/v1/nodes` — configured peer identities and last-seen/sync state. Membership does not assign runtime roles.
- `GET /api/v1/events?since=&limit=&test_id=` and `GET /api/v1/events/{event_id}` — node-local events with Suricata/ML evidence and actual inspection state.
- `GET /api/v1/rules` and `GET /api/v1/rules/{sid}/{rev}` — candidate/validation/application/active state, hash, and rollback reference.
- `GET /api/v1/sync/status` — per-peer last accepted version and explicit processing/ledger acknowledgement.
- `GET /api/v1/tests` and `GET /api/v1/tests/{test_id}` — test registry/results and linked evidence.

### Test control

- `POST /api/v1/tests` — create a unique test ID and start a bounded lab run. Request includes category, target/victim node and IP/port, optional attacker node or host source, duration/rate/connection bounds, and caller idempotency key. The receiving node independently validates the target allowlist and caps.
- `POST /api/v1/tests/{test_id}/stop` — request stop; repeated requests are safe and return the same run state.

Creation returns `test_id` and `REQUESTED|RUNNING` only. Final detection result is recorded from actual Suricata/ML evidence, rule status from active verification, and blocking only from independent enforcement evidence.

The supported demonstration category values are `DOS`, `DDOS`, `BRUTE_FORCE`, and `SQLI`; map these to display labels at the UI boundary. Reject unknown categories and out-of-policy bounds before starting a bot.

### Rule lifecycle

- `POST /api/v1/rules/candidates` — create a candidate from a correlated ML event or imported manifest; do not install it.
- `POST /api/v1/rules/{sid}/{rev}/validate` — local syntax, version, SID conflict, and policy result.
- `POST /api/v1/rules/{sid}/{rev}/approve` — apply local approval policy.
- `POST /api/v1/rules/{sid}/{rev}/apply` — snapshot, atomic install, reload, active verification, and rollback on failure.
- `POST /api/v1/rules/{sid}/{rev}/rollback` — restore a recorded prior rule state and verify it.

The apply response must distinguish `INSTALLED`, `RELOADED`, `ACTIVE_VERIFIED`, and `FAILED/ROLLED_BACK`. It never equates an HTTP success with traffic being blocked.

### Peer protocol

- `GET /peer/v1/health`
- `GET /peer/v1/updates?origin_node_id=&after_version=` — reconciliation feed.
- `POST /peer/v1/rule-updates` — signed `DETECTION_EVENT` or `RULE_UPDATE` manifest; verify before queue/apply.
- `GET /peer/v1/rule-updates/{update_id}` — origin status and peer acknowledgement.

Peer response includes `update_id`, receiver `node_id`, `REJECTED|PENDING|APPLIED|LEDGER_COMMITTED`, local rule state, and actual receiver Fabric transaction ID when committed. Origin marks a peer synchronized only after `LEDGER_COMMITTED`. An absent transaction ID on a failed local Fabric submission is an error, never a synthesized value.

Manifest fields include schema version, type, update ID, origin node/org, monotonic per-origin version, created/expiry times, test/event ID, optional SID/revision/rule text, SHA-256, key ID, signature, and policy tags. Detection-only manifests carry no installable rule. Receiver validates origin trust, signature, schema, hash, version, expiry, duplicate/replay state, local Suricata syntax, and local policy.

### Compatibility with current API

Current inspected routes are unversioned: `/health`, `/api/health`, `/api/stats`, `/api/events`, `/api/nodes`, `/api/blocked`, `/api/rules`, and authenticated `POST /suricata` and `POST /flow`, plus admin mutations. The existing `/flow` is central and currently accepts simulator-supplied feature profiles; it is not the new internal InspectionGate contract. Do not remove or redirect legacy UI routes until compatibility and event migration are verified.

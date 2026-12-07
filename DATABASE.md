# Database

Each node has its own persistent database. Store timestamps in UTC; sanitize event details and never store credentials.

## Tables
- `nodes`: node_id, org_id, display_name, status, last_seen_at.
- `events`: event_id, node_id, event_time, event_type, attack_category (DOS/DDOS/BRUTE_FORCE/SQLI/OTHER), source/destination IP/port, protocol, detection_source, severity, flow_id, test_run_id, sanitized details.
- `rules`: rule_id, sid, revision, content, hash, origin_node_id, status, validation_output, active_verified, timestamps.
- `rule_updates`: update_id, origin_node_id, target_node_id, version, hash, signature, status, local_ledger_tx_id, timestamps. Unique origin/version/hash.
- `sync_peers`: peer_node_id, endpoint, trusted key fingerprint, last_seen, last_version, status.
- `attack_test_runs`: test_run_id, category, attacker app/version, target node/service, start/end, expected/observed detection, rule/sync status, blocking_verified, evidence path, notes.
- `peer_transport_nonces`: peer_id, nonce, request timestamp. A unique peer/nonce pair prevents replay of authenticated transport requests.
- `peer_rule_updates`: update_id, origin node/org, monotonic version, manifest/content hashes, type, processing status, signed manifest, received time. Accepted rows remain pending until later local policy/ledger processing.
- `peer_origin_versions`: origin node ID and highest contiguous received version. Version gaps remain `QUEUED_GAP` until reconnect fills them.

The Phase 7 intake currently creates the three peer tables in the same node-local Suricata SQLite database. It stores signed manifest content for audit, but never stores the HMAC transport key or a private signing key there. `PENDING_APPROVAL`, `PENDING_LEDGER`, and `QUEUED_GAP` are not synchronization acknowledgements.

Index events by time/category/test_run_id and rules/updates by status. Use migrations; never recreate data destructively on startup.

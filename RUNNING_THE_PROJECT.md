# Running the IPS Project

This runbook describes the current Docker node stack. It does not treat the legacy Windows ML API, the Next.js browser-local demo login, KRAP3 process status, or a local event hash as a Fabric transaction.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7.
- Docker Desktop running with the Linux container engine.
- Network access during first image build for pinned Ubuntu packages, Suricata, and existing Fabric startup assets.
- Enough local disk space for the node, discovery, and CICFlowMeter images and persistent Docker volumes.

## Start, status, and stop

Start the configured nodes and wait for their Compose health checks:

```powershell
.\scripts\start-ips.ps1
```

Print container state, URLs, Suricata health, and node-local scorer readiness:

```powershell
.\scripts\status-ips.ps1
```

Stop containers without removing named volumes or node data:

```powershell
.\scripts\stop-ips.ps1
```

The two default node UI URLs are http://127.0.0.1:13001 and http://127.0.0.1:13002. Their authenticated API gateways are on 18081 and 18082; session-protected Suricata collector APIs are on 18083 and 18084. Discovery and the email auth registry are internal-only Compose services. See PORTS.md for internal ports and the legacy service boundary.

### First operator account

The start script creates per-node internal credentials and one-time bootstrap tokens under the ignored `secrets/` directory. To provision the first approved email account for node-a, read its token in a local PowerShell window:

```powershell
Get-Content .\secrets\auth-bootstrap\node-a.token
```

Open node-a's UI, choose **Register Account**, enter the operator email and password, keep the linked organization set to `NodeA`, and paste the token into **One-time Node Bootstrap Token**. The bootstrap token is consumed once. Repeat with node-b's token and `NodeB` for its first account. Keep token values out of chat, source files, logs, and commits.

These first operator accounts are approved by the local bootstrap trust anchor and can cast votes for channels where their organization is configured as an admin. Regular email registrations remain pending until each configured admin organization records one approval; any rejection denies the request. The account, vote, session, and audit state is stored in the persistent `ips-auth-data` volume. These auth records are not Fabric transactions.

The Start Menu folder `IPS Project` contains shortcuts for Start, Stop, Select Node, Start ML, Status, and Open UI. No old IPS/KRAP3 project shortcuts were found or removed. The shortcuts call the project scripts under `scripts/`; Stop targets only the Compose project named in `config/nodes.json` (or the explicit `IPS_COMPOSE_PROJECT` override) and retains named volumes.

To select a node from PowerShell:

```powershell
.\scripts\select-ips-node.ps1
```

Then open its UI:

```powershell
.\scripts\open-ips-ui.ps1
```

Selection is stored per Windows user under `%LOCALAPPDATA%\IPS-Project\selected-node.txt`; it does not change node roles or Compose configuration.

The status route reports KRAP3 local processes and Suricata capture readiness. It does not establish a Fabric channel, chaincode commit, peer synchronization, or packet blocking.

## Start node-local ML scorers

The current stack runs one flowmeter/scorer sidecar in each node's network namespace. Start or verify these sidecars with:

```powershell
.\scripts\start-ml.ps1
```

This command starts the same Compose services that the node startup uses; it does not create a second central ML API. The scorer reports ready only after the existing model artifacts load. Its predictions remain experimental while feature compatibility is NOT_VERIFIED.

The legacy central API source is integration/windows_ml_service/server.py and listens on port 8765 by default. It requires the legacy node-token hash configuration and expects three fixed legacy node IDs; it is not part of the Docker node Compose stack and is not started by these shortcuts.

## Add and remove an optional node

Configure three nodes (the default configuration remains two until this command is run):

```powershell
.\scripts\ips-nodes.ps1 configure -Count 3
```

Start only node-c and its flowmeter/scorer sidecar:

```powershell
.\scripts\ips-nodes.ps1 start -Node node-c
```

Stop only node-c without deleting its data:

```powershell
.\scripts\ips-nodes.ps1 stop -Node node-c
```

Remove node-c's containers/configuration while keeping all named volumes:

```powershell
.\scripts\ips-nodes.ps1 remove -Node node-c
```

Removal does not delete databases, Fabric data, identity, Suricata configuration/rules, or EVE logs. No volume purge command is provided. Back up and review a specific volume before any separate manual deletion.

Each optional node receives a unique NODE_ID, ORG_ID, ORG_NAME, service name, host ports, and six named volumes. Node roles remain dynamic per authorized test; the generator does not label a node permanently as attacker, victim, or observer. The current Fabric startup uses ORG_NAME as its process identity; ORG_ID is metadata.

## Troubleshooting and logs

To view all service logs:

```powershell
docker compose -p ips-phase2 -f compose.ips-nodes.yml -f config/ips-nodes.generated.yml logs --tail 100
```

To inspect the node-local scorer:

```powershell
docker compose -p ips-phase2 -f compose.ips-nodes.yml -f config/ips-nodes.generated.yml logs --tail 100 node-a-flowmeter
```

If a node is unhealthy, inspect its KRAP3 status, collector health, and orderer/peer logs before changing persistent data. A node-c proof attempt found a Fabric orderer certificate validity failure; its six volumes are retained for diagnosis. The healthcheck fails closed while orderer health is false.

Do not run CLEAR_DEMO_DATA.bat, clear_ml_rules.sh, the KRAP3 package build script, or broad cleanup commands as part of ordinary startup. Review their exact target paths and verify a backup before any destructive operation.

## Current feature boundaries

- Suricata-first evidence, completed-flow correlation, and suppression on a matching Suricata alert were observed on the two default nodes.
- Model scoring runs only after a unique Suricata no-alert match. Exact model feature parity and model accuracy remain unverified.
- Rule lifecycle and inbound signed update intake are disabled/pending by default. One alert-only live apply/reload/operator-rollback smoke test passed on node-a; no attack traffic was generated. No Fabric transaction or peer ACK was verified.
- The default node-a/node-b containers still run the previous image and serve the original KRAP3 portal. Current source provides a KRAP3-derived unified page on internal port 3001, an email auth registry, and an API gateway. The gateway protects KRAP3 APIs; the unified proxy and collector require the server session for protected reads, and writes require CSRF/origin checks. The updated image has not been deployed or browser-tested.
- The unified page preserves the teammate HTML source and the original KRAP3 workflow. The separately stored Next.js source remains untouched; its browser-local auth and old VM API proxy are not deployed in this image.
- The preserved KRAP3 backend still has its original organization/password flow and no individual sessions. That legacy flow is disabled through the new gateway; use the IPS email account flow. The email registry's organization consensus is stored in SQLite, not Fabric. Mocked auth flows pass; Docker/browser acceptance remains open. See `AUTHENTICATION_INTEGRATION_REVIEW.md`.
- No dedicated authorized victim service exists. The separate bounded attacker build targets only `127.0.0.1:28085`; do not launch it until an isolated victim is explicitly provided on that port. Never target the node API/UI. DoS/DDoS/brute-force/SQLi end-to-end tests remain unrun.

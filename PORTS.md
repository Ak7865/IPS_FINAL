# Port Plan

This is the current two-node Compose plan and the input baseline for the node generator. Docker host bindings use `127.0.0.1`; the bridge container addresses are assigned dynamically and should be reached by Compose service name from another container.

## Current Compose defaults

| Service/component | Host binding | Container/network port | Use and limits |
| --- | --- | --- | --- |
| Discovery registry | Internal only | `discovery:8090` | Shared infrastructure, not an IPS node or permanent role. No host port is published. |
| Shared auth registry | Internal only | `auth-registry:8095` | Email accounts, sessions, and organization votes; SQLite data is on `ips-auth-data`. |
| node-a unified UI | `127.0.0.1:13001` | `node-a:3001` | KRAP3-derived UI shell with IPS Sensor tab and email sign-in. |
| node-a API gateway | `127.0.0.1:18081` | `node-a:8080` | Authenticated API gateway in front of the raw KRAP3 API. |
| node-a raw KRAP3 API | Not published | `node-a:8081` | Node-local API; iptables permits only loopback access from the gateway and health checks. |
| node-a collector API | `127.0.0.1:18083` | `node-a:8091` | Session-protected Suricata/inspection API; signed peer intake is independently authenticated. |
| node-b unified UI | `127.0.0.1:13002` | `node-b:3001` | KRAP3-derived UI shell with IPS Sensor tab and email sign-in. |
| node-b API gateway | `127.0.0.1:18082` | `node-b:8080` | Authenticated API gateway in front of the raw KRAP3 API. |
| node-b raw KRAP3 API | Not published | `node-b:8081` | Node-local API; iptables permits only loopback access from the gateway and health checks. |
| node-b collector API | `127.0.0.1:18084` | `node-b:8091` | Session-protected Suricata/inspection API; signed peer intake is independently authenticated. |
| Per-node scorer | Not published | `127.0.0.1:8092` in the node/flowmeter shared network namespace | Existing scorer health and `/api/v1/score-flow`; collector calls it locally. |
| Legacy central ML API | Not in `compose.ips-nodes.yml` | Host process defaults to `8765` (`IPS_API_PORT`) | Legacy `/flow` and `/suricata` service; distinct from the node-local scorer. |

## Fabric and sensor ports

The checked-in KRAP3 startup script configures an orderer listener on `7050`, peer listener on `7051`, chaincode address on `7052`, and operations listener on `9444`. These are container-internal only: Compose publishes no Fabric ports to the host. Process listeners do not prove a Fabric channel, chaincode, transaction, or inter-node ledger path.

Suricata does not need a published port for packet capture. Each node captures on `eth0` using AF_PACKET. EVE is stored at `/var/log/suricata/eve.json` in that node's named volume and is queried through its collector API. A node observes packets delivered to its own interface; the Docker bridge does not mirror all peer traffic.

## Target/test service status

The Compose stack has no dedicated victim application or test-service port. Ports `3000` and `8080` belong to the KRAP3 UI/API and are not designated as attack targets. Add and review an isolated target service before running attacker tests; record its internal and host ports here and in the node configuration.

## Configuration and future allocation

Host node bindings are configurable with `NODE_A_UI_PORT`, `NODE_A_API_PORT`, `NODE_A_SURICATA_API_PORT`, and the matching `NODE_B_...` variables. Internal ports are set by the node image and `compose.ips-nodes.yml`.

`config/ports.json` records the default assignments and reserved ranges for the planned generator. The generator is not implemented yet; until then, `compose.ips-nodes.yml` remains the runtime source of truth. Future allocations must be checked for host-port collisions and must not expose Fabric ports by default.

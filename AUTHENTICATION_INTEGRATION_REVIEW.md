# Authentication and Approval Integration Review

**Status: KRAP3 source integration in progress; acceptance remains open.** Added email accounts, password hashing, expiring server sessions, bootstrap consumption, and auth routes in the teammate KRAP3 Go backend. Added token-authenticated account-consensus routes to the existing discovery service. The node gateway now forwards auth decisions to KRAP3 rather than the separate registry, and the registry service was removed from the active IPS Compose file while its source and data remain preserved. Discovery compiled from source into a check image; KRAP3 source compilation, Go auth tests, running Docker behavior, and browser acceptance are still pending. No project containers were started or redeployed.

## Authoritative sources inspected

- `krap3-docker/krap3/web/index.html` — the existing KRAP3 login, registration, node/channel, rules, ledger UI, and JavaScript calls.
- `krap3-docker/krap3/api.go` — KRAP3 status, register/login, channel, event, and rule routes.
- `krap3-docker/krap3/database.go` — organization and session table schema and password hash helper.
- `krap3-docker/discovery/main.go` — channel join request and consensus vote handling.
- `k-ra3p-ui/k-ra3p-ui/lib/auth.ts`, `lib/api.ts`, and `app/api/ips/[...path]/route.ts` — the separate Next.js demo auth and legacy IPS API proxy.
- `krap3-docker` contains two HTML pages: the KRAP3 node UI and discovery UI. `krap3-docker/krap3/build/web/index.html` is a generated duplicate of the KRAP3 page. No separate CSS, JS, or TS UI bundle was found in that tree.

## Existing KRAP3 behavior

| Area | Observed behavior |
| --- | --- |
| Account identity | One `org_name` per node appliance in SQLite `organizations`; there is no email or individual user record. |
| Registration | `POST /api/register` expects `{orgName, password}`. If the same organization is already registered, the handler replaces its password hash and signs in; a different organization gets HTTP 409. First registration stores the organization and starts Fabric processes. |
| Password storage | `hashPassword` is a plain SHA-256 digest. Login also accepts a legacy raw-password match and rewrites it as SHA-256. This is not a modern password-hashing scheme. |
| Login/session | `POST /api/login` returns `{success, message, orgName}`. It does not issue a cookie, bearer token, or server session. The HTML stores `krap3_user` in `sessionStorage`; logout removes that key only. |
| Session schema | `database.go` creates a `sessions` table, but source search finds no code that reads or writes it. |
| Registration approval | There is no pending-user state or user approval route. |
| Channel approval | `/api/channels/join` creates a pending channel join request. The discovery service tracks channel admins by organization name and requires the configured admin consensus. This is node/channel membership approval, not user approval. |
| Approval identity | The KRAP3 vote handler derives `adminOrg` from the node's local organization row, while the discovery API checks that string against the channel admin list. Neither handler validates a user session or cryptographic voter identity. Discovery join requests live in its registry; the inspected approval path does not submit a Fabric transaction. |
| Protected writes | The KRAP3 API has no global authentication middleware. Routes such as channel votes, `/api/events` POST, and `/api/rules` POST are reachable without server-side session validation. The local rule lifecycle API is separately disabled by default and approval-token gated. |

## Next.js source behavior

- `lib/auth.ts` stores the user list, SHA-256 password digest, and current session in browser `localStorage`. It calls no backend and has no roles or approval state.
- `app/(app)/layout.tsx` checks that localStorage session and redirects to the demo login page. This is a browser display gate only.
- `app/api/ips/[...path]/route.ts` forwards to `IPS_API_URL`, defaulting to the retired `http://192.168.56.1:8765`; it does not validate a KRAP3 session.
- The Next node page sends a client-supplied `approved_by: "ADMIN"`. That is not an approver credential.
- Other Next API contracts (`/api/ips/nodes`, `/stats`, `/block`, `/events`, etc.) are not implemented by the teammate KRAP3 routes. Placeholder page rows in `lib/pages.ts` are example data, not live records.

## IPS UI work that is safe to keep

`k-ra3p-unified-ui/index.html` is copied from the authoritative KRAP3 page and adds an IPS Sensor tab plus an email-auth prototype. The original teammate HTML and the Next.js source remain untouched. The added tab reads only node-local collector status, persisted alerts/flows, recorded ML outcomes, and rule lifecycle status. Collector proxy paths are GET-only and allowlisted. The separate IPS auth registry owns prototype account state and approval votes; it is not the teammate's existing auth backend and does not write auth records to Fabric.

The running node-a was queried with GET only. KRAP3 `/api/status`, `/api/rules`, and `/api/channels/current`, collector `/healthz`, `/api/v1/alerts`, `/api/v1/flows`, `/api/v1/ml-decisions`, and `/api/v1/rules/status` returned HTTP 200. `/api/v1/fabric/status` returned HTTP 404 on the currently running image. The new UI has not been served from a rebuilt container yet.

The existing ledger screen is named “Ledger Events”; its display alone is not proof of a committed Fabric transaction. The integrated page does not label local ML output as a detection or prevention result.

### Exact teammate APIs retained by the unified shell

- The page is based on `krap3-docker/krap3/web/index.html`; discovery, channel, rule, event, and ledger workflows are retained. Its old organization/password login and registration endpoints are disabled at the API gateway with HTTP 410. `/api/auth/*` handles email accounts; other `/api/*` calls require an approved server session, and writes require same-origin plus CSRF checks. The gateway forwards authorized calls to the raw Go API at port 8081. Port 8081 is not published and the node firewall restricts it to loopback. `/kr3` redirects to the unified page so the original unauthenticated page is not exposed as a bypass.
- Relevant node routes in `krap3-docker/krap3/api.go` are `/api/status`, `/api/register`, `/api/login`, `/api/discovery/networks`, `/api/channels/current`, `/api/channels/create`, `/api/channels/join`, `/api/channels/join-status`, `/api/channels/admin/requests`, `/api/channels/admin/vote`, `/api/ledger/events`, `/api/ledger/history`, `/api/ledger/broadcast`, `/api/events`, `/api/rules`, `/api/rules/next-sid`, and `/api/rules/export`.
- The node delegates channel discovery/approval to routes in `krap3-docker/discovery/main.go`: `/api/channels/request-join`, `/api/channels/join-requests`, `/api/channels/approve-join`, and `/api/channels/join-status`; the discovery service also exposes node/network heartbeat, registration, listing, and summary routes. These are channel/node workflows, not user account approval.
- IPS additions use `/collector/healthz` and `/collector/api/v1/{alerts,flows,inspection,ml-decisions,rules/status,fabric/status,fabric/records}`. The unified UI proxy forwards only these allowlisted paths with GET and checks the user's server session first. Direct collector reads also validate the session through the local auth gateway. The signed `/peer/v1/rule-updates` endpoint retains its separate Ed25519/HMAC checks; local flow ingest remains restricted to loopback.

## Auth contract and implementation

The selected policy is **email accounts linked to node organizations; approval by configured channel-admin consensus**. Each node has a one-time operator bootstrap token that creates its first approved local admin account. Further signups must use the node's organization and select a channel; they stay pending until each configured admin organization records one immutable vote. Any rejection is terminal. A voter must have an approved KRAP3 account marked as the node bootstrap admin, and discovery derives the voting organization from the node's provisioned token/configuration. Passwords use PBKDF2-HMAC-SHA256; sessions and CSRF hashes are stored in the KRAP3 node's SQLite database. The gateway sets HttpOnly/SameSite cookies and enforces same-origin writes and CSRF.

Implementation files are `krap3-docker/krap3/auth.go`, `krap3-docker/discovery/auth.go`, `krap3-docker/krap3/database.go`, `docker/ips-node/auth_gateway.py`, and the node/discovery Dockerfiles plus `compose.ips-nodes.yml`. Each node receives only its own internal and bootstrap token; discovery receives the node-token directory and an explicit node-to-organization map. Discovery snapshots the configured channel admins on registration and keeps auth requests/votes in its existing in-memory registry. Auth request state therefore does not survive a discovery restart, and approvals are not Fabric transactions. The old registry prototype remains in source for historical tests but is no longer an active Compose service. Discovery source compilation passed; KRAP3 compilation/tests and actual Docker/browser auth behavior remain unverified.

Never use the old teammate `/api/register` flow as an operator-facing route: the gateway returns 410, and the teammate handler can replace a same-org password and start Fabric processes. The gateway invokes that local setup route only during bootstrap, with a random throwaway password, to establish the node's pre-existing organization record.

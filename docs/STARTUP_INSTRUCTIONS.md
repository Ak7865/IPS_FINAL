# Build, Setup & Operations Guide (`IPS-Final`)

## Prerequisites

- **Windows Host** with Docker Desktop running (`docker info` responsive)
- **PowerShell 5.1+**
- **Python 3.13** (for local unit/E2E verification and `run-teammate-bot.py`)

> All scripts and Compose commands target **only** Compose project `ips-final` (`compose.ips-nodes.yml` + `config/ips-nodes.generated.yml`). Unrelated Docker containers/volumes are never stopped or removed.

---

## 1. Windows Shortcuts (`shortcuts/` & Start Menu)

Regenerate workspace (`IPS-Final\shortcuts\`) and Windows Start Menu (`IPS Project\`) `.lnk` shortcuts at any time:

```powershell
.\scripts\create-project-shortcuts.ps1
```

- **Global shortcuts (`IPS-Final\shortcuts\`):** `IPS Start All Nodes.lnk`, `IPS Stop Project.lnk`, `IPS Restart All Nodes.lnk`, `IPS Status & Fabric.lnk`, `IPS Verify Fabric.lnk`, `IPS Select Node.lnk`, `IPS Start ML.lnk`, `IPS Open Dashboard.lnk`, `IPS Attack Simulator (GUI).lnk`.
- **Per-node shortcuts (`IPS-Final\shortcuts\nodes\`):** `IPS Start <node>.lnk`, `IPS Stop <node>.lnk`, `IPS Restart <node>.lnk`, `IPS Open Dashboard <node>.lnk`, and `IPS Logs <node>.lnk` for `node-a`, `node-b`, `node-c`.

---

## 2. Quick Start, Configuration & Docker Desktop Setup

### PowerShell
```powershell
# Start all configured nodes (discovery + node-a/b/c + flowmeters)
.\scripts\start-all.ps1

# Verify containers, endpoints, and Hyperledger Fabric readiness
.\scripts\status.ps1
.\scripts\start-fabric.ps1

# Add another logical node (e.g. 4 nodes) and refresh shortcuts
.\scripts\ips-nodes.ps1 configure -Count 4
.\scripts\create-project-shortcuts.ps1

# Start or stop a single node + flowmeter sidecar
.\scripts\start-node.ps1 -Node node-c
.\scripts\stop-node.ps1 -Node node-c

# Change dynamic role (ips | victim | attacker | observer)
.\scripts\ips-nodes.ps1 set-role -Node node-b -Role victim

# Stop only ips-final containers (volumes retained)
.\scripts\stop-project.ps1
```

### Docker Desktop App (GUI)
1. Start Docker Desktop and open the **Containers** view.
2. Expand the **`ips-final`** stack to see `discovery`, `node-a`, `node-a-flowmeter`, `node-b`, `node-b-flowmeter`, `node-c`, `node-c-flowmeter`.
3. Use stack **Start / Stop** to control all nodes, or click Start/Stop on an individual node (always ensure the parent `node-*` container becomes `Healthy` before starting `<node>-flowmeter`).
4. Click port links (`13001`, `13002`, `13003`) to open any node dashboard.

---

## 3. Dashboards & Multi-Node Consensus Approval

- `node-a`: `http://127.0.0.1:13001/`
- `node-b`: `http://127.0.0.1:13002/`
- `node-c`: `http://127.0.0.1:13003/`

```powershell
.\scripts\open-dashboard.ps1 -Node node-a
```

### First-Time Bootstrap & Progressive All-Nodes Consensus Approval
> Only the **first node (`node-a`)** uses a one-time bootstrap token. All other nodes (`node-b`, `node-c`, `node-d`, ...) register via **Approval Channel** and require **unanimous approval from every already-approved node**.

1. Bootstrap `node-a` (`127.0.0.1:13001` → **Register Account**): leave **Approval Channel** as `Choose a channel` and paste `secrets/auth-bootstrap/node-a.token` into **One-time Node Bootstrap Token**, then **Sign In** and create channel `ips-lab-channel` under **Node & Channels → Create New Channel**.
2. Register `node-b` (`:13002` → **Register Account**): keep `NodeB`, select `ips-lab-channel` in **Approval Channel** (no bootstrap token), and submit (`PENDING`). Approve it on `node-a` (**Pending Email Accounts**), sign in on `:13002`, click **Request Join (Consensus)**, and approve the join request on `node-a` (**Pending Channel Join Requests (Consensus Required)**). `NodeB` is now an approved voting node (`["NodeA", "NodeB"]`).
3. Register & join `node-c` (`:13003`, `NodeC`) or `node-d` (`configure -Count 4` -> `:13004`, `NodeD`) the same way: each new node's account AND join request require approval from **all already-approved nodes** (`NodeA` + `NodeB` for `node-c`; `NodeA` + `NodeB` + `NodeC` for `node-d`).

---

## 4. Attack Simulation & Required Inputs for `IPS_Attack_Simulator.exe`

Open `attack_simulator\docker-lab-build\artifact\IPS_Attack_Simulator.exe` via `IPS Attack Simulator (GUI).lnk` or run headless via PowerShell:

| EXE Field | Exact Input Options | Lab Recommendation |
| --- | --- | --- |
| **Victim Node Preset** | `node-a (127.0.0.1:18091)`, `node-b (127.0.0.1:18092)`, `node-c (127.0.0.1:18093)`, `Custom` | Pick target victim node |
| **Target IP** | `127.0.0.1` (loopback) or RFC1918 lab IP | Auto-filled by preset |
| **Port** | `18091` (`node-a`), `18092` (`node-b`), `18093` (`node-c`) | Auto-filled by preset |
| **Mode** | `Normal Traffic`, `SQL Injection`, `Brute Force`, `DoS / High-Volume`, `Zero-Day / ML Anomaly` | Use `SQL Injection` / `Brute Force` / `DoS` for Suricata alerts (`Detected By: Suricata`), or `Zero-Day / ML Anomaly` for ML-only detection (`Detected By: ML`) |
| **Duration (s)** | `1`–`120` | `8`–`15` (capped at `120s` with `[WARN]`) |
| **Rate (req/s)** | `0.05`–`15.0` | `1.0`–`10.0` (capped at `15.0/s` with `[WARN]`) |
| **Brute Force Fields** | **Max attempts** (`1`–`20`), **Delay (s)** (`>= 1.0`) | Visible when **Brute Force** is selected |

### PowerShell Headless Commands & Teammate Bots
```powershell
.\scripts\run-attack.ps1 -VictimNode node-b -Mode sqli -Duration 8 -Rate 2
.\scripts\run-attack.ps1 -VictimNode node-a -Mode normal -Duration 10 -Rate 1
python .\scripts\run-teammate-bot.py --bot sqli --target http://127.0.0.1:18092
python .\scripts\run-teammate-bot.py --bot ddos --target http://127.0.0.1:18091 --duration 5 --rate 1
```

---

## 5. Checking Detection Results (Web UI, PowerShell & Docker Desktop App)

- **Web UI (`IPS Sensor` tab):** Log into the victim node (`:13001`/`:13002`/`:13003`), open **IPS Sensor**, inspect Suricata alerts, CICFlowMeter ML decisions (`SCORED_EXPERIMENTAL` / `SUPPRESSED_BY_SURICATA_ALERT`), and click **Verify Ledger** for real Fabric `transaction_id` readback.
- **PowerShell:**
  ```powershell
  .\scripts\logs.ps1 -Node node-b -Tail 100
  .\scripts\start-fabric.ps1
  docker exec ips-final-node-b-1 python3 -c "import sqlite3; c=sqlite3.connect('/app/database/suricata_alerts.sqlite3'); print(c.execute('SELECT signature_id, signature, source_ip FROM suricata_alerts ORDER BY rowid DESC LIMIT 5').fetchall())"
  ```
- **Docker Desktop App:** Open **Containers → `ips-final` → `ips-final-node-b-1`**:
  - **Logs tab:** Shows `EVE collector ready`, alert ingestion, and KRAP3 ledger sync.
  - **Exec tab:** Inspect live EVE alerts (`tail -n 20 /var/log/suricata/eve.json`) or query `/app/database/suricata_alerts.sqlite3` with `sqlite3`.
  - **`ips-final-node-b-flowmeter-1` Logs tab:** Shows CICFlowMeter packet capture and flow POST results.

---

## 6. Restarting & Recreating Nodes

### PowerShell
```powershell
# Safe restart (waits until node is healthy before restarting flowmeter sidecar)
.\scripts\restart-node.ps1 -Node node-b
.\scripts\restart-node.ps1

# Safe force-recreate (after image rebuild or Compose/env edits)
.\scripts\restart-node.ps1 -Node node-b -Recreate
.\scripts\restart-node.ps1 -Recreate
```

### Docker Desktop App
Restart `ips-final-node-b-1` first, wait for **`Healthy`**, then restart `ips-final-node-b-flowmeter-1`. (Use `.\scripts\restart-node.ps1 -Recreate` whenever rebuilding images or recreating containers cleanly.)

---

## 7. Clearing Databases & Containers After Tests (Pre-Production Clean Reset)

### PowerShell
```powershell
# Safely removes ONLY ips-final containers, networks, and persistent SQLite/Fabric/Suricata volumes
.\scripts\reset-project-state.ps1

# Optional: also wipe generated auth tokens before production setup
.\scripts\reset-project-state.ps1 -IncludeSecrets

# Re-initialize fresh containers and databases afterward
.\scripts\start-all.ps1
```

### Docker Desktop App
1. **Containers tab:** Delete only the **`ips-final`** Compose group (keeps unrelated projects safe).
2. **Volumes tab:** Delete only volumes prefixed with **`ips-final_`** (`ips-final_node-*-database`, `ips-final_node-*-fabric-ledger`, `ips-final_node-*-identity`, `ips-final_node-*-suricata-config`, `ips-final_node-*-suricata-rules`, `ips-final_node-*-suricata-eve`).
3. Start fresh with `.\scripts\start-all.ps1` or `IPS Start All Nodes.lnk`.

---

## 8. Rebuilding the Docker-Lab Simulator Executable

```powershell
.\attack_simulator\docker-lab-build\build-docker-lab-exe.ps1
```

# IPS-Final — Live Demo Guide

## Overview

This walkthrough demonstrates the complete integrated `IPS-Final` system on a single Windows host using three logical Docker IPS nodes (`node-a`, `node-b`, `node-c`):

- **Bootstrap & Multi-Node Consensus Approval** -> **Channel Setup (`ips-lab-channel`)** -> **Bounded Attack Simulator (`IPS_Attack_Simulator.exe`)** -> **Suricata Alert + CICFlowMeter/ML + Hyperledger Fabric Ledger Readback**

*(Deployment boundary: `node-a`, `node-b`, and `node-c` run as isolated containers over Docker bridge `ips-node-bridge`; Suricata runs alert-only `--af-packet=eth0` without packet blocking; ML scoring explicitly reports `feature_compatibility: "NOT_VERIFIED"` / `SCORED_EXPERIMENTAL`.)*

---

## Step 1: Start & Verify the Stack

From `c:\Users\ah076\OneDrive\Desktop\IPS-Final`:

```powershell
.\scripts\start-all.ps1
.\scripts\status.ps1
.\scripts\start-fabric.ps1
```

Or double-click `IPS Start All Nodes.lnk` and `IPS Verify Fabric.lnk` inside `shortcuts\`.

| Node | Unified UI | Collector / ML | Lab Victim Target |
| --- | --- | --- | --- |
| `node-a` | `http://127.0.0.1:13001/` | `127.0.0.1:18083` | `127.0.0.1:18091` |
| `node-b` | `http://127.0.0.1:13002/` | `127.0.0.1:18084` | `127.0.0.1:18092` |
| `node-c` | `http://127.0.0.1:13003/` | `127.0.0.1:18086` | `127.0.0.1:18093` |

---

## Step 2: Bootstrap First Operator Accounts & Channel (On a Fresh Stack)

> **Why is `Approval Channel` empty ("Choose a channel") at first?** On a fresh/reset stack, no channel exists yet. You must first register **one bootstrap admin account per node** using that node's one-time token from `secrets/auth-bootstrap/`, then create and join a channel.

### 2A. Bootstrap `node-a` (`http://127.0.0.1:13001/`)
1. Open `http://127.0.0.1:13001/` and click **Register Account**.
2. Fill:
   - **Email:** e.g. `admin@node-a.ips.local`
   - **Password:** at least 12 characters
   - **Linked Organization:** `NodeA`
   - **Approval Channel:** leave on **`Choose a channel`** (empty for bootstrap!)
   - **One-time Node Bootstrap Token:** paste contents of `secrets\auth-bootstrap\node-a.token`
3. Click **Create Account**, then click **Sign In** and log in.
4. On the **Node & Channels** tab, under **Create New Channel**, enter `ips-lab-channel` and click **Create & Publish**.

### 2B. Register & Join Peer Nodes (`node-b` `:13002`, `node-c` `:13003`, ...) With Unanimous Approval
> Only `node-a` (first node) uses `auth-bootstrap`. Every peer node registers via **Approval Channel** and requires **all already-approved nodes** to approve both its account and its channel join request.

1. On `http://127.0.0.1:13002/` (**Register Account**): enter e.g. `admin@node-b.ips.local`, password (`>=12` chars), keep **Linked Organization** `NodeB`, choose `ips-lab-channel` in **Approval Channel**, and click **Create Account** (`PENDING`).
2. Approve `admin@node-b.ips.local` on `node-a` (`:13001` → **Node & Channels → Pending Email Accounts → Approve**).
3. Sign in on `http://127.0.0.1:13002/` and click **Request Join (Consensus)** on `ips-lab-channel`. Approve `NodeB` on `node-a` (`:13001` → **Pending Channel Join Requests (Consensus Required) → Approve**), then click **Check Approval Status** on `node-b`. Both `NodeA` and `NodeB` are now voting channel admins (`["NodeA", "NodeB"]`).
4. On `http://127.0.0.1:13003/` (`NodeC`), repeat the same **Register Account** (`Approval Channel: ips-lab-channel`) + **Request Join (Consensus)** flow: **both `NodeA` and `NodeB`** must approve `node-c` (`2/2`), promoting `NodeC` to voting admin (`["NodeA", "NodeB", "NodeC"]`). *(If you add a 4th node with `.\scripts\ips-nodes.ps1 configure -Count 4`, `NodeD` registers on `:13004` and requires `3/3` approval from `NodeA`, `NodeB`, and `NodeC`.)*

---

## Step 3: Register Additional Operator Accounts

1. Open any approved node's UI → **Register Account**:
   - Enter your operator **Email** and **Password** (`>=12` chars), keep that node's **Linked Organization**, select **`ips-lab-channel`** in **Approval Channel**, and submit (**Create Account** → `PENDING`).
2. Approve the account on **every currently approved channel node** under **Node & Channels → Pending Email Accounts**.
3. Sign in with your newly approved operator account!

---

## Step 4: Run Bounded Lab Attacks (`IPS_Attack_Simulator.exe`)

Launch `shortcuts\IPS Attack Simulator (GUI).lnk` (or `.\scripts\run-attack.ps1 -Gui`):

1. **Normal Traffic Baseline:**
   - **Victim Node Preset:** `node-a (127.0.0.1:18091)` | **Mode:** `Normal Traffic` | **Duration (s):** `10` | **Rate (req/s):** `1.0` → **Start Simulation**.
2. **SQL Injection Probe Against `node-b` (`Detected By: Suricata`):**
   - **Victim Node Preset:** `node-b (127.0.0.1:18092)` | **Mode:** `SQL Injection` | **Duration (s):** `8` | **Rate (req/s):** `2.0` → **Start Simulation**.
3. **Brute Force / DoS (`Detected By: Suricata`):**
   - `Brute Force`: **Duration (s)** `30`, **Rate (req/s)** `1.0`, **Max attempts** `12` (1–20), **Delay (s)** `1.0`–`2.0`
   - `DoS / High-Volume`: **Duration (s)** `8`–`100` (max `120`), **Rate (req/s)** `2.0`–`10.0` (max `15.0`)
4. **Zero-Day / ML Anomaly Against `node-b` (`Detected By: ML`, Bypasses Suricata Rules):**
   - **Victim Node Preset:** `node-b (127.0.0.1:18092)` | **Mode:** `Zero-Day / ML Anomaly` | **Duration (s):** `6` | **Rate (req/s):** `1.0` → **Start Simulation**.

Headless PowerShell alternative:
```powershell
.\scripts\run-attack.ps1 -VictimNode node-b -Mode sqli -Duration 8 -Rate 2
```

---

## Step 5: Inspect Detections & Real Hyperledger Fabric Proof

1. Open `http://127.0.0.1:13002/` (`node-b`), sign in, and click the **`IPS Sensor`** tab.
2. Observe:
   - **Suricata Alerts** (`IPS Lab SQLi UNION SELECT probe`, `IPS Lab SQLi OR 1=1 probe`, etc.)
   - **CICFlowMeter & ML Decisions** (`SCORED_EXPERIMENTAL` or `SUPPRESSED_BY_SURICATA_ALERT`)
   - **Fabric Ledger Submissions** — click **Verify Ledger** to run live readback (`/collector/api/v1/fabric/records?verify=1`) showing real Fabric `transaction_id` values.
3. Optional PowerShell / Docker Desktop inspection:
   ```powershell
   .\scripts\logs.ps1 -Node node-b -Tail 100
   .\scripts\start-fabric.ps1
   ```
   Or in **Docker Desktop → Containers → `ips-final` → `ips-final-node-b-1`**, view **Logs** and **Exec** (`tail -n 20 /var/log/suricata/eve.json`).

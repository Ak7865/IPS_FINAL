[CmdletBinding()]
param(
    [Parameter()]
    [switch]$Once,

    [Parameter()]
    [ValidateRange(2, 60)]
    [int]$RefreshSeconds = 4,

    [Parameter()]
    [ValidateRange(1, 20)]
    [int]$Rows = 5
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$config = Get-Content -Raw -LiteralPath (Join-Path $repoRoot "config/nodes.json") | ConvertFrom-Json
$project = if ($env:IPS_COMPOSE_PROJECT) { $env:IPS_COMPOSE_PROJECT } else { [string]$config.compose_project }
$baseCompose = Join-Path $repoRoot $config.base_compose_file
$generatedCompose = Join-Path $repoRoot $config.generated_compose_file
$composeBase = @("compose", "--project-directory", $repoRoot, "-p", $project, "-f", $baseCompose)
if (Test-Path -LiteralPath $generatedCompose) { $composeBase += @("-f", $generatedCompose) }

function Resolve-ServiceContainer {
    param([string]$ServiceName)
    $cid = (& docker @($composeBase + @("ps", "-q", $ServiceName)) 2>$null)
    if ($LASTEXITCODE -eq 0 -and $cid) { return ($cid.Trim() -split "\r?\n")[0] }
    return ("{0}-{1}-1" -f $project, $ServiceName)
}

$allNodes = @($config.default_nodes) + @($config.additional_nodes | Where-Object { $config.configured_nodes -contains $_.node_id })

function Invoke-NodeCurlJson {
    param(
        [string]$Container,
        [string]$Url
    )
    try {
        $raw = & docker exec $Container curl -fsS --max-time 3 $Url 2>$null
        if ($LASTEXITCODE -ne 0 -or -not $raw) { return $null }
        return ($raw | ConvertFrom-Json)
    } catch {
        return $null
    }
}

function Invoke-DockerPython {
    param(
        [string]$Container,
        [string]$ScriptText,
        [string[]]$ScriptArgs = @()
    )
    $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($ScriptText))
    $loader = 'import base64,sys;exec(base64.b64decode(sys.argv[1]).decode())'
    & docker exec $Container python3 -c $loader $b64 @ScriptArgs 2>$null
}

function Invoke-NodeSqliteJson {
    param(
        [string]$Container,
        [string]$DbPath,
        [string]$Sql
    )
    try {
        $pySql = @'
import sqlite3, json, sys
conn = sqlite3.connect("file:" + sys.argv[2] + "?mode=ro", uri=True, timeout=3)
conn.row_factory = sqlite3.Row
rows = [dict(r) for r in conn.execute(sys.argv[3]).fetchall()]
print(json.dumps(rows))
'@
        $raw = Invoke-DockerPython -Container $Container -ScriptText $pySql -ScriptArgs @($DbPath, $Sql)
        if ($LASTEXITCODE -ne 0 -or -not $raw) { return @() }
        $parsed = $raw | ConvertFrom-Json
        if ($null -eq $parsed) { return @() }
        return @($parsed)
    } catch {
        return @()
    }
}

function Get-NodeSnapshot {
    param($NodeConfig)
    $id = [string]$NodeConfig.node_id
    $container = Resolve-ServiceContainer $id
    $flowmeter = Resolve-ServiceContainer ("{0}-flowmeter" -f $id)

    $inspectState = (& docker inspect --format "{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}" $container 2>$null)
    $running = ($LASTEXITCODE -eq 0 -and $inspectState -like "running*")
    $healthState = if ($inspectState -and $inspectState.Contains("|")) { $inspectState.Split("|")[1] } else { "offline" }

    $fmState = (& docker inspect --format "{{.State.Status}}" $flowmeter 2>$null)
    if ($LASTEXITCODE -ne 0 -or -not $fmState) { $fmState = "offline" }

    $nodeIp = ""
    if ($running) {
        $ipRaw = (& docker inspect --format "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}" $container 2>$null)
        if ($LASTEXITCODE -eq 0 -and $ipRaw) { $nodeIp = $ipRaw.Trim() }
    }

    if (-not $running) {
        return [PSCustomObject]@{
            NodeId = $id; OrgName = [string]$NodeConfig.org_name; Container = $container
            ContainerState = "offline"; HealthState = "offline"; FlowmeterState = $fmState
            NodeIp = $nodeIp; Collector = $null; Krap3Status = $null; FabricStatus = $null
            ChannelInfo = $null; LatestEveAlert = $null; SqliteAlerts = @()
            SqliteFlows = @(); SqliteMl = @(); FabricSubs = @(); MeshEvents = @()
            MeshRules = @(); SuricataFileRules = 0; RuleAudit = @(); PeerSync = $null
        }
    }

    $collector = Invoke-NodeCurlJson $container "http://127.0.0.1:8091/healthz"
    $krap3Status = Invoke-NodeCurlJson $container "http://127.0.0.1:8081/api/status"
    $fabricStatus = Invoke-NodeCurlJson $container "http://127.0.0.1:8091/api/v1/fabric/status"
    $meshEventsRaw = Invoke-NodeCurlJson $container "http://127.0.0.1:8081/api/events?limit=15"
    $meshRulesRaw = Invoke-NodeCurlJson $container "http://127.0.0.1:8081/api/rules"

    $channelInfo = $null
    try {
        $pyCh = @'
import json, os, re, subprocess
org = os.environ.get("ORG_NAME", "NodeA")
dom = org.lower() + ".krap.com"
env = os.environ.copy()
env.update({
    "FABRIC_CFG_PATH": "/app/blockchain/data",
    "CORE_PEER_LOCALMSPID": org + "MSP",
    "CORE_PEER_MSPCONFIGPATH": f"/app/blockchain/data/organizations/peerOrganizations/{dom}/users/Admin@{dom}/msp",
    "CORE_PEER_ADDRESS": f"peer0.{dom}:7051",
    "CORE_PEER_TLS_ENABLED": "true",
    "CORE_PEER_TLS_ROOTCERT_FILE": f"/app/blockchain/data/organizations/peerOrganizations/{dom}/peers/peer0.{dom}/tls/ca.crt",
})
out = subprocess.check_output(["peer", "channel", "getinfo", "-c", "ipsnodechannel"], env=env, stderr=subprocess.STDOUT, text=True)
m = re.search(r"Blockchain info:\s*(\{.*\})", out)
print(m.group(1) if m else "")
'@
        $chOut = Invoke-DockerPython -Container $container -ScriptText $pyCh
        if ($LASTEXITCODE -eq 0 -and $chOut) {
            $channelInfo = ($chOut.Trim() | ConvertFrom-Json)
        }
    } catch {}

    $latestEveAlert = $null
    try {
        $pyEve = @'
from pathlib import Path
p = Path("/var/log/suricata/eve.json")
lines = [l for l in p.read_text(encoding="utf-8", errors="replace").splitlines() if '"event_type":"alert"' in l or '"event_type": "alert"' in l] if p.is_file() else []
print(lines[-1].strip() if lines else "")
'@
        $eveOut = Invoke-DockerPython -Container $container -ScriptText $pyEve
        if ($LASTEXITCODE -eq 0 -and $eveOut) {
            $latestEveAlert = $eveOut.Trim()
        }
    } catch {}

    $suricataRuleLines = 0
    try {
        $pyRules = @'
from pathlib import Path
p = Path("/app/suricata.rules")
print(sum(1 for l in p.read_text(encoding="utf-8", errors="replace").splitlines() if l.strip() and not l.strip().startswith("#")) if p.is_file() else 0)
'@
        $rCount = Invoke-DockerPython -Container $container -ScriptText $pyRules
        if ($LASTEXITCODE -eq 0 -and $rCount) { $suricataRuleLines = [int]$rCount.Trim() }
    } catch {}

    $dbSuricata = "/app/database/suricata_alerts.sqlite3"
    $sqliteAlerts = Invoke-NodeSqliteJson $container $dbSuricata "SELECT alert_record_id, timestamp, signature_id, signature, action, source_ip, source_port, destination_ip, destination_port, protocol FROM suricata_alerts ORDER BY rowid DESC LIMIT $Rows"
    $sqliteFlows = Invoke-NodeSqliteJson $container $dbSuricata "SELECT flow_id, timestamp, source_ip, source_port, destination_ip, destination_port, protocol, flow_state FROM suricata_flows ORDER BY rowid DESC LIMIT $Rows"
    $sqliteMl = Invoke-NodeSqliteJson $container $dbSuricata "SELECT feature_record_id, received_at, processed_at, status, outcome, ml_status, decision_json FROM observed_flow_decisions ORDER BY COALESCE(processed_at, received_at) DESC LIMIT $Rows"
    $fabricSubs = Invoke-NodeSqliteJson $container $dbSuricata "SELECT record_id, record_type, status, transaction_id, created_at, updated_at, last_error FROM fabric_submissions ORDER BY created_at DESC LIMIT $Rows"
    $ruleAudit = Invoke-NodeSqliteJson $container $dbSuricata "SELECT update_id, sid, status, verified, loaded_before, loaded_after, updated_at FROM rule_update_audit ORDER BY updated_at DESC LIMIT $Rows"
    $peerRecv = Invoke-NodeSqliteJson $container $dbSuricata "SELECT update_id, origin_node_id, update_type, status, local_rule_status, fabric_status, fabric_transaction_id, received_at FROM peer_rule_updates ORDER BY received_at DESC LIMIT 3"
    $peerOutbox = Invoke-NodeSqliteJson $container $dbSuricata "SELECT update_id, peer_id, version, status, attempts, origin_fabric_transaction_id, receiver_fabric_transaction_id FROM peer_sync_outbox ORDER BY created_at DESC LIMIT 3"

    return [PSCustomObject]@{
        NodeId = $id
        OrgName = [string]$NodeConfig.org_name
        Container = $container
        ContainerState = "running"
        HealthState = $healthState
        FlowmeterState = $fmState
        NodeIp = $nodeIp
        Collector = $collector
        Krap3Status = $krap3Status
        FabricStatus = $fabricStatus
        ChannelInfo = $channelInfo
        LatestEveAlert = $latestEveAlert
        SqliteAlerts = @($sqliteAlerts)
        SqliteFlows = @($sqliteFlows)
        SqliteMl = @($sqliteMl)
        FabricSubs = @($fabricSubs)
        MeshEvents = if ($meshEventsRaw) { @($meshEventsRaw) } else { @() }
        MeshRules = if ($meshRulesRaw) { @($meshRulesRaw) } else { @() }
        SuricataFileRules = $suricataRuleLines
        RuleAudit = @($ruleAudit)
        PeerSync = [PSCustomObject]@{ Received = @($peerRecv); Outbox = @($peerOutbox) }
    }
}

function Render-Dashboard {
    $snapshots = @()
    foreach ($n in $allNodes) {
        $snapshots += Get-NodeSnapshot $n
    }

    if (-not $Once) { Clear-Host }
    $nowStr = (Get-Date).ToString("hh.mm.ss tt dd/MM/yyyy")
    Write-Host "================================================================================================" -ForegroundColor Cyan
    Write-Host " IPS-FINAL LIVE TERMINAL MONITOR & PROOF VIEWER   |   Time: $nowStr   |   Project: $project" -ForegroundColor Cyan
    Write-Host "================================================================================================" -ForegroundColor Cyan

    # 1. Service & Container Health + Adaptive 4-Role Status
    Write-Host "`n[1] CONTAINER HEALTH & ADAPTIVE MULTI-ROLE MATRIX (Every Node Acts IPS + Victim + Attacker + Observer)" -ForegroundColor Yellow
    $anySystemAttack = $false
    foreach ($s in $snapshots) {
        if ((@($s.SqliteAlerts)).Count -gt 0 -or ((@($s.MeshEvents)).Count -gt 0)) { $anySystemAttack = $true }
        foreach ($m in @($s.SqliteMl)) {
            if ($m.decision_json) {
                try {
                    $dec = $m.decision_json | ConvertFrom-Json
                    if ($dec.prediction.scores.binary_prediction -eq "Attack") { $anySystemAttack = $true }
                } catch {}
            }
        }
    }

    foreach ($s in $snapshots) {
        if ($s.ContainerState -ne "running") {
            Write-Host ("  - {0} ({1}): OFFLINE" -f $s.NodeId, $s.OrgName) -ForegroundColor Red
            continue
        }
        $colState = if ($s.Collector) { "$($s.Collector.status) | ML:$($s.Collector.ml_scorer)" } else { "unavailable" }
        $fabState = if ($s.FabricStatus -and $s.FabricStatus.ready) { "ready(h=$($s.FabricStatus.ledger_height))" } else { "not-ready" }

        $isIps = ($s.Collector -and $s.Collector.status -eq "ready")
        $isVictim = $false
        $isAttacker = $false
        foreach ($a in $s.SqliteAlerts) {
            if ($a.destination_ip -eq $s.NodeIp -and [int]$a.destination_port -eq 8095) { $isVictim = $true }
            if ($a.source_ip -eq $s.NodeIp -and $a.destination_ip -ne $s.NodeIp -and [int]$a.destination_port -eq 8095) { $isAttacker = $true }
        }
        foreach ($f in $s.SqliteFlows) {
            if ($f.source_ip -eq $s.NodeIp -and $f.destination_ip -ne $s.NodeIp -and [int]$f.destination_port -eq 8095) { $isAttacker = $true }
        }
        foreach ($m in $s.SqliteMl) {
            if ($m.outcome -eq "INSPECTED_NO_ALERT" -and $m.decision_json) {
                try {
                    $dec = $m.decision_json | ConvertFrom-Json
                    if ($dec.prediction.scores.binary_prediction -eq "Attack") { $isVictim = $true }
                } catch {}
            }
        }
        foreach ($sub in @($s.FabricSubs)) {
            if ([string]$sub.record_id -like "ml-detection-*" -or [string]$sub.record_id -like "detection-*") { $isVictim = $true }
        }
        $isObserver = (-not $isVictim -and -not $isAttacker -and $anySystemAttack)

        $rolesText = "IPS:{0} | Victim:{1} | Attacker:{2} | Observer:{3}" -f `
            $(if ($isIps) { "ACTIVE" } else { "OFF" }),
            $(if ($isVictim) { "ACTIVE" } else { "STANDBY" }),
            $(if ($isAttacker) { "ACTIVE" } else { "STANDBY" }),
            $(if ($isObserver) { "ACTIVE" } else { "STANDBY" })

        Write-Host ("  - {0,-6} IP:{1,-11} Health:{2,-8} Flowmeter:{3,-7} {4} Fabric:{5}" -f $s.NodeId, $s.NodeIp, $s.HealthState, $s.FlowmeterState, $colState, $fabState) -ForegroundColor Green
        Write-Host ("           Roles => {0}" -f $rolesText) -ForegroundColor White
    }

    # 2. ML Hyperparameters & Complexity
    Write-Host "`n[2] ML ENGINE PARAMETERS, HYPERPARAMETERS & COMPLEXITY (CIC-IDS2017 -> 11 Flow Features)" -ForegroundColor Yellow
    Write-Host "  Random Forest : n_estimators=50, max_depth=12, min_samples_leaf=10, class_weight='balanced_subsample', random_state=42 | Time: 0.0049 ms/flow"
    Write-Host "  XGBoost       : n_estimators=200, max_depth=8, learning_rate=0.1, subsample=0.8, colsample_bytree=0.8, scale_pos_weight=4.4924, tree_method='hist', max_bin=256 | Time: 0.0035 ms/flow"
    Write-Host "  Ensemble Gate : Soft Voting (0.5*P_RF + 0.5*P_XGB >= 0.5 -> ATTACK) | Complexity/Flow: O(T_rf*d_rf + T_xgb*d_xgb) = O(50*12 + 200*8) | Latency: 0.0073 ms/flow"
    Write-Host "  11 Features   : Destination Port, Flow Duration, Total Fwd/Bwd Packets, Total Length Fwd/Bwd Packets, Flow Bytes/s, Flow Packets/s, Fwd/Bwd Packets/s, Down/Up Ratio"

    # 3. Raw Suricata EVE JSON + SQLite Record Proof
    Write-Host "`n[3] LIVE SURICATA EVE.JSON ALERT & MATCHING SQLITE RECORD" -ForegroundColor Yellow
    $shownEve = $false
    foreach ($s in $snapshots) {
        if ($s.LatestEveAlert -or (@($s.SqliteAlerts)).Count -gt 0) {
            $shownEve = $true
            Write-Host ("  [{0}] Latest SQLite Alert(s) ({1} shown):" -f $s.NodeId, (@($s.SqliteAlerts)).Count) -ForegroundColor Cyan
            foreach ($a in ($s.SqliteAlerts | Select-Object -First 3)) {
                $aid = if ($a.alert_record_id) { ([string]$a.alert_record_id).Substring(0, [Math]::Min(16, ([string]$a.alert_record_id).Length)) } else { "-" }
                Write-Host ("    - SID {0} | {1} | {2}:{3} -> {4}:{5} | id={6}" -f $a.signature_id, $a.signature, $a.source_ip, $a.source_port, $a.destination_ip, $a.destination_port, $aid)
            }
            if ($s.LatestEveAlert) {
                $snippet = if ($s.LatestEveAlert.Length -gt 240) { $s.LatestEveAlert.Substring(0, 240) + "..." } else { $s.LatestEveAlert }
                Write-Host ("    - Raw EVE JSON: {0}" -f $snippet) -ForegroundColor DarkGray
            }
        }
    }
    if (-not $shownEve) {
        Write-Host "  (No Suricata signature alerts recorded yet; waiting for attack traffic on port 18091-18093)" -ForegroundColor DarkGray
    }

    # 4. Live Flows & ML Flow Scorer Output
    Write-Host "`n[4] LIVE NETWORK FLOWS & ML SCORER DECISIONS (SCORED_EXPERIMENTAL / NOT_VERIFIED)" -ForegroundColor Yellow
    $shownMl = $false
    foreach ($s in $snapshots) {
        if ((@($s.SqliteFlows)).Count -gt 0 -or (@($s.SqliteMl)).Count -gt 0) {
            $shownMl = $true
            Write-Host ("  [{0}] Recent Flows={1} | Recent ML Decisions={2}:" -f $s.NodeId, (@($s.SqliteFlows)).Count, (@($s.SqliteMl)).Count) -ForegroundColor Cyan
            foreach ($f in ($s.SqliteFlows | Select-Object -First 2)) {
                Write-Host ("    - Flow {0}: {1}:{2} -> {3}:{4} ({5}, state={6})" -f $f.flow_id, $f.source_ip, $f.source_port, $f.destination_ip, $f.destination_port, $f.protocol, $f.flow_state) -ForegroundColor Gray
            }
            foreach ($m in ($s.SqliteMl | Select-Object -First 3)) {
                $predText = "PENDING (awaiting closed flow ~5-15s)"
                if ($m.outcome -eq "ALERT_MATCHED") {
                    $predText = "SUPPRESSED (already caught by Suricata alert)"
                } elseif ($m.decision_json) {
                    try {
                        $dec = $m.decision_json | ConvertFrom-Json
                        $sc = $dec.prediction.scores
                        if ($sc) {
                            $predText = "{0} (Ensemble p={1:N4}, RF={2:N3}, XGB={3:N3}, compat={4}, status={5})" -f $sc.binary_prediction, [double]$sc.ensemble_probability, [double]$sc.random_forest_attack_probability, [double]$sc.xgboost_attack_probability, $dec.feature_compatibility, $m.ml_status
                        } elseif ($dec.reason) {
                            $predText = "$($dec.reason) [status=$($m.ml_status)]"
                        }
                    } catch {}
                }
                Write-Host ("    - ML [{0}] {1} -> {2}" -f $m.status, $m.outcome, $predText)
            }
        }
    }
    if (-not $shownMl) {
        Write-Host "  (No captured CICFlowMeter flows yet; waiting for network activity)" -ForegroundColor DarkGray
    }

    # 5. Hyperledger Fabric Cross-Node Sync Proof + Readback Verification + Latency & Complexity
    Write-Host "`n[5] HYPERLEDGER FABRIC SYNC PROOF, ISOLATED READBACK & LATENCY (Channel: ipsnodechannel | Chaincode: ipsledger)" -ForegroundColor Yellow
    Write-Host "  Fabric Complexity: Endorsement + Ordering + Validation O(N_orgs) per tx; World-State Get/Put O(1) key lookup" -ForegroundColor Gray
    foreach ($s in $snapshots) {
        if ($s.ContainerState -ne "running") { continue }
        $height = if ($s.ChannelInfo) { $s.ChannelInfo.height } elseif ($s.FabricStatus) { $s.FabricStatus.ledger_height } else { "?" }
        $blkHash = if ($s.ChannelInfo -and $s.ChannelInfo.currentBlockHash) { $s.ChannelInfo.currentBlockHash.Substring(0, [Math]::Min(24, $s.ChannelInfo.currentBlockHash.Length)) + "..." } else { "-" }
        $latencies = @()
        foreach ($sub in $s.FabricSubs) {
            if ($sub.status -eq "COMMITTED" -and $sub.updated_at -and $sub.created_at) {
                $latencies += ([double]$sub.updated_at - [double]$sub.created_at) * 1000.0
            }
        }
        $avgLat = if ((@($latencies)).Count -gt 0) { "{0:N1} ms" -f (($latencies | Measure-Object -Average).Average) } else { "n/a" }
        Write-Host ("  - {0,-6} BlockHeight={1,-4} BlockHash={2,-28} AvgCommitLatency={3} | MeshEvents={4} | MeshRules={5} (file lines={6})" -f $s.NodeId, $height, $blkHash, $avgLat, (@($s.MeshEvents)).Count, (@($s.MeshRules)).Count, $s.SuricataFileRules)
        $latestCommitted = $s.FabricSubs | Where-Object { $_.status -eq "COMMITTED" -and $_.transaction_id } | Select-Object -First 1
        if ($latestCommitted) {
            $txPreview = ([string]$latestCommitted.transaction_id).Substring(0, [Math]::Min(20, ([string]$latestCommitted.transaction_id).Length))
            $verified = "ledger_verified=False"
            try {
                $pyVerify = @'
import json, sys
sys.path.insert(0, "/usr/local/bin")
from fabric_client import FabricClient, FabricConfig
rec = FabricClient(FabricConfig.from_env()).get_record(sys.argv[2])
print(json.dumps({"tx": rec.get("transaction_id", "") if isinstance(rec, dict) else ""}))
'@
                $vOut = Invoke-DockerPython -Container $s.Container -ScriptText $pyVerify -ScriptArgs @([string]$latestCommitted.record_id)
                if ($LASTEXITCODE -eq 0 -and $vOut) {
                    $vObj = $vOut.Trim() | ConvertFrom-Json
                    if ($vObj -and $vObj.tx -eq [string]$latestCommitted.transaction_id) {
                        $verified = "ledger_verified=True (live peer chaincode GetRecord match)"
                    }
                }
            } catch {}
            Write-Host ("           Readback Verify: [{0}] rec={1} tx={2}... ({3})" -f $latestCommitted.record_type, ([string]$latestCommitted.record_id).Substring(0, [Math]::Min(28, ([string]$latestCommitted.record_id).Length)), $txPreview, $verified) -ForegroundColor Cyan
        }
    }

    # 6. Cross-Node Suricata Rules & Signed Peer Sync Status
    Write-Host "`n[6] SURICATA RULE SYNC & LIFECYCLE STATE (Mesh + Signed Outbox)" -ForegroundColor Yellow
    foreach ($s in $snapshots) {
        if ($s.ContainerState -ne "running") { continue }
        $sids = @($s.MeshRules | ForEach-Object { $_.sid }) -join ","
        if (-not $sids) { $sids = "none" }
        $recvCnt = (@($s.PeerSync.Received)).Count
        $outCnt = (@($s.PeerSync.Outbox)).Count
        Write-Host ("  - {0,-6} SyncedMeshSIDs=[{1}] | RuleLifecycleAudits={2} | PeerReceived={3} | PeerOutbox={4}" -f $s.NodeId, $sids, (@($s.RuleAudit)).Count, $recvCnt, $outCnt)
        foreach ($pr in $s.PeerSync.Received) {
            Write-Host ("           Peer Intake: [{0}] update={1} from={2} status={3} rule={4} synced={5}" -f $pr.update_type, $pr.update_id, $pr.origin_node_id, $pr.status, $pr.local_rule_status, ($pr.status -eq "SYNCED"))
        }
        foreach ($po in $s.PeerSync.Outbox) {
            Write-Host ("           Peer Outbox: to={0} update={1} status={2} attempts={3}" -f $po.peer_id, $po.update_id, $po.status, $po.attempts)
        }
    }
    Write-Host "================================================================================================" -ForegroundColor Cyan
}

do {
    Render-Dashboard
    if (-not $Once) {
        Write-Host ("Refreshing in {0}s... Press Ctrl+C to stop live monitor." -f $RefreshSeconds) -ForegroundColor DarkGray
        Start-Sleep -Seconds $RefreshSeconds
    }
} while (-not $Once)

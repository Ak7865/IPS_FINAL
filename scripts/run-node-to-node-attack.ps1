[CmdletBinding()]
param(
    [Parameter()]
    [string]$Attacker,

    [Parameter()]
    [string]$Victim,

    [Parameter()]
    [ValidateSet("sqli", "bruteforce", "dos", "ml_anomaly", "normal")]
    [string]$Mode,

    [Parameter()]
    [ValidateRange(1, 30)]
    [int]$Duration = 8,

    [Parameter()]
    [ValidateRange(0.5, 10.0)]
    [double]$Rate = 2.0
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

$allNodes = @($config.default_nodes) + @($config.additional_nodes | Where-Object { $config.configured_nodes -contains $_.node_id })
$nodeIds = @($allNodes | ForEach-Object { [string]$_.node_id })
if ($nodeIds.Count -lt 2) { throw "At least 2 configured nodes are required for node-to-node attack." }

function Resolve-ServiceContainer {
    param([string]$ServiceName)
    $cid = (& docker @($composeBase + @("ps", "-q", $ServiceName)) 2>$null)
    if ($LASTEXITCODE -eq 0 -and $cid) { return ($cid.Trim() -split "\r?\n")[0] }
    return ("{0}-{1}-1" -f $project, $ServiceName)
}

function Select-MenuItem {
    param(
        [string]$Title,
        [string[]]$Items,
        [string]$Exclude = ""
    )
    $choices = @($Items | Where-Object { $_ -ne $Exclude })
    Write-Host "`n$Title" -ForegroundColor Cyan
    for ($i = 0; $i -lt $choices.Count; $i++) {
        Write-Host ("  [{0}] {1}" -f ($i + 1), $choices[$i])
    }
    while ($true) {
        $pick = Read-Host ("Select option (1-{0}) or name" -f $choices.Count)
        if ($choices -contains $pick) { return $pick }
        $num = 0
        if ([int]::TryParse($pick, [ref]$num) -and $num -ge 1 -and $num -le $choices.Count) {
            return $choices[$num - 1]
        }
        Write-Host "Invalid selection. Try again." -ForegroundColor Red
    }
}

if (-not $Attacker) {
    $Attacker = Select-MenuItem -Title "Select ATTACKER Node (Origin):" -Items $nodeIds
}
if ($nodeIds -notcontains $Attacker) { throw "Unknown Attacker node '$Attacker'. Valid: $($nodeIds -join ', ')" }

if (-not $Victim) {
    $Victim = Select-MenuItem -Title "Select VICTIM Node (Target):" -Items $nodeIds -Exclude $Attacker
}
if ($nodeIds -notcontains $Victim) { throw "Unknown Victim node '$Victim'. Valid: $($nodeIds -join ', ')" }
if ($Attacker -eq $Victim) { throw "Attacker and Victim must be different nodes." }

$modeMenu = @(
    @{ Key = "sqli";       Desc = "sqli       (Suricata SQLi probe -> SID 99000010/99000011)" },
    @{ Key = "bruteforce"; Desc = "bruteforce (Suricata Login Brute Force -> SID 99000020)" },
    @{ Key = "dos";        Desc = "dos        (Suricata High-Rate DoS -> SID 99000021)" },
    @{ Key = "ml_anomaly"; Desc = "ml_anomaly (Zero-Day 65KB POST /api/BulkExport -> ML Detection)" },
    @{ Key = "normal";     Desc = "normal     (Benign baseline GET /healthz)" }
)
if (-not $Mode) {
    Write-Host "`nSelect Attack / Traffic Mode:" -ForegroundColor Cyan
    for ($i = 0; $i -lt $modeMenu.Count; $i++) {
        Write-Host ("  [{0}] {1}" -f ($i + 1), $modeMenu[$i].Desc)
    }
    while (-not $Mode) {
        $pick = (Read-Host ("Select mode (1-{0}) or key" -f $modeMenu.Count)).Trim().ToLowerInvariant()
        $matchKey = $modeMenu | Where-Object { $_.Key -eq $pick } | Select-Object -First 1
        if ($matchKey) { $Mode = $matchKey.Key; break }
        $num = 0
        if ([int]::TryParse($pick, [ref]$num) -and $num -ge 1 -and $num -le $modeMenu.Count) {
            $Mode = $modeMenu[$num - 1].Key; break
        }
        Write-Host "Invalid mode. Try again." -ForegroundColor Red
    }
}

$attackerContainer = Resolve-ServiceContainer $Attacker
$victimContainer = Resolve-ServiceContainer $Victim
$attState = (& docker inspect --format "{{.State.Status}}" $attackerContainer 2>$null)
$vicState = (& docker inspect --format "{{.State.Status}}" $victimContainer 2>$null)
if ($LASTEXITCODE -ne 0 -or $attState -ne "running" -or $vicState -ne "running") {
    throw "Both '$Attacker' and '$Victim' containers must be running."
}

$observers = @($nodeIds | Where-Object { $_ -ne $Attacker -and $_ -ne $Victim }) -join ", "
Write-Host "========================================================================" -ForegroundColor Yellow
Write-Host (" [NODE-TO-NODE LAB ATTACK] Mode={0} | Duration={1}s | Rate={2}/s" -f $Mode, $Duration, $Rate) -ForegroundColor Yellow
Write-Host ("   Attacker (Origin) : {0}" -f $Attacker) -ForegroundColor Red
Write-Host ("   Victim   (Target) : http://{0}:8095" -f $Victim) -ForegroundColor Cyan
Write-Host ("   Observer (Peers)  : {0}" -f $(if ($observers) { $observers } else { "none" })) -ForegroundColor Green
Write-Host "========================================================================" -ForegroundColor Yellow

$pyAttack = @'
import json, sys, time, urllib.error, urllib.request

victim = sys.argv[2]
mode = sys.argv[3]
duration = max(1, min(30, int(sys.argv[4])))
rate = max(0.5, min(10.0, float(sys.argv[5])))
base = f"http://{victim}:8095"
interval = 1.0 / rate
end_time = time.time() + duration
count = 0
ok = 0

if mode == "bruteforce":
    max_attempts = min(10, max(6, int(duration * rate)))
    for i in range(max_attempts):
        if time.time() > end_time and i >= 6:
            break
        body = json.dumps({"email": "admin@example.com", "password": f"WrongPass{i}!"}).encode("utf-8")
        req = urllib.request.Request(f"{base}/rest/user/login", data=body, headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=3) as resp:
                code = resp.status
        except urllib.error.HTTPError as exc:
            code = exc.code
        except Exception as exc:
            code = f"ERR:{type(exc).__name__}"
        count += 1
        print(f"  [{count}/{max_attempts}] POST /rest/user/login -> HTTP {code}", flush=True)
        time.sleep(max(0.25, interval))
else:
    i = 0
    bulk_payload = (b"A" * 65000) if mode == "ml_anomaly" else b""
    while time.time() < end_time or count == 0:
        i += 1
        if mode == "sqli":
            path = "/phase3-probe?q=UNION+SELECT+1" if (i % 2 == 1) else "/phase3-probe?q=OR+1=1"
            req = urllib.request.Request(f"{base}{path}", method="GET")
            label = f"GET {path}"
        elif mode == "dos":
            req = urllib.request.Request(f"{base}/api/Challenges", method="GET")
            label = "GET /api/Challenges"
        elif mode == "ml_anomaly":
            req = urllib.request.Request(f"{base}/api/BulkExport", data=bulk_payload, headers={"Content-Type": "application/octet-stream"}, method="POST")
            label = "POST /api/BulkExport (65000 B)"
        else:
            req = urllib.request.Request(f"{base}/healthz", method="GET")
            label = "GET /healthz"
        try:
            with urllib.request.urlopen(req, timeout=4) as resp:
                code = resp.status
                ok += 1
        except urllib.error.HTTPError as exc:
            code = exc.code
        except Exception as exc:
            code = f"ERR:{type(exc).__name__}"
        count += 1
        print(f"  [{count}] {label} -> HTTP {code}", flush=True)
        if time.time() >= end_time:
            break
        time.sleep(interval)

print(f"Completed: total={count} success={ok}", flush=True)
'@

$b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($pyAttack))
$loader = 'import base64,sys;exec(base64.b64decode(sys.argv[1]).decode())'
& docker exec $attackerContainer python3 -c $loader $b64 $Victim $Mode $Duration.ToString() $Rate.ToString()
if ($LASTEXITCODE -ne 0) { throw "Node-to-node attack execution failed." }

Write-Host "`nDone! Check .\terminal-result (Roles & Fabric/P2P sync) and browser UI on all nodes." -ForegroundColor Green
if ($Mode -eq "ml_anomaly") {
    Write-Host "Note: For ML Anomaly, wait ~10-15s for Suricata closed flow (5s) + ML scoring to appear on $Victim." -ForegroundColor Yellow
}

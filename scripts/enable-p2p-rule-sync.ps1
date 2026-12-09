[CmdletBinding()]
param(
    [Parameter()]
    [switch]$RequireManualApproval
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
if ($allNodes.Count -lt 2) { throw "At least 2 configured nodes are required for peer-to-peer sync." }

function Invoke-DockerPython {
    param(
        [string]$Container,
        [string]$ScriptText,
        [string[]]$ScriptArgs = @()
    )
    $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($ScriptText))
    $loader = 'import base64,sys;exec(base64.b64decode(sys.argv[1]).decode())'
    & docker exec $Container python3 -c $loader $b64 @ScriptArgs
}

function New-RandomSecret {
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $bytes = New-Object byte[] 36
        $rng.GetBytes($bytes)
        return [Convert]::ToBase64String($bytes).TrimEnd("=").Replace("+", "-").Replace("/", "_")
    } finally {
        $rng.Dispose()
    }
}

$firstContainer = Resolve-ServiceContainer $allNodes[0].node_id
$runningCheck = (& docker inspect --format "{{.State.Status}}" $firstContainer 2>$null)
if ($LASTEXITCODE -ne 0 -or $runningCheck -ne "running") {
    throw "Container '$firstContainer' is not running. Start the stack first with .\scripts\start-all.ps1 before enabling P2P rule sync."
}

# 1. Generate native Ed25519 keypairs inside each Linux container's persistent identity volume (/etc/ips-node/peers/)
$keyData = @{}
foreach ($n in $allNodes) {
    $nid = [string]$n.node_id
    $container = Resolve-ServiceContainer $nid
    $pyGen = @'
import os, subprocess, pathlib
nid = os.environ["NODE_ID"]
p = pathlib.Path("/etc/ips-node/peers")
p.mkdir(parents=True, exist_ok=True)
priv = p / (nid + ".key.pem")
pub = p / (nid + ".pub.pem")
subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)], check=True)
subprocess.run(["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)], check=True)
priv.chmod(0o600)
pub.chmod(0o644)
print(pub.read_text(encoding="utf-8"))
'@
    $pubPem = Invoke-DockerPython -Container $container -ScriptText $pyGen
    if ($LASTEXITCODE -ne 0 -or -not $pubPem) {
        throw "Failed to generate Ed25519 keypair inside $container."
    }
    $pubText = ($pubPem -join "`n").Trim() + "`n"
    $keyData[$nid] = [PSCustomObject]@{
        NodeId = $nid
        OrgId = [string]$n.org_id
        KeyId = "$nid-ed25519-1"
        PubPem = $pubText
        ApprovalToken = New-RandomSecret
    }
}

# 2. Generate pairwise HMAC keys so A<->B share the exact same pairwise transport key
$pairHmac = @{}
for ($i = 0; $i -lt $allNodes.Count; $i++) {
    for ($j = $i + 1; $j -lt $allNodes.Count; $j++) {
        $a = [string]$allNodes[$i].node_id
        $b = [string]$allNodes[$j].node_id
        $pairName = "pair-$a-$b.hmac"
        $secret = New-RandomSecret
        $pairHmac["$a|$b"] = [PSCustomObject]@{ File = $pairName; Secret = $secret }
        $pairHmac["$b|$a"] = [PSCustomObject]@{ File = $pairName; Secret = $secret }
    }
}

# 3. Install peer trust.json, remote Ed25519 public keys, and 0600 pairwise HMAC keys inside each node's /etc/ips-node/peers
foreach ($n in $allNodes) {
    $nid = [string]$n.node_id
    $container = Resolve-ServiceContainer $nid
    $peerEntries = @()
    foreach ($other in $allNodes) {
        $oid = [string]$other.node_id
        if ($oid -eq $nid) { continue }
        $meta = $keyData[$oid]
        $pair = $pairHmac["$nid|$oid"]
        $pubFileName = "$oid.pub.pem"

        $b64Pub = [Convert]::ToBase64String([System.Text.Encoding]::ASCII.GetBytes($meta.PubPem))
        $b64Hmac = [Convert]::ToBase64String([System.Text.Encoding]::ASCII.GetBytes($pair.Secret))
        $pyWritePeer = @'
import base64, pathlib, sys
p = pathlib.Path("/etc/ips-node/peers")
p.mkdir(parents=True, exist_ok=True)
f = p / sys.argv[2]
f.write_bytes(base64.b64decode(sys.argv[3]))
f.chmod(int(sys.argv[4], 8))
'@
        Invoke-DockerPython -Container $container -ScriptText $pyWritePeer -ScriptArgs @($pubFileName, $b64Pub, "644")
        if ($LASTEXITCODE -ne 0) { throw "Failed writing $pubFileName on $container." }
        Invoke-DockerPython -Container $container -ScriptText $pyWritePeer -ScriptArgs @($pair.File, $b64Hmac, "600")
        if ($LASTEXITCODE -ne 0) { throw "Failed writing $($pair.File) on $container." }

        $peerEntries += [ordered]@{
            peer_id = $oid
            org_id = $meta.OrgId
            key_id = $meta.KeyId
            ed25519_public_key = $pubFileName
            transport_hmac_key = $pair.File
            endpoint = "http://${oid}:8091/peer/v1/rule-updates"
        }
    }

    $trustDoc = [ordered]@{
        schema_version = 1
        peers = $peerEntries
    } | ConvertTo-Json -Depth 5
    $b64Trust = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($trustDoc))
    $pyWriteTrust = @'
import base64, pathlib, sys
p = pathlib.Path("/etc/ips-node/peers")
p.mkdir(parents=True, exist_ok=True)
f = p / "trust.json"
f.write_bytes(base64.b64decode(sys.argv[2]))
f.chmod(0o644)
'@
    Invoke-DockerPython -Container $container -ScriptText $pyWriteTrust -ScriptArgs @($b64Trust)
    if ($LASTEXITCODE -ne 0) { throw "Failed writing trust.json on $container." }
}

# 4. Write gitignored root .env enabling signed P2P rule lifecycle & outbox across all configured nodes
$autoApply = if ($RequireManualApproval) { "false" } else { "true" }
$envLines = [System.Collections.Generic.List[string]]::new()
$envLines.Add("# Generated locally by scripts/enable-p2p-rule-sync.ps1 (gitignored, do not commit)")
$envLines.Add("DISCOVERY_NODE_ORGS=" + ((@($allNodes | ForEach-Object { "$($_.node_id)=$($_.org_name)" })) -join ","))

foreach ($n in $allNodes) {
    $nid = [string]$n.node_id
    $suffix = ($nid -replace '^node-', '').ToUpperInvariant()
    $prefix = "NODE_${suffix}_"
    $k = $keyData[$nid]
    $envLines.Add("${prefix}SURICATA_RULE_LIFECYCLE_ENABLED=true")
    $envLines.Add("${prefix}SURICATA_RULE_APPROVAL_TOKEN=$($k.ApprovalToken)")
    $envLines.Add("${prefix}SURICATA_RULE_APPROVER=${nid}-admin")
    $envLines.Add("${prefix}IPS_PEER_TRUST_FILE=/etc/ips-node/peers/trust.json")
    $envLines.Add("${prefix}IPS_PEER_OUTBOX_ENABLED=true")
    $envLines.Add("${prefix}IPS_PEER_AUTO_APPLY_TRUSTED=$autoApply")
    $envLines.Add("${prefix}IPS_PEER_SIGNING_KEY_ID=$($k.KeyId)")
    $envLines.Add("${prefix}IPS_PEER_SIGNING_PUBLIC_KEY_FILE=/etc/ips-node/peers/${nid}.pub.pem")
    $envLines.Add("${prefix}IPS_PEER_SIGNING_PRIVATE_KEY_FILE=/etc/ips-node/peers/${nid}.key.pem")
}

$envPath = Join-Path $repoRoot ".env"
[System.IO.File]::WriteAllText($envPath, ($envLines -join [Environment]::NewLine) + [Environment]::NewLine, [System.Text.Encoding]::ASCII)

Write-Host "Provisioned Ed25519 + pairwise HMAC truststore on all nodes and wrote gitignored .env (auto-apply=$autoApply)." -ForegroundColor Green
Write-Host "Recreating node containers so P2P outbox and rule lifecycle activate..." -ForegroundColor Cyan

$composeBase = @("compose", "--project-directory", $repoRoot, "-p", $project, "-f", $baseCompose)
if (Test-Path -LiteralPath $generatedCompose) { $composeBase += @("-f", $generatedCompose) }
$flowmeterServices = @($allNodes | ForEach-Object { "$([string]$_.node_id)-flowmeter" })
$prevErrPref = $ErrorActionPreference
$ErrorActionPreference = "Continue"
try {
    & docker @($composeBase + @("stop") + $flowmeterServices) | Out-Null
} finally {
    $ErrorActionPreference = $prevErrPref
}
& docker @($composeBase + @("up", "-d"))
if ($LASTEXITCODE -ne 0) { throw "Failed to recreate containers with P2P rule sync enabled." }

Write-Host "Waiting for node health..." -ForegroundColor Cyan
& (Join-Path $PSScriptRoot "start-ips.ps1") -TimeoutSeconds 180
Write-Host "Direct P2P Suricata rule & detection sync (/peer/v1/rule-updates) is now active across: $((@($allNodes.node_id)) -join ', ')." -ForegroundColor Green

[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$config = Get-Content -Raw -LiteralPath (Join-Path $repoRoot "config/nodes.json") | ConvertFrom-Json
$nodeManager = Join-Path $PSScriptRoot "ips-nodes.ps1"

foreach ($nodeId in @($config.configured_nodes)) {
    Write-Host "Starting node-local flowmeter/scorer for $nodeId"
    & $nodeManager start -Node $nodeId
    if ($LASTEXITCODE -ne 0) { throw "Unable to start the node-local scorer services for $nodeId." }
}

$allReady = $true
foreach ($node in @($config.default_nodes) + @($config.additional_nodes | Where-Object { $config.configured_nodes -contains $_.node_id })) {
    try {
        $health = Invoke-RestMethod -Uri ("http://127.0.0.1:{0}/healthz" -f $node.collector_host_port) -TimeoutSec 5
        Write-Host ("{0}: ML scorer {1}" -f $node.node_id, $health.ml_scorer)
        if ($health.ml_scorer -ne "ready") { $allReady = $false }
    } catch {
        Write-Host ("{0}: scorer health unavailable ({1})" -f $node.node_id, $_.Exception.Message)
        $allReady = $false
    }
}
if (-not $allReady) {
    throw "At least one node-local scorer is not ready. This script does not start the legacy central ML API."
}

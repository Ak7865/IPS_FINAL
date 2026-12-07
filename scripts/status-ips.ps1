[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$config = Get-Content -Raw -LiteralPath (Join-Path $repoRoot "config/nodes.json") | ConvertFrom-Json
$nodeManager = Join-Path $PSScriptRoot "ips-nodes.ps1"
& $nodeManager status
if ($LASTEXITCODE -ne 0) { throw "Unable to read IPS Compose status." }

foreach ($node in $config.default_nodes) {
    try {
        $health = Invoke-RestMethod -Uri ("http://127.0.0.1:{0}/healthz" -f $node.collector_host_port) -TimeoutSec 4
        Write-Host ("{0}: Suricata collector={1}; ML scorer={2}" -f $node.node_id, $health.status, $health.ml_scorer)
    } catch {
        Write-Host ("{0}: collector status unavailable ({1})" -f $node.node_id, $_.Exception.Message)
    }
}
foreach ($node in @($config.additional_nodes | Where-Object { $config.configured_nodes -contains $_.node_id })) {
    try {
        $health = Invoke-RestMethod -Uri ("http://127.0.0.1:{0}/healthz" -f $node.collector_host_port) -TimeoutSec 4
        Write-Host ("{0}: Suricata collector={1}; ML scorer={2}" -f $node.node_id, $health.status, $health.ml_scorer)
    } catch {
        Write-Host ("{0}: collector status unavailable ({1})" -f $node.node_id, $_.Exception.Message)
    }
}

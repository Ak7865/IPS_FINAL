[CmdletBinding()]
param(
    [Parameter()]
    [string]$Node
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$config = Get-Content -Raw -LiteralPath (Join-Path $repoRoot "config/nodes.json") | ConvertFrom-Json
$allNodes = @($config.default_nodes) + @($config.additional_nodes | Where-Object { $config.configured_nodes -contains $_.node_id })
$targets = @(if ($Node) { $allNodes | Where-Object { $_.node_id -eq $Node } } else { $allNodes })
if ($targets.Count -eq 0) { throw "No matching configured node found." }

foreach ($item in $targets) {
    $containerName = "{0}-{1}-1" -f $config.compose_project, $item.node_id
    $krap3Status = & docker exec $containerName curl -fsS http://127.0.0.1:8081/api/status | ConvertFrom-Json
    $fabricStatus = & docker exec $containerName curl -fsS http://127.0.0.1:8091/api/v1/fabric/status | ConvertFrom-Json
    Write-Host ("{0}: peerRunning={1} ordererRunning={2} | channel={3} chaincode={4} ready={5} height={6}" -f $item.node_id, $krap3Status.peerRunning, $krap3Status.ordererRunning, $fabricStatus.channel_id, $fabricStatus.chaincode_name, $fabricStatus.ready, $fabricStatus.ledger_height)
}

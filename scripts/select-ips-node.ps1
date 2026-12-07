[CmdletBinding()]
param(
    [Parameter()]
    [string]$NodeId
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$config = Get-Content -Raw -LiteralPath (Join-Path $repoRoot "config/nodes.json") | ConvertFrom-Json
$nodeIds = @($config.configured_nodes)
$nodes = @($config.default_nodes) + @($config.additional_nodes | Where-Object { $nodeIds -contains $_.node_id })

if (-not $NodeId) {
    Write-Host "Configured IPS nodes:"
    for ($index = 0; $index -lt $nodes.Count; $index++) {
        Write-Host ("{0}. {1} (UI port {2})" -f ($index + 1), $nodes[$index].node_id, $nodes[$index].ui_host_port)
    }
    $choice = Read-Host "Choose node number"
    $number = 0
    if (-not [int]::TryParse($choice, [ref]$number) -or $number -lt 1 -or $number -gt $nodes.Count) {
        throw "Invalid node selection."
    }
    $NodeId = [string]$nodes[$number - 1].node_id
}

$node = $nodes | Where-Object { $_.node_id -eq $NodeId } | Select-Object -First 1
if (-not $node) { throw "Node '$NodeId' is not configured." }

$selectionDir = Join-Path $env:LOCALAPPDATA "IPS-Project"
New-Item -ItemType Directory -Force -Path $selectionDir | Out-Null
Set-Content -LiteralPath (Join-Path $selectionDir "selected-node.txt") -Value $NodeId -Encoding ascii
Write-Host ("Selected {0}: http://127.0.0.1:{1}" -f $node.node_id, $node.ui_host_port)
Write-Host "Use the Open IPS UI shortcut to open this node."

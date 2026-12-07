[CmdletBinding()]
param(
    [Parameter()]
    [string]$Node
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($Node) {
    $repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
    $config = Get-Content -Raw -LiteralPath (Join-Path $repoRoot "config/nodes.json") | ConvertFrom-Json
    $target = @($config.default_nodes) + @($config.additional_nodes | Where-Object { $config.configured_nodes -contains $_.node_id }) |
        Where-Object { $_.node_id -eq $Node } | Select-Object -First 1
    if (-not $target) { throw "Node '$Node' is not configured." }
    $url = "http://127.0.0.1:{0}/" -f $target.ui_host_port
    Start-Process $url
    Write-Host "Opened $url"
    exit 0
}
& (Join-Path $PSScriptRoot "open-ips-ui.ps1")

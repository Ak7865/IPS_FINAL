[CmdletBinding()]
param(
    [Parameter()]
    [ValidateRange(30, 600)]
    [int]$TimeoutSeconds = 180
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$config = Get-Content -Raw -LiteralPath (Join-Path $repoRoot "config/nodes.json") | ConvertFrom-Json
$nodeManager = Join-Path $PSScriptRoot "ips-nodes.ps1"
$project = if ($env:IPS_COMPOSE_PROJECT) { $env:IPS_COMPOSE_PROJECT } else { $config.compose_project }
$baseCompose = Join-Path $repoRoot $config.base_compose_file
$generatedCompose = Join-Path $repoRoot $config.generated_compose_file

$dockerVersion = & docker info --format '{{.ServerVersion}}' 2>$null
if ($LASTEXITCODE -ne 0 -or -not $dockerVersion) {
    throw "Docker Engine is unavailable. Start Docker Desktop, then rerun this script."
}
Write-Host "Docker Engine $dockerVersion"

& $nodeManager start
if ($LASTEXITCODE -ne 0) { throw "IPS Compose startup failed." }

$compose = @("compose", "--project-directory", $repoRoot, "-p", $project, "-f", $baseCompose, "-f", $generatedCompose)
$deadline = (Get-Date).AddSeconds($TimeoutSeconds)
do {
    $allReady = $true
    foreach ($node in @($config.configured_nodes)) {
        $containerId = & docker @compose ps -q $node
        if ($LASTEXITCODE -ne 0 -or -not $containerId) {
            $allReady = $false
            continue
        }
        $health = & docker inspect --format '{{.State.Health.Status}}' $containerId
        if ($LASTEXITCODE -ne 0 -or $health -ne "healthy") { $allReady = $false }
    }
    if ($allReady) { break }
    Start-Sleep -Seconds 2
} while ((Get-Date) -lt $deadline)

if (-not $allReady) {
    & docker @compose ps
    throw "One or more nodes did not become healthy within $TimeoutSeconds seconds. Check Compose logs."
}

Write-Host "IPS nodes are healthy:"
foreach ($node in $config.default_nodes) {
    Write-Host ("{0}: UI http://127.0.0.1:{1} | API http://127.0.0.1:{2} | collector http://127.0.0.1:{3}" -f $node.node_id, $node.ui_host_port, $node.api_host_port, $node.collector_host_port)
}
foreach ($node in @($config.additional_nodes | Where-Object { $config.configured_nodes -contains $_.node_id })) {
    Write-Host ("{0}: UI http://127.0.0.1:{1} | API http://127.0.0.1:{2} | collector http://127.0.0.1:{3}" -f $node.node_id, $node.ui_host_port, $node.api_host_port, $node.collector_host_port)
}
Write-Host "Node health includes KRAP3 peer/orderer processes and Suricata collector readiness; it does not prove a Fabric transaction."

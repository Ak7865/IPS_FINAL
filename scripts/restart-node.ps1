[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string]$Node,

    [Parameter()]
    [switch]$Recreate,

    [Parameter()]
    [ValidateRange(30, 600)]
    [int]$TimeoutSeconds = 180
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$config = Get-Content -Raw -LiteralPath (Join-Path $repoRoot "config/nodes.json") | ConvertFrom-Json
$project = if ($env:IPS_COMPOSE_PROJECT) { $env:IPS_COMPOSE_PROJECT } else { $config.compose_project }
$baseCompose = Join-Path $repoRoot $config.base_compose_file
$generatedCompose = Join-Path $repoRoot $config.generated_compose_file
$compose = @("compose", "--project-directory", $repoRoot, "-p", $project, "-f", $baseCompose, "-f", $generatedCompose)

$global:LASTEXITCODE = 0
& (Join-Path $PSScriptRoot "ips-nodes.ps1") generate
if ($LASTEXITCODE -ne 0) { throw "Failed to regenerate Compose overlay." }

$configuredNodes = @($config.default_nodes) + @($config.additional_nodes | Where-Object { $config.configured_nodes -contains $_.node_id })
if ($Node) {
    $targets = @($configuredNodes | Where-Object { $_.node_id -eq $Node })
    if ($targets.Count -eq 0) { throw "Node '$Node' is not configured in config/nodes.json." }
} else {
    $targets = $configuredNodes
}

function Wait-NodesHealthy([object[]]$TargetNodes, [int]$WaitSeconds) {
    $deadline = (Get-Date).AddSeconds($WaitSeconds)
    do {
        $allHealthy = $true
        foreach ($item in $TargetNodes) {
            $cid = & docker @compose ps -q $item.node_id
            if ($LASTEXITCODE -ne 0 -or -not $cid) {
                $allHealthy = $false
                continue
            }
            $health = & docker inspect --format '{{.State.Health.Status}}' $cid
            if ($LASTEXITCODE -ne 0 -or $health -ne "healthy") {
                $allHealthy = $false
            }
        }
        if ($allHealthy) { return }
        Start-Sleep -Seconds 2
    } while ((Get-Date) -lt $deadline)
    throw "Timed out waiting for nodes to become healthy after restart/recreate."
}

if ($Recreate) {
    $nodeIds = @($targets | ForEach-Object { $_.node_id })
    $flowIds = @($targets | ForEach-Object { $_.node_id + "-flowmeter" })
    if (-not $Node) {
        & docker @compose up -d --no-deps --force-recreate discovery
        if ($LASTEXITCODE -ne 0) { throw "Failed to recreate discovery service." }
    }
    & docker @compose up -d --no-deps --force-recreate @nodeIds
    if ($LASTEXITCODE -ne 0) { throw "Failed to recreate node container(s)." }
    Wait-NodesHealthy -TargetNodes $targets -WaitSeconds $TimeoutSeconds
    & docker @compose up -d --no-deps --force-recreate @flowIds
    if ($LASTEXITCODE -ne 0) { throw "Failed to recreate flowmeter sidecar(s)." }
    Write-Host ("Recreated and verified healthy: {0}" -f ($nodeIds -join ", "))
} else {
    $nodeIds = @($targets | ForEach-Object { $_.node_id })
    $flowIds = @($targets | ForEach-Object { $_.node_id + "-flowmeter" })
    & docker @compose restart @nodeIds
    if ($LASTEXITCODE -ne 0) { throw "Failed to restart node container(s)." }
    Wait-NodesHealthy -TargetNodes $targets -WaitSeconds $TimeoutSeconds
    & docker @compose restart @flowIds
    if ($LASTEXITCODE -ne 0) { throw "Failed to restart flowmeter sidecar(s)." }
    Write-Host ("Restarted and verified healthy: {0}" -f ($nodeIds -join ", "))
}

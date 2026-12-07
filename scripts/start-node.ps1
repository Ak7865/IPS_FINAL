[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$Node,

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

& $nodeManager start -Node $Node
if ($LASTEXITCODE -ne 0) { throw "Failed to start node '$Node'." }

$compose = @("compose", "--project-directory", $repoRoot, "-p", $project, "-f", $baseCompose, "-f", $generatedCompose)
$deadline = (Get-Date).AddSeconds($TimeoutSeconds)
$healthy = $false
do {
    $cid = & docker @compose ps -q $Node
    if ($LASTEXITCODE -eq 0 -and $cid) {
        $health = & docker inspect --format '{{.State.Health.Status}}' $cid
        if ($LASTEXITCODE -eq 0 -and $health -eq "healthy") {
            $healthy = $true
            break
        }
    }
    Start-Sleep -Seconds 2
} while ((Get-Date) -lt $deadline)

if (-not $healthy) {
    & docker @compose ps $Node
    throw "Node '$Node' did not become healthy within $TimeoutSeconds seconds."
}
Write-Host "Node '$Node' and its flowmeter sidecar are healthy."

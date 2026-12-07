[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$Node,

    [Parameter()]
    [ValidateRange(1, 5000)]
    [int]$Tail = 100,

    [Parameter()]
    [switch]$Follow
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$config = Get-Content -Raw -LiteralPath (Join-Path $repoRoot "config/nodes.json") | ConvertFrom-Json
$project = if ($env:IPS_COMPOSE_PROJECT) { $env:IPS_COMPOSE_PROJECT } else { $config.compose_project }
$baseCompose = Join-Path $repoRoot $config.base_compose_file
$generatedCompose = Join-Path $repoRoot $config.generated_compose_file

$args = @("compose", "--project-directory", $repoRoot, "-p", $project, "-f", $baseCompose, "-f", $generatedCompose, "logs", "--tail", $Tail.ToString())
if ($Follow) { $args += "-f" }
$args += $Node
& docker @args
if ($LASTEXITCODE -ne 0) { throw "Failed to read logs for '$Node'." }

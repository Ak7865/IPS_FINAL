[CmdletBinding()]
param(
    [Parameter()]
    [switch]$Force,

    [Parameter()]
    [switch]$IncludeSecrets
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$config = Get-Content -Raw -LiteralPath (Join-Path $repoRoot "config/nodes.json") | ConvertFrom-Json
$project = if ($env:IPS_COMPOSE_PROJECT) { $env:IPS_COMPOSE_PROJECT } else { $config.compose_project }
$baseCompose = Join-Path $repoRoot $config.base_compose_file
$generatedCompose = Join-Path $repoRoot $config.generated_compose_file

Write-Host "WARNING: This action stops and deletes ONLY Docker containers, networks, and named volumes belonging to Compose project '$project'." -ForegroundColor Yellow
Write-Host "All SQLite databases (/app/database/krap3.db, /var/lib/ips-node/suricata/alerts.db), Fabric ledger state, and Suricata runtime state in '$project' volumes will be erased." -ForegroundColor Yellow

if (-not $Force) {
    $reply = Read-Host "Type 'RESET $project' to proceed"
    if ($reply -ne "RESET $project") {
        Write-Host "Aborted. No containers or volumes were removed."
        exit 1
    }
}

$compose = @("compose", "--project-directory", $repoRoot, "-p", $project, "-f", $baseCompose)
if (Test-Path -LiteralPath $generatedCompose) {
    $compose += @("-f", $generatedCompose)
}

& docker @compose down -v --remove-orphans
if ($LASTEXITCODE -ne 0) { throw "Failed to reset '$project' containers and volumes." }

if ($IncludeSecrets) {
    foreach ($dir in @("secrets/ips-auth-internal", "secrets/auth-bootstrap")) {
        $targetDir = Join-Path $repoRoot $dir
        if (Test-Path -LiteralPath $targetDir) {
            Get-ChildItem -LiteralPath $targetDir -Filter "*.token" -File | Remove-Item -Force
        }
    }
    Write-Host "Cleared token files under secrets/ips-auth-internal/ and secrets/auth-bootstrap/."
} else {
    Write-Host "Preserved secrets/auth-bootstrap/ and secrets/ips-auth-internal/ token files."
}

Write-Host "Clean reset of '$project' complete. Run .\scripts\start-all.ps1 when ready to initialize a fresh environment."

[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$config = Get-Content -Raw -LiteralPath (Join-Path $repoRoot "config/nodes.json") | ConvertFrom-Json
$internalDir = Join-Path $repoRoot "secrets/ips-auth-internal"
$bootstrapDir = Join-Path $repoRoot "secrets/auth-bootstrap"
New-Item -ItemType Directory -Path $internalDir -Force | Out-Null
New-Item -ItemType Directory -Path $bootstrapDir -Force | Out-Null

function New-SecretValue {
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $bytes = New-Object byte[] 48
        $rng.GetBytes($bytes)
        return [Convert]::ToBase64String($bytes).TrimEnd("=").Replace("+", "-").Replace("/", "_")
    } finally {
        $rng.Dispose()
    }
}

$nodes = @()
foreach ($nodeId in @($config.configured_nodes)) {
    if ($nodeId -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$') {
        throw "Invalid configured node identity '$nodeId'."
    }
    $internalPath = Join-Path $internalDir "$nodeId.token"
    $bootstrapPath = Join-Path $bootstrapDir "$nodeId.token"
    foreach ($path in @($internalPath, $bootstrapPath)) {
        if (Test-Path -LiteralPath $path) {
            if ((Get-Item -LiteralPath $path).Length -lt 32) { throw "Existing secret file is too short: $path" }
            continue
        }
        [System.IO.File]::WriteAllText($path, (New-SecretValue), [System.Text.Encoding]::ASCII)
    }
    $nodes += [string]$nodeId
}

Write-Host "Auth secrets are ready for configured nodes: $($nodes -join ', ')."
Write-Host "Bootstrap token files are private operator inputs under secrets/auth-bootstrap/."
Write-Host "Existing tokens were preserved; this script does not rotate or display them."

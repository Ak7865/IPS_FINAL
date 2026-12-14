param(
    [string]$Node = "node-a"
)

$tokenPath = Join-Path $PSScriptRoot "secrets\auth-bootstrap\$Node.token"
if (-not (Test-Path $tokenPath)) {
    Write-Error "Bootstrap token file not found: $tokenPath"
    exit 1
}

(Get-Content -Raw $tokenPath).Trim() | Set-Clipboard -ErrorAction Stop
Write-Host "Copied $Node bootstrap token to clipboard from $tokenPath"

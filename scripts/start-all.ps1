[CmdletBinding()]
param(
    [Parameter()]
    [ValidateRange(30, 600)]
    [int]$TimeoutSeconds = 240
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

& (Join-Path $PSScriptRoot "start-ips.ps1") -TimeoutSeconds $TimeoutSeconds
if ($LASTEXITCODE -ne 0) { throw "Failed to start IPS stack." }

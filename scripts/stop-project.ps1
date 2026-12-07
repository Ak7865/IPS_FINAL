[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

& (Join-Path $PSScriptRoot "stop-ips.ps1")
if ($LASTEXITCODE -ne 0) { throw "Failed to stop project containers." }

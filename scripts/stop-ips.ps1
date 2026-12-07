[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$nodeManager = Join-Path $PSScriptRoot "ips-nodes.ps1"
& $nodeManager stop
if ($LASTEXITCODE -ne 0) { throw "IPS stop failed." }
Write-Host "IPS containers stopped. Named volumes and node data were retained."

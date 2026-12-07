[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$Node
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

& (Join-Path $PSScriptRoot "ips-nodes.ps1") stop -Node $Node
if ($LASTEXITCODE -ne 0) { throw "Failed to stop node '$Node'." }

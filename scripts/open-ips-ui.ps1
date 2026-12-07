[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$config = Get-Content -Raw -LiteralPath (Join-Path $repoRoot "config/nodes.json") | ConvertFrom-Json
$selectionPath = Join-Path $env:LOCALAPPDATA "IPS-Project\selected-node.txt"
$nodeId = if (Test-Path -LiteralPath $selectionPath) {
    (Get-Content -Raw -LiteralPath $selectionPath).Trim()
} else {
    [string]$config.default_nodes[0].node_id
}
$node = @($config.default_nodes) + @($config.additional_nodes | Where-Object { $config.configured_nodes -contains $_.node_id }) |
    Where-Object { $_.node_id -eq $nodeId } | Select-Object -First 1
if (-not $node) { throw "Selected node '$nodeId' is not configured. Run Select IPS Node first." }

$url = "http://127.0.0.1:{0}/" -f $node.ui_host_port
try {
    $response = Invoke-WebRequest -Uri $url -Method Get -TimeoutSec 4 -UseBasicParsing
} catch {
    throw "${nodeId} UI is unavailable at ${url}. Start the project and check status first."
}
if ($response.StatusCode -ne 200 -or $response.Content -notmatch 'KRAP3 Node Portal') {
    throw "The selected node UI did not return the expected KRAP3 page. Received status $($response.StatusCode)."
}
Start-Process $url
Write-Host "Opened $url"

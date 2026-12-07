[CmdletBinding()]
param(
    [Parameter()]
    [switch]$SkipStartMenu
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$config = Get-Content -Raw -LiteralPath (Join-Path $repoRoot "config/nodes.json") | ConvertFrom-Json
$workspaceShortcuts = Join-Path $repoRoot "shortcuts"
$workspaceNodeShortcuts = Join-Path $workspaceShortcuts "nodes"
New-Item -ItemType Directory -Force -Path $workspaceShortcuts, $workspaceNodeShortcuts | Out-Null

$destinations = @($workspaceShortcuts)
$nodeDestinations = @($workspaceNodeShortcuts)

if (-not $SkipStartMenu) {
    $programs = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\IPS Project"
    $programsNodes = Join-Path $programs "Nodes"
    New-Item -ItemType Directory -Force -Path $programs, $programsNodes | Out-Null
    $destinations += $programs
    $nodeDestinations += $programsNodes
}

$shell = New-Object -ComObject WScript.Shell
$powershell = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"

$globalShortcuts = @(
    @{ Name = "IPS Start All Nodes"; Script = "start-all.ps1"; KeepOpen = $true },
    @{ Name = "IPS Stop Project"; Script = "stop-project.ps1"; KeepOpen = $true },
    @{ Name = "IPS Restart All Nodes"; Script = "restart-node.ps1"; KeepOpen = $true },
    @{ Name = "IPS Status & Fabric"; Script = "status.ps1"; KeepOpen = $true },
    @{ Name = "IPS Verify Fabric"; Script = "start-fabric.ps1"; KeepOpen = $true },
    @{ Name = "IPS Select Node"; Script = "select-ips-node.ps1"; KeepOpen = $true },
    @{ Name = "IPS Start ML"; Script = "start-ml.ps1"; KeepOpen = $true },
    @{ Name = "IPS Clean Database & Ledger"; Script = "reset-project-state.ps1"; KeepOpen = $true },
    @{ Name = "IPS Open Dashboard"; Script = "open-dashboard.ps1"; KeepOpen = $false },
    @{ Name = "IPS Attack Simulator (GUI)"; Script = "run-attack.ps1"; ExtraArgs = "-Gui"; KeepOpen = $false }
)

function New-ShortcutFile {
    param(
        [string]$Directory,
        [string]$Name,
        [string]$ScriptName,
        [string]$ExtraArgs = "",
        [bool]$KeepOpen = $false
    )
    $targetScript = Join-Path $PSScriptRoot $ScriptName
    $shortcutPath = Join-Path $Directory ($Name + ".lnk")
    $shortcut = $shell.CreateShortcut($shortcutPath)
    $shortcut.TargetPath = $powershell
    $keepOpenFlag = if ($KeepOpen) { " -NoExit" } else { "" }
    $argTail = if ($ExtraArgs) { " " + $ExtraArgs } else { "" }
    $shortcut.Arguments = "-NoProfile$keepOpenFlag -ExecutionPolicy Bypass -File `"$targetScript`"$argTail"
    $shortcut.WorkingDirectory = $repoRoot
    $shortcut.Description = "Manage the IPS-Final project at $repoRoot"
    $shortcut.Save()
    Write-Host ("Created {0}" -f $shortcutPath)
}

foreach ($dir in $destinations) {
    foreach ($entry in $globalShortcuts) {
        $extra = if ($entry.ContainsKey("ExtraArgs")) { [string]$entry.ExtraArgs } else { "" }
        New-ShortcutFile -Directory $dir -Name $entry.Name -ScriptName $entry.Script -ExtraArgs $extra -KeepOpen ([bool]$entry.KeepOpen)
    }
}

$configuredNodes = @($config.default_nodes) + @($config.additional_nodes | Where-Object { $config.configured_nodes -contains $_.node_id })
foreach ($nodeDir in $nodeDestinations) {
    foreach ($node in $configuredNodes) {
        $id = [string]$node.node_id
        New-ShortcutFile -Directory $nodeDir -Name ("IPS Start {0}" -f $id) -ScriptName "start-node.ps1" -ExtraArgs ("-Node {0}" -f $id) -KeepOpen $true
        New-ShortcutFile -Directory $nodeDir -Name ("IPS Stop {0}" -f $id) -ScriptName "stop-node.ps1" -ExtraArgs ("-Node {0}" -f $id) -KeepOpen $true
        New-ShortcutFile -Directory $nodeDir -Name ("IPS Restart {0}" -f $id) -ScriptName "restart-node.ps1" -ExtraArgs ("-Node {0}" -f $id) -KeepOpen $true
        New-ShortcutFile -Directory $nodeDir -Name ("IPS Open Dashboard {0}" -f $id) -ScriptName "open-dashboard.ps1" -ExtraArgs ("-Node {0}" -f $id) -KeepOpen $false
        New-ShortcutFile -Directory $nodeDir -Name ("IPS Logs {0}" -f $id) -ScriptName "logs.ps1" -ExtraArgs ("-Node {0} -Follow" -f $id) -KeepOpen $true
    }
}

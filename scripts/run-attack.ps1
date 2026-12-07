[CmdletBinding()]
param(
    [Parameter()]
    [string]$VictimNode = "node-a",

    [Parameter()]
    [ValidateSet("normal", "sqli", "bruteforce", "dos", "ml_anomaly")]
    [string]$Mode = "normal",

    [Parameter()]
    [ValidateRange(1, 120)]
    [int]$Duration = 10,

    [Parameter()]
    [ValidateRange(0.05, 15.0)]
    [double]$Rate = 1.0,

    [Parameter()]
    [switch]$Gui
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$config = Get-Content -Raw -LiteralPath (Join-Path $repoRoot "config/nodes.json") | ConvertFrom-Json
$target = @($config.default_nodes) + @($config.additional_nodes | Where-Object { $config.configured_nodes -contains $_.node_id }) |
    Where-Object { $_.node_id -eq $VictimNode } | Select-Object -First 1
if (-not $target) { throw "Victim node '$VictimNode' is not configured in config/nodes.json." }

$exe = Join-Path $repoRoot "attack_simulator\docker-lab-build\artifact\IPS_Attack_Simulator.exe"
if (-not (Test-Path -LiteralPath $exe)) { throw "Lab simulator executable not found at $exe." }

if ($Gui) {
    Start-Process -FilePath $exe
    Write-Host "Launched simulator GUI ($exe)."
    exit 0
}

$port = [int]$target.victim_host_port
Write-Host ("Running bounded {0} traffic against {1} at 127.0.0.1:{2} for {3}s ({4} req/s)..." -f $Mode, $VictimNode, $port, $Duration, $Rate)
$proc = Start-Process -FilePath $exe -ArgumentList @(
    "--headless",
    "--target-ip", "127.0.0.1",
    "--target-port", $port.ToString(),
    "--mode", $Mode,
    "--duration", $Duration.ToString(),
    "--rate", $Rate.ToString()
) -PassThru -Wait
if ($proc.ExitCode -ne 0) { throw "Simulator exited with code $($proc.ExitCode)." }
Write-Host "Bounded simulation finished cleanly (exit code 0)."

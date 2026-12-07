[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$pythonCandidates = @(
    (Join-Path $repoRoot ".venv\Scripts\python.exe"),
    "D:\IPS-Lab\Shared\IPS-Project\.venv\Scripts\python.exe",
    "python"
)
$python = $null
foreach ($cand in $pythonCandidates) {
    if ($cand -eq "python" -or (Test-Path -LiteralPath $cand)) {
        $python = $cand
        break
    }
}
$buildRoot = $PSScriptRoot
$artifactDir = Join-Path $buildRoot "artifact"
$workDir = Join-Path $buildRoot "work"
$spec = Join-Path $buildRoot "simulator.spec"
$output = Join-Path $artifactDir "IPS_Attack_Simulator.exe"

if (-not $python) { throw "Python executable not found." }
if (-not (Test-Path -LiteralPath $spec)) { throw "Lab build spec not found at $spec." }
New-Item -ItemType Directory -Force -Path $artifactDir, $workDir | Out-Null

Push-Location $buildRoot
try {
    & $python -m PyInstaller --clean --noconfirm --distpath $artifactDir --workpath $workDir $spec
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed with exit code $LASTEXITCODE." }
} finally {
    Pop-Location
}

if (-not (Test-Path -LiteralPath $output)) { throw "Expected lab executable was not produced: $output" }
$hash = Get-FileHash -LiteralPath $output -Algorithm SHA256
Write-Host ("Built lab-only executable: {0}" -f $output)
Write-Host ("SHA256: {0}" -f $hash.Hash)

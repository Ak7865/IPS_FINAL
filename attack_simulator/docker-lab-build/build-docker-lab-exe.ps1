[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$pythonCandidates = @(
    (Join-Path $repoRoot ".venv\Scripts\python.exe"),
    "D:\IPS-Lab\Shared\IPS-Project\.venv\Scripts\python.exe",
    "C:\Python313\python.exe",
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
$oldDistDir = Join-Path $repoRoot "attack_simulator\dist"
$backupDir = Join-Path $repoRoot "backup"
$backupZip = Join-Path $backupDir "original_attacker_exe_backup.zip"
$spec = Join-Path $buildRoot "simulator.spec"
$output = Join-Path $artifactDir "IPS_Attack_Simulator.exe"

if (-not $python) { throw "Python executable not found." }
if (-not (Test-Path -LiteralPath $spec)) { throw "Lab build spec not found at $spec." }
New-Item -ItemType Directory -Force -Path $artifactDir, $workDir | Out-Null

# Back up any legacy EXEs once before deleting all previous EXEs so only the fresh build remains.
$legacyExes = @()
if (Test-Path -LiteralPath $oldDistDir) {
    $legacyExes = @(Get-ChildItem -LiteralPath $oldDistDir -Filter "*.exe" -File)
}
if ($legacyExes.Count -gt 0 -and -not (Test-Path -LiteralPath $backupZip)) {
    New-Item -ItemType Directory -Force -Path $backupDir | Out-Null
    Compress-Archive -LiteralPath ($legacyExes | ForEach-Object { $_.FullName }) -DestinationPath $backupZip -Force
    Write-Host ("Backed up legacy EXEs to {0}" -f $backupZip)
}
foreach ($old in $legacyExes) {
    Remove-Item -LiteralPath $old.FullName -Force
    Write-Host ("Deleted old EXE: {0}" -f $old.FullName)
}
Get-ChildItem -LiteralPath $artifactDir -Filter "*.exe" -File -ErrorAction SilentlyContinue | ForEach-Object {
    Remove-Item -LiteralPath $_.FullName -Force
    Write-Host ("Deleted previous artifact EXE: {0}" -f $_.FullName)
}
Get-ChildItem -LiteralPath $workDir -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue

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

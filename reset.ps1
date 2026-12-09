& (Join-Path $PSScriptRoot "scripts\reset-project-state.ps1") -Force
Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $PSScriptRoot ".env")

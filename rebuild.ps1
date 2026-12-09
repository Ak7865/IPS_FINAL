$ErrorActionPreference = "Stop"
$config = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot "config\nodes.json") | ConvertFrom-Json
$project = if ($env:IPS_COMPOSE_PROJECT) { $env:IPS_COMPOSE_PROJECT } else { [string]$config.compose_project }
$baseCompose = Join-Path $PSScriptRoot $config.base_compose_file
$generatedCompose = Join-Path $PSScriptRoot $config.generated_compose_file
$composeArgs = @("compose", "--project-directory", $PSScriptRoot, "-p", $project, "-f", $baseCompose)
if (Test-Path -LiteralPath $generatedCompose) { $composeArgs += @("-f", $generatedCompose) }
$composeArgs += @("build", "node-a")
& docker @composeArgs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

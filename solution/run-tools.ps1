$ErrorActionPreference = 'Stop'
$BundleRoot = Split-Path -Parent $PSScriptRoot
$SandboxRoot = Join-Path $BundleRoot 'sandbox\sentinel-sandbox'
$env:UV_PROJECT_ENVIRONMENT = Join-Path $BundleRoot '.venv'
$env:SENTINEL_STATE_DIR = Join-Path $BundleRoot '.sentinel'
Set-Location $SandboxRoot
uv run --python 3.12.16 sentinel tools --host 0.0.0.0
if ($LASTEXITCODE -ne 0) { throw 'Sentinel tool server stopped with an error.' }

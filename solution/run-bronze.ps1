$ErrorActionPreference = 'Stop'
$BundleRoot = Split-Path -Parent $PSScriptRoot
$SandboxRoot = Join-Path $BundleRoot 'sandbox\sentinel-sandbox'
$env:UV_PROJECT_ENVIRONMENT = Join-Path $BundleRoot '.venv'
$env:SENTINEL_STATE_DIR = Join-Path $BundleRoot '.sentinel'
Set-Location $SandboxRoot
uv run --python 3.12.16 sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze --logdir (Join-Path $BundleRoot 'benchmark-runs')
if ($LASTEXITCODE -ne 0) { throw 'Bronze benchmark returned a non-zero exit code.' }

$ErrorActionPreference = 'Stop'
$SolutionRoot = $PSScriptRoot
$BundleRoot = Split-Path -Parent $SolutionRoot
$SandboxRoot = Join-Path $BundleRoot 'sandbox\sentinel-sandbox'
$env:UV_PROJECT_ENVIRONMENT = Join-Path $BundleRoot '.venv'
$env:SENTINEL_STATE_DIR = Join-Path $BundleRoot '.sentinel'
$env:PYTHONPATH = "$SolutionRoot;$env:PYTHONPATH"
Set-Location $SandboxRoot
uv run --python 3.12.16 pytest -q (Join-Path $SolutionRoot 'tests')
if ($LASTEXITCODE -ne 0) { throw 'Sentinel solution unit tests failed.' }

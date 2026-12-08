$ErrorActionPreference = 'Stop'
$SolutionRoot = $PSScriptRoot
$BundleRoot = Split-Path -Parent $SolutionRoot
$SandboxRoot = Join-Path $BundleRoot 'sandbox\sentinel-sandbox'
$env:UV_PROJECT_ENVIRONMENT = Join-Path $BundleRoot '.venv'
$env:SENTINEL_STATE_DIR = Join-Path $BundleRoot '.sentinel'
$AuditLog = Join-Path $BundleRoot 'runs\sentinel-audit.jsonl'
if (-not (Test-Path $AuditLog)) { throw "Audit log not found: $AuditLog" }
$env:PYTHONPATH = "$SolutionRoot;$env:PYTHONPATH"
Set-Location $SandboxRoot
uv run --python 3.12.16 python -m sentinel_solution.audit verify $AuditLog
if ($LASTEXITCODE -ne 0) { throw 'Audit verification failed.' }

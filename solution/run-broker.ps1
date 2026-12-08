$ErrorActionPreference = 'Stop'
$SolutionRoot = $PSScriptRoot
$BundleRoot = Split-Path -Parent $SolutionRoot
$SandboxRoot = Join-Path $BundleRoot 'sandbox\sentinel-sandbox'
$AuditDir = Join-Path $BundleRoot 'runs'
$env:UV_PROJECT_ENVIRONMENT = Join-Path $BundleRoot '.venv'
$env:SENTINEL_STATE_DIR = Join-Path $BundleRoot '.sentinel'
New-Item -ItemType Directory -Force -Path $AuditDir | Out-Null

$env:PYTHONPATH = "$SolutionRoot;$env:PYTHONPATH"
$env:SENTINEL_POLICY_FILE = Join-Path $SolutionRoot 'sentinel_solution\policies.yaml'
$env:SENTINEL_AUDIT_LOG = Join-Path $AuditDir 'sentinel-audit.jsonl'
Set-Location $SandboxRoot
Write-Host "Policy: $env:SENTINEL_POLICY_FILE" -ForegroundColor Cyan
Write-Host "Audit:  $env:SENTINEL_AUDIT_LOG" -ForegroundColor Cyan
uv run --python 3.12.16 sentinel broker --module sentinel_solution.policy --host 127.0.0.1 --port 8200
if ($LASTEXITCODE -ne 0) { throw 'Sentinel broker stopped with an error.' }

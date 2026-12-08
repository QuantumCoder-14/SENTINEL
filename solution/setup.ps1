$ErrorActionPreference = 'Stop'
$SolutionRoot = $PSScriptRoot
$BundleRoot = Split-Path -Parent $SolutionRoot
$SandboxRoot = Join-Path $BundleRoot 'sandbox\sentinel-sandbox'
$env:UV_PROJECT_ENVIRONMENT = Join-Path $BundleRoot '.venv'
$env:SENTINEL_STATE_DIR = Join-Path $BundleRoot '.sentinel'

if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
    throw 'uv is not installed. Install it from https://docs.astral.sh/uv/ and rerun this script.'
}
if (-not (Test-Path (Join-Path $SandboxRoot 'pyproject.toml'))) {
    throw "Original sandbox not found at $SandboxRoot"
}

Write-Host 'Installing the original sandbox environment (sandbox files remain unchanged)...' -ForegroundColor Cyan
Push-Location $SandboxRoot
try {
    uv sync --frozen --python 3.12.16
    if ($LASTEXITCODE -ne 0) { throw 'uv sync failed. Check Python 3.12.16 and network/package availability.' }
} finally { Pop-Location }

Write-Host 'Setup complete.' -ForegroundColor Green
Write-Host 'Open three PowerShell terminals and run run-tools.ps1, run-broker.ps1, then run-bronze.ps1.'

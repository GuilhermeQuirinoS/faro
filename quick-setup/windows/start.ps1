<#
.SYNOPSIS
    FARO -- Windows Start Script
    Starts the platform (Docker API + optional TUI)
    Compatible with: Windows PowerShell 5.1+ and PowerShell 7+

.DESCRIPTION
    Builds and starts the FARO API container via Docker Compose.
    Optionally launches the TUI cockpit in the current terminal.

.PARAMETER Build
    Force rebuild the Docker image before starting.

.PARAMETER Tui
    Launch the TUI cockpit after the API becomes healthy.

.EXAMPLE
    .\quick-setup\windows\start.ps1
    .\quick-setup\windows\start.ps1 -Tui
    .\quick-setup\windows\start.ps1 -Build -Tui
#>

param(
    [switch]$Build = $false,
    [switch]$Tui = $false
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location "$ScriptDir\..\.."   # repo root

# ---- helpers (compatible with PowerShell 5.1) ---------------------------------
function Write-Banner {
    Write-Host $args -ForegroundColor Cyan
}
function Write-OK {
    Write-Host "  [OK] " -NoNewline -ForegroundColor Green
    Write-Host $args
}
function Write-Warn {
    Write-Host "  [WARN] " -NoNewline -ForegroundColor Yellow
    Write-Host $args
}
function Write-Fail {
    Write-Host "  [FAIL] " -NoNewline -ForegroundColor Red
    Write-Host $args
}

# ---- Pre-flight checks -------------------------------------------------------
# Check Docker is running
try {
    docker info 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Docker not running" }
} catch {
    Write-Fail "Docker is not running."
    Write-Host "  Please start Docker Desktop first."
    Write-Host "  Look for 'Docker Desktop' in your Start Menu and launch it."
    Write-Host "  Wait for the whale icon in the system tray to stop animating."
    exit 1
}

if (-not (Test-Path ".env")) {
    Write-Fail ".env file not found."
    Write-Host "  Run .\quick-setup\windows\install.ps1 first or copy .env.example to .env"
    exit 1
}

if (-not (Test-Path "data\raw")) {
    New-Item -ItemType Directory -Path "data\raw" -Force | Out-Null
    Write-OK "Created data\raw\ -- place your CSV datasets here"
}

# ---- Start the API -----------------------------------------------------------
Write-Host ""
Write-Banner "=============================================="
Write-Banner "  FARO -- Starting Platform (Windows)"
Write-Banner "=============================================="
Write-Host ""

$composeArgs = @("compose", "up", "-d")
if ($Build) { $composeArgs += "--build" }

Write-Host "Building and starting the FARO API container..."
& docker @composeArgs

Write-Host ""
Write-OK "FARO API is starting at http://localhost:8000"
Write-Host ""
Write-Host "  Waiting for health check..."
$healthy = $false
for ($i = 1; $i -le 30; $i++) {
    try {
        $response = Invoke-WebRequest -Uri "http://localhost:8000/health" -UseBasicParsing -TimeoutSec 2 -ErrorAction SilentlyContinue
        if ($response.StatusCode -eq 200) {
            Write-OK "API is healthy!"
            $healthy = $true
            break
        }
    } catch { }
    Start-Sleep -Seconds 2
}
if (-not $healthy) {
    Write-Warn "Health check timed out -- the API may still be starting."
    Write-Host "  Check status: docker compose logs"
}

# ---- Optional TUI ------------------------------------------------------------
if ($Tui) {
    Write-Host ""
    Write-Host "  Launching TUI..." -ForegroundColor Cyan
    $env:FARO_API_URL = "http://localhost:8000"
    python -m faro.tui.app
} else {
    Write-Host ""
    Write-Host "  API is running in the background."
    Write-Host ""
    Write-Host "  To launch the TUI cockpit:"
    Write-Host '    $env:FARO_API_URL="http://localhost:8000"; python -m faro.tui.app'
    Write-Host ""
    Write-Host "  API endpoints:"
    Write-Host "    GET  /health              -- health check"
    Write-Host "    GET  /datasets/available  -- list datasets"
    Write-Host "    POST /pipeline/run        -- run the forensic pipeline"
    Write-Host "    POST /investigate         -- run the AI agent"
    Write-Host "    GET  /case/summary        -- case overview"
    Write-Host "    GET  /agent/summary       -- AI findings"
    Write-Host ""
    Write-Host "  To stop: .\quick-setup\windows\stop.ps1"
}

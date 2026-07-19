<#
.SYNOPSIS
    FARO — Windows Start Script
    Starts the platform (Docker API + optional TUI)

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

# ---- Pre-flight checks -------------------------------------------------------
# Check Docker is running
try {
    docker info 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Docker not running" }
} catch {
    Write-Host "$($PSStyle.Foreground.Red)✗ Docker is not running.$($PSStyle.Reset)"
    Write-Host "  Please start Docker Desktop first."
    Write-Host "  Look for 'Docker Desktop' in your Start Menu and launch it."
    Write-Host "  Wait for the whale icon in the system tray to stop animating."
    exit 1
}

if (-not (Test-Path ".env")) {
    Write-Host "$($PSStyle.Foreground.Red)✗ .env file not found.$($PSStyle.Reset)"
    Write-Host "  Run .\quick-setup\windows\install.ps1 first or copy .env.example to .env"
    exit 1
}

if (-not (Test-Path "data\raw")) {
    New-Item -ItemType Directory -Path "data\raw" -Force | Out-Null
    Write-Host "$($PSStyle.Foreground.Green)✓$($PSStyle.Reset) Created data\raw\ — place your CSV datasets here"
}

# ---- Start the API -----------------------------------------------------------
Write-Host ""
Write-Host "$($PSStyle.Foreground.Cyan)$($PSStyle.Bold)=============================================="
Write-Host "  FARO — Starting Platform (Windows)"
Write-Host "==============================================$($PSStyle.Reset)"
Write-Host ""

$composeArgs = @("compose", "up", "-d")
if ($Build) { $composeArgs += "--build" }

Write-Host "Building and starting the FARO API container..."
& docker @composeArgs

Write-Host ""
Write-Host "  $($PSStyle.Foreground.Green)✓$($PSStyle.Reset) FARO API is starting at $($PSStyle.Bold)http://localhost:8000$($PSStyle.Reset)"
Write-Host ""
Write-Host "  Waiting for health check..."
$healthy = $false
for ($i = 1; $i -le 30; $i++) {
    try {
        $response = Invoke-WebRequest -Uri "http://localhost:8000/health" -UseBasicParsing -TimeoutSec 2 -ErrorAction SilentlyContinue
        if ($response.StatusCode -eq 200) {
            Write-Host "  $($PSStyle.Foreground.Green)✓$($PSStyle.Reset) API is healthy!"
            $healthy = $true
            break
        }
    } catch { }
    Start-Sleep -Seconds 2
}
if (-not $healthy) {
    Write-Host "  $($PSStyle.Foreground.Yellow)⚠$($PSStyle.Reset) Health check timed out — the API may still be starting."
    Write-Host "  Check status: docker compose logs"
}

# ---- Optional TUI ------------------------------------------------------------
if ($Tui) {
    Write-Host ""
    Write-Host "  $($PSStyle.Foreground.Cyan)Launching TUI...$($PSStyle.Reset)"
    $env:FARO_API_URL = "http://localhost:8000"
    python -m faro.tui.app
} else {
    Write-Host ""
    Write-Host "  $($PSStyle.Bold)API is running in the background.$($PSStyle.Reset)"
    Write-Host ""
    Write-Host "  To launch the TUI cockpit:"
    Write-Host "    `$env:FARO_API_URL='http://localhost:8000'; python -m faro.tui.app"
    Write-Host ""
    Write-Host "  API endpoints:"
    Write-Host "    GET  /health              — health check"
    Write-Host "    GET  /datasets/available  — list datasets"
    Write-Host "    POST /pipeline/run        — run the forensic pipeline"
    Write-Host "    POST /investigate         — run the AI agent"
    Write-Host "    GET  /case/summary        — case overview"
    Write-Host "    GET  /agent/summary       — AI findings"
    Write-Host ""
    Write-Host "  $($PSStyle.Bold)To stop:$($PSStyle.Reset) .\quick-setup\windows\stop.ps1"
}

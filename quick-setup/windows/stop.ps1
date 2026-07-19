<#
.SYNOPSIS
    FARO -- Windows Stop Script
    Gracefully stops the platform and removes containers.
    Compatible with: Windows PowerShell 5.1+ and PowerShell 7+

.EXAMPLE
    .\quick-setup\windows\stop.ps1
#>

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location "$ScriptDir\..\.."   # repo root

Write-Host ""
Write-Host "Stopping FARO..."

docker compose down 2>$null
if ($LASTEXITCODE -ne 0) {
    docker-compose down 2>$null
}

Write-Host ""
Write-Host "  FARO platform stopped." -ForegroundColor Red
Write-Host ""
Write-Host "  To start again: .\quick-setup\windows\start.ps1"
Write-Host ""
Write-Host "  Containers were removed but your data is safe:"
Write-Host "    data\      -- your datasets"
Write-Host "    evidence\  -- forensic artifacts (persisted across restarts)"
Write-Host "    reports\   -- generated reports"
Write-Host ""

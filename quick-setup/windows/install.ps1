<#
.SYNOPSIS
    FARO -- Windows Quick-Setup Installer
    Compatible with: Windows PowerShell 5.1+ and PowerShell 7+

.DESCRIPTION
    One-command setup for FARO on Windows. Installs/validates Docker Desktop,
    Python 3.11+, clones the repo, creates .env interactively, and installs
    the Python package.

.NOTES
    Run from an ELEVATED PowerShell (Run as Administrator) for winget installs.
    If not elevated, winget-based installs will fail but Docker/Python checks
    still work.
#>

$ErrorActionPreference = "Stop"

# ---- helpers (compatible with PowerShell 5.1, no $PSStyle, no Unicode) -------
function Write-Banner {
    Write-Host ""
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

Write-Banner "=============================================="
Write-Banner "  FARO -- Windows Quick-Setup"
Write-Banner "  Forensic Analysis & Reproducible Observatory"
Write-Banner "=============================================="

# ---- 1. Determine project directory -----------------------------------------
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot  = Resolve-Path "$ScriptDir\..\.." -ErrorAction SilentlyContinue

if ($RepoRoot -and (Test-Path "$RepoRoot\pyproject.toml") -and (Test-Path "$RepoRoot\Dockerfile")) {
    $ProjectDir = $RepoRoot
    Write-OK "Running from existing FARO checkout: $ProjectDir"
} else {
    $ProjectDir = "$env:USERPROFILE\faro"
    if ($env:FARO_REPO_URL) {
        $RepoUrl = $env:FARO_REPO_URL
    } else {
        $RepoUrl = "https://github.com/GuilhermeQuirinoS/faro.git"
    }
    Write-Banner "Cloning FARO repository..."
    if (Test-Path $ProjectDir) {
        Write-Warn "$ProjectDir already exists -- pulling latest"
        Push-Location $ProjectDir
        try { git pull --ff-only } catch { Write-Warn "git pull failed (non-fatal)" }
        Pop-Location
    } else {
        git clone $RepoUrl $ProjectDir
        Write-OK "Cloned to $ProjectDir"
    }
}
Set-Location $ProjectDir

# ---- 2. Validate Docker Desktop ----------------------------------------------
Write-Banner "Checking Docker..."
try {
    $dockerVersion = docker --version 2>$null
    docker info 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) {
        $ver = ($dockerVersion -split ' ')[2] -replace ',',''
        Write-OK "Docker $ver is running"
    } else {
        throw "Docker not running"
    }
} catch {
    Write-Warn "Docker Desktop not found or not running."
    Write-Host ""
    Write-Host "  FARO runs inside Docker containers. You need Docker Desktop for Windows."
    Write-Host ""
    Write-Host "  Option 1 -- winget (recommended, from an elevated terminal):"
    Write-Host "    winget install Docker.DockerDesktop"
    Write-Host ""
    Write-Host "  Option 2 -- Manual download:"
    Write-Host "    https://www.docker.com/products/docker-desktop"
    Write-Host ""
    Write-Host "  After installing:"
    Write-Host "    1. Launch Docker Desktop from the Start Menu"
    Write-Host "    2. Wait for the whale icon to stop animating"
    Write-Host "    3. Re-run this script"
    Write-Host ""
    try {
        Write-Host "  Attempting winget install..."
        winget install Docker.DockerDesktop --accept-source-agreements --accept-package-agreements
    } catch {
        Write-Warn "Could not auto-install Docker Desktop. Please install manually."
    }
    Write-Host ""
    $waiting = Read-Host "  Press Enter after Docker Desktop is installed and running (or Ctrl+C to abort)"
    try {
        docker info 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "still not running" }
        Write-OK "Docker Desktop is running"
    } catch {
        Write-Fail "Docker is still not running. Please start Docker Desktop and re-run this script."
        exit 1
    }
}

# docker compose (v2 plugin -- included with Docker Desktop)
try {
    docker compose version 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) {
        Write-OK "docker compose available"
    } else {
        Write-Fail "docker compose not found -- Docker Desktop includes it by default."
        exit 1
    }
} catch {
    Write-Fail "docker compose not found."
    exit 1
}

# ---- 3. Validate Python 3.11+ ------------------------------------------------
Write-Banner "Checking Python..."
$PythonPath = $null
foreach ($candidate in @("python3", "python")) {
    try {
        $verOutput = & $candidate --version 2>&1
        if ($LASTEXITCODE -eq 0) {
            $verStr = ($verOutput -split ' ')[1]
            $parts = $verStr -split '\.'
            $major = [int]$parts[0]
            $minor = [int]$parts[1]
            if ($major -ge 3 -and $minor -ge 11) {
                $PythonPath = $candidate
                Write-OK "Python $verStr ($candidate)"
                break
            }
        }
    } catch { }
}
if (-not $PythonPath) {
    Write-Warn "Python 3.11+ required but not found."
    Write-Host ""
    Write-Host "  Option 1 -- winget (from an elevated terminal):"
    Write-Host "    winget install Python.Python.3.12"
    Write-Host ""
    Write-Host "  Option 2 -- Manual download:"
    Write-Host "    https://www.python.org/downloads/"
    Write-Host ""
    try {
        Write-Host "  Attempting winget install..."
        winget install Python.Python.3.12 --accept-source-agreements --accept-package-agreements
        # Refresh PATH for the new Python install
        $machinePath = [System.Environment]::GetEnvironmentVariable("Path", "Machine")
        $userPath = [System.Environment]::GetEnvironmentVariable("Path", "User")
        $env:Path = "$machinePath;$userPath"
        $PythonPath = "python"
    } catch {
        Write-Warn "Could not auto-install Python. Please install manually from https://www.python.org/downloads/"
        Write-Host "  Make sure to check 'Add Python to PATH' during installation."
        exit 1
    }
}

# ---- 4. Create .env with API keys --------------------------------------------
Write-Banner "Configuring API keys (.env)..."
$EnvFile = Join-Path $ProjectDir ".env"
if (Test-Path $EnvFile) {
    Write-Warn ".env already exists -- using existing configuration"
} else {
    Write-Host ""
    Write-Host "  The FARO agent uses two LLMs (Solver + Critic) and optional"
    Write-Host "  threat-intelligence enrichment APIs. Every key is optional --"
    Write-Host "  the platform degrades gracefully without them."
    Write-Host ""
    Write-Host "  Press Enter to skip any key."
    Write-Host ""

    $anthropicKey = Read-Host "  ANTHROPIC_API_KEY (Claude -- Solver)       "
    $deepseekKey  = Read-Host "  DEEPSEEK_API_KEY (DeepSeek -- Critic)       "
    Write-Host ""
    Write-Host "  --- IP enrichment / threat intel (all optional) ---"
    $ipinfo     = Read-Host "  IPINFO_TOKEN (ipinfo.io -- Geo/ASN)          "
    $abuseipdb  = Read-Host "  ABUSEIPDB_KEY (abuseipdb.com -- abuse score)  "
    $greynoise  = Read-Host "  GREYNOISE_KEY (greynoise.io -- scanner intel) "
    $virustotal = Read-Host "  VT_API_KEY (virustotal.com -- multi-source)   "
    $alienvault = Read-Host "  ALIENVAULT_KEY (otx.alienvault.com -- OTX)     "
    $shodan     = Read-Host "  SHODAN_KEY (shodan.io -- exposed ports)        "

    $dateStr = Get-Date -Format "yyyy-MM-dd"
    $envContent = @"
# FARO environment -- generated by quick-setup/windows/install.ps1 ($dateStr)
ANTHROPIC_API_KEY=$anthropicKey
DEEPSEEK_API_KEY=$deepseekKey
IPINFO_TOKEN=$ipinfo
ABUSEIPDB_KEY=$abuseipdb
GREYNOISE_KEY=$greynoise
VT_API_KEY=$virustotal
ALIENVAULT_KEY=$alienvault
SHODAN_KEY=$shodan
FARO_API_URL=http://localhost:8000
"@
    Set-Content -Path $EnvFile -Value $envContent -Encoding UTF8
    Write-OK ".env created with your API keys"
}

# ---- 5. Create runtime directories -------------------------------------------
Write-Banner "Creating runtime directories..."
$dirs = @(
    "data\raw",
    "evidence\aggregates",
    "evidence\evidence_packs",
    "evidence\enrichment",
    "evidence\agent_runs",
    "reports"
)
foreach ($d in $dirs) {
    if (-not (Test-Path $d)) {
        New-Item -ItemType Directory -Path $d -Force | Out-Null
    }
}
Write-OK "Runtime directories ready"

# ---- 6. Install Python package -----------------------------------------------
Write-Banner "Installing FARO Python package..."
try {
    if (Test-Path "requirements.txt") {
        & $PythonPath -m pip install --quiet -r requirements.txt 2>&1 | Select-Object -Last 1
    }
} catch { Write-Warn "pip install -r requirements.txt had warnings (non-fatal)" }
try {
    & $PythonPath -m pip install --quiet -e . 2>&1 | Select-Object -Last 1
} catch { Write-Warn "pip install -e . had warnings (non-fatal)" }
Write-OK "Python package installed"

# ---- 7. Done -----------------------------------------------------------------
Write-Host ""
Write-Banner "=============================================="
Write-Banner "  FARO is ready! (Windows)"
Write-Banner "=============================================="
Write-Host ""
Write-Host "  Project directory: $ProjectDir"
Write-Host ""
Write-Host "  Quick-start commands:"
Write-Host "    Start:    .\quick-setup\windows\start.ps1"
Write-Host "    Stop:     .\quick-setup\windows\stop.ps1"
Write-Host ""
Write-Host "  After starting, the API will be at http://localhost:8000"
Write-Host "  Swagger docs: http://localhost:8000/docs"
Write-Host ""
Write-Host "  Place your CSV datasets in:"
Write-Host "    $ProjectDir\data\raw\"
Write-Host ""

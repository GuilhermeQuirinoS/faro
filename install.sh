#!/usr/bin/env bash
# FARO — one-command installer
#
# Usage:
#   curl -sSL https://raw.githubusercontent.com/GuilhermeQuirinoS/faro/main/install.sh | bash
#
# Or locally:
#   chmod +x install.sh && ./install.sh
#
# What it does:
#   1. Clones the repo (or uses current dir if already inside it)
#   2. Validates Docker + docker compose (installs Docker on Linux if missing)
#   3. Validates Python 3.11+
#   4. Creates .env interactively (asks for API keys)
#   5. Creates data/raw and evidence directories
#   6. Prints the "what next" instructions
# ---------------------------------------------------------------------------
set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

banner() { echo -e "${CYAN}${BOLD}${1}${NC}"; }
ok()     { echo -e "  ${GREEN}✓${NC} $1"; }
warn()   { echo -e "  ${YELLOW}⚠${NC} $1"; }
fail()   { echo -e "  ${RED}✗${NC} $1"; }

echo ""
banner "=============================================="
banner "  FARO — Forensic Analysis & Reproducible     "
banner "  Observatory — One-Command Installer         "
banner "=============================================="
echo ""

# ── 0. Determine project directory ──────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -f "$SCRIPT_DIR/pyproject.toml" ]] && [[ -f "$SCRIPT_DIR/Dockerfile" ]]; then
    PROJECT_DIR="$SCRIPT_DIR"
    ok "Running from existing FARO checkout: $PROJECT_DIR"
else
    PROJECT_DIR="$HOME/faro"
    REPO_URL="${FARO_REPO_URL:-https://github.com/GuilhermeQuirinoS/faro.git}"
    banner "Cloning FARO repository..."
    if [[ -d "$PROJECT_DIR" ]]; then
        warn "$PROJECT_DIR already exists — pulling latest"
        git -C "$PROJECT_DIR" pull --ff-only || true
    else
        git clone "$REPO_URL" "$PROJECT_DIR"
        ok "Cloned to $PROJECT_DIR"
    fi
fi
cd "$PROJECT_DIR"

# ── 1. Validate / install Docker ────────────────────────────────────────────
banner "Checking Docker..."
if command -v docker &>/dev/null && docker info &>/dev/null 2>&1; then
    ok "Docker $(docker --version | awk '{print $3}' | tr -d ',') is running"
else
    warn "Docker not found or not running"
    if [[ "$(uname -s)" == "Linux" ]]; then
        banner "Installing Docker (requires sudo)..."
        curl -fsSL https://get.docker.com | sudo sh
        sudo systemctl enable docker
        sudo systemctl start docker
        sudo usermod -aG docker "$USER"
        ok "Docker installed — you may need to log out and back in"
    elif [[ "$(uname -s)" == "Darwin" ]]; then
        fail "Please install Docker Desktop: https://www.docker.com/products/docker-desktop"
        exit 1
    else
        fail "Please install Docker Desktop: https://www.docker.com/products/docker-desktop"
        exit 1
    fi
fi

# docker compose (v2 plugin or standalone)
if docker compose version &>/dev/null 2>&1; then
    ok "docker compose (plugin) available"
elif command -v docker-compose &>/dev/null; then
    ok "docker-compose (standalone) available"
else
    fail "docker compose not found — please install Docker Desktop or the compose plugin"
    exit 1
fi

# ── 2. Validate Python 3.11+ ────────────────────────────────────────────────
banner "Checking Python..."
PYTHON=""
for candidate in python3.11 python3.12 python3.13 python3 python; do
    if command -v "$candidate" &>/dev/null; then
        ver=$("$candidate" --version 2>&1 | awk '{print $2}')
        major=$(echo "$ver" | cut -d. -f1)
        minor=$(echo "$ver" | cut -d. -f2)
        if [[ "$major" -ge 3 && "$minor" -ge 11 ]]; then
            PYTHON="$candidate"
            ok "Python $ver ($candidate)"
            break
        fi
    fi
done
if [[ -z "$PYTHON" ]]; then
    fail "Python 3.11+ required but not found. Install it first:"
    fail "  Ubuntu/Debian: sudo apt install python3.11 python3.11-venv"
    fail "  macOS: brew install python@3.11"
    fail "  Windows: https://www.python.org/downloads/"
    exit 1
fi

# ── 3. Create .env with API keys ────────────────────────────────────────────
banner "Configuring API keys (.env)..."
ENVFILE="$PROJECT_DIR/.env"
if [[ -f "$ENVFILE" ]]; then
    warn ".env already exists — using existing configuration"
else
    echo ""
    echo "  The FARO agent uses two LLMs (Solver + Critic) and optional"
    echo "  threat-intelligence enrichment APIs.  Every key is optional —"
    echo "  the platform degrades gracefully without them."
    echo ""
    echo "  Press Enter to skip any key."
    echo ""

    read -r -p "  ANTHROPIC_API_KEY (Claude — Solver):        " anthropic_key
    read -r -p "  DEEPSEEK_API_KEY (DeepSeek — Critic):        " deepseek_key
    echo ""
    echo "  --- IP enrichment / threat intel (all optional) ---"
    read -r -p "  IPINFO_TOKEN (ipinfo.io — Geo/ASN):           " ipinfo
    read -r -p "  ABUSEIPDB_KEY (abuseipdb.com — abuse score):   " abuseipdb
    read -r -p "  GREYNOISE_KEY (greynoise.io — scanner intel):  " greynoise
    read -r -p "  VT_API_KEY (virustotal.com — multi-source):    " virustotal
    read -r -p "  ALIENVAULT_KEY (otx.alienvault.com — OTX):      " alienvault
    read -r -p "  SHODAN_KEY (shodan.io — exposed ports):         " shodan

    cat > "$ENVFILE" <<EOF
# FARO environment — generated by install.sh ($(date +%Y-%m-%d))
ANTHROPIC_API_KEY=$anthropic_key
DEEPSEEK_API_KEY=$deepseek_key
IPINFO_TOKEN=$ipinfo
ABUSEIPDB_KEY=$abuseipdb
GREYNOISE_KEY=$greynoise
VT_API_KEY=$virustotal
ALIENVAULT_KEY=$alienvault
SHODAN_KEY=$shodan
FARO_API_URL=http://localhost:8000
EOF
    ok ".env created with your API keys"
fi

# ── 4. Create runtime directories ───────────────────────────────────────────
banner "Creating runtime directories..."
mkdir -p data/raw evidence/aggregates evidence/evidence_packs evidence/enrichment evidence/agent_runs reports
ok "Runtime directories ready"

# ── 5. Install Python package (optional, for TUI / scripts) ─────────────────
banner "Installing FARO Python package..."
if [[ -f "requirements.txt" ]]; then
    "$PYTHON" -m pip install --quiet -r requirements.txt 2>&1 | tail -1 || warn "pip install had warnings (non-fatal)"
fi
"$PYTHON" -m pip install --quiet -e . 2>&1 | tail -1 || warn "pip install -e . had warnings (non-fatal)"
ok "Python package installed"

# ── 6. Done ─────────────────────────────────────────────────────────────────
echo ""
banner "=============================================="
banner "  FARO is ready!"
banner "=============================================="
echo ""
echo -e "  Project directory: ${BOLD}$PROJECT_DIR${NC}"
echo ""
echo -e "  ${GREEN}► To start:${NC}    ${BOLD}./start.sh${NC}"
echo -e "  ${RED}► To stop:${NC}     ${BOLD}./stop.sh${NC}"
echo ""
echo "  After starting, open the TUI in another terminal:"
echo -e "    ${BOLD}FARO_API_URL=http://localhost:8000 python -m faro.tui.app${NC}"
echo ""
echo "  Or use the API directly:"
echo "    curl http://localhost:8000/health"
echo "    curl http://localhost:8000/datasets/available"
echo ""
echo -e "  ${YELLOW}Place your CSV datasets in:${NC}"
echo -e "    ${BOLD}$PROJECT_DIR/data/raw/${NC}"
echo ""

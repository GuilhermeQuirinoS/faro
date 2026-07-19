#!/usr/bin/env bash
# ============================================================================
#  FARO — Linux Quick-Setup Installer
#  Tested on: Ubuntu 22.04+, Debian 12+, Fedora 40+, Arch
#
#  Usage:
#    curl -sSL https://raw.githubusercontent.com/GuilhermeQuirinoS/faro/main/quick-setup/linux/install.sh | bash
#
#  Or locally:
#    chmod +x quick-setup/linux/install.sh && ./quick-setup/linux/install.sh
# ============================================================================
set -euo pipefail

# ---- palette ----
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

banner() { echo -e "${CYAN}${BOLD}${1}${NC}"; }
ok()     { echo -e "  ${GREEN}✓${NC} $1"; }
warn()   { echo -e "  ${YELLOW}⚠${NC} $1"; }
fail()   { echo -e "  ${RED}✗${NC} $1"; }

echo ""
banner "=============================================="
banner "  FARO — Linux Quick-Setup"
banner "  Forensic Analysis & Reproducible Observatory"
banner "=============================================="
echo ""

# ---- 0. Detect distro -------------------------------------------------------
detect_distro() {
    if [[ -f /etc/os-release ]]; then
        . /etc/os-release
        echo "${ID}"
    elif [[ -f /etc/arch-release ]]; then
        echo "arch"
    else
        echo "unknown"
    fi
}
DISTRO="$(detect_distro)"
echo -e "  Detected distro: ${BOLD}${DISTRO}${NC}"

# ---- 1. Determine project directory -----------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# If running from inside a FARO checkout, use the repo root
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." 2>/dev/null && pwd || echo "")"
if [[ -n "$REPO_ROOT" && -f "$REPO_ROOT/pyproject.toml" && -f "$REPO_ROOT/Dockerfile" ]]; then
    PROJECT_DIR="$REPO_ROOT"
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

# ---- 2. Validate / install Docker --------------------------------------------
banner "Checking Docker..."
if command -v docker &>/dev/null && docker info &>/dev/null 2>&1; then
    ok "Docker $(docker --version | awk '{print $3}' | tr -d ',') is running"
else
    warn "Docker not found or not running — installing..."
    curl -fsSL https://get.docker.com | sudo sh
    sudo systemctl enable docker
    sudo systemctl start docker
    sudo usermod -aG docker "$USER"
    ok "Docker installed — you may need to log out and back in for group changes"
fi

# docker compose v2 plugin
if docker compose version &>/dev/null 2>&1; then
    ok "docker compose (plugin) available"
elif command -v docker-compose &>/dev/null; then
    ok "docker-compose (standalone) available"
else
    fail "docker compose not found — installing compose plugin..."
    sudo apt-get update -qq && sudo apt-get install -y -qq docker-compose-plugin 2>/dev/null || \
    sudo dnf install -y docker-compose-plugin 2>/dev/null || \
    warn "Could not auto-install compose plugin; please install Docker Desktop"
fi

# ---- 3. Validate Python 3.11+ ------------------------------------------------
banner "Checking Python..."
PYTHON=""
for candidate in python3.13 python3.12 python3.11 python3 python; do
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
    warn "Python 3.11+ required but not found."
    case "$DISTRO" in
        ubuntu|debian)
            echo "  Installing via apt..."
            sudo apt-get update -qq && sudo apt-get install -y -qq python3.11 python3.11-venv python3-pip
            PYTHON="python3.11"
            ;;
        fedora|rhel|centos)
            echo "  Installing via dnf..."
            sudo dnf install -y python3.11 python3.11-pip
            PYTHON="python3.11"
            ;;
        arch|manjaro)
            echo "  Installing via pacman..."
            sudo pacman -S --noconfirm python
            PYTHON="python3"
            ;;
        *)
            fail "Please install Python 3.11+ manually: https://www.python.org/downloads/"
            exit 1
            ;;
    esac
    ok "Python installed"
fi

# ---- 4. Create .env with API keys --------------------------------------------
banner "Configuring API keys (.env)..."
ENVFILE="$PROJECT_DIR/.env"
if [[ -f "$ENVFILE" ]]; then
    warn ".env already exists — using existing configuration"
else
    echo ""
    echo "  The FARO agent uses two LLMs (Solver + Critic) and optional"
    echo "  threat-intelligence enrichment APIs. Every key is optional —"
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
# FARO environment — generated by quick-setup/linux/install.sh ($(date +%Y-%m-%d))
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

# ---- 5. Create runtime directories -------------------------------------------
banner "Creating runtime directories..."
mkdir -p data/raw evidence/aggregates evidence/evidence_packs evidence/enrichment evidence/agent_runs reports
ok "Runtime directories ready"

# ---- 6. Install Python package -----------------------------------------------
banner "Installing FARO Python package..."
if [[ -f "requirements.txt" ]]; then
    "$PYTHON" -m pip install --quiet -r requirements.txt 2>&1 | tail -1 || warn "pip install had warnings (non-fatal)"
fi
"$PYTHON" -m pip install --quiet -e . 2>&1 | tail -1 || warn "pip install -e . had warnings (non-fatal)"
ok "Python package installed"

# ---- 7. Done -----------------------------------------------------------------
echo ""
banner "=============================================="
banner "  FARO is ready! (Linux)"
banner "=============================================="
echo ""
echo -e "  Project directory: ${BOLD}$PROJECT_DIR${NC}"
echo ""
echo -e "  Quick-start commands:"
echo -e "    ${GREEN}► Start:${NC}    ${BOLD}./quick-setup/linux/start.sh${NC}"
echo -e "    ${RED}► Stop:${NC}     ${BOLD}./quick-setup/linux/stop.sh${NC}"
echo ""
echo "  Or use the root-level scripts:"
echo "    ./start.sh          # start the platform"
echo "    ./stop.sh           # stop the platform"
echo "    ./start.sh --tui    # start + launch the TUI cockpit"
echo ""
echo -e "  ${YELLOW}Place your CSV datasets in:${NC}"
echo -e "    ${BOLD}$PROJECT_DIR/data/raw/${NC}"
echo ""
echo "  After starting, the API will be at http://localhost:8000"
echo "  Swagger docs: http://localhost:8000/docs"
echo ""

#!/usr/bin/env bash
# ============================================================================
#  FARO — macOS Start Script
#  Starts the platform (Docker API + optional TUI)
#
#  Usage:
#    ./quick-setup/macos/start.sh            # start API in background
#    ./quick-setup/macos/start.sh --tui      # start API + launch TUI
#    ./quick-setup/macos/start.sh --build    # force rebuild the Docker image
# ============================================================================
set -euo pipefail

GREEN='\033[0;32m'; RED='\033[0;31m'; CYAN='\033[0;36m'
BOLD='\033[1m'; NC='\033[0m'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR/../.."   # repo root

# ---- Flags -------------------------------------------------------------------
BUILD_FLAG=""
LAUNCH_TUI=false
while [[ $# -gt 0 ]]; do
    case "$1" in
        --build|-b) BUILD_FLAG="--build"; shift ;;
        --tui|-t)   LAUNCH_TUI=true; shift ;;
        *) echo "Unknown flag: $1"; echo "Usage: ./quick-setup/macos/start.sh [--build] [--tui]"; exit 1 ;;
    esac
done

# ---- Pre-flight checks (macOS-specific) --------------------------------------
# On macOS, Docker Desktop may not be running yet
if ! docker info &>/dev/null 2>&1; then
    echo -e "${RED}✗ Docker is not running.${NC}"
    echo "  Please start Docker Desktop first (check your Applications folder)."
    echo "  If Docker Desktop is starting up, wait a moment and try again."
    exit 1
fi

if [[ ! -f ".env" ]]; then
    echo -e "${RED}✗ .env file not found.${NC}"
    echo "  Run ./quick-setup/macos/install.sh first or copy .env.example → .env"
    exit 1
fi

if [[ ! -d "data/raw" ]]; then
    mkdir -p data/raw
    echo -e "${GREEN}✓${NC} Created data/raw/ — place your CSV datasets here"
fi

# ---- Start the API -----------------------------------------------------------
echo ""
echo -e "${CYAN}${BOLD}=============================================="
echo "  FARO — Starting Platform (macOS)"
echo -e "==============================================${NC}"
echo ""

# macOS uses Docker Desktop which always has the compose plugin
COMPOSE="docker compose"

echo "Building and starting the FARO API container..."
# shellcheck disable=SC2086
$COMPOSE up -d $BUILD_FLAG

echo ""
echo -e "  ${GREEN}✓${NC} FARO API is starting at ${BOLD}http://localhost:8000${NC}"
echo ""
echo "  Waiting for health check..."
for i in $(seq 1 30); do
    if curl -s http://localhost:8000/health > /dev/null 2>&1; then
        echo -e "  ${GREEN}✓${NC} API is healthy!"
        break
    fi
    sleep 2
done

# ---- Optional TUI ------------------------------------------------------------
if $LAUNCH_TUI; then
    echo ""
    echo -e "  ${CYAN}Launching TUI...${NC}"
    FARO_API_URL=http://localhost:8000 python -m faro.tui.app
else
    echo ""
    echo -e "  ${BOLD}API is running in the background.${NC}"
    echo ""
    echo "  To launch the TUI cockpit:"
    echo -e "    ${BOLD}FARO_API_URL=http://localhost:8000 python -m faro.tui.app${NC}"
    echo ""
    echo "  API endpoints:"
    echo "    GET  /health              — health check"
    echo "    GET  /datasets/available  — list datasets"
    echo "    POST /pipeline/run        — run the forensic pipeline"
    echo "    POST /investigate         — run the AI agent"
    echo "    GET  /case/summary        — case overview"
    echo "    GET  /agent/summary       — AI findings"
    echo ""
    echo -e "  ${BOLD}To stop:${NC} ./quick-setup/macos/stop.sh"
fi

#!/usr/bin/env bash
# FARO — start the platform (Docker API + optional TUI)
#
# Usage:
#   ./start.sh          # start API in background
#   ./start.sh --tui    # start API + launch TUI in foreground
#   ./start.sh --build  # force rebuild the Docker image
# ---------------------------------------------------------------------------
set -euo pipefail

GREEN='\033[0;32m'; CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# ── Flags ───────────────────────────────────────────────────────────────────
BUILD_FLAG=""
LAUNCH_TUI=false
while [[ $# -gt 0 ]]; do
    case "$1" in
        --build|-b) BUILD_FLAG="--build"; shift ;;
        --tui|-t)   LAUNCH_TUI=true; shift ;;
        *) echo "Unknown flag: $1"; echo "Usage: ./start.sh [--build] [--tui]"; exit 1 ;;
    esac
done

# ── Pre-flight checks ───────────────────────────────────────────────────────
if [[ ! -f ".env" ]]; then
    echo "⚠  .env file not found. Run ./install.sh first or copy .env.example → .env"
    echo ""
    echo "  Minimum required for the agent:"
    echo "    ANTHROPIC_API_KEY=sk-ant-..."
    echo "    DEEPSEEK_API_KEY=sk-..."
    exit 1
fi

if [[ ! -d "data/raw" ]]; then
    mkdir -p data/raw
    echo "✓ Created data/raw/ — place your CSV datasets here"
fi

# ── Start the API ───────────────────────────────────────────────────────────
echo ""
echo -e "${CYAN}${BOLD}=============================================="
echo "  FARO — Starting Platform"
echo -e "==============================================${NC}"
echo ""

if docker compose version &>/dev/null 2>&1; then
    COMPOSE="docker compose"
else
    COMPOSE="docker-compose"
fi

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

# ── Optional TUI ────────────────────────────────────────────────────────────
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
    echo "    GET  /datasets/available  — list datasets in data/raw"
    echo "    POST /pipeline/run        — run the forensic pipeline"
    echo "    POST /investigate         — run the AI agent"
    echo "    GET  /case/summary        — case overview"
    echo "    GET  /agent/summary       — AI findings"
    echo ""
    echo -e "  ${BOLD}To stop:${NC} ./stop.sh"
fi

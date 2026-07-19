#!/usr/bin/env bash
# ============================================================================
#  FARO — Linux Stop Script
#  Gracefully stops the platform and removes containers.
# ============================================================================
set -euo pipefail

GREEN='\033[0;32m'; RED='\033[0;31m'; BOLD='\033[1m'; NC='\033[0m'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR/../.."   # repo root

echo ""

COMPOSE="docker compose"
if ! docker compose version &>/dev/null 2>&1; then
    COMPOSE="docker-compose"
fi

echo "Stopping FARO..."
$COMPOSE down

echo ""
echo -e "  ${RED}■${NC} FARO platform stopped."
echo ""
echo -e "  ${BOLD}To start again:${NC} ./quick-setup/linux/start.sh"
echo ""
echo "  Containers were removed but your data is safe:"
echo "    data/      — your datasets"
echo "    evidence/  — forensic artifacts (persisted across restarts)"
echo "    reports/   — generated reports"
echo ""

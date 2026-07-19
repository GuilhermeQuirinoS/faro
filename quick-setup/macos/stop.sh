#!/usr/bin/env bash
# ============================================================================
#  FARO — macOS Stop Script
#  Gracefully stops the platform and removes containers.
# ============================================================================
set -euo pipefail

GREEN='\033[0;32m'; RED='\033[0;31m'; BOLD='\033[1m'; NC='\033[0m'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR/../.."   # repo root

echo ""

echo "Stopping FARO..."
docker compose down 2>/dev/null || docker-compose down 2>/dev/null

echo ""
echo -e "  ${RED}■${NC} FARO platform stopped."
echo ""
echo -e "  ${BOLD}To start again:${NC} ./quick-setup/macos/start.sh"
echo ""
echo "  Containers were removed but your data is safe:"
echo "    data/      — your datasets"
echo "    evidence/  — forensic artifacts (persisted across restarts)"
echo "    reports/   — generated reports"
echo ""

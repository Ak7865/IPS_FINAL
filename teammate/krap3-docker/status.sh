#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if command -v docker &> /dev/null && docker compose version &> /dev/null; then
    COMPOSE_CMD="docker compose"
elif command -v docker-compose &> /dev/null; then
    COMPOSE_CMD="docker-compose"
elif command -v docker.exe &> /dev/null; then
    COMPOSE_CMD="docker.exe compose"
else
    echo "❌ Error: Docker Compose not found."
    exit 1
fi

echo "=================================================================="
echo "  KRAP3 Docker Network Status"
echo "=================================================================="
$COMPOSE_CMD ps

echo ""
echo "=================================================================="
echo "  Endpoints & Port Forwarding"
echo "=================================================================="
echo "🧭 Discovery Dashboard: http://localhost:8090"
echo "🏢 Org1 Portal (Admin): http://localhost:3001  (API: 8081)"
echo "🏢 Org2 Portal (Peer):  http://localhost:3002  (API: 8082)"
echo "=================================================================="

if [ "$1" == "--detail" ] || [ "$1" == "-v" ]; then
    echo ""
    echo "=================================================================="
    echo "  Org1 Internal Appliance Status (krap3 status)"
    echo "=================================================================="
    $COMPOSE_CMD exec -T krap3-org1 krap3 status 2>/dev/null || true
    echo ""
    echo "=================================================================="
    echo "  Org2 Internal Appliance Status (krap3 status)"
    echo "=================================================================="
    $COMPOSE_CMD exec -T krap3-org2 krap3 status 2>/dev/null || true
fi

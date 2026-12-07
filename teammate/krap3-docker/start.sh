#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "=================================================================="
echo "  Starting KRAP3 Distributed Blockchain Network in Docker"
echo "=================================================================="

# Check for docker compose binary (Linux native or Windows desktop via WSL)
if command -v docker &> /dev/null && docker compose version &> /dev/null; then
    COMPOSE_CMD="docker compose"
elif command -v docker-compose &> /dev/null; then
    COMPOSE_CMD="docker-compose"
elif command -v docker.exe &> /dev/null; then
    COMPOSE_CMD="docker.exe compose"
else
    echo "❌ Error: Docker / Docker Compose is not installed or not in PATH."
    exit 1
fi

echo "Using compose command: $COMPOSE_CMD"

# Build self-contained appliance distribution package if not present
if [ ! -f "krap3/krap3-package.tar.gz" ]; then
    echo "📦 Appliance package not found. Generating package..."
    ./build-package.sh
fi

echo "📦 Building and starting containers in detached mode..."
$COMPOSE_CMD up --build -d

echo ""
echo "=================================================================="
echo "✔ Network successfully started!"
echo "=================================================================="
echo "🧭 Discovery Portal:   http://localhost:8090"
echo "🏢 Org1 Web Portal:     http://localhost:3001  (API: 8081)"
echo "🏢 Org2 Web Portal:     http://localhost:3002  (API: 8082)"
echo "=================================================================="
echo "Each container manages its own internal data, ledger, and SQLite DB."
echo "To view status, run: ./status.sh"
echo "To stop network, run: ./stop.sh"

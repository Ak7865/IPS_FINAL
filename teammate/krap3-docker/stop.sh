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

echo "Stopping KRAP3 Docker Network..."
$COMPOSE_CMD down

echo "✔ All containers and networks stopped."

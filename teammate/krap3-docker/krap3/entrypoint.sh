#!/bin/bash
set -e

export ORG_NAME="${ORG_NAME:-Org1}"
export DISCOVERY_URL="${DISCOVERY_URL:-http://discovery:8090}"
export API_PORT="${API_PORT:-8080}"
export UI_PORT="${UI_PORT:-3000}"

echo "=================================================================="
echo "  KRAP3 Container Appliance - Organization: $ORG_NAME"
echo "=================================================================="
echo "  Discovery: $DISCOVERY_URL"
echo "  API Port:  $API_PORT"
echo "  UI Port:   $UI_PORT"
echo "  Storage:   Container Internal (Isolated Filesystem)"
echo "=================================================================="

# Check if appliance package needs expansion inside the container
if [ ! -f "/app/blockchain/bin/peer" ] && [ -f "/opt/krap3-package.tar.gz" ]; then
    echo "📦 Expanding self-contained KRAP3 appliance package into /app..."
    tar -xzf /opt/krap3-package.tar.gz -C /app
    chmod +x /app/krap3 /app/blockchain/bin/* /app/blockchain/scripts/*.sh 2>/dev/null || true
    echo "✔ Appliance package successfully expanded inside container."
fi

mkdir -p /app/database /app/blockchain/data

# Pre-populate organization in SQLite so nodes start immediately
sqlite3 /app/database/krap3.db <<EOF
CREATE TABLE IF NOT EXISTS organizations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_name TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS node_state (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
INSERT OR IGNORE INTO organizations (org_name, password_hash) VALUES ('$ORG_NAME', '240be518fabd2724ddb6f04eeb1da5967448d7e831c08c8fa822809f74c720a9');
EOF

echo "✔ Organization '$ORG_NAME' configured in container database."
echo "🚀 Launching KRAP3 Appliance Daemon..."

# Execute binary as PID 1 to handle container signals
exec /app/krap3 start

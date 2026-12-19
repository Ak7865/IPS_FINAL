#!/usr/bin/env bash
set -euo pipefail

: "${NODE_ID:?NODE_ID must be set uniquely for this IPS node}"
: "${ORG_ID:?ORG_ID must be set uniquely for this IPS node}"
: "${ORG_NAME:?ORG_NAME must be set uniquely for this IPS node}"

identity_pattern='^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$'
for key in NODE_ID ORG_ID ORG_NAME; do
    value="${!key}"
    if [[ ! "$value" =~ $identity_pattern ]]; then
        printf 'Invalid %s; use 1-63 letters, digits, dots, underscores, or hyphens.\n' "$key" >&2
        exit 64
    fi
done

mkdir -p /app/database /app/blockchain/data /etc/ips-node \
    /var/lib/ips-node/suricata/config /var/lib/ips-node/suricata/rules \
    /var/log/suricata /run/suricata

identity_tmp="/etc/ips-node/identity.json.tmp"
printf '{"node_id":"%s","org_id":"%s","fabric_org_name":"%s"}\n' \
    "$NODE_ID" "$ORG_ID" "$ORG_NAME" > "$identity_tmp"
mv -f "$identity_tmp" /etc/ips-node/identity.json

# This public value selects the local logical node in the static UI; it is not a credential.
if [[ -d /app/web/ips-ui ]]; then
    runtime_tmp="/app/web/ips-ui/node-runtime.js.tmp"
    printf 'window.IPS_NODE_CONFIG = { nodeId: "%s" };\n' "$NODE_ID" > "$runtime_tmp"
    mv -f "$runtime_tmp" /app/web/ips-ui/node-runtime.js
fi

printf 'Starting KRAP3 node %s with organization identity %s\n' "$NODE_ID" "$ORG_NAME"

FABRIC_DOMAIN="${ORG_NAME,,}.krap.com"
FABRIC_ORG_ROOT="/app/blockchain/data/organizations/peerOrganizations/$FABRIC_DOMAIN"
FABRIC_PEER="peer0.$FABRIC_DOMAIN"
FABRIC_ADMIN_MSP="$FABRIC_ORG_ROOT/users/Admin@$FABRIC_DOMAIN/msp"
FABRIC_PEER_TLS="$FABRIC_ORG_ROOT/peers/$FABRIC_PEER/tls"
FABRIC_CFG_PATH="/app/blockchain/data"
export FABRIC_CFG_PATH
export CORE_PEER_LOCALMSPID="${ORG_NAME}MSP"
export CORE_PEER_MSPCONFIGPATH="$FABRIC_ADMIN_MSP"
export CORE_PEER_ADDRESS="$FABRIC_PEER:7051"
export CORE_PEER_TLS_ENABLED=true
export CORE_PEER_TLS_ROOTCERT_FILE="$FABRIC_PEER_TLS/ca.crt"

SURICATA_INTERFACE="${SURICATA_INTERFACE:-eth0}"
SURICATA_CONFIG="${SURICATA_CONFIG:-/var/lib/ips-node/suricata/config/suricata.yaml}"
SURICATA_RULE="${SURICATA_RULE:-/var/lib/ips-node/suricata/rules/phase3-probe.rules}"
SURICATA_AI_RULE="${SURICATA_AI_RULE:-/var/lib/ips-node/suricata/rules/ips-ai-generated.rules}"
SURICATA_IPS_MODE="${SURICATA_IPS_MODE:-ids}"
SURICATA_NFQUEUE_NUM="${SURICATA_NFQUEUE_NUM:-0}"
SURICATA_LOG_DIR="${SURICATA_LOG_DIR:-/var/log/suricata}"
SURICATA_EVE_FILE="${SURICATA_EVE_FILE:-/var/log/suricata/eve.json}"
SURICATA_DB_PATH="${SURICATA_DB_PATH:-/app/database/suricata_alerts.sqlite3}"
SURICATA_COLLECTOR_PORT="${SURICATA_COLLECTOR_PORT:-8091}"
SURICATA_SOCKET_PATH="${SURICATA_SOCKET_PATH:-/run/suricata/suricata-command.socket}"
KRAP3_API_PORT="${API_PORT:-8081}"
IPS_AUTH_GATEWAY_PORT="${IPS_AUTH_GATEWAY_PORT:-8080}"

if ! [[ "$SURICATA_COLLECTOR_PORT" =~ ^[0-9]{1,5}$ ]] || (( SURICATA_COLLECTOR_PORT < 1 || SURICATA_COLLECTOR_PORT > 65535 )); then
    printf 'SURICATA_COLLECTOR_PORT must be between 1 and 65535.\n' >&2
    exit 64
fi

if ! [[ "$KRAP3_API_PORT" =~ ^[0-9]{1,5}$ ]] || (( KRAP3_API_PORT < 1 || KRAP3_API_PORT > 65535 )); then
    printf 'API_PORT must be between 1 and 65535.\n' >&2
    exit 64
fi

if ! [[ -r "/run/ips-auth-internal/${NODE_ID}.token" ]]; then
    printf 'Per-node auth gateway token is missing for %s; run scripts/prepare-auth-secrets.ps1 first.\n' "$NODE_ID" >&2
    exit 78
fi

# Keep the raw KRAP3 API reachable only from local gateway/health-check processes.
# The host-published API port terminates on the auth gateway instead.
iptables -N IPS_KRAP3_API_GUARD 2>/dev/null || true
iptables -F IPS_KRAP3_API_GUARD
iptables -A IPS_KRAP3_API_GUARD -i lo -j ACCEPT
iptables -A IPS_KRAP3_API_GUARD -j DROP
iptables -C INPUT -p tcp --dport "$KRAP3_API_PORT" -j IPS_KRAP3_API_GUARD 2>/dev/null \
    || iptables -I INPUT 1 -p tcp --dport "$KRAP3_API_PORT" -j IPS_KRAP3_API_GUARD
if command -v ip6tables >/dev/null 2>&1; then
    ip6tables -N IPS_KRAP3_API_GUARD 2>/dev/null || true
    ip6tables -F IPS_KRAP3_API_GUARD
    ip6tables -A IPS_KRAP3_API_GUARD -i lo -j ACCEPT
    ip6tables -A IPS_KRAP3_API_GUARD -j DROP
    ip6tables -C INPUT -p tcp --dport "$KRAP3_API_PORT" -j IPS_KRAP3_API_GUARD 2>/dev/null \
        || ip6tables -I INPUT 1 -p tcp --dport "$KRAP3_API_PORT" -j IPS_KRAP3_API_GUARD
fi

if ! ip link show dev "$SURICATA_INTERFACE" >/dev/null 2>&1; then
    printf 'Suricata capture interface %s is not present; refusing to start this node.\n' "$SURICATA_INTERFACE" >&2
    exit 69
fi

if [[ ! -f "$SURICATA_CONFIG" ]]; then
    install -m 0644 /etc/suricata/suricata.yaml "$SURICATA_CONFIG"
fi
# The Ubuntu package default puts the control socket directly in /run, which
# is not writable by the dedicated Suricata account. Keep it enabled for
# later authenticated lifecycle work, but place it in Suricata's owned dir.
if grep -Fq 'filename: /var/run/suricata-command.socket' "$SURICATA_CONFIG"; then
    sed -i 's#filename: /var/run/suricata-command\.socket#filename: /run/suricata/suricata-command.socket#' "$SURICATA_CONFIG"
fi
# Persist completed flow records so the local inspection gate can distinguish
# an inspected no-alert flow from a flow the sensor has not finished yet.
if ! grep -Eq '^        - flow:' "$SURICATA_CONFIG"; then
    sed -i '/^      types:$/a\        - flow:\n            enabled: yes' "$SURICATA_CONFIG"
fi
# Flush already-closed TCP flows promptly (5s instead of 60s) so ML flow scoring completes within seconds.
python3 - "$SURICATA_CONFIG" <<'PY'
import re, sys
from pathlib import Path
p = Path(sys.argv[1])
txt = p.read_text(encoding="utf-8")
upd = re.sub(
    r"(?ms)(^\s*tcp:\s*\r?\n\s*new:\s*\d+\s*\r?\n\s*established:\s*\d+\s*\r?\n\s*closed:\s*)60\b",
    r"\g<1>5",
    txt,
    count=1,
)
if upd != txt:
    p.write_text(upd, encoding="utf-8")
PY
if [[ ! -f "$SURICATA_RULE" ]]; then
    install -m 0644 /usr/local/share/ips-node/suricata/phase3-probe.rules "$SURICATA_RULE"
fi
if [[ ! -f "$SURICATA_AI_RULE" ]]; then
    printf '# AI-generated Suricata rules (unanimous consensus required)\n' > "$SURICATA_AI_RULE"
    chmod 0644 "$SURICATA_AI_RULE"
fi
python3 /usr/local/bin/configure_suricata_rules.py "$SURICATA_CONFIG" "$SURICATA_RULE" "$SURICATA_AI_RULE"
export SURICATA_CONFIG SURICATA_RULE SURICATA_AI_RULE SURICATA_IPS_MODE SURICATA_NFQUEUE_NUM SURICATA_LOG_DIR SURICATA_SOCKET_PATH
rm -f /run/suricata/suricata.pid "$SURICATA_SOCKET_PATH"
chown -R suricata:suricata "$SURICATA_LOG_DIR" /run/suricata

printf 'Suricata version: '
suricata -V
printf 'Validating Suricata config/rule on %s\n' "$SURICATA_INTERFACE"
suricata -T --af-packet="$SURICATA_INTERFACE" -c "$SURICATA_CONFIG" -l "$SURICATA_LOG_DIR" --init-errors-fatal
# Config validation can create root-owned log files. Restore ownership before
# the long-running engine drops to the Suricata account.
chown -R suricata:suricata "$SURICATA_LOG_DIR" /run/suricata

CHILD_PIDS=()
stop_children() {
    local pid
    for pid in "${CHILD_PIDS[@]}"; do
        kill -TERM "$pid" 2>/dev/null || true
    done
    for pid in "${CHILD_PIDS[@]}"; do
        wait "$pid" 2>/dev/null || true
    done
    rm -f /run/suricata/suricata.pid "$SURICATA_SOCKET_PATH"
}

handle_signal() {
    printf 'Node %s received shutdown; stopping Suricata, collector, and KRAP3.\n' "$NODE_ID"
    trap - TERM INT
    stop_children
    exit 0
}
trap handle_signal TERM INT

# Prepare a node-local CCAAS package and start its service before the peer.
# The package ID is calculated from the immutable package persisted in this
# node's Fabric volume; the Fabric transaction ID is assigned only by Fabric.
CHAINCODE_ID="$(python3 /usr/local/bin/ips-fabric-bootstrap.py prepare)"
export CHAINCODE_ID
export CHAINCODE_SERVER_ADDRESS="127.0.0.1:7054"
/usr/local/bin/ips-fabric-chaincode-server &
CHAINCODE_PID=$!
CHILD_PIDS+=("$CHAINCODE_PID")

# The managed rule files are listed in the YAML so socket reload can find them.
# Passing -s or -S when launching the live engine disables Suricata rule reloads.
# Default SURICATA_IPS_MODE=ids preserves Phase 1 AF_PACKET detection-only mode.
# Opt-in SURICATA_IPS_MODE=inline uses NFQUEUE scoped strictly to IPS_LAB_VICTIM_PORT.
if [[ "$SURICATA_IPS_MODE" == "inline" ]]; then
    printf 'Starting Suricata in opt-in inline IPS mode (NFQUEUE %s on victim port %s)\n' "$SURICATA_NFQUEUE_NUM" "${IPS_LAB_VICTIM_PORT:-8095}"
    iptables -N IPS_LAB_NFQUEUE 2>/dev/null || true
    iptables -F IPS_LAB_NFQUEUE
    iptables -A IPS_LAB_NFQUEUE -j NFQUEUE --queue-num "$SURICATA_NFQUEUE_NUM" --queue-bypass
    iptables -C INPUT -p tcp --dport "${IPS_LAB_VICTIM_PORT:-8095}" -j IPS_LAB_NFQUEUE 2>/dev/null \
        || iptables -I INPUT 1 -p tcp --dport "${IPS_LAB_VICTIM_PORT:-8095}" -j IPS_LAB_NFQUEUE
    suricata -q "$SURICATA_NFQUEUE_NUM" -c "$SURICATA_CONFIG" \
        -l "$SURICATA_LOG_DIR" --pidfile /run/suricata/suricata.pid --init-errors-fatal \
        --user=suricata --group=suricata &
else
    suricata --af-packet="$SURICATA_INTERFACE" -c "$SURICATA_CONFIG" \
        -l "$SURICATA_LOG_DIR" --pidfile /run/suricata/suricata.pid --init-errors-fatal \
        --user=suricata --group=suricata &
fi
SURICATA_PID=$!
CHILD_PIDS+=("$SURICATA_PID")

eve_ready=0
for _ in $(seq 1 20); do
    if ! kill -0 "$SURICATA_PID" 2>/dev/null; then
        wait "$SURICATA_PID" || true
        printf 'Suricata exited before EVE output became ready.\n' >&2
        exit 1
    fi
    if [[ -f "$SURICATA_EVE_FILE" ]]; then
        eve_ready=1
        break
    fi
    sleep 1
done
if [[ "$eve_ready" -ne 1 ]]; then
    printf 'Suricata did not create EVE output at %s.\n' "$SURICATA_EVE_FILE" >&2
    stop_children
    exit 1
fi

python3 /usr/local/bin/ips-suricata-collector.py &
COLLECTOR_PID=$!
CHILD_PIDS+=("$COLLECTOR_PID")

python3 /usr/local/bin/ips-unified-ui-proxy.py &
UNIFIED_UI_PID=$!
CHILD_PIDS+=("$UNIFIED_UI_PID")

python3 /usr/local/bin/ips-auth-gateway.py &
AUTH_GATEWAY_PID=$!
CHILD_PIDS+=("$AUTH_GATEWAY_PID")

/app/krap3-integrated start &
KRAP3_PID=$!
CHILD_PIDS+=("$KRAP3_PID")

if ! python3 /usr/local/bin/ips-fabric-bootstrap.py bootstrap; then
    printf 'Node %s Fabric channel/chaincode bootstrap failed; stopping node processes.\n' "$NODE_ID" >&2
    stop_children
    exit 1
fi

set +e
wait -n "${CHILD_PIDS[@]}"
status=$?
set -e
printf 'A node process exited (status=%s); stopping remaining processes.\n' "$status"
trap - TERM INT
stop_children
exit "$status"

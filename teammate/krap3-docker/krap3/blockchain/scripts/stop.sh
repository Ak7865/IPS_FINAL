#!/bin/bash

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR/../data"

if [ -f orderer/orderer.pid ]; then
    kill "$(cat orderer/orderer.pid)" 2>/dev/null || true
    rm orderer/orderer.pid
fi

if [ -f peer/peer.pid ]; then
    kill "$(cat peer/peer.pid)" 2>/dev/null || true
    rm peer/peer.pid
fi

echo "Orderer and Peer stopped."
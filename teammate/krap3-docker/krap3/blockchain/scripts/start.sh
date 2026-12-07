#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA_DIR="$(cd "$SCRIPT_DIR/../data" && pwd)"
BIN_DIR="$(cd "$SCRIPT_DIR/../bin" && pwd)"

export PATH="$BIN_DIR:$PATH"
cd "$DATA_DIR"

ORG_NAME=$1
DOMAIN_NAME="${ORG_NAME,,}.krap.com"

PEER_ID="peer0.$DOMAIN_NAME"
ORDERER_ID="orderer.$DOMAIN_NAME"

PEER_PATH="$PWD/organizations/peerOrganizations/$DOMAIN_NAME"
PEER_CRED_PATH="$PEER_PATH/peers/$PEER_ID"

ORDERER_DOMAIN="$DOMAIN_NAME"
ORDERER_PATH="$PWD/organizations/ordererOrganizations/$ORDERER_DOMAIN"
ORDERER_CRED_PATH="$ORDERER_PATH/orderers/$ORDERER_ID"

cat <<EOF > crypto-config.yaml
PeerOrgs:
  - Name: $ORG_NAME
    Domain: $DOMAIN_NAME
    EnableNodeOUs: true
    Template:
      Count: 1
    Users:
      Count: 1

OrdererOrgs:
  - Name: ${ORG_NAME}Orderer
    Domain: $ORDERER_DOMAIN
    EnableNodeOUs: true
    Specs:
      - Hostname: orderer
EOF

cryptogen generate --config=crypto-config.yaml --output=organizations

if [ ! -f core.yaml ]; then
    curl -fL https://raw.githubusercontent.com/hyperledger/fabric/v2.5.16/sampleconfig/core.yaml -o core.yaml
fi

if [ ! -f orderer.yaml ]; then
    curl -fL https://raw.githubusercontent.com/hyperledger/fabric/v2.5.16/sampleconfig/orderer.yaml -o orderer.yaml
fi

export FABRIC_CFG_PATH="$PWD"

export ORDERER_GENERAL_LOCALMSPID="${ORG_NAME}OrdererMSP"
export ORDERER_GENERAL_LOCALMSPDIR="$ORDERER_CRED_PATH/msp"

export ORDERER_GENERAL_LISTENADDRESS="0.0.0.0"
export ORDERER_GENERAL_LISTENPORT=7050

export ORDERER_GENERAL_TLS_ENABLED=true
export ORDERER_GENERAL_TLS_PRIVATEKEY="$ORDERER_CRED_PATH/tls/server.key"
export ORDERER_GENERAL_TLS_CERTIFICATE="$ORDERER_CRED_PATH/tls/server.crt"
export ORDERER_GENERAL_TLS_ROOTCAS="[$ORDERER_CRED_PATH/tls/ca.crt]"

export ORDERER_GENERAL_BOOTSTRAPMETHOD="none"
export ORDERER_CHANNELPARTICIPATION_ENABLED=true

export ORDERER_FILELEDGER_LOCATION="$PWD/orderer/ledger"
export ORDERER_CONSENSUS_WALDIR="$PWD/orderer/raft/wal"
export ORDERER_CONSENSUS_SNAPDIR="$PWD/orderer/raft/snapshot"

export ORDERER_OPERATIONS_LISTENADDRESS="127.0.0.1:9449"

export ORDERER_ADMIN_LISTENADDRESS="0.0.0.0:7053"
export ORDERER_ADMIN_TLS_ENABLED=true
export ORDERER_ADMIN_TLS_PRIVATEKEY="$ORDERER_CRED_PATH/tls/server.key"
export ORDERER_ADMIN_TLS_CERTIFICATE="$ORDERER_CRED_PATH/tls/server.crt"
export ORDERER_ADMIN_TLS_CLIENTAUTHREQUIRED=true
export ORDERER_ADMIN_TLS_CLIENTROOTCAS="[$ORDERER_CRED_PATH/tls/ca.crt]"

mkdir -p orderer/ledger orderer/raft/wal orderer/raft/snapshot

orderer > orderer/orderer.log 2>&1 &
ORDERER_PID=$!
echo "$ORDERER_PID" > orderer/orderer.pid

export CORE_PEER_ID="$PEER_ID"
export CORE_PEER_LOCALMSPID="${ORG_NAME}MSP"
export CORE_PEER_MSPCONFIGPATH="$PEER_CRED_PATH/msp"

export CORE_PEER_ADDRESS="127.0.0.1:7051"
export CORE_PEER_LISTENADDRESS="0.0.0.0:7051"
export CORE_PEER_CHAINCODELISTENADDRESS="127.0.0.1:7052"
export CORE_PEER_CHAINCODEADDRESS="127.0.0.1:7052"
export CORE_OPERATIONS_LISTENADDRESS="127.0.0.1:9444"
export CORE_PEER_ADDRESSAUTODETECT="false"

export CORE_PEER_GOSSIP_EXTERNALENDPOINT="127.0.0.1:7051"

export CORE_PEER_TLS_ENABLED=true
export CORE_PEER_TLS_CERT_FILE="$PEER_CRED_PATH/tls/server.crt"
export CORE_PEER_TLS_KEY_FILE="$PEER_CRED_PATH/tls/server.key"
export CORE_PEER_TLS_ROOTCERT_FILE="$PEER_CRED_PATH/tls/ca.crt"

export CORE_PEER_FILESYSTEMPATH="$PWD/peer"
export CORE_LEDGER_SNAPSHOTS_ROOTDIR="$PWD/peer/snapshots"

mkdir -p peer/snapshots

peer node start > peer/peer.log 2>&1 &
PEER_PID=$!
echo "$PEER_PID" > peer/peer.pid

echo "Organization: $ORG_NAME"
echo "Orderer PID: $ORDERER_PID"
echo "Peer PID: $PEER_PID"

sleep 1

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/hyperledger/fabric-chaincode-go/shim"
	pb "github.com/hyperledger/fabric-protos-go/peer"
)

const maxRecordBytes = 256 * 1024

var recordIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

type ledgerRecord struct {
	RecordID       string          `json:"record_id"`
	RecordType     string          `json:"record_type"`
	NodeID         string          `json:"node_id"`
	MSPID          string          `json:"msp_id"`
	EventID        string          `json:"event_id,omitempty"`
	UpdateID       string          `json:"update_id,omitempty"`
	TestID         string          `json:"test_id,omitempty"`
	AttackCategory string          `json:"attack_category,omitempty"`
	SID            int             `json:"sid,omitempty"`
	Revision       int             `json:"revision,omitempty"`
	RuleHash       string          `json:"rule_hash,omitempty"`
	OriginNodeID   string          `json:"origin_node_id,omitempty"`
	Version        int64           `json:"version,omitempty"`
	CreatedAt      string          `json:"created_at"`
	Payload        json.RawMessage `json:"payload"`
	PayloadSHA256  string          `json:"payload_sha256"`
	TransactionID  string          `json:"transaction_id"`
}

type ipsLedgerChaincode struct{}

func (cc *ipsLedgerChaincode) Init(shim.ChaincodeStubInterface) pb.Response {
	return shim.Success([]byte(`{"status":"ready"}`))
}

func (cc *ipsLedgerChaincode) Invoke(stub shim.ChaincodeStubInterface) pb.Response {
	function, args := stub.GetFunctionAndParameters()
	switch function {
	case "Record":
		return cc.record(stub, args)
	case "GetRecord":
		return cc.getRecord(stub, args)
	case "Ping":
		return shim.Success([]byte(`{"status":"ready"}`))
	default:
		return shim.Error("unsupported transaction")
	}
}

func (cc *ipsLedgerChaincode) record(stub shim.ChaincodeStubInterface, args []string) pb.Response {
	if len(args) != 1 {
		return shim.Error("Record requires one JSON argument")
	}
	if len(args[0]) > maxRecordBytes {
		return shim.Error("record exceeds size limit")
	}

	var record ledgerRecord
	if err := json.Unmarshal([]byte(args[0]), &record); err != nil {
		return shim.Error("record JSON is invalid")
	}
	if err := validateRecord(record); err != nil {
		return shim.Error(err.Error())
	}

	existingJSON, err := stub.GetState(record.RecordID)
	if err != nil {
		return shim.Error("ledger read failed")
	}
	if len(existingJSON) != 0 {
		var existing ledgerRecord
		if err := json.Unmarshal(existingJSON, &existing); err != nil {
			return shim.Error("stored ledger record is invalid")
		}
		if !sameImmutableRecord(existing, record) {
			return shim.Error("record ID already exists with different content")
		}
		return shim.Success(existingJSON)
	}

	record.TransactionID = stub.GetTxID()
	if record.TransactionID == "" {
		return shim.Error("transaction ID unavailable")
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return shim.Error("record serialization failed")
	}
	if err := stub.PutState(record.RecordID, encoded); err != nil {
		return shim.Error("ledger write failed")
	}
	return shim.Success(encoded)
}

func (cc *ipsLedgerChaincode) getRecord(stub shim.ChaincodeStubInterface, args []string) pb.Response {
	if len(args) != 1 || !recordIDPattern.MatchString(args[0]) {
		return shim.Error("GetRecord requires a valid record ID")
	}
	encoded, err := stub.GetState(args[0])
	if err != nil {
		return shim.Error("ledger read failed")
	}
	if len(encoded) == 0 {
		return shim.Success([]byte(`{"found":false}`))
	}
	var record ledgerRecord
	if err := json.Unmarshal(encoded, &record); err != nil || record.RecordID != args[0] {
		return shim.Error("stored ledger record is invalid")
	}
	return shim.Success(encoded)
}

func validateRecord(record ledgerRecord) error {
	if !recordIDPattern.MatchString(record.RecordID) {
		return fmt.Errorf("record ID is invalid")
	}
	if strings.TrimSpace(record.NodeID) == "" || strings.TrimSpace(record.MSPID) == "" {
		return fmt.Errorf("node and MSP IDs are required")
	}
	if record.TransactionID != "" {
		return fmt.Errorf("transaction ID is assigned by Fabric")
	}
	switch record.RecordType {
	case "DETECTION_EVENT", "RULE_APPLIED", "RULE_IMPORTED", "RULE_ROLLED_BACK",
		"RULE_PROPOSED", "RULE_VOTE", "RULE_CONSENSUS", "RULE_REVOKED":
	default:
		return fmt.Errorf("record type is invalid")
	}
	if _, err := time.Parse(time.RFC3339Nano, record.CreatedAt); err != nil {
		return fmt.Errorf("created_at must be RFC3339")
	}
	if len(record.Payload) == 0 || len(record.Payload) > maxRecordBytes || !json.Valid(record.Payload) {
		return fmt.Errorf("payload JSON is invalid or too large")
	}
	var payloadObject map[string]json.RawMessage
	if err := json.Unmarshal(record.Payload, &payloadObject); err != nil || payloadObject == nil {
		return fmt.Errorf("payload must be a JSON object")
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, record.Payload); err != nil {
		return fmt.Errorf("payload JSON is invalid")
	}
	digest := sha256.Sum256(compact.Bytes())
	if !strings.EqualFold(record.PayloadSHA256, hex.EncodeToString(digest[:])) {
		return fmt.Errorf("payload hash does not match")
	}
	if record.RecordType == "DETECTION_EVENT" && record.EventID == "" {
		return fmt.Errorf("detection event ID is required")
	}
	if record.RecordType != "DETECTION_EVENT" && record.UpdateID == "" {
		return fmt.Errorf("rule update ID is required")
	}
	if record.RecordType != "DETECTION_EVENT" && (record.SID <= 0 || record.Revision <= 0 || len(record.RuleHash) != 64) {
		return fmt.Errorf("rule SID, revision, and hash are required")
	}
	if record.RecordType != "DETECTION_EVENT" {
		if record.Version <= 0 || record.OriginNodeID == "" {
			return fmt.Errorf("rule origin and version are required")
		}
		if _, err := hex.DecodeString(record.RuleHash); err != nil {
			return fmt.Errorf("rule hash must be hexadecimal")
		}
	}
	return nil
}

func sameImmutableRecord(existing, incoming ledgerRecord) bool {
	existing.TransactionID = ""
	incoming.TransactionID = ""
	existing.Payload = bytes.TrimSpace(existing.Payload)
	incoming.Payload = bytes.TrimSpace(incoming.Payload)
	a, errA := json.Marshal(existing)
	b, errB := json.Marshal(incoming)
	return errA == nil && errB == nil && bytes.Equal(a, b)
}

func main() {
	address := strings.TrimSpace(os.Getenv("CHAINCODE_SERVER_ADDRESS"))
	chaincodeID := strings.TrimSpace(os.Getenv("CHAINCODE_ID"))
	if address == "" || chaincodeID == "" {
		fmt.Fprintln(os.Stderr, "CHAINCODE_SERVER_ADDRESS and CHAINCODE_ID are required")
		os.Exit(2)
	}
	server := &shim.ChaincodeServer{
		CCID:     chaincodeID,
		Address:  address,
		CC:       &ipsLedgerChaincode{},
		TLSProps: shim.TLSProperties{Disabled: true},
	}
	if err := server.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "chaincode server failed: %v\n", err)
		os.Exit(1)
	}
}


package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/hyperledger/fabric-chaincode-go/shimtest"
)

func testRecord(t *testing.T) ledgerRecord {
	t.Helper()
	payload := json.RawMessage(`{"category":"probe","signature_id":99000001}`)
	digest := sha256.Sum256(payload)
	return ledgerRecord{
		RecordID:       "alert-01",
		RecordType:     "DETECTION_EVENT",
		NodeID:         "node-a",
		MSPID:          "NodeAMSP",
		EventID:        "alert-01",
		TestID:         "phase-test-01",
		AttackCategory: "probe",
		CreatedAt:      "2026-12-01T12:00:00Z",
		Payload:        payload,
		PayloadSHA256:  hex.EncodeToString(digest[:]),
	}
}

func invokeRecord(t *testing.T, stub *shimtest.MockStub, txID string, record ledgerRecord) (int32, []byte) {
	t.Helper()
	encoded, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	response := stub.MockInvoke(txID, [][]byte{[]byte("Record"), encoded})
	return response.Status, response.Payload
}

func TestRecordPersistsActualTransactionIDAndReadsBack(t *testing.T) {
	stub := shimtest.NewMockStub("ipsledger", &ipsLedgerChaincode{})
	record := testRecord(t)
	status, _ := invokeRecord(t, stub, "fabric-tx-0001", record)
	if status != 200 {
		t.Fatalf("Record status = %d", status)
	}
	response := stub.MockInvoke("read-tx-0001", [][]byte{
		[]byte("GetRecord"), []byte(record.RecordID),
	})
	status, payload := response.Status, response.Payload
	if status != 200 {
		t.Fatalf("GetRecord status = %d", status)
	}
	var stored ledgerRecord
	if err := json.Unmarshal(payload, &stored); err != nil {
		t.Fatal(err)
	}
	if stored.TransactionID != "fabric-tx-0001" || stored.PayloadSHA256 != record.PayloadSHA256 {
		t.Fatalf("unexpected stored record: %+v", stored)
	}
}

func TestRecordIsIdempotentForSameContent(t *testing.T) {
	stub := shimtest.NewMockStub("ipsledger", &ipsLedgerChaincode{})
	record := testRecord(t)
	status, _ := invokeRecord(t, stub, "fabric-tx-0001", record)
	if status != 200 {
		t.Fatalf("initial Record status = %d", status)
	}
	status, payload := invokeRecord(t, stub, "fabric-tx-0002", record)
	if status != 200 {
		t.Fatalf("duplicate Record status = %d", status)
	}
	var stored ledgerRecord
	if err := json.Unmarshal(payload, &stored); err != nil {
		t.Fatal(err)
	}
	if stored.TransactionID != "fabric-tx-0001" {
		t.Fatalf("duplicate replaced transaction ID with %q", stored.TransactionID)
	}
}

func TestRecordRejectsHashMismatchAndChangedDuplicate(t *testing.T) {
	stub := shimtest.NewMockStub("ipsledger", &ipsLedgerChaincode{})
	record := testRecord(t)
	record.PayloadSHA256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	status, _ := invokeRecord(t, stub, "fabric-tx-0001", record)
	if status == 200 {
		t.Fatal("Record accepted a mismatched payload hash")
	}

	record = testRecord(t)
	status, _ = invokeRecord(t, stub, "fabric-tx-0002", record)
	if status != 200 {
		t.Fatalf("initial Record status = %d", status)
	}
	record.Payload = json.RawMessage(`{"category":"changed"}`)
	status, _ = invokeRecord(t, stub, "fabric-tx-0003", record)
	if status == 200 {
		t.Fatal("Record accepted changed content under an existing record ID")
	}
}

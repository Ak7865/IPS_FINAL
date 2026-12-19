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

func TestPhase2RuleConsensusRecordTypes(t *testing.T) {
	stub := shimtest.NewMockStub("ipsledger", &ipsLedgerChaincode{})
	ruleHash := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	types := []struct {
		id         string
		recordType string
		payload    string
	}{
		{"ai-prop-01", "RULE_PROPOSED", `{"rule_id":"ai-1","status":"PENDING_CONSENSUS"}`},
		{"ai-vote-01", "RULE_VOTE", `{"rule_id":"ai-1","node_id":"node-b","decision":"APPROVE"}`},
		{"ai-cons-01", "RULE_CONSENSUS", `{"rule_id":"ai-1","status":"APPROVED","votes":3}`},
		{"ai-revk-01", "RULE_REVOKED", `{"rule_id":"ai-1","status":"REVOKED"}`},
	}
	for i, tc := range types {
		raw := json.RawMessage(tc.payload)
		digest := sha256.Sum256(raw)
		rec := ledgerRecord{
			RecordID:      tc.id,
			RecordType:    tc.recordType,
			NodeID:        "node-a",
			MSPID:         "NodeAMSP",
			UpdateID:      tc.id,
			SID:           9500001,
			Revision:      1,
			RuleHash:      ruleHash,
			OriginNodeID:  "node-a",
			Version:       int64(i + 1),
			CreatedAt:     "2026-12-19T12:00:00Z",
			Payload:       raw,
			PayloadSHA256: hex.EncodeToString(digest[:]),
		}
		status, resp := invokeRecord(t, stub, "fabric-p2-tx-"+tc.id, rec)
		if status != 200 {
			t.Fatalf("%s failed with status %d: %s", tc.recordType, status, string(resp))
		}
	}

	// Reject unknown record type
	badPayload := json.RawMessage(`{"x":1}`)
	badDigest := sha256.Sum256(badPayload)
	badRec := ledgerRecord{
		RecordID:      "bad-01",
		RecordType:    "UNSUPPORTED_TYPE",
		NodeID:        "node-a",
		MSPID:         "NodeAMSP",
		CreatedAt:     "2026-12-19T12:00:00Z",
		Payload:       badPayload,
		PayloadSHA256: hex.EncodeToString(badDigest[:]),
	}
	status, _ := invokeRecord(t, stub, "fabric-bad-tx", badRec)
	if status == 200 {
		t.Fatal("Record accepted unsupported record type")
	}
}

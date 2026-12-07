package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuthAdminConsensusAndVoteReplay(t *testing.T) {
	oldRegistry := registry
	registry = &Registry{
		nodes:        make(map[string]*NodeInfo),
		networks:     map[string]*NetworkInfo{"consortium": {ChannelName: "consortium", Admins: []string{"NodeA", "NodeB"}}},
		joinRequests: make(map[string]*JoinRequest),
		authRequests: make(map[string]*AuthRequest),
	}
	t.Cleanup(func() { registry = oldRegistry })

	tokensDir := t.TempDir()
	t.Setenv("IPS_AUTH_NODE_TOKENS", tokensDir)
	t.Setenv("DISCOVERY_NODE_ORGS", "node-a=NodeA,node-b=NodeB")
	writeNodeToken(t, tokensDir, "node-a", "node-a-internal-token-longer-than-32-bytes")
	writeNodeToken(t, tokensDir, "node-b", "node-b-internal-token-longer-than-32-bytes")

	createBody := `{"email":"member@example.org","orgName":"NodeA","channelName":"consortium"}`
	created := authDiscoveryCall(t, handleAuthRequest, "POST", "/api/auth/requests", "node-a", "NodeA", "node-a-internal-token-longer-than-32-bytes", createBody)
	if created.Code != http.StatusAccepted {
		t.Fatalf("create status=%d body=%s", created.Code, created.Body.String())
	}
	var createdBody map[string]any
	if err := json.Unmarshal(created.Body.Bytes(), &createdBody); err != nil {
		t.Fatal(err)
	}
	requestID, _ := createdBody["requestId"].(string)
	if requestID == "" {
		t.Fatal("discovery did not return a request ID")
	}

	voteBody := `{"requestEmail":"member@example.org","channelName":"consortium","action":"APPROVE"}`
	nodeAVote := authDiscoveryCall(t, handleAuthVote, "POST", "/api/auth/requests/vote", "node-a", "NodeA", "node-a-internal-token-longer-than-32-bytes", voteBody)
	if nodeAVote.Code != http.StatusOK || decodeAuthStatus(t, nodeAVote) != "PENDING" {
		t.Fatalf("first admin vote did not remain pending: status=%d body=%s", nodeAVote.Code, nodeAVote.Body.String())
	}
	replay := authDiscoveryCall(t, handleAuthVote, "POST", "/api/auth/requests/vote", "node-a", "NodeA", "node-a-internal-token-longer-than-32-bytes", voteBody)
	if replay.Code != http.StatusConflict {
		t.Fatalf("duplicate vote was not rejected: status=%d body=%s", replay.Code, replay.Body.String())
	}

	nodeBVote := authDiscoveryCall(t, handleAuthVote, "POST", "/api/auth/requests/vote", "node-b", "NodeB", "node-b-internal-token-longer-than-32-bytes", voteBody)
	if nodeBVote.Code != http.StatusOK || decodeAuthStatus(t, nodeBVote) != "APPROVED" {
		t.Fatalf("unanimous admin approval failed: status=%d body=%s", nodeBVote.Code, nodeBVote.Body.String())
	}
	status := authDiscoveryCall(t, handleAuthRequestStatus, "GET", "/api/auth/requests/status?requestId="+requestID, "node-a", "NodeA", "node-a-internal-token-longer-than-32-bytes", "")
	if status.Code != http.StatusOK || decodeAuthStatus(t, status) != "APPROVED" {
		t.Fatalf("target node cannot verify final decision: status=%d body=%s", status.Code, status.Body.String())
	}
	invalidToken := authDiscoveryCall(t, handleAuthRequestStatus, "GET", "/api/auth/requests/status?requestId="+requestID, "node-a", "NodeA", "incorrect-token", "")
	if invalidToken.Code != http.StatusUnauthorized {
		t.Fatalf("invalid node token was accepted: status=%d", invalidToken.Code)
	}
}

func authDiscoveryCall(t *testing.T, handler http.HandlerFunc, method, path, nodeID, orgName, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	request.Header.Set("X-IPS-Node-ID", nodeID)
	request.Header.Set("X-IPS-Node-Org", orgName)
	request.Header.Set("X-IPS-Internal-Token", token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func writeNodeToken(t *testing.T, dir, nodeID, token string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, nodeID+".token"), []byte(token), 0600); err != nil {
		t.Fatal(err)
	}
}

func decodeAuthStatus(t *testing.T, response *httptest.ResponseRecorder) string {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	status, _ := body["status"].(string)
	return status
}

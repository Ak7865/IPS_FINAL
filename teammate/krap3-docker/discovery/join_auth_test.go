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

func TestJoinConsensusUsesAuthenticatedAdminSnapshot(t *testing.T) {
	oldRegistry := registry
	registry = &Registry{
		nodes:        make(map[string]*NodeInfo),
		networks:     make(map[string]*NetworkInfo),
		joinRequests: make(map[string]*JoinRequest),
		authRequests: make(map[string]*AuthRequest),
	}
	t.Cleanup(func() { registry = oldRegistry })

	tokensDir := t.TempDir()
	t.Setenv("IPS_AUTH_NODE_TOKENS", tokensDir)
	t.Setenv("DISCOVERY_NODE_ORGS", "node-a=NodeA,node-b=NodeB,node-c=NodeC")
	t.Setenv("DISCOVERY_CHANNEL_ADMINS", "NodeA,NodeB")
	tokens := map[string]string{
		"node-a": "node-a-internal-token-longer-than-32-bytes",
		"node-b": "node-b-internal-token-longer-than-32-bytes",
		"node-c": "node-c-internal-token-longer-than-32-bytes",
	}
	for nodeID, token := range tokens {
		if err := os.WriteFile(filepath.Join(tokensDir, nodeID+".token"), []byte(token), 0600); err != nil {
			t.Fatal(err)
		}
	}

	registerBody := `{"channelName":"consortium","bootstrapOrg":"NodeA","chaincodeId":"basic"}`
	unauthenticated := httptest.NewRecorder()
	handleRegisterNetwork(unauthenticated, httptest.NewRequest(http.MethodPost, "/api/networks/register", strings.NewReader(registerBody)))
	if unauthenticated.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated network registration returned %d", unauthenticated.Code)
	}
	registered := authDiscoveryCall(t, handleRegisterNetwork, http.MethodPost, "/api/networks/register", "node-a", "NodeA", tokens["node-a"], registerBody)
	if registered.Code != http.StatusOK {
		t.Fatalf("authorized network registration status=%d body=%s", registered.Code, registered.Body.String())
	}
	changedConfig := `{"channelName":"CONSORTIUM","bootstrapOrg":"NodeA","admins":["NodeA"],"chaincodeId":"attacker-selected"}`
	replayedRegistration := authDiscoveryCall(t, handleRegisterNetwork, http.MethodPost, "/api/networks/register", "node-a", "NodeA", tokens["node-a"], changedConfig)
	if replayedRegistration.Code != http.StatusOK || registry.networks["consortium"].ChaincodeID != "basic" {
		t.Fatalf("idempotent registration overwrote channel config: status=%d network=%+v", replayedRegistration.Code, registry.networks["consortium"])
	}

	spoofedJoin := authDiscoveryCall(t, handleRequestJoin, http.MethodPost, "/api/channels/request-join", "node-c", "NodeC", tokens["node-c"], `{"channelName":"consortium","requesterOrg":"NodeA"}`)
	if spoofedJoin.Code != http.StatusBadRequest {
		t.Fatalf("join request accepted a spoofed organization: status=%d body=%s", spoofedJoin.Code, spoofedJoin.Body.String())
	}
	created := authDiscoveryCall(t, handleRequestJoin, http.MethodPost, "/api/channels/request-join", "node-c", "NodeC", tokens["node-c"], `{"channelName":"CONSORTIUM","requesterOrg":"NodeC"}`)
	if created.Code != http.StatusOK || decodeAuthStatus(t, created) != "PENDING" {
		t.Fatalf("join request was not pending: status=%d body=%s", created.Code, created.Body.String())
	}
	var createdBody map[string]any
	if err := json.Unmarshal(created.Body.Bytes(), &createdBody); err != nil {
		t.Fatal(err)
	}
	requestID, _ := createdBody["requestId"].(string)
	if requestID == "" {
		t.Fatal("join request did not return a request ID")
	}
	joinReq := registry.joinRequests[requestID]
	if joinReq == nil || joinReq.RequesterNodeID != "node-c" || len(joinReq.RequiredAdmins) != 2 || !sameAdminSet(joinReq.RequiredAdmins, []string{"NodeA", "NodeB"}) {
		t.Fatalf("join request did not bind requester/admin snapshot: %+v", joinReq)
	}

	outsiderVote := authDiscoveryCall(t, handleApproveJoin, http.MethodPost, "/api/channels/approve-join", "node-c", "NodeC", tokens["node-c"], `{"requestId":"`+requestID+`","action":"APPROVE"}`)
	if outsiderVote.Code != http.StatusForbidden {
		t.Fatalf("non-admin organization voted: status=%d body=%s", outsiderVote.Code, outsiderVote.Body.String())
	}
	adminVote := authDiscoveryCall(t, handleApproveJoin, http.MethodPost, "/api/channels/approve-join", "node-a", "NodeA", tokens["node-a"], `{"requestId":"`+requestID+`","action":"APPROVE"}`)
	if adminVote.Code != http.StatusOK || decodeAuthStatus(t, adminVote) != "PENDING" {
		t.Fatalf("first configured admin vote did not remain pending: status=%d body=%s", adminVote.Code, adminVote.Body.String())
	}
	replayedVote := authDiscoveryCall(t, handleApproveJoin, http.MethodPost, "/api/channels/approve-join", "node-a", "NodeA", tokens["node-a"], `{"requestId":"`+requestID+`","action":"APPROVE"}`)
	if replayedVote.Code != http.StatusConflict {
		t.Fatalf("duplicate vote was not rejected: status=%d body=%s", replayedVote.Code, replayedVote.Body.String())
	}
	secondAdminVote := authDiscoveryCall(t, handleApproveJoin, http.MethodPost, "/api/channels/approve-join", "node-b", "NodeB", tokens["node-b"], `{"requestId":"`+requestID+`","action":"APPROVE"}`)
	if secondAdminVote.Code != http.StatusOK || decodeAuthStatus(t, secondAdminVote) != "APPROVED" {
		t.Fatalf("configured admin consensus failed: status=%d body=%s", secondAdminVote.Code, secondAdminVote.Body.String())
	}
	channel := registry.networks["consortium"]
	if !sameAdminSet(channel.Admins, []string{"NodeA", "NodeB"}) || len(channel.Members) != 3 || !containsAdmin(channel.Members, "NodeC") {
		t.Fatalf("joined org did not remain a member separate from admins: admins=%v members=%v", channel.Admins, channel.Members)
	}

	wrongStatus := authDiscoveryCall(t, handleJoinStatus, http.MethodGet, "/api/channels/join-status?requestId="+requestID, "node-a", "NodeA", tokens["node-a"], "")
	if wrongStatus.Code != http.StatusNotFound {
		t.Fatalf("another node read the join status: status=%d", wrongStatus.Code)
	}
	requesterStatus := authDiscoveryCall(t, handleJoinStatus, http.MethodGet, "/api/channels/join-status?requestId="+requestID, "node-c", "NodeC", tokens["node-c"], "")
	if requesterStatus.Code != http.StatusOK || decodeAuthStatus(t, requesterStatus) != "APPROVED" {
		t.Fatalf("requester could not verify join result: status=%d body=%s", requesterStatus.Code, requesterStatus.Body.String())
	}
}

func TestHeartbeatCannotImplicitlyRegisterChannel(t *testing.T) {
	oldRegistry := registry
	registry = &Registry{
		nodes:        make(map[string]*NodeInfo),
		networks:     make(map[string]*NetworkInfo),
		joinRequests: make(map[string]*JoinRequest),
		authRequests: make(map[string]*AuthRequest),
	}
	t.Cleanup(func() { registry = oldRegistry })

	tokensDir := t.TempDir()
	t.Setenv("IPS_AUTH_NODE_TOKENS", tokensDir)
	t.Setenv("DISCOVERY_NODE_ORGS", "node-a=NodeA")
	token := "node-a-internal-token-longer-than-32-bytes"
	writeNodeToken(t, tokensDir, "node-a", token)
	body := `{"nodeId":"node-a","orgName":"NodeA","state":"CHANNEL_CREATOR","channelName":"unregistered"}`
	response := authDiscoveryCall(t, handleHeartbeat, http.MethodPost, "/api/nodes/heartbeat", "node-a", "NodeA", token, body)
	if response.Code != http.StatusOK {
		t.Fatalf("valid heartbeat failed: status=%d body=%s", response.Code, response.Body.String())
	}
	if len(registry.networks) != 0 {
		t.Fatalf("heartbeat implicitly registered a channel: %+v", registry.networks)
	}
}

func TestAdmittedNodesBecomeChannelAdminsWhenEnabled(t *testing.T) {
	oldRegistry := registry
	registry = &Registry{
		nodes:        make(map[string]*NodeInfo),
		networks:     make(map[string]*NetworkInfo),
		joinRequests: make(map[string]*JoinRequest),
		authRequests: make(map[string]*AuthRequest),
	}
	t.Cleanup(func() { registry = oldRegistry })

	tokensDir := t.TempDir()
	t.Setenv("IPS_AUTH_NODE_TOKENS", tokensDir)
	t.Setenv("DISCOVERY_NODE_ORGS", "node-a=NodeA,node-b=NodeB,node-c=NodeC")
	t.Setenv("DISCOVERY_CHANNEL_ADMINS", "NodeA")
	t.Setenv("DISCOVERY_ADMITTED_NODES_BECOME_ADMINS", "true")
	tokens := map[string]string{
		"node-a": "node-a-internal-token-longer-than-32-bytes",
		"node-b": "node-b-internal-token-longer-than-32-bytes",
		"node-c": "node-c-internal-token-longer-than-32-bytes",
	}
	for nodeID, token := range tokens {
		writeNodeToken(t, tokensDir, nodeID, token)
	}

	reg := authDiscoveryCall(t, handleRegisterNetwork, http.MethodPost, "/api/networks/register", "node-a", "NodeA", tokens["node-a"], `{"channelName":"consortium","bootstrapOrg":"NodeA"}`)
	if reg.Code != http.StatusOK {
		t.Fatalf("founder network register status=%d body=%s", reg.Code, reg.Body.String())
	}

	joinB := authDiscoveryCall(t, handleRequestJoin, http.MethodPost, "/api/channels/request-join", "node-b", "NodeB", tokens["node-b"], `{"channelName":"consortium","requesterOrg":"NodeB"}`)
	if joinB.Code != http.StatusOK || decodeAuthStatus(t, joinB) != "PENDING" {
		t.Fatalf("node-b join should be pending: status=%d body=%s", joinB.Code, joinB.Body.String())
	}
	var joinBBody map[string]any
	_ = json.Unmarshal(joinB.Body.Bytes(), &joinBBody)
	reqBID, _ := joinBBody["requestId"].(string)
	voteAB := authDiscoveryCall(t, handleApproveJoin, http.MethodPost, "/api/channels/approve-join", "node-a", "NodeA", tokens["node-a"], `{"requestId":"`+reqBID+`","action":"APPROVE"}`)
	if voteAB.Code != http.StatusOK || decodeAuthStatus(t, voteAB) != "APPROVED" {
		t.Fatalf("node-a approval for node-b failed: status=%d body=%s", voteAB.Code, voteAB.Body.String())
	}
	if !sameAdminSet(registry.networks["consortium"].Admins, []string{"NodeA", "NodeB"}) {
		t.Fatalf("node-b was not promoted to channel admin: %+v", registry.networks["consortium"].Admins)
	}

	joinC := authDiscoveryCall(t, handleRequestJoin, http.MethodPost, "/api/channels/request-join", "node-c", "NodeC", tokens["node-c"], `{"channelName":"consortium","requesterOrg":"NodeC"}`)
	if joinC.Code != http.StatusOK || decodeAuthStatus(t, joinC) != "PENDING" {
		t.Fatalf("node-c join should be pending: status=%d body=%s", joinC.Code, joinC.Body.String())
	}
	var joinCBody map[string]any
	_ = json.Unmarshal(joinC.Body.Bytes(), &joinCBody)
	reqCID, _ := joinCBody["requestId"].(string)
	voteAC := authDiscoveryCall(t, handleApproveJoin, http.MethodPost, "/api/channels/approve-join", "node-a", "NodeA", tokens["node-a"], `{"requestId":"`+reqCID+`","action":"APPROVE"}`)
	if voteAC.Code != http.StatusOK || decodeAuthStatus(t, voteAC) != "PENDING" {
		t.Fatalf("node-c should remain pending after only 1 of 2 votes: status=%d body=%s", voteAC.Code, voteAC.Body.String())
	}
	voteBC := authDiscoveryCall(t, handleApproveJoin, http.MethodPost, "/api/channels/approve-join", "node-b", "NodeB", tokens["node-b"], `{"requestId":"`+reqCID+`","action":"APPROVE"}`)
	if voteBC.Code != http.StatusOK || decodeAuthStatus(t, voteBC) != "APPROVED" {
		t.Fatalf("node-c did not approve after both existing nodes voted: status=%d body=%s", voteBC.Code, voteBC.Body.String())
	}
	if !sameAdminSet(registry.networks["consortium"].Admins, []string{"NodeA", "NodeB", "NodeC"}) {
		t.Fatalf("node-c was not promoted to channel admin: %+v", registry.networks["consortium"].Admins)
	}
}

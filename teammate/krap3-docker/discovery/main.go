package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type NodeInfo struct {
	NodeID          string    `json:"nodeId"`
	NodeHost        string    `json:"nodeHost"`
	OrgName         string    `json:"orgName"`
	MSPId           string    `json:"mspId"`
	Domain          string    `json:"domain"`
	PeerEndpoint    string    `json:"peerEndpoint"`
	OrdererEndpoint string    `json:"ordererEndpoint"`
	WebEndpoint     string    `json:"webEndpoint"`
	HostPort        string    `json:"hostPort"`
	State           string    `json:"state"`
	ChannelName     string    `json:"channelName"`
	ChaincodeID     string    `json:"chaincodeId"`
	LastHeartbeat   time.Time `json:"lastHeartbeat"`
	IsOnline        bool      `json:"isOnline"`
}

type JoinRequest struct {
	RequestID         string          `json:"requestId"`
	ChannelName       string          `json:"channelName"`
	RequesterOrg      string          `json:"requesterOrg"`
	RequesterNodeID   string          `json:"requesterNodeId"`
	RequesterEndpoint string          `json:"requesterEndpoint"`
	RequiredAdmins    []string        `json:"requiredAdmins"`
	Status            string          `json:"status"` // "PENDING", "APPROVED", "REJECTED"
	Approvals         map[string]bool `json:"approvals"` // adminOrg -> true
	Rejections        map[string]bool `json:"rejections"` // adminOrg -> true
	RequiredApprovals int             `json:"requiredApprovals"`
	CurrentApprovals  int             `json:"currentApprovals"`
	CreatedAt         time.Time       `json:"createdAt"`
	UpdatedAt         time.Time       `json:"updatedAt"`
	PreferredGateway  string          `json:"preferredGateway"`
}

type NetworkInfo struct {
	ChannelName      string        `json:"channelName"`
	Description      string        `json:"description"`
	BootstrapNode    string        `json:"bootstrapNode"`
	BootstrapOrg     string        `json:"bootstrapOrg"`
	Admins           []string      `json:"admins"`
	Members          []string      `json:"members"`
	ChaincodeID      string        `json:"chaincodeId"`
	CreatedAt        time.Time     `json:"createdAt"`
	ActiveNodes      []NodeInfo    `json:"activeNodes"`
	PreferredGateway string        `json:"preferredGateway"`
	MemberCount      int           `json:"memberCount"`
	PendingRequests  []JoinRequest `json:"pendingRequests"`
}

type ChannelAlert struct {
	EventID         string `json:"eventId"`
	ChannelName     string `json:"channelName"`
	OriginNodeID    string `json:"originNodeId"`
	OriginOrg       string `json:"originOrg"`
	DetectionSource string `json:"detectionSource"`
	SignatureID     int    `json:"signatureId"`
	AttackType      string `json:"attackType"`
	SourceIP        string `json:"sourceIp"`
	SourcePort      int    `json:"sourcePort"`
	DestinationIP   string `json:"destinationIp"`
	DestinationPort int    `json:"destinationPort"`
	Protocol        string `json:"protocol"`
	FabricTxID      string `json:"fabricTxId"`
	Timestamp       string `json:"timestamp"`
}

type Registry struct {
	mu            sync.RWMutex
	nodes         map[string]*NodeInfo
	networks      map[string]*NetworkInfo
	joinRequests  map[string]*JoinRequest
	authRequests  map[string]*AuthRequest
	channelAlerts []*ChannelAlert
}

var registry = &Registry{
	nodes:        make(map[string]*NodeInfo),
	networks:     make(map[string]*NetworkInfo),
	joinRequests: make(map[string]*JoinRequest),
	authRequests: make(map[string]*AuthRequest),
}

type discoverySnapshot struct {
	Networks      map[string]*NetworkInfo  `json:"networks"`
	JoinRequests  map[string]*JoinRequest  `json:"joinRequests"`
	AuthRequests  map[string]*AuthRequest  `json:"authRequests"`
	ChannelAlerts []*ChannelAlert          `json:"channelAlerts,omitempty"`
}

func saveDiscoveryStateLocked() {
	stateFile := strings.TrimSpace(os.Getenv("DISCOVERY_STATE_FILE"))
	if stateFile == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(stateFile), 0o755); err != nil {
		log.Printf("[Discovery] Failed to create state dir: %v", err)
		return
	}
	snap := discoverySnapshot{
		Networks:      registry.networks,
		JoinRequests:  registry.joinRequests,
		AuthRequests:  registry.authRequests,
		ChannelAlerts: registry.channelAlerts,
	}
	payload, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		log.Printf("[Discovery] Failed to marshal state: %v", err)
		return
	}
	tmpFile := stateFile + ".tmp"
	if err := os.WriteFile(tmpFile, payload, 0o600); err != nil {
		log.Printf("[Discovery] Failed to write state temp file: %v", err)
		return
	}
	if err := os.Rename(tmpFile, stateFile); err != nil {
		log.Printf("[Discovery] Failed to persist state: %v", err)
	}
}

func loadDiscoveryState() {
	stateFile := strings.TrimSpace(os.Getenv("DISCOVERY_STATE_FILE"))
	if stateFile == "" {
		return
	}
	data, err := os.ReadFile(stateFile)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("[Discovery] Could not read persisted state %s: %v", stateFile, err)
		}
		return
	}
	var snap discoverySnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		log.Printf("[Discovery] Invalid persisted state %s: %v", stateFile, err)
		return
	}
	registry.mu.Lock()
	defer registry.mu.Unlock()
	if snap.Networks != nil {
		registry.networks = snap.Networks
	}
	if snap.JoinRequests != nil {
		registry.joinRequests = snap.JoinRequests
	}
	if snap.AuthRequests != nil {
		registry.authRequests = snap.AuthRequests
	}
	if snap.ChannelAlerts != nil {
		registry.channelAlerts = snap.ChannelAlerts
	}
	log.Printf("[Discovery] Restored persisted state: %d network(s), %d join request(s), %d auth request(s)",
		len(registry.networks), len(registry.joinRequests), len(registry.authRequests))
}

func getEnv(key, fallback string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}
	return fallback
}

func jsonResponse(w http.ResponseWriter, code int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(data)
}

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusOK)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonResponse(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}

	var node NodeInfo
	if err := json.NewDecoder(r.Body).Decode(&node); err != nil {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "Invalid body"})
		return
	}
	nodeID, authenticatedOrg, ok := authenticatedDiscoveryNode(r)
	if !ok || !strings.EqualFold(node.NodeID, nodeID) || !strings.EqualFold(node.OrgName, authenticatedOrg) {
		jsonResponse(w, http.StatusUnauthorized, map[string]string{"error": "node_unauthorized", "message": "A provisioned node identity matching this heartbeat is required."})
		return
	}

	if node.NodeID == "" {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "nodeId is required"})
		return
	}

	node.LastHeartbeat = time.Now()
	node.IsOnline = true

	registry.mu.Lock()
	defer registry.mu.Unlock()

	registry.nodes[node.NodeID] = &node

	jsonResponse(w, http.StatusOK, map[string]interface{}{"success": true, "message": "Heartbeat recorded"})
}

func handleRegisterNetwork(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonResponse(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	_, authenticatedOrg, ok := authenticatedDiscoveryNode(r)
	if !ok {
		jsonResponse(w, http.StatusUnauthorized, map[string]string{"error": "node_unauthorized", "message": "A provisioned node identity is required."})
		return
	}

	var netReq NetworkInfo
	if err := json.NewDecoder(r.Body).Decode(&netReq); err != nil {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "Invalid body"})
		return
	}

	netReq.ChannelName = strings.TrimSpace(netReq.ChannelName)
	netReq.BootstrapOrg = strings.TrimSpace(netReq.BootstrapOrg)
	if netReq.ChannelName == "" || len(netReq.ChannelName) > 128 {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "channelName is required"})
		return
	}
	if !strings.EqualFold(netReq.BootstrapOrg, authenticatedOrg) {
		jsonResponse(w, http.StatusForbidden, map[string]string{"error": "bootstrap_org_mismatch", "message": "Only the authenticated bootstrap organization may register this channel."})
		return
	}
	configuredAdmins, configured := configuredChannelAdmins(authenticatedOrg)
	if !configured {
		jsonResponse(w, http.StatusServiceUnavailable, map[string]string{"error": "channel_admins_unconfigured", "message": "The channel-admin organizations must be provisioned and include the authenticated bootstrap organization."})
		return
	}
	netReq.Admins = configuredAdmins
	netReq.Members = append([]string(nil), configuredAdmins...)

	registry.mu.Lock()
	defer registry.mu.Unlock()
	if existing := findAuthNetwork(netReq.ChannelName); existing != nil {
		if strings.EqualFold(existing.BootstrapOrg, authenticatedOrg) && sameAdminSet(existing.Admins, configuredAdmins) {
			jsonResponse(w, http.StatusOK, map[string]interface{}{"success": true, "network": existing})
			return
		}
		jsonResponse(w, http.StatusConflict, map[string]string{"error": "channel_already_registered", "message": "The existing channel admin configuration cannot be replaced."})
		return
	}

	if netReq.CreatedAt.IsZero() {
		netReq.CreatedAt = time.Now()
	}
	if netReq.PreferredGateway == "" {
		netReq.PreferredGateway = netReq.BootstrapNode
	}

	registry.networks[netReq.ChannelName] = &netReq
	saveDiscoveryStateLocked()
	log.Printf("[Discovery] Network registered: %s by %s (Admins: %v, Gateway: %s)", netReq.ChannelName, netReq.BootstrapOrg, netReq.Admins, netReq.PreferredGateway)

	jsonResponse(w, http.StatusOK, map[string]interface{}{"success": true, "network": netReq})
}

func handleRequestJoin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonResponse(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	nodeID, authenticatedOrg, ok := authenticatedDiscoveryNode(r)
	if !ok {
		jsonResponse(w, http.StatusUnauthorized, map[string]string{"error": "node_unauthorized", "message": "A provisioned node identity is required."})
		return
	}

	var req struct {
		ChannelName       string `json:"channelName"`
		RequesterOrg      string `json:"requesterOrg"`
		RequesterNodeID   string `json:"requesterNodeId"`
		RequesterEndpoint string `json:"requesterEndpoint"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "Invalid body"})
		return
	}

	req.ChannelName = strings.TrimSpace(req.ChannelName)
	req.RequesterOrg = strings.TrimSpace(req.RequesterOrg)
	if req.ChannelName == "" || (req.RequesterOrg != "" && !strings.EqualFold(req.RequesterOrg, authenticatedOrg)) {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "channelName is required and requesterOrg must match the authenticated node"})
		return
	}
	req.RequesterOrg = authenticatedOrg
	req.RequesterNodeID = nodeID

	registry.mu.Lock()
	defer registry.mu.Unlock()

	net := findAuthNetwork(req.ChannelName)
	if net == nil {
		jsonResponse(w, http.StatusNotFound, map[string]string{"error": fmt.Sprintf("Channel '%s' does not exist in discovery registry", req.ChannelName)})
		return
	}
	req.ChannelName = net.ChannelName

	// Ensure admins exist
	if len(net.Admins) == 0 {
		net.Admins = []string{net.BootstrapOrg}
	}

	// If requester is already an admin, immediately approve
	for _, admin := range net.Admins {
		if strings.EqualFold(admin, req.RequesterOrg) {
			jsonResponse(w, http.StatusOK, map[string]interface{}{
				"success": true,
				"status":  "APPROVED",
				"message": "Organization is already an authorized admin of this channel.",
				"gateway": net.PreferredGateway,
			})
			return
		}
	}

	// Check if there is already a pending or approved request
	for _, existing := range registry.joinRequests {
		if existing.ChannelName == req.ChannelName && strings.EqualFold(existing.RequesterOrg, req.RequesterOrg) {
			if existing.Status == "PENDING" {
				existing.CurrentApprovals = len(existing.Approvals)
				jsonResponse(w, http.StatusOK, map[string]interface{}{
					"success":   true,
					"status":    existing.Status,
					"requestId": existing.RequestID,
					"message":   "Existing join request awaiting admin consensus.",
					"request":   existing,
				})
				return
			}
			if existing.Status == "APPROVED" {
				jsonResponse(w, http.StatusOK, map[string]interface{}{"success": true, "status": "APPROVED", "gateway": existing.PreferredGateway, "request": existing})
				return
			}
		}
	}

	requiredAdmins := uniqueAdminNames(net.Admins)
	if len(requiredAdmins) == 0 && strings.TrimSpace(net.BootstrapOrg) != "" {
		requiredAdmins = []string{strings.TrimSpace(net.BootstrapOrg)}
	}
	if len(requiredAdmins) == 0 {
		jsonResponse(w, http.StatusServiceUnavailable, map[string]string{"error": "channel_admins_unavailable", "message": "The channel has no configured admins."})
		return
	}
	reqID := fmt.Sprintf("req-%s-%d", nodeID, time.Now().UnixNano())
	joinReq := &JoinRequest{
		RequestID:         reqID,
		ChannelName:       req.ChannelName,
		RequesterOrg:      req.RequesterOrg,
		RequesterNodeID:   req.RequesterNodeID,
		RequesterEndpoint: req.RequesterEndpoint,
		RequiredAdmins:    requiredAdmins,
		Status:            "PENDING",
		Approvals:         make(map[string]bool),
		Rejections:        make(map[string]bool),
		RequiredApprovals: len(net.Admins),
		CurrentApprovals:  0,
		CreatedAt:         time.Now(),
		UpdatedAt:         time.Now(),
		PreferredGateway:  net.PreferredGateway,
	}

	registry.joinRequests[reqID] = joinReq
	saveDiscoveryStateLocked()
	log.Printf("[Discovery-Consensus] New join request %s from %s for channel '%s' (Required admin approvals: %d)",
		reqID, req.RequesterOrg, req.ChannelName, joinReq.RequiredApprovals)

	jsonResponse(w, http.StatusOK, map[string]interface{}{
		"success":   true,
		"status":    "PENDING",
		"requestId": reqID,
		"message":   fmt.Sprintf("Join request submitted. Requires consensus from %d channel admin(s).", joinReq.RequiredApprovals),
		"request":   joinReq,
	})
}

func handleListJoinRequests(w http.ResponseWriter, r *http.Request) {
	_, authenticatedOrg, ok := authenticatedDiscoveryNode(r)
	if !ok {
		jsonResponse(w, http.StatusUnauthorized, map[string]string{"error": "node_unauthorized", "message": "A provisioned node identity is required."})
		return
	}
	registry.mu.RLock()
	defer registry.mu.RUnlock()

	channelFilter := r.URL.Query().Get("channel")

	var result []JoinRequest
	for _, req := range registry.joinRequests {
		if channelFilter != "" && req.ChannelName != channelFilter {
			continue
		}
		if req.Status != "PENDING" || !containsAdmin(req.RequiredAdmins, authenticatedOrg) {
			continue
		}

		reqCopy := *req
		reqCopy.RequiredAdmins = append([]string(nil), req.RequiredAdmins...)
		reqCopy.CurrentApprovals = len(req.Approvals)
		result = append(result, reqCopy)
	}

	sort.Slice(result, func(i, j int) bool {
		return result[i].CreatedAt.After(result[j].CreatedAt)
	})

	jsonResponse(w, http.StatusOK, map[string]interface{}{"success": true, "requests": result})
}

func handleApproveJoin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonResponse(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	_, authenticatedOrg, ok := authenticatedDiscoveryNode(r)
	if !ok {
		jsonResponse(w, http.StatusUnauthorized, map[string]string{"error": "node_unauthorized", "message": "A provisioned node identity is required."})
		return
	}

	var vote struct {
		RequestID string `json:"requestId"`
		Action    string `json:"action"` // "APPROVE" or "REJECT"
	}
	if err := json.NewDecoder(r.Body).Decode(&vote); err != nil {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "Invalid body"})
		return
	}

	vote.RequestID = strings.TrimSpace(vote.RequestID)
	vote.Action = strings.ToUpper(strings.TrimSpace(vote.Action))
	if vote.RequestID == "" || (vote.Action != "APPROVE" && vote.Action != "REJECT") {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_vote", "message": "requestId and a valid action are required."})
		return
	}

	registry.mu.Lock()
	defer registry.mu.Unlock()

	req, exists := registry.joinRequests[vote.RequestID]
	if !exists {
		jsonResponse(w, http.StatusNotFound, map[string]string{"error": "Join request not found"})
		return
	}

	net, exists := registry.networks[req.ChannelName]
	if !exists {
		jsonResponse(w, http.StatusNotFound, map[string]string{"error": "Associated channel not found"})
		return
	}

	adminOrg := canonicalAdminName(req.RequiredAdmins, authenticatedOrg)
	if adminOrg == "" {
		jsonResponse(w, http.StatusForbidden, map[string]string{
			"error": fmt.Sprintf("Organization '%s' is not a configured admin for this join request", authenticatedOrg),
		})
		return
	}
	if req.Status != "PENDING" {
		jsonResponse(w, http.StatusConflict, map[string]string{"error": "approval_finalized", "message": "This join request already has a final decision."})
		return
	}
	if req.Approvals[adminOrg] || req.Rejections[adminOrg] {
		jsonResponse(w, http.StatusConflict, map[string]string{"error": "vote_already_recorded", "message": "This admin organization has already voted."})
		return
	}

	req.UpdatedAt = time.Now()

	if vote.Action == "APPROVE" {
		req.Approvals[adminOrg] = true
		req.CurrentApprovals = len(req.Approvals)

		log.Printf("[Discovery-Consensus] Admin '%s' APPROVED request %s (%d/%d required approvals)",
			adminOrg, req.RequestID, len(req.Approvals), req.RequiredApprovals)

		// Check consensus: all admins approved
		allApproved := len(req.RequiredAdmins) > 0
		for _, requiredAdmin := range req.RequiredAdmins {
			if !req.Approvals[requiredAdmin] {
				allApproved = false
				break
			}
		}
		if allApproved {
			req.Status = "APPROVED"
			if !containsAdmin(net.Members, req.RequesterOrg) {
				net.Members = append(net.Members, req.RequesterOrg)
			}
			if strings.EqualFold(strings.TrimSpace(os.Getenv("DISCOVERY_ADMITTED_NODES_BECOME_ADMINS")), "true") {
				if !containsAdmin(net.Admins, req.RequesterOrg) {
					net.Admins = append(net.Admins, req.RequesterOrg)
				}
			}
			log.Printf("🎉 [Discovery-Consensus] Consensus REACHED for %s to join '%s'! Status: APPROVED",
				req.RequesterOrg, req.ChannelName)
		}
	} else if vote.Action == "REJECT" {
		req.Rejections[adminOrg] = true
		req.Status = "REJECTED"
		req.CurrentApprovals = len(req.Approvals)
		log.Printf("[Discovery-Consensus] Admin '%s' REJECTED request %s", adminOrg, req.RequestID)
	}
	saveDiscoveryStateLocked()

	jsonResponse(w, http.StatusOK, map[string]interface{}{
		"success":          true,
		"status":           req.Status,
		"currentApprovals": len(req.Approvals),
		"required":         req.RequiredApprovals,
		"request":          req,
	})
}

func handleJoinStatus(w http.ResponseWriter, r *http.Request) {
	nodeID, authenticatedOrg, ok := authenticatedDiscoveryNode(r)
	if !ok {
		jsonResponse(w, http.StatusUnauthorized, map[string]string{"error": "node_unauthorized", "message": "A provisioned node identity is required."})
		return
	}
	registry.mu.RLock()
	defer registry.mu.RUnlock()

	reqID := r.URL.Query().Get("requestId")
	channelName := r.URL.Query().Get("channel")
	orgName := r.URL.Query().Get("orgName")

	if reqID != "" {
		if req, exists := registry.joinRequests[reqID]; exists {
			if req.RequesterNodeID != nodeID || !strings.EqualFold(req.RequesterOrg, authenticatedOrg) {
				jsonResponse(w, http.StatusNotFound, map[string]string{"error": "Join request not found"})
				return
			}
			reqCopy := *req
			reqCopy.CurrentApprovals = len(req.Approvals)
			jsonResponse(w, http.StatusOK, reqCopy)
			return
		}
	}

	if channelName != "" && orgName != "" {
		if !strings.EqualFold(orgName, authenticatedOrg) {
			jsonResponse(w, http.StatusNotFound, map[string]string{"error": "Join request not found"})
			return
		}
		for _, req := range registry.joinRequests {
			if req.ChannelName == channelName && strings.EqualFold(req.RequesterOrg, authenticatedOrg) && req.RequesterNodeID == nodeID {
				reqCopy := *req
				reqCopy.CurrentApprovals = len(req.Approvals)
				jsonResponse(w, http.StatusOK, reqCopy)
				return
			}
		}
	}

	jsonResponse(w, http.StatusNotFound, map[string]string{"error": "Join request not found"})
}

func handleListNodes(w http.ResponseWriter, r *http.Request) {
	registry.mu.RLock()
	defer registry.mu.RUnlock()

	now := time.Now()
	list := make([]NodeInfo, 0, len(registry.nodes))
	for _, n := range registry.nodes {
		nodeCopy := *n
		nodeCopy.IsOnline = now.Sub(nodeCopy.LastHeartbeat) < 45*time.Second
		list = append(list, nodeCopy)
	}

	sort.Slice(list, func(i, j int) bool {
		return list[i].NodeID < list[j].NodeID
	})

	jsonResponse(w, http.StatusOK, list)
}

func handleListNetworks(w http.ResponseWriter, r *http.Request) {
	registry.mu.RLock()
	defer registry.mu.RUnlock()

	now := time.Now()
	list := make([]NetworkInfo, 0, len(registry.networks))

	for _, net := range registry.networks {
		netCopy := *net
		var activeNodes []NodeInfo

		for _, node := range registry.nodes {
			isOnline := now.Sub(node.LastHeartbeat) < 45*time.Second
			if node.ChannelName == net.ChannelName && isOnline {
				nodeCopy := *node
				nodeCopy.IsOnline = true
				activeNodes = append(activeNodes, nodeCopy)
			}
		}

		sort.Slice(activeNodes, func(i, j int) bool {
			return activeNodes[i].NodeID < activeNodes[j].NodeID
		})

		netCopy.ActiveNodes = activeNodes
		netCopy.MemberCount = len(activeNodes)

		if len(activeNodes) > 0 && netCopy.PreferredGateway == "" {
			netCopy.PreferredGateway = activeNodes[0].WebEndpoint
		}

		var pending []JoinRequest
		for _, jr := range registry.joinRequests {
			if jr.ChannelName == net.ChannelName && jr.Status == "PENDING" {
				jrCopy := *jr
				jrCopy.CurrentApprovals = len(jr.Approvals)
				pending = append(pending, jrCopy)
			}
		}
		netCopy.PendingRequests = pending

		list = append(list, netCopy)
	}

	sort.Slice(list, func(i, j int) bool {
		return list[i].ChannelName < list[j].ChannelName
	})

	jsonResponse(w, http.StatusOK, list)
}

func handleSummary(w http.ResponseWriter, r *http.Request) {
	registry.mu.RLock()
	defer registry.mu.RUnlock()

	now := time.Now()
	onlineNodes := 0
	totalNodes := len(registry.nodes)
	for _, n := range registry.nodes {
		if now.Sub(n.LastHeartbeat) < 45*time.Second {
			onlineNodes++
		}
	}

	networksCount := len(registry.networks)
	pendingRequestsCount := 0
	for _, jr := range registry.joinRequests {
		if jr.Status == "PENDING" {
			pendingRequestsCount++
		}
	}

	jsonResponse(w, http.StatusOK, map[string]interface{}{
		"totalNetworks":        networksCount,
		"totalNodes":           totalNodes,
		"onlineNodes":          onlineNodes,
		"pendingJoinConsensus": pendingRequestsCount,
		"timestamp":            now.Format(time.RFC3339),
	})
}

func main() {
	loadDiscoveryState()
	port := getEnv("PORT", "8090")
	rootDir, err := os.Getwd()
	if err != nil {
		rootDir = "."
	}

	mux := http.NewServeMux()

	// REST APIs
	mux.HandleFunc("/api/nodes/heartbeat", handleHeartbeat)
	mux.HandleFunc("/api/nodes/register", handleHeartbeat)
	mux.HandleFunc("/api/nodes", handleListNodes)
	mux.HandleFunc("/api/networks/register", handleRegisterNetwork)
	mux.HandleFunc("/api/networks", handleListNetworks)
	mux.HandleFunc("/api/summary", handleSummary)

	// Channel Consensus Join APIs
	mux.HandleFunc("/api/channels/request-join", handleRequestJoin)
	mux.HandleFunc("/api/channels/join-requests", handleListJoinRequests)
	mux.HandleFunc("/api/channels/approve-join", handleApproveJoin)
	mux.HandleFunc("/api/channels/join-status", handleJoinStatus)

	// Email-account approval requests are coordinated by configured channel admins.
	mux.HandleFunc("/api/auth/requests", handleAuthRequest)
	mux.HandleFunc("/api/auth/requests/status", handleAuthRequestStatus)
	mux.HandleFunc("/api/auth/requests/pending", handleAuthPendingRequests)
	mux.HandleFunc("/api/auth/requests/vote", handleAuthVote)
	mux.HandleFunc("/api/channels/events", handleChannelEvents)

	// Web Dashboard
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		discoveryFile := filepath.Join(rootDir, "web", "discovery.html")
		if _, err := os.Stat(discoveryFile); os.IsNotExist(err) {
			discoveryFile = filepath.Join(rootDir, "discovery.html")
		}
		http.ServeFile(w, r, discoveryFile)
	})

	log.Println("==========================================================================")
	log.Printf("🧭 Fabric Network Discovery Registry running on port %s", port)
	log.Printf("👉 Discovery Dashboard: http://localhost:%s", port)
	log.Println("==========================================================================")

	addr := ":" + port
	if err := http.ListenAndServe(addr, corsMiddleware(mux)); err != nil {
		log.Fatalf("Discovery server failed: %v", err)
	}
}

func orgInChannel(net *NetworkInfo, org string) bool {
	return containsAdmin(net.Admins, org) || containsAdmin(net.Members, org)
}

func handleChannelEvents(w http.ResponseWriter, r *http.Request) {
	nodeID, authenticatedOrg, ok := authenticatedDiscoveryNode(r)
	if !ok {
		jsonResponse(w, http.StatusUnauthorized, map[string]string{"error": "node_unauthorized", "message": "A provisioned node identity is required."})
		return
	}
	switch r.Method {
	case http.MethodGet:
		registry.mu.RLock()
		defer registry.mu.RUnlock()
		visible := make([]*ChannelAlert, 0, len(registry.channelAlerts))
		for _, alert := range registry.channelAlerts {
			if alert == nil {
				continue
			}
			if alert.ChannelName == "" {
				for _, net := range registry.networks {
					if orgInChannel(net, authenticatedOrg) && orgInChannel(net, alert.OriginOrg) {
						visible = append(visible, alert)
						break
					}
				}
				continue
			}
			if net := findAuthNetwork(alert.ChannelName); net != nil && orgInChannel(net, authenticatedOrg) {
				visible = append(visible, alert)
			}
		}
		jsonResponse(w, http.StatusOK, map[string]any{"success": true, "events": visible})
	case http.MethodPost:
		var incoming ChannelAlert
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&incoming); err != nil {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
			return
		}
		incoming.EventID = strings.TrimSpace(incoming.EventID)
		incoming.AttackType = strings.TrimSpace(incoming.AttackType)
		if incoming.EventID == "" || incoming.AttackType == "" {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "eventId and attackType are required"})
			return
		}
		incoming.OriginNodeID = nodeID
		incoming.OriginOrg = authenticatedOrg
		registry.mu.Lock()
		defer registry.mu.Unlock()
		allowed := false
		if incoming.ChannelName != "" {
			if net := findAuthNetwork(incoming.ChannelName); net != nil && orgInChannel(net, authenticatedOrg) {
				allowed = true
				incoming.ChannelName = net.ChannelName
			}
		} else {
			for _, net := range registry.networks {
				if orgInChannel(net, authenticatedOrg) {
					allowed = true
					incoming.ChannelName = net.ChannelName
					break
				}
			}
		}
		if !allowed {
			jsonResponse(w, http.StatusForbidden, map[string]string{"error": "channel_membership_required"})
			return
		}
		for _, existing := range registry.channelAlerts {
			if existing != nil && existing.EventID == incoming.EventID {
				jsonResponse(w, http.StatusOK, map[string]any{"success": true, "duplicate": true})
				return
			}
		}
		registry.channelAlerts = append([]*ChannelAlert{&incoming}, registry.channelAlerts...)
		if len(registry.channelAlerts) > 200 {
			registry.channelAlerts = registry.channelAlerts[:200]
		}
		saveDiscoveryStateLocked()
		jsonResponse(w, http.StatusCreated, map[string]any{"success": true, "event": incoming})
	default:
		jsonResponse(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
	}
}

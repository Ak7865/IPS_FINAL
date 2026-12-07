package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type AuthRequest struct {
	RequestID  string          `json:"requestId"`
	Email      string          `json:"email"`
	OrgName    string          `json:"orgName"`
	NodeID     string          `json:"nodeId"`
	Channel    string          `json:"requestedChannel"`
	Status     string          `json:"status"`
	Admins     []string        `json:"configuredAdmins"`
	Approvals  map[string]bool `json:"approvals"`
	Rejections map[string]bool `json:"rejections"`
	CreatedAt  time.Time       `json:"createdAt"`
	UpdatedAt  time.Time       `json:"updatedAt"`
}

const authRequestBodyLimit = 64 * 1024

func handleAuthRequest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonResponse(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed", "message": "Method not allowed."})
		return
	}
	nodeID, orgName, ok := authenticatedDiscoveryNode(r)
	if !ok {
		jsonResponse(w, http.StatusUnauthorized, map[string]string{"error": "node_unauthorized", "message": "A provisioned node identity is required."})
		return
	}
	var request struct {
		RequestID   string `json:"requestId"`
		Email       string `json:"email"`
		OrgName     string `json:"orgName"`
		ChannelName string `json:"channelName"`
	}
	if err := decodeAuthRequest(w, r, &request); err != nil {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_request", "message": "Email, organization, and channel are required."})
		return
	}
	request.Email = strings.ToLower(strings.TrimSpace(request.Email))
	request.OrgName = strings.TrimSpace(request.OrgName)
	request.ChannelName = strings.TrimSpace(request.ChannelName)
	if len(request.Email) > 254 || !strings.Contains(request.Email, "@") || strings.ContainsAny(request.Email, " \t\r\n") || request.ChannelName == "" || len(request.ChannelName) > 128 || !strings.EqualFold(request.OrgName, orgName) {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_request", "message": "Email, organization, or channel is invalid."})
		return
	}

	registry.mu.Lock()
	defer registry.mu.Unlock()
	network := findAuthNetwork(request.ChannelName)
	if network == nil || len(network.Admins) == 0 {
		jsonResponse(w, http.StatusForbidden, map[string]string{"error": "channel_admins_unavailable", "message": "The selected channel has no configured admin organizations."})
		return
	}
	if registry.authRequests == nil {
		registry.authRequests = make(map[string]*AuthRequest)
	}
	for _, existing := range registry.authRequests {
		if strings.EqualFold(existing.Email, request.Email) {
			if existing.NodeID == nodeID && strings.EqualFold(existing.Channel, request.ChannelName) {
				jsonResponse(w, http.StatusAccepted, map[string]any{"success": true, "status": existing.Status, "requestId": existing.RequestID})
				return
			}
			jsonResponse(w, http.StatusConflict, map[string]string{"error": "email_already_registered", "message": "This email already has an account request linked to an organization."})
			return
		}
	}
	requestID := strings.TrimSpace(request.RequestID)
	if requestID != "" {
		if !strings.HasPrefix(requestID, "req-") || len(requestID) > 128 {
			requestID = ""
		}
	}
	if requestID == "" {
		var err error
		requestID, err = newAuthRequestID(nodeID)
		if err != nil {
			jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": "request_id_failed", "message": "The approval request could not be created."})
			return
		}
	}
	admins := uniqueAdminNames(network.Admins)
	if len(admins) == 0 {
		jsonResponse(w, http.StatusForbidden, map[string]string{"error": "channel_admins_unavailable", "message": "The selected channel has no configured admin organizations."})
		return
	}
	now := time.Now().UTC()
	authRequest := &AuthRequest{
		RequestID: requestID,
		Email: request.Email,
		OrgName: orgName,
		NodeID: nodeID,
		Channel: network.ChannelName,
		Status: "PENDING",
		Admins: admins,
		Approvals: make(map[string]bool),
		Rejections: make(map[string]bool),
		CreatedAt: now,
		UpdatedAt: now,
	}
	registry.authRequests[requestID] = authRequest
	saveDiscoveryStateLocked()
	jsonResponse(w, http.StatusAccepted, map[string]any{"success": true, "status": authRequest.Status, "requestId": authRequest.RequestID})
}

func handleAuthRequestStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		jsonResponse(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed", "message": "Method not allowed."})
		return
	}
	nodeID, _, ok := authenticatedDiscoveryNode(r)
	if !ok {
		jsonResponse(w, http.StatusUnauthorized, map[string]string{"error": "node_unauthorized", "message": "A provisioned node identity is required."})
		return
	}
	requestID := strings.TrimSpace(r.URL.Query().Get("requestId"))
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	request := registry.authRequests[requestID]
	if request == nil || request.NodeID != nodeID {
		jsonResponse(w, http.StatusNotFound, map[string]string{"error": "request_not_found", "message": "Approval request was not found for this node."})
		return
	}
	jsonResponse(w, http.StatusOK, map[string]any{
		"requestId": request.RequestID,
		"channelName": request.Channel,
		"status": request.Status,
		"approvals": len(request.Approvals),
		"required": len(request.Admins),
		"rejections": len(request.Rejections),
	})
}

func handleAuthPendingRequests(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		jsonResponse(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed", "message": "Method not allowed."})
		return
	}
	_, orgName, ok := authenticatedDiscoveryNode(r)
	if !ok {
		jsonResponse(w, http.StatusUnauthorized, map[string]string{"error": "node_unauthorized", "message": "A provisioned node identity is required."})
		return
	}
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	requests := make([]*AuthRequest, 0)
	channels := make([]string, 0)
	for _, request := range registry.authRequests {
		if request.Status != "PENDING" || !containsAdmin(request.Admins, orgName) {
			continue
		}
		copyRequest := *request
		copyRequest.Admins = append([]string(nil), request.Admins...)
		copyRequest.Approvals = cloneVotes(request.Approvals)
		copyRequest.Rejections = cloneVotes(request.Rejections)
		requests = append(requests, &copyRequest)
		if !containsAdmin(channels, request.Channel) {
			channels = append(channels, request.Channel)
		}
	}
	jsonResponse(w, http.StatusOK, map[string]any{"success": true, "requests": requests, "adminChannels": channels})
}

func handleAuthVote(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonResponse(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed", "message": "Method not allowed."})
		return
	}
	_, orgName, ok := authenticatedDiscoveryNode(r)
	if !ok {
		jsonResponse(w, http.StatusUnauthorized, map[string]string{"error": "node_unauthorized", "message": "A provisioned node identity is required."})
		return
	}
	var vote struct {
		Email       string `json:"requestEmail"`
		ChannelName string `json:"channelName"`
		Action      string `json:"action"`
	}
	if err := decodeAuthRequest(w, r, &vote); err != nil {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_request", "message": "Email, channel, and action are required."})
		return
	}
	vote.Email = strings.ToLower(strings.TrimSpace(vote.Email))
	vote.ChannelName = strings.TrimSpace(vote.ChannelName)
	vote.Action = strings.ToUpper(strings.TrimSpace(vote.Action))
	if vote.Email == "" || vote.ChannelName == "" || (vote.Action != "APPROVE" && vote.Action != "REJECT") {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid_request", "message": "Email, channel, and action are required."})
		return
	}

	registry.mu.Lock()
	defer registry.mu.Unlock()
	var request *AuthRequest
	for _, candidate := range registry.authRequests {
		if strings.EqualFold(candidate.Email, vote.Email) && strings.EqualFold(candidate.Channel, vote.ChannelName) {
			request = candidate
			break
		}
	}
	if request == nil {
		jsonResponse(w, http.StatusNotFound, map[string]string{"error": "request_not_found", "message": "Pending account approval request was not found."})
		return
	}
	if request.Status != "PENDING" {
		jsonResponse(w, http.StatusConflict, map[string]string{"error": "approval_finalized", "message": "This account approval request already has a final decision."})
		return
	}
	if !containsAdmin(request.Admins, orgName) {
		jsonResponse(w, http.StatusForbidden, map[string]string{"error": "not_channel_admin", "message": "This organization is not a configured admin of the request channel."})
		return
	}
	adminOrg := canonicalAdminName(request.Admins, orgName)
	if adminOrg == "" {
		jsonResponse(w, http.StatusForbidden, map[string]string{"error": "not_channel_admin", "message": "This organization is not a configured admin of the request channel."})
		return
	}
	if request.Approvals[adminOrg] || request.Rejections[adminOrg] {
		jsonResponse(w, http.StatusConflict, map[string]string{"error": "vote_already_recorded", "message": "This admin organization has already voted."})
		return
	}
	request.UpdatedAt = time.Now().UTC()
	if vote.Action == "APPROVE" {
		request.Approvals[adminOrg] = true
		allApproved := true
		for _, admin := range request.Admins {
			if !request.Approvals[admin] {
				allApproved = false
				break
			}
		}
		if allApproved {
			request.Status = "APPROVED"
		}
	} else {
		request.Rejections[adminOrg] = true
		request.Status = "REJECTED"
	}
	saveDiscoveryStateLocked()
	jsonResponse(w, http.StatusOK, map[string]any{
		"success": true,
		"status": request.Status,
		"approvals": len(request.Approvals),
		"required": len(request.Admins),
		"rejections": len(request.Rejections),
	})
}

func authenticatedDiscoveryNode(r *http.Request) (string, string, bool) {
	nodeID := strings.TrimSpace(r.Header.Get("X-IPS-Node-ID"))
	orgName := strings.TrimSpace(r.Header.Get("X-IPS-Node-Org"))
	if nodeID == "" || orgName == "" || len(nodeID) > 63 || len(orgName) > 128 {
		return "", "", false
	}
	tokensDir := getEnv("IPS_AUTH_NODE_TOKENS", "/run/ips-auth-internal")
	tokenBytes, err := os.ReadFile(filepath.Join(tokensDir, nodeID+".token"))
	if err != nil {
		return "", "", false
	}
	expected := strings.TrimSpace(string(tokenBytes))
	presented := r.Header.Get("X-IPS-Internal-Token")
	if len(expected) < 32 || !equalSecret(expected, presented) {
		return "", "", false
	}
	configuredOrg := ""
	for _, entry := range strings.Split(os.Getenv("DISCOVERY_NODE_ORGS"), ",") {
		parts := strings.SplitN(strings.TrimSpace(entry), "=", 2)
		if len(parts) == 2 && strings.EqualFold(strings.TrimSpace(parts[0]), nodeID) {
			configuredOrg = strings.TrimSpace(parts[1])
			break
		}
	}
	if configuredOrg == "" || !strings.EqualFold(configuredOrg, orgName) {
		return "", "", false
	}
	return nodeID, configuredOrg, true
}

func decodeAuthRequest(w http.ResponseWriter, r *http.Request, target any) error {
	r.Body = http.MaxBytesReader(w, r.Body, authRequestBodyLimit)
	defer r.Body.Close()
	if err := json.NewDecoder(r.Body).Decode(target); err != nil && err != io.EOF {
		return err
	}
	return nil
}

func findAuthNetwork(channel string) *NetworkInfo {
	for key, network := range registry.networks {
		if strings.EqualFold(key, channel) || strings.EqualFold(network.ChannelName, channel) {
			return network
		}
	}
	return nil
}

func uniqueAdminNames(admins []string) []string {
	result := make([]string, 0, len(admins))
	for _, admin := range admins {
		admin = strings.TrimSpace(admin)
		if admin != "" && !containsAdmin(result, admin) {
			result = append(result, admin)
		}
	}
	return result
}

func configuredChannelAdmins(bootstrapOrg string) ([]string, bool) {
	admins := uniqueAdminNames(strings.Split(os.Getenv("DISCOVERY_CHANNEL_ADMINS"), ","))
	if len(admins) == 0 {
		admins = []string{strings.TrimSpace(bootstrapOrg)}
	}
	if !containsAdmin(admins, bootstrapOrg) {
		return nil, false
	}
	configuredOrgs := make(map[string]struct{})
	for _, entry := range strings.Split(os.Getenv("DISCOVERY_NODE_ORGS"), ",") {
		parts := strings.SplitN(strings.TrimSpace(entry), "=", 2)
		if len(parts) == 2 && strings.TrimSpace(parts[1]) != "" {
			configuredOrgs[strings.ToLower(strings.TrimSpace(parts[1]))] = struct{}{}
		}
	}
	for _, admin := range admins {
		if _, ok := configuredOrgs[strings.ToLower(admin)]; !ok {
			return nil, false
		}
	}
	return admins, true
}

func sameAdminSet(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for _, admin := range left {
		if !containsAdmin(right, admin) {
			return false
		}
	}
	return true
}

func containsAdmin(admins []string, orgName string) bool {
	for _, admin := range admins {
		if strings.EqualFold(strings.TrimSpace(admin), strings.TrimSpace(orgName)) {
			return true
		}
	}
	return false
}

func canonicalAdminName(admins []string, orgName string) string {
	for _, admin := range admins {
		if strings.EqualFold(strings.TrimSpace(admin), strings.TrimSpace(orgName)) {
			return admin
		}
	}
	return ""
}

func cloneVotes(votes map[string]bool) map[string]bool {
	copyVotes := make(map[string]bool, len(votes))
	for key, value := range votes {
		copyVotes[key] = value
	}
	return copyVotes
}

func newAuthRequestID(nodeID string) (string, error) {
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	return fmt.Sprintf("auth-%s-%s", nodeID, base64.RawURLEncoding.EncodeToString(random)), nil
}

func equalSecret(expected, presented string) bool {
	if len(expected) != len(presented) {
		return false
	}
	var mismatch byte
	for index := range expected {
		mismatch |= expected[index] ^ presented[index]
	}
	return mismatch == 0
}

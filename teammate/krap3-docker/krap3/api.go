package main

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

type SecurityEvent struct {
	SchemaVersion string `json:"schema_version"`
	EventID       string `json:"event_id"`
	EventType     string `json:"event_type"`
	Timestamp     string `json:"timestamp"`

	Organisation struct {
		OrganisationID   string `json:"organisation_id"`
		OrganisationName string `json:"organisation_name"`
		NodeID           string `json:"node_id"`
	} `json:"organisation"`

	Detection struct {
		DetectionSource string `json:"detection_source"`
		AttackDetected  bool   `json:"attack_detected"`
		AttackType      string `json:"attack_type"`

		Suricata struct {
			Engine      string `json:"engine"`
			SignatureID int    `json:"signature_id"`
			Signature   string `json:"signature"`
			RuleCreator string `json:"rule_creator"`
			Severity    int    `json:"severity"`
			AlertAction string `json:"alert_action"`
			FlowID      string `json:"flow_id"`
		} `json:"suricata"`

		MachineLearning struct {
			FeatureSource          *string  `json:"feature_source"`
			FeatureSchema          *string  `json:"feature_schema"`
			BinaryPrediction       *string  `json:"binary_prediction"`
			RandomForestPrediction *string  `json:"random_forest_prediction"`
			XGBoostPrediction      *string  `json:"xgboost_prediction"`
			EnsemblePrediction     *string  `json:"ensemble_prediction"`
			EnsembleConfidence     *float64 `json:"ensemble_confidence"`
			Models                 []string `json:"models"`
			ModelVersion           *string  `json:"model_version"`
		} `json:"machine_learning"`

		RuleUpdate struct {
			RuleGenerated bool    `json:"rule_generated"`
			RuleSID       *int    `json:"rule_sid"`
			RuleContent   *string `json:"rule_content"`
			RuleCreator   *string `json:"rule_creator"`
			RuleStatus    string  `json:"rule_status"`
		} `json:"rule_update"`
	} `json:"detection"`

	Network struct {
		SourceIP        string `json:"source_ip"`
		SourcePort      int    `json:"source_port"`
		DestinationIP   string `json:"destination_ip"`
		DestinationPort int    `json:"destination_port"`
		Protocol        string `json:"protocol"`
	} `json:"network"`

	Response struct {
		RecommendedAction string   `json:"recommended_action"`
		BlockIPAddresses  []string `json:"block_ip_addresses"`
		ActualBlockStatus string   `json:"actual_block_status"`
	} `json:"response"`

	Evidence struct {
		Sensor             string  `json:"sensor"`
		DetectionTimestamp string  `json:"detection_timestamp"`
		SuricataAlertID    *string `json:"suricata_alert_id"`
		MLPredictionID     *string `json:"ml_prediction_id"`
		EvidenceReference  *string `json:"evidence_reference"`
	} `json:"evidence"`
}

func jsonResponse(w http.ResponseWriter, code int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(data)
}

func enableCORS(next http.Handler) http.Handler {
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

func getNodeHost() string {
	if h := os.Getenv("NODE_HOST"); h != "" {
		return h
	}
	if h, err := os.Hostname(); err == nil && h != "" {
		return h
	}
	return "localhost"
}

func startAPIServer(cfg Config, db *sql.DB) error {
	mux := http.NewServeMux()
	// Auth state and internal session validation live in the KRAP3 SQLite backend.
	// The IPS gateway reaches this prefix over loopback with a per-node secret.
	mux.Handle("/internal/", authInternalHandler(db, cfg))

	// 1. Status API
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		org, _ := getFirstOrg(db)
		ordererRunning, peerRunning := checkServiceStatus(cfg.RootDir)

		res := map[string]interface{}{
			"registered":     org != nil,
			"ordererRunning": ordererRunning,
			"peerRunning":    peerRunning,
			"apiPort":        cfg.APIPort,
			"uiPort":         cfg.UIPort,
			"discoveryUrl":   cfg.DiscoveryURL,
			"channelName":    getNodeState(db, "channel_name"),
			"nodeState":      getNodeState(db, "node_state"),
		}
		if org != nil {
			res["orgName"] = org.OrgName
			res["createdAt"] = org.CreatedAt
		}
		jsonResponse(w, http.StatusOK, res)
	})

	// 2. Register Organization API
	mux.HandleFunc("/api/register", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			jsonResponse(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
			return
		}

		var req struct {
			OrgName  string `json:"orgName"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "Invalid request body"})
			return
		}

		req.OrgName = strings.TrimSpace(req.OrgName)
		req.Password = strings.TrimSpace(req.Password)
		if req.OrgName == "" || req.Password == "" {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "Organization name and password are required"})
			return
		}

		pwdHash := hashPassword(req.Password)

		existingOrg, _ := getFirstOrg(db)
		if existingOrg != nil {
			if strings.EqualFold(existingOrg.OrgName, req.OrgName) {
				// Same organization: update password and sign in
				_, _ = db.Exec("UPDATE organizations SET password_hash = ? WHERE id = ?", pwdHash, existingOrg.ID)
				go func() { _ = startBlockchainNodes(cfg.RootDir, existingOrg.OrgName) }()
				jsonResponse(w, http.StatusOK, map[string]interface{}{
					"success": true,
					"message": fmt.Sprintf("Organization '%s' registered and signed in.", existingOrg.OrgName),
					"orgName": existingOrg.OrgName,
				})
				return
			}
			jsonResponse(w, http.StatusConflict, map[string]string{
				"error": fmt.Sprintf("This node appliance is already registered to '%s'. Run 'krap3 reset' to configure a different organization.", existingOrg.OrgName),
			})
			return
		}

		_, err := db.Exec("INSERT INTO organizations (org_name, password_hash) VALUES (?, ?)", req.OrgName, pwdHash)
		if err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				jsonResponse(w, http.StatusConflict, map[string]string{"error": "Organization already registered"})
				return
			}
			jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": "Failed to save organization: " + err.Error()})
			return
		}

		_ = setNodeState(db, "node_state", "REGISTERED")

		log.Printf("[KRAP3-API] Organization '%s' registered. Starting blockchain nodes...", req.OrgName)
		go func() {
			if err := startBlockchainNodes(cfg.RootDir, req.OrgName); err != nil {
				log.Printf("[KRAP3-API] Error starting nodes: %v", err)
			}
		}()

		jsonResponse(w, http.StatusOK, map[string]interface{}{
			"success": true,
			"message": "Organization registered successfully. Blockchain services starting...",
			"orgName": req.OrgName,
		})
	})

	// 3. Login API
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			jsonResponse(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
			return
		}

		var req struct {
			OrgName  string `json:"orgName"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "Invalid request body"})
			return
		}

		pwdHash := hashPassword(strings.TrimSpace(req.Password))
		rawPwd := strings.TrimSpace(req.Password)
		var orgName string
		var orgID int
		var storedHash string
		err := db.QueryRow("SELECT id, org_name, password_hash FROM organizations WHERE org_name = ? AND (password_hash = ? OR password_hash = ?)", strings.TrimSpace(req.OrgName), pwdHash, rawPwd).Scan(&orgID, &orgName, &storedHash)
		if err != nil {
			jsonResponse(w, http.StatusUnauthorized, map[string]string{"error": "Invalid organization name or password"})
			return
		}
		if storedHash == rawPwd {
			_, _ = db.Exec("UPDATE organizations SET password_hash = ? WHERE id = ?", pwdHash, orgID)
		}

		go func() {
			_ = startBlockchainNodes(cfg.RootDir, orgName)
		}()

		jsonResponse(w, http.StatusOK, map[string]interface{}{
			"success": true,
			"message": "Logged in successfully",
			"orgName": orgName,
		})
	})

	// 4. Discovery Networks API (List available networks from discovery server)
	mux.HandleFunc("/api/discovery/networks", func(w http.ResponseWriter, r *http.Request) {
		if cfg.DiscoveryURL == "" {
			jsonResponse(w, http.StatusOK, []interface{}{})
			return
		}
		client := &http.Client{Timeout: 4 * time.Second}
		resp, err := client.Get(strings.TrimSuffix(cfg.DiscoveryURL, "/") + "/api/networks")
		if err != nil {
			jsonResponse(w, http.StatusOK, []interface{}{})
			return
		}
		defer resp.Body.Close()
		var networks []interface{}
		_ = json.NewDecoder(resp.Body).Decode(&networks)
		if networks == nil {
			networks = []interface{}{}
		}
		jsonResponse(w, http.StatusOK, networks)
	})

	// 5. Current Channel State API
	mux.HandleFunc("/api/channels/current", func(w http.ResponseWriter, r *http.Request) {
		chName := getNodeState(db, "channel_name")
		pendingCh := getNodeState(db, "pending_channel")
		st := getNodeState(db, "node_state")
		gw := getNodeState(db, "bootstrap_gateway")
		joinReqID := getNodeState(db, "join_request_id")
		if st == "CHANNEL_MEMBER" {
			st = "CHANNEL_ADMIN"
			_ = setNodeState(db, "node_state", "CHANNEL_ADMIN")
			_ = setNodeState(db, "is_admin", "true")
		}
		isAdmin := getNodeState(db, "is_admin") == "true" || st == "CHANNEL_ADMIN" || st == "CHANNEL_CREATOR"
		if st == "" {
			st = "UNINITIALIZED"
		}
		jsonResponse(w, http.StatusOK, map[string]interface{}{
			"channelName":      chName,
			"pendingChannel":   pendingCh,
			"state":            st,
			"isAdmin":          isAdmin,
			"joinRequestId":    joinReqID,
			"bootstrapGateway": gw,
			"discoveryUrl":     cfg.DiscoveryURL,
		})
	})

	// 6. Create Channel API
	mux.HandleFunc("/api/channels/create", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			jsonResponse(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
			return
		}
		var req struct {
			ChannelName string `json:"channelName"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.ChannelName) == "" {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "channelName is required"})
			return
		}
		chName := strings.TrimSpace(req.ChannelName)

		org, _ := getFirstOrg(db)
		if org == nil {
			jsonResponse(w, http.StatusConflict, map[string]string{"error": "organization_setup_required"})
			return
		}
		orgName := org.OrgName

		// Register new network on the discovery server with this org as admin
		if cfg.DiscoveryURL == "" {
			jsonResponse(w, http.StatusServiceUnavailable, map[string]string{"error": "discovery_unavailable", "message": "Discovery is required to register a channel."})
			return
		}
		nodeCtx, failure := authLocalNodeContext()
		if failure != nil || !strings.EqualFold(orgName, nodeCtx.orgName) {
			jsonResponse(w, http.StatusServiceUnavailable, map[string]string{"error": "node_identity_unavailable", "message": "The configured node identity could not be verified."})
			return
		}
		nodeHost := getNodeHost()
		apiGateway := fmt.Sprintf("http://%s:%s", nodeHost, cfg.APIPort)
		uiEndpoint := fmt.Sprintf("http://%s:%s", nodeHost, cfg.UIPort)
		netPayload := map[string]interface{}{
			"channelName":      chName,
			"description":      fmt.Sprintf("Hyperledger Fabric Channel '%s'", chName),
			"bootstrapNode":    apiGateway,
			"bootstrapOrg":     orgName,
			"chaincodeId":      "basic",
			"preferredGateway": apiGateway,
			"uiEndpoint":       uiEndpoint,
		}
		if _, failure := authDiscoveryRequest(cfg, nodeCtx, http.MethodPost, "/api/networks/register", netPayload); failure != nil {
			jsonResponse(w, failure.status, map[string]string{"error": failure.code, "message": failure.message})
			return
		}

		_ = setNodeState(db, "channel_name", chName)
		_ = setNodeState(db, "node_state", "CHANNEL_ADMIN")
		_ = setNodeState(db, "is_admin", "true")

		// Emit real-time ledger update event
		globalEventHub.Publish(LedgerEvent{
			TxID:      fmt.Sprintf("tx-create-ch-%d", time.Now().UnixNano()),
			EventType: "CHANNEL_UPDATE",
			Payload: map[string]string{
				"channelName": chName,
				"action":      "CHANNEL_CREATED",
				"creator":     orgName,
			},
		})

		log.Printf("[KRAP3-CHANNEL] Channel '%s' created by %s and published to discovery server.\n", chName, orgName)

		jsonResponse(w, http.StatusOK, map[string]interface{}{
			"success":     true,
			"message":     fmt.Sprintf("Channel '%s' successfully created and published to discovery server.", chName),
			"channelName": chName,
		})
	})

	// 7. Join Channel API (Requires admin consensus approval)
	mux.HandleFunc("/api/channels/join", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			jsonResponse(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
			return
		}
		var req struct {
			ChannelName   string `json:"channelName"`
			TargetGateway string `json:"targetGateway"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.ChannelName) == "" {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "channelName is required"})
			return
		}

		chName := strings.TrimSpace(req.ChannelName)
		targetGW := strings.TrimSpace(req.TargetGateway)

		org, _ := getFirstOrg(db)
		if org == nil {
			jsonResponse(w, http.StatusConflict, map[string]string{"error": "organization_setup_required"})
			return
		}
		nodeCtx, failure := authLocalNodeContext()
		if failure != nil || !strings.EqualFold(org.OrgName, nodeCtx.orgName) {
			jsonResponse(w, http.StatusServiceUnavailable, map[string]string{"error": "node_identity_unavailable", "message": "The configured node identity could not be verified."})
			return
		}
		joinResult, failure := authDiscoveryRequest(cfg, nodeCtx, http.MethodPost, "/api/channels/request-join", map[string]any{
			"channelName":       chName,
			"requesterOrg":      org.OrgName,
			"requesterNodeId":   nodeCtx.nodeID,
			"requesterEndpoint": fmt.Sprintf("http://%s:%s", getNodeHost(), cfg.APIPort),
		})
		if failure != nil {
			jsonResponse(w, failure.status, map[string]string{"error": failure.code, "message": failure.message})
			return
		}
		status := strings.ToUpper(authString(joinResult["status"]))
		if status != "APPROVED" && status != "PENDING" {
			jsonResponse(w, http.StatusBadGateway, map[string]string{"error": "discovery_response_invalid", "message": "Discovery did not return a valid join decision."})
			return
		}
		requestID := authString(joinResult["requestId"])
		targetGW = authString(joinResult["gateway"])
		if targetGW == "" {
			targetGW = authString(joinResult["preferredGateway"])
		}
		if status == "APPROVED" {
			_ = setNodeState(db, "channel_name", chName)
			_ = setNodeState(db, "node_state", "CHANNEL_MEMBER")
			_ = setNodeState(db, "is_admin", "false")
			_ = deleteNodeState(db, "pending_channel")
			_ = deleteNodeState(db, "join_request_id")
			_ = setNodeState(db, "bootstrap_gateway", targetGW)
			if targetGW != "" {
				stopChan := make(chan struct{})
				StartRemoteLedgerListener(targetGW, db, cfg.RulesPath, cfg.APIPort, cfg.UIPort, stopChan)
			}
			globalEventHub.Publish(LedgerEvent{TxID: fmt.Sprintf("tx-join-ch-%d", time.Now().UnixNano()), EventType: "CHANNEL_UPDATE", Payload: map[string]string{"channelName": chName, "action": "CHANNEL_JOINED", "gateway": targetGW}})
			jsonResponse(w, http.StatusOK, map[string]interface{}{"success": true, "status": status, "message": fmt.Sprintf("Consensus verified! Successfully joined channel '%s'.", chName), "channelName": chName})
			return
		}
		_ = setNodeState(db, "pending_channel", chName)
		_ = setNodeState(db, "node_state", "JOIN_REQUEST_PENDING")
		_ = setNodeState(db, "join_request_id", requestID)
		_ = setNodeState(db, "pending_gateway", targetGW)
		globalEventHub.Publish(LedgerEvent{TxID: fmt.Sprintf("tx-req-ch-%d", time.Now().UnixNano()), EventType: "CHANNEL_UPDATE", Payload: map[string]string{"channelName": chName, "action": "JOIN_REQUEST_SUBMITTED", "requestId": requestID, "orgName": org.OrgName}})
		jsonResponse(w, http.StatusOK, map[string]interface{}{"success": true, "status": "PENDING", "requestId": requestID, "message": fmt.Sprintf("Join request submitted for channel '%s'. Awaiting admin consensus.", chName), "channelName": chName})
	})

	// 7b. Check Join Status (Consensus Polling)
	mux.HandleFunc("/api/channels/join-status", func(w http.ResponseWriter, r *http.Request) {
		reqID := getNodeState(db, "join_request_id")
		pendingCh := getNodeState(db, "pending_channel")
		curState := getNodeState(db, "node_state")

		if curState == "CHANNEL_MEMBER" || curState == "CHANNEL_ADMIN" || curState == "CHANNEL_CREATOR" {
			jsonResponse(w, http.StatusOK, map[string]interface{}{
				"status":      "APPROVED",
				"channelName": getNodeState(db, "channel_name"),
				"nodeState":   curState,
			})
			return
		}

		if reqID == "" && pendingCh == "" {
			jsonResponse(w, http.StatusOK, map[string]interface{}{
				"status":    "NONE",
				"nodeState": curState,
			})
			return
		}

		if reqID != "" {
			nodeCtx, failure := authLocalNodeContext()
			if failure != nil {
				jsonResponse(w, failure.status, map[string]string{"error": failure.code, "message": failure.message})
				return
			}
			statusResult, failure := authDiscoveryRequest(cfg, nodeCtx, http.MethodGet, "/api/channels/join-status?requestId="+reqID, nil)
			if failure != nil {
				jsonResponse(w, failure.status, map[string]string{"error": failure.code, "message": failure.message})
				return
			}
			if strings.EqualFold(authString(statusResult["status"]), "APPROVED") {
				_ = setNodeState(db, "channel_name", pendingCh)
				_ = setNodeState(db, "node_state", "CHANNEL_MEMBER")
				_ = setNodeState(db, "is_admin", "false")
				gw := authString(statusResult["preferredGateway"])
				if gw == "" {
					gw = authString(statusResult["gateway"])
				}
				_ = setNodeState(db, "bootstrap_gateway", gw)
				_ = deleteNodeState(db, "pending_channel")
				_ = deleteNodeState(db, "join_request_id")
				_ = deleteNodeState(db, "pending_gateway")
				if gw != "" {
					stopChan := make(chan struct{})
					StartRemoteLedgerListener(gw, db, cfg.RulesPath, cfg.APIPort, cfg.UIPort, stopChan)
				}
				globalEventHub.Publish(LedgerEvent{TxID: fmt.Sprintf("tx-consensus-approved-%d", time.Now().UnixNano()), EventType: "CHANNEL_UPDATE", Payload: map[string]string{"channelName": pendingCh, "action": "JOIN_CONSENSUS_APPROVED", "gateway": gw}})
				jsonResponse(w, http.StatusOK, map[string]interface{}{"status": "APPROVED", "channelName": pendingCh, "message": "Consensus reached. The node joined as a channel member."})
				return
			}
			statusResult["channelName"] = pendingCh
			statusResult["requestId"] = reqID
			jsonResponse(w, http.StatusOK, statusResult)
			return
		}

		jsonResponse(w, http.StatusOK, map[string]interface{}{
			"status":      curState,
			"channelName": pendingCh,
			"requestId":   reqID,
		})
	})

	// 7c. Admin Pending Join Requests API
	mux.HandleFunc("/api/channels/admin/requests", func(w http.ResponseWriter, r *http.Request) {
		org, _ := getFirstOrg(db)
		nodeCtx, failure := authLocalNodeContext()
		if org == nil || failure != nil || !strings.EqualFold(org.OrgName, nodeCtx.orgName) {
			jsonResponse(w, http.StatusServiceUnavailable, map[string]string{"error": "node_identity_unavailable", "message": "The configured node identity could not be verified."})
			return
		}
		result, failure := authDiscoveryRequest(cfg, nodeCtx, http.MethodGet, "/api/channels/join-requests", nil)
		if failure != nil {
			jsonResponse(w, failure.status, map[string]string{"error": failure.code, "message": failure.message})
			return
		}
		requests, ok := result["requests"].([]any)
		if !ok {
			jsonResponse(w, http.StatusBadGateway, map[string]string{"error": "discovery_response_invalid", "message": "Discovery returned an invalid join-request list."})
			return
		}
		jsonResponse(w, http.StatusOK, requests)
	})

	// 7d. Admin Consensus Vote (Approve/Reject Join Request)
	mux.HandleFunc("/api/channels/admin/vote", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			jsonResponse(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
			return
		}
		var voteReq struct {
			RequestID string `json:"requestId"`
			Action    string `json:"action"` // "APPROVE" or "REJECT"
		}
		if err := json.NewDecoder(r.Body).Decode(&voteReq); err != nil || voteReq.RequestID == "" {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "requestId and action are required"})
			return
		}

		org, _ := getFirstOrg(db)
		if org == nil {
			jsonResponse(w, http.StatusUnauthorized, map[string]string{"error": "Node organization not registered"})
			return
		}

		nodeCtx, failure := authLocalNodeContext()
		if failure != nil || !strings.EqualFold(org.OrgName, nodeCtx.orgName) {
			jsonResponse(w, http.StatusServiceUnavailable, map[string]string{"error": "node_identity_unavailable", "message": "The configured node identity could not be verified."})
			return
		}
		result, failure := authDiscoveryRequest(cfg, nodeCtx, http.MethodPost, "/api/channels/approve-join", map[string]any{"requestId": voteReq.RequestID, "action": voteReq.Action})
		if failure != nil {
			jsonResponse(w, failure.status, map[string]string{"error": failure.code, "message": failure.message})
			return
		}

		// Broadcast channel event locally
		globalEventHub.Publish(LedgerEvent{
			TxID:      fmt.Sprintf("tx-vote-%d", time.Now().UnixNano()),
			EventType: "CHANNEL_UPDATE",
			Payload: map[string]string{
				"action":    "ADMIN_VOTED",
				"requestId": voteReq.RequestID,
				"adminOrg":  org.OrgName,
				"vote":      voteReq.Action,
			},
		})

		jsonResponse(w, http.StatusOK, result)
	})

	// 8. Real-Time Ledger Events SSE Stream Endpoint
	mux.Handle("/api/ledger/events", globalEventHub)

	// 8b. Ledger Events History API
	mux.HandleFunc("/api/ledger/history", func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, http.StatusOK, globalEventHub.GetHistory())
	})

	// 8c. Peer-to-Peer Ledger Broadcast Receiver
	mux.HandleFunc("/api/ledger/broadcast", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			jsonResponse(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
			return
		}
		var event LedgerEvent
		if err := json.NewDecoder(r.Body).Decode(&event); err != nil {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "Invalid body"})
			return
		}
		dataJSON, _ := json.Marshal(event)
		processIncomingLedgerEvent(event.EventType, string(dataJSON), db, cfg.RulesPath)
		jsonResponse(w, http.StatusOK, map[string]bool{"success": true})
	})

	// 9. Security Events API (Ingest Intrusion Detection JSON & Commit to Blockchain)
	mux.HandleFunc("/api/events", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			limit := 50
			if lStr := r.URL.Query().Get("limit"); lStr != "" {
				if l, err := strconv.Atoi(lStr); err == nil && l > 0 {
					limit = l
				}
			}
			events, err := getAllEvents(db, limit)
			if err != nil {
				jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": "Failed to query events: " + err.Error()})
				return
			}
			if events == nil {
				events = []EventSummary{}
			}
			jsonResponse(w, http.StatusOK, events)

		case http.MethodPost:
			rawBody, err := io.ReadAll(r.Body)
			if err != nil {
				jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "Failed to read request body"})
				return
			}

			var event SecurityEvent
			if err := json.Unmarshal(rawBody, &event); err != nil {
				jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "Malformed JSON: " + err.Error()})
				return
			}

			if event.EventID == "" {
				jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "event_id is required"})
				return
			}

			h := sha256.New()
			h.Write(rawBody)
			txID := fmt.Sprintf("tx-%x", h.Sum(nil))

			log.Printf("[KRAP3-BLOCKCHAIN] Ingested event '%s' (Type: %s) -> Ledger TxID: %s\n",
				event.EventID, event.Detection.AttackType, txID[:16]+"...")

			if err := saveSecurityEvent(db, &event, string(rawBody), txID); err != nil {
				if strings.Contains(err.Error(), "UNIQUE") {
					jsonResponse(w, http.StatusConflict, map[string]string{"error": "Event already recorded", "event_id": event.EventID})
					return
				}
				jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": "Failed to persist event: " + err.Error()})
				return
			}

			ruleUpdated := false
			var activeRuleSID int
			ruleUp := event.Detection.RuleUpdate

			if ruleUp.RuleGenerated || ruleUp.RuleContent != nil || (ruleUp.RuleSID != nil && *ruleUp.RuleSID > 0) {
				sid := event.Detection.Suricata.SignatureID
				if ruleUp.RuleSID != nil && *ruleUp.RuleSID > 0 {
					sid = *ruleUp.RuleSID
				}

				content := ""
				if ruleUp.RuleContent != nil && strings.TrimSpace(*ruleUp.RuleContent) != "" {
					content = strings.TrimSpace(*ruleUp.RuleContent)
				} else if sid > 0 {
					proto := strings.ToLower(event.Network.Protocol)
					if proto == "" {
						proto = "ip"
					}
					srcIP := event.Network.SourceIP
					if srcIP == "" {
						srcIP = "any"
					}
					sigMsg := event.Detection.Suricata.Signature
					if sigMsg == "" {
						sigMsg = "Intrusion Detected - Auto Block"
					}
					content = fmt.Sprintf("drop %s %s any -> any any (msg:\"%s\"; sid:%d; rev:1;)",
						proto, srcIP, sigMsg, sid)
				}

				if sid > 0 && content != "" {
					creator := event.Detection.Suricata.RuleCreator
					if ruleUp.RuleCreator != nil && *ruleUp.RuleCreator != "" {
						creator = *ruleUp.RuleCreator
					}
					status := "ACTIVE"
					if ruleUp.RuleStatus != "" {
						status = ruleUp.RuleStatus
					}

					err := upsertRule(db, sid, content, creator, status, event.Detection.AttackType, event.Detection.Suricata.Severity, event.EventID)
					if err == nil {
						ruleUpdated = true
						activeRuleSID = sid
						_ = syncSuricataRules(db, cfg.RulesPath)

						// Broadcast rule update to Ledger Event stream
						rEvt := LedgerEvent{
							TxID:      txID,
							EventType: "RULE_UPDATE",
							Payload: RuleRecord{
								SID:           sid,
								RuleContent:   content,
								RuleCreator:   creator,
								RuleStatus:    status,
								AttackType:    event.Detection.AttackType,
								Severity:      event.Detection.Suricata.Severity,
								SourceEventID: event.EventID,
							},
						}
						globalEventHub.Publish(rEvt)
						go BroadcastToMeshPeers(cfg, db, rEvt)
					}
				}
			}

			// Broadcast security event to Ledger Event stream
			secEvt := LedgerEvent{
				TxID:      txID,
				EventType: "SECURITY_EVENT",
				Payload:   event,
			}
			globalEventHub.Publish(secEvt)
			go BroadcastToMeshPeers(cfg, db, secEvt)

			jsonResponse(w, http.StatusCreated, map[string]interface{}{
				"success":          true,
				"message":          "Event recorded on blockchain and synchronized with SQLite database",
				"event_id":         event.EventID,
				"blockchain_tx_id": txID,
				"rule_updated":     ruleUpdated,
				"rule_sid":         activeRuleSID,
			})

		default:
			jsonResponse(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		}
	})

	// 10. Rules API (Get rules, add new rule, update rule)
	mux.HandleFunc("/api/rules", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			rules, err := getAllRules(db)
			if err != nil {
				jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": "Failed to fetch rules: " + err.Error()})
				return
			}
			if rules == nil {
				rules = []RuleRecord{}
			}
			jsonResponse(w, http.StatusOK, rules)

		case http.MethodPost:
			var req struct {
				SID         int    `json:"sid"`
				RuleContent string `json:"ruleContent"`
				RuleCreator string `json:"ruleCreator"`
				RuleStatus  string `json:"ruleStatus"`
				AttackType  string `json:"attackType"`
				Severity    int    `json:"severity"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "Invalid request body"})
				return
			}

			if req.SID <= 0 {
				req.SID = getNextRuleSID(db)
			}
			if strings.TrimSpace(req.RuleContent) == "" {
				jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "ruleContent is required"})
				return
			}
			if req.RuleStatus == "" {
				req.RuleStatus = "ACTIVE"
			}
			if req.RuleCreator == "" {
				org, _ := getFirstOrg(db)
				if org != nil {
					req.RuleCreator = org.OrgName
				} else {
					req.RuleCreator = "ADMIN_UI"
				}
			}
			if req.AttackType == "" {
				req.AttackType = "CUSTOM"
			}
			if req.Severity <= 0 {
				req.Severity = 1
			}

			err := upsertRule(db, req.SID, req.RuleContent, req.RuleCreator, req.RuleStatus, req.AttackType, req.Severity, "ui-console")
			if err != nil {
				jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": "Failed to save rule: " + err.Error()})
				return
			}

			_ = syncSuricataRules(db, cfg.RulesPath)

			// Publish to Ledger Event stream so clients and peer nodes update their SQLite databases
			ruleEvt := LedgerEvent{
				TxID:      fmt.Sprintf("tx-rule-%d", time.Now().UnixNano()),
				EventType: "RULE_UPDATE",
				Payload: RuleRecord{
					SID:         req.SID,
					RuleContent: req.RuleContent,
					RuleCreator: req.RuleCreator,
					RuleStatus:  req.RuleStatus,
					AttackType:  req.AttackType,
					Severity:    req.Severity,
				},
			}
			globalEventHub.Publish(ruleEvt)
			go BroadcastToMeshPeers(cfg, db, ruleEvt)

			log.Printf("[KRAP3-RULES] Rule SID %d added/updated. Synced to %s\n", req.SID, cfg.RulesPath)

			jsonResponse(w, http.StatusOK, map[string]interface{}{
				"success": true,
				"message": "Rule saved and Suricata rules file updated",
				"sid":     req.SID,
			})

		default:
			jsonResponse(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		}
	})

	// 11. Next available Rule SID API
	mux.HandleFunc("/api/rules/next-sid", func(w http.ResponseWriter, r *http.Request) {
		nextSID := getNextRuleSID(db)
		jsonResponse(w, http.StatusOK, map[string]int{"nextSid": nextSID})
	})

	// 12. Export Suricata Rules File directly
	mux.HandleFunc("/api/rules/export", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if data, err := os.ReadFile(cfg.RulesPath); err == nil {
			_, _ = w.Write(data)
			return
		}
		_ = syncSuricataRules(db, cfg.RulesPath)
		if data, err := os.ReadFile(cfg.RulesPath); err == nil {
			_, _ = w.Write(data)
			return
		}
		http.Error(w, "# No rules available", http.StatusOK)
	})

	// 13. Base API Info
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, http.StatusOK, map[string]interface{}{
			"service": "krap3-api",
			"status":  "running",
			"ui":      fmt.Sprintf("http://localhost:%s", cfg.UIPort),
			"endpoints": []string{
				"/api/status",
				"/api/register",
				"/api/login",
				"/api/channels/current",
				"/api/channels/create",
				"/api/channels/join",
				"/api/discovery/networks",
				"/api/ledger/events",
				"/api/events",
				"/api/rules",
				"/api/rules/next-sid",
				"/api/rules/export",
			},
		})
	})

	server := &http.Server{
		Addr:    ":" + cfg.APIPort,
		Handler: enableCORS(mux),
	}

	return server.ListenAndServe()
}

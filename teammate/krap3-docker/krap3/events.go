package main

import (
	"bufio"
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type LedgerEvent struct {
	BlockNumber uint64      `json:"blockNumber"`
	TxID        string      `json:"txId"`
	OriginNode  string      `json:"originNode,omitempty"`
	EventType   string      `json:"eventType"` // "RULE_UPDATE", "SECURITY_EVENT", "CHANNEL_UPDATE"
	Timestamp   string      `json:"timestamp"`
	Payload     interface{} `json:"payload"`
}

type EventHub struct {
	mu          sync.RWMutex
	subscribers map[chan LedgerEvent]struct{}
	blockHeight uint64
	history     []LedgerEvent
}

var globalEventHub = &EventHub{
	subscribers: make(map[chan LedgerEvent]struct{}),
	blockHeight: 0,
	history:     make([]LedgerEvent, 0, 50),
}

var (
	seenMu    sync.Mutex
	seenTxIDs = make(map[string]time.Time)
)

func markTxSeen(txID string) bool {
	if txID == "" {
		return true
	}
	seenMu.Lock()
	defer seenMu.Unlock()

	// Periodic cache cleanup
	if len(seenTxIDs) > 5000 {
		cutoff := time.Now().Add(-1 * time.Hour)
		for k, t := range seenTxIDs {
			if t.Before(cutoff) {
				delete(seenTxIDs, k)
			}
		}
	}

	if _, exists := seenTxIDs[txID]; exists {
		return false // already seen, duplicate
	}
	seenTxIDs[txID] = time.Now()
	return true // newly seen
}

func isSelfGateway(gw, apiPort, uiPort string) bool {
	if gw == "" {
		return true
	}
	gw = strings.ToLower(gw)
	curHost, _ := os.Hostname()
	curHost = strings.ToLower(curHost)

	candidates := []string{"localhost", "127.0.0.1", "::1", "0.0.0.0"}
	if curHost != "" {
		candidates = append(candidates, curHost)
	}
	if nodeHost := strings.ToLower(getNodeHost()); nodeHost != "" {
		candidates = append(candidates, nodeHost)
	}

	for _, localHost := range candidates {
		if strings.Contains(gw, localHost+":"+apiPort) || strings.Contains(gw, localHost+":"+uiPort) {
			return true
		}
	}
	return false
}

func (h *EventHub) NextBlockNumber() uint64 {
	return atomic.AddUint64(&h.blockHeight, 1)
}

func (h *EventHub) Publish(event LedgerEvent) {
	if event.TxID != "" {
		markTxSeen(event.TxID)
	}
	if event.BlockNumber == 0 {
		event.BlockNumber = h.NextBlockNumber()
	}
	if event.Timestamp == "" {
		event.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}

	h.mu.Lock()
	if len(h.history) >= 50 {
		h.history = h.history[1:]
	}
	h.history = append(h.history, event)
	h.mu.Unlock()

	h.mu.RLock()
	defer h.mu.RUnlock()

	for ch := range h.subscribers {
		select {
		case ch <- event:
		default:
		}
	}
}

// BroadcastLocal dispatches an incoming event locally to the web UI without modifying block numbers
func (h *EventHub) BroadcastLocal(event LedgerEvent) {
	if event.Timestamp == "" {
		event.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}

	h.mu.Lock()
	if len(h.history) >= 50 {
		h.history = h.history[1:]
	}
	h.history = append(h.history, event)
	h.mu.Unlock()

	h.mu.RLock()
	defer h.mu.RUnlock()

	for ch := range h.subscribers {
		select {
		case ch <- event:
		default:
		}
	}
}

func (h *EventHub) GetHistory() []LedgerEvent {
	h.mu.RLock()
	defer h.mu.RUnlock()
	copied := make([]LedgerEvent, len(h.history))
	copy(copied, h.history)
	return copied
}

func (h *EventHub) Subscribe() (chan LedgerEvent, func()) {
	ch := make(chan LedgerEvent, 32)
	h.mu.Lock()
	h.subscribers[ch] = struct{}{}
	h.mu.Unlock()

	unsubscribe := func() {
		h.mu.Lock()
		delete(h.subscribers, ch)
		close(ch)
		h.mu.Unlock()
	}

	return ch, unsubscribe
}

// ServeHTTP implements Server-Sent Events (SSE) for real-time ledger updates
func (h *EventHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("Access-Control-Allow-Origin", "*")

	eventChan, unsubscribe := h.Subscribe()
	defer unsubscribe()

	// Send initial connection event
	fmt.Fprintf(w, "event: connected\ndata: {\"status\":\"connected\",\"timestamp\":\"%s\"}\n\n", time.Now().UTC().Format(time.RFC3339))
	flusher.Flush()

	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case event := <-eventChan:
			data, err := json.Marshal(event)
			if err == nil {
				fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event.EventType, string(data))
				flusher.Flush()
			}
		case <-ticker.C:
			// Keep-alive ping
			fmt.Fprintf(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

// StartRemoteLedgerListener connects to a peer/gateway's SSE event stream,
// detects new ledger updates, and automatically updates the local SQLite database.
func StartRemoteLedgerListener(gatewayURL string, db *sql.DB, rulesPath string, apiPort, uiPort string, stopChan <-chan struct{}) {
	if gatewayURL == "" {
		return
	}
	if isSelfGateway(gatewayURL, apiPort, uiPort) {
		log.Printf("[Ledger-Listener] Skipping remote listener: %s is local node.\n", gatewayURL)
		return
	}

	gatewayURL = strings.TrimSuffix(gatewayURL, "/")
	streamURL := gatewayURL + "/api/ledger/events"

	go func() {
		for {
			select {
			case <-stopChan:
				return
			default:
			}

			log.Printf("[Ledger-Listener] Connecting to remote ledger event stream: %s\n", streamURL)
			req, err := http.NewRequest("GET", streamURL, nil)
			if err != nil {
				time.Sleep(5 * time.Second)
				continue
			}
			req.Header.Set("Accept", "text/event-stream")

			client := &http.Client{Timeout: 0}
			resp, err := client.Do(req)
			if err != nil {
				time.Sleep(5 * time.Second)
				continue
			}

			log.Printf("[Ledger-Listener] Connected to ledger event stream (%s). Awaiting block commits...\n", gatewayURL)
			scanner := bufio.NewScanner(resp.Body)
			var currentEventType string

			for scanner.Scan() {
				line := scanner.Text()
				if strings.HasPrefix(line, "event: ") {
					currentEventType = strings.TrimPrefix(line, "event: ")
				} else if strings.HasPrefix(line, "data: ") {
					dataStr := strings.TrimPrefix(line, "data: ")
					if currentEventType != "" && currentEventType != "connected" {
						processIncomingLedgerEvent(currentEventType, dataStr, db, rulesPath)
					}
					currentEventType = ""
				}
			}
			_ = resp.Body.Close()
			time.Sleep(3 * time.Second)
		}
	}()
}

func processIncomingLedgerEvent(eventType, dataJSON string, db *sql.DB, rulesPath string) {
	var event LedgerEvent
	if err := json.Unmarshal([]byte(dataJSON), &event); err != nil {
		return
	}

	// Transaction deduplication & loop guard (keyed by EventType + TxID)
	if event.TxID != "" {
		dedupKey := event.TxID
		if event.EventType != "" {
			dedupKey = event.EventType + ":" + event.TxID
		}
		if !markTxSeen(dedupKey) {
			// Already processed this transaction event - drop to prevent loops
			return
		}
	}

	switch event.EventType {
	case "RULE_UPDATE":
		payloadBytes, err := json.Marshal(event.Payload)
		if err != nil {
			return
		}
		var rule RuleRecord
		if err := json.Unmarshal(payloadBytes, &rule); err != nil {
			return
		}

		if rule.SID > 0 && rule.RuleContent != "" {
			err := upsertRule(db, rule.SID, rule.RuleContent, rule.RuleCreator, rule.RuleStatus, rule.AttackType, rule.Severity, rule.SourceEventID)
			if err == nil {
				_ = syncSuricataRules(db, rulesPath)
				log.Printf("⚡ [Ledger-Event] Block #%d committed rule SID %d. Local SQLite database and Suricata rules synchronized!\n",
					event.BlockNumber, rule.SID)
				// Re-broadcast locally to connected UI only
				globalEventHub.BroadcastLocal(event)
			}
		}

	case "SECURITY_EVENT":
		payloadBytes, err := json.Marshal(event.Payload)
		if err != nil {
			return
		}
		var secEvt SecurityEvent
		if err := json.Unmarshal(payloadBytes, &secEvt); err == nil && secEvt.EventID != "" {
			_ = saveSecurityEvent(db, &secEvt, string(payloadBytes), event.TxID)
			log.Printf("🛡️ [Ledger-Event] Block #%d recorded intrusion event %s.\n", event.BlockNumber, secEvt.EventID)
			globalEventHub.BroadcastLocal(event)
		}

	case "CHANNEL_UPDATE":
		log.Printf("🔗 [Ledger-Event] Block #%d received channel update event.\n", event.BlockNumber)
		globalEventHub.BroadcastLocal(event)
	}
}

var (
	meshMu            sync.Mutex
	activePeerStreams = make(map[string]chan struct{})
)

// SyncChannelMesh checks discovery for all active peers in this node's channel,
// connects SSE listeners to any peers not currently streaming, and syncs missing rules.
func SyncChannelMesh(cfg Config, db *sql.DB) {
	if cfg.DiscoveryURL == "" {
		return
	}
	chName := getNodeState(db, "channel_name")
	if chName == "" {
		return
	}

	org, _ := getFirstOrg(db)
	myOrg := ""
	if org != nil {
		myOrg = org.OrgName
	}

	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(strings.TrimSuffix(cfg.DiscoveryURL, "/") + "/api/networks")
	if err != nil {
		return
	}
	defer resp.Body.Close()

	var networks []struct {
		ChannelName string `json:"channelName"`
		ActiveNodes []struct {
			NodeHost string `json:"nodeHost"`
			HostPort string `json:"hostPort"`
			OrgName  string `json:"orgName"`
			State    string `json:"state"`
			IsOnline bool   `json:"isOnline"`
		} `json:"activeNodes"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&networks); err != nil {
		return
	}

	for _, net := range networks {
		if !strings.EqualFold(net.ChannelName, chName) {
			continue
		}
		for _, n := range net.ActiveNodes {
			if !n.IsOnline {
				continue
			}
			if myOrg != "" && strings.EqualFold(n.OrgName, myOrg) {
				continue
			}
			peerPort := n.HostPort
			if peerPort == "" {
				peerPort = cfg.APIPort
			}
			peerURL := fmt.Sprintf("http://%s:%s", n.NodeHost, peerPort)
			if isSelfGateway(peerURL, cfg.APIPort, cfg.UIPort) {
				continue
			}

			meshMu.Lock()
			_, running := activePeerStreams[peerURL]
			if !running {
				stopChan := make(chan struct{})
				activePeerStreams[peerURL] = stopChan
				meshMu.Unlock()

				log.Printf("🔗 [Mesh-Sync] Discovered channel peer '%s' at %s. Connecting bidirectional ledger listener...\n", n.OrgName, peerURL)
				StartRemoteLedgerListener(peerURL, db, cfg.RulesPath, cfg.APIPort, cfg.UIPort, stopChan)
				go syncPeerRules(peerURL, db, cfg.RulesPath)
			} else {
				meshMu.Unlock()
			}
		}
	}
}

// syncPeerRules fetches active rules from a channel peer and imports any rules missing locally.
func syncPeerRules(peerURL string, db *sql.DB, rulesPath string) {
	client := &http.Client{Timeout: 4 * time.Second}
	resp, err := client.Get(peerURL + "/api/rules")
	if err != nil {
		return
	}
	defer resp.Body.Close()

	var rules []RuleRecord
	if err := json.NewDecoder(resp.Body).Decode(&rules); err != nil {
		return
	}

	updated := false
	for _, r := range rules {
		if r.SID > 0 && r.RuleContent != "" {
			var existingID int
			err := db.QueryRow("SELECT id FROM rules WHERE sid = ?", r.SID).Scan(&existingID)
			if err != nil {
				// Missing rule! Insert into local DB
				_ = upsertRule(db, r.SID, r.RuleContent, r.RuleCreator, r.RuleStatus, r.AttackType, r.Severity, r.SourceEventID)
				updated = true
				log.Printf("⚡ [Mesh-Sync] Synchronized missing rule SID %d from peer %s\n", r.SID, peerURL)
				globalEventHub.BroadcastLocal(LedgerEvent{
					TxID:      fmt.Sprintf("tx-sync-%d", time.Now().UnixNano()),
					EventType: "RULE_UPDATE",
					Timestamp: time.Now().UTC().Format(time.RFC3339),
					Payload:   r,
				})
			}
		}
	}
	if updated {
		_ = syncSuricataRules(db, rulesPath)
	}
}

// BroadcastToMeshPeers actively sends a transaction commit to all active peers in the channel.
func BroadcastToMeshPeers(cfg Config, db *sql.DB, event LedgerEvent) {
	if cfg.DiscoveryURL == "" {
		return
	}
	chName := getNodeState(db, "channel_name")
	if chName == "" {
		return
	}
	org, _ := getFirstOrg(db)
	myOrg := ""
	if org != nil {
		myOrg = org.OrgName
	}

	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(strings.TrimSuffix(cfg.DiscoveryURL, "/") + "/api/networks")
	if err != nil {
		return
	}
	defer resp.Body.Close()

	var networks []struct {
		ChannelName string `json:"channelName"`
		ActiveNodes []struct {
			NodeHost string `json:"nodeHost"`
			HostPort string `json:"hostPort"`
			OrgName  string `json:"orgName"`
			IsOnline bool   `json:"isOnline"`
		} `json:"activeNodes"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&networks); err != nil {
		return
	}

	eventBytes, _ := json.Marshal(event)

	for _, net := range networks {
		if !strings.EqualFold(net.ChannelName, chName) {
			continue
		}
		for _, n := range net.ActiveNodes {
			if !n.IsOnline {
				continue
			}
			if myOrg != "" && strings.EqualFold(n.OrgName, myOrg) {
				continue
			}
			peerPort := n.HostPort
			if peerPort == "" {
				peerPort = cfg.APIPort
			}
			peerURL := fmt.Sprintf("http://%s:%s", n.NodeHost, peerPort)
			if isSelfGateway(peerURL, cfg.APIPort, cfg.UIPort) {
				continue
			}

			go func(url string) {
				bClient := &http.Client{Timeout: 3 * time.Second}
				_, _ = bClient.Post(url+"/api/ledger/broadcast", "application/json", bytes.NewReader(eventBytes))
			}(peerURL)
		}
	}
}

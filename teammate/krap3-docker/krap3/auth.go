package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/pbkdf2"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	authSessionTTL = 8 * time.Hour
	authPBKDF2Iterations = 310000
	authMaxBody = 64 * 1024
)

var authNodeIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)
var authEmailPattern = regexp.MustCompile(`^[^\s@]{1,64}@[a-z0-9-]+(?:\.[a-z0-9-]+)+$`)

type authFailure struct {
	status int
	code   string
	message string
}

func (e *authFailure) Error() string { return e.message }

type authNodeContext struct {
	nodeID  string
	orgName string
	token   string
}

type authUser struct {
	email   string
	orgName string
	status  string
	isAdmin bool
}

func authSchema(db *sql.DB) error {
	statements := []string{
		`CREATE TABLE IF NOT EXISTS auth_users (
			email TEXT PRIMARY KEY,
			password_salt BLOB NOT NULL,
			password_hash BLOB NOT NULL,
			org_name TEXT NOT NULL,
			requested_channel TEXT,
			request_id TEXT,
			status TEXT NOT NULL CHECK(status IN ('PENDING','APPROVED','REJECTED')),
			is_admin INTEGER NOT NULL DEFAULT 0,
			created_at TEXT NOT NULL,
			approved_at TEXT
		);`,
		`CREATE INDEX IF NOT EXISTS idx_auth_users_pending ON auth_users(status, requested_channel);`,
		`CREATE TABLE IF NOT EXISTS auth_sessions (
			token_hash TEXT PRIMARY KEY,
			csrf_hash TEXT NOT NULL,
			email TEXT NOT NULL REFERENCES auth_users(email) ON DELETE CASCADE,
			expires_at INTEGER NOT NULL,
			created_at TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_auth_sessions_expiry ON auth_sessions(expires_at);`,
		`CREATE TABLE IF NOT EXISTS auth_bootstrap_consumptions (
			node_id TEXT PRIMARY KEY,
			email TEXT NOT NULL UNIQUE REFERENCES auth_users(email),
			used_at TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS auth_login_failures (
			email TEXT PRIMARY KEY,
			failure_count INTEGER NOT NULL,
			window_started INTEGER NOT NULL,
			locked_until INTEGER NOT NULL DEFAULT 0
		);`,
		`CREATE TABLE IF NOT EXISTS auth_audit (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			actor_email TEXT,
			event_type TEXT NOT NULL,
			target_email TEXT,
			channel_name TEXT,
			created_at TEXT NOT NULL
		);`,
	}
	for _, statement := range statements {
		if _, err := db.Exec(statement); err != nil {
			return err
		}
	}
	return nil
}

func authInternalHandler(db *sql.DB, cfg Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, err := getAuthNodeContext(r)
		if err != nil {
			authJSON(w, err.status, map[string]string{"error": err.code, "message": err.message})
			return
		}
		if r.URL.Path == "/internal/health" && r.Method == http.MethodGet {
			authJSON(w, http.StatusOK, map[string]string{"status": "ready", "component": "krap3-auth"})
			return
		}
		var payload map[string]any
		if r.Method == http.MethodPost {
			payload, err = readAuthJSON(w, r)
			if err != nil {
				authJSON(w, err.status, map[string]string{"error": err.code, "message": err.message})
				return
			}
		}

		status, response, failure := handleAuthInternal(db, cfg, ctx, r, payload)
		if failure != nil {
			authJSON(w, failure.status, map[string]string{"error": failure.code, "message": failure.message})
			return
		}
		authJSON(w, status, response)
	})
}

func handleAuthInternal(db *sql.DB, cfg Config, ctx authNodeContext, r *http.Request, payload map[string]any) (int, any, *authFailure) {
	switch r.URL.Path {
	case "/internal/channels":
		if r.Method != http.MethodGet {
			return 0, nil, authFail(http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed.")
		}
		networks, failure := authNetworks(cfg, ctx)
		if failure != nil {
			return 0, nil, failure
		}
		channels := make([]map[string]any, 0, len(networks))
		for _, network := range networks {
			name := authString(network["channelName"])
			admins, ok := network["admins"].([]any)
			if !ok || name == "" || len(admins) == 0 {
				continue
			}
			channels = append(channels, map[string]any{"channelName": name, "adminCount": len(admins)})
		}
		return http.StatusOK, map[string]any{"success": true, "channels": channels}, nil
	case "/internal/pending":
		if r.Method != http.MethodGet {
			return 0, nil, authFail(http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed.")
		}
		actor, failure := authSessionUser(db, ctx, r.Header.Get("X-IPS-Session-Token"))
		if failure != nil {
			return 0, nil, failure
		}
		if !actor.isAdmin {
			return 0, nil, authFail(http.StatusForbidden, "not_channel_admin", "This account is not authorized to review registrations.")
		}
		query := url.Values{"nodeId": {ctx.nodeID}}
		response, failure := authDiscoveryRequest(cfg, ctx, http.MethodGet, "/api/auth/requests/pending?"+query.Encode(), nil)
		if failure != nil {
			return 0, nil, failure
		}
		return http.StatusOK, response, nil
	case "/internal/register":
		if r.Method != http.MethodPost {
			return 0, nil, authFail(http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed.")
		}
		return authRegister(db, cfg, ctx, payload)
	case "/internal/bootstrap-check":
		if r.Method != http.MethodPost {
			return 0, nil, authFail(http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed.")
		}
		if !authBootstrapValid(ctx.nodeID, authString(payload["bootstrapToken"])) {
			return 0, nil, authFail(http.StatusForbidden, "bootstrap_token_invalid", "The one-time bootstrap token is invalid.")
		}
		var used int
		if err := db.QueryRow("SELECT COUNT(*) FROM auth_bootstrap_consumptions WHERE node_id = ?", ctx.nodeID).Scan(&used); err != nil {
			return 0, nil, authFail(http.StatusServiceUnavailable, "auth_store_unavailable", "Account storage is temporarily unavailable.")
		}
		if used != 0 {
			return 0, nil, authFail(http.StatusConflict, "bootstrap_already_used", "This node's bootstrap token has already been consumed.")
		}
		return http.StatusOK, map[string]bool{"allowed": true}, nil
	case "/internal/login":
		if r.Method != http.MethodPost {
			return 0, nil, authFail(http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed.")
		}
		return authLogin(db, cfg, ctx, payload)
	case "/internal/validate":
		if r.Method != http.MethodPost {
			return 0, nil, authFail(http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed.")
		}
		return authValidate(db, cfg, ctx, payload)
	case "/internal/approve":
		if r.Method != http.MethodPost {
			return 0, nil, authFail(http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed.")
		}
		return authApprove(db, cfg, ctx, payload)
	case "/internal/logout":
		if r.Method != http.MethodPost {
			return 0, nil, authFail(http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed.")
		}
		return authLogout(db, ctx, payload)
	default:
		return 0, nil, authFail(http.StatusNotFound, "not_found", "Route not found.")
	}
}

func getAuthNodeContext(r *http.Request) (authNodeContext, *authFailure) {
	if r.RemoteAddr != "" {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		ip := net.ParseIP(host)
		if err != nil || ip == nil || !ip.IsLoopback() {
			return authNodeContext{}, authFail(http.StatusNotFound, "not_found", "Route not found.")
		}
	}
	nodeID := strings.TrimSpace(r.Header.Get("X-IPS-Node-ID"))
	orgName := strings.TrimSpace(r.Header.Get("X-IPS-Node-Org"))
	if !authNodeIDPattern.MatchString(nodeID) || orgName == "" || len(orgName) > 128 || !strings.EqualFold(nodeID, os.Getenv("NODE_ID")) || !strings.EqualFold(orgName, os.Getenv("ORG_NAME")) {
		return authNodeContext{}, authFail(http.StatusUnauthorized, "node_identity_missing", "Trusted node identity is required.")
	}
	local, failure := authLocalNodeContext()
	if failure != nil {
		return authNodeContext{}, failure
	}
	presented := r.Header.Get("X-IPS-Internal-Token")
	if !hmac.Equal([]byte(presented), []byte(local.token)) {
		return authNodeContext{}, authFail(http.StatusUnauthorized, "node_gateway_unauthorized", "Node auth gateway authentication failed.")
	}
	return local, nil
}

func authLocalNodeContext() (authNodeContext, *authFailure) {
	nodeID := strings.TrimSpace(os.Getenv("NODE_ID"))
	orgName := strings.TrimSpace(os.Getenv("ORG_NAME"))
	if !authNodeIDPattern.MatchString(nodeID) || orgName == "" || len(orgName) > 128 {
		return authNodeContext{}, authFail(http.StatusServiceUnavailable, "node_identity_missing", "Node identity is not configured.")
	}
	tokenDir := os.Getenv("IPS_AUTH_NODE_TOKENS")
	if tokenDir == "" {
		tokenDir = "/run/ips-auth-internal"
	}
	expectedBytes, err := os.ReadFile(filepath.Join(tokenDir, nodeID+".token"))
	if err != nil {
		return authNodeContext{}, authFail(http.StatusServiceUnavailable, "node_gateway_unconfigured", "Node auth gateway is not provisioned.")
	}
	expected := strings.TrimSpace(string(expectedBytes))
	if len(expected) < 32 {
		return authNodeContext{}, authFail(http.StatusServiceUnavailable, "node_gateway_unconfigured", "Node auth gateway is not provisioned.")
	}
	return authNodeContext{nodeID: nodeID, orgName: orgName, token: expected}, nil
}

func authRegister(db *sql.DB, cfg Config, ctx authNodeContext, payload map[string]any) (int, any, *authFailure) {
	email, failure := normalizeAuthEmail(payload["email"])
	if failure != nil {
		return 0, nil, failure
	}
	password, ok := payload["password"].(string)
	if !ok || len(password) < 12 || len(password) > 1024 {
		return 0, nil, authFail(http.StatusBadRequest, "weak_password", "Password must be between 12 and 1024 characters.")
	}
	orgName := strings.TrimSpace(authString(payload["organizationName"]))
	if orgName == "" || len(orgName) > 128 || !strings.EqualFold(orgName, ctx.orgName) {
		return 0, nil, authFail(http.StatusForbidden, "organization_mismatch", "Account registration must use this node's organization.")
	}
	var registeredOrg string
	if err := db.QueryRow("SELECT org_name FROM organizations ORDER BY id LIMIT 1").Scan(&registeredOrg); err != nil || !strings.EqualFold(registeredOrg, ctx.orgName) {
		return 0, nil, authFail(http.StatusConflict, "organization_setup_required", "The node organization must be configured before account registration.")
	}
	var exists int
	if err := db.QueryRow("SELECT COUNT(*) FROM auth_users WHERE email = ?", email).Scan(&exists); err != nil {
		return 0, nil, authFail(http.StatusServiceUnavailable, "auth_store_unavailable", "Account storage is temporarily unavailable.")
	}
	if exists != 0 {
		return 0, nil, authFail(http.StatusConflict, "account_exists", "An account with this email already exists on this node.")
	}

	bootstrap := authString(payload["bootstrapToken"])
	isBootstrap := bootstrap != ""
	allowBootstrap := strings.ToLower(strings.TrimSpace(os.Getenv("IPS_ALLOW_BOOTSTRAP"))) != "false"
	allowChannelFirstRegister := strings.ToLower(strings.TrimSpace(os.Getenv("IPS_ALLOW_CHANNEL_FIRST_REGISTER"))) == "true"
	channelName := strings.TrimSpace(authString(payload["channelName"]))
	requestID := ""
	status := "PENDING"
	admin := 0
	if isBootstrap {
		if !allowBootstrap {
			return 0, nil, authFail(http.StatusForbidden, "bootstrap_disabled_on_peer_node", "Bootstrap tokens are only for the first node. Register using an Approval Channel.")
		}
		if !authBootstrapValid(ctx.nodeID, bootstrap) {
			return 0, nil, authFail(http.StatusForbidden, "bootstrap_token_invalid", "The one-time bootstrap token is invalid.")
		}
		var used int
		if err := db.QueryRow("SELECT COUNT(*) FROM auth_bootstrap_consumptions WHERE node_id = ?", ctx.nodeID).Scan(&used); err != nil {
			return 0, nil, authFail(http.StatusServiceUnavailable, "auth_store_unavailable", "Account storage is temporarily unavailable.")
		}
		if used != 0 {
			return 0, nil, authFail(http.StatusConflict, "bootstrap_already_used", "This node's bootstrap token has already been consumed.")
		}
		status, admin = "APPROVED", 1
	} else {
		var adminAccounts int
		if err := db.QueryRow("SELECT COUNT(*) FROM auth_users WHERE status='APPROVED' AND is_admin=1").Scan(&adminAccounts); err != nil {
			return 0, nil, authFail(http.StatusServiceUnavailable, "auth_store_unavailable", "Account storage is temporarily unavailable.")
		}
		if adminAccounts == 0 {
			if !allowChannelFirstRegister {
				return 0, nil, authFail(http.StatusForbidden, "bootstrap_required", "The node's one-time bootstrap account must be created first.")
			}
			admin = 1
		}
		if channelName == "" || len(channelName) > 128 {
			return 0, nil, authFail(http.StatusBadRequest, "approval_channel_required", "Select a channel whose admins will review this account.")
		}
		if _, failure := authChannelAdmins(cfg, ctx, channelName); failure != nil {
			return 0, nil, failure
		}
		response, failure := authDiscoveryRequest(cfg, ctx, http.MethodPost, "/api/auth/requests", map[string]any{
			"email": email, "orgName": ctx.orgName, "channelName": channelName,
		})
		if failure != nil {
			return 0, nil, failure
		}
		requestID = authString(response["requestId"])
		if requestID == "" {
			return 0, nil, authFail(http.StatusBadGateway, "approval_request_invalid", "Discovery did not return a valid approval request.")
		}
	}

	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return 0, nil, authFail(http.StatusInternalServerError, "random_source_failed", "Account setup could not complete.")
	}
	passwordHash, err := pbkdf2.Key(sha256.New, password, salt, authPBKDF2Iterations, 32)
	if err != nil {
		return 0, nil, authFail(http.StatusInternalServerError, "password_hash_failed", "Account setup could not complete.")
	}
	now := time.Now().UTC().Format(time.RFC3339)
	tx, err := db.Begin()
	if err != nil {
		return 0, nil, authFail(http.StatusServiceUnavailable, "auth_store_unavailable", "Account storage is temporarily unavailable.")
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO auth_users(email,password_salt,password_hash,org_name,requested_channel,request_id,status,is_admin,created_at,approved_at)
		VALUES(?,?,?,?,?,?,?,?,?,?)`, email, salt, passwordHash, ctx.orgName, nullIfEmpty(channelName), nullIfEmpty(requestID), status, admin, now, nullableWhen(!isBootstrap, now)); err != nil {
		return 0, nil, authFail(http.StatusConflict, "account_exists", "An account with this email already exists on this node.")
	}
	if isBootstrap {
		if _, err := tx.Exec("INSERT INTO auth_bootstrap_consumptions(node_id,email,used_at) VALUES(?,?,?)", ctx.nodeID, email, now); err != nil {
			return 0, nil, authFail(http.StatusConflict, "bootstrap_already_used", "This node's bootstrap token has already been consumed.")
		}
	}
	event := "ACCOUNT_REGISTERED_PENDING"
	if isBootstrap {
		event = "BOOTSTRAP_ACCOUNT_APPROVED"
	}
	if _, err := tx.Exec("INSERT INTO auth_audit(actor_email,event_type,target_email,channel_name,created_at) VALUES(?,?,?,?,?)", email, event, email, nullIfEmpty(channelName), now); err != nil {
		return 0, nil, authFail(http.StatusServiceUnavailable, "auth_store_unavailable", "Account storage is temporarily unavailable.")
	}
	if err := tx.Commit(); err != nil {
		return 0, nil, authFail(http.StatusServiceUnavailable, "auth_store_unavailable", "Account storage is temporarily unavailable.")
	}
	if isBootstrap {
		return http.StatusCreated, map[string]any{"success": true, "status": status, "message": "Bootstrap account created. Sign in to continue."}, nil
	}
	return http.StatusAccepted, map[string]any{"success": true, "status": status, "message": "Registration recorded; configured channel admins must approve before sign-in."}, nil
}

func authLogin(db *sql.DB, cfg Config, ctx authNodeContext, payload map[string]any) (int, any, *authFailure) {
	email, failure := normalizeAuthEmail(payload["email"])
	if failure != nil {
		return 0, nil, authFail(http.StatusUnauthorized, "invalid_credentials", "Email or password is invalid.")
	}
	password, ok := payload["password"].(string)
	if !ok || len(password) > 1024 {
		return 0, nil, authFail(http.StatusUnauthorized, "invalid_credentials", "Email or password is invalid.")
	}
	now := time.Now().Unix()
	var failureCount, windowStart, lockedUntil int64
	_ = db.QueryRow("SELECT failure_count,window_started,locked_until FROM auth_login_failures WHERE email=?", email).Scan(&failureCount, &windowStart, &lockedUntil)
	if lockedUntil > now {
		return 0, nil, authFail(http.StatusTooManyRequests, "login_rate_limited", "Too many failed sign-in attempts. Try again later.")
	}
	var salt, storedHash []byte
	var orgName, status, requestID string
	var isAdmin int
	err := db.QueryRow("SELECT password_salt,password_hash,org_name,status,COALESCE(request_id,''),is_admin FROM auth_users WHERE email=?", email).Scan(&salt, &storedHash, &orgName, &status, &requestID, &isAdmin)
	if err != nil {
		_, _ = pbkdf2.Key(sha256.New, password, []byte("ips-auth-dummy-salt"), authPBKDF2Iterations, 32)
		recordAuthLoginFailure(db, email, now, failureCount, windowStart)
		return 0, nil, authFail(http.StatusUnauthorized, "invalid_credentials", "Email or password is invalid.")
	}
	actual, err := pbkdf2.Key(sha256.New, password, salt, authPBKDF2Iterations, 32)
	if err != nil {
		return 0, nil, authFail(http.StatusInternalServerError, "password_hash_failed", "Sign-in could not complete.")
	}
	if !hmac.Equal(actual, storedHash) {
		recordAuthLoginFailure(db, email, now, failureCount, windowStart)
		return 0, nil, authFail(http.StatusUnauthorized, "invalid_credentials", "Email or password is invalid.")
	}
	if !strings.EqualFold(orgName, ctx.orgName) {
		return 0, nil, authFail(http.StatusForbidden, "account_node_mismatch", "This account is linked to a different organization.")
	}
	if status == "PENDING" && requestID != "" {
		query := url.Values{"nodeId": {ctx.nodeID}, "requestId": {requestID}}
		response, syncFailure := authDiscoveryRequest(cfg, ctx, http.MethodGet, "/api/auth/requests/status?"+query.Encode(), nil)
		if syncFailure != nil {
			return 0, nil, syncFailure
		}
		newStatus := authString(response["status"])
		if newStatus == "APPROVED" || newStatus == "REJECTED" {
			if _, err := db.Exec("UPDATE auth_users SET status=?,approved_at=CASE WHEN ?='APPROVED' THEN ? ELSE approved_at END WHERE email=? AND status='PENDING'", newStatus, newStatus, time.Now().UTC().Format(time.RFC3339), email); err != nil {
				return 0, nil, authFail(http.StatusServiceUnavailable, "auth_store_unavailable", "Account storage is temporarily unavailable.")
			}
			status = newStatus
		}
	}
	if status == "PENDING" {
		return 0, nil, authFail(http.StatusForbidden, "approval_pending", "Account is awaiting configured channel-admin approval.")
	}
	if status != "APPROVED" {
		return 0, nil, authFail(http.StatusForbidden, "approval_rejected", "This account was rejected by channel admins.")
	}
	_, _ = db.Exec("DELETE FROM auth_login_failures WHERE email=?", email)
	tokenBytes, csrfBytes := make([]byte, 32), make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return 0, nil, authFail(http.StatusInternalServerError, "random_source_failed", "Sign-in could not complete.")
	}
	if _, err := rand.Read(csrfBytes); err != nil {
		return 0, nil, authFail(http.StatusInternalServerError, "random_source_failed", "Sign-in could not complete.")
	}
	token := base64.RawURLEncoding.EncodeToString(tokenBytes)
	csrf := base64.RawURLEncoding.EncodeToString(csrfBytes)
	expires := time.Now().Add(authSessionTTL).Unix()
	if _, err := db.Exec("INSERT INTO auth_sessions(token_hash,csrf_hash,email,expires_at,created_at) VALUES(?,?,?,?,?)", digestAuthToken(token), digestAuthToken(csrf), email, expires, time.Now().UTC().Format(time.RFC3339)); err != nil {
		return 0, nil, authFail(http.StatusServiceUnavailable, "auth_store_unavailable", "Sign-in could not complete.")
	}
	_ = recordAuthAudit(db, email, "LOGIN", email, "")
	return http.StatusOK, map[string]any{"success": true, "sessionToken": token, "csrfToken": csrf, "expiresAt": expires, "user": map[string]any{"email": email, "orgName": orgName, "isAdmin": isAdmin == 1}}, nil
}

func authValidate(db *sql.DB, cfg Config, ctx authNodeContext, payload map[string]any) (int, any, *authFailure) {
	token := authString(payload["sessionToken"])
	actor, sessionHash, csrfHash, failure := authSession(db, ctx, token)
	if failure != nil {
		return 0, nil, failure
	}
	csrf := authString(payload["csrfToken"])
	if payload["requireCsrf"] == true && !hmac.Equal([]byte(digestAuthToken(csrf)), []byte(csrfHash)) {
		return 0, nil, authFail(http.StatusForbidden, "csrf_invalid", "The CSRF token is invalid.")
	}
	adminChannels := []string{}
	networks, discoveryFailure := authNetworks(cfg, ctx)
	if discoveryFailure == nil {
		for _, network := range networks {
			if authOrgInAdmins(actor.orgName, network["admins"]) {
				if name := authString(network["channelName"]); name != "" {
					adminChannels = append(adminChannels, name)
				}
			}
		}
	}
	_ = sessionHash
	return http.StatusOK, map[string]any{
		"success": true,
		"csrfToken": nullableWhen(csrf == "", csrf),
		"user": map[string]any{"email": actor.email, "orgName": actor.orgName, "status": actor.status, "isAdmin": actor.isAdmin},
		"adminChannels": adminChannels,
	}, nil
}

func authApprove(db *sql.DB, cfg Config, ctx authNodeContext, payload map[string]any) (int, any, *authFailure) {
	email, failure := normalizeAuthEmail(payload["email"])
	if failure != nil {
		return 0, nil, failure
	}
	channelName := strings.TrimSpace(authString(payload["channelName"]))
	if channelName == "" || len(channelName) > 128 {
		return 0, nil, authFail(http.StatusBadRequest, "invalid_channel", "A valid approval channel is required.")
	}
	action := strings.ToUpper(strings.TrimSpace(authString(payload["action"])))
	if action != "APPROVE" && action != "REJECT" {
		return 0, nil, authFail(http.StatusBadRequest, "invalid_action", "Action must be APPROVE or REJECT.")
	}
	actor, _, csrfHash, failure := authSession(db, ctx, authString(payload["sessionToken"]))
	if failure != nil {
		return 0, nil, failure
	}
	if actor.email == email {
		return 0, nil, authFail(http.StatusForbidden, "self_approval_denied", "An account cannot approve its own request.")
	}
	if !actor.isAdmin {
		return 0, nil, authFail(http.StatusForbidden, "not_channel_admin", "This account is not authorized to review registrations.")
	}
	csrf := authString(payload["csrfToken"])
	if csrf == "" || !hmac.Equal([]byte(digestAuthToken(csrf)), []byte(csrfHash)) {
		return 0, nil, authFail(http.StatusForbidden, "csrf_invalid", "The CSRF token is invalid.")
	}
	admins, failure := authChannelAdmins(cfg, ctx, channelName)
	if failure != nil {
		return 0, nil, failure
	}
	if !authOrgInList(actor.orgName, admins) {
		return 0, nil, authFail(http.StatusForbidden, "not_channel_admin", "This organization is not a configured admin of the selected channel.")
	}
	response, failure := authDiscoveryRequest(cfg, ctx, http.MethodPost, "/api/auth/requests/vote", map[string]any{"requestEmail": email, "channelName": channelName, "action": action})
	if failure != nil {
		return 0, nil, failure
	}
	_ = recordAuthAudit(db, actor.email, "ACCOUNT_"+action, email, channelName)
	return http.StatusOK, response, nil
}

func authLogout(db *sql.DB, ctx authNodeContext, payload map[string]any) (int, any, *authFailure) {
	token := authString(payload["sessionToken"])
	actor, sessionHash, csrfHash, failure := authSession(db, ctx, token)
	if failure != nil {
		return 0, nil, failure
	}
	csrf := authString(payload["csrfToken"])
	if csrf == "" || !hmac.Equal([]byte(digestAuthToken(csrf)), []byte(csrfHash)) {
		return 0, nil, authFail(http.StatusForbidden, "csrf_invalid", "The CSRF token is invalid.")
	}
	if _, err := db.Exec("DELETE FROM auth_sessions WHERE token_hash=?", sessionHash); err != nil {
		return 0, nil, authFail(http.StatusServiceUnavailable, "auth_store_unavailable", "Sign-out could not complete.")
	}
	_ = recordAuthAudit(db, actor.email, "LOGOUT", actor.email, "")
	return http.StatusOK, map[string]any{"success": true, "message": "Signed out."}, nil
}

func authSession(db *sql.DB, ctx authNodeContext, token string) (authUser, string, string, *authFailure) {
	if len(token) < 32 || len(token) > 128 {
		return authUser{}, "", "", authFail(http.StatusUnauthorized, "session_required", "Sign in to continue.")
	}
	hash := digestAuthToken(token)
	var user authUser
	var isAdmin int
	var expires int64
	var csrfHash string
	err := db.QueryRow(`SELECT s.csrf_hash,s.expires_at,u.email,u.org_name,u.status,u.is_admin
		FROM auth_sessions s JOIN auth_users u ON u.email=s.email WHERE s.token_hash=?`, hash).
		Scan(&csrfHash, &expires, &user.email, &user.orgName, &user.status, &isAdmin)
	if err != nil || expires <= time.Now().Unix() {
		if err == nil {
			_, _ = db.Exec("DELETE FROM auth_sessions WHERE token_hash=?", hash)
		}
		return authUser{}, "", "", authFail(http.StatusUnauthorized, "session_invalid", "Session expired or signed out.")
	}
	if user.status != "APPROVED" {
		_, _ = db.Exec("DELETE FROM auth_sessions WHERE token_hash=?", hash)
		return authUser{}, "", "", authFail(http.StatusForbidden, "approval_required", "Account approval is required.")
	}
	if !strings.EqualFold(user.orgName, ctx.orgName) {
		return authUser{}, "", "", authFail(http.StatusForbidden, "account_node_mismatch", "This account is linked to a different organization.")
	}
	user.isAdmin = isAdmin == 1
	return user, hash, csrfHash, nil
}

func authChannelAdmins(cfg Config, ctx authNodeContext, channelName string) ([]string, *authFailure) {
	networks, failure := authNetworks(cfg, ctx)
	if failure != nil {
		return nil, failure
	}
	for _, network := range networks {
		if !strings.EqualFold(authString(network["channelName"]), channelName) {
			continue
		}
		admins, ok := network["admins"].([]any)
		if !ok || len(admins) == 0 {
			break
		}
		result := make([]string, 0, len(admins))
		for _, value := range admins {
			if name := strings.TrimSpace(authString(value)); name != "" {
				result = append(result, name)
			}
		}
		if len(result) == 0 {
			break
		}
		return result, nil
	}
	return nil, authFail(http.StatusForbidden, "channel_admins_unavailable", "The selected channel has no verifiable configured admin organizations.")
}

func authNetworks(cfg Config, ctx authNodeContext) ([]map[string]any, *authFailure) {
	if cfg.DiscoveryURL == "" {
		return nil, authFail(http.StatusServiceUnavailable, "discovery_unavailable", "Channel-admin authorization could not be verified.")
	}
	target := strings.TrimSuffix(cfg.DiscoveryURL, "/") + "/api/networks"
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return nil, authFail(http.StatusServiceUnavailable, "discovery_unavailable", "Channel-admin authorization could not be verified.")
	}
	setAuthNodeHeaders(req, ctx)
	client := &http.Client{Timeout: 4 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, authFail(http.StatusServiceUnavailable, "discovery_unavailable", "Channel-admin authorization could not be verified.")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, authFail(http.StatusServiceUnavailable, "discovery_unavailable", "Channel-admin authorization could not be verified.")
	}
	var items []map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, authMaxBody)).Decode(&items); err != nil {
		return nil, authFail(http.StatusBadGateway, "discovery_response_invalid", "Discovery returned an invalid channel list.")
	}
	return items, nil
}

func authDiscoveryRequest(cfg Config, ctx authNodeContext, method, path string, payload map[string]any) (map[string]any, *authFailure) {
	if cfg.DiscoveryURL == "" {
		return nil, authFail(http.StatusServiceUnavailable, "discovery_unavailable", "Discovery is required for channel-admin authorization.")
	}
	var body io.Reader
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return nil, authFail(http.StatusInternalServerError, "request_encode_failed", "The request could not be prepared.")
		}
		body = strings.NewReader(string(encoded))
	}
	target := strings.TrimSuffix(cfg.DiscoveryURL, "/") + path
	req, err := http.NewRequest(method, target, body)
	if err != nil {
		return nil, authFail(http.StatusBadGateway, "discovery_unavailable", "Discovery could not be reached.")
	}
	req.Header.Set("Accept", "application/json")
	setAuthNodeHeaders(req, ctx)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := &http.Client{Timeout: 4 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, authFail(http.StatusServiceUnavailable, "discovery_unavailable", "Discovery is temporarily unavailable.")
	}
	defer resp.Body.Close()
	var result map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, authMaxBody)).Decode(&result); err != nil {
		return nil, authFail(http.StatusBadGateway, "discovery_response_invalid", "Discovery returned an invalid response.")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		code := authString(result["error"])
		message := authString(result["message"])
		if message == "" {
			message = "Discovery rejected the authorization request."
		}
		if code == "" {
			code = "discovery_rejected"
		}
		return nil, authFail(resp.StatusCode, code, message)
	}
	return result, nil
}

func setAuthNodeHeaders(req *http.Request, ctx authNodeContext) {
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-IPS-Node-ID", ctx.nodeID)
	req.Header.Set("X-IPS-Node-Org", ctx.orgName)
	req.Header.Set("X-IPS-Internal-Token", ctx.token)
}

func readAuthJSON(w http.ResponseWriter, r *http.Request) (map[string]any, *authFailure) {
	r.Body = http.MaxBytesReader(w, r.Body, authMaxBody)
	defer r.Body.Close()
	var value map[string]any
	if err := json.NewDecoder(r.Body).Decode(&value); err != nil || value == nil {
		return nil, authFail(http.StatusBadRequest, "invalid_json", "Request body must be a JSON object.")
	}
	return value, nil
}

func normalizeAuthEmail(value any) (string, *authFailure) {
	email, ok := value.(string)
	if !ok {
		return "", authFail(http.StatusBadRequest, "invalid_email", "A valid email address is required.")
	}
	email = strings.ToLower(strings.TrimSpace(email))
	if len(email) > 254 || strings.ContainsAny(email, " \t\r\n") {
		return "", authFail(http.StatusBadRequest, "invalid_email", "A valid email address is required.")
	}
	parsed, err := mail.ParseAddress(email)
	if err != nil || parsed.Address != email || !authEmailPattern.MatchString(email) {
		return "", authFail(http.StatusBadRequest, "invalid_email", "A valid email address is required.")
	}
	return email, nil
}

func authBootstrapValid(nodeID, presented string) bool {
	if presented == "" {
		return false
	}
	dir := os.Getenv("IPS_AUTH_BOOTSTRAP_DIR")
	if dir == "" {
		dir = "/run/ips-auth-bootstrap"
	}
	data, err := os.ReadFile(filepath.Join(dir, nodeID+".token"))
	if err != nil {
		return false
	}
	expected := strings.TrimSpace(string(data))
	return len(expected) >= 32 && hmac.Equal([]byte(presented), []byte(expected))
}

func authSessionUser(db *sql.DB, ctx authNodeContext, token string) (authUser, *authFailure) {
	user, _, _, failure := authSession(db, ctx, token)
	return user, failure
}

func authOrgInAdmins(orgName string, value any) bool {
	admins, ok := value.([]any)
	if !ok {
		return false
	}
	for _, item := range admins {
		if strings.EqualFold(strings.TrimSpace(authString(item)), orgName) {
			return true
		}
	}
	return false
}

func authOrgInList(orgName string, admins []string) bool {
	for _, admin := range admins {
		if strings.EqualFold(admin, orgName) {
			return true
		}
	}
	return false
}

func recordAuthLoginFailure(db *sql.DB, email string, now, failureCount, windowStart int64) {
	if now-windowStart >= 900 {
		failureCount, windowStart = 0, now
	}
	failureCount++
	lockedUntil := int64(0)
	if failureCount >= 8 {
		lockedUntil = now + 900
	}
	_, _ = db.Exec(`INSERT INTO auth_login_failures(email,failure_count,window_started,locked_until) VALUES(?,?,?,?)
		ON CONFLICT(email) DO UPDATE SET failure_count=excluded.failure_count,window_started=excluded.window_started,locked_until=excluded.locked_until`, email, failureCount, windowStart, lockedUntil)
}

func recordAuthAudit(db *sql.DB, actor, event, target, channel string) error {
	_, err := db.Exec("INSERT INTO auth_audit(actor_email,event_type,target_email,channel_name,created_at) VALUES(?,?,?,?,?)", actor, event, target, nullIfEmpty(channel), time.Now().UTC().Format(time.RFC3339))
	return err
}

func digestAuthToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func authString(value any) string {
	result, _ := value.(string)
	return result
}

func authFail(status int, code, message string) *authFailure {
	return &authFailure{status: status, code: code, message: message}
}

func authJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	jsonResponse(w, status, value)
}

func nullIfEmpty(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func nullableWhen(condition bool, value any) any {
	if condition {
		return nil
	}
	return value
}

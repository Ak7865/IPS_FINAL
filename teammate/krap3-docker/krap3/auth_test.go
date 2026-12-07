package main

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestKRAP3AuthBootstrapAndPendingApprovalFailClosed(t *testing.T) {
	dir := t.TempDir()
	bootstrapDir := t.TempDir()
	t.Setenv("NODE_ID", "node-a")
	t.Setenv("ORG_NAME", "NodeA")
	t.Setenv("IPS_AUTH_NODE_TOKENS", dir)
	t.Setenv("IPS_AUTH_BOOTSTRAP_DIR", bootstrapDir)
	if err := os.WriteFile(filepath.Join(dir, "node-a.token"), []byte("internal-token-value-longer-than-thirty-two-bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bootstrapDir, "node-a.token"), []byte("bootstrap-token-value-longer-than-thirty-two-bytes"), 0600); err != nil {
		t.Fatal(err)
	}

	discovery := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/networks":
			_, _ = w.Write([]byte(`[{"channelName":"consortium","admins":["NodeA","NodeB"]}]`))
		case "/api/auth/requests":
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"success":true,"status":"PENDING","requestId":"auth-node-a-1"}`))
		case "/api/auth/requests/status":
			_, _ = w.Write([]byte(`{"status":"PENDING","required":2,"approvals":0}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer discovery.Close()
	cfg := Config{DiscoveryURL: discovery.URL}
	ctx := authNodeContext{nodeID: "node-a", orgName: "NodeA", token: "internal-token-value-longer-than-thirty-two-bytes"}

	db := sqlOpenAuthTest(t)
	defer db.Close()
	if _, err := db.Exec("INSERT INTO organizations(org_name,password_hash) VALUES(?,?)", "NodeA", "legacy-hash"); err != nil {
		t.Fatal(err)
	}

	status, _, failure := authRegister(db, cfg, ctx, map[string]any{
		"email": "admin@example.org", "password": "correct horse battery staple", "organizationName": "NodeA", "bootstrapToken": "bootstrap-token-value-longer-than-thirty-two-bytes",
	})
	if failure != nil || status != http.StatusCreated {
		t.Fatalf("bootstrap registration status=%d failure=%v", status, failure)
	}

	status, login, failure := authLogin(db, cfg, ctx, map[string]any{"email": "admin@example.org", "password": "correct horse battery staple"})
	if failure != nil || status != http.StatusOK {
		t.Fatalf("bootstrap login status=%d failure=%v", status, failure)
	}
	loginBody := login.(map[string]any)
	token := loginBody["sessionToken"].(string)
	csrf := loginBody["csrfToken"].(string)
	validatedStatus, validated, failure := authValidate(db, cfg, ctx, map[string]any{"sessionToken": token, "csrfToken": csrf, "requireCsrf": true})
	if failure != nil || validatedStatus != http.StatusOK || validated.(map[string]any)["success"] != true {
		t.Fatalf("session validation status=%d failure=%v", validatedStatus, failure)
	}
	_, _, failure = authValidate(db, cfg, ctx, map[string]any{"sessionToken": token, "csrfToken": "wrong-csrf-token", "requireCsrf": true})
	if failure == nil || failure.status != http.StatusForbidden {
		t.Fatalf("invalid CSRF token was not rejected: %v", failure)
	}

	status, _, failure = authRegister(db, cfg, ctx, map[string]any{
		"email": "member@example.org", "password": "correct horse battery staple", "organizationName": "NodeA", "channelName": "consortium",
	})
	if failure != nil || status != http.StatusAccepted {
		t.Fatalf("pending registration status=%d failure=%v", status, failure)
	}
	_, _, failure = authLogin(db, cfg, ctx, map[string]any{"email": "member@example.org", "password": "correct horse battery staple"})
	if failure == nil || failure.status != http.StatusForbidden || failure.code != "approval_pending" {
		t.Fatalf("pending account was not blocked: %v", failure)
	}
}

func sqlOpenAuthTest(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite3", filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := authSchema(db); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE organizations (id INTEGER PRIMARY KEY, org_name TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL)`); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	return db
}

func TestAuthInternalHandlerRejectsInvalidNodeToken(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NODE_ID", "node-a")
	t.Setenv("ORG_NAME", "NodeA")
	t.Setenv("IPS_AUTH_NODE_TOKENS", dir)
	if err := os.WriteFile(filepath.Join(dir, "node-a.token"), []byte("expected-token-value-longer-than-thirty-two-bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	db := sqlOpenAuthTest(t)
	defer db.Close()
	handler := authInternalHandler(db, Config{})
	request := httptest.NewRequest(http.MethodGet, "/internal/health", nil)
	request.RemoteAddr = "127.0.0.1:4444"
	request.Header.Set("X-IPS-Node-ID", "node-a")
	request.Header.Set("X-IPS-Node-Org", "NodeA")
	request.Header.Set("X-IPS-Internal-Token", "incorrect-token")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("invalid internal token returned status %d", response.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || body["error"] != "node_gateway_unauthorized" {
		t.Fatalf("unexpected auth error response: %s", response.Body.String())
	}
}

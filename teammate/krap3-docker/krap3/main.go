package main

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type Config struct {
	RootDir      string
	APIPort      string
	UIPort       string
	DBPath       string
	RulesPath    string
	PIDFile      string
	DiscoveryURL string
}

type OrgRecord struct {
	ID        int
	OrgName   string
	CreatedAt string
}

func getRootDir() string {
	if kHome := os.Getenv("KRAP3_HOME"); kHome != "" {
		return kHome
	}
	wd, err := os.Getwd()
	if err == nil {
		if _, err := os.Stat(filepath.Join(wd, "blockchain")); err == nil {
			return wd
		}
	}
	exe, err := os.Executable()
	if err == nil {
		dir := filepath.Dir(exe)
		if _, err := os.Stat(filepath.Join(dir, "blockchain")); err == nil {
			return dir
		}
	}
	if _, err := os.Stat("/app"); err == nil {
		return "/app"
	}
	return wd
}

func expandPackageIfNeeded(rootDir string) error {
	peerBin := filepath.Join(rootDir, "blockchain", "bin", "peer")
	webIndex := filepath.Join(rootDir, "web", "index.html")
	if _, err := os.Stat(peerBin); err == nil {
		if _, err := os.Stat(webIndex); err == nil {
			return nil // already expanded
		}
	}

	candidates := []string{
		os.Getenv("KRAP3_PACKAGE"),
		filepath.Join(rootDir, "krap3-package.tar.gz"),
		"/opt/krap3-package.tar.gz",
		"/dist/krap3-package.tar.gz",
	}

	var pkgPath string
	for _, c := range candidates {
		if c != "" {
			if _, err := os.Stat(c); err == nil {
				pkgPath = c
				break
			}
		}
	}

	if pkgPath == "" {
		return nil
	}

	log.Printf("[KRAP3] Appliance distribution package detected: %s. Expanding into %s...\n", pkgPath, rootDir)
	if err := os.MkdirAll(rootDir, 0755); err != nil {
		return fmt.Errorf("failed to create rootDir %s: %w", rootDir, err)
	}

	cmd := exec.Command("tar", "-xzf", pkgPath, "-C", rootDir)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("failed to unpack %s: %w (%s)", pkgPath, err, string(out))
	}

	_ = exec.Command("chmod", "-R", "+x", filepath.Join(rootDir, "blockchain", "bin")).Run()
	_ = exec.Command("chmod", "-R", "+x", filepath.Join(rootDir, "blockchain", "scripts")).Run()
	if _, err := os.Stat(filepath.Join(rootDir, "krap3")); err == nil {
		_ = os.Chmod(filepath.Join(rootDir, "krap3"), 0755)
	}

	log.Println("[KRAP3] Appliance expansion complete.")
	return nil
}

func isPortListening(port string) bool {
	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+port, 250*time.Millisecond)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func isNamedProcessAlive(pid int, expectedName string) bool {
	if pid <= 0 || pid == os.Getpid() {
		return false
	}
	if err := syscall.Kill(pid, 0); err != nil {
		return false
	}
	cmdlineBytes, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil || len(cmdlineBytes) == 0 {
		return false
	}
	normalized := strings.ReplaceAll(string(cmdlineBytes), "\x00", " ")
	return strings.Contains(normalized, expectedName)
}

func readPID(pidFile string, expectedName string) (int, bool) {
	bytes, err := os.ReadFile(pidFile)
	if err != nil {
		return 0, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(bytes)))
	if err != nil {
		return 0, false
	}
	if isNamedProcessAlive(pid, expectedName) {
		return pid, true
	}
	_ = os.Remove(pidFile)
	return pid, false
}

func checkServiceStatus(rootDir string) (ordererRunning, peerRunning bool) {
	ordererPIDFile := filepath.Join(rootDir, "blockchain", "data", "orderer", "orderer.pid")
	peerPIDFile := filepath.Join(rootDir, "blockchain", "data", "peer", "peer.pid")
	_, ordererRunning = readPID(ordererPIDFile, "orderer")
	_, peerRunning = readPID(peerPIDFile, "peer")
	return
}

func startBlockchainNodes(rootDir, orgName string) error {
	ordererRunning, peerRunning := checkServiceStatus(rootDir)
	if ordererRunning && peerRunning {
		log.Println("[KRAP3] Orderer and Peer are already running.")
		return nil
	}

	// Clean up any stale or half-running state before launch
	if ordererRunning || peerRunning {
		log.Println("[KRAP3] Cleaning up partially running blockchain nodes before start...")
		_ = stopBlockchainNodes(rootDir)
		time.Sleep(500 * time.Millisecond)
	}

	startScript := filepath.Join(rootDir, "blockchain", "scripts", "start.sh")
	if _, err := os.Stat(startScript); os.IsNotExist(err) {
		return fmt.Errorf("start script not found at %s", startScript)
	}

	log.Printf("[KRAP3] Launching blockchain nodes for organization '%s'...\n", orgName)
	cmd := exec.Command("bash", startScript, orgName)
	cmd.Dir = filepath.Join(rootDir, "blockchain", "data")

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("failed to start blockchain script: %w", err)
	}

	go func() {
		_ = cmd.Wait()
	}()

	for i := 0; i < 10; i++ {
		time.Sleep(500 * time.Millisecond)
		oRun, pRun := checkServiceStatus(rootDir)
		if oRun && pRun {
			log.Println("[KRAP3] Orderer and Peer successfully started.")
			return nil
		}
	}
	return nil
}

func stopBlockchainNodes(rootDir string) error {
	ordererPIDFile := filepath.Join(rootDir, "blockchain", "data", "orderer", "orderer.pid")
	peerPIDFile := filepath.Join(rootDir, "blockchain", "data", "peer", "peer.pid")

	ordererPID, ordererAlive := readPID(ordererPIDFile, "orderer")
	peerPID, peerAlive := readPID(peerPIDFile, "peer")

	stopScript := filepath.Join(rootDir, "blockchain", "scripts", "stop.sh")
	if _, err := os.Stat(stopScript); err == nil {
		cmd := exec.Command("bash", stopScript)
		cmd.Dir = filepath.Join(rootDir, "blockchain", "data")
		_ = cmd.Run()
	}

	if ordererAlive {
		for i := 0; i < 20; i++ {
			if err := syscall.Kill(ordererPID, 0); err != nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		_ = syscall.Kill(ordererPID, syscall.SIGKILL)
		_ = os.Remove(ordererPIDFile)
	}

	if peerAlive {
		for i := 0; i < 20; i++ {
			if err := syscall.Kill(peerPID, 0); err != nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		_ = syscall.Kill(peerPID, syscall.SIGKILL)
		_ = os.Remove(peerPIDFile)
	}

	currentPID := os.Getpid()
	entries, err := os.ReadDir("/proc")
	if err == nil {
		for _, entry := range entries {
			pid, err := strconv.Atoi(entry.Name())
			if err != nil || pid == currentPID {
				continue
			}
			cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
			if err != nil {
				continue
			}
			cmdStr := strings.ReplaceAll(string(cmdline), "\x00", " ")
			if strings.Contains(cmdStr, "orderer") || (strings.Contains(cmdStr, "peer") && strings.Contains(cmdStr, "node")) {
				if proc, err := os.FindProcess(pid); err == nil {
					_ = proc.Signal(syscall.SIGKILL)
				}
			}
		}
	}
	return nil
}

func stopKrap3Server(cfg Config) {
	currentPID := os.Getpid()

	// 1. Check PID recorded in PID files
	pidFiles := []string{
		cfg.PIDFile,
		filepath.Join(cfg.RootDir, "blockchain", "data", "krap3.pid"),
		filepath.Join(cfg.RootDir, "krap3.pid"),
	}
	for _, pf := range pidFiles {
		if pid, alive := readPID(pf, "krap3"); alive && pid != currentPID {
			if proc, err := os.FindProcess(pid); err == nil {
				_ = proc.Signal(syscall.SIGTERM)
			}
		}
		_ = os.Remove(pf)
	}

	// 2. Scan /proc for any other running krap3 processes
	entries, err := os.ReadDir("/proc")
	if err == nil {
		for _, entry := range entries {
			pid, err := strconv.Atoi(entry.Name())
			if err != nil || pid == currentPID {
				continue
			}
			cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
			if err != nil {
				continue
			}
			cmdStr := string(cmdline)
			if strings.Contains(cmdStr, "krap3") && !strings.Contains(cmdStr, "reset") && !strings.Contains(cmdStr, "status") {
				if proc, err := os.FindProcess(pid); err == nil {
					_ = proc.Signal(syscall.SIGTERM)
				}
			}
		}
	}

	// 3. Wait up to 3 seconds for ports to be released
	for i := 0; i < 30; i++ {
		ln1, err1 := net.Listen("tcp", ":"+cfg.APIPort)
		ln2, err2 := net.Listen("tcp", ":"+cfg.UIPort)
		if err1 == nil {
			_ = ln1.Close()
		}
		if err2 == nil {
			_ = ln2.Close()
		}
		if err1 == nil && err2 == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func safeRemoveAll(path string) {
	_ = filepath.Walk(path, func(p string, info os.FileInfo, err error) error {
		if err == nil && info.IsDir() {
			_ = os.Chmod(p, 0777)
		}
		return nil
	})
	_ = os.RemoveAll(path)
}

func cleanGeneratedFiles(cfg Config) {
	bData := filepath.Join(cfg.RootDir, "blockchain", "data")
	targets := []string{
		filepath.Join(bData, "organizations"),
		filepath.Join(bData, "orderer"),
		filepath.Join(bData, "peer"),
		filepath.Join(bData, "crypto-config.yaml"),
		cfg.DBPath,
		cfg.DBPath + "-journal",
		cfg.DBPath + "-shm",
		cfg.DBPath + "-wal",
		cfg.RulesPath,
		cfg.PIDFile,
	}

	for _, target := range targets {
		safeRemoveAll(target)
	}

	if files, err := os.ReadDir(bData); err == nil {
		for _, f := range files {
			name := f.Name()
			if strings.HasSuffix(name, ".log") || strings.HasSuffix(name, ".pid") {
				_ = os.Remove(filepath.Join(bData, name))
			}
		}
	}
}

func printUsage() {
	fmt.Println("KRAP3 - Hyperledger Fabric Node Appliance")
	fmt.Println("\nUsage:")
	fmt.Println("  krap3 start         - Start Orderer, Peer, API Server (8080), and UI Server (3000)")
	fmt.Println("  krap3 start api     - Start Orderer, Peer, and API Server only (8080)")
	fmt.Println("  krap3 start ui      - Start UI Server only (3000)")
	fmt.Println("  krap3 ui            - Start UI Server only (3000)")
	fmt.Println("  krap3 stop          - Stop all running nodes and servers")
	fmt.Println("  krap3 status        - Display current status of nodes, API, and UI servers")
	fmt.Println("  krap3 reset         - Clear generated files and start all from scratch")
	fmt.Println("                        (use 'krap3 reset --no-start' to clear without starting)")
	fmt.Println()
}

func main() {
	rootDir := getRootDir()

	apiPort := os.Getenv("API_PORT")
	if apiPort == "" {
		apiPort = os.Getenv("PORT")
	}
	if apiPort == "" {
		apiPort = "8080"
	}

	uiPort := os.Getenv("UI_PORT")
	if uiPort == "" {
		uiPort = os.Getenv("WEB_PORT")
	}
	if uiPort == "" {
		uiPort = "3000"
	}

	discoveryURL := os.Getenv("DISCOVERY_URL")
	if discoveryURL == "" {
		discoveryURL = "http://localhost:8090"
	}

	// Database, rules, and runtime files are kept outside the blockchain folder
	dbDir := filepath.Join(rootDir, "database")
	dbPath := filepath.Join(dbDir, "krap3.db")
	rulesPath := filepath.Join(dbDir, "suricata.rules")
	pidFile := filepath.Join(dbDir, "krap3.pid")

	cfg := Config{
		RootDir:      rootDir,
		APIPort:      apiPort,
		UIPort:       uiPort,
		DBPath:       dbPath,
		RulesPath:    rulesPath,
		PIDFile:      pidFile,
		DiscoveryURL: discoveryURL,
	}

	cmd := "help"
	if len(os.Args) > 1 {
		cmd = strings.ToLower(os.Args[1])
	}

	switch cmd {
	case "start":
		subCmd := ""
		if len(os.Args) > 2 {
			subCmd = strings.ToLower(os.Args[2])
		}
		handleCLIStart(cfg, subCmd)
	case "ui":
		handleCLIStart(cfg, "ui")
	case "stop":
		handleCLIStop(cfg)
	case "status":
		handleCLIStatus(cfg)
	case "reset":
		handleCLIReset(cfg)
	default:
		printUsage()
	}
}

func handleCLIStart(cfg Config, mode string) {
	if pid, alive := readPID(cfg.PIDFile, "krap3"); alive {
		fmt.Printf("⚠️  KRAP3 is already running on PID %d\n", pid)
		fmt.Printf("   API: http://localhost:%s\n", cfg.APIPort)
		fmt.Printf("   UI:  http://localhost:%s\n", cfg.UIPort)
		fmt.Println("To stop it, run: krap3 stop")
		return
	}

	// Expand packaged appliance distribution if present
	if err := expandPackageIfNeeded(cfg.RootDir); err != nil {
		log.Printf("Warning: failed to expand appliance package: %v", err)
	}

	db, err := initDB(cfg.DBPath)
	if err != nil {
		log.Fatalf("Failed to initialize SQLite database at %s: %v", cfg.DBPath, err)
	}
	defer db.Close()

	// Initial sync of rules to database/suricata.rules
	_ = syncSuricataRules(db, cfg.RulesPath)

	fmt.Println("==================================================================")
	fmt.Println("  KRAP3 - Fabric Node Appliance")
	fmt.Println("==================================================================")
	fmt.Printf("📁 Working Directory: %s\n", cfg.RootDir)
	fmt.Printf("💾 SQLite Database:   %s\n", cfg.DBPath)
	fmt.Printf("🛡️  Suricata Rules:    %s\n", cfg.RulesPath)
	if cfg.DiscoveryURL != "" {
		fmt.Printf("🧭 Discovery Server:  %s\n", cfg.DiscoveryURL)
	}

	startAPI := mode == "" || mode == "all" || mode == "api"
	startUI := mode == "" || mode == "all" || mode == "ui"

	if startAPI {
		org, err := getFirstOrg(db)
		if err != nil {
			log.Printf("Warning: error reading organizations: %v", err)
		}

		if org == nil && os.Getenv("ORG_NAME") != "" {
			envOrg := os.Getenv("ORG_NAME")
			bootstrapSecret := make([]byte, 32)
			if _, err := rand.Read(bootstrapSecret); err != nil {
				log.Fatalf("Failed to initialize organization credentials: %v", err)
			}
			hash := hashPassword(fmt.Sprintf("%x", bootstrapSecret))
			_, _ = db.Exec("INSERT OR IGNORE INTO organizations (org_name, password_hash) VALUES (?, ?)", envOrg, hash)
			org, _ = getFirstOrg(db)
			if org != nil {
				log.Printf("[KRAP3] Initialized organization '%s' from environment.\n", org.OrgName)
			}
		}

		if org != nil {
			fmt.Printf("🏢 Registered Organization: %s (Created: %s)\n", org.OrgName, org.CreatedAt)
			fmt.Println("🚀 Starting local Orderer and Peer nodes...")
			if err := startBlockchainNodes(cfg.RootDir, org.OrgName); err != nil {
				log.Printf("Warning: failed to start blockchain nodes: %v", err)
			}
		} else {
			fmt.Println("ℹ️  No organization registered yet.")
			fmt.Printf("👉 Open http://localhost:%s in your browser to register.\n", cfg.UIPort)
		}

		// Connect to gateway if joined
		gw := getNodeState(db, "bootstrap_gateway")
		if gw != "" {
			stopChan := make(chan struct{})
			StartRemoteLedgerListener(gw, db, cfg.RulesPath, cfg.APIPort, cfg.UIPort, stopChan)
		}

		// Background discovery heartbeat & channel mesh sync
		if cfg.DiscoveryURL != "" {
			go func() {
				ticker := time.NewTicker(6 * time.Second)
				defer ticker.Stop()
				for {
					sendDiscoveryHeartbeat(cfg, db)
					SyncChannelMesh(cfg, db)
					<-ticker.C
				}
			}()
		}
	}

	_ = os.MkdirAll(filepath.Dir(cfg.PIDFile), 0755)
	if err := os.WriteFile(cfg.PIDFile, []byte(strconv.Itoa(os.Getpid())), 0644); err != nil {
		log.Printf("Warning: could not write PID file: %v", err)
	}
	defer os.Remove(cfg.PIDFile)

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigChan
		fmt.Println("\n[KRAP3] Received shutdown signal. Stopping services...")
		if startAPI {
			_ = stopBlockchainNodes(cfg.RootDir)
		}
		_ = os.Remove(cfg.PIDFile)
		os.Exit(0)
	}()

	errChan := make(chan error, 2)

	if startAPI {
		go func() {
			if err := startAPIServer(cfg, db); err != nil && err != http.ErrServerClosed {
				errChan <- fmt.Errorf("API server error: %w", err)
			}
		}()
		fmt.Printf("⚡ API Server:     \033[1;36mhttp://localhost:%s\033[0m\n", cfg.APIPort)
	}

	if startUI {
		go func() {
			if err := startUIServer(cfg); err != nil && err != http.ErrServerClosed {
				errChan <- fmt.Errorf("UI server error: %w", err)
			}
		}()
		fmt.Printf("🌐 Separate UI:   \033[1;32mhttp://localhost:%s\033[0m\n", cfg.UIPort)
	}

	fmt.Println("Type 'krap3 stop' in another terminal or press Ctrl+C to stop.")
	fmt.Println("==================================================================")

	select {
	case err := <-errChan:
		log.Fatalf("[KRAP3] Server error: %v", err)
	}
}

func handleCLIStop(cfg Config) {
	fmt.Println("[KRAP3] Stopping services...")

	if err := stopBlockchainNodes(cfg.RootDir); err != nil {
		log.Printf("Warning while stopping blockchain nodes: %v", err)
	} else {
		fmt.Println("✔ Orderer and Peer stopped.")
	}

	stopKrap3Server(cfg)
	fmt.Println("✔ KRAP3 API Server and UI Server stopped.")
	fmt.Println("✔ All KRAP3 services stopped successfully.")
}

func handleCLIStatus(cfg Config) {
	db, err := initDB(cfg.DBPath)
	if err != nil {
		fmt.Printf("Error accessing database: %v\n", err)
		return
	}
	defer db.Close()

	org, _ := getFirstOrg(db)
	ordererRunning, peerRunning := checkServiceStatus(cfg.RootDir)
	serverPID, serverAlive := readPID(cfg.PIDFile, "krap3")
	apiRunning := isPortListening(cfg.APIPort)
	uiRunning := isPortListening(cfg.UIPort)

	fmt.Println("==================================================================")
	fmt.Println("  KRAP3 Status")
	fmt.Println("==================================================================")
	if org != nil {
		fmt.Printf("Organization:     %s (Registered: %s)\n", org.OrgName, org.CreatedAt)
	} else {
		fmt.Println("Organization:     None (Not registered)")
	}

	chName := getNodeState(db, "channel_name")
	if chName != "" {
		fmt.Printf("Channel:          %s (%s)\n", chName, getNodeState(db, "node_state"))
	} else {
		fmt.Println("Channel:          None (Not in a channel)")
	}

	if ordererRunning {
		fmt.Println("Fabric Orderer:   RUNNING (Port 7050)")
	} else {
		fmt.Println("Fabric Orderer:   STOPPED")
	}

	if peerRunning {
		fmt.Println("Fabric Peer:      RUNNING (Port 7051)")
	} else {
		fmt.Println("Fabric Peer:      STOPPED")
	}

	if apiRunning {
		fmt.Printf("API Server:       RUNNING (Port %s, http://localhost:%s)\n", cfg.APIPort, cfg.APIPort)
	} else {
		fmt.Printf("API Server:       STOPPED (Port %s)\n", cfg.APIPort)
	}

	if uiRunning {
		fmt.Printf("UI Server:        RUNNING (Port %s, http://localhost:%s)\n", cfg.UIPort, cfg.UIPort)
	} else {
		fmt.Printf("UI Server:        STOPPED (Port %s)\n", cfg.UIPort)
	}

	if serverAlive {
		fmt.Printf("Daemon Process:   RUNNING (PID %d)\n", serverPID)
	} else {
		fmt.Println("Daemon Process:   STOPPED")
	}
	fmt.Println("==================================================================")
}

func handleCLIReset(cfg Config) {
	fmt.Println("==================================================================")
	fmt.Println("  KRAP3 - Reset Environment")
	fmt.Println("==================================================================")
	fmt.Println("[KRAP3] Stopping any running services...")

	if err := stopBlockchainNodes(cfg.RootDir); err != nil {
		log.Printf("Warning while stopping blockchain nodes: %v", err)
	}

	stopKrap3Server(cfg)
	fmt.Println("✔ Stopped any running KRAP3 API and UI server processes.")

	fmt.Println("[KRAP3] Clearing generated files, ledgers, and database...")
	cleanGeneratedFiles(cfg)
	fmt.Println("✔ Removed organizations/ (certificates & keys)")
	fmt.Println("✔ Removed orderer/ and peer/ (blockchains, ledgers, & logs)")
	fmt.Println("✔ Removed database/krap3.db and suricata.rules")
	fmt.Println("✔ Removed runtime PID and config files")
	fmt.Println("✔ Cleared all generated files successfully.")
	fmt.Println("==================================================================")

	noStart := false
	for _, arg := range os.Args[2:] {
		low := strings.ToLower(arg)
		if low == "--no-start" || low == "--clean" || low == "-n" {
			noStart = true
			break
		}
	}

	if noStart {
		fmt.Println("✔ Reset complete. Environment is clean.")
		return
	}

	fmt.Println("\n[KRAP3] Starting from scratch...")
	handleCLIStart(cfg, "")
}

func sendDiscoveryHeartbeat(cfg Config, db *sql.DB) {
	nodeCtx, failure := authLocalNodeContext()
	if failure != nil {
		return
	}
	org, _ := getFirstOrg(db)
	if org == nil || !strings.EqualFold(org.OrgName, nodeCtx.orgName) {
		return
	}
	orgName := nodeCtx.orgName
	chName := getNodeState(db, "channel_name")
	nState := getNodeState(db, "node_state")
	if nState == "" {
		nState = "REGISTERED"
	}

	nodeHost := getNodeHost()
	nodePayload := map[string]interface{}{
		"nodeId":          nodeCtx.nodeID,
		"nodeHost":        nodeHost,
		"orgName":         orgName,
		"mspId":           orgName + "MSP",
		"domain":          strings.ToLower(orgName) + ".krap.com",
		"peerEndpoint":    fmt.Sprintf("%s:7051", nodeHost),
		"ordererEndpoint": fmt.Sprintf("%s:7050", nodeHost),
		"webEndpoint":     fmt.Sprintf("http://%s:%s", nodeHost, cfg.UIPort),
		"hostPort":        cfg.APIPort,
		"state":           nState,
		"channelName":     chName,
		"chaincodeId":     "basic",
	}

	body, err := json.Marshal(nodePayload)
	if err != nil {
		return
	}
	client := &http.Client{Timeout: 3 * time.Second}
	req, err := http.NewRequest(http.MethodPost, strings.TrimSuffix(cfg.DiscoveryURL, "/")+"/api/nodes/heartbeat", bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	setAuthNodeHeaders(req, nodeCtx)
	resp, err := client.Do(req)
	if err == nil && resp != nil {
		_ = resp.Body.Close()
	}

	reconcileDiscoveryChannelAndPendingAuth(cfg, db, nodeCtx, nodeHost, orgName, chName, nState)
}

func reconcileDiscoveryChannelAndPendingAuth(cfg Config, db *sql.DB, nodeCtx authNodeContext, nodeHost, orgName, chName, nState string) {
	if strings.TrimSpace(cfg.DiscoveryURL) == "" {
		return
	}
	if nState == "CHANNEL_ADMIN" && chName != "" {
		if networks, failure := authNetworks(cfg, nodeCtx); failure == nil {
			found := false
			for _, netInfo := range networks {
				if strings.EqualFold(authString(netInfo["channelName"]), chName) {
					found = true
					break
				}
			}
			if !found {
				apiGateway := fmt.Sprintf("http://%s:%s", nodeHost, cfg.APIPort)
				uiEndpoint := fmt.Sprintf("http://%s:%s", nodeHost, cfg.UIPort)
				_, _ = authDiscoveryRequest(cfg, nodeCtx, http.MethodPost, "/api/networks/register", map[string]any{
					"channelName":      chName,
					"description":      fmt.Sprintf("Hyperledger Fabric Channel '%s'", chName),
					"bootstrapNode":    apiGateway,
					"bootstrapOrg":     orgName,
					"chaincodeId":      "basic",
					"preferredGateway": apiGateway,
					"uiEndpoint":       uiEndpoint,
				})
			}
		}
	}

	rows, err := db.Query("SELECT email, org_name, COALESCE(requested_channel,''), COALESCE(request_id,'') FROM auth_users WHERE status='PENDING'")
	if err != nil {
		return
	}
	type pendingUser struct {
		email     string
		orgName   string
		channel   string
		requestID string
	}
	var pending []pendingUser
	for rows.Next() {
		var item pendingUser
		if scanErr := rows.Scan(&item.email, &item.orgName, &item.channel, &item.requestID); scanErr == nil && item.channel != "" && item.requestID != "" {
			pending = append(pending, item)
		}
	}
	_ = rows.Close()

	for _, item := range pending {
		q := url.Values{"nodeId": {nodeCtx.nodeID}, "requestId": {item.requestID}}
		_, statusFailure := authDiscoveryRequest(cfg, nodeCtx, http.MethodGet, "/api/auth/requests/status?"+q.Encode(), nil)
		if statusFailure != nil && statusFailure.status == http.StatusNotFound {
			_, _ = authDiscoveryRequest(cfg, nodeCtx, http.MethodPost, "/api/auth/requests", map[string]any{
				"requestId":   item.requestID,
				"email":       item.email,
				"orgName":     item.orgName,
				"channelName": item.channel,
			})
		}
	}
}

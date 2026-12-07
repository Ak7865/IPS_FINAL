package main

import (
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
)

func startUIServer(cfg Config) error {
	apiTarget, err := url.Parse("http://127.0.0.1:" + cfg.APIPort)
	if err != nil {
		return fmt.Errorf("invalid API target: %w", err)
	}

	proxy := httputil.NewSingleHostReverseProxy(apiTarget)
	origDirector := proxy.Director
	proxy.Director = func(req *http.Request) {
		origDirector(req)
		req.Host = apiTarget.Host
	}

	mux := http.NewServeMux()

	// 1. Forward /api/ requests to the backend API Server
	mux.Handle("/api/", proxy)

	// 2. Serve static UI files from web/
	webPath := filepath.Join(cfg.RootDir, "web", "index.html")
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" && r.URL.Path != "/index.html" {
			// Try serving file if exists in web folder
			targetFile := filepath.Join(cfg.RootDir, "web", filepath.Clean(r.URL.Path))
			if info, err := os.Stat(targetFile); err == nil && !info.IsDir() {
				http.ServeFile(w, r, targetFile)
				return
			}
			http.NotFound(w, r)
			return
		}

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if data, err := os.ReadFile(webPath); err == nil {
			_, _ = w.Write(data)
			return
		}

		// Minimal fallback if web/index.html is not found on disk
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, `<!DOCTYPE html><html><head><title>KRAP3 Portal</title></head><body><h2>KRAP3 UI Server</h2><p>web/index.html not found. Please ensure web directory is present.</p></body></html>`)
	})

	server := &http.Server{
		Addr:    ":" + cfg.UIPort,
		Handler: mux,
	}

	return server.ListenAndServe()
}

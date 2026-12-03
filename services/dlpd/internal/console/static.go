// Package console serves the built React console from dlp/web/dist (SPA fallback).
package console

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// Register mounts static assets and SPA fallback on mux. API routes must be registered first.
func Register(mux *http.ServeMux, distDir, legacyDir string) bool {
	if os.Getenv("DLP_LEGACY_CONSOLE") == "1" {
		if legacyDir != "" {
			return registerDir(mux, legacyDir, false)
		}
		return false
	}
	if distDir == "" {
		distDir = resolveDist()
	}
	if distDir == "" {
		return false
	}
	if _, err := os.Stat(filepath.Join(distDir, "index.html")); err != nil {
		return false
	}
	return registerDir(mux, distDir, true)
}

func resolveDist() string {
	if v := os.Getenv("DLP_WEB_DIST"); v != "" {
		return v
	}
	if wd, err := os.Getwd(); err == nil {
		for _, rel := range []string{"dlp/web/dist", "../dlp/web/dist", "../../dlp/web/dist"} {
			p := filepath.Clean(filepath.Join(wd, rel))
			if fi, err := os.Stat(filepath.Join(p, "index.html")); err == nil && !fi.IsDir() {
				return p
			}
		}
	}
	return ""
}

func registerDir(mux *http.ServeMux, root string, spa bool) bool {
	root = filepath.Clean(root)
	fs := http.FileServer(http.Dir(root))
	mux.HandleFunc("GET /assets/{path...}", func(w http.ResponseWriter, r *http.Request) {
		r.URL.Path = "/assets/" + strings.TrimPrefix(r.URL.Path, "/assets/")
		fs.ServeHTTP(w, r)
	})
	mux.HandleFunc("GET /{path...}", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/health" || strings.HasPrefix(r.URL.Path, "/v1/") {
			http.NotFound(w, r)
			return
		}
		p := strings.TrimPrefix(r.URL.Path, "/")
		if p == "" || p == "favicon.ico" {
			http.ServeFile(w, r, filepath.Join(root, "index.html"))
			return
		}
		target := filepath.Join(root, filepath.Clean(p))
		if !strings.HasPrefix(target, root) {
			http.NotFound(w, r)
			return
		}
		if fi, err := os.Stat(target); err == nil && !fi.IsDir() {
			http.ServeFile(w, r, target)
			return
		}
		if spa {
			http.ServeFile(w, r, filepath.Join(root, "index.html"))
			return
		}
		http.NotFound(w, r)
	})
	return true
}
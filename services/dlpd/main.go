// dlpd: Go management API (incremental) — health, /api read slice, content extraction worker.
package main

import (
	"encoding/base64"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"dlp.services/dlpd/internal/console"
	"dlp.services/dlpd/internal/icap"
	"dlp.services/dlpd/internal/mgmt"
)

func main() {
	addr := flag.String("addr", ":8091", "listen address")
	apiOnly := flag.Bool("api-only", false, "management API only (no extract worker)")
	flag.Parse()
	if os.Getenv("DLP_DATABASE_URL") != "" {
		mux := http.NewServeMux()
		dbase, err := mgmt.OpenDB()
		if err != nil {
			log.Fatalf("database: %v", err)
		}
		srv := mgmt.NewServer(dbase)
		mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"service":"dlpd"}`))
		})
		mux.HandleFunc("GET /v1/ready", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
		srv.Register(mux)
		if !*apiOnly {
			mux.HandleFunc("POST /v1/extract", extractHandler)
		}
		if console.Register(mux, "", findLegacyWeb()) {
			log.Printf("console static UI enabled")
		}
		if icapAddr := strings.TrimSpace(os.Getenv("DLP_ICAP_ADDR")); icapAddr != "" {
			pol := []byte("rules: []\n")
			if b, err := os.ReadFile(os.Getenv("DLP_ICAP_POLICY")); err == nil && len(b) > 0 {
				pol = b
			}
			go func() {
				if err := icap.ListenAndServe(icapAddr, pol); err != nil {
					log.Printf("icap server: %v", err)
				}
			}()
		}
		log.Printf("dlpd listening on %s (management API + worker)", *addr)
		log.Fatal(http.ListenAndServe(*addr, mux))
	}
	http.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"service":"dlpd"}`))
	})
	http.HandleFunc("/v1/ready", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	http.HandleFunc("/v1/extract", extractHandler)
	log.Printf("dlpd listening on %s (worker only — set DLP_DATABASE_URL for /api)", *addr)
	log.Fatal(http.ListenAndServe(*addr, nil))
}

type extractRequest struct {
	Filename   string `json:"filename"`
	DataBase64 string `json:"data_base64"`
}

type extractResponse struct {
	Text   string `json:"text,omitempty"`
	Reason string `json:"reason,omitempty"`
	Method string `json:"method,omitempty"`
}

func extractHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var req extractRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 32<<20)).Decode(&req); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	raw, err := base64.StdEncoding.DecodeString(req.DataBase64)
	if err != nil {
		http.Error(w, "bad base64", http.StatusBadRequest)
		return
	}
	res := extractText(req.Filename, raw)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(res)
}

func extractText(name string, data []byte) extractResponse {
	ext := strings.ToLower(filepath.Ext(name))
	switch ext {
	case ".txt", ".csv", ".json", ".xml", ".md", ".log", ".env", ".yaml", ".yml":
		if len(data) > 25<<20 {
			return extractResponse{Reason: "file larger than extraction limit"}
		}
		return extractResponse{Text: string(data), Method: "plain"}
	default:
		return extractResponse{Reason: "format delegated to python server or pdftotext: " + ext}
	}
}

func findLegacyWeb() string {
	wd, _ := os.Getwd()
	for _, rel := range []string{"dlp/web", "../dlp/web", "../../dlp/web"} {
		p := filepath.Clean(filepath.Join(wd, rel))
		if _, err := os.Stat(filepath.Join(p, "index.html")); err == nil {
			return p
		}
	}
	return ""
}

func init() {
	if os.Getenv("DLP_GO_WORKER") == "" {
		os.Setenv("DLP_GO_WORKER", "1")
	}
}

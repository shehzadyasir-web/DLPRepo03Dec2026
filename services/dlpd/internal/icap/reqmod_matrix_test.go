package icap

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runMatrix(t *testing.T, pol []byte, mode string) {
	t.Helper()
	t.Setenv("DLP_ICAP_ENFORCE", "1")
	if mode == "remote" {
		stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var b struct {
				Text string `json:"text"`
			}
			_ = json.NewDecoder(r.Body).Decode(&b)
			ids := []string{}
			text := b.Text
			if strings.Contains(text, "4111111111111111") {
				ids = append(ids, "pci_card", "credit_card")
			}
			if strings.Contains(text, "AKIAIOSFODNN7EXAMPLE") {
				ids = append(ids, "credentials")
			}
			if strings.Contains(text, "ghp_") {
				ids = append(ids, "github_token")
			}
			if strings.Contains(text, "CUST-FT-EMP") {
				ids = append(ids, "cust_ft_emp")
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"identifiers": ids})
		}))
		defer stub.Close()
		t.Setenv("DLP_CONTENT_SCAN_URL", stub.URL)
	} else {
		os.Unsetenv("DLP_CONTENT_SCAN_URL")
	}
	addr := startServer(t, pol)
	cases := []struct {
		name string
		body string
		want string
	}{
		{"pan", "PAN 4111111111111111", "403"},
		{"aws", "key AKIAIOSFODNN7EXAMPLE", "403"},
		{"github", "ghp_1234567890abcdefghijklmnopqrstuvwxyz1234", "403"},
		{"benign", "hello world", "204"},
	}
	if mode == "remote" {
		cases = append(cases, struct {
			name string
			body string
			want string
		}{"custom", "employee CUST-FT-EMP marker", "403"})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := reqmodHTTP(addr, []byte(tc.body), true)
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == "403" {
				if !strings.Contains(resp, "403") && !strings.Contains(resp, "Blocked by data protection") {
					t.Fatalf("mode=%s body=%q got %q", mode, tc.body, resp)
				}
				return
			}
			if !strings.Contains(resp, "204") {
				t.Fatalf("mode=%s body=%q got %q", mode, tc.body, resp)
			}
		})
	}
}

func TestREQMODMatrixLocalScan(t *testing.T) {
	pol := repoPolicy(t, filepath.Join("icap-lab", "reqmod-matrix.yaml"))
	runMatrix(t, pol, "local")
}

func TestREQMODMatrixRemoteScan(t *testing.T) {
	pol := repoPolicy(t, filepath.Join("icap-lab", "reqmod-matrix.yaml"))
	runMatrix(t, pol, "remote")
}

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestProvisionedDeviceFetchesPolicyOverTLS(t *testing.T) {
	root := t.TempDir()
	t.Setenv("ProgramData", root)
	t.Setenv("DLPAGENT_DIR", filepath.Join(root, "device"))
	if err := os.MkdirAll(dataDir(), 0700); err != nil {
		t.Fatal(err)
	}
	pub, issuer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, issuer)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	id := "ag-device-test"
	nonces := make(chan string, 2)
	policyPub, policyKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signPolicy := func(serial int) string {
		payload := fmt.Sprintf(`{"v":1,"serial":%d}`, serial)
		msg := "DLPP1." + base64.RawURLEncoding.EncodeToString([]byte(payload))
		return msg + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(policyKey, []byte(msg)))
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/agent/policy" || r.Header.Get("Authorization") != "Bearer test" ||
			len(r.TLS.PeerCertificates[0].URIs) != 1 || r.TLS.PeerCertificates[0].URIs[0].String() != "urn:dlp:agent:"+id ||
			len(r.Header.Get("X-DLP-Nonce")) != 32 || len(r.Header.Get("X-DLP-Time")) != 10 {
			http.Error(w, "invalid device request", 403)
			return
		}
		nonces <- r.Header.Get("X-DLP-Nonce")
		fmt.Fprintf(w, `{"serial":3,"bundle":%q}`, signPolicy(3))
	}))
	server.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	server.StartTLS()
	defer server.Close()
	write := func(name string, data []byte) string {
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	certPEM := func(raw []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}) }
	c := &Config{AgentID: id, Enrolled: true, ServerURL: server.URL, CAFile: write("server.pem", certPEM(server.Certificate().Raw))}
	if err := c.SetToken("test"); err != nil {
		t.Fatal(err)
	}
	if err := saveConfig(dataDir(), c); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "test.csr")
	if err := deviceIdentity([]string{"request", path}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		t.Fatal("invalid CSR", err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), URIs: csr.URIs, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err = x509.CreateCertificate(rand.Reader, leaf, ca, csr.PublicKey, issuer)
	if err != nil {
		t.Fatal(err)
	}
	if err := deviceIdentity([]string{"install", write("client.pem", certPEM(der))}); err != nil {
		t.Fatal(err)
	}
	c, _, err = loadConfig(dataDir())
	if err != nil {
		t.Fatal(err)
	}
	cl, err := newClient(c)
	if err != nil {
		t.Fatal(err)
	}
	store := newPolicyStore(dataDir(), base64.RawURLEncoding.EncodeToString(policyPub))
	for i := 0; i < 2; i++ {
		reply, err := cl.Policy(context.Background())
		if err != nil || reply.Serial != 3 {
			t.Fatal(reply, err)
		}
		if _, err = store.Install(reply.Bundle, ""); err != nil {
			t.Fatal(err)
		}
		if _, err = store.Install(reply.Bundle+"X", ""); err == nil {
			t.Fatal("accepted altered signature")
		}
	}
	if _, err := store.Install(signPolicy(2), ""); err != errStaleBundle {
		t.Fatal("accepted older policy", err)
	}
	if <-nonces == <-nonces {
		t.Fatal("nonce reused")
	}
}

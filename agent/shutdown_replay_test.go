package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

func TestOfflineStopReportedAfterRestart(t *testing.T) {
	var online atomic.Bool
	received := make(chan []TamperEvent, 8)
	nextReport := func() []TamperEvent {
		t.Helper()
		select {
		case events := <-received:
			return events
		case <-time.After(2 * time.Second):
			t.Fatal("heartbeat did not reach the receiver")
			return nil
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/agent/heartbeat" {
			http.NotFound(w, r)
			return
		}
		var body struct {
			Tamper []TamperEvent `json:"tamper"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		if !online.Load() {
			http.Error(w, "synthetic outage", 503)
			return
		}
		received <- body.Tamper
		fmt.Fprint(w, "{}")
	}))
	defer server.Close()
	dir := t.TempDir()
	cfg := defaultConfig()
	cfg.AgentID, cfg.Dev, cfg.ServerURL = "ag-offline-test", true, server.URL
	if err := cfg.SetToken("synthetic"); err != nil {
		t.Fatal(err)
	}
	if err := saveConfig(dir, cfg); err != nil {
		t.Fatal(err)
	}
	start := func() *Agent {
		a, err := newAgent(dir)
		if err != nil {
			t.Fatal(err)
		}
		a.log.SetOutput(io.Discard)
		a.removing.Store(true) // suppress changes to host ACLs
		t.Cleanup(a.Stop)
		return a
	}
	a := start()
	a.addTamper("stop_authorized", "synthetic maintenance", "operator", "request-synthetic")
	a.Stop()
	a.shutdownHeartbeat()
	b := start()
	b.heartbeat() // first reconnect still fails
	b.Stop()
	b.shutdownHeartbeat()
	online.Store(true)
	c := start()
	c.addTamper("other", "new session", "", "")
	c.heartbeat()
	events := nextReport()
	if len(events) != 2 || events[0].RequestID != "request-synthetic" || events[1].Detail != "new session" {
		t.Fatalf("recovered heartbeat lost stop evidence: %+v", events)
	}
	c.Stop()
	d := start()
	d.heartbeat()
	if events := nextReport(); len(events) != 0 {
		t.Fatalf("acknowledged records replayed: %+v", events)
	}
}

func TestDamagedShutdownBatchPreservesOtherEvidence(t *testing.T) {
	a := testAgent(t)
	a.retainShutdownEvents([]TamperEvent{{Kind: "stop_authorized", RequestID: "test-approval"}})
	dir := a.shutdownAuditDir()
	bad := filepath.Join(dir, "0000.batch")
	if err := os.WriteFile(bad, []byte("synthetic damaged batch"), 0600); err != nil {
		t.Fatal(err)
	}
	_, events := a.nextShutdownBatch()
	if len(events) != 1 || events[0].RequestID != "test-approval" {
		t.Fatal("damaged batch blocked replay")
	}
	if _, err := os.Stat(bad); err != nil {
		t.Fatal("damaged evidence disappeared", err)
	}
}

func TestPartialShutdownRetainsOnlyUnacknowledgedBatch(t *testing.T) {
	a := testAgent(t)
	a.cfg.AgentID = "ag-partial-test"
	a.spool = newSpool(t.TempDir(), 5)
	a.policy = newPolicyStore(a.dir, "")
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Tamper []TamperEvent `json:"tamper"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		if requests.Add(1) == 1 && len(body.Tamper) == 50 {
			fmt.Fprint(w, "{}")
			return
		}
		http.Error(w, "synthetic disconnect", 503)
	}))
	defer server.Close()
	a.cfg.ServerURL = server.URL
	a.client = &Client{base: server.URL, http: server.Client()}
	for i := 0; i < 53; i++ {
		a.addTamper("other", fmt.Sprintf("synthetic-detail-%02d", i), "", "")
	}
	a.shutdownHeartbeat()
	path, events := a.nextShutdownBatch()
	if requests.Load() != 2 || len(events) != 3 || events[0].Detail != "synthetic-detail-00" || events[2].Detail != "synthetic-detail-02" {
		t.Fatalf("unexpected retained batch: %+v", events)
	}
	sealed, err := os.ReadFile(path)
	if err != nil || len(sealed) == 0 {
		t.Fatal("cannot inspect stored batch", err)
	}
	if runtime.GOOS == "windows" && bytes.Contains(sealed, []byte("synthetic-detail")) {
		t.Fatal("cleartext audit detail in Windows storage")
	}
	a.cfg.AgentID = "ag-other-device"
	if _, events := a.nextShutdownBatch(); len(events) != 0 {
		t.Fatal("old device records visible under another enrollment")
	}
}

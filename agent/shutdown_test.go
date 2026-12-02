package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestStopCancelsRoutineHeartbeat(t *testing.T) {
	a := testAgent(t)
	a.spool = newSpool(t.TempDir(), 5)
	a.policy = newPolicyStore(a.dir, "")
	a.removing.Store(true) // keep machine ACLs outside this reporting test
	waiting, release := make(chan struct{}), make(chan struct{})
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		close(waiting)
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer s.Close()
	a.client = &Client{base: s.URL, http: s.Client()}
	done := make(chan struct{})
	go func() { defer close(done); a.heartbeat() }()
	defer func() { close(release); <-done }()
	select {
	case <-waiting:
	case <-time.After(3 * time.Second):
		t.Fatal("heartbeat never arrived")
	}
	a.Stop()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("authorized stop left the routine heartbeat waiting on the receiver")
	}
}

func TestServiceLoopReportsStopWithoutStartingMoreWork(t *testing.T) {
	a := testAgent(t)
	a.spool = newSpool(t.TempDir(), 5)
	a.policy = newPolicyStore(a.dir, "")
	a.removing.Store(true)
	for i := 0; i < 52; i++ {
		a.addTamper("other", fmt.Sprintf("synthetic-%d", i), "", "")
	}
	waiting, release := make(chan struct{}), make(chan struct{})
	var requests atomic.Int32
	received := make(chan []TamperEvent, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/agent/heartbeat" {
			t.Errorf("unexpected shutdown request: %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		var body struct {
			Tamper []TamperEvent `json:"tamper"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		if len(body.Tamper) > heartbeatEventLimit {
			t.Error("server would truncate batch", len(body.Tamper))
		}
		if requests.Add(1) == 1 {
			close(waiting)
			select {
			case <-r.Context().Done():
			case <-release:
			}
			return
		}
		received <- body.Tamper
		fmt.Fprint(w, `{"policy_serial":99,"update_serial":99}`)
	}))
	defer server.Close()
	a.client = &Client{base: server.URL, http: server.Client()}
	done := make(chan struct{})
	go func() { defer close(done); a.runReportingLoop() }()
	defer func() { a.Stop(); close(release); <-done }()
	select {
	case <-waiting:
	case <-time.After(3 * time.Second):
		t.Fatal("no routine heartbeat")
	}
	a.addTamper("stop_authorized", "synthetic maintenance", "test-user", "synthetic-request")
	a.Stop()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("reporting loop failed to exit")
	}
	if len(received) != 2 {
		t.Fatalf("expected two final batches; received %d", len(received))
	}
	first, second := <-received, <-received
	if len(first) != 50 || len(second) != 3 || first[49].RequestID != "synthetic-request" {
		t.Fatal("stop report missing from first batch or wrong event count")
	}
	if a.srv.Load() != nil || a.RestartRequested() {
		t.Fatal("shutdown applied a configuration or update")
	}
}

func TestFinalHeartbeatDeadline(t *testing.T) {
	a := testAgent(t)
	a.spool = newSpool(t.TempDir(), 5)
	a.policy = newPolicyStore(a.dir, "")
	canceled := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
		close(canceled)
	}))
	defer server.Close()
	a.client = &Client{base: server.URL, http: server.Client()}
	a.client.http.Timeout = shutdownReportTimeout + 5*time.Second
	a.Stop()
	start := time.Now()
	a.shutdownHeartbeat()
	if elapsed := time.Since(start); elapsed > shutdownReportTimeout+2*time.Second {
		t.Fatalf("shutdown report took %s", elapsed)
	}
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("receiver did not observe request cancellation")
	}
}

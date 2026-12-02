package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestReplayLeavesQueueAvailableWhileWaitingForServer(t *testing.T) {
	s := newSpool(t.TempDir(), 5)
	if err := s.Put(map[string]any{"id": "pending"}); err != nil {
		t.Fatal(err)
	}
	waiting, release, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(finished)
		s.Drain(context.Background(), func(batch []map[string]any) error {
			close(waiting)
			<-release
			return nil
		})
	}()
	defer func() { close(release); <-finished }()
	<-waiting
	result := make(chan error, 1)
	go func() {
		if s.Depth() != 1 {
			result <- fmt.Errorf("pending evidence missing from queue depth")
			return
		}
		result <- s.Put(map[string]any{"id": "arrived-during-replay"})
	}()
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("queue depth and new evidence blocked by the pending network request")
	}
}

func TestHeartbeatAndStopDuringReplay(t *testing.T) {
	a := testAgent(t)
	a.spool = newSpool(filepath.Join(a.dir, "spool"), 2)
	a.policy = newPolicyStore(a.dir, "")
	a.removing.Store(true) // exercise heartbeat reporting without applying machine ACLs in the test
	put := func(id string) {
		t.Helper()
		if err := a.spool.Put(map[string]any{"id": id}); err != nil {
			t.Fatal(err)
		}
	}
	put("oldest")
	waiting, canceled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	depths := make(chan int, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/agent/heartbeat":
			var body struct {
				Depth int `json:"queue_depth"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			depths <- body.Depth
			fmt.Fprint(w, "{}")
		case "/api/ingest/endpoint":
			_, _ = io.Copy(io.Discard, r.Body)
			close(waiting)
			select {
			case <-r.Context().Done():
				close(canceled)
			case <-release:
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	defer close(release)
	a.client = &Client{base: server.URL, http: server.Client()}
	a.client.http.Timeout = 5 * time.Second
	done := make(chan struct{})
	go func() { defer close(done); a.replayLoop() }()
	defer func() { a.Stop(); <-done }()
	a.heartbeat()
	select {
	case <-waiting:
	case <-time.After(3 * time.Second):
		t.Fatal("heartbeat failed to start replay")
	}
	put("evictable")
	put("latest")
	a.heartbeat()
	if first, second := <-depths, <-depths; first != 1 || second != 2 {
		t.Fatal("heartbeat queue depths", first, second)
	}
	a.Stop()
	select {
	case <-canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("stop did not cancel the pending ingest request")
	}
	<-done
	var ids []any
	reopened := newSpool(a.spool.dir, 2)
	n, err := reopened.Drain(context.Background(), func(events []map[string]any) error {
		for _, ev := range events {
			ids = append(ids, ev["id"])
		}
		return nil
	})
	if err != nil || n != 2 || fmt.Sprint(ids) != "[oldest latest]" {
		t.Fatal("events retained across stop", ids, err)
	}
}

func TestSpoolPreservesUnacknowledgedEvidence(t *testing.T) {
	dir := t.TempDir()
	spool := newSpool(dir, 10)
	for _, id := range []string{"synthetic-one", "synthetic-two"} {
		if err := spool.Put(map[string]any{"id": id}); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(spool.files()[0])
	if err != nil || (runtime.GOOS == "windows" && bytes.Contains(raw, []byte("synthetic-one"))) {
		t.Fatal("unprotected spool", err)
	}
	spool = newSpool(dir, 10)
	response := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, <-response)
	}))
	defer server.Close()
	cl := &Client{base: server.URL, http: server.Client()}
	send := func(events []map[string]any) error { _, err := cl.Ingest(events); return err }
	for _, body := range []string{`{"status":"ok","decisions":[]}`, `{"status":"buffered","buffered":1}`, `{"status":"ok","decisions":[{"native_id":"synthetic-two"},{"native_id":"synthetic-one"}]}`} {
		response <- body
		if n, err := spool.Drain(context.Background(), send); n != 0 || err == nil || spool.Depth() != 2 {
			t.Fatalf("incomplete acknowledgement: sent=%d depth=%d err=%v", n, spool.Depth(), err)
		}
	}
	if n, err := spool.Drain(context.Background(), func([]map[string]any) error { return &httpError{Code: 403} }); n != 0 || err == nil || spool.Depth() != 2 {
		t.Fatal("authentication outage lost evidence", n, err)
	}
	response <- `{"status":"ok","decisions":[{"native_id":"synthetic-one"},{"native_id":"synthetic-two"}]}`
	if n, err := spool.Drain(context.Background(), send); n != 2 || err != nil || spool.Depth() != 0 {
		t.Fatal(n, err)
	}
}

func TestFullQueueEvictionDuringReplay(t *testing.T) {
	s := newSpool(t.TempDir(), 4)
	for _, id := range []string{"one", "two", "three", "four"} {
		if err := s.Put(map[string]any{"id": id}); err != nil {
			t.Fatal(err)
		}
	}
	n, err := s.Drain(context.Background(), func(batch []map[string]any) error {
		if len(batch) != 3 || batch[0]["id"] != "one" || batch[2]["id"] != "three" {
			t.Fatal("unexpected in-flight batch", batch)
		}
		return s.Put(map[string]any{"id": "five"})
	})
	if err != nil || n != 3 || s.Depth() != 1 || s.TakeDropped() != 1 {
		t.Fatal(n, err, s.Depth())
	}
	n, err = s.Drain(context.Background(), func(batch []map[string]any) error {
		if len(batch) != 1 || batch[0]["id"] != "five" {
			t.Fatal("unexpected next batch", batch)
		}
		return nil
	})
	if n != 1 || err != nil || s.Depth() != 0 {
		t.Fatal(n, err)
	}
}

func TestSpoolIsolatesInvalidItem(t *testing.T) {
	spool := newSpool(t.TempDir(), 10)
	for _, id := range []string{"first", "invalid", "last"} {
		if err := spool.Put(map[string]any{"id": id}); err != nil {
			t.Fatal(err)
		}
	}
	var accepted []any
	n, err := spool.Drain(context.Background(), func(events []map[string]any) error {
		if len(events) > 1 || events[0]["id"] == "invalid" {
			return &httpError{Code: 422}
		}
		accepted = append(accepted, events[0]["id"])
		return nil
	})
	rejected, _ := filepath.Glob(filepath.Join(spool.dir, "*.rejected"))
	if err != nil || n != 2 || fmt.Sprint(accepted) != "[first last]" || len(rejected) != 1 || spool.Depth() != 0 || spool.TakeDropped() != 1 {
		t.Fatalf("sent=%d accepted=%v rejected=%v err=%v", n, accepted, rejected, err)
	}
}

func TestSpoolSurvivesBadWriteAndDamagedEntry(t *testing.T) {
	spool := newSpool(t.TempDir(), 2)
	for _, id := range []string{"damaged", "valid"} {
		if err := spool.Put(map[string]any{"id": id}); err != nil {
			t.Fatal(err)
		}
	}
	if err := spool.Put(map[string]any{"invalid": make(chan int)}); err == nil || spool.Depth() != 2 {
		t.Fatal("failed enqueue displaced pending evidence", err)
	}
	first := spool.files()[0]
	if err := os.WriteFile(first, []byte("synthetic damaged ciphertext"), 0600); err != nil {
		t.Fatal(err)
	}
	n, err := spool.Drain(context.Background(), func(events []map[string]any) error {
		if len(events) != 1 || events[0]["id"] != "valid" {
			t.Fatal(events)
		}
		return nil
	})
	if n != 1 || err != nil || spool.Depth() != 0 {
		t.Fatal(n, err)
	}
	if _, err := os.Stat(first + ".rejected"); err != nil {
		t.Fatal(err)
	}
}

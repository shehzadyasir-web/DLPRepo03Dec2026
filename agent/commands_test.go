package main

import (
	"io"
	"log"
	"testing"
)

func TestApplyCommandsIsolateSim(t *testing.T) {
	t.Setenv("DLPAGENT_ISOLATE_SIM", "1")
	a := &Agent{log: testLog(t)}
	a.applyOneCommand(RemoteCommand{ID: 1, Kind: "isolate", ServerAllowHosts: []string{"203.0.113.10"}})
	acks := a.takeCommandAcks()
	if len(acks) != 1 || acks[0].Status != "applied" {
		t.Fatalf("acks: %+v", acks)
	}
	if !networkIsolationActive() {
		t.Fatal("expected sim isolation active")
	}
	a.applyOneCommand(RemoteCommand{ID: 2, Kind: "unisolate"})
	acks = a.takeCommandAcks()
	if len(acks) != 1 || acks[0].Status != "applied" || networkIsolationActive() {
		t.Fatalf("unisolate: %+v active=%v", acks, networkIsolationActive())
	}
}

func testLog(t *testing.T) *log.Logger {
	t.Helper()
	return log.New(io.Discard, "", 0)
}

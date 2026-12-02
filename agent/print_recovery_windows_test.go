package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"testing"
	"time"
)

func TestPrintCommandChild(t *testing.T) {
	switch os.Getenv("DLP_TEST_PRINT_CHILD") {
	case "slow":
		time.Sleep(8 * time.Second)
	case "ready":
		fmt.Print("ready")
		os.Exit(0)
	}
}

func TestPollRecoversFromStalledPrinter(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	a := &Agent{now: func() time.Time { return now }, log: log.New(io.Discard, "", 0)}
	calls, reads := 0, 0
	snapshot := func() ([]PrintJob, error) {
		calls++
		if calls == 1 {
			t.Setenv("DLP_TEST_PRINT_CHILD", "slow")
			start := time.Now()
			_, err := boundedPrintCommand(250*time.Millisecond, exe, "-test.run=^TestPrintCommandChild$")
			if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) >= 5*time.Second {
				t.Fatalf("hung query: elapsed=%v err=%v", time.Since(start), err)
			}
			return nil, err
		}
		t.Setenv("DLP_TEST_PRINT_CHILD", "ready")
		out, err := boundedPrintCommand(4*time.Second, exe, "-test.run=^TestPrintCommandChild$")
		if err != nil || string(out) != "ready" {
			t.Fatalf("healthy query: output=%q err=%v", out, err)
		}
		return nil, nil
	}
	logRead := func(*uint64) []PrintJob { reads++; return nil }
	a.pollPrintSources(snapshot, logRead)
	now = now.Add(11 * time.Second)
	a.pollPrintSources(snapshot, logRead)
	if calls != 1 || reads != 2 {
		t.Fatal("expected independent Event Log collection during backoff", calls, reads)
	}
	now = now.Add(time.Minute)
	a.pollPrintSources(snapshot, logRead)
	if calls != 2 || reads != 3 || !a.printRetryAt.IsZero() {
		t.Fatal("spooler did not resume", calls, reads, a.printRetryAt)
	}
}

func TestPrintQueryFailurePreservesFirstCursor(t *testing.T) {
	var cursor uint64
	calls := 0
	queryPrintedEvents(&cursor, func(...string) ([]byte, error) {
		calls++
		if calls == 1 {
			return nil, context.DeadlineExceeded
		}
		return []byte("<Event><System><EventRecordID>100</EventRecordID></System></Event>"), nil
	})
	if cursor != 0 || calls != 1 {
		t.Fatalf("failed first query skipped pending events: cursor=%d calls=%d", cursor, calls)
	}
	jobs := queryPrintedEvents(&cursor, func(...string) ([]byte, error) {
		return []byte("<Event><System><EventRecordID>99</EventRecordID></System></Event>"), nil
	})
	if len(jobs) != 1 || cursor != 99 {
		t.Fatalf("retry missed event: jobs=%d cursor=%d", len(jobs), cursor)
	}
}

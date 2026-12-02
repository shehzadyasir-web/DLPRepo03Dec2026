package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Reserve at least half of each routine heartbeat for current-session events.
const shutdownBatchSize = heartbeatEventLimit / 2
const maxShutdownBatches = 256

func (a *Agent) shutdownAuditDir() string {
	identity := a.cfg.AgentID + "\x00" + strings.TrimRight(a.cfg.ServerURL, "/")
	return filepath.Join(a.dir, "shutdown-audit", fmt.Sprintf("%x", sha256.Sum256([]byte(identity))))
}

// Each committed file holds a single API batch. Published batches are immutable.
func saveShutdownBatch(dir string, events []TamperEvent) error {
	raw, err := json.Marshal(events)
	if err != nil {
		return err
	}
	sealed, err := protectSecret(raw)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, fmt.Sprintf("%020d-*.tmp", time.Now().UnixNano()))
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(sealed); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), strings.TrimSuffix(f.Name(), ".tmp")+".batch")
}

func (a *Agent) retainShutdownEvents(events []TamperEvent) {
	if len(events) == 0 {
		return
	}
	dir := a.shutdownAuditDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		a.log.Printf("shutdown audit: cannot create storage for %d pending events", len(events))
		return
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		a.log.Printf("shutdown audit: cannot inspect storage for %d pending events", len(events))
		return
	}
	available := maxShutdownBatches - len(files)
	for len(events) > 0 {
		// At capacity, retain existing evidence. Save the most recent stop first.
		start := max(0, len(events)-shutdownBatchSize)
		if available <= 0 {
			a.log.Printf("shutdown audit: storage full; %d events could not be retained", len(events))
			return
		}
		if err := saveShutdownBatch(dir, events[start:]); err != nil {
			a.log.Printf("shutdown audit: storage write failed; %d events could not be retained", len(events))
			return
		}
		events = events[:start]
		available--
	}
}

func (a *Agent) nextShutdownBatch() (string, []TamperEvent) {
	dir := a.shutdownAuditDir()
	files, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		a.log.Print("shutdown audit: storage unavailable")
		return "", nil
	}
	for _, file := range files {
		if !file.Type().IsRegular() || !strings.HasSuffix(file.Name(), ".batch") {
			continue
		}
		path := filepath.Join(dir, file.Name())
		raw, err := os.ReadFile(path)
		if err != nil {
			a.log.Print("shutdown audit: retained batch could not be read")
			continue
		}
		raw, err = unprotectSecret(raw)
		if err != nil {
			a.log.Print("shutdown audit: retained batch could not be decrypted")
			continue
		}
		var events []TamperEvent
		if json.Unmarshal(raw, &events) != nil || len(events) == 0 || len(events) > shutdownBatchSize {
			a.log.Print("shutdown audit: invalid retained batch")
			continue
		}
		return path, events
	}
	return "", nil
}

//go:build linux

package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
)

var (
	isolateMu    sync.Mutex
	isolateSim   bool
	isolateLabel string
)

func networkIsolate(allowHosts []string, label string) error {
	isolateMu.Lock()
	defer isolateMu.Unlock()
	if os.Getenv("DLPAGENT_ISOLATE_SIM") == "1" {
		isolateSim = true
		isolateLabel = label
		return nil
	}
	chain := "dlp_agent_isolate"
	_ = exec.Command("nft", "delete", "table", "inet", chain).Run()
	if err := exec.Command("nft", "add", "table", "inet", chain).Run(); err != nil {
		return fmt.Errorf("nft table: %w", err)
	}
	if err := exec.Command("nft", "add", "chain", "inet", chain, "output",
		"{ type filter hook output priority 0; policy drop; }").Run(); err != nil {
		return fmt.Errorf("nft chain: %w", err)
	}
	for _, h := range allowHosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if err := exec.Command("nft", "add", "rule", "inet", chain, "output", "ip", "daddr", h, "accept").Run(); err != nil {
			return err
		}
	}
	if err := exec.Command("nft", "add", "rule", "inet", chain, "output", "ip", "daddr", "127.0.0.0/8", "accept").Run(); err != nil {
		return err
	}
	isolateSim = false
	isolateLabel = label
	return nil
}

func networkUnisolate() error {
	isolateMu.Lock()
	defer isolateMu.Unlock()
	if os.Getenv("DLPAGENT_ISOLATE_SIM") == "1" || isolateSim {
		isolateSim = false
		isolateLabel = ""
		return nil
	}
	chain := "dlp_agent_isolate"
	err := exec.Command("nft", "delete", "table", "inet", chain).Run()
	isolateLabel = ""
	return err
}

func networkIsolationActive() bool {
	isolateMu.Lock()
	defer isolateMu.Unlock()
	return isolateSim || isolateLabel != ""
}

//go:build windows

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

const isolateRuleGroup = "DataWarden Agent Isolation"

func networkIsolate(allowHosts []string, label string) error {
	isolateMu.Lock()
	defer isolateMu.Unlock()
	if os.Getenv("DLPAGENT_ISOLATE_SIM") == "1" {
		isolateSim = true
		isolateLabel = label
		return nil
	}
	if err := applyWFPIsolation(allowHosts, label); err == nil {
		isolateSim = false
		isolateLabel = label
		return nil
	}
	// Fallback: Windows Advanced Firewall (netsh) outbound block + per-host allows.
	_ = networkUnisolateLocked()
	return networkIsolateNetshHosts(allowHosts, label)
}

func networkIsolateNetshHosts(allowHosts []string, label string) error {
	block := exec.Command("netsh", "advfirewall", "firewall", "add", "rule",
		"name=DataWarden Agent block outbound", "dir=out", "action=block", "enable=yes", "group="+isolateRuleGroup)
	if out, err := block.CombinedOutput(); err != nil {
		return fmt.Errorf("netsh block: %v %s", err, strings.TrimSpace(string(out)))
	}
	for i, h := range allowHosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		allow := exec.Command("netsh", "advfirewall", "firewall", "add", "rule",
			fmt.Sprintf("name=DataWarden Agent allow %d", i), "dir=out", "action=allow", "remoteip="+h,
			"enable=yes", "group="+isolateRuleGroup)
		if out, err := allow.CombinedOutput(); err != nil {
			return fmt.Errorf("netsh allow %s: %v %s", h, err, strings.TrimSpace(string(out)))
		}
	}
	isolateLabel = label
	return nil
}

func networkUnisolate() error {
	isolateMu.Lock()
	defer isolateMu.Unlock()
	return networkUnisolateLocked()
}

func networkUnisolateLocked() error {
	if os.Getenv("DLPAGENT_ISOLATE_SIM") == "1" || isolateSim {
		isolateSim = false
		isolateLabel = ""
		return nil
	}
	del := exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "group="+isolateRuleGroup)
	_ = del.Run()
	isolateLabel = ""
	return nil
}

func networkIsolationActive() bool {
	isolateMu.Lock()
	defer isolateMu.Unlock()
	return isolateSim || isolateLabel != ""
}

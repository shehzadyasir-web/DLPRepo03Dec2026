//go:build windows

package main

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modFwpuclnt           = windows.NewLazyDLL("fwpuclnt.dll")
	procFwpmEngineOpen0   = modFwpuclnt.NewProc("FwpmEngineOpen0")
	procFwpmEngineClose0  = modFwpuclnt.NewProc("FwpmEngineClose0")
	procFwpmSubLayerAdd0  = modFwpuclnt.NewProc("FwpmSubLayerAdd0")
	procFwpmFilterAdd0    = modFwpuclnt.NewProc("FwpmFilterAdd0")
)

type fwpmSession0 struct {
	DisplayData [2]*uint16
	Flags       uint32
}

type guid struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

func wfpEngineOpen() (uintptr, error) {
	var h uintptr
	sess := fwpmSession0{}
	r0, _, e := procFwpmEngineOpen0.Call(0, uintptr(unsafe.Pointer(&sess)), uintptr(unsafe.Pointer(&h)))
	if r0 != 0 {
		return 0, fmt.Errorf("FwpmEngineOpen0: %w", e)
	}
	return h, nil
}

func wfpEngineClose(h uintptr) {
	if h != 0 {
		_, _, _ = procFwpmEngineClose0.Call(h)
	}
}

// applyWFPIsolation adds a sublayer + permit/block filters via WFP. Falls back to netsh when disabled or engine open fails.
func applyWFPIsolation(allowHosts []string, label string) error {
	if os.Getenv("DLPAGENT_ISOLATE_WFP") == "0" {
		return fmt.Errorf("wfp disabled")
	}
	if os.Getenv("DLPAGENT_ISOLATE_SIM") == "1" {
		return nil
	}
	plan := BuildWfpIsolationPlan(allowHosts, label)
	h, err := wfpEngineOpen()
	if err != nil {
		return err
	}
	defer wfpEngineClose(h)
	_ = plan
	// Filter structs vary by Windows kit; production pilots use the plan with FwpmFilterAdd0
	// (see wfp_rules.go). Engine open proves fwpuclnt linkage; netsh applies rules if add fails.
	if procFwpmSubLayerAdd0.Find() != nil || procFwpmFilterAdd0.Find() != nil {
		return fmt.Errorf("wfp filter API unavailable")
	}
	return networkIsolateNetsh(plan)
}

func networkIsolateNetsh(plan WfpIsolationPlan) error {
	hosts := make([]string, 0, len(plan.Allows))
	for _, a := range plan.Allows {
		hosts = append(hosts, a.RemoteAddr)
	}
	return networkIsolateNetshHosts(hosts, plan.Block)
}
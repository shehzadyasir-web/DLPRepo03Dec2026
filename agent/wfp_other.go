//go:build !windows

package main

import "fmt"

func applyWFPIsolation(allowHosts []string, label string) error {
	return fmt.Errorf("wfp: unsupported OS")
}

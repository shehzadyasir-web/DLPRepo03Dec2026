//go:build !linux && !windows

package main

import "errors"

var errIsolateUnsupported = errors.New("network isolation is not supported on this OS")

func networkIsolate(allowHosts []string, label string) error { return errIsolateUnsupported }
func networkUnisolate() error                                { return errIsolateUnsupported }
func networkIsolationActive() bool                           { return false }

//go:build !linux && !darwin

package main

func startPlatformWatchers(a *Agent) []PlatformWatcher {
	return nil
}

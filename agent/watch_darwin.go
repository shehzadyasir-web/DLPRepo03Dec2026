//go:build darwin

package main

import (
	"sync"
	"time"
)

// watchChanges on macOS uses periodic directory scans (no CGO / FSEvents when cross-compiling from Linux).
func watchChanges(stop <-chan struct{}, root string, out chan<- string) error {
	return watchDrive(stop, root, out)
}

type darwinPlatformWatcher struct {
	stop chan struct{}
	once sync.Once
}

func (w *darwinPlatformWatcher) Stop() {
	w.once.Do(func() { close(w.stop) })
}

func startPlatformWatchers(a *Agent) []PlatformWatcher {
	w := &darwinPlatformWatcher{stop: make(chan struct{})}
	go func() {
		tick := time.NewTicker(15 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-w.stop:
				return
			case <-tick.C:
				a.scanDrives()
			}
		}
	}()
	return []PlatformWatcher{w}
}

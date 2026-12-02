package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// watchDrive polls a removable volume for new or changed files. Polling (rather than a directory change
// handle) keeps no handle open on the volume, so "Safely Remove Hardware" / eject keeps working.
// The first pass records a baseline (files already on the stick are not reported); every later pass reports
// paths that are new or whose size/mtime changed. The walk is bounded (depth, entries) and the interval backs
// off on large volumes.

const (
	watchMaxDepth   = 8
	watchMaxEntries = 50000
)

type fileSig struct {
	size  int64
	mtime int64
	birth int64 // creation time (Windows; 0 elsewhere): a fresh copy differs even when Explorer keeps size and mtime
}

// changedSince: written OR created at or after cut. Explorer keeps a copied file's modification time, so a copy made
// during a change-notification overflow is recognised by its new creation time (improvement plan, step 1).
func changedSince(st os.FileInfo, cut time.Time) bool {
	return !st.ModTime().Before(cut) || fileBirth(st) >= cut.UnixNano()
}

func snapshot(root string) map[string]fileSig {
	out := map[string]fileSig{}
	rootDepth := strings.Count(filepath.Clean(root), string(os.PathSeparator))
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		name := strings.ToLower(d.Name())
		if d.IsDir() {
			if p != root && (name == "system volume information" || name == "$recycle.bin" ||
				strings.Count(p, string(os.PathSeparator))-rootDepth > watchMaxDepth) {
				return fs.SkipDir
			}
			return nil
		}
		if len(out) >= watchMaxEntries {
			return fs.SkipAll
		}
		if info, err := d.Info(); err == nil && info.Mode().IsRegular() {
			out[p] = fileSig{info.Size(), info.ModTime().UnixNano(), fileBirth(info)}
		}
		return nil
	})
	return out
}

// watchFolder is used for sync folders and mapped shares: change notifications where the OS provides them
// (immediate, no tree walk), otherwise polling. A watcher that fails later falls back to polling as well.
func watchFolder(stop <-chan struct{}, root string, out chan<- string) error {
	if err := watchChanges(stop, root, out); err == nil {
		return nil
	}
	select {
	case <-stop:
		return nil
	default:
	}
	return watchDrive(stop, root, out)
}

func watchDrive(stop <-chan struct{}, root string, out chan<- string) error {
	base := snapshot(root)
	interval := 2 * time.Second
	for {
		select {
		case <-stop:
			return nil
		case <-time.After(interval):
		}
		if _, err := os.Stat(root); err != nil {
			return nil // volume removed
		}
		t0 := time.Now()
		cur := snapshot(root)
		for p, s := range cur {
			if old, ok := base[p]; !ok || old != s {
				select {
				case out <- p:
				default: // collector busy: it will be picked up on the next pass
					delete(cur, p)
				}
			}
		}
		for p := range base { // removed since the last pass (F18b): the consumer forgets it
			if _, ok := cur[p]; !ok {
				select {
				case out <- p:
				default:
				}
			}
		}
		base = cur
		if took := time.Since(t0); took > 500*time.Millisecond {
			interval = 4 * took
			if interval > 30*time.Second {
				interval = 30 * time.Second
			}
		} else {
			interval = 2 * time.Second
		}
	}
}

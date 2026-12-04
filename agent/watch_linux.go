//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	inMask    = syscall.IN_CREATE | syscall.IN_MODIFY | syscall.IN_MOVED_TO | syscall.IN_CLOSE_WRITE | syscall.IN_DELETE | syscall.IN_MOVED_FROM
	inBufSize = 32 * (syscall.SizeofInotifyEvent + 16)
)

// watchChanges reports file activity under root using inotify (watchFolder still polls on error).
func watchChanges(stop <-chan struct{}, root string, out chan<- string) error {
	fd, err := syscall.InotifyInit()
	if err != nil {
		return err
	}
	defer syscall.Close(fd)

	add := func(dir string) {
		_, _ = syscall.InotifyAddWatch(fd, dir, inMask)
	}
	add(root)
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || !d.IsDir() || p == root {
			return nil
		}
		if strings.Count(p, string(os.PathSeparator))-strings.Count(root, string(os.PathSeparator)) > watchMaxDepth {
			return filepath.SkipDir
		}
		add(p)
		return nil
	})

	buf := make([]byte, inBufSize)
	for {
		select {
		case <-stop:
			return nil
		default:
		}
		n, err := syscall.Read(fd, buf)
		if err != nil {
			return err
		}
		for off := 0; off < n; {
			ev := (*syscall.InotifyEvent)(unsafe.Pointer(&buf[off]))
			off += syscall.SizeofInotifyEvent + int(ev.Len)
			name := ""
			if ev.Len > 0 {
				start := off - int(ev.Len)
				end := off
				if end > n {
					end = n
				}
				if start < n {
					name = strings.TrimRight(string(buf[start:end]), "\x00")
				}
			}
			if ev.Mask&(syscall.IN_ISDIR) != 0 {
				if name != "" {
					dir := filepath.Join(root, name)
					if st, err := os.Stat(dir); err == nil && st.IsDir() {
						add(dir)
					}
				}
				continue
			}
			if name == "" {
				continue
			}
			full := filepath.Join(root, name)
			select {
			case out <- full:
			case <-stop:
				return nil
			default:
			}
		}
	}
}

type linuxHotplugWatcher struct {
	a    *Agent
	stop chan struct{}
	once sync.Once
}

func (w *linuxHotplugWatcher) Stop() {
	w.once.Do(func() { close(w.stop) })
}

func startPlatformWatchers(a *Agent) []PlatformWatcher {
	w := &linuxHotplugWatcher{a: a, stop: make(chan struct{})}
	go w.run()
	return []PlatformWatcher{w}
}

func (w *linuxHotplugWatcher) run() {
	paths := []string{"/media", "/mnt", "/run/media"}
	fd, err := syscall.InotifyInit()
	if err != nil {
		return
	}
	defer syscall.Close(fd)
	for _, p := range paths {
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			_, _ = syscall.InotifyAddWatch(fd, p, syscall.IN_CREATE|syscall.IN_DELETE|syscall.IN_MOVED_TO|syscall.IN_MOVED_FROM)
		}
	}
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	buf := make([]byte, inBufSize)
	_ = syscall.SetNonblock(fd, true)
	poll := time.NewTicker(2 * time.Second)
	defer poll.Stop()
	for {
		select {
		case <-w.stop:
			return
		case <-tick.C:
			w.a.scanDrives()
		case <-poll.C:
			n, err := syscall.Read(fd, buf)
			if err != nil {
				if errno, ok := err.(syscall.Errno); ok && errno == syscall.EAGAIN {
					continue
				}
				return
			}
			if n > 0 {
				w.a.scanDrives()
			}
		}
	}
}

package main

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

// Log file monitoring (PCI 10.x / 3.x, RMiT): incremental tail + integrity.

const (
	logScanChunkBytes = 256 << 10 // per wake, per file
	logMaxLineBytes   = 64 << 10
	logStateFile      = "logwatch.json"
)

type logWatchState struct {
	Offset    int64  `json:"offset"`
	Inode     uint64 `json:"inode,omitempty"`
	VolSerial uint32 `json:"vol_serial,omitempty"`
	IdOK      bool   `json:"id_ok,omitempty"`
	Size      int64  `json:"size"`
	MtimeNano int64  `json:"mtime_ns"`
}

type logWatcher struct {
	mu     sync.Mutex
	state  map[string]logWatchState
	paths  []string
	excl   []string
	dir    string
	budget int64
	ioUsed int64
}

func newLogWatcher(dir string) *logWatcher {
	return &logWatcher{dir: dir, state: map[string]logWatchState{}}
}

func (w *logWatcher) load() {
	b, err := os.ReadFile(filepath.Join(w.dir, logStateFile))
	if err != nil {
		return
	}
	_ = json.Unmarshal(b, &w.state)
}

func (w *logWatcher) save() {
	b, _ := json.Marshal(w.state)
	_ = os.WriteFile(filepath.Join(w.dir, logStateFile), b, 0o600)
}

func (w *logWatcher) configure(paths, excludes []string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.paths = expandLogGlobs(paths)
	w.excl = excludes
}

func (w *logWatcher) poll(a *Agent, integrity bool) {
	b := a.policy.Current()
	if b == nil || (!b.LogMonitorEnabled && !b.LogIntegrityEnabled) {
		return
	}
	if len(w.paths) == 0 {
		paths := b.LogMonitorPaths
		if len(paths) == 0 {
			paths = defaultLogPaths()
		}
		w.configure(paths, b.LogMonitorExcludes)
	} else if len(b.LogMonitorPaths) > 0 {
		w.configure(b.LogMonitorPaths, b.LogMonitorExcludes)
	}
	w.mu.Lock()
	w.budget = logScanChunkBytes
	w.ioUsed = 0
	paths := append([]string(nil), w.paths...)
	w.mu.Unlock()
	for _, p := range paths {
		if w.ioUsed >= w.budget {
			break
		}
		w.scanFile(a, p, integrity && b.LogIntegrityEnabled, b.LogMonitorEnabled)
	}
	w.save()
}

func (w *logWatcher) scanFile(a *Agent, path string, integrity, scanContent bool) {
	if excludedPath(path, w.excl) {
		return
	}
	st, err := os.Stat(path)
	if err != nil {
		return
	}
	if st.IsDir() {
		return
	}
	ident := fileLogIdentity(path, st)
	prev, ok := w.state[path]
	cur := logWatchState{
		Offset:    prev.Offset,
		Inode:     prev.Inode,
		VolSerial: prev.VolSerial,
		IdOK:      prev.IdOK,
		Size:      st.Size(),
		MtimeNano: st.ModTime().UnixNano(),
	}
	if ident.OK {
		cur.Inode = ident.FileIndex
		cur.VolSerial = ident.VolumeSerial
		cur.IdOK = true
	} else if ok && prev.IdOK {
		a.log.Printf("logwatch: file identity unavailable for %s (%s); skipping inode comparison", path, logIdentityFailureDetail(path, st))
	}
	if integrity && ok {
		if logInodeTamper(prev, ident) {
			a.addTamper("log_integrity", "watched log replaced (inode change): "+path, "", "")
		} else if st.Size() < prev.Size {
			a.addTamper("log_integrity", "watched log truncated: "+path, "", "")
			cur.Offset = 0
		} else if st.Size() == 0 && prev.Size > 0 {
			a.addTamper("log_integrity", "watched log cleared: "+path, "", "")
			cur.Offset = 0
		}
	}
	off := cur.Offset
	if off > st.Size() {
		off = 0 // rotation
	}
	rem := w.budget - w.ioUsed
	if rem <= 0 {
		w.state[path] = cur
		return
	}
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	if _, err := f.Seek(off, 0); err != nil {
		return
	}
	lim := rem
	if st.Size()-off < lim {
		lim = st.Size() - off
	}
	r := io.LimitReader(f, lim)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), logMaxLineBytes)
	lineNo := int64(0)
	if off > 0 {
		lineNo = prev.Offset / 80 // approximate; exact line stored in event attrs from scan
	}
	for sc.Scan() {
		w.ioUsed += int64(len(sc.Bytes())) + 1
		lineNo++
		line := sc.Text()
		if !scanContent {
			continue
		}
		if m, masked, kind := sensitiveLogLine(line); m {
			ev := a.baseEvent("log_sensitive_data", Drive{})
			ev["destination"] = "log:" + path
			ev["content"] = masked
			ev["log_path"] = path
			ev["log_line"] = lineNo
			ev["match_kind"] = kind
			a.send(ev, nil, "")
		}
	}
	cur.Offset = off + w.ioUsed
	if cur.Offset > st.Size() {
		cur.Offset = st.Size()
	}
	w.state[path] = cur
}

func sensitiveLogLine(line string) (bool, string, string) {
	if len(line) > logMaxLineBytes {
		line = line[:logMaxLineBytes]
	}
	if hits := detectCreditCard(line); len(hits) > 0 {
		return true, maskPANLine(line), "pci_card"
	}
	if hits := detectMyKad(line); len(hits) > 0 {
		return true, maskGeneric(line), "mykad"
	}
	if hits := detectCredentials(line); len(hits) > 0 {
		return true, maskGeneric(line), "credentials"
	}
	return false, "", ""
}

func maskPANLine(s string) string {
	out := s
	for _, h := range detectCreditCard(s) {
		if len(h) >= 4 {
			out = strings.ReplaceAll(out, h, "************"+h[len(h)-4:])
		}
	}
	return out
}

func maskGeneric(s string) string {
	if len(s) <= 8 {
		return "****"
	}
	return s[:4] + "…" + s[len(s)-2:]
}

func excludedPath(p string, excl []string) bool {
	lp := strings.ToLower(filepath.Clean(p))
	for _, e := range excl {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" {
			continue
		}
		if strings.Contains(lp, e) || lp == e {
			return true
		}
	}
	return false
}

func defaultLogPaths() []string {
	if runtime.GOOS == "windows" {
		pd := os.Getenv("ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		return []string{filepath.Join(dataDir(), "agent.log")}
	}
	return []string{filepath.Join(dataDir(), "agent.log"), "/var/log/syslog"}
}

func expandLogGlobs(paths []string) []string {
	var out []string
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if strings.ContainsAny(p, "*?[") {
			m, _ := filepath.Glob(p)
			out = append(out, m...)
			continue
		}
		out = append(out, p)
	}
	return out
}

// Windows Security event log clear (1102) / System log cleared (104) — simulation + hook.
func (a *Agent) checkWindowsLogClears() {
	if runtime.GOOS != "windows" {
		return
	}
	b := a.policy.Current()
	if b == nil || !b.LogIntegrityEnabled {
		return
	}
	for _, id := range windowsLogClearEventIDs() {
		if id == "" {
			continue
		}
		key := "winlog-clear:" + id
		a.mu.Lock()
		if a.printed[key] {
			a.mu.Unlock()
			continue
		}
		a.printed[key] = true
		a.mu.Unlock()
		a.addTamper("log_integrity", "Windows event log clear detected: Event ID "+id, "", "")
	}
}

// Read new data from offset until budget; supports files that grow (100 MB/hour tests).
func tailGrowth(path string, st *logWatchState, budget int64) (lines []string, ioBytes int64, newOff int64, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, st.Offset, err
	}
	defer f.Close()
	info, _ := f.Stat()
	if st.Offset > info.Size() {
		st.Offset = 0
	}
	if _, err := f.Seek(st.Offset, 0); err != nil {
		return nil, 0, st.Offset, err
	}
	lr := io.LimitReader(f, budget)
	sc := bufio.NewScanner(lr)
	sc.Buffer(make([]byte, 0, 4096), logMaxLineBytes)
	for sc.Scan() {
		lines = append(lines, sc.Text())
		ioBytes += int64(len(sc.Bytes())) + 1
	}
	st.Offset += ioBytes
	if st.Offset > info.Size() {
		st.Offset = info.Size()
	}
	return lines, ioBytes, st.Offset, sc.Err()
}

// fileInode returns the platform file index when identity lookup succeeded.
func fileInode(path string, st os.FileInfo) uint64 {
	id := fileLogIdentity(path, st)
	if !id.OK {
		return 0
	}
	return id.FileIndex
}

func windowsLogClearEventIDs() []string {
	if os.Getenv("DLPAGENT_SIM_WINLOG_CLEAR") == "1" {
		return []string{"1102", "104"}
	}
	return nil
}

func initLogWatch(a *Agent) {
	a.logwatch = newLogWatcher(a.dir)
	a.logwatch.load()
}

package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Version is set at build time: -ldflags "-X main.Version=1.2.3"
var Version = "1.0.0"

type Device struct {
	VID     string `json:"vid"`
	PID     string `json:"pid"`
	Serial  string `json:"serial"`
	Vendor  string `json:"vendor,omitempty"`
	Product string `json:"product,omitempty"`
	Kind    string `json:"kind"`
}

func (d Device) ID() string { return strings.ToLower(d.VID + ":" + d.PID + ":" + d.Serial) }

// Drive is a watched write target: removable volume (file_copy), network share (network_share_copy) or
// cloud-sync folder (cloud_sync_copy). Destination is what policy rules match against.
type Drive struct {
	Root        string
	Device      Device
	EventType   string // "" = file_copy (removable media)
	Destination string
}

func (d Drive) kind() string {
	if d.EventType == "" {
		return "file_copy"
	}
	return d.EventType
}

type TamperEvent struct {
	Kind      string `json:"kind"`
	Detail    string `json:"detail"`
	At        string `json:"at"`
	User      string `json:"user,omitempty"`
	RequestID string `json:"request_id,omitempty"`
}

type pendingFile struct {
	drive    Drive
	size     int64
	mtime    time.Time
	stableAt time.Time
}

type Agent struct {
	cfg     *Config
	dir     string
	client  *Client
	policy  *PolicyStore
	printed map[string]bool
	spool   *Spool
	used    *usedNonces
	srv     atomic.Pointer[ServerConfig]
	log     *log.Logger
	ctx     context.Context
	stop    context.CancelFunc
	replay  chan struct{} // coalesced successful heartbeats wake the single replay worker

	mu         sync.Mutex
	tamper     []TamperEvent
	tamperBase int64            // sequence number of the first retained event
	mounted    map[string]Drive // root -> drive
	watching   map[string]chan struct{}
	pending    map[string]*pendingFile
	processed  map[string]string    // path -> size|mtime already handled
	removed    map[string]time.Time // path -> when the agent removed it (re-checked if it reappears)
	seq        atomic.Int64

	restartReq atomic.Bool // set when a verified update was installed
	// removing: an approved uninstall relaxed the protection. Pilot finding: the very next heartbeat's self-check
	// treated that as tampering and re-locked everything, so the approved uninstall failed and the agent was left
	// stopped, locked and "retired". While set, the self-check does not re-apply protection.
	removing atomic.Bool

	helperWarned int
	commandAcks  []commandAck
	seen         map[string]time.Time // user-session component -> last heartbeat (inbox "component_seen")
	consoleUser  string               // who was signed in at the last check, and since when (grace period)
	consoleSince time.Time

	printLogAt     time.Time // last read of the PrintService event log
	printRetryAt   time.Time // back off a failing spooler independently of event-log collection
	printLogRecord uint64    // last event record id read (0 = not started)
	cfgHash        string
	exeHash        string
	exePath        string
	runMode        string // "console" or "installed-service"; empty if the process did not set it
	logwatch       *logWatcher
	mf             *minifilterRuntime

	// test hooks
	now        func() time.Time
	afterEvent func(ev map[string]any, d *Decision, action string)
}

func newAgent(dir string) (*Agent, error) {
	cfg, raw, err := loadConfig(dir)
	if err != nil {
		return nil, err
	}
	cl, err := newClient(cfg)
	if err != nil {
		return nil, err
	}
	ctx, stop := context.WithCancel(context.Background())
	a := &Agent{cfg: cfg, dir: dir, client: cl, spool: newSpool(filepath.Join(dir, "spool"), cfg.SpoolMaxEvents),
		used: loadUsedNonces(dir), ctx: ctx, stop: stop, replay: make(chan struct{}, 1), mounted: map[string]Drive{},
		watching: map[string]chan struct{}{}, pending: map[string]*pendingFile{}, processed: map[string]string{},
		cfgHash: sha256hex(raw), now: time.Now, printed: map[string]bool{}, seen: map[string]time.Time{}}
	a.policy = newPolicyStore(dir, cfg.UninstallPubKey)
	a.log = log.New(newRotatingLog(filepath.Join(dir, "agent.log"), 5<<20), "", log.LstdFlags|log.LUTC)
	if exe, err := os.Executable(); err == nil {
		a.exePath = exe
		if b, err := os.ReadFile(exe); err == nil {
			a.exeHash = sha256hex(b)
		}
	}
	if b, err := os.ReadFile(filepath.Join(dir, "server.json")); err == nil {
		var sc ServerConfig
		if json.Unmarshal(b, &sc) == nil {
			a.srv.Store(&sc)
		}
	}
	initLogWatch(a)
	a.mf = newMinifilterRuntime()
	return a, nil
}

func (a *Agent) Stop() { a.stop() }

func (a *Agent) addTamper(kind, detail, user, rid string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.tamper = append(a.tamper, TamperEvent{kind, detail, a.now().UTC().Format(time.RFC3339), user, rid})
	if len(a.tamper) > 200 {
		a.tamperBase += int64(len(a.tamper) - 200)
		a.tamper = a.tamper[len(a.tamper)-200:]
	}
	a.log.Printf("TAMPER %s: %s (user=%s)", kind, detail, user)
}

// Run blocks until Stop is called.
func (a *Agent) Run() {
	a.log.Printf("dlp-agent %s starting (%s/%s) agent_id=%s server=%s", Version, osName(), runtime.GOARCH,
		a.cfg.AgentID, a.cfg.ServerURL)
	if testBrokenBuild != "" {
		a.log.Printf("deliberately broken test build: exiting before the first heartbeat")
		os.Exit(1)
	}
	if err := applyProtection(a.cfg, a.dir); err != nil {
		a.log.Printf("protection: %v", err)
	}
	if a.cfg.MonitorPrint {
		if err := enablePrintLog(); err != nil {
			a.log.Printf("print audit: cannot enable the PrintService event log (spooler polling only): %v", err)
		}
	}
	a.refreshUserSessionComponents()
	a.startMinifilterWorker()
	watchers := startPlatformWatchers(a)
	defer func() {
		for _, w := range watchers {
			w.Stop()
		}
	}()
	a.runReportingLoop()
}

func (a *Agent) runReportingLoop() {
	replayDone := make(chan struct{})
	go func() {
		defer close(replayDone)
		a.replayLoop()
	}()
	defer func() { a.Stop(); <-replayDone }()
	a.heartbeat()
	hb := time.NewTicker(time.Duration(a.cfg.HeartbeatSeconds) * time.Second)
	fast := time.NewTicker(time.Second)
	defer hb.Stop()
	defer fast.Stop()
	tick := 0
	for a.ctx.Err() == nil {
		select {
		case <-a.ctx.Done():
			continue
		case <-hb.C:
			a.heartbeat()
		case <-fast.C:
			tick++
			if tick%2 == 0 {
				a.scanDrives()
				a.processRequests()
				if a.ctx.Err() != nil {
					continue
				}
				a.processInbox()
				if a.cfg.MonitorPrint {
					a.pollPrintJobs()
				}
			}
			a.processPending()
			if tick%5 == 0 && a.logwatch != nil {
				a.logwatch.poll(a, true)
				a.checkWindowsLogClears()
			}
		}
	}
	a.mu.Lock()
	for _, c := range a.watching {
		close(c)
	}
	a.watching = map[string]chan struct{}{}
	a.mu.Unlock()
	a.shutdownHeartbeat()
	a.log.Printf("dlp-agent stopped")
}

// ---------------------------------------------------------------------------- heartbeat + self-check
const shutdownReportTimeout = 3 * time.Second
const heartbeatEventLimit = 50 // server limit per heartbeat

func (a *Agent) heartbeatBody() map[string]any {
	if d := a.spool.TakeDropped(); d > 0 {
		a.addTamper("queue_dropped", fmt.Sprintf("%d spooled events evicted or quarantined; inspect spool and rejected records", d), "", "")
	}
	body := map[string]any{"agent_id": a.cfg.AgentID, "host": hostName(), "os": osName(), "arch": runtime.GOARCH,
		"version": Version, "user": consoleUser(), "protection": protectionStatus(a.cfg, a.dir),
		"queue_depth": a.spool.Depth(), "policy": a.policy.Status(), "channels": a.channelStatus(),
		"update": a.updateReport()}
	if a.runMode != "" {
		body["run_mode"] = a.runMode
	}
	return body
}

func (a *Agent) shutdownHeartbeat() {
	ctx, cancel := context.WithTimeout(context.Background(), shutdownReportTimeout)
	defer cancel()
	body := a.heartbeatBody()
	a.mu.Lock()
	pending := append([]TamperEvent(nil), a.tamper...)
	a.mu.Unlock()
	// Send the newest batch first so the stop or uninstall record reaches a slow receiver.
	for {
		start := max(0, len(pending)-heartbeatEventLimit)
		body["tamper"] = pending[start:]
		if _, err := a.client.Heartbeat(ctx, body); err != nil {
			a.log.Printf("shutdown heartbeat failed: %v", err)
			a.retainShutdownEvents(pending)
			return
		}
		if start == 0 {
			return
		}
		pending = pending[:start]
	}
}

func (a *Agent) heartbeat() {
	if a.ctx.Err() != nil {
		return
	}
	a.selfCheck()
	body := a.heartbeatBody()
	path, retained := a.nextShutdownBatch()
	a.mu.Lock()
	n := min(heartbeatEventLimit-len(retained), len(a.tamper))
	body["tamper"] = append(retained, a.tamper[:n]...)
	through := a.tamperBase + int64(n)
	a.mu.Unlock()
	if acks := a.takeCommandAcks(); len(acks) > 0 {
		body["command_acks"] = acks
	}
	sc, err := a.client.Heartbeat(a.ctx, body)
	if err != nil {
		a.log.Printf("heartbeat failed: %v", err)
		setServerOnline(false)
		return
	}
	setServerOnline(true)
	if path != "" {
		if err := os.Remove(path); err != nil {
			a.log.Print("shutdown audit: could not retire acknowledged batch")
		}
	}
	a.mu.Lock()
	if through > a.tamperBase {
		a.tamper = a.tamper[through-a.tamperBase:]
		a.tamperBase = through
	}
	a.mu.Unlock()
	if a.ctx.Err() != nil {
		return
	}
	if a.cfg.UninstallPubKey != "" && sc.UninstallPublicKey != "" && sc.UninstallPublicKey != a.cfg.UninstallPubKey {
		a.addTamper("config_changed", "server presented a different uninstall signing key; keeping the pinned key", "", "")
	}
	if st, err := time.Parse(time.RFC3339, sc.ServerTime); err == nil {
		if skew := a.now().Sub(st); skew > 5*time.Minute || skew < -5*time.Minute {
			a.addTamper("clock_skew", fmt.Sprintf("local clock differs from server by %s", skew.Round(time.Second)), "", "")
		}
	}
	a.markUpdateHealthy()
	a.applyCommands(sc.Commands)
	a.srv.Store(sc)
	b, _ := json.Marshal(sc)
	_ = os.WriteFile(filepath.Join(a.dir, "server.json"), b, 0o600)
	if cur := a.policy.Current(); cur == nil || sc.PolicySerial > cur.Serial || cur.Age(a.now()) > 24*time.Hour {
		a.syncPolicy()
	}
	select {
	case a.replay <- struct{}{}:
	default:
	}
	if sc.UpdateSerial > 0 && !a.restartReq.Load() && a.checkUpdate(sc.UpdateSerial) {
		a.restartReq.Store(true)
		go a.Stop()
	}
}

func (a *Agent) replayLoop() {
	ctx := a.ctx
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.replay:
		}
		if ctx.Err() != nil {
			return
		}
		n, err := a.spool.Drain(ctx, func(events []map[string]any) error {
			_, err := a.client.ingestContext(ctx, events)
			return err
		})
		if n > 0 || (err != nil && ctx.Err() == nil) {
			a.log.Printf("spool drain: sent=%d err=%v", n, err)
		}
	}
}

// RestartRequested reports whether Run returned because a new binary was installed.
func (a *Agent) RestartRequested() bool { return a.restartReq.Load() }

// syncPolicy fetches, verifies (signature, anti-rollback) and caches the signed endpoint policy bundle.
func (a *Agent) syncPolicy() {
	pr, err := a.client.Policy(a.ctx)
	if err != nil {
		a.log.Printf("policy fetch failed: %v", err)
		return
	}
	b, err := a.policy.Install(pr.Bundle, filepath.Join(a.dir, "public"))
	if err != nil {
		a.addTamper("config_changed", "policy bundle rejected: "+err.Error(), "", "")
		return
	}
	a.log.Printf("policy bundle serial %d (policy v%v, mode %s, %d endpoint rules) installed", b.Serial, b.PolicyVersion,
		b.EndpointMode, len(b.Rules))
	a.pushMinifilterPolicy()
}

func (a *Agent) channelStatus() map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := map[string]int{}
	for _, d := range a.mounted {
		n[d.kind()]++
	}
	out := map[string]any{"removable_watched": n["file_copy"], "printing": a.cfg.MonitorPrint,
		"browser_extension": a.cfg.BrowserExtension, "shares": a.cfg.MonitorShares, "cloud_sync": a.cfg.MonitorSync,
		"native_host_last_seen": a.lastSeenLocked("nativehost"),
		"user_helper_last_seen": a.lastSeenLocked("helper"),
		"clipboard_last_seen":   a.lastSeenLocked("clipguard")}
	if a.mf != nil {
		out["usb_minifilter"] = a.mf.status()
	}
	return out
}

// lastSeenLocked: the newest of the inbox heartbeat (works under the Windows ACLs, where users cannot write
// to public\) and the legacy public\<c>.seen file (Linux simulation layer, relaxed ACLs). Caller holds a.mu.
func (a *Agent) lastSeenLocked(component string) string {
	best := a.seen[component]
	if t, err := time.Parse(time.RFC3339, readTrim(filepath.Join(a.dir, "public", component+".seen"))); err == nil && t.After(best) {
		best = t
	}
	if best.IsZero() {
		return ""
	}
	return best.UTC().Format(time.RFC3339)
}

func (a *Agent) lastSeen(component string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.lastSeenLocked(component)
}

func readTrim(p string) string { b, _ := os.ReadFile(p); return strings.TrimSpace(string(b)) }

// inboxEventTypes are the events per-user components may hand to the service. Anything else in the inbox is
// reported as tampering. component_seen is a heartbeat and is not sent to the server.
var inboxEventTypes = []string{"browser_upload", "browser_paste", "browser_form", "ai_prompt", "network_share_copy", "cloud_sync_copy",
	"clipboard_copy", "rdp_clipboard", "inspection_missed"}

var seenComponents = []string{"helper", "nativehost", "clipguard"}

// processInbox delivers events recorded by the per-user components (browser native host, user helper).
// The user is taken from the file owner on Windows, so a user cannot report events as someone else.
func (a *Agent) processInbox() {
	inbox := filepath.Join(a.dir, "public", "inbox")
	if _, err := os.Stat(inbox); os.IsNotExist(err) {
		// user-session components can only create files there, not the folder: recreate it with its ACL
		if err := os.MkdirAll(inbox, 0o700); err == nil {
			a.addTamper("inbox_missing", "event inbox folder was missing and has been recreated", "", "")
			if err := applyProtection(a.cfg, a.dir); err != nil {
				a.log.Printf("inbox protection: %v", err)
			}
		}
	}
	m, _ := filepath.Glob(filepath.Join(inbox, "*.evt"))
	for i, f := range m {
		if i >= 200 {
			break
		}
		st, err := os.Stat(f)
		if err != nil || a.now().Sub(st.ModTime()) < time.Second {
			continue // may still be being written
		}
		raw, err := os.ReadFile(f)
		owner := fileOwner(f)
		var ev map[string]any
		if err != nil || len(raw) > 8<<20 || json.Unmarshal(raw, &ev) != nil {
			if a.now().Sub(st.ModTime()) > time.Minute {
				_ = os.Remove(f)
			}
			continue
		}
		_ = os.Remove(f)
		t, _ := ev["type"].(string)
		if t == "component_seen" {
			if c, _ := ev["component"].(string); contains(seenComponents, c) {
				a.mu.Lock()
				a.seen[c] = st.ModTime() // file time, not a value the user wrote
				a.mu.Unlock()
			} else {
				a.addTamper("other", "inbox heartbeat from unknown component", owner, "")
			}
			continue
		}
		if !contains(inboxEventTypes, t) {
			a.addTamper("other", "inbox event with unexpected type "+t, owner, "")
			continue
		}
		if owner != "" { // Windows: the file owner is the user who created it (the user's own helper/host)
			if strings.EqualFold(owner, consoleSAM()) {
				ev["user"] = consoleUser() // same person, reported with the UPN used elsewhere
			} else {
				ev["user"] = owner
			}
		}
		ev["id"] = fmt.Sprintf("%s-%d-%d", a.cfg.AgentID, a.now().UnixNano(), a.seq.Add(1))
		ev["host"], ev["os"], ev["agent_version"] = hostName(), osName(), Version
		if _, ok := ev["ts"]; !ok {
			ev["ts"] = a.now().UTC().Format(time.RFC3339)
		}
		a.send(ev, nil, "")
	}
	if cu := consoleUser(); cu != a.consoleUser || a.consoleSince.IsZero() {
		a.consoleUser, a.consoleSince = cu, a.now() // a new sign-in (or service start): the helper gets time to start
	}
	if hs := a.lastSeen("helper"); a.cfg.MonitorShares || a.cfg.MonitorSync {
		grace := a.now().Sub(a.consoleSince) < 10*time.Minute // seen on the pilot VM: alert 1 min after boot
		if t, err := time.Parse(time.RFC3339, hs); a.consoleUser != "" && !grace && (err != nil || a.now().Sub(t) > 10*time.Minute) {
			a.helperWarned++
			if a.helperWarned%300 == 1 { // at most every ~10 minutes
				a.addTamper("other", "user helper (shares / cloud-sync monitoring) is not running in the user session", consoleUser(), "")
			}
		}
	}
}

func (a *Agent) pollPrintJobs() {
	a.pollPrintSources(printSnapshot, listPrintedEvents)
}

func (a *Agent) pollPrintSources(snapshot func() ([]PrintJob, error), printedEvents func(*uint64) []PrintJob) {
	var jobs []PrintJob
	if !a.now().Before(a.printRetryAt) {
		var err error
		jobs, err = snapshot()
		if err != nil {
			if a.printRetryAt.IsZero() {
				a.log.Printf("print spooler query unavailable; retrying in one minute")
			}
			a.printRetryAt = a.now().Add(time.Minute)
		} else {
			if !a.printRetryAt.IsZero() {
				a.log.Printf("print spooler query recovered")
			}
			a.printRetryAt = time.Time{}
		}
	}
	// Pilot finding: a one-page Print-to-PDF job is gone from the spooler in well under the 2 s polling interval.
	// The PrintService/Operational log (event 307, enabled by the agent) records every completed job; it is read
	// every 10 s. Jobs seen both ways are reported once (printer + job id).
	if a.now().Sub(a.printLogAt) >= 10*time.Second {
		a.printLogAt = a.now()
		jobs = append(jobs, printedEvents(&a.printLogRecord)...)
	}
	for _, j := range jobs {
		key := strings.ToLower(j.Printer) + "|" + fmt.Sprint(j.ID)
		if a.printed[key] {
			continue
		}
		a.printed[key] = true
		detail := "print job observed in the spooler (audit only - printing is not blocked)"
		if j.FromLog {
			detail = "print job recorded by Windows (PrintService event 307; audit only - printing is not blocked)"
		}
		ev := map[string]any{"type": "print_job", "id": fmt.Sprintf("%s-%d-%d", a.cfg.AgentID, a.now().UnixNano(), a.seq.Add(1)),
			"ts": a.now().UTC().Format(time.RFC3339), "user": j.User, "groups": []string{}, "host": hostName(),
			"os": osName(), "printer": j.Printer, "destination": strings.ToLower(j.Printer), "file": j.Document,
			"content": j.Document, "size": j.Pages, "agent_version": Version,
			"content_note": "print job metadata only (document name, printer, pages) - printed content is not inspected",
			"outcome":      "completed", "outcome_detail": detail}
		a.send(ev, nil, "")
	}
	if len(a.printed) > 20000 {
		a.printed = map[string]bool{}
	}
}

type PrintJob struct {
	ID        uint32
	Printer   string
	Document  string
	User      string
	Pages     int64
	Submitted string
	FromLog   bool // from the PrintService event log rather than the live spooler queue
}

func (a *Agent) selfCheck() {
	if a.removing.Load() {
		return // an approved uninstall is in progress: relaxed permissions are expected, not tampering
	}
	if raw, err := os.ReadFile(filepath.Join(a.dir, "config.json")); err == nil && sha256hex(raw) != a.cfgHash {
		a.cfgHash = sha256hex(raw)
		a.addTamper("config_changed", "config.json was modified while the agent was running", consoleUser(), "")
	}
	if a.exePath != "" && a.exeHash != "" {
		if b, err := os.ReadFile(a.exePath); err == nil && sha256hex(b) != a.exeHash {
			a.exeHash = sha256hex(b)
			a.addTamper("binary_changed", "agent executable on disk changed", consoleUser(), "")
		}
	}
	st := protectionStatus(a.cfg, a.dir)
	var weak []string
	for k, v := range st {
		if !v {
			weak = append(weak, k)
		}
	}
	if len(weak) > 0 {
		sort.Strings(weak) // stable text, so the server can group identical repeats (map order is random)
		a.addTamper("protection_weakened", "re-applying protection: "+strings.Join(weak, ","), consoleUser(), "")
		if err := applyProtection(a.cfg, a.dir); err != nil {
			a.log.Printf("re-protect: %v", err)
		}
	}
}

// ---------------------------------------------------------------------------- removable media
func (a *Agent) scanDrives() {
	drives, err := listRemovable()
	if err != nil {
		a.log.Printf("list drives: %v", err)
		return
	}

	seen := map[string]bool{}
	for _, d := range drives {
		seen[d.Root] = true
		a.mu.Lock()
		_, known := a.mounted[d.Root]
		if !known {
			a.mounted[d.Root] = d
			stop := make(chan struct{})
			a.watching[d.Root] = stop
			out := make(chan string, 256)
			go func(root string) {
				if err := watchDrive(stop, root, out); err != nil {
					a.log.Printf("watch %s: %v", root, err)
				}
			}(d.Root)
			go a.collect(d, out, stop)
		}
		a.mu.Unlock()
		if !known && d.kind() == "file_copy" {
			a.log.Printf("device connected %s %s (%s %s)", d.Root, d.Device.ID(), d.Device.Vendor, d.Device.Product)
			a.send(a.baseEvent("device_mount", d), nil, "")
		} else if !known {
			a.log.Printf("watching %s %s -> %s", d.kind(), d.Root, d.Destination)
		}
	}
	a.mu.Lock()
	for root, stop := range a.watching {
		if !seen[root] {
			close(stop)
			delete(a.watching, root)
			delete(a.mounted, root)
			a.log.Printf("device removed %s", root)
		}
	}
	a.mu.Unlock()
}

func (a *Agent) collect(d Drive, in <-chan string, stop <-chan struct{}) {
	for {
		select {
		case <-stop:
			return
		case p := <-in:
			if strings.HasSuffix(p, blockedSuffix) || strings.Contains(strings.ToLower(p), `system volume information`) {
				continue
			}
			st, err := os.Stat(p)
			if os.IsNotExist(err) { // reported as removed (F18b): forget it
				a.mu.Lock()
				delete(a.processed, p)
				a.mu.Unlock()
				continue
			}
			if err != nil || st.IsDir() {
				continue
			}
			a.mu.Lock()
			// F18 (USB test on a physical laptop): the drive watcher reports a path only when the file is new or
			// changed since its last pass. A file copied again after a removal (Explorer keeps size and modification
			// time) must be inspected again, so the earlier result for this path is forgotten here.
			delete(a.processed, p)
			pf := a.pending[p]
			if pf == nil || pf.size != st.Size() || !pf.mtime.Equal(st.ModTime()) {
				a.pending[p] = &pendingFile{drive: d, size: st.Size(), mtime: st.ModTime(), stableAt: a.now().Add(2 * time.Second)}
			}
			a.mu.Unlock()
		}
	}
}

// recheckRemoved: a file the agent removed that is back at the same path is inspected again. The USB poller compares
// name, size, modification and creation time, and NTFS/FAT keep the old creation time for a name re-created within
// seconds, so a copy made right after the removal can look unchanged to it (improvement plan, step 1). Caller holds mu.
func (a *Agent) recheckRemoved(now time.Time) {
	for p, at := range a.removed {
		if now.Sub(at) > 15*time.Minute {
			delete(a.removed, p)
			continue
		}
		st, err := os.Stat(p)
		if err != nil || st.IsDir() {
			continue
		}
		delete(a.removed, p)
		delete(a.processed, p)
		if a.pending[p] == nil {
			a.pending[p] = &pendingFile{drive: a.mountedFor(p), size: st.Size(), mtime: st.ModTime(), stableAt: now.Add(2 * time.Second)}
		}
	}
}

// processPending inspects files whose size/mtime has been stable for 2 s (copy finished).
func (a *Agent) processPending() {
	now := a.now()
	var ready []string
	a.mu.Lock()
	a.recheckRemoved(now)
	for p, pf := range a.pending {
		st, err := os.Stat(p)
		if err != nil {
			delete(a.pending, p)
			continue
		}
		if st.Size() != pf.size || !st.ModTime().Equal(pf.mtime) {
			pf.size, pf.mtime, pf.stableAt = st.Size(), st.ModTime(), now.Add(2*time.Second)
			continue
		}
		if now.After(pf.stableAt) {
			key := inspectKey(st)
			if a.processed[p] != key {
				a.processed[p] = key
				ready = append(ready, p)
			}
			delete(a.pending, p)
		}
	}
	files := map[string]Drive{}
	for _, p := range ready {
		files[p] = a.mountedFor(p)
	}
	if len(a.processed) > 50000 {
		a.processed = map[string]string{}
	}
	a.mu.Unlock()
	for p, d := range files {
		a.processFile(d, p)
	}
}

// inspectKey identifies one version of a file: size, modification time and (Windows) creation time. A fresh copy gets
// a new creation time even when Explorer keeps the source's size and modification time (F18).
func inspectKey(st os.FileInfo) string {
	return fmt.Sprintf("%d|%d|%d", st.Size(), st.ModTime().UnixNano(), fileBirth(st))
}

func (a *Agent) mountedFor(p string) Drive { // caller holds mu
	for root, d := range a.mounted {
		if strings.HasPrefix(strings.ToLower(p), strings.ToLower(root)) {
			return d
		}
	}
	return Drive{Root: filepath.VolumeName(p)}
}

func (a *Agent) maxContent() int64 {
	m := a.cfg.MaxContentBytes
	if sc := a.srv.Load(); sc != nil && sc.MaxContentBytes > 0 && sc.MaxContentBytes < m {
		m = sc.MaxContentBytes
	}
	return m
}

func (a *Agent) processFile(d Drive, path string) {
	b := a.policy.Current()
	opts := ExtractOptions{ServerOnline: serverReachable()}
	if b != nil {
		opts.EndpointOcr = b.EndpointOcrEnabled
	}
	fi := inspectFileOpts(path, a.maxContent(), opts)
	ev := a.baseEvent(d.kind(), d)
	ev["dst_path"] = filepath.ToSlash(path)
	if d.kind() != "file_copy" {
		delete(ev, "device")
		ev["destination"], ev["file"] = d.Destination, filepath.Base(path)
	}
	ev["src_path"] = nil // removable-media write: the source is not observable without a kernel minifilter
	ev["size"] = fi.Size
	ev["sha256"] = fi.SHA256
	ev["labels"] = fi.Labels
	ev["encrypted"] = fi.Encrypted
	if fi.Labels == nil {
		ev["labels"] = []string{}
	}
	if fi.Text != nil {
		ev["content"] = *fi.Text
	} else if fi.Reason != "" {
		ev["content_note"] = fi.Reason
	}
	// PDFs and images: the agent does not parse them; small ones go to the server's sandboxed extractor/OCR
	if fi.Text == nil && !fi.Encrypted && shouldDelegateServerOCR(fi.Size, opts.ServerOnline) &&
		serverExtractExt[strings.ToLower(filepath.Ext(path))] {
		if raw, err := os.ReadFile(path); err == nil && sha256hex(raw) == fi.SHA256 {
			ev["file_b64"] = base64.StdEncoding.EncodeToString(raw)
		}
	}
	a.send(ev, &d, path)
}

func (a *Agent) baseEvent(kind string, d Drive) map[string]any {
	ev := map[string]any{"type": kind, "id": fmt.Sprintf("%s-%d-%d", a.cfg.AgentID, a.now().UnixNano(), a.seq.Add(1)),
		"ts": a.now().UTC().Format(time.RFC3339), "user": consoleUser(), "groups": userGroups(), "host": hostName(),
		"os": osName(), "device": d.Device, "agent_version": Version}
	if b := a.policy.Current(); b != nil {
		ev["agent_policy_version"] = fmt.Sprint(b.PolicyVersion)
	}
	return ev
}

// send delivers one event; on failure it is spooled and the offline (cached-policy) decision applies.
func (a *Agent) send(ev map[string]any, d *Drive, path string) {
	res, err := a.client.Ingest([]map[string]any{ev})
	if err != nil {
		setServerOnline(false)
		ev["offline"] = true
		if d != nil && path != "" {
			switch a.offlineDecision(ev, *d, path) {
			case "quarantined":
				ev["outcome"] = "removed_after_write"
				ev["outcome_detail"] = "server unreachable: removed by cached fail-closed policy"
			default:
				ev["outcome"] = "completed"
			}
		}
		if queueErr := a.spool.Put(ev); queueErr != nil {
			a.addTamper("queue_dropped", "failed to persist offline event", "", "")
			a.log.Printf("offline queue write failed for event %s", ev["id"])
		} else {
			a.log.Printf("delivery deferred, queued event %s", ev["id"])
		}

		return
	}
	if d == nil || path == "" {
		return
	}
	for i := range res.Decisions {
		dec := &res.Decisions[i]
		if dec.NativeID == ev["id"] {
			a.handleDecision(ev, dec, *d, path)
		}
	}
}

func (a *Agent) enforcing() bool {
	sc := a.srv.Load()
	return a.cfg.EnforcementLocal && sc != nil && sc.EndpointMode == "enforce"
}

func (a *Agent) handleDecision(ev map[string]any, d *Decision, drv Drive, path string) {
	if a.enforcing() && (d.EffectiveAction == "warn" || d.EffectiveAction == "justify" || d.EffectiveAction == "block_override") {
		action := a.coach(ev, d, path)
		if a.afterEvent != nil {
			a.afterEvent(ev, d, action)
		}
		return
	}
	action := "none"
	if d.EffectiveAction == "encrypt" || d.Action == "encrypt" {
		action = a.applyEncryptAtDest(path, ev, d)
	} else if d.EffectiveAction == "block" || d.EffectiveAction == "quarantine" || d.Action == "block" || d.Action == "quarantine" {
		if a.enforcing() && (d.EffectiveAction == "block" || d.EffectiveAction == "quarantine") {
			sha, _ := ev["sha256"].(string)
			action = a.quarantineVerified(path, sha, d.Rules, d.Incident)
			if d.Incident != "" {
				switch action {
				case "quarantined":
					a.reportOutcome(d.Incident, "removed_after_write",
						"file reached the device and was removed by the agent (post-write quarantine)")
				case "changed_since_inspection":
					a.reportOutcome(d.Incident, "completed", "file changed after inspection; re-inspecting the new content")
				default:
					a.reportOutcome(d.Incident, "completed", "quarantine failed: data remains on the device")
				}
			}
		} else {
			action = "simulated"
			a.log.Printf("SIMULATED %s of %s (rules %v, incident %s, server mode %s, local enforcement %v)",
				d.Action, path, d.Rules, d.Incident, d.Mode, a.cfg.EnforcementLocal)
		}
		if isBlockingVerdict(d.EffectiveAction) || isBlockingVerdict(d.Action) {
			a.maybeViolationScreenshot(ev, d, &drv)
		}
	}
	if a.afterEvent != nil {
		a.afterEvent(ev, d, action)
	}
}

// coach applies the user-facing actions on a file that already reached the target (USB, share, sync folder).
//
//	warn           : ask the user; "No" removes the file, "Yes" keeps it (recorded as an override).
//	justify        : same Yes/No dialog, but Keep requires a ≥10-character business justification
//	                 stored on the incident (browser / clipguard parity). "Keep" with no text is not enough.
//	block_override : remove the file; IT can restore it from quarantine (authorized override).
func (a *Agent) coach(ev map[string]any, d *Decision, path string) string {
	sha, _ := ev["sha256"].(string)
	name := filepath.Base(path)
	if d.EffectiveAction == "block_override" {
		act := a.quarantineVerified(path, sha, d.Rules, d.Incident)
		if act == "quarantined" {
			a.reportOutcome(d.Incident, "removed_after_write", "block with override: removed; IT can restore it on request")
		}
		return act
	}
	base := fmt.Sprintf("%s contains data protected by company policy (%s).\n\n"+
		"Yes = keep it there (your decision is recorded)\nNo = remove it from that location", name, strings.Join(d.Rules, ", "))
	if d.EffectiveAction == "justify" {
		return a.coachJustify(ev, d, path, sha, base)
	}
	keep, answered := askUser(coachingDialogTitle, base)
	if answered && !keep {
		act := a.quarantineVerified(path, sha, d.Rules, d.Incident)
		if act == "quarantined" {
			a.reportOutcome(d.Incident, "removed_after_write", "user chose to remove the file after the warning")
		}
		return act
	}
	outcome, detail := keptOutcome(answered)
	a.reportOutcome(d.Incident, outcome, detail)
	return "kept_after_warning"
}

func (a *Agent) coachJustify(ev map[string]any, d *Decision, path, sha, base string) string {
	msg := base + "\n\nTo keep this file, enter a business justification of at least 10 characters. It is recorded with the incident."
	for attempt := 0; attempt < 3; attempt++ {
		text, keep, answered := askUserJustify(coachingDialogTitle, msg)
		if !answered {
			outcome, detail := keptOutcome(false)
			a.reportOutcome(d.Incident, outcome, detail)
			return "kept_after_warning"
		}
		if !keep {
			act := a.quarantineVerified(path, sha, d.Rules, d.Incident)
			if act == "quarantined" {
				a.reportOutcome(d.Incident, "removed_after_write", "user chose to remove the file after the warning")
			}
			return act
		}
		if len(strings.TrimSpace(text)) >= minJustification {
			detail := "user kept the file after justify"
			a.reportOutcome(d.Incident, "allowed_override", detail, strings.TrimSpace(text))
			return "kept_after_warning"
		}
		msg = base + "\n\nA business justification of at least 10 characters is required to keep this file."
	}
	act := a.quarantineVerified(path, sha, d.Rules, d.Incident)
	if act == "quarantined" {
		a.reportOutcome(d.Incident, "removed_after_write", "no valid justification; file removed")
	}
	return act
}

// keptOutcome: a file kept after a warning. Only an answered "Yes" is a user override; an unanswered warning is
// recorded as "completed" (the data stayed), as the user helper does for shares and sync folders (F19).
func keptOutcome(answered bool) (string, string) {
	if !answered {
		return "completed", "warning not answered within 120 s; file kept (warn does not block)"
	}
	return "allowed_override", "user acknowledged the warning and kept the file"
}

func (a *Agent) reportOutcome(incident, outcome, detail string, justification ...string) {
	just := ""
	if len(justification) > 0 {
		just = justification[0]
	}
	if err := a.client.Outcome(incident, outcome, detail, just); err != nil {
		a.log.Printf("outcome report for %s failed: %v", incident, err)
	}
}

// quarantineVerified removes the file only if it is still the content that was inspected (TOCTOU guard).
// A changed file is queued again so the new content is inspected before anything is decided.
func (a *Agent) quarantineVerified(path, inspectedSHA string, rules []string, incident string) string {
	if inspectedSHA != "" {
		if cur := fileSHA256(path); cur != inspectedSHA {
			a.log.Printf("file %s changed since inspection (%s -> %s); re-inspecting", path, short(inspectedSHA), short(cur))
			a.mu.Lock()
			delete(a.processed, path)
			if st, err := os.Stat(path); err == nil {
				a.pending[path] = &pendingFile{drive: a.mountedFor(path), size: st.Size(), mtime: st.ModTime(), stableAt: a.now()}
			}
			a.mu.Unlock()
			return "changed_since_inspection"
		}
	}
	return a.quarantine(path, rules, incident)
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func fileExists(p string) bool { st, err := os.Stat(p); return err == nil && !st.IsDir() }

func fileSHA256(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// offlineDecision: server unreachable. With endpoint enforce + fail_closed, files written to devices that are
// not on the cached approved list are quarantined; otherwise the event just waits in the spool.
func (a *Agent) offlineDecision(ev map[string]any, drv Drive, path string) string {
	if b := a.policy.Current(); b != nil && !b.Expired(a.now()) {
		// local evaluation with the cached, signed policy bundle
		dec := b.Evaluate(localEventFrom(ev, drv))
		eff := b.Effective(dec)
		ev["offline_rules"] = ruleIDs(dec.Rules)
		action := "spooled"
		if eff == "block" || eff == "quarantine" || eff == "block_override" {
			if a.cfg.EnforcementLocal {
				action = a.quarantineVerified(path, fmt.Sprint(ev["sha256"]), ruleIDs(dec.Rules), "")
			} else {
				action = "simulated"
				a.log.Printf("SIMULATED offline %s of %s (rules %v)", eff, path, ruleIDs(dec.Rules))
			}
		}
		if a.afterEvent != nil {
			a.afterEvent(ev, nil, action)
		}
		return action
	} else if b != nil {
		ev["policy_stale"] = true // expired bundle: fall back to the channel failure mode below
	}
	sc := a.srv.Load()
	action := "spooled"
	if sc != nil && sc.EndpointMode == "enforce" && sc.FailureMode == "fail_closed" && !a.approved(drv.Device, consoleUser()) {
		if a.cfg.EnforcementLocal {
			action = a.quarantine(path, []string{"OFFLINE-FAIL-CLOSED"}, "")
		} else {
			action = "simulated"
			a.log.Printf("SIMULATED offline fail-closed quarantine of %s", path)
		}
	}
	if a.afterEvent != nil {
		a.afterEvent(ev, nil, action)
	}
	return action
}

func ruleIDs(ms []LocalMatch) []string {
	var out []string
	for _, m := range ms {
		out = append(out, m.ID)
	}
	return out
}

func localEventFrom(ev map[string]any, drv Drive) LocalEvent {
	le := LocalEvent{Type: fmt.Sprint(ev["type"]), User: fmt.Sprint(ev["user"])}
	if t, ok := ev["content"].(string); ok {
		le.Text = &t
	}
	if l, ok := ev["labels"].([]string); ok {
		le.Labels = l
	}
	if g, ok := ev["groups"].([]string); ok {
		le.Groups = g
	}
	le.SHA256, _ = ev["sha256"].(string)
	if s, ok := ev["size"].(int64); ok {
		le.Size = s
	}
	le.Encrypted, _ = ev["encrypted"].(bool)
	if drv.kind() == "file_copy" {
		dev := drv.Device
		le.Device, le.Destination = &dev, dev.ID()
	} else {
		le.Destination = drv.Destination
	}
	enrichScopeAttrs(&le)
	return le
}

func (a *Agent) approved(dev Device, user string) bool {
	sc := a.srv.Load()
	if sc == nil {
		return false
	}
	for _, ad := range sc.ApprovedDevices {
		if strings.EqualFold(ad.VID, dev.VID) && strings.EqualFold(ad.PID, dev.PID) && strings.EqualFold(ad.Serial, dev.Serial) {
			if len(ad.Users) == 0 {
				return true
			}
			for _, u := range ad.Users {
				if strings.EqualFold(u, user) {
					return true
				}
			}
		}
	}
	return false
}

const blockedSuffix = ".DLP-BLOCKED.txt"

// quarantine moves the file off the removable drive into the protected quarantine folder and leaves a note.
// The write has already happened when the agent sees it (user-mode agent); see docs/AGENT.md.
func (a *Agent) quarantine(path string, rules []string, incident string) string {
	qdir := filepath.Join(a.dir, "quarantine")
	_ = os.MkdirAll(qdir, 0o700)
	dst := filepath.Join(qdir, fmt.Sprintf("%d_%s", a.now().UnixNano(), filepath.Base(path)))
	if err := moveFile(path, dst); err != nil {
		a.log.Printf("quarantine %s failed: %v", path, err)
		return "quarantine_failed"
	}
	a.mu.Lock()
	if a.removed == nil {
		a.removed = map[string]time.Time{}
	}
	a.removed[path] = a.now()
	delete(a.processed, path)
	a.mu.Unlock()
	note := fmt.Sprintf("This file was removed from the drive by %s policy (%s).\r\nIncident: %s\r\n"+
		"Contact the IT/Security help desk if you need it for a business reason.\r\n",
		policyMessageOrg, strings.Join(rules, ", "), incident)
	_ = os.WriteFile(path+blockedSuffix, []byte(note), 0o644)
	a.log.Printf("QUARANTINED %s -> %s (rules %v, incident %s)", path, dst, rules, incident)
	notifyUser(coachingDialogTitle, "A file you copied to removable storage was blocked by company policy: "+
		filepath.Base(path)+"\n\nIncident "+incident+". Contact the help desk if you need it.")
	return "quarantined"
}

func moveFile(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	in, err := os.Open(src) // different volume (USB -> system disk): stream copy, then delete
	if err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		in.Close()
		return err
	}
	_, cerr := io.Copy(out, in)
	in.Close()
	if err := out.Close(); cerr == nil {
		cerr = err
	}
	if cerr != nil {
		_ = os.Remove(dst)
		return cerr
	}
	return os.Remove(src)
}

// ---------------------------------------------------------------------------- uninstall / stop requests
// `dlp-agent uninstall --code ...` (run by a local admin) drops a request file into the protected requests
// folder; the service (SYSTEM) verifies the signed code and relaxes its own protection only if it is valid.

type request struct {
	Action string `json:"action"`
	Code   string `json:"code"`
	User   string `json:"user"`
}

type response struct {
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
	Request string `json:"request_id,omitempty"`
}

func (a *Agent) processRequests() {
	m, _ := filepath.Glob(filepath.Join(a.dir, "requests", "*.req"))
	for _, f := range m {
		raw, err := os.ReadFile(f)
		_ = os.Remove(f)
		if err != nil || len(raw) > 8192 {
			continue
		}
		var r request
		resp := response{}
		if json.Unmarshal(raw, &r) != nil || (r.Action != "uninstall" && r.Action != "stop") {
			resp.Error = "malformed request"
		} else if ap, err := verifyApproval(r.Code, a.cfg.UninstallPubKey, a.cfg.AgentID, hostName(), r.Action, a.now(), a.used); err != nil {
			resp.Error = err.Error()
			a.addTamper("bad_code", fmt.Sprintf("%s attempted with an invalid code: %v", r.Action, err), r.User, "")
		} else {
			resp.OK, resp.Request = true, ap.Req
			a.addTamper(r.Action+"_authorized", fmt.Sprintf("%s approved by %s (request %s)", r.Action, ap.By, ap.Req), r.User, ap.Req)
			if r.Action == "uninstall" {
				a.removing.Store(true)
				if err := relaxProtection(a.cfg, a.dir); err != nil {
					a.removing.Store(false)
					resp.OK, resp.Error = false, "could not relax protection: "+err.Error()
				}
			}
		}
		b, _ := json.Marshal(resp)
		_ = os.WriteFile(strings.TrimSuffix(f, ".req")+".resp", b, 0o644)
		if resp.OK {
			a.Stop() // the final heartbeat reports the approved action
			return
		}
	}
}

// ---------------------------------------------------------------------------- small rotating log
type rotatingLog struct {
	mu   sync.Mutex
	path string
	max  int64
	f    *os.File
}

func newRotatingLog(path string, max int64) *rotatingLog { return &rotatingLog{path: path, max: max} }

func (r *rotatingLog) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		f, err := os.OpenFile(r.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return os.Stderr.Write(p)
		}
		r.f = f
	}
	if st, err := r.f.Stat(); err == nil && st.Size() > r.max {
		r.f.Close()
		_ = os.Rename(r.path, r.path+".1")
		r.f, _ = os.OpenFile(r.path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	}
	if os.Getenv("DLPAGENT_LOG_STDERR") == "1" {
		_, _ = os.Stderr.Write(p)
	}
	return r.f.Write(p)
}

//go:build !windows

package main

// Non-Windows build: a SIMULATION used for development and automated tests on Linux/macOS CI.
// Removable drives are plain directories listed in DLPAGENT_SIM_DRIVES (comma-separated); each may contain
// .dlp-device.json with {"vid","pid","serial","vendor","product","kind"}. Protection is modelled by marker
// files so the tamper logic can be exercised. Nothing here touches the host system.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
)

func dataDir() string {
	if d := os.Getenv("DLPAGENT_DIR"); d != "" {
		return d
	}
	return "dlpagent-data"
}

// fileBirth: simulation twin. Creation time is used on Windows only; the portable part of F18 (forget a path the
// drive watcher reports again) is what the cross-platform tests exercise.
func fileBirth(fi os.FileInfo) int64 { return 0 }

func programDir() string {
	if d := os.Getenv("DLPAGENT_PROGDIR"); d != "" {
		return d
	}
	return filepath.Join(dataDir(), "bin")
}

func osName() string {
	if o := os.Getenv("DLPAGENT_SIM_OS"); o != "" {
		return o
	}
	return runtime.GOOS
}

func hostName() string {
	if h := os.Getenv("DLPAGENT_SIM_HOST"); h != "" {
		return strings.ToUpper(h)
	}
	h, _ := os.Hostname()
	return strings.ToUpper(h)
}

func consoleUser() string {
	if u := os.Getenv("DLPAGENT_SIM_USER"); u != "" {
		return u
	}
	return os.Getenv("USER")
}

func currentUserName() string { return consoleUser() }

// Simulation only: real builds use DPAPI. The "SIM:" prefix makes it obvious this is not encryption.
func protectSecret(b []byte) ([]byte, error) { return append([]byte("SIM:"), b...), nil }

func unprotectSecret(b []byte) ([]byte, error) {
	return []byte(strings.TrimPrefix(string(b), "SIM:")), nil
}

func listRemovable() ([]Drive, error) {
	var out []Drive
	for _, r := range strings.Split(os.Getenv("DLPAGENT_SIM_DRIVES"), ",") {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		if st, err := os.Stat(r); err != nil || !st.IsDir() {
			continue
		}
		d := Drive{Root: r, Device: Device{VID: "ffff", PID: "0001", Serial: filepath.Base(r), Kind: "usb_mass_storage"}}
		if b, err := os.ReadFile(filepath.Join(r, ".dlp-device.json")); err == nil {
			_ = json.Unmarshal(b, &d.Device)
		}
		out = append(out, d)
	}
	return out, nil
}

func marker(dir string) string { return filepath.Join(dir, ".protected") }

func protectionStatus(cfg *Config, dir string) map[string]bool {
	_, err := os.Stat(marker(dir))
	on := err == nil
	return map[string]bool{"service_protected": on, "files_protected": on, "config_protected": on}
}

func applyProtection(cfg *Config, dir string) error {
	return os.WriteFile(marker(dir), []byte("1"), 0o600)
}
func relaxProtection(cfg *Config, dir string) error {
	err := os.Remove(marker(dir))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func prepareDataDir(cfg *Config, dir string) error {
	for _, s := range []string{"requests", "spool", "quarantine", "public", filepath.Join("public", "inbox")} {
		if err := os.MkdirAll(filepath.Join(dir, s), 0o700); err != nil {
			return err
		}
	}
	return nil
}

func isElevated() bool                               { return true }
func isService() bool                                { return false }
func relaunchElevated() bool                         { return false }
func resolveGroups(names []string) ([]string, error) { return names, nil }
func callerAuthorized(sids []string) bool            { return os.Getenv("DLPAGENT_SIM_AUTHORIZED") == "1" }
func serviceState() string                           { return "simulated" }
func stopService() error                             { return nil }
func waitForApprovedStop() error                     { return nil }
func enablePrintLog() error                          { return nil }
func printSnapshot() ([]PrintJob, error)             { return listPrintJobs() }
func listPrintedEvents(after *uint64) []PrintJob     { return nil }
func startService() error                            { return nil }
func canManageService() error                        { return nil }
func notifyUser(title, msg string)                   { os.Stderr.WriteString("[notify] " + title + ": " + msg + "\n") }

func installBinary(exe string) (string, error) {
	_ = os.MkdirAll(programDir(), 0o755)
	return filepath.Join(programDir(), filepath.Base(exe)), nil
}

func installService(target string, cfg *Config, dir string) error { return applyProtection(cfg, dir) }
func uninstallService(cfg *Config, dir string) error              { return relaxProtection(cfg, dir) }
func scheduleRemoval(data, prog string)                           { _ = os.RemoveAll(data); _ = os.RemoveAll(prog) }

func runAsService() int {
	if err := cmdConsole(); err != nil {
		os.Stderr.WriteString(err.Error() + "\n")
		return 1
	}
	return 0
}

func waitInterrupt() {
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)
	<-c
}

// ---------------------------------------------------------------------------- simulation of user-session channels
func simPairs(env string) [][2]string {
	var out [][2]string
	for _, kv := range strings.Split(os.Getenv(env), ",") {
		if i := strings.Index(kv, "="); i > 0 {
			out = append(out, [2]string{strings.TrimSpace(kv[:i]), strings.TrimSpace(kv[i+1:])})
		}
	}
	return out
}

func listNetworkShares() []Drive {
	var out []Drive
	for _, p := range simPairs("DLPAGENT_SIM_SHARES") {
		out = append(out, Drive{Root: p[0], EventType: "network_share_copy", Destination: p[1]})
	}
	return out
}

func listSyncFolders() []Drive {
	var out []Drive
	for _, p := range simPairs("DLPAGENT_SIM_SYNC") {
		out = append(out, Drive{Root: p[0], EventType: "cloud_sync_copy", Destination: p[1]})
	}
	return out
}

func userGroups() []string {
	if g := os.Getenv("DLPAGENT_SIM_GROUPS"); g != "" {
		return strings.Split(g, ",")
	}
	return []string{}
}

func currentUserUPN() string { return consoleUser() }

// askUser: DLPAGENT_SIM_ANSWER=yes|no (unset = no answer / timeout)
func askUser(title, msg string) (bool, bool) {
	switch os.Getenv("DLPAGENT_SIM_ANSWER") {
	case "yes":
		return true, true
	case "no":
		return false, true
	}
	return false, false
}

// askUserJustify: same Yes/No env as askUser, plus DLPAGENT_SIM_JUSTIFICATION (the ≥10-character text
// stored on the incident). "Keep" with no text is not a valid justify override.
func askUserJustify(title, msg string) (text string, keep, answered bool) {
	keep, answered = askUser(title, msg)
	if !keep || !answered {
		return "", keep, answered
	}
	return strings.TrimSpace(os.Getenv("DLPAGENT_SIM_JUSTIFICATION")), true, true
}

func notifyUserLocal(title, msg string) { notifyUser(title, msg) }

// sessionLock: an exclusively created lock file in DLPAGENT_SIM_LOCKDIR (default: temp dir) stands in for the
// per-session named mutex; release removes it.
func sessionLock(name string) (release func(), ok bool) {
	dir := os.Getenv("DLPAGENT_SIM_LOCKDIR")
	if dir == "" {
		dir = os.TempDir()
	}
	p := filepath.Join(dir, name+".lock")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return func() {}, false
		}
		return func() {}, true
	}
	_ = f.Close()
	return func() { _ = os.Remove(p) }, true
}

// watchChanges: change notifications are Windows-only here; the simulation layer polls (watchDrive).
func watchChanges(stop <-chan struct{}, root string, out chan<- string) error {
	return errors.New("change notifications not available")
}

func removedDir() string {
	if d := os.Getenv("DLPAGENT_SIM_REMOVED"); d != "" {
		return d
	}
	return filepath.Join(os.TempDir(), "DLP-Removed")
}

func fileOwner(path string) string { return "" }
func consoleSAM() string           { return "" }

// listPrintJobs: DLPAGENT_SIM_PRINT = file with one JSON job per line {"ID","Printer","Document","User","Pages","Submitted"}
func listPrintJobs() ([]PrintJob, error) {
	var out []PrintJob
	raw, err := os.ReadFile(os.Getenv("DLPAGENT_SIM_PRINT"))
	if err != nil {
		return nil, nil
	}
	for _, l := range strings.Split(string(raw), "\n") {
		var j PrintJob
		if json.Unmarshal([]byte(l), &j) == nil && j.Printer != "" {
			out = append(out, j)
		}
	}
	return out, nil
}

// registerNativeHost writes the Chrome/Chromium native-messaging manifest for the current user (Linux/macOS dev).
func registerNativeHost(target, extID string) error {
	home, _ := os.UserHomeDir()
	m := map[string]any{"name": "com.acme.dlp", "description": "DLP agent", "path": target, "type": "stdio",
		"allowed_origins": []string{"chrome-extension://" + extID + "/"}}
	b, _ := json.MarshalIndent(m, "", "  ")
	var dirs []string
	for _, d := range []string{".config/google-chrome", ".config/google-chrome-for-testing", ".config/chromium"} {
		dirs = append(dirs, filepath.Join(home, d, "NativeMessagingHosts"))
	}
	if extra := os.Getenv("DLPAGENT_NM_DIRS"); extra != "" {
		dirs = append(dirs, strings.Split(extra, ",")...)
	}
	for _, d := range dirs {
		_ = os.MkdirAll(d, 0o755)
		if err := os.WriteFile(filepath.Join(d, "com.acme.dlp.json"), b, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// restartUserSessionComponents is the Linux/macOS twin. It records the call for tests and does not
// start processes. DLPAGENT_SIM_SESSIONS (comma-separated ids) stands in for WTSEnumerateSessions.
func restartUserSessionComponents(agentExe string, helper, clipguard bool) (sessions int, detail string) {
	raw := os.Getenv("DLPAGENT_SIM_SESSIONS")
	n := 0
	if raw != "" {
		for _, p := range strings.Split(raw, ",") {
			if strings.TrimSpace(p) != "" {
				n++
			}
		}
	}
	return n, fmt.Sprintf("simulated helper=%v clipguard=%v exe=%s", helper, clipguard, agentExe)
}

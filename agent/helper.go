package main

// Per-user helper (`dlp-agent user-helper`, started at logon via HKLM\...\Run). Mapped network drives and
// cloud-sync folders exist only in the user's logon session, so the SYSTEM service cannot see them. The
// helper watches them, inspects new files with the signed local policy, coaches the user (message box),
// moves files out of a personal sync folder / share when policy says so, and records every event in the
// inbox for the service to deliver. Users can end their own helper process; the service then reports
// "user helper not running" (see processInbox).

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type userHelper struct {
	watching   map[string]chan struct{}
	pending    map[string]*pendingFile
	done       map[string]string
	targets    map[string]Drive
	events     chan [2]string
	answers    chan func()      // a warning's answer, finished on the main loop (dialogs run in the background)
	unsent     []map[string]any // events the inbox refused (folder missing or locked); retried every tick
	now        func() time.Time
	ask        func(title, msg string) (bool, bool)
	askJustify func(title, msg string) (text string, keep, answered bool)
	notify     func(title, msg string)
}

func newUserHelper() *userHelper {
	return &userHelper{watching: map[string]chan struct{}{}, pending: map[string]*pendingFile{}, done: map[string]string{},
		targets: map[string]Drive{}, events: make(chan [2]string, 512), answers: make(chan func(), 64), now: time.Now,
		ask: askUser, askJustify: askUserJustify, notify: notifyUserLocal}
}

func runUserHelper(stop <-chan struct{}) error {
	h := newUserHelper()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	n := 0
	for {
		select {
		case <-stop:
			return nil
		case f := <-h.answers:
			f()
		case e := <-h.events:
			h.note(e[0], e[1])
		case <-tick.C:
			n++
			if n%5 == 1 {
				h.refresh()
				markSeen("helper")
			}
			h.process()
			h.flushUnsent()
		}
	}
}

// deliver hands an event to the service through the inbox. Found on the dev laptop: with the inbox folder missing,
// events were dropped silently (the file was removed, nothing reached the console). Now they wait and are retried.
func (h *userHelper) deliver(rec map[string]any) {
	if len(h.unsent) == 0 && writeInbox(rec) == nil {
		return
	}
	if len(h.unsent) >= 500 {
		h.unsent = h.unsent[1:] // bounded: keep the newest 500
	}
	h.unsent = append(h.unsent, rec)
	if len(h.unsent) == 1 {
		fmt.Fprintln(os.Stderr, "user-helper: inbox not writable; events are kept and retried")
	}
}

func (h *userHelper) flushUnsent() {
	for len(h.unsent) > 0 {
		if writeInbox(h.unsent[0]) != nil {
			return
		}
		h.unsent = h.unsent[1:]
	}
}

func (h *userHelper) refresh() {
	b, _ := loadPublicBundle()
	var targets []Drive
	cfgShares, cfgSync := true, true
	if c, _, err := loadConfig(dataDir()); err == nil {
		cfgShares, cfgSync = c.MonitorShares, c.MonitorSync
	} else if os.Getenv("DLPAGENT_SIM_HELPER_ALL") == "" && b == nil {
		return
	}
	if cfgShares {
		targets = append(targets, listNetworkShares()...)
	}
	if cfgSync {
		targets = append(targets, listSyncFolders()...)
	}
	seen := map[string]bool{}
	for _, t := range targets {
		seen[t.Root] = true
		if _, ok := h.watching[t.Root]; ok {
			continue
		}
		stop := make(chan struct{})
		h.watching[t.Root], h.targets[t.Root] = stop, t
		out := make(chan string, 256)
		go func(root string) { _ = watchFolder(stop, root, out) }(t.Root)
		go func(root string) {
			for {
				select {
				case <-stop:
					return
				case p := <-out:
					h.events <- [2]string{root, p}
				}
			}
		}(t.Root)
	}
	for root, stop := range h.watching {
		if !seen[root] {
			close(stop)
			delete(h.watching, root)
			delete(h.targets, root)
		}
	}
}

func (h *userHelper) note(root, p string) {
	if strings.HasSuffix(p, blockedSuffix) {
		return
	}
	st, err := os.Stat(p)
	if os.IsNotExist(err) {
		// F18b (OneDrive on the dev laptop): deleted and copied back within seconds, NTFS gives the new file the old
		// creation time, so size, modification and creation time all match the handled file. Forget it on delete.
		delete(h.done, p)
		delete(h.pending, p)
		return
	}
	if err != nil || st.IsDir() {
		return
	}
	pf := h.pending[p]
	if pf == nil || pf.size != st.Size() || !pf.mtime.Equal(st.ModTime()) {
		h.pending[p] = &pendingFile{drive: h.targets[root], size: st.Size(), mtime: st.ModTime(), stableAt: h.now().Add(2 * time.Second)}
	}
}

func (h *userHelper) process() {
	for p, pf := range h.pending {
		st, err := os.Stat(p)
		if err != nil {
			delete(h.pending, p)
			continue
		}
		if st.Size() != pf.size || !st.ModTime().Equal(pf.mtime) {
			pf.size, pf.mtime, pf.stableAt = st.Size(), st.ModTime(), h.now().Add(2*time.Second)
			continue
		}
		if h.now().Before(pf.stableAt) {
			continue
		}
		delete(h.pending, p)
		key := inspectKey(st)
		if h.done[p] == key {
			continue
		}
		h.done[p] = key
		h.handleFile(pf.drive, p)
	}
}

func (h *userHelper) handleFile(d Drive, p string) {
	b, err := loadPublicBundle()
	if err != nil {
		return
	}
	fi := inspectFile(p, 20<<20)
	if fi.Labels == nil {
		fi.Labels = []string{}
	}
	ev := LocalEvent{Type: d.kind(), Destination: d.Destination, User: currentUserUPN(), Groups: userGroups(),
		SHA256: fi.SHA256, Size: fi.Size, Encrypted: fi.Encrypted, Labels: fi.Labels, Text: fi.Text}
	dec := b.Evaluate(ev)
	if len(dec.Rules) == 0 {
		return
	}
	verdict := b.Effective(dec)
	rec := map[string]any{"type": d.kind(), "destination": d.Destination, "file": filepath.Base(p),
		"dst_path": filepath.ToSlash(p), "size": fi.Size, "sha256": fi.SHA256, "encrypted": fi.Encrypted,
		"labels": fi.Labels, "user": currentUserUPN(), "ts": time.Now().UTC().Format(time.RFC3339),
		"local_rules":   ruleIDs(dec.Rules),
		"local_verdict": verdict, "agent_policy_version": fmt.Sprint(b.PolicyVersion), "app": "user-helper"}
	if fi.Text != nil {
		rec["content"] = *fi.Text
	} else {
		rec["content_note"] = fi.Reason
	}
	rec["outcome"], rec["outcome_detail"] = "completed", "data reached "+d.Destination+" (verdict "+verdict+")"
	switch verdict {
	case "encrypt":
		user, _ := rec["user"].(string)
		if user == "" {
			user = currentUserUPN()
		}
		if out, err := replaceWithEncryptedContainer(p, user); err == nil {
			rec["outcome"], rec["outcome_detail"] = "encrypted", "replaced with encrypted container at "+out
		} else {
			rec["outcome_detail"] = "encrypt failed: " + err.Error()
		}
		h.finish(d, p, fi.SHA256, rec, false)
	case "block", "quarantine", "block_override":
		h.maybeHelperScreenshot(b, rec, dec.Rules, p, fi.SHA256)
		h.finish(d, p, fi.SHA256, rec, true)
	case "warn":
		// Found on the pilot: while a warning waited for an answer (up to 120 s) the helper handled no other file,
		// so a blocked file written meanwhile stayed on the share/sync folder that long. Ask in the background.
		msg := fmt.Sprintf("%s contains data protected by company policy.\n\nDestination: %s\n\n"+
			"Yes = keep it there (your decision is recorded)\nNo = move it back to your PC", filepath.Base(p), d.Destination)
		go func() {
			keep, answered := h.ask("Data Loss Prevention", msg)
			h.answers <- func() {
				switch {
				case answered && !keep:
					h.finish(d, p, fi.SHA256, rec, true)
					return
				case answered:
					rec["outcome"], rec["outcome_detail"] = "allowed_override", "user acknowledged the warning and kept the file"
				default: // found on the pilot: an unanswered warning was recorded as "acknowledged"
					rec["outcome_detail"] = "warning not answered within 120 s; file left in " + d.Destination + " (verdict " + verdict + ")"
				}
				h.finish(d, p, fi.SHA256, rec, false)
			}
		}()
	case "justify":
		msg := fmt.Sprintf("%s contains data protected by company policy.\n\nDestination: %s\n\n"+
			"Yes = keep it there. A business justification of at least 10 characters is recorded with the incident.\n"+
			"No = move it back to your PC", filepath.Base(p), d.Destination)
		go func() {
			text, keep, answered := h.askJustify("Data Loss Prevention", msg)
			h.answers <- func() {
				h.applyJustifyAnswer(d, p, fi.SHA256, rec, text, keep, answered)
			}
		}()
	default:
		h.finish(d, p, fi.SHA256, rec, false)
	}
}

func (h *userHelper) applyJustifyAnswer(d Drive, p, sha string, rec map[string]any, text string, keep, answered bool) {
	switch {
	case answered && !keep:
		h.finish(d, p, sha, rec, true)
	case answered && len(strings.TrimSpace(text)) >= minJustification:
		rec["outcome"] = "allowed_override"
		rec["outcome_detail"] = "user kept the file after justify"
		rec["justification"] = truncate(strings.TrimSpace(text), 1000)
		h.finish(d, p, sha, rec, false)
	case answered:
		rec["outcome_detail"] = "justification too short; file removed from " + d.Destination
		h.finish(d, p, sha, rec, true)
	default:
		rec["outcome_detail"] = "warning not answered within 120 s; file left in " + d.Destination + " (verdict justify)"
		h.finish(d, p, sha, rec, false)
	}
}

// finish moves the file out when remove is set (only if it is still the inspected content) and records the event.
func (h *userHelper) finish(d Drive, p, sha string, rec map[string]any, remove bool) {
	if remove {
		dst := filepath.Join(removedDir(), fmt.Sprintf("%d_%s", time.Now().UnixNano(), filepath.Base(p)))
		_ = os.MkdirAll(removedDir(), 0o700)
		if cur := fileSHA256(p); cur != sha {
			rec["outcome_detail"] = "file changed after inspection; left in place and re-inspected"
			delete(h.done, p)
		} else if err := moveFile(p, dst); err == nil {
			delete(h.done, p) // F18: the same file copied there again must be inspected again
			_ = os.WriteFile(p+blockedSuffix, []byte("This file was moved back to your PC by "+policyMessageOrg+" policy: "+dst+"\r\n"), 0o644)
			rec["outcome"] = "removed_after_write"
			rec["outcome_detail"] = "moved out of " + d.Destination + " to " + dst // the sync-folder case adds the upload note below
			if d.kind() == "cloud_sync_copy" {
				// measured on the dev PC: OneDrive uploaded a small file ~1.2 s after the write, before any removal
				rec["outcome_detail"] = "moved out of " + d.Destination + " to " + dst + "; the sync client had most likely " +
					"uploaded it already - the removal syncs as a delete, so a copy stays in the cloud account's recycle bin"
			}
			h.notify("Data Loss Prevention", filepath.Base(p)+" was moved out of "+d.Destination+" by company policy.")
		}
	}
	h.deliver(rec)
}

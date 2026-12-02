package main

// clipListener is the WM_CLIPBOARDUPDATE state machine used by dlp-clipguard (agent/native/clipguard.cpp).
// Linux tests drive it directly (no Win32 clipboard). The C++ component must match:
//
//   * a nested dialog must not leave busy=true
//   * WM_CLIPBOARDUPDATE for a later copy must still be inspected after a cancelled block dialog
//   * host timeout (~10 s) writes inspection_missed / host_timeout to the inbox (not only clipguard.log)

type clipListener struct {
	busy, recheck bool
	lastSeq       uint64
	inspected     []string
	seqOf         func() uint64
	textOf        func() string
	// inspect is the coaching/inspect callback. It may call onUpdate (nested dialog message loop).
	inspect func(text string)
}

func (l *clipListener) onUpdate() {
	if l.busy {
		l.recheck = true
		return
	}
	l.busy = true
	defer func() { l.busy = false }()
	for {
		l.recheck = false
		l.handleCopy()
		if !l.recheck {
			return
		}
	}
}

func (l *clipListener) handleCopy() {
	seq := uint64(0)
	if l.seqOf != nil {
		seq = l.seqOf()
	}
	if seq == l.lastSeq {
		return
	}
	l.lastSeq = seq
	text := ""
	if l.textOf != nil {
		text = l.textOf()
	}
	l.inspected = append(l.inspected, text)
	if l.inspect != nil {
		l.inspect(text)
	}
}

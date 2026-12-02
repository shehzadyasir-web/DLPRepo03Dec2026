package main

import (
	"fmt"
	"path/filepath"
)

// WTS session states we start user-session components in. Listen/idle/init sessions have no user token.
const (
	wtsActive       = 0
	wtsConnected    = 1
	wtsDisconnected = 4
)

// sessionWantsComponents is true for a logon session that can host clipguard / the user helper.
// Session 0 is the services session (this process, when installed). Disconnected sessions still
// have a user token: starting there means clipboard coverage is already running when they reconnect.
func sessionWantsComponents(sessionID, state uint32) bool {
	if sessionID == 0 {
		return false
	}
	switch state {
	case wtsActive, wtsConnected, wtsDisconnected:
		return true
	}
	return false
}

// sessionRestartFn is the platform call. Tests replace it so Windows unit tests never taskkill
// a real dlp-agent.exe / dlp-clipguard.exe on the machine.
var sessionRestartFn = restartUserSessionComponents

// refreshUserSessionComponents stops the previous user-session helper and clipguard (they keep
// running a renamed image after a signed swap) and starts the current binaries in every
// interactive session. Console mode is a no-op: testers start those processes themselves.
// The HKLM Run key remains the logon path; this covers install and update while someone is signed in.
func (a *Agent) refreshUserSessionComponents() {
	if a == nil || a.runMode != "installed-service" || a.cfg == nil {
		return
	}
	exe := a.exePath
	if exe == "" {
		return
	}
	helper := a.cfg.MonitorShares || a.cfg.MonitorSync
	cg := fileExists(clipguardPath(exe))
	if !helper && !cg {
		return
	}
	n, detail := sessionRestartFn(exe, helper, cg)
	if a.log != nil {
		a.log.Printf("user-session components: %s (%d session(s)); helper=%v clipguard=%v",
			detail, n, helper, cg)
	}
}

func clipguardCmdLine(agentExe string) (app, cmd, dir string) {
	app = clipguardPath(agentExe)
	dir = filepath.Dir(app)
	cmd = fmt.Sprintf(`"%s" run --agent "%s"`, app, agentExe)
	return app, cmd, dir
}

func helperCmdLine(agentExe string) (app, cmd, dir string) {
	app = agentExe
	dir = filepath.Dir(agentExe)
	cmd = fmt.Sprintf(`"%s" user-helper`, agentExe)
	return app, cmd, dir
}

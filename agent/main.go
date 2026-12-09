// dlp-agent: endpoint agent for the DLP solution (Windows 10/11, Windows Server 2016+; x86 and x64 builds).
//
// Monitors removable storage (USB mass storage, SD cards, external NVMe/Thunderbolt disks, optical),
// extracts text from files written to them and sends events to the DLP server, which applies the policy.
// In enforce mode (server channel mode AND local opt-in) files that violate policy are moved to quarantine.
// The agent protects itself: it runs as a protected service that only SYSTEM and the IT groups named at
// install can stop or remove; anyone else needs a one-time code approved by two people in the DLP console.
//
//	dlp-agent install   --server https://dlp.corp.example --token <ingest token> --admin-groups "ACME\Domain Admins,ACME\DLP-Admins"
//	dlp-agent status
//	dlp-agent uninstall [--code DLPA1....]
//	dlp-agent stop      [--code DLPA1....]     (maintenance stop; starts again at next boot)
//	dlp-agent upgrade                          (authorized groups / SYSTEM only, e.g. via Intune or SCCM)
//	dlp-agent console                          (foreground, for troubleshooting)
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		if isService() {
			os.Exit(runAsService())
		}
		usage()
		os.Exit(2)
	}
	if strings.HasPrefix(os.Args[1], "chrome-extension://") || strings.HasPrefix(os.Args[1], "extension://") {
		// launched by Chrome/Edge as the native-messaging host: argv[1] is the calling extension's origin
		if err := runNativeHost(os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "native host:", err)
			os.Exit(1)
		}
		return
	}
	var err error
	switch os.Args[1] {
	case "print-snapshot":
		// The service supervises this read-only spooler query through a private pipe.
		var jobs []PrintJob
		jobs, err = listPrintJobs()
		if err == nil {
			err = json.NewEncoder(os.Stdout).Encode(jobs)
		}
	case "device-identity":
		err = deviceIdentity(os.Args[2:])
	case "install":
		err = cmdInstall(os.Args[2:])
	case "upgrade":
		err = cmdUpgrade(os.Args[2:])
	case "uninstall":
		err = cmdRemove("uninstall", os.Args[2:])
	case "stop":
		err = cmdRemove("stop", os.Args[2:])
	case "status":
		err = cmdStatus()
	case "run":
		os.Exit(runAsService())
	case "console":
		err = cmdConsole()
	case "native-host":
		// `native-host --client clipguard`: started by dlp-clipguard.exe (desktop clipboard / RDP channel)
		comp := "nativehost"
		if len(os.Args) > 3 && os.Args[2] == "--client" && os.Args[3] == "clipguard" {
			comp = "clipguard"
		}
		err = runNativeHostAs(os.Stdin, os.Stdout, comp)
	case "detect":
		// diagnostic: run the local detectors over JSON lines {"text": "..."} from stdin (parity tests, triage)
		dec := json.NewDecoder(os.Stdin)
		enc := json.NewEncoder(os.Stdout)
		for {
			var in struct {
				Text string `json:"text"`
			}
			if dec.Decode(&in) != nil {
				break
			}
			out := map[string][]string{}
			for name, fn := range builtin {
				if h := fn(in.Text); len(h) > 0 {
					out[name] = h
				}
			}
			_ = enc.Encode(out)
		}
	case "user-helper":
		release, ok := sessionLock("DLPUserHelper")
		if !ok {
			fmt.Fprintln(os.Stderr, "user-helper already running in this session")
			return
		}
		defer release()
		stop := make(chan struct{})
		go func() { waitInterrupt(); close(stop) }()
		err = runUserHelper(stop)
	case "version":
		fmt.Printf("dlp-agent %s %s/%s\n", Version, runtime.GOOS, runtime.GOARCH)
	case "decrypt":
		err = cmdDecrypt(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `dlp-agent %s - DLP endpoint agent
usage:
  dlp-agent install --server URL --token TOKEN [--admin-groups "DOM\Grp,..."] [--pubkey KEY] [--ca-file PEM]
                    [--enforcement] [--max-content-mb 20] [--dev] [--insecure-skip-tls-verify]
  dlp-agent status
  dlp-agent uninstall [--code CODE]   authorized IT groups/SYSTEM need no code; others need an approved code
  dlp-agent stop      [--code CODE]   maintenance stop (until next boot)
  dlp-agent upgrade                   replace the binary with this one (authorized IT groups/SYSTEM only)
  dlp-agent console                   run in the foreground (troubleshooting)
  dlp-agent decrypt [-o OUT] [--user UPN] FILE.dlpenc   decrypt an egress AES-256-GCM container
`, Version)
}

func cmdDecrypt(args []string) error {
	fs := flag.NewFlagSet("decrypt", flag.ContinueOnError)
	out := fs.String("o", "", "output path (default: stdout)")
	user := fs.String("user", "", "user UPN used as AES-GCM AAD (default: current console user)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: dlp-agent decrypt [-o OUT] [--user UPN] FILE.dlpenc")
	}
	upn := *user
	if upn == "" {
		upn = consoleUser()
	}
	inPath := fs.Arg(0)
	if *out == "" {
		data, err := os.ReadFile(inPath)
		if err != nil {
			return err
		}
		base := filepath.Base(inPath)
		aad := upn + ":" + strings.TrimSuffix(base, ".dlpenc")
		plain, err := decryptEgressBytes(data, aad)
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(plain)
		return err
	}
	return decryptEgressFile(inPath, *out, upn)
}

func cmdInstall(args []string) error {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	server := fs.String("server", "", "DLP server base URL (https://...)")
	enrollTok := fs.String("enroll-token", "", "enrollment token from the console (or env DLPAGENT_ENROLL_TOKEN) - recommended")
	token := fs.String("token", "", "legacy shared ingest token (or env DLPAGENT_TOKEN); refused by servers that require enrollment")
	shares := fs.Bool("monitor-shares", false, "monitor copies to mapped network drives")
	syncF := fs.Bool("monitor-sync", true, "monitor cloud-sync folders (OneDrive, Dropbox, Box, iCloud)")
	printing := fs.Bool("monitor-print", true, "audit print jobs from the Windows spooler (metadata)")
	ext := fs.String("extension-id", "", "register the browser native-messaging host for this Chrome/Edge extension id")
	groups := fs.String("admin-groups", "", "comma-separated groups allowed to stop/uninstall without a code")
	pub := fs.String("pubkey", "", "uninstall-code public key (default: fetched from the server and pinned)")
	ca := fs.String("ca-file", "", "PEM file with the CA of the DLP server certificate (private PKI)")
	enf := fs.Bool("enforcement", false, "allow the agent to enforce (quarantine) when the server endpoint mode is 'enforce'")
	maxMB := fs.Int("max-content-mb", 20, "inspect content of files up to this size")
	dev := fs.Bool("dev", false, "development: allow http:// server URL")
	insecure := fs.Bool("insecure-skip-tls-verify", false, "development only")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !isElevated() {
		return errors.New("run from an elevated (Administrator) prompt, or deploy via Intune/SCCM/GPO as SYSTEM")
	}
	dir := dataDir()
	if _, _, err := loadConfig(dir); err == nil {
		return errors.New("agent is already installed (use `dlp-agent upgrade` or uninstall first)")
	}
	if *token == "" {
		*token = os.Getenv("DLPAGENT_TOKEN")
	}
	if *enrollTok == "" {
		*enrollTok = os.Getenv("DLPAGENT_ENROLL_TOKEN")
	}
	if *server == "" || (*token == "" && *enrollTok == "") {
		return errors.New("--server and --enroll-token (or legacy --token) are required")
	}
	cfg := defaultConfig()
	cfg.AgentID, cfg.ServerURL, cfg.CAFile = newAgentID(), strings.TrimRight(*server, "/"), *ca
	cfg.EnforcementLocal, cfg.MaxContentBytes, cfg.Dev, cfg.InsecureSkipTLS = *enf, int64(*maxMB)<<20, *dev, *insecure
	cfg.MonitorShares, cfg.MonitorSync, cfg.MonitorPrint, cfg.BrowserExtension = *shares, *syncF, *printing, *ext != ""
	for _, g := range strings.Split(*groups, ",") {
		if g = strings.TrimSpace(g); g != "" {
			cfg.AuthorizedGroups = append(cfg.AuthorizedGroups, g)
		}
	}
	sids, err := resolveGroups(cfg.AuthorizedGroups)
	if err != nil {
		return fmt.Errorf("resolve --admin-groups: %w", err)
	}
	cfg.AuthorizedSIDs = sids
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := prepareDataDir(cfg, dir); err != nil {
		return err
	}
	cfg.UninstallPubKey = *pub
	var serverKey string
	if *enrollTok != "" {
		// secure enrollment: the token is exchanged once for a credential bound to this agent id + host
		out, err := enroll(cfg, *enrollTok, map[string]any{"agent_id": cfg.AgentID, "host": hostName(), "os": osName(),
			"arch": runtime.GOARCH, "version": Version})
		if err != nil {
			return fmt.Errorf("enrollment with %s failed: %w", cfg.ServerURL, err)
		}
		cred, _ := out["credential"].(string)
		if !strings.HasPrefix(cred, "dlpd_") {
			return errors.New("server did not return a device credential")
		}
		if err := cfg.SetToken(cred); err != nil {
			return err
		}
		cfg.Enrolled = true
		cfg.DeviceGroup, _ = out["device_group"].(string)
		serverKey, _ = out["uninstall_public_key"].(string)
	} else {
		if err := cfg.SetToken(*token); err != nil {
			return err
		}
		if err := cfg.Validate(); err != nil {
			return err
		}
		// first contact: proves URL/TLS/token work, registers the agent, and fetches the code-signing key
		cl, err := newClient(cfg)
		if err != nil {
			return err
		}
		sc, err := cl.Heartbeat(context.Background(), map[string]any{"agent_id": cfg.AgentID, "host": hostName(), "os": osName(),
			"arch": runtime.GOARCH, "version": Version, "user": consoleUser(), "protection": map[string]bool{}})
		if err != nil {
			return fmt.Errorf("cannot reach the DLP server (%s): %w", cfg.ServerURL, err)
		}
		serverKey = sc.UninstallPublicKey
	}
	if cfg.UninstallPubKey == "" {
		cfg.UninstallPubKey = serverKey
	} else if serverKey != cfg.UninstallPubKey {
		return errors.New("--pubkey does not match the key the server presents; refusing to install")
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := saveConfig(dir, cfg); err != nil {
		return err
	}
	exe, _ := os.Executable()
	target, err := installBinary(exe)
	if err != nil {
		return err
	}
	if err := installService(target, cfg, dir); err != nil {
		return err
	}
	if *ext != "" {
		if err := registerNativeHost(target, *ext); err != nil {
			fmt.Fprintln(os.Stderr, "warning: browser native host not registered:", err)
		}
	}
	fmt.Printf("DLP agent %s installed (agent id %s), reporting to %s\n", Version, cfg.AgentID, cfg.ServerURL)
	fmt.Printf("  stop/uninstall allowed without a code for: SYSTEM %s\n", strings.Join(cfg.AuthorizedGroups, ", "))
	fmt.Println("  everyone else needs an uninstall code approved in the DLP console (Agents tab)")
	return nil
}

func cmdUpgrade(args []string) error {
	dir := dataDir()
	cfg, _, err := loadConfig(dir)
	if err != nil {
		return fmt.Errorf("agent not installed: %w", err)
	}
	if !callerAuthorized(cfg.AuthorizedSIDs) {
		return errors.New("upgrade is allowed only for SYSTEM and the authorized IT groups (deploy via Intune/SCCM)")
	}
	// prove the service can be reconfigured BEFORE stopping it (pilot finding: the upgrade stopped the service and
	// then failed, leaving the endpoint unprotected); if anything fails after the stop, start it again
	if err := canManageService(); err != nil {
		return fmt.Errorf("upgrade cannot manage the DLPAgent service, nothing was changed: %w", err)
	}
	exe, _ := os.Executable()
	_ = stopService()
	target, err := installBinary(exe)
	if err == nil {
		err = installService(target, cfg, dir)
	}
	if err != nil {
		if serr := startService(); serr != nil {
			return fmt.Errorf("%w; restarting the service also failed: %v", err, serr)
		}
		return fmt.Errorf("%w (the service was started again on the installed version)", err)
	}
	fmt.Println("DLP agent upgraded to", Version)
	return nil
}

func cmdRemove(action string, args []string) error {
	fs := flag.NewFlagSet(action, flag.ContinueOnError)
	code := fs.String("code", "", "approval code from the DLP console")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !isElevated() {
		if relaunchElevated() {
			return nil
		}
		return errors.New("run from an elevated (Administrator) prompt")
	}
	dir := dataDir()
	cfg, _, err := loadConfig(dir)
	if err != nil {
		return fmt.Errorf("agent not installed or config unreadable: %w", err)
	}
	user := currentUserName()
	if callerAuthorized(cfg.AuthorizedSIDs) {
		fmt.Printf("%s is in an authorized IT group: no code needed.\n", user)
		reportDirect(cfg, action, user)
		if err := stopService(); err != nil {
			return fmt.Errorf("stop service: %w", err)
		}
	} else {
		if *code == "" {
			fmt.Printf("This computer is protected by %s Endpoint Agent.\n", productName)
			fmt.Printf("To %s it, ask IT for an approval code for host %s (agent id %s).\nCode: ", action, hostName(), cfg.AgentID)
			line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
			*code = strings.TrimSpace(line)
		}
		if err := submitRequest(dir, action, *code, user); err != nil {
			return err
		}
		if err := waitForApprovedStop(); err != nil {
			return fmt.Errorf("confirm approved stop: %w", err)
		}
	}
	if action == "stop" {
		fmt.Println("DLP agent stopped for maintenance. It starts again at the next boot.")
		return nil
	}
	if err := uninstallService(cfg, dir); err != nil {
		return err
	}
	scheduleRemoval(dir, programDir())
	fmt.Println("DLP agent uninstalled.")
	return nil
}

func submitRequest(dir, action, code, user string) error {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	base := filepath.Join(dir, "requests", hex.EncodeToString(b))
	raw, _ := json.Marshal(request{Action: action, Code: code, User: user})
	if err := os.WriteFile(base+".req", raw, 0o600); err != nil {
		return fmt.Errorf("cannot submit request (is the agent installed?): %w", err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if rb, err := os.ReadFile(base + ".resp"); err == nil {
			var r response
			_ = json.Unmarshal(rb, &r)
			_ = os.Remove(base + ".resp")
			if !r.OK {
				return fmt.Errorf("refused by the DLP agent: %s (the attempt was reported to IT)", r.Error)
			}
			fmt.Printf("Approval %s accepted.\n", r.Request)
			return nil
		}
		time.Sleep(300 * time.Millisecond)
	}
	_ = os.Remove(base + ".req")
	return errors.New("the DLP agent service did not answer (is it running?)")
}

// reportDirect: an authorized admin acts without a code; tell the server before the agent goes away.
func reportDirect(cfg *Config, action, user string) {
	cl, err := newClient(cfg)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), shutdownReportTimeout)
	defer cancel()
	_, _ = cl.Heartbeat(ctx, map[string]any{"agent_id": cfg.AgentID, "host": hostName(), "os": osName(),
		"arch": runtime.GOARCH, "version": Version, "user": consoleUser(), "protection": map[string]bool{},
		"tamper": []TamperEvent{{Kind: "service_stop", Detail: fmt.Sprintf("%s by authorized IT group member", action),
			At: time.Now().UTC().Format(time.RFC3339), User: user}}})
}

func cmdStatus() error {
	dir := dataDir()
	cfg, _, err := loadConfig(dir)
	if err != nil {
		return fmt.Errorf("agent not installed: %w", err)
	}
	st := map[string]any{"version": Version, "agent_id": cfg.AgentID, "server": cfg.ServerURL, "host": hostName(),
		"service": serviceState(), "protection": protectionStatus(cfg, dir), "authorized_groups": cfg.AuthorizedGroups,
		"local_enforcement_allowed": cfg.EnforcementLocal}
	if b, err := os.ReadFile(filepath.Join(dir, "server.json")); err == nil {
		var sc ServerConfig
		if json.Unmarshal(b, &sc) == nil {
			st["server_endpoint_mode"], st["last_server_contact"] = sc.EndpointMode, sc.ServerTime
		}
	}
	if m, _ := filepath.Glob(filepath.Join(dir, "spool", "*.evt")); m != nil {
		st["spooled_events"] = len(m)
	}
	b, _ := json.MarshalIndent(st, "", "  ")
	fmt.Println(string(b))
	return nil
}

func cmdConsole() error {
	if exe, err := os.Executable(); err == nil && preflightUpdate(dataDir(), exe, log.Printf) {
		os.Exit(exitRestart) // previous build restored; the supervisor starts it
	}
	a, err := newAgent(dataDir())
	if err != nil {
		return err
	}
	a.runMode = "console"
	a.log.SetOutput(io.MultiWriter(a.log.Writer(), os.Stderr))
	go func() { waitInterrupt(); a.Stop() }()
	a.Run()
	if a.RestartRequested() {
		os.Exit(exitRestart)
	}
	return nil
}

// exitRestart tells a supervisor (the Windows SCM via failure actions, or a test harness) to start us again.
const exitRestart = 3

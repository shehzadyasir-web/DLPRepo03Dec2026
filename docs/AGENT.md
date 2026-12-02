# Windows endpoint agent

`agent/` is the DLP endpoint agent for **Windows 10 and 11, and Windows Server 2016 or later**, in two builds:

| Build | For |
|---|---|
| `dlp-agent-x86.exe` | 32-bit Windows |
| `dlp-agent-x64.exe` | 64-bit Windows |
| `dlp-clipguard-x86.exe`, `dlp-clipguard-x64.exe` | Optional native **C++** user-session component: desktop and RDP clipboard channel (`agent/native/`) |

Each agent build is one self-contained Go executable (standard library only): no runtime, no .NET, no installer
framework. The same executable runs as the protected service, as the per-user helper, and as the browser's
native-messaging host. `extension/` is the Chrome/Edge (Manifest V3) extension that talks to it.
`dlp-clipguard` is C++17 + Win32 only, statically linked (~0.4 MB), built with LLVM-MinGW; it has no detection
logic of its own and asks the agent for every decision (see [Desktop and RDP clipboard](#desktop-and-rdp-clipboard-native-c-component)).

> **Status: Windows has been executed on a Hyper-V pilot VM and, for some channels, on a physical PC in console mode. This is not a production agent.**
>
> - **Verified by automated tests in this environment:** event format, extraction, Go/Python detector parity, local signed policy, offline spool replay, enrollment, coaching, signed updates with automatic rollback, tamper reporting, and the browser extension in real Chrome (blocked data never reached the test site).
> - **Verified (pilot VM):** Windows 11 Pro on Hyper-V (`docs/PILOT-HYPERV.md`). The installed service, SDDL lock-down, DPAPI, SCM restart, print audit, offline spool, RDP clipboard (two VMs, monitor and enforce), and Defender / Bitdefender coexistence were executed — not simulated. Executables were **unsigned**.
> - **Verified (Windows), console mode (no service install):** Windows 10 Go tests and the clipboard channel; USB detect / remove-after-write on a physical laptop with Bitdefender (round 3b). The installed service on a physical PC has **not** been run for USB.
> - **Linux simulation layer** still stands in for file-channel tests in this repo (directories for drives/shares/sync, a JSON file for the spooler).
> - **Still blocked or not run:** Authenticode signing (WDAC DefaultWindows would block the binaries); USB pre-write (Microsoft-signed minifilter); branded Chrome/Edge force-install; macOS.
>
> Feature-by-feature status: `docs/FEATURE-MATRIX.md`. Do not call this production-ready.

## How a decision is made

```
user action ──► agent / helper / extension sees it ──► text extracted locally
            ──► decision: server (online) or the signed local policy bundle (offline, or before a browser submit)
            ──► action: allow / audit / warn / justify / block-with-override / block (or remove after write)
            ──► user notified ──► incident with outcome (completed / removed_after_write / blocked / allowed_override / not_verified)
```

- Online, file events go to the server, which applies the same policy engine as every other channel.
- Browser events and offline events are evaluated **on the PC** against the last signed policy bundle (`DLPP1`,
  Ed25519, anti-rollback serial, 7-day TTL). The local engine is a Go port of the server's endpoint rules and
  detectors, kept in step by a parity test (`tests/test_detector_parity.py`).

## Channels

| Channel | Trigger | Content inspected | Mechanism | Enforcement point | Platforms | Offline | Gaps |
|---|---|---|---|---|---|---|---|
| USB / removable storage | New or changed file on a removable volume (polled every 2 s, stable for 2 s) | Text, CSV, code, UTF-16, docx/xlsx/pptx with Purview labels, zip (3 levels, bomb limits). Small PDFs and images (≤5 MB) are sent to the server's sandboxed pdftotext/OCR. | Service (SYSTEM) | **After the write.** The file is re-hashed, then moved to quarantine; a note is left on the stick. Coaching (warn/justify) asks the user first. | Windows (code); Linux layer (tested) | Local bundle decides; events spooled and replayed | Copies made inside the 2 s window or pulled before removal survive. Pre-write blocking needs a minifilter (signing blocked) or Defender/Intune Device Control. MTP phones and Bluetooth are not seen. |
| Browser upload (file picker, drag-drop) | `change` / `drop` on any site (capture phase, all frames) | File bytes are extracted by the native host: same formats as USB. | MV3 extension + native host (`com.acme.dlp`) | **Before submit.** The event is cancelled and re-dispatched only on allow. | Chrome, Edge (Windows); Chrome for Testing (tested) | Yes (local bundle) | Extension must be force-installed by enterprise policy and allowed in incognito; other browsers are not covered; the extension fails open after 15 s if the host does not answer. |
| Paste into web pages | `paste` on any site | Pasted text | Extension + native host | Before the paste lands | As above | Yes | Paste into desktop apps is not seen (see Clipboard). |
| Web-form submission (typed text) *(new)* | `submit` of any form on non-AI sites (capture phase, all frames) | Text of the form's text inputs, textareas and contenteditable fields; **password fields are not read** | Extension + native host (event `browser_form`) | **Before submit.** The submit is cancelled and re-issued only on allow (works for normal and script-handled forms) | As above | Yes | `form.submit()` called by page script (no submit event) and data sent by `fetch`/XHR without a form are not seen; hidden inputs are not read. |
| AI prompt submission | Enter, send-button click or form submit on listed AI domains | Prompt text (the content of the input box) | Extension + native host | Before the prompt is sent | As above | Yes | AI desktop apps are not covered; the domain list must be maintained (`endpoint.browser.ai_domains`). Typed text on other sites: see Web-form submission. |
| Network shares | New file on a mapped network drive | As USB | User helper (runs in the user's session) | After the write: moved to `%LOCALAPPDATA%\DLP\Removed` (or kept after the user acknowledges) | Windows (code); Linux layer (tested) | Local bundle | Off by default (`--monitor-shares`). UNC paths without a drive letter, and RDP redirected drives (`\\tsclient`), are not watched. |
| Cloud-sync folders | New file in OneDrive / OneDrive for Business / Dropbox / Box / iCloud Drive | As USB | User helper | After the write, before or while the sync client uploads: moved aside. The upload may already have started. | Windows (code); Linux layer (tested) | Local bundle | Race with the sync client. Tenant restrictions and the cloud channel (API) are the reliable control. |
| Printing (including print-to-PDF / XPS / OneNote / fax) | New spooler job | **Metadata only:** document name, printer, pages, user | Service polls the spooler | **Audit only** (rule R-EP-026 alerts on virtual printers) | Windows (code); Linux layer (tested) | Spooled | Print content is not inspected (needs a print processor/driver). Jobs sent directly to a print server's queue are not seen locally. |
| Email / messaging clients | — | — | Covered by the email channel (gateway/journal), not by the agent | — | — | — | Desktop messaging apps (Teams, Slack, WhatsApp desktop) are not intercepted on the PC. |
| Clipboard (desktop apps) | Any app puts text on the clipboard (`WM_CLIPBOARDUPDATE`) | Copied text (≤1 Mi characters), source app | `dlp-clipguard.exe` (C++, user session) → `dlp-agent native-host --client clipguard` | **At copy time, before a paste:** text replaced on the clipboard; coaching dialog; restored only if allowed. Default policy: audit bulk copies only (R-EP-032). | Windows (executed on Windows 10) | Yes (local bundle) | Where the text is pasted is not known (the browser/AI/file channels cover the destinations). Images, files (`CF_HDROP`) and rich text are not inspected; text restored after an override is plain text. Copies marked private by the source (password managers) are skipped. A paste faster than the measured inspection time (~10-20 ms) is not stopped. |
| RDP clipboard (text copied inside an RDP session) | As above, inside a remote-desktop session with clipboard redirection (`rdpclip.exe`) | As above + RDP client name | As above; session from `WTSQuerySessionInformation` | Before the RDP client pastes (rdpclip uses delayed rendering): R-EP-031 block with IT override | Windows Server / RDS hosts and Windows PCs accepting RDP (**RDP session simulated in tests**) | Yes | Files copied through the clipboard and **redirected drives (`\\tsclient`) are not covered** - disable drive redirection by GPO/Intune. Clipboard copies *into* the session (client → host) are not inspected. |
| RDP redirected drives | — | — | **Not implemented** | — | — | — | Control with GPO/Intune: disable drive redirection on RDS hosts. |
| Screenshots / screen sharing | — | — | **Not implemented** | — | — | — | Monitoring would need a screen-capture hook; reliable blocking needs OS/EDR features (for example Windows Information Protection successors, Purview). Treat as a residual risk. |

### Monitoring vs interception

- **Interception (the action is stopped before data leaves):** browser uploads, pastes, web-form submissions and AI prompts; desktop and RDP clipboard copies (text taken off the clipboard before a paste, `blocked` - or `removed_after_write` when Windows clipboard history / cloud clipboard is on, because Windows keeps its own copy).
- **Removal after write (the data briefly reached the destination):** USB, network shares and sync folders. The incident outcome says
  `removed_after_write`, never `blocked`.
- **Monitoring only:** printing.
- **Not covered:** RDP redirected drives, screenshots and screen sharing, MTP/Bluetooth, desktop messaging apps, images/files on the clipboard.
- **Encrypted archives and files** (password zip, encrypted Office/PDF) are reported as *uninspectable*. Policies can act on that (for example block encrypted files to USB).
- **Unsaved content** (an open document never written to disk) is only seen if it is pasted or uploaded through the browser.
- **Unsupported apps** (custom uploaders, FTP clients, AI desktop apps) are covered only by the network channel.

### Actions

| Action | Endpoint behaviour | Audit |
|---|---|---|
| allow | nothing | — |
| audit (`alert`) | allowed, incident recorded | incident |
| warn | user sees the rule and chooses *continue* or *cancel* | choice recorded |
| justify | user must type a reason (≥10 characters) to continue | justification stored in the incident |
| block with override | stopped unless the user enters an IT-issued `DLPO1` code (bound to user, optionally host, expiry) | code use recorded; codes issued in the console with `agent.approve` + MFA |
| block | stopped; cannot be overridden on the PC | incident with outcome |

The table describes the browser. **On USB, shares and sync folders** the prompt is a Windows Yes/No message:
- warn and justify both ask "keep or remove". There is no free-text justification there; "keep" is recorded as `allowed_override`, and no answer within 120 s keeps the file.
- block-with-override removes the file to quarantine, and IT restores it on request.

Other channels (network, email, cloud) only support the actions their enforcement point can carry out; stronger
actions are downgraded and noted on the incident (`CHANNEL_CAPABILITIES`).

## Desktop and RDP clipboard (native C++ component)

`agent/native/clipguard.cpp` → `dlp-clipguard-x86.exe` / `-x64.exe`. Installed next to the agent when the package
contains it, started at logon in every user session (`HKLM\...\Run\DLPClipGuard`), removed by uninstall.

**Why C++ here:** it is the part that lives on raw Win32 message plumbing (a message-only window with
`AddClipboardFormatListener`, clipboard ownership, a modal dialog without resources, WTS session queries) and
runs in every user session, so it should be small and start instantly. Detection, the signed policy, override
codes and event delivery stay in the already-verified Go agent: the component starts
`dlp-agent.exe native-host --client clipguard` and speaks the browser's native-messaging protocol over a pipe. One
detection engine, one policy format, no second parser to keep in step.

| Step | What happens |
|---|---|
| Copy | `WM_CLIPBOARDUPDATE`; the component ignores its own updates (owner check) and repeats (sequence number) |
| Context | Source app = clipboard owner's process. Remote session = `WTSClientProtocolType == RDP` or `SM_REMOTESESSION`; redirection = `rdpclip.exe` running in the session; client name = `WTSClientName` |
| Event | `clipboard_copy` → destination `clipboard:<app>` (**internal**: data has not left the PC) · `rdp_clipboard` → `rdp-client:<client>` (**external**) |
| Decision | Agent child verifies the bundle signature, runs the detectors and rules, returns the verdict (endpoint `monitor` mode → audit only) |
| alert | Nothing changes; incident `completed` |
| block / quarantine | Text replaced by a notice on the clipboard; user notified; `blocked` (or `removed_after_write` if clipboard history / cloud clipboard is on) with the measured latency |
| warn / justify / block_override | Text taken off the clipboard **first**, then a dialog: *Keep/Remove*, a justification box (≥10 characters, checked by the agent), or an IT override code (`DLPO1`, checked by the agent against user, host and expiry). Text is put back only on a valid answer; a wrong answer is shown in the dialog (3 attempts); no answer in 120 s = stays removed |
| Delivery | The agent child writes the event to `public\inbox`; the SYSTEM service delivers it with the device credential (owner of the file = user, so a user cannot report as someone else) |

**Failure behaviour:** the agent child missing, crashed or silent for 10 s → the copy is **not inspected and allowed**
(fail open). The miss is written to `public\inbox` as `inspection_missed` / `host_timeout` (Health coverage gap) and
logged in `%LOCALAPPDATA%\DLP\clipguard.log`; restart is retried every 5 s. A tampered or missing bundle
→ the child reports "no policy", nothing is enforced, the reason is logged. One instance per session (named mutex).
The service shows `clipboard_last_seen` in the channel status (heartbeat every 60 s through the inbox).
After a coaching dialog (including Cancel), the clipboard listener is re-armed so the next copy is inspected.

**Files copied in an RDP session** (Explorer Ctrl+C, `CF_HDROP`): pasting them on the client transfers the files
through clipboard redirection, so each file is read (up to 10 files, 5 MB each) and inspected by the agent like a
browser upload (text, Office, zip, labels). The strictest verdict applies to the whole copy. The file list is taken
off the clipboard, then put back after a valid answer. Each matching file gets its own incident. Files that were not
inspected (folders, more than 10 files, larger than 5 MB, unreadable) are named in the outcome detail. Files copied
**locally** are left to the destination channels (USB, shares, sync, browser upload).

**Not covered by this channel:** images (logged as not inspected - there is no OCR on the PC); rich text formatting
when text is restored; where the text is pasted; copies marked private by their source
(`ExcludeClipboardContentFromMonitorProcessing`, used by password managers); RDP *redirected drives*; client → host
direction; clipboard history that Windows already captured (reported as `removed_after_write`).

**Updates:** `dlp-clipguard.exe` ships in the same signed release as the agent (`agent-release ... --clipguard-x86 FILE
--clipguard-x64 FILE`). The agent downloads and verifies every file before swapping any. It replaces the component
only if it changed, keeps `dlp-clipguard.prev.exe`, and restores it together with the agent on an automatic
rollback. A tampered component refuses the whole update. The installed service then restarts clipguard and
the user helper in existing logon sessions (`CreateProcessAsUser`) so they are not left on the renamed previous
image until the next logon. The HKLM Run key remains the fallback (token missing, session 0 only, or console
mode). This path is **Verified (sim)**; the live Windows session restart has not been run here.

**Build:** `agent\build.ps1 -Version 1.2.0` (Go + LLVM-MinGW on PATH) or `agent\native\build.ps1` for the component
only; both append to `dist\SHA256SUMS`. Self-test: `dlp-clipguard-x64.exe selftest` (JSON codec + clipboard APIs).

## Identity: enrollment and device credentials

1. An admin creates an **enrollment token** in the console (Agents → Enrollment tokens). Each token has a label, an optional device group, a number of uses and an expiry, and is shown once.
2. At install, `--enroll-token` (or `-EnrollToken` in the script) exchanges it for a **per-device credential**
   (`dlpd_<agent_id>.<secret>`). Only its hash is stored on the server. On the PC it is stored DPAPI-encrypted.
3. Every event the device sends is stamped server-side with the enrolled host, device group and agent id.
   A device cannot report as another host.
4. A lost or stolen PC is **revoked** in the Agents tab, and its credential stops working at once.
5. `DLP_AGENT_REQUIRE_ENROLLMENT=1` (the production default) refuses agents that still use a shared ingest token.

## Offline operation and resilience

| Situation | Behaviour |
|---|---|
| Server unreachable | The local signed bundle decides. The incident is flagged `offline` with the bundle's policy version, spooled (DPAPI-encrypted, ordered) and replayed on reconnect with its outcome. |
| Bundle older than its 7-day TTL | Not used. The endpoint channel's `failure_mode` applies (`fail_open` = allow and log; `fail_closed` = quarantine to unapproved devices) and the event is marked `policy_stale`. |
| Agent behind the active policy for more than 60 minutes | The console shows **stale** and a coverage gap opens (`agent-policy:<id>`). |
| Agent silent for 5 minutes | Coverage gap `agent:<id>` (PCI DSS 10.7.2). |
| Spool full (20,000 events) | Oldest events are dropped and the drop is reported as a tamper event (`queue_dropped`). |
| Tampered or older bundle | Refused (signature and anti-rollback serial); the previous bundle stays in force. |
| Browser host no answer within 15 s | The extension allows (fail open) so the browser is not broken. It also posts `missed` / `host_timeout`; the native host writes `inspection_missed` to the inbox and Health opens a coverage gap (`agent-inspect:<host>`). |

## Signed updates, staged rollout and rollback

1. Build: `VERSION=1.2.0 agent/build.sh`, then code-sign both executables.
2. Publish to the **pilot** ring: `python -m dlp.cli agent-release 1.2.0 --x86 dist/dlp-agent-x86.exe --x64 dist/dlp-agent-x64.exe --clipguard-x86 dist/dlp-clipguard-x86.exe --clipguard-x64 dist/dlp-clipguard-x64.exe` (the clipguard files are optional).
   This produces a manifest `DLPU1` signed with the agent signing key, holding the serial, version, ring, and the SHA-256 and size of every file.
3. Put pilot PCs in the pilot ring (Agents tab, "ring" selector). On the next heartbeat they:
   1. verify the signature with the key pinned at install, and refuse any serial already applied;
   2. download from the DLP server only, check the size and SHA-256, and swap the binary (`dlp-agent.exe` → `dlp-agent.prev.exe`);
   3. exit so the Service Control Manager restarts the service.
4. **Health and automatic rollback:**
   - The new build must complete a heartbeat.
   - If it fails to within 3 starts (a crash loop), the agent restores `dlp-agent.prev.exe` itself and reports `rolled_back`. The failed binary is kept as `dlp-agent.exe.bad` for analysis.
   - A release that any pilot PC rolled back **cannot be promoted**.
5. **Promote** to everyone (Agents → Releases). This needs `agent.approve`, MFA and a different person from the publisher.
6. **Fleet rollback:** "Roll back to this" re-publishes an older build under a **new signed serial**, so agents accept it as a deliberate, signed instruction rather than a downgrade attack.

Verified by `tests/test_agent_update.py`, a live run of three real builds: good, crash-looping and tampered-on-server.
Not verified: the Windows SCM restart path and file locking on a real service. A build that crashes before
`main()` cannot roll itself back; Intune/SCCM redeployment is the recovery path for that case.

## Tamper protection: who can stop or uninstall it

The agent installs as the **`DLPAgent` Windows service** (automatic start, LocalSystem; restarts after 5 s, 30 s and
60 s on failure) and locks itself down:

| Object | SYSTEM and the `--admin-groups` IT groups | Local Administrators | Users |
|---|---|---|---|
| Service `DLPAgent` | Full control | Query and **start** only. Cannot stop, pause, reconfigure or delete it, or change its permissions. | Query |
| Service registry key | Full | Read only | Read |
| `C:\Program Files\DLP Agent` | Full | Read and execute | Read and execute |
| `C:\ProgramData\DLPAgent` (config, spool, logs) | Full | Read | None |
| `...\DLPAgent\quarantine` | Full | None | None |
| `...\DLPAgent\public` (signed bundle for the helper/host) | Full | Read | Read |
| `...\DLPAgent\inbox` (events from helper/host) | Full | Create files only | Create files only |

Legitimate ways to stop or remove it:

1. **An authorized IT group member**, elevated: `dlp-agent uninstall`. It is reported to the server first.
2. **SYSTEM**, for example the uninstall command of an Intune, SCCM or MECM deployment.
3. **Anyone else, including local administrators**, needs a **one-time approval code**:
   1. In the console's Agents tab, one admin (`agent.manage`) requests the code with a reason.
   2. **A different person** (`agent.approve`, with MFA) approves it.
   3. The code (`DLPA1`, Ed25519) is shown once. It is bound to the agent id, the host and the action, is valid for 60 minutes, and can be used once.
   4. Run `dlp-agent uninstall --code DLPA1....`

   Wrong, expired, reused or other-machine codes are refused and reported as tamper events.

**Detective controls.** Every heartbeat, the agent re-checks its service, file and registry permissions, its config
and its executable. It reports drift (`protection_weakened`, `config_changed`, `binary_changed`) and re-applies protection. Also reported:
- a killed user helper;
- clock skew;
- a rejected update (`update_rejected`).

**Limits.** A user-mode service cannot fully defend itself against a determined **local administrator**: taking
ownership, running tools as SYSTEM, booting another OS. EDR products use kernel drivers and protected-process
(PPL) status, which needs Microsoft signing. What this agent guarantees:
- standard users cannot touch it;
- local admins cannot stop it through normal Windows interfaces;
- successful tampering is **detected and alerted** (silence, drift or binary change).

Close the gap with:
- no local admin rights for users (Windows LAPS);
- Defender Tamper Protection;
- WDAC/AppLocker;
- a SIEM alert on the silent-agent coverage gap.

**EDR compatibility.** The agent is user-mode only:
- no hooks or injection;
- no kernel component;
- it polls rather than holding volume handles.

Most EDRs need nothing. If yours flags it, add a publisher (code-signing) exclusion, not a path exclusion. Check the pilot with your EDR in block mode.

## Installing

**Prerequisites:**
- HTTPS reachability from the PCs.
- `DLP_AGENT_SIGNING_KEY` set on the server (`python -m dlp.cli gen-agent-key`; Terraform generates it).
- An enrollment token from the console.
- Both executables code-signed (`signtool sign /fd sha256 /tr <tsa> ...`).

**One PC (testing), elevated PowerShell:**

```powershell
.\Install-DLPAgent.ps1 -Server https://dlp.corp.example -EnrollToken dlpe_... `
    -AdminGroups "ACME\Domain Admins","ACME\DLP-Admins" -ExtensionId jpbjegpdecdohhieemblalljadododbl
& "$env:ProgramFiles\DLP Agent\dlp-agent.exe" status
```

**Fleet with Intune (Win32 app):**
1. Package the script, both executables and `SHA256SUMS`.
2. Install command: the line above, run as **System**.
3. Uninstall command: `"%ProgramFiles%\DLP Agent\dlp-agent.exe" uninstall` (SYSTEM needs no code).
4. Detection rule: the file `%ProgramFiles%\DLP Agent\dlp-agent.exe` exists.

SCCM/MECM and GPO startup scripts use the same command lines, run as SYSTEM.

**Browser extension:**
1. Force-install it with the `ExtensionInstallForcelist` policy (Chrome and Edge), pointing at your internal update URL or the store listing.
2. Close the incognito gap: either disable incognito (`IncognitoModeAvailability` = 1) or allow the extension in incognito. Otherwise incognito tabs are not inspected.

The agent registers the native-messaging host for Chrome and Edge at install (HKLM), limited to the extension id.

**Upgrades:**
- **Preferred: signed updates** (above).
- **Alternatively, redeploy the package.** The script detects an existing install and runs `dlp-agent upgrade`, which only SYSTEM and the authorized groups may do.

**Options** (`dlp-agent install ...`):

| Option | What it does |
|---|---|
| `--enroll-token` / env `DLPAGENT_ENROLL_TOKEN` | Enrollment token → per-device credential (recommended) |
| `--token` / env `DLPAGENT_TOKEN` | Shared ingest token (labs only; refused when enrollment is required) |
| `--admin-groups` | Groups allowed to act without a code (resolved to SIDs at install) |
| `--enforcement` | Local opt-in to enforcement; no effect while the server's endpoint channel is in monitor mode |
| `--monitor-shares` | Watch mapped network drives (off by default) |
| `--monitor-sync`, `--monitor-print` | Cloud-sync folders and print audit (on by default) |
| `--extension-id` | Chrome/Edge extension allowed to use the native host |
| `--ca-file` | Private CA for the server certificate |
| `--max-content-mb` | Content inspection limit (default 20 MB; extracted text is capped at 2 MB) |
| `--pubkey` | Pin the signing key out of band; install refuses a different key from the server |

## Files on the PC

```
C:\Program Files\DLP Agent\dlp-agent.exe       service, user helper and native host (one binary)
C:\Program Files\DLP Agent\dlp-agent.prev.exe  previous build, kept for automatic rollback
C:\Program Files\DLP Agent\dlp-clipguard.exe   native C++ clipboard / RDP component (optional; updated by the signed release, .prev.exe kept for rollback)
C:\ProgramData\DLPAgent\config.json            agent id, server, DPAPI-encrypted device credential, group SIDs, pinned key
C:\ProgramData\DLPAgent\policy.bundle          last signed policy bundle (DLPP1)
C:\ProgramData\DLPAgent\update.json            applied update serial, pending update, last report
C:\ProgramData\DLPAgent\agent.log              5 MB, one rotation
C:\ProgramData\DLPAgent\spool\*.evt            undelivered events (DPAPI-encrypted)
C:\ProgramData\DLPAgent\quarantine\            files removed by enforcement
C:\ProgramData\DLPAgent\public\                copy of the signed bundle + public key (read-only for users)
C:\ProgramData\DLPAgent\public\inbox\          events and heartbeats from the helper, browser host and clipguard (users may only create files)
C:\ProgramData\DLPAgent\requests\              uninstall/stop request drop folder
%LOCALAPPDATA%\DLP\Removed\                    files the user helper moved off shares/sync folders
%LOCALAPPDATA%\DLP\clipguard.log               clipboard component log (1 MB, one rotation; no clipboard content)
```

## Performance

On the build VM (docs/ACCURACY.md):
- ~0.2 ms per typical document across all detectors;
- ~60 ms for a 60 KB document;
- ~1.4 s worst case for a 1 MB document packed with 30,000 card numbers (text is capped at 2 MB per file);
- detector process peak RSS ~37 MB.

Real endpoint CPU, memory and battery under user load **need a real Windows endpoint** and are part of the pilot.

## Pilot checklist (Windows test VM, with approval before any enforcement)

1. **Install.** Install with `-EnrollToken` and `-AdminGroups` set to a test group. Check:
   - `Get-Service DLPAgent` shows it running;
   - `sc.exe sdshow DLPAgent` shows `BA` without `WP`/`SD`;
   - the Agents tab shows "device credential", a policy version and channels.
2. **Protection.** As a local admin outside the group, try `sc.exe stop DLPAgent`, `sc.exe delete DLPAgent`, and deleting `C:\Program Files\DLP Agent`. All should be denied.
3. **USB.** Copy a file with a test card number to a USB stick. An incident should appear with outcome `completed` and the log should say `SIMULATED`.
4. **Browser.** Force-install the extension, then paste a test card number into a test page and into chatgpt.com. Expect a block dialog; confirm with the browser's network panel that nothing was sent.
5. **Sync, shares and print.** Copy a test file into OneDrive, and onto a mapped share (with `--monitor-shares`). Print a document to "Microsoft Print to PDF". Expect incidents with the right channel detail.
6. **Uninstall code.** Try a wrong uninstall code: it should be refused and reported as tamper. Then request, approve and use a code: the service and files should be gone, and the agent shown as retired.
7. **Offline.** Disconnect the network, copy a test file, and reconnect. The event should arrive flagged `offline`, with the bundle version.
8. **Updates.** Put the VM in the pilot ring and publish a test build: expect `healthy`. Publish a build made with `-X main.testBrokenBuild=1`: expect an automatic rollback and `rolled_back` in the console.
9. **Enforcement pilot (explicit approval needed).** Reinstall with `--enforcement` and switch the endpoint channel to `enforce` through the policy workflow. Then repeat steps 3-5: expect `removed_after_write` for USB, a pre-submit block in the browser, and coaching prompts for warn/justify rules.
10. **Performance.** Measure CPU and memory during a 1 GB copy to USB, and check EDR alerts in block mode.
11. **Clipboard and RDP (with the package containing `dlp-clipguard-*.exe`).** After logon, check that
    `dlp-clipguard.exe` runs in the user session and the Agents tab shows `clipboard_last_seen` (this also proves the
    inbox heartbeat works under the real ACLs). Copy five test card numbers in Notepad: an R-EP-032 audit incident.
    Then RDP into an RDS test host with the agent installed and clipboard redirection on, copy one test card number
    there, and try to paste on the client: with enforcement on, the paste must yield only the DLP notice and the
    incident must say `blocked`. Repeat with Win+V clipboard history enabled: expect `removed_after_write`.

### Windows USB pre-write pilot with Defender Device Control

The optional exporter creates GPO XML for one explicitly selected removable drive. It uses vendor ID, product ID, and exact serial together. Enforcement denies all writes to that device, including clean files. Existing DLP content policy still applies to the agent's after-write workflow. The exporter does not synchronize the DLP allowlist or apply a policy to Windows.

1. Select a non-approved test drive and an MDE-managed pilot endpoint. Record the identifiers as reported by Defender. Export separate profiles from the repository root using fresh output directories.

   ```powershell
   python scripts/usb_pilot.py --vid 1234 --pid ABCD --serial TEST-1 --out pilot-audit
   python scripts/usb_pilot.py --vid 1234 --pid ABCD --serial TEST-1 --out pilot-enforce --enforce
   ```

2. Validate Groups.xml and Rules.xml with MpCmdRun.exe -DeviceControl -TestPolicyXml using -Groups and -Rules respectively. In a pilot-scoped Device Control GPO enable removable storage protection and merge the group and rule into the applicable configuration. Preserve existing settings and record the prior policy. Assign the audit version first. Confirm a test write succeeds and appears in Defender as RemovableStoragePolicyTriggered with the expected serial.
3. Replace the audit rule with the enforce version. Attempt a new synthetic file copy. Confirm access denied, zero payload bytes on the drive after reconnecting it, and a matching Defender event. Repeat with a different serial and verify an otherwise permitted copy succeeds. Defender events are available through Defender reporting.
4. Roll back by restoring the earlier GPO configuration, refreshing policy, and repeating the copy. Device Control enforcement is independent of the DLP server's emergency monitor switch.

[Microsoft Defender Device Control deployment and XML validation](https://learn.microsoft.com/en-us/defender-endpoint/device-control-configure)

### Browser form destination update

Extension 1.0.2 also checks plain text and each attached file in a mixed clipboard paste before replaying it to the page. A block or cancelled prompt for any item withholds the whole paste. Each inspection uses the existing browser-paste policy, outcome reporting, and agent availability behavior.

Extension version 1.0.1 checks ordinary HTML form submissions against the declared receiving origin, including a submit button override. A changed destination during inspection requires a new decision. JavaScript can select a different destination in its own fetch handler. Use an inline control for that traffic. Pilot the updated signed extension using the existing packaging workflow. To roll back through managed auto-update, republish the previous script with the same extension key and a higher version.

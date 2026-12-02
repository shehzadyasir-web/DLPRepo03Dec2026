# Windows pilot on Hyper-V (2026-11-27)

The pilot checklist in [AGENT.md](AGENT.md) was run on a **real Windows 11 Pro installation** (build 26300). Everything
was fully automated from the host: the VM install, the service, the ACLs, DPAPI, the Service Control Manager, the
spooler, user sessions and the clipboard. All of it was **executed**, not simulated. Data was synthetic test data
only. The endpoint channel stayed in **monitor** mode: enforcement on the pilot needs explicit approval (step 9).

## Setup (reproducible: `D:\Projects\DLP\vm`, not part of the product)

| Item | Detail |
|---|---|
| VM | Hyper-V Gen2 `DLP-PILOT-01`, 4 vCPU, 6 GB, **virtual TPM + Secure Boot**, Defender on. Unattended install (`make_answer_iso.py`, `create-vm.ps1`) from Microsoft's ISO, SHA-256 checked against the published value. Checkpoint `clean-os`. |
| Accounts | `pilotadmin` (admin, host automation through PowerShell Direct), `localadm` (admin **outside** the IT group), `erin` (standard user, signed in at the console). Passwords random, in `pilot-credentials.json`. |
| RDP client | Second VM `DLP-RDPCLI-01` (same unattended install, 4 GB), static IP 172.30.128.51. It opens a real RDP session into the pilot as erin. The host's own RDP client was not used: dismissing its certificate warning would have meant weakening a host security setting. |
| Server | DLP server **inside the VM** (`https://127.0.0.1:8443`, HTTPS with a private test CA), SQLite, `DLP_AGENT_REQUIRE_ENROLLMENT=1`. It runs inside the VM because the host's policy blocks admin shells, and opening a host firewall port would have needed one. |
| Network | Hyper-V Default Switch with a static IP. The switch's DHCP gave no lease on this host (VPN clients present), and its subnet changed after a host sign-out (172.30.64.x → 172.30.128.x). |
| Package | `Install-DLPAgent.ps1` + `dlp-agent-*.exe` + `dlp-clipguard-*.exe` + `SHA256SUMS`, unsigned (the script warns). |

## Results

| Checklist step | Result | Evidence |
|---|---|---|
| 1 Install with enrollment, IT group, private CA | **Pass** | Documented command line (`-ExecutionPolicy Bypass -File`). Enrolled over TLS with `--ca-file`. Service `Running/Automatic`. `sc sdshow`: BA = query/start only. Credential DPAPI-encrypted (no `dlpd_` in config.json). Run keys for the user helper **and the C++ clipguard**. Console shows device credential, group `pilot-vms`, protection true. |
| 2 Tamper as a local admin outside the IT group | **Pass** | `sc stop/delete/config`, deleting `dlp-agent.exe`, writing the service registry key, writing `config.json` and reading `quarantine\` were all *Access denied*; the service kept running. |
| 3 USB | **Pass (round 3b, physical laptop, console mode)** | A Hyper-V VM cannot present a USB mass-storage device, so this ran on the dev laptop with Bitdefender. See round 3b. Not yet run with the installed service. |
| 4 Browser extension | **Pass (round 2)** - unbranded Chromium | See round 2. Branded Edge/Chrome refuse unpacked extensions, so production still needs enterprise force-install. |
| 5 Sync / shares / **print** | Print **Pass after fix** (F4); shares **Pass after fixes** (round 2); sync **tested on the dev PC with real OneDrive** (round 2) | Print to PDF as erin → `print_job` incident R-EP-026 "recorded by Windows (PrintService event 307)". |
| 6 Uninstall codes | **Pass after fixes** (F9, F10) | As `localadm`: a wrong code was refused and reported (`bad_code`, real user). Code requested by sam: **sam could not approve it** (two-person rule), uma approved it. `localadm` then uninstalled with it, and the service, data dir, program dir, Run keys, Apps & features entry and native-host keys were all removed. The user-session processes were ended, and the console shows `retired`. |
| 9 Enforcement pilot (approved by the project owner, this VM only) | **Pass** | Endpoint channel switched to `enforce` through the two-person policy workflow (paul proposed and tested, priya approved). In the real RDP session: a card copied → `block` → text replaced **15 ms** after the copy; the **client VM's clipboard held only the DLP notice**; outcome `blocked`. Override path (policy v3: R-EP-031 decides): the dialog appeared in erin's RDP session, the clipboard held the notice while she decided, a code for another user was **refused by the agent with the reason shown**, the valid IT code was accepted, the text was restored and reached the client, outcome `allowed_override` ("IT override code ..."). |
| 7 Offline | **Pass** | Server stopped, copy as erin → 2 events in `spool\` (**no plaintext card in the file**: DPAPI). Server back → replayed and flagged `offline: true`. |
| 8 Signed update + automatic rollback | **Pass after fixes** (F1, F2, F5) | 1.2.0 → 1.2.1 → 1.2.4 → 1.2.6 → 1.2.7 through signed releases. Each time the SCM restarted the service and reported `healthy`. Broken 1.2.5 → three failed starts → **1.2.4 restored automatically**, `rolled_back`, failed build kept as `.bad`. Redeploy-upgrade with the install script works. |
| Clipboard (C++), real user session | **Pass** | erin's real clipboard → `dlp-clipguard.exe` in her session → the agent child → inbox under the real ACLs → the service → incident `clipboard_copy` R-EP-032, user taken from the inbox file owner (`DLP-PILOT-01\erin`). |
| **RDP clipboard, real session** | **Pass (monitor mode)** | Second VM `DLP-RDPCLI-01` opened a real RDP session as erin (`quser`: `rdp-tcp#0`, `rdpclip.exe` running). A card copied inside the session → clipguard detected the remote session through WTS with the real client name → incident `rdp_clipboard` to `rdp-client:dlp-rdpcli-01`, rules R-EP-031 + R-PCI-001. Monitor mode, so the text **did arrive on the client's clipboard** (checked there) and the outcome is truthfully `completed`. Enforcement (removal before the client pastes) is step 9 and needs approval. |
| Heartbeat fix from the Windows round | **Pass** | Users could **not** create `public\*.seen` (ACL). The inbox heartbeats arrived, so the console shows `user_helper_last_seen` / `clipboard_last_seen`. |

## Defects found by the pilot (all fixed and shipped as 1.2.4-1.2.9; regression-tested where the Test column names a test)

| # | Defect | Impact | Fix | Test |
|---|---|---|---|---|
| F1 | The 2nd signed update failed: *Access is denied* renaming `dlp-agent.exe` → `.prev.exe` | **Every PC with a signed-in user** would stop updating after its first update. The user's helper / native host keep running the previous build, now named `.prev.exe`, which cannot be deleted. | A running image in the way is renamed aside (`.old`) and cleaned up later. | `TestSwapInWhilePreviousBuildIsRunning` (Windows, real running image) |
| F2 | Redeploy-upgrade (Intune/SCCM) **stopped the service, then failed**, leaving it stopped | The service DACL lacked `DC` (change config) even for SYSTEM and the IT group, so every package-redeploy upgrade failed **and left the endpoint unprotected**. | `DC` added for SY + IT groups (not Administrators); the upgrade checks it can manage the service before stopping it and restarts it on any failure. | `TestServiceSDDLLetsSystemAndITReconfigureButNotAdmins`; pilot redeploy |
| F3 | False `protection_weakened` during **system shutdown** | Noise in tamper alerts on every reboot | `ERROR_SHUTDOWN_IN_PROGRESS` → "unknown", not "weakened" | pilot reboot |
| F4 | **Print to PDF never audited** | Short jobs leave the spooler in well under the 2 s polling interval | The agent enables `PrintService/Operational` and reads event 307 every 10 s (spooler polling kept); de-duplicated per printer + job id | pilot print |
| F5 | **~5 min unprotected during an automatic rollback** | SCM restart delays 5/30/60 s with a 24 h reset meant 60 s per exit after the first updates | 5/15/30 s, reset after 1 h | (applies on install/upgrade) |
| F6 | False "user helper not running" 1 min after boot | Tamper noise | 10-minute grace after service start or a new sign-in | `TestHelperMissingAlertWaitsForGracePeriod` |
| F7 | One clipboard copy → 2 incidents | Some apps (PowerShell `Set-Clipboard`) write the clipboard twice | Same content from the same app within 3 s = one copy | host clipboard suite |
| F8 | `service_stop` tamper named the signed-in user as the actor | Misleading attribution | Detail now says the caller is unknown | - |
| F9 | **Approved uninstall failed**: the code was accepted, then *OpenService: Access denied* | The service relaxed its protection for the approved uninstall, and the **next heartbeat's self-check re-locked it** as "tampering". The agent was left stopped and locked, while the console showed it `retired`. | An approved removal sets a flag; the self-check leaves the protection alone while it is set. | `TestApprovedUninstallIsNotUndoneBySelfCheck`; pilot step 6 |
| F10 | After uninstall, **user-session components kept running** and the program folder stayed | helper / clipguard / native host ran on from the removed installation | Uninstall ends them in every session; locked files are deleted at reboot (`MOVEFILE_DELAY_UNTIL_REBOOT`) | pilot step 6 |

## Round 2 (2026-11-27): shares, OneDrive, browser in the VM, Defender/WDAC, performance

Agent 1.2.9 reinstalled with `-MonitorShares`; the round's fixes shipped as signed updates 1.2.10 → 1.2.14 (each
applied by the service itself). Synthetic data only.

| Test | Result | Evidence |
|---|---|---|
| **Network share** (`\\DLP-RDPCLI-01\dropzone` mapped as `Z:` in erin's RDP session) | **Pass after fixes F11-F14** | Card file → R-PCI-001 block → **removed 2.3-2.7 s after the write**, stub left, outcome `removed_after_write`. SSN file → R-EP-024 warn dialog in erin's session: *No* → moved back (0.1 s); *Yes* → kept, `allowed_override`; **no answer** → dialog closes after 120 s, file kept, outcome `completed` "warning not answered". A card file written **while a warning was open** was removed within 2 s. Harmless file: no event. |
| **OneDrive, real client and account** (the owner's dev PC, user-helper process only - no service, policy with one rule on a synthetic marker so no real file could match, test folder `OneDrive\DLP-Test-Synthetic`, removed afterwards) | **Detection and removal work; upload is not prevented** | Monitor: `completed`, incident on the server. Enforce: removed, stub left, `removed_after_write`. File without the marker: untouched, no event. **Race measured** (OneDrive's own per-file sync state polled every 100 ms, 3 trials): OneDrive finished uploading **1.18-1.26 s** after the write; the agent removed the file **8.5-18.4 s** after the write with 1.2.9 (polling a 2,600-file OneDrive took 5-14 s per walk) and **2.5-3.0 s** with 1.2.11 (change notifications, F15). Either way the file had already been uploaded: the removal syncs as a delete, so a copy stays in the account's OneDrive recycle bin. |
| **Browser extension in the VM** (unbranded Chromium 159, extension from the package, the **installed** native host and service; HKLM `Software\Chromium\NativeMessagingHosts` pointed at the installer's manifest - test-only, the installer registers Chrome and Edge) | **Pass** | As erin: upload of a card file → block dialog after 2.9 s (first call), **the test site never received it**; harmless upload delivered (0.13 s); pasted card blocked, harmless paste inserted. Incidents `browser_upload` / `browser_paste` `blocked`, user `DLP-PILOT-01\erin`. The page's own clipboard write of the card in the RDP session was also caught by clipguard (`rdp_clipboard`, app `chrome.exe`). |
| **Defender, strictest settings** (19 ASR rules in **block**, Controlled Folder Access, PUA, network protection, cloud level High) | **Pass - no conflict**, with an up-to-date Defender and working cloud protection | First run on the ISO's Defender (signatures 436 days old, cloud answered HTTP 426, updates failed). Then the Defender platform update KB4052623 (4.18.26100.4) was installed through Windows Update in the VM (Defender updates only), engine 1.1.26110.3, signatures 1.463.495.0, `ValidateMapsConnection` succeeded. **Positive control:** a copied system tool run as erin was blocked (event 1121, rule C0033C00), so ASR enforcement is active. With that Defender: a new unsigned build 1.2.15 was delivered as a signed update and applied by the service; share removal (2.85 s), warn dialogs, RDP clipboard block, print and the browser upload/paste blocks all worked. Zero ASR (1121/1122), CFA (1123/1124) or malware (1116/1117) events for any DLP file; Defender used cloud protection during the run (event 2010). Note: the "block executables unless they meet prevalence, age or trusted-list criteria" rule did **not** block fresh unsigned control executables either (with or without Mark of the Web) on this Windows 11 Pro VM without Defender for Endpoint, so it is not evidence either way for that rule. |
| **WDAC / App Control, Microsoft's DefaultWindows policy in audit mode** | **Would block the agent** (as expected for unsigned files) | CodeIntegrity event 3076 for `dlp-agent.exe` and `dlp-clipguard.exe`. With code signing, a publisher rule allows them. |
| **Performance** (pilot step 10; VM, 4 vCPU - indicative only) | **Measured** | Service: 0.3-0.4 % of one core, ~76 MB working set, in every phase. clipguard: 0.08 % idle, **7 %** during 300 clipboard copies in 45 s (+1 % for its agent child), 8 MB. User helper: **13.6 %** while a 1 GB file and 200 small files landed on the share, ~52 MB. 30 prints → 30 `print_job` incidents. 1 GB copy to the share: 2.4 s. Defender's own CPU (50-64 %) was dominated by its stuck update and is not attributable. |

### Defects found in round 2 (fixed)

| # | Defect | Impact | Fix | Test |
|---|---|---|---|---|
| F11 | Incidents the agent **really enforced** were shown as `simulated` / "[SIMULATED] endpoint-agent would apply ..." | The console under-reported real prevention | An outcome reported by the agent (completed / removed_after_write / blocked / allowed_override) is recorded as applied on the endpoint | `test_agent_reported_outcomes_are_not_labelled_simulated` |
| F12 | An **unanswered** share/sync warning was recorded as "user acknowledged the warning" | False audit trail | Recorded as `completed`, "warning not answered within 120 s" | `TestBlockedFileIsRemovedWhileAWarningIsOpen` |
| F13 | The user helper's warning **never timed out** (plain MessageBox) | One ignored dialog stopped share/sync handling for that user | `MessageBoxTimeoutW`, 120 s | `TestAskUserTimesOutWhenNobodyAnswers` (Windows) |
| F14 | While a warning was open, **no other file was handled** | A blocked file written meanwhile stayed on the share/sync folder for up to 120 s | Warnings are asked in the background; blocks are applied at once | `TestBlockedFileIsRemovedWhileAWarningIsOpen`; pilot |
| F15 | Sync folders/shares were **polled by walking the tree** | 8-30 s to removal on a real OneDrive | `ReadDirectoryChangesW` for sync folders and shares (polling kept for USB, where an open handle would block eject; fallback on error) | `TestWatchChangesReportsNewFilesQuicklyAndStops` (Windows); OneDrive race |

## Round 3 (2026-11-28): Bitdefender GravityZone EDR

VM checkpointed first ("pre-EDR", agent 1.2.15, policy v3). Bitdefender Endpoint Security Tools **8.26.11.679**
installed silently from the owner's GravityZone kit (`epskit_x64.exe /bdparams /silent silent`, valid Bitdefender
signature, exit 0 after 269 s). The VM was assigned the owner's **Test** policy (no other policy or endpoint was
changed), made strict for this round:
- Advanced Threat Control **Aggressive**, with Sensitive Registry Protection and Kernel-API Monitoring;
- HyperDetect **Aggressive** (all categories, files: delete);
- Sandbox Analyzer **Aggressive**, blocking mode, automatic sample submission;
- ransomware mitigation local and remote;
- anti-tampering, advanced anti-exploit, Incidents Sensor (EDR) with response actions, Network Attack Defense (block),
  web traffic scan, firewall.

Device Control was on with every class **Allowed** (phase A). Content Control / Data Protection was off. Synthetic
data only.

| Test | Result | Evidence |
|---|---|---|
| **Install alongside the agent** | **Pass** | Bitdefender's competitor removal ("always") left the DLP agent installed. The service, both user helpers and clipguard kept running. Defender switched to **passive** mode; Security Center lists Bitdefender. |
| **Positive control** | **Pass** | EICAR written as pilotadmin was removed within 5 s (GravityZone incident #5, "Disinfected (auto)"). Quarantine afterwards held only that file. |
| **Network share** | **Pass** | Card file removed **2.97 s** after the write (2.85 s under Defender), with stub. *No* → moved back in 0.11 s. *Yes* → kept. Unanswered → closed after 120 s, file kept, `completed`. Incidents INC-69 to INC-74 on the server. |
| **RDP clipboard (clipguard) + print** | **Pass** | Card copied in erin's RDP session → removed 71 ms after the copy (`rdp_clipboard`, `blocked`). Print to PDF audited (`print_job`). |
| **Browser extension + native host** | **Pass** | Card upload → block dialog after 1.9 s, **the test site never received it**. Harmless upload delivered (0.12 s). Card paste blocked; harmless paste inserted. |
| **Bitdefender verdicts on DLP files** | **None** | No incident, quarantine entry or block named `dlp-agent.exe`, `dlp-clipguard.exe`, the helper or the native host. There were no Sandbox Analyzer submissions. |
| **Self-update to a new unsigned build (1.2.16)** | **Pass** | Publishing *inside the VM* was blocked at first. The pilot server shares the VM, and Bitdefender refused to start any process from the automation session whose command line named the new executables ("Access is denied"). The owner then added a Test-policy exclusion for the **lab folder `C:\pilot\` only** (On-demand, On-access, ATC/IDS, Ransomware Mitigation). **Nothing was excluded for `C:\Program Files\DLP Agent`.** Release 1.2.16 (serial 15, pilot ring) was published, and the service downloaded, verified and applied it by itself within **~30 s**. The server shows `applied`. The service restarted on 1.2.16 with no quarantine entry and no GravityZone incident. In production, releases are published on the DLP server, not on a protected endpoint. |
| **F16 fix in the VM (1.2.16)** | **Pass** | As erin: the first `user-helper` kept running; the second start exited with "user-helper already running in this session". Share test re-run: card removed 2.31 s after the write; No / Yes / unanswered all correct; **one incident per file** (INC-82 to INC-85, previously doubled). |
| **Lab automation (not the product)** | **Flagged by Bitdefender, correctly** | The test harness used PowerShell Direct, `-EncodedCommand` and scheduled tasks as another user. AMSI rejected the encoded launches as malicious content. GravityZone incident #6 (`CMD:Heur...`, alerts `PowershellStartScheduledTask`, `ScheduledTaskRegisterPowershell`, `FileWritesBySuspiciousProcess`, `AccessTokenModified`) applied "Denied access to file". The tests were re-run with a scheduled task running `powershell -File` (`as-erin-file.ps1`), which worked. |
| **Performance** | Not measured this round | |

### Defect found in round 3 (fixed and deployed as 1.2.16)

| # | Defect | Impact | Fix | Test |
|---|---|---|---|---|
| F16 | Nothing stopped a **second user-helper in the same session**. On the VM, the logon Run entry plus a manual start (`erin-map-share.ps1`, round 2) left two helpers watching Z:. | Every share/sync warning was asked and reported **twice** (INC-71/72 and INC-73/74). The first diagnosis blamed Bitdefender, but timestamps on the share did not change. | Per-session named mutex `Local\DLPUserHelper` (like clipguard's). A second start exits with "already running in this session". | `TestSessionLockAllowsOneHolderPerSession` (Windows); simulation twin uses an exclusive lock file |

**Recommended Bitdefender settings for a DLP rollout** (from this round, to confirm after code signing):
- **Exclusion by certificate/publisher once signed**, otherwise by hash or path for
  `C:\Program Files\DLP Agent\*.exe`. Nothing needed an exclusion in this round.
- **Device Control:** block USB storage except approved device IDs, and let the DLP agent inspect the allowed devices.
  Verified in round 3b. Add the exception **from discovered devices**: Bitdefender matches the USB device ID
  (`USB\VID_xxxx&PID_xxxx\<serial>`), not the `USBSTOR\DISK&...` ID under "Disk drives".
- **Content Control / Data Protection:** keep it off, or keep it on different data, so the two products don't both act
  on the same file.

## Round 3b (2026-11-28): USB on a physical laptop with Bitdefender

The dev laptop (Windows 10 Pro), with Bitdefender Endpoint Security Tools from the owner's kit and the **Test** policy
assigned directly. The Test firewall was turned off: with its rule list ending in "Deny All", the laptop lost internet
access, as it did under the default M1Pay policy. Real stick: SanDisk Cruzer Orbit 8 GB (FAT32, VID 0781, PID 557C).

How it ran:
- **Agent:** 1.2.16 as an ordinary process (`dlp-agent console`, data dir in a scratch folder, no service, no admin
  rights), talking to a test server on 127.0.0.1.
- **Policy:** one rule, which fires only on a synthetic marker, so the owner's files on the stick could not match. The
  agent baselines existing files (stat only) and inspects only new ones.
- **Test files:** only in `E:\DLP-Test-Synthetic`, deleted afterwards.
- **Harness:** `usb_test.py` and `usb_extra.py` (lab tooling, not shipped).

| Test | Result | Evidence |
|---|---|---|
| **A: monitor, Device Control allows all** | **Pass** | Stick identified (`0781:557c`, SanDisk Cruzer Orbit). Marked file: incident, file kept. Harmless file and a card number without the marker: no incident. |
| **A: enforce** | **Pass** | Marked file removed **3.2 s** after the write, moved to quarantine, `.DLP-BLOCKED.txt` note left, outcome `removed_after_write`. Other files untouched. |
| **B: Device Control blocks External Storage, exception for this stick** | **Pass** | An exception with the `USBSTOR\DISK&...` ID did **not** match: the stick was blocked (write denied). With the ID from "discovered devices" (`USB\VID_0781&PID_557C\<serial>`), the stick was writable 15 s after saving. The agent then gave the same results as phase A (3.2 s). |
| **C: copy from the local disk** | **Pass** | Removed after 3.3-3.6 s |
| **C: file in a nested folder (`a\b\c`)** | **Pass** | Removed after 3.9-4.9 s |
| **C: Word file (.docx) and ZIP holding a marked file** | **Pass** | Removed after 4.0-4.1 s and 4.0-4.9 s |
| **C: 8 MB harmless file** | **Pass** | Written in 0.5-0.7 s, left alone, no incident |
| **C: server offline** | **Pass** | Decided from the cached signed bundle: removed after 3.9-4.4 s; event spooled (DPAPI) for replay. Replay itself was verified in the VM (round 1). |
| **Bitdefender verdicts** | **None** | No GravityZone incident from any USB run. After the reinstall Bitdefender removed an old lab script, `as-erin.ps1` (incident #9, the `-EncodedCommand` helper already flagged in the VM). It is not a product file. |

Not covered: a second, unapproved stick (only one was available; the wrong-ID period shows the same block); the
installed service on a physical PC; pre-write blocking (still needs a minifilter, or Device Control as here).

### Defect found in round 3b (fixed)

| # | Defect | Impact | Fix | Test |
|---|---|---|---|---|
| F17 | Outcomes the agent reports **after** the decision (USB: decide, then remove) left the incident flagged `simulated` with "[SIMULATED] endpoint-agent would apply 'quarantine'". The round-2 fix only covered outcomes sent with the event. | Real USB removals looked simulated in the console. | `store.set_outcome` clears `simulated` and records "applied on the endpoint by the agent: ..." for `removed_after_write`, `blocked` and `allowed_override`. `completed` leaves the label alone. | `test_outcome_reported_after_the_decision_clears_the_simulated_label`; USB rerun on the laptop shows the new label |

| F18 | A file copied to the **same path again** was skipped. The agent remembered a path as handled by size and modification time, and Explorer keeps both on a copy. | Hands-on test in warn mode: only the first copy showed the dialog. In enforce mode, a blocked file copied a second time would stay on the stick (**bypass**). The same flaw was in the user helper (shares, sync folders). | Agent: a path the drive watcher reports again is inspected again. Agent and helper: the key includes the Windows creation time, and the helper forgets a file it moved out. | `TestFileReportedAgainByTheWatcherIsInspectedAgain` (fails without the fix, passes with it). **Live retest with 1.2.17 by the owner: Pass**: three copies of the same file to the same path each showed the dialog (see below). |
| F19 | An **unanswered** USB warning was reported as `allowed_override` (a user override), although the detail said "no answer". The user helper already reported `completed` for shares/sync. | Reports counted timeouts as deliberate user overrides. | `keptOutcome`: only an answered Yes is `allowed_override`; no answer → `completed`, "warning not answered within 120 s; file kept". | `TestUnansweredWarningIsNotAnOverride`; not retested live (trivial mapping) |

**Owner's hands-on test (warn mode, Explorer copies):** first copy → the "Data Loss Prevention" dialog appeared and
**No** removed the file (outcome `removed_after_write`, "user chose to remove the file after the warning"). The
second (Yes) and third (no answer) copies showed no dialog: that is F18. The earlier enforce-mode copy was removed
about 1 s after the write, and the owner saw the agent's notification.

**Retest with 1.2.17 (F18 fix), same file and path each time: Pass.**
- **No:** file removed, `removed_after_write`.
- **Yes:** file kept, `allowed_override`, "user acknowledged the warning and kept the file".
- **No answer:** the dialog closed by itself after about 2 min (23:18:14 → 23:20:15), file kept. It was recorded as
  `allowed_override`, which is F19.

**Bitdefender and fresh builds:** on the laptop, Bitdefender refuses to start any newly built unsigned executable
("Access is denied"), and also any process whose command line names one. This blocks `go test` (every run builds a new
test binary) and the two live clipguard dialog tests, which build a fresh agent. Builds that already existed before
Bitdefender was installed still run. The owner then added a Test-policy exclusion for the dedicated build folder
`D:\Projects\DLP\build\`. Go tests (`GOTMPDIR` there), pytest (`--basetemp` there) and build 1.2.17 run from it.
Production needs code signing instead.

The Test policy was put back afterwards: External Storage **Allowed** (the stick exceptions remain and have no effect).

### Network share and OneDrive on the laptop (2026-11-29, agent 1.2.17, Bitdefender Test policy)

The user helper (`dlp-agent user-helper`) ran as an ordinary process, with the same marker-only policy and an
in-process test server. Harness: `folder_test.py` and `folder_handson.py` (lab tooling).
- **Network share:** the owner shared `D:\DLP-TestShare`. It was mapped as `Z:` through `\\localhost` (no
  password), so it is a real SMB mapped drive, served by the same PC.
- **Cloud sync:** the owner's real personal OneDrive, under `OneDrive\DLP-Test-Synthetic`.

| Test | Network share (Z:) | OneDrive |
|---|---|---|
| Monitor: marked file → incident, kept; harmless and card-without-marker ignored | Pass | Pass |
| Enforce: marked file moved back to the PC, note left | **2.91 s** | **2.98 s** |
| Copy from disk / nested folder / .docx / .zip | 2.89–3.01 s | 2.93–3.04 s |
| 8 MB harmless file kept | Pass | Pass |
| Same file copied again to the same path (F18) | Removed again, 2.96 s | Removed again, 3.0 s |
| Incidents: correct outcome, not labelled simulated | 7 of 7 | 7 of 7 |
| **Owner, warn dialog:** No → moved back; Yes → kept, `allowed_override`; no answer → closed after 2 min, kept, `completed` | **Pass** (step 3 was delete-and-copy-again; F19 behaviour confirmed live) | First try: **failed** after Yes (defect F18b). After the fix: **Pass**, 7 copies with 7 dialogs, including each delete-and-copy-back |
| Bitdefender verdicts | None | None |

OneDrive uploads a new file in about 1.2 s (round 2), before any removal. The test files therefore reached the
owner's OneDrive and are now in its online recycle bin. Prevention for personal OneDrive accounts remains OneDrive
policy.

Wording fix found here: a file moved off a **network share** was described as "a sync client may already have
uploaded it". That note now appears only for sync folders (`helper.go`).

| # | Defect | Impact | Fix | Test |
|---|---|---|---|---|
| F18b | F18's fix did not cover a file **kept** (Yes, or no answer) that is then deleted and copied back within seconds. NTFS **creation-time tunneling** gives the new file the old creation time, so name, size, modification and creation time all matched, and the helper skipped it. Seen on OneDrive (local NTFS), not on the SMB share. | The owner's OneDrive test: no dialog on the 3rd and 4th copies. In enforce mode a re-copy is removed (the move-out clears the record), so this affected warn/justify, i.e. coaching and recording. | The watchers also report **removals** (`ReadDirectoryChangesW` actions 2 and 4; the polling watcher reports paths that disappeared). The helper and the USB collector forget a deleted path. | `TestWatchReportsRemovedFiles`, `TestWatchChangesReportsRemovals` (Windows), `TestHelperForgetsADeletedFile`; the owner's OneDrive retest passed |

## Known issues left open

- **OneDrive / cloud sync cannot be prevented by this agent**: the client uploads in about 1.2 s, faster than any
  user-mode check (the file must be complete before it can be inspected). The sync channel gives detection and
  cleanup. Prevention for personal accounts is OneDrive's own policy: `DisablePersonalSync`, `AllowTenantList`, Known
  Folder Move to the corporate tenant, and Purview DLP in the tenant.
- **Still open from the checklist:**
  - USB with the **installed service** on a physical PC (round 3b ran the agent in console mode);
  - enterprise force-install of the extension (branded browsers);
  - Defender for Endpoint (the "prevalence" ASR rule, EDR block mode) and Kaspersky. Bitdefender was run in rounds 3
    and 3b; a performance measurement under Bitdefender is still open. The lab exclusion for `C:\pilot\` in the Test
    policy should be removed;
- **Browser paste in an RDP session:** clipguard removes a card from the clipboard within ~20 ms of the copy, so the
  extension's paste check never sees it there (both controls block; the incident is `rdp_clipboard`, not
  `browser_paste`). The browser paste check was verified with clipguard stopped.
  - performance on physical hardware.
- **The executables are unsigned** (the install script warns). Production needs code signing.

- **An authorized upgrade's own service stop is logged as a `service_stop` tamper event** (the reason is now honest; it should be suppressed for the upgrade itself).
- **Users already signed in at install** and **updated user-session components**: the service now starts (or restarts) clipguard and the user helper in existing logon sessions. Next logon via the Run key is the fallback. **Not executed on the pilot VM** (code + Linux sim tests only).
- **User name format differs by channel:** print events carry `erin`, inbox events `DOMAIN\user`.
- **First clipboard inspection on the VM took 1.4 s** (about 15 ms on the host). It is not yet measured whether Defender or a cold start causes this.
- **The C++ component's ping log shows an empty policy version**: it does not parse numeric JSON fields (log only).

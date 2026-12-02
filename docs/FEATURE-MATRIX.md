# Feature matrix (status after the Windows round, 2026-11-26)

**New status used below - Verified (Windows):** executed by an automated test on a real Windows 10 PC in console
mode (no service install), with real Win32 APIs. Rows that changed in the Windows round are marked *(new)* or *(changed)*.

Status meanings - used strictly:

| Status | Meaning |
|---|---|
| **Verified** | Implemented and exercised by an automated test that passed in this environment (see `docs/TEST_RESULTS.md`). |
| **Verified (sim)** | The real agent binary was run end-to-end against the real server, but OS integration was replaced by the Linux simulation layer (directories for drives/shares/sync, a JSON file for the spooler, env vars for user prompts). The Windows code path for the same feature is compiled and vetted, **not executed**. |
| **Verified (lab)** | End-to-end against a local synthetic stand-in (mock proxy, canned origin). Not a production gateway, tenant, or live traffic. |
| **Verified (file)** | Implemented and exercised by an automated test against a synthetic file dump on disk (JSON / SCIM). Not a live connector. |
| **Partial** | Implemented with a documented limitation that changes what the user gets. |
| **Blocked** | Needs something this environment cannot provide (a certificate, a vendor approval, a real tenant or endpoint). |
| **Not implemented** | Assessed and deliberately left out (reason given). |

Nothing below is "production-ready" until the Windows pilot checklist (`docs/AGENT.md`) has passed on real endpoints.

## Endpoint agent

| Feature | Status | Evidence / limitation |
|---|---|---|
| Windows service, SDDL lock-down, DPAPI, registry, Apps & features entry *(changed)* | **Verified (pilot VM)** - Windows 11 Pro on Hyper-V, see [PILOT-HYPERV.md](PILOT-HYPERV.md) | install via the documented script, enrollment over TLS with a private CA, local admin outside the IT group denied stop/delete/config/file/registry changes, DPAPI credential; Windows 10 and Server not yet run |
| Signed update, SCM restart, automatic rollback, redeploy-upgrade on Windows *(changed)* | **Verified (pilot VM)** after fixes F1, F2, F5 | 1.2.0 → 1.2.9 by signed releases with a user signed in; broken build rolled back by itself |
| Approved uninstall / wrong-code refusal on Windows *(changed)* | **Verified (pilot VM)** after fixes F9, F10 | two-person code; complete removal incl. user-session components |
| RDP clipboard, real RDP session *(changed)* | **Verified (pilot VM, two VMs)** - monitor and **enforce** | block: client clipboard held only the notice; IT override code path incl. refusal of another user's code |
| Print audit incl. Print to PDF on Windows *(changed)* | **Verified (pilot VM)** after fix F4 | PrintService event 307 + spooler |
| Offline spool and replay on Windows *(changed)* | **Verified (pilot VM)** | spool DPAPI-encrypted, incidents flagged `offline` |
| Go agent unit tests on Windows (watcher, extraction, zip bombs, spool, quarantine TOCTOU, updates, approvals) *(new)* | **Verified (Windows)** | `go test ./...` 13/13 on Windows 10, go1.27.4 |
| User-session heartbeats under the installed ACLs *(changed - was broken)* | **Verified** for the inbox path (Go test with an unwritable `.seen`); real ACLs **untested** | `TestMarkSeenUsesInboxWhenPublicIsNotWritable`; pilot step 11 |
| Two-person uninstall/stop codes (`DLPA1`) | **Verified** | `tests/test_agent.py`, Go tests (signature, expiry, replay, wrong host) |
| Enrollment tokens → per-device credentials, revocation, identity stamping | **Verified** | `tests/test_agent_fleet.py` (API, both DBs) + live install with `--enroll-token` |
| Signed, versioned policy bundle (`DLPP1`), anti-rollback, 7-day TTL, policy-age tracking and stale alert | **Verified** | `test_signed_policy_bundle_and_staleness`, tampered-bundle test, live offline test |
| Health / heartbeat, silent-agent and stale-policy coverage gaps | **Verified** | `tests/test_agent.py` stale tests |
| Browser / clipguard fail-open as a coverage gap (`inspection_missed` / `host_timeout`) *(new)* | **Verified (sim)** | MV3 posts `missed` after 15 s; clipguard writes the inbox event after 10 s; server opens Health gap `agent-inspect:<host>`. Windows clipguard timeout path compiles; not re-run on a real clipboard here |
| Offline local enforcement, encrypted spool, ordered replay with outcome | **Verified (sim)** | live test: server switched off (503), quarantine from the local bundle, replay flagged `offline` |
| Signed self-update, pilot/broad rings, two-person promotion, automatic rollback, signed fleet rollback | **Verified (sim)** | `tests/test_agent_update.py`: three real builds (good, crash-looping, tampered on server). SCM restart on Windows not executed. A build crashing before `main()` cannot self-roll-back. |
| Tamper detection (config, binary, permissions, killed helper, clock skew, rejected update, spool drops) | **Verified** for the reporting path; permission drift on Windows **untested** | Go + live tests |
| Resistance to a determined local administrator | **Not implemented** (by design limit) | Needs a kernel driver / PPL (Microsoft signing). Mitigations documented. |
| Coexistence with Microsoft Defender Antivirus (19 ASR rules in block, Controlled Folder Access, PUA, network protection, cloud High; current platform, cloud connected) *(new)* | **Verified (pilot VM)** - no blocks or detections for any DLP file; ASR enforcement proven active by a positive control | Defender for Endpoint (EDR) and Kaspersky: not run. The ASR "prevalence" rule blocked nothing on this VM, so it is untested. See [PILOT-HYPERV.md](PILOT-HYPERV.md) round 2 |
| Coexistence with Bitdefender GravityZone EDR 8.26.11 (ATC, HyperDetect and Sandbox Analyzer on Aggressive; EDR sensor with response actions; anti-tampering; Network Attack Defense; web traffic scan) *(new)* | **Verified (pilot VM)** - share, RDP clipboard, print and browser upload/paste all pass; signed self-update to a new unsigned build (1.2.16) applied by the service in ~30 s; no Bitdefender verdict on any DLP file and no exclusion for the agent's folder; EICAR positive control removed | Only the lab folder `C:\pilot\` was excluded, to publish the release on the in-VM server. Round 3b on a physical laptop: USB with Device Control blocking storage except an approved stick, no Bitdefender verdicts. Performance was not measured. See [PILOT-HYPERV.md](PILOT-HYPERV.md) rounds 3 and 3b |
| App Control (WDAC) *(new)* | **Blocked** (code signing) | Audit mode: `dlp-agent.exe` and `dlp-clipguard.exe` would be blocked by Microsoft's DefaultWindows policy while unsigned |
| Resource use (pilot step 10) *(new)* | **Measured (pilot VM, indicative)** | service ≈0.3 % of a core / 76 MB; clipguard 7 % during 6-7 copies/s; user helper 13.6 % during a 1 GB share copy. Physical hardware not measured |

## Detection

| Feature | Status | Evidence / limitation |
|---|---|---|
| PAN (IIN + Luhn + grouping), SAD (track, CVV, PIN), IBAN, US SSN, PK CNIC, MY MyKad, credentials | **Verified** | `docs/ACCURACY.md` (P/R on a synthetic labeled corpus), Go/Python parity test |
| Passport MRZ (ICAO 9303, all check digits) | **Verified** | new; parity + corpus |
| Source code, payroll, customer-record classifiers | **Verified** on the synthetic corpus | rule-based, line-based; real-world precision unmeasured - start in monitor mode |
| Labels (Purview), keyword dictionaries, EDM (salted hashes), document fingerprints | **Verified** | fixture corpus + policy tests |
| Server runs on Windows (dev/test); extraction sandbox via a Job Object on Windows *(changed - import failed before)* | **Verified (Windows)** - server suite, and the Job Object limits with hostile stand-in children (memory bomb, CPU loop, grandchild spawn, hang); with real pdftotext/Tesseract **untested** (not installed on the PC). Note: wrapper-style extractor binaries that start a child are refused by the one-process limit. | `tests/test_extract_sandbox_windows.py` |
| PDF text (pdftotext) and OCR of images / scanned PDFs (Tesseract), sandboxed (rlimits, timeout, size and pixel caps) | **Verified** | `tests/test_extract.py` incl. malformed, encrypted, decompression-bomb inputs; email attachments and agent-sent files ≤5 MB |
| OCR on the endpoint | **Not implemented** | done server-side instead (keeps parsers off the PC) |
| ML classification | **Not implemented** (decision recorded) | char-n-gram baseline did not beat the rules on held-out data (`docs/ACCURACY.md`) |
| Supported formats / size limits / rescan triggers | **Verified** | txt/csv/code/UTF-16, docx/xlsx/pptx, zip (3 levels, 64 MB inflated, member caps), PDF/images server-side; 20 MB file / 2 MB text caps; rescan on size+mtime change |

## Channels (per-channel matrix: `docs/AGENT.md` → Channels)

| Channel | Status | Data reached destination? |
|---|---|---|
| Network share and cloud-sync folder (user helper) on a physical PC *(new)* | **Verified (Windows)** - laptop with Bitdefender, helper 1.2.17 as a process: SMB mapped drive (`\\localhost`) and the owner's real OneDrive | removal 2.9-3.0 s, txt/docx/zip/nested/copy/re-copy; the owner's warn dialog passed on the share and on OneDrive (No / Yes / no answer / delete-and-copy-back), after fix F18b. OneDrive uploads before removal (detect and clean up, not prevent). See [PILOT-HYPERV.md](PILOT-HYPERV.md) |
| USB / removable storage - detect, inspect, audit *(changed)* | **Verified (Windows)** - real USB stick on a physical laptop with Bitdefender EDR, console mode | outcome `completed`; txt, docx, zip, nested folders, copy from disk; installed service on a physical PC not yet run. See [PILOT-HYPERV.md](PILOT-HYPERV.md) round 3b |
| USB - remove after write (TOCTOU re-hash guard) *(changed)* | **Verified (Windows)** - same run | outcome `removed_after_write` in 3.2-4.9 s (data was there briefly); also offline from the cached signed bundle. Fix F17: the incident no longer shows "[SIMULATED]" |
| USB - block before write | **Blocked** in this agent | needs a signed minifilter (EV cert + Microsoft attestation). Device-level blocking by an EDR works alongside the agent: Bitdefender Device Control (block + approved device IDs) verified in round 3b |
| USB coaching: warn / justify / block-with-override *(changed)* | **Verified (sim)** for the decision and recording; Windows warn dialog **Verified (Windows)**: physical laptop, agent 1.2.17 in console mode, answered by a person (No → removed, Yes → kept as override, no answer → closed after 2 min, kept) | after fixes F18 (re-copied file skipped) and F19 (unanswered recorded as override; F19 unit-tested only). **Justify** now requires a ≥10-character justification stored on the incident (Linux sim + outcome API). Session-0 WTSSendMessage cannot collect text; Keep without text is not an override. The dialog from the installed service is not yet run |
| Browser upload, paste, AI-prompt submission (Chrome/Edge MV3 + native host) | **Verified** in real Chrome for Testing with the real native host and a recording test site; **Verified (Windows)** in Chromium 159 with the Windows agent build as native host; **Verified (pilot VM)** *(new)* with the **installed** agent and service as a standard user | outcome `blocked` - verified **no request reached the site**. Fail-open after 15 s now records `inspection_missed` (**Verified (sim)**). Enterprise force-install into branded Chrome/Edge: not run (Blocked, item 4) |
| Browser web-form submission, typed text on ordinary sites (`browser_form`) *(new)* | **Verified** in Chromium with the real native host and a recording test site (`test_typed_card_number_in_ordinary_form_*`, `test_typed_card_number_in_script_handled_form_blocked`); live check against dlptest.com/https-post (`tests/test_live_dlptest.py`, opt-in) | outcome `blocked` - no request reached the site. Not re-run on Windows or the pilot VM. Script-only sends (`form.submit()`, `fetch` without a form) are not covered |
| Browser coaching dialogs (warn, justify text, override code) | **Verified** (Playwright) | |
| Network shares (mapped drives) *(changed)* | **Verified (pilot VM)** after fixes F11-F14 - real SMB share mapped in a real user session | outcome `removed_after_write` 2.3-2.7 s after the write; warn dialog: move back / keep / unanswered (120 s). **Justify** keep now stores ≥10 characters on the incident (**Verified (sim)**; Linux `DLPAGENT_SIM_*`) |
| Cloud-sync folders *(changed)* | **Verified (dev PC, real OneDrive client and account)** for detection and removal; **prevention: not possible in user mode** | OneDrive uploaded in ~1.2 s; the agent removes in 2.5-3.0 s (change notifications, F15), so the data reached the cloud and a copy stays in its recycle bin. Prevent with OneDrive policy (`DisablePersonalSync`, `AllowTenantList`). Dropbox/Box/iCloud not run. |
| Printing incl. print-to-PDF/XPS/OneNote | **Partial** - metadata audit only; **Verified (sim)** | content not inspected |
| Email, network, cloud (server-side channels) | **Verified** parsing and policy; **enforcement simulated** | outcome `not_verified` until wired to a real gateway/proxy/tenant |
| Desktop clipboard (text): audit, block, coaching - native C++ `dlp-clipguard` *(new)* | **Verified (Windows)** - real clipboard, real component, real Windows agent build | outcome `completed` / `blocked`; images, files and rich text not inspected; paste destination unknown. Fail-open after 10 s records `inspection_missed`. After a cancelled block dialog the listener is re-armed (unit/sim tests; live `test_live_override_code_dialog` not re-run on Windows here) |
| RDP clipboard (text copied inside an RDP session) *(new)* | **Verified (Windows)** for the decision, removal and outcome with the **RDP session simulated**; real session detection **untested** | outcome `blocked`, or `removed_after_write` when clipboard history is on |
| Files copied through the clipboard in an RDP session (`CF_HDROP`, ≤10 files × 5 MB) *(new)* | **Verified (Windows)**, RDP session simulated | each file inspected like an upload; file list removed, restored after justification; uninspected files named in the outcome |
| Images on the clipboard | **Not implemented** (logged as not inspected) | no OCR on the PC; server-side OCR is not wired to this channel |
| Signed self-update of `dlp-clipguard.exe` with the agent *(changed)* | **Verified** (Go tests with a test server: swap, tamper refusal, joint rollback; API test). Session restart **Verified (sim)** | the installed service restarts clipguard and the user helper in existing sessions after the swap (and at service start / install while someone is signed in). Next logon via the Run key is the fallback. Windows WTS/`CreateProcessAsUser` path compiles; not executed here. Console mode does not auto-start them |
| Clipboard coaching dialogs (justification / IT override code; warn uses the same dialog) *(new)* | **Verified (Windows)** - dialog driven through its Win32 controls; wrong answer refused with the agent's reason, then accepted | text off the clipboard while deciding, put back only after a valid answer; outcome `allowed_override` |
| RDP redirected drives, screenshots/screen sharing, MTP/Bluetooth, desktop messaging apps | **Not implemented** | assessed in `docs/AGENT.md`; GPO/Intune/EDR controls recommended |

## Backend and console

| Feature | Status |
|---|---|
| Incident outcome (completed / removed_after_write / blocked / allowed_override / not_verified), filter and column | **Verified** (API + browser) |
| Endpoint inventory: group, auth method, policy version/age, channels, protection, tamper, update ring/status | **Verified** (browser test `test_agents_tab_fleet_enrollment_releases_and_rings`) |
| Enrollment-token UI, device revoke, override-code issuing, release promote/rollback, ring selector | **Verified** (browser) |
| Incident filtering, assignment, exceptions with audit, RBAC, MFA + step-up, hash-chained audit log | **Verified** (earlier rounds, still passing) |
| Masked evidence by default; reveal with permission + reason + MFA, audited | **Verified** |
| Full-content evidence: opt-in by policy, encrypted, own retention, `evidence.content` + reason + MFA, every view audited, SAD never captured, PANs reduced to BIN+last4 | **Verified** (API both DBs + browser) |
| PCI DSS v4.0.1 control status and evidence pack | **Verified** (earlier round) |
| Overview landing page (backlog, trend, top rules, latest; agents / PCI / security / alerts by permission) | **Verified** (API `test_overview_bulk.py` + browser) |
| Overview split: happened on the PC (`blocked` / `removed_after_write` / `completed`) vs would-have if a gateway existed (`not_verified`) | **Verified** (API + browser). `allowed_override` is listed separately (also a PC action). Counts are not mixed. |
| Policy page “test this sample” (paste text or small file, same engine as dry-run, per-channel desired vs effective / CHANNEL_CAPABILITIES) | **Verified** (API + browser). `policy.draft`, step-up, reason, `policy.test_sample` audit. Synthetic data only; does not create an incident. |
| Health coverage chips (fail-open misses, unsigned builds, policy-stale, USB post-write) | **Partial**: policy-stale, unsigned-build warning (fleet-level; Authenticode is not in the heartbeat) and USB `removed_after_write` are shown. Fail-open misses are **Verified (sim)** via `inspection_missed` / `host_timeout` inbox events (Health gap `agent-inspect:<host>`). Live Chrome/Edge 15 s timeout and Windows clipguard timeout were not re-run here. |
| Agents tab: console-mode vs installed-service | **Verified** (API + browser) when the heartbeat sends `run_mode`. Older builds show **not reported** rather than inferring from protection flags. Empty fleet (no enrolled Windows agents) is an honest empty state, not a green 0/0/0: **Verified** (browser `test_empty_fleet_copy_when_no_agents`). |
| Bulk assign / status change with per-incident checks and audit; saved filter views (per browser) | **Verified** (API + browser). Saved views: named chip, inline save/delete, this-browser-only. Analyst Take (`incident.update`); admin has no Take: **Verified** (browser `test_analyst_take_admin_cannot`). RBAC split, not a bug. |
| Policy pilot on named device groups (two-person, fresh test, audited) | **Verified** (`test_policy_pilot.py`) |
| SIEM syslog (CEF/JSON, UDP/TCP/TLS), webhooks (Teams/Slack/generic), e-mail alerts | **Verified** against local receivers; **Blocked** for a real SIEM / Teams / mail server (needs approval) |
| File directory (JSON + optional SCIM dump) mapped to existing RBAC roles | **Verified (file)** - synthetic dumps in `fixtures/identity/`; mapped onto existing DLP roles (`DLP_DIRECTORY_ROLE_MAP`). Console Users/Agents copy names the file source. Not live Entra ID, Okta, or SCIM HTTP. |
| ICAP REQMOD/RESPMOD service for web proxies (monitor default; enforce behind `DLP_ICAP_ENFORCE=1`) | **Verified (lab)** against a local mock proxy (`test_icap.py`, `python -m dlp.cli icap-lab` / `docker compose -f docker/icap-lab.yml up`); synthetic PAN/PCI on REQMOD and RESPMOD. **Blocked** for a real proxy |
| Microsoft Graph collector (OneDrive/SharePoint delta, Sent Items MIME) | **Verified** against a local Graph mock (`test_graph.py`); **Blocked** for a real tenant |
| Evidence keys from Vault / Azure Key Vault / AWS Secrets Manager (`DLP_EVIDENCE_KEYS_FROM`) | **Verified** against local mocks and AWS's SigV4 example; **Blocked** for real key managers |
| Backup / verify / restore (`scripts/backup.py`) | **Verified** on SQLite (`test_ops_scripts.py`); PostgreSQL path (`pg_dump`/`pg_restore`) not run here |
| Agent fleet load simulator (`scripts/load_test.py`) | **Verified** in-process; **Partial**: no PostgreSQL / multi-worker numbers yet |
| Extension force-install kit (Chrome/Edge policy, rollback, Intune values, updates.xml) | **Verified** file generation (`test_extension_kit.py`); **Blocked** on a managed test PC |
| ARM64 agent build and updates | **Partial**: builds, `go vet` and release tests pass; not run on ARM hardware |

## Blocked dependencies (cannot be completed here)

1. **Code-signing certificate** for `dlp-agent-*.exe` (SmartScreen, WDAC/AppLocker trust, EDR publisher exclusions).
2. **Microsoft-signed kernel minifilter** (EV certificate + attestation/WHQL) for pre-write USB blocking and stronger tamper resistance.
3. **A physical PC with the installed service for USB**, and **code-signed** binaries for WDAC / SmartScreen / EDR publisher exclusions. A Hyper-V Windows 11 pilot VM **has been run** (`docs/PILOT-HYPERV.md`); USB on that VM is not possible (no mass-storage passthrough). USB detect / remove-after-write is **Verified (Windows)** in **console mode** on a laptop. Resource use was measured on the VM only.
4. **An internal extension update URL, the .crx signing key, and a managed test PC** to apply the force-install kit
   (`extension/deploy/make_kit.py`, generated and tested).
5. **Apple Developer ID + Endpoint Security entitlement** for a macOS agent (not started).
6. **Real mail gateway / proxy / cloud tenants** to turn simulated enforcement on the server-side channels into real enforcement.

Per the project rules, no production system was contacted, no agent was installed on a real endpoint, no live
traffic was inspected and no enforcement was enabled outside the pilot VM (approved by the owner). The OneDrive test on
the dev PC (owner's request, 2026-11-27) ran the user helper as a normal process - no service install - with a policy
whose only rule matched a synthetic marker, in a test folder that was deleted afterwards. All tests used synthetic data.

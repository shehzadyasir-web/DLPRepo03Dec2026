# Browser: typed text in web forms is now inspected (2026-12-01)

Synthetic data only. Default policy stays monitor. Not production-ready.

A live test against https://dlptest.com/https-post/ showed that the extension blocked **pasted** and **uploaded**
card numbers and SSNs, but card numbers **typed** into the form were sent: the extension only checked form
submits on AI sites.

- **Extension** (`extension/content.js`): every form submit on a non-AI site is checked before the page sees it.
  Text from text inputs, textareas and contenteditable fields is sent to the agent as a new event kind,
  `browser_form`. Password fields are not read. On allow, the submit is re-issued (normal and script-handled
  forms); on block nothing is sent.
- **Agent** (`agent/nativehost.go`, `agent/agent.go`): accepts `browser_form` (inbox allow-list, fail-open
  `missed` kinds). A form on an AI domain is treated as `ai_prompt`, as a paste is.
- **Server** (`dlp/connectors/endpoint.py`): `browser_form` is an endpoint content event.
- **Policy** (`policies/default.yaml`, `policies/examples/ai-assistant-coaching.yaml`): R-AI-022 and R-AI-023 also
  cover `browser_form`; R-FIN-004 and R-CONF-006 exclude it as they exclude the other browser events.
- **Tests:** native-host verdict for `browser_form` (`tests/test_agent_fleet.py`), two Chromium end-to-end tests
  (plain HTML form and fetch-handled form; harmless text still goes through), and an opt-in live check against
  dlptest.com (`DLP_LIVE_DLPTEST=1 pytest tests/test_live_dlptest.py`, synthetic data, needs internet).

Still not covered: `form.submit()` called by script and `fetch`/XHR sends without a form. Not re-run on Windows.

---

# Console follow-ups: empty fleet, saved views, analyst Take (2026-12-01)

Synthetic data only. Default policy stays monitor. Not production-ready. The SIMULATED ENFORCEMENT
banner stays. No live tenants, no enforcement, no change to admin RBAC.

Follow-ups on the queue-first workbench:

- **Empty fleet.** Overview and Agents say none enrolled when there is no Windows agent, instead of a
  green 0/0/0 that looks like a healthy fleet. Copy is honest: test PCs and synthetic data only; do
  not install on real endpoints without owner approval; console vs installed-service appears after
  the first heartbeat.
- **Saved views.** Named chip on the Incidents workbench, inline name + Save / Delete, “this browser
  only”. Applying a view keeps it selected. Stored per user in this browser (localStorage), as before.
- **Take.** Playwright covers `ana` (analyst, same role as demo user `ana.analyst`) taking a case, and
  that `sam.admin` has no Take button because `incident.update` is analyst-only. That split is RBAC,
  not a bug. Admin still cannot assign or change status.

FEATURE-MATRIX: empty-fleet copy and analyst Take are **Verified** (browser). Not production-ready.

---

# File directory loader (JSON + optional SCIM dump) (2026-12-01)

Synthetic data only. Default policy stays monitor. Not production-ready. Not live directory sync.

Users and groups for policy can be loaded from a JSON dump (`DLP_DIRECTORY_FILE`, default
`fixtures/identity/directory.json`) and an optional SCIM 2.0 dump (`DLP_SCIM_FILE`). Group names map onto
**existing** DLP RBAC roles through `DLP_DIRECTORY_ROLE_MAP` (same role names as `dlp/rbac.py`). The loader
does not create a second identity store, mint passwords, or contact Entra ID / Okta / a SCIM endpoint.

`GET /api/directory` (permission `user.manage`) lists the file subjects. `POST /api/directory/apply` copies
mapped roles onto matching **existing** console accounts only (`user.manage`, step-up, reason, `store.audit`).
CLI: `python -m dlp.cli load-directory [--json FILE] [--scim FILE] [--apply --reason ...]`.

Console Users and Agents copy says the source is a file dump, not live directory sync. FEATURE-MATRIX:
**Verified (file)**.

---

# Local ICAP lab (2026-12-01)

Synthetic data only. Default policy stays monitor. Not production-ready. No live traffic, no real
gateway, no enforcement.

Network DLP now has a **local ICAP lab** in front of `dlp/icap.py`: a mock HTTP proxy that speaks RFC 3507
REQMOD (uploads) and RESPMOD (downloads) against a canned origin on loopback. The mock proxy only serves
`lab.example` / `files.example.net`. It does not connect off-box.

```bash
python -m dlp.cli icap-lab                  # one-shot synthetic PAN/PCI; prints JSON; exit 0 if both methods record incidents
python -m dlp.cli icap-lab --serve          # mock proxy on 127.0.0.1:13128
docker compose -f docker/icap-lab.yml up --abort-on-container-exit
python -m dlp.cli icap-server               # ICAP only, still monitor-only unless DLP_ICAP_ENFORCE=1
```

The ICAP service advertises REQMOD and RESPMOD. Monitor mode still returns 204 and records incidents.
`DLP_ICAP_ENFORCE` is unchanged (owner approval) and is not set by the lab. Tests in `tests/test_icap.py`
send the Visa test PAN `4111 1111 1111 1111` through both methods and check that non-lab hosts are refused.

FEATURE-MATRIX: ICAP is **Verified (lab)** against the mock proxy; **Blocked** for a real proxy.

---

# Word spec and architecture notes aligned with the code (2026-12-01)

Synthetic data only. Default policy stays monitor. Not production-ready. Product code, ICAP lab and
directory loader are unchanged.

The Word summary (`docs/DLP-Solution-Specifications-Features-and-Test-Results.docx`) and the
architecture picture (`docs/screenshots/architecture-workflow.png`, notes in `docs/ARCHITECTURE.md`)
now follow `docs/FEATURE-MATRIX.md`:

- Browser, clipboard and offline files decide **on the PC** (Go). Online file ingest decides on the
  server (Python). Clipguard and the extension have no detectors. The signed policy is shared.
- Graph / ICAP / alerts / key managers are **mocks or monitor-default**. There is no live CASB,
  milter or proxy. Firewall / DNS / flow are a JSON ingest API.
- USB / shares / sync remain **removed_after_write**. Pre-write USB stays **Blocked**. Physical-stick
  USB is **Verified (Windows)** in console mode; installed service on a physical PC has not been run.
- Clipguard / helper restart in an existing session after a signed swap is **Verified (sim)** only,
  not Verified (Windows).
- Status words are defined as in the matrix. IBAN precision is 0.987, not a rounded 0.99. GitHub CI
  on `main` 379f139 is recorded as passed after PR #2. `docs/REVIEW.md` is labelled as a 26 Nov 2026
  baseline, not current status.

Do not read the picture as a live CASB or a single server engine.

---

# Clipguard restart after signed update (2026-11-30)

Synthetic data only. Default policy stays monitor. Not production-ready. Images on the clipboard stay
out of scope (no local OCR). Fail-open `inspection_missed` / `host_timeout` is unchanged.

After a signed swap the **installed service** stops the previous `dlp-clipguard.exe` and user-session
`dlp-agent.exe` (helper / native host) and starts the current binaries in every active, connected or
disconnected logon session (`WTSQueryUserToken` + `CreateProcessAsUser`, user environment, `winsta0\\default`).
The HKLM Run key is still the next-logon fallback. Console mode does not do this (testers start those
processes themselves). Clipguard's Run key is registered whenever the file is next to the agent, not only
when share/sync watch is on.

Verified (sim): Go tests of the session filter, console skip, helper/clipguard command lines, and the
Linux `DLPAGENT_SIM_SESSIONS` twin. Windows WTS / SCM path is compiled (`go vet` windows/amd64 and 386)
and not executed here. USB/share/sync still report `removed_after_write`; justify still needs ≥10
characters. Pre-write USB remains Blocked.

---

# Console workbench (queue-first incidents) (2026-11-30)

Synthetic data only. Default policy stays monitor. Not production-ready. The SIMULATED ENFORCEMENT banner stays
until a channel actually enforces.

The admin console is now a **case workbench** in the Purview / Symantec / Forcepoint / Netskope shape, not a
restyle of the prototype dashboard:

- **Overview** stays honest: happened on the PC vs would-have-if-a-gateway-existed. Tiles and queue chips open
  the matching Incidents filter. Coverage chips from Health are summarised on the home page (ids stay on Health).
- **Incidents** is a queue: Open, Unassigned, My cases, High & critical, Happened on the PC, Simulated (no
  gateway). The table is denser (user + destination, outcome + simulated/mode, status + assignee). Analysts get
  **Take** (assign to me) on the row and **case actions** (assign / status / note) at the top of the drawer.
  Empty and error states are the same component everywhere. Saved views now include assignee.
- **Policy** puts **Test this sample** above versions (classifier preview). **Health** leads with coverage.
  **Agents** still show console vs installed-service, or **not reported**.
- List API: comma-separated `severity` / `status` / `outcome`, and `assignee=__unassigned__`. Overview and stats
  include `queue` counts. RBAC, MFA, step-up and audit for sensitive actions are unchanged. No live CASB or
  gateway controls were added.

---

# Endpoint fail-open telemetry and coaching parity (2026-11-30)

Synthetic data only. Default policy stays monitor. Not production-ready.

**Browser fail-open:** if the MV3 extension gets no native-host answer within 15 s it still allows the
transfer, and now posts `type: missed` / `host_timeout`. The Go native host writes an inbox event
`inspection_missed`. The server opens a Health coverage gap `agent-inspect:<host>` (repeat misses
increment the buffered count). New endpoint event type is in `agent/agent.go` `inboxEventTypes` and
`CONTENT_EVENTS` in `dlp/connectors/endpoint.py`.

**Clipguard fail-open:** the same `inspection_missed` / `host_timeout` event is written to
`public\inbox` when the agent child is missing or silent for ~10 s (was local-only `clipguard.log`).

**Clipguard after Cancel:** the dialog message loop only pumps the dialog window (it used to
`GetMessage(NULL)` nested inside `WM_CLIPBOARDUPDATE`, which dropped the next copy —
`test_live_override_code_dialog`). After coaching, `AddClipboardFormatListener` is re-armed and the
3 s same-content debounce is reset. Linux unit test: `TestClipListenerInspectsCopyAfterCancelledDialog`.
The live Windows clipboard test was not re-run in this environment.

**USB / share / sync justify:** Keep as `allowed_override` with no text is no longer enough. Verdict
`justify` reuses the browser/clipguard rule (≥10 characters stored on the incident). Short or missing
text removes the file. Linux simulation: `DLPAGENT_SIM_ANSWER` + `DLPAGENT_SIM_JUSTIFICATION`.
Session-0 `WTSSendMessage` cannot collect text; Keep then has empty text and is refused. Warn stays
Yes/No.

**Windows CI (follow-up):** `askUserJustify` honoured those sim env vars by calling `askUser`, which
on Windows is a 120 s `MessageBoxTimeoutW`. `TestHelperJustifyYesNoWithoutTextIsNotOverride` then
failed after two minutes (`"" false false`). Sim answers are now parsed the same way as the Linux
twin; no dialog is shown when `DLPAGENT_SIM_ANSWER` / `DLPAGENT_SIM_JUSTIFICATION` are set.

Health coverage chips now count those inbox events (the previous round's placeholder is gone).

---

# Console honesty: sample tester and coverage (2026-11-30)

Policy page **Test this sample**: paste synthetic text or upload a small file; the active policy engine runs the
same way as a dry-run. The result lists matched identifiers (PAN truncated, SAD never shown), rules,
`desired_action`, and per-channel `effective_action` after monitor mode and `CHANNEL_CAPABILITIES`. Sensitive:
`policy.draft`, step-up MFA, a reason, `store.audit(..., action=policy.test_sample)`. No incident is created.

Overview splits 14-day counts into **happened on the PC** (`blocked` / `removed_after_write` / `completed`, with
`allowed_override` listed separately) vs **would have happened if a gateway existed** (`not_verified`). They are
not added together.

Health shows coverage chips: fail-open misses (placeholder until the fail-open inbox event exists), unsigned-build
warning (fleet-level; Authenticode is not in the heartbeat), policy-stale, USB post-write. Agents tab shows
`console` vs `installed-service` when the heartbeat sends `run_mode`; otherwise **not reported**.

Docs: FEATURE-MATRIX blocked list item 3 no longer says there is no Windows VM; CLAUDE.md rule count and
Windows-pilot line; AGENT.md intro.

---

# Inspection and parity fixes (2026-11-30)

Found by reading the detectors, the mail/Office extractor, the ICAP reader, the Graph collector and the agent's
local policy against the server. Not a pilot run. Synthetic data only.

- **Cards and IBANs.** `Visa-4111111111111111` and `PAN-5555…` were missed: the card pattern treated a hyphen
  after a letter like a hyphen inside a longer number. IBANs written in lower case were missed even though the
  checksum check already uppercased. Both detectors (Python and Go) now agree; the parity cases cover them.
- **Office files.** Zip members were refused when the compression ratio was extreme. A `.docx` / `.xlsx` /
  `.pptx` is a zip too, and that path inflated the XML with no ratio check and no size cap. It now uses the
  same limit, including a read cap that does not trust the uncompressed-size header.
- **ICAP.** A chunk size is taken from the request. The reader allocated that many bytes before applying the
  body limit. It now reads in 64 KB windows and keeps at most the inspection limit.
- **Graph collector.** The download read one extra byte to detect a body past the cap and then kept that byte,
  so a large message was parsed as if it were complete. Over-cap mail is marked truncated and the email
  channel reports it uninspectable (existing rule R-EMAIL-010 for external mail). A truncated cloud file is
  uninspectable as well; text from the bytes actually received is still scanned.
- **Server / agent agreement.** User and group names, device allow-list users, and internal domain names are
  compared case-insensitively on the server, as the agent already did (Windows UPNs do not have a stable case).
  The agent's glob match used `path.Match`, whose `*` stops at `/`, so `s3://acme-*` was internal on the server
  and external on the agent for `s3://acme-logs/reports`. It now follows Python's `fnmatch`.

Not changed: the Windows clipboard defect in `test_live_override_code_dialog` (clipguard's listener after a
cancelled block dialog). It needs a Windows run with the real clipboard.

---

# CI green (2026-11-30)

GitHub Actions on `main` was red. No detector or enforcement changes; synthetic tests only.

- **Server job:** `requirements-lock.txt` (and `requirements-prod.txt` / `requirements.txt`) now include
  Pillow (runtime image-guard for `dlp/extract.py`) and reportlab (test PDFs). The hostile truncated PNG
  case still requires that nothing is extracted; the expected reason is `corrupt` when Pillow is present,
  or `OCR found no text` if Tesseract runs without Pillow.
- **Extension browser fixture:** `_sim_agent` already creates `tmp/profile`; the fixture now uses
  `mkdir(exist_ok=True)` so Linux setup no longer raises `FileExistsError`. CI installs Playwright
  Chromium (branded `google-chrome` on the runner ignores `--load-extension`).
- **Supply-chain job:** `agent/go.mod` `go` line 1.22 → 1.27 so `setup-go` and `govulncheck` use a current
  stable toolchain (stdlib vulns reported against go1.22.12 are fixed in go1.26.9 / go1.27.2+). Go 1.27
  still ships windows/386; agent source is unchanged.

---

# Improvement plan round (2026-11-29 to 2026-11-30)

Work from the "DLP Solution Improvement Plan". Code signing is left for last, as agreed.

**Detection and agent**
- Detectors (Python and Go, parity test extended): a 16-digit number labelled as an order, invoice, tracking or
  account reference is not reported as a card unless card words are near it; IBANs are checked against each
  country's fixed length.
- Agent: an unanswered warning is reported as `completed` ("file kept"), not as a user override (F19). A file
  removed by the agent and copied back is inspected again. A missing `public\inbox` is recreated and reported as
  tamper event `inbox_missing`; the user helper keeps up to 500 unsent events and retries them.
- Server: an outcome reported after the decision clears the "simulated" label (F17). Repeated tamper events are
  grouped in the audit log (one entry per agent, kind and detail per hour, with a repeat count).

**Policy pilots:** a draft policy can be applied to named device groups before activation (two-person rule, a
fresh test run, no group in two pilots; audited `policy.pilot_start` / `policy.pilot_end`). Agents in those groups
get the pilot bundle; their events are evaluated with it and the incident says so.

**Alerts and SIEM (`dlp/notify.py`):** syslog (RFC 5424; CEF or JSON; UDP, TCP or TLS), webhooks (generic, Teams,
Slack) and e-mail alerts, sent from a background queue with redacted fields only. Configured by `DLP_SIEM_*`,
`DLP_WEBHOOK_*`, `DLP_SMTP_*`; a test button sends a marked test incident. Tested against local receivers only.

**Console**
- **Overview** is the new landing page: open and new incidents, open-by-severity bar, 14-day trend, top rules,
  latest incidents, and (by permission) agents, PCI DSS score, security events in 24 h and alert delivery.
- **Bulk actions** on the Incidents page: select rows (or all), then assign, assign to me, or change status (closing
  needs a resolution note). Each incident is checked and audited on its own, plus one `incident.bulk` entry.
  Admins see no checkboxes (they have no `incident.update`, by design).
- **Saved views:** named filter sets, kept per user in this browser.
- Bug found by the new tests and fixed: the bulk endpoint passed `action=` twice to the audit call.

**Connectors** (implemented; tested against local mocks, **not** against real services)
- `dlp/icap.py` + `python -m dlp.cli icap-server`: ICAP REQMOD service for web proxies (RFC 3507; preview, chunked
  bodies, keep-alive, 204 or echo). **Monitor only** unless `DLP_ICAP_ENFORCE=1` and the rule is in enforce mode.
  Not yet tried with a real proxy.
- `dlp/graph.py` + `python -m dlp.cli graph-collect`: Microsoft Graph delta collector for OneDrive/SharePoint
  drives (uploads with content, Office text extracted; anyone-links as shares) and Sent Items (MIME to the email
  channel, Bcc included). Read-only permissions; first pass only baselines; retries 429/503. Not yet tried on a
  real tenant.
- `dlp/keysource.py`, `DLP_EVIDENCE_KEYS_FROM`: evidence keys from HashiCorp Vault (KV v2), Azure Key Vault
  (client secret or managed identity) or AWS Secrets Manager (SigV4; checked against AWS's published example).

**Operations**
- `scripts/backup.py`: backup / verify / restore of the database (SQLite online backup or `pg_dump`) and the data
  folder, with a checksum manifest and an audit-chain check. Keys are left out unless `--include-keys`.
- `scripts/load_test.py`: agent fleet simulator (heartbeat, policy fetch, event batches). In-process, 50 agents x 3
  cycles x 5 events: 450 requests, 0 errors, about 90 ms of server time per request (on SQLite with one writer;
  the reported percentiles include queueing). A PostgreSQL run against a real server is still to do.
- Extension force-install kit (`extension/deploy/make_kit.py`): Chrome and Edge policy `.reg` files, rollback file,
  Intune values and `updates.xml`. Not yet applied to a managed test PC.
- `docs/EDR-DEPLOYMENT.md`: rolling out alongside EDR / antivirus (tested: Defender, Bitdefender).
- ARM64: `agent\build.ps1` builds `dlp-agent-arm64.exe` (it uses the x64 clipguard under emulation), releases accept
  an `arm64` binary, and the agent updates itself by that key. Compiles and passes `go vet`; not run on ARM hardware.
- CI workflow (server with PostgreSQL, agent on Linux and Windows, supply-chain checks, SBOM) and
  `requirements-lock.txt`.

**Test run (2026-11-30, dev laptop with Bitdefender):** full suite. Every test passed or was skipped (PostgreSQL
and Linux-only variants), with one exception. **Open defect:** `test_live_override_code_dialog`, already noted as
intermittent on 2026-11-28, now fails every time. After the user cancels a block dialog, clipguard does not
log the next clipboard copy, so the second dialog never appears. The other 12 clipboard tests pass, including
the justification dialog and RDP block. To investigate (clipguard's clipboard listener after a dialog), not
caused by this round's changes.

---
# Console redesign (2026-11-29)

Look and usability only. Same API, permissions, element IDs and security headers (CSP `'self'`: no external fonts,
scripts or libraries).
- **Layout:** a left sidebar with grouped navigation and icons (Monitor / Protect / Compliance / Administration). A
  page header shows each page's title and a one-line explanation, plus a user avatar, the MFA status and a
  **light/dark theme** toggle (follows the OS by default; the choice is kept per browser).
- **Incidents:** KPI cards with a stacked open-by-severity bar per channel. Rows have a severity-colored edge,
  channel color chips, compact time, and status badges; the table fits a 1440 px screen. The details drawer now has
  a backdrop and closes with Esc or a click outside.
- **Audit log:** readable instead of raw JSON:
  - action badges colored by category (sign-in, user, policy, incident, agent, access denied);
  - details as key/value chips, and the origin IP next to the actor;
  - search, a category filter and an "access denied only" switch;
  - summary cards;
  - a green or red banner for the hash-chain check.
- **PCI DSS:** a compliance score (passing share of assessed controls) with a PASS/ACTION/FAIL/INFO bar, colored
  status cards, filter chips by status, and rows with a status-colored edge.
- **Other pages:** colored KPI cards (agents), empty-state messages, nowrap buttons in tables, and a responsive
  layout for narrow windows. The print layout still hides navigation (report PDF).
- **Tests:** all 21 console browser tests pass unchanged (MFA, SSO, reports and print, PCI, agents, incident drawer).
  Full suite on the laptop (Bitdefender) had 3 groups of failures, none from the redesign:
  - `test_moderate_scale_correct_and_fast` failed only while the laptop was busy; it passes on its own.
  - The 6 extension tests errored when `DLP_E2E_CHROME` pointed at branded Chrome, which refuses unpacked
    extensions. With `DLP_E2E_EXT_CHROME` set to Chromium, all 6 pass (2 failed once, then passed on rerun).

---

# Pilot round 3b, continued (2026-11-29): network share and OneDrive on the laptop

- Same cases as the USB round, with the user helper 1.2.17, on an SMB mapped drive (`Z:` → `\\localhost\DLP-TestShare`)
  and the owner's OneDrive. All passed: removal in 2.9-3.0 s, re-copy removed again (F18), harmless files kept,
  no Bitdefender verdicts.
- The owner's hands-on warn test passed on the share (No / Yes / no answer).
- **Agent defect F18b, fixed in 1.2.17 (verified):** on OneDrive, a file kept after a warning, then deleted and copied
  back within seconds, was skipped. NTFS creation-time tunneling gave the copy the old creation time. The watchers
  now report removals, and the helper and the USB collector forget a deleted file. New tests
  `TestWatchReportsRemovedFiles`, `TestWatchChangesReportsRemovals`, `TestHelperForgetsADeletedFile`. The owner's
  retest passed: 7 copies, 7 dialogs.
- Wording fix: the "a sync client may already have uploaded it" note is no longer added for network shares.
- Details: [PILOT-HYPERV.md](PILOT-HYPERV.md).

---

# Pilot round 3b (2026-11-28): USB on a physical laptop with Bitdefender

A real USB stick on the dev laptop, with Bitdefender (Test policy) and agent 1.2.16 in console mode. The policy fired
only on a synthetic marker. Details: [PILOT-HYPERV.md](PILOT-HYPERV.md) round 3b.
- **USB passes:** marked files were removed 3.2-4.9 s after the write (txt, docx, zip, nested folder, copy from
  disk, server offline). Harmless and large files were left alone, and so were the owner's files.
- **Bitdefender Device Control works alongside the agent:** it blocks External Storage, an exception lets the
  approved stick through, and the agent inspects that stick. The exception must use Bitdefender's USB device ID
  (pick it from discovered devices), not the `USBSTOR` disk ID. No Bitdefender verdicts.
- **Server defect F17 fixed:** outcomes reported after the decision (USB) left the incident labelled "[SIMULATED]".
  `store.set_outcome` now records them as applied by the agent. New test:
  `test_outcome_reported_after_the_decision_clears_the_simulated_label`.
- USB rows in the feature matrix move from **Verified (sim)** to **Verified (Windows)**.
- **Agent defect F18, fixed in 1.2.17 (verified):** a file copied to the same path again was skipped (Explorer
  keeps size and modification time), so in enforce mode a second copy of a blocked file would stay on the stick.
  Found by the owner's hands-on warn-mode test. The agent now inspects any path the drive watcher reports again, and the
  remembered key includes the Windows creation time (agent and user helper). New test
  `TestFileReportedAgainByTheWatcherIsInspectedAgain`. The owner's live retest passed: No / Yes / no answer, each
  with a dialog.
- **Agent defect F19, fixed in 1.2.17:** an unanswered USB warning was reported as `allowed_override`; it is now
  `completed`, as for shares. New test `TestUnansweredWarningIsNotAnOverride`.
- **Build package:** `D:\Projects\DLP\build\1.2.17` (agent x64/x86 + clipguard + SHA256SUMS), unsigned and not
  published as a release.
- **Lab note:** Bitdefender on the laptop blocks freshly built executables. Builds and tests now run in the
  owner-excluded folder `D:\Projects\DLP\build\`.
- **Test fix:** the live clipguard dialog tests clicked the dialog before its buttons existed (it is created hidden,
  then shown). They now wait until it is visible. Bitdefender's slower process start made this race show up.
- **Test runs (laptop, Bitdefender, `GOTMPDIR` / `--basetemp` in the build folder):**
  - `go test ./...`: pass. `go vet`: clean for windows/amd64, windows/386 and linux.
  - pytest: 275 passed, 195 skipped (PostgreSQL not reachable, and others), 1 intermittent failure. The failure is
    `test_live_override_code_dialog`, which passed 4 of 4 runs on its own; it uses the real clipboard. A `test_pci`
    error came only from running with `-p no:logging` (that test needs `caplog`); it passes in the normal run.

---

# Pilot round 3 (2026-11-28): Bitdefender GravityZone EDR

Bitdefender 8.26.11 with the owner's Test policy (strict) in the pilot VM. Results:
- **Channels pass:** share, RDP clipboard, print, and browser upload/paste.
- **No Bitdefender verdict** on any DLP file.
- **Self-update passes:** to a new unsigned build (1.2.16), applied by the service in ~30 s. Only the lab folder
  `C:\pilot\` was excluded, and only so the in-VM server could publish; nothing was excluded for the agent.
- **One agent defect, F16, fixed and deployed in 1.2.16** (verified in the VM): a second user-helper in the same session
  doubled every share/sync warning and incident. The helper now holds a per-session named mutex (`Local\DLPUserHelper`). New test:
  `TestSessionLockAllowsOneHolderPerSession`.
- Details: [PILOT-HYPERV.md](PILOT-HYPERV.md) round 3.

---

# Pilot round 2 (2026-11-27, later): shares, real OneDrive, browser in the VM, Defender/WDAC, performance

Shipped as agent 1.2.10-1.2.14 (signed updates applied by the pilot service itself) plus a server fix. Five defects
(F11-F15) were found and fixed, each with a test. Details: [PILOT-HYPERV.md](PILOT-HYPERV.md) round 2.

- **Server:** outcomes the agent really enforced are no longer labelled "[SIMULATED]" (`dlp/connectors/endpoint.py`).
- **User helper (shares, sync folders):**
  - change notifications (`ReadDirectoryChangesW`) instead of tree walks: removal 2.5-3 s instead of 8-30 s on a
    real OneDrive;
  - warnings time out after 120 s (`MessageBoxTimeoutW`), run in the background so blocks still apply at once, and
    an unanswered warning is recorded as unanswered;
  - sync-folder outcome text says the cloud copy most likely exists (measured: OneDrive uploads in ~1.2 s).
- **Measured, not fixable in user mode:** OneDrive uploads before any removal. Prevention needs OneDrive policy.
- **New tests:** `TestWatchChangesReportsNewFilesQuicklyAndStops`, `TestAskUserTimesOutWhenNobodyAnswers` (Windows),
  `TestBlockedFileIsRemovedWhileAWarningIsOpen`, `test_agent_reported_outcomes_are_not_labelled_simulated`.

---

# Hyper-V pilot (2026-11-27): the Windows checklist on a real Windows 11 VM

Steps 1, 2, 5 (print), 6, 7, 8 and 9 (enforcement, approved by the project owner) were run on a Hyper-V VM with
a second VM as a real RDP client. Steps 3 (USB) and 4 (browser in the VM) need hardware or enterprise policy. Ten
defects were found and fixed; seven are pinned by new unit tests. Shipped as agent 1.2.4-1.2.9. Details and evidence:
[PILOT-HYPERV.md](PILOT-HYPERV.md).

Most important fixes:
- Signed updates stopped working on every PC with a signed-in user.
- Intune/SCCM redeploy-upgrades stopped the service and left it stopped (missing `DC` right).
- Approved uninstalls were undone by the agent's own self-check.
- Print-to-PDF was never audited.
- Automatic rollback left the PC unprotected for about 5 minutes.

---

# Windows round (2026-11-26, later): native C++ clipboard/RDP channel, first execution on Windows

This round ran on a **Windows 10 Pro** PC (console mode only, no service installed, no enforcement on the
host, synthetic data), which the earlier Linux build environment could not do.

## P0: defects found by running on Windows / by review
- **The server could not start on Windows:** `dlp/extract.py` imported the POSIX-only `resource` module. Windows now
  confines pdftotext/Tesseract children with a **Job Object** (per-process memory and CPU-time limits, one process,
  kill on close); POSIX keeps the rlimits. The PDF temp file no longer uses `NamedTemporaryFile`, which a child
  cannot open on Windows.
- **User-session heartbeats silently failed under the installed ACLs:** the user helper and browser host wrote
  `public\*.seen`, but `public\` is read-only for users. On a real PC the console would never have seen them and the
  service would have raised a false "user helper not running" tamper event every 10 minutes. Heartbeats now fall back
  to the user-writable inbox (`component_seen`, time taken from the file, unknown components reported as tamper).
- **Misleading coverage claim:** the console coverage matrix (`OS_COVERAGE`) still showed Windows USB **Block: yes**,
  and MTP/Bluetooth as observed. It now says *removed after write* for USB/SD/Thunderbolt and *no* for MTP and
  Bluetooth, which is what this agent does.

## P1: desktop and RDP clipboard channel (new, C++)
- `agent/native/clipguard.cpp` → `dlp-clipguard-x86.exe` / `-x64.exe` (C++17, Win32 only, static, ~0.4 MB):
  - a clipboard listener with source-app and RDP-session context;
  - inspection through `dlp-agent native-host --client clipguard`, so the same signed bundle, detectors and
    override codes as the browser channel are used, and it works offline;
  - enforcement **before the paste** (the text is replaced on the clipboard), with native warn / justification /
    override-code dialogs, and the text put back only on a valid answer;
  - the outcome says `removed_after_write` when Windows clipboard history may hold a copy.
- **New event types** `clipboard_copy` and `rdp_clipboard`, from the agent through the server:
  - `clipboard:<app>` destinations count as internal and `rdp-client:<name>` as external (Go and Python engines);
  - the browser host cannot send these kinds (only the clipguard client can);
  - incidents record the measured inspection time.
- **Rules:**
  - R-EP-031 (block with override, sensitive data copied out of an RDP session);
  - R-EP-032 (audit, bulk card/ID copies);
  - R-PCI-019 no longer fires on transient local clipboard copies.
- **Install:**
  - `dlp-agent install` copies `dlp-clipguard-<arch>.exe` from the package and registers it at logon;
  - uninstall removes it;
  - `Install-DLPAgent.ps1` checks its SHA-256 and signature;
  - `agent/build.ps1` builds the whole package on Windows.

## Tests added / executed
- `agent/clipboard_test.go` (clipboard kinds and destinations, inbox heartbeat, tamper on unknown component).
- `go test ./...` **executed on Windows**: 13/13 passed; `go vet` clean for windows/386, windows/amd64, linux.
- `tests/test_clipboard_channel.py`:
  - the server/policy tests;
  - six live tests driving the real Windows clipboard, the real C++ component, the real Windows agent build and its
    Win32 dialog controls, with the resulting incidents ingested by the server. The user's clipboard text is
    restored afterwards.

- `tests/test_extract_sandbox_windows.py`: the Job Object stops a memory bomb, a CPU loop, a grandchild spawn and a hang.
- **Full run on Windows 10:** 273 passed, 0 failed, 191 skipped:
  - PostgreSQL variants (no server);
  - Chrome end-to-end tests (Chrome not on PATH);
  - OCR (no Tesseract or poppler);
  - the Linux-simulation live agent runs. On Windows `install` is the real service installer, so those runs need the pilot VM.
- **Console browser tests on Windows** (MFA sign-in, reports, SSO, run with `DLP_E2E_CHROME` = installed Google Chrome 158): 21 passed.
- **Extension end-to-end on Windows:** 6/6 passed in Playwright's Chromium 159, with the MV3 extension and the real
  Windows build of the agent as native host. The test website's own request log proves that blocked prompts,
  uploads and pastes **never reached it**.
  - The incidents reached the server through real enrollment and a real device credential, with outcomes and the
    justification.
  - The Windows fixture does not run `install`; a test thread plays the service's delivery step.
  - The native host is registered in `HKCU\Software\Chromium\NativeMessagingHosts` only for the test (removed after,
    never overwritten).
  - **Branded Chrome 158 and Edge 158 refuse `--load-extension`,** even with
    `--disable-features=DisableLoadExtensionCommandLineSwitch`. Use `DLP_E2E_EXT_CHROME`.
  - **Playwright's Chromium does not start from a path containing spaces** (side-by-side error), so it is copied to
    `D:\Projects\DLP\tools\chromium-1255`.
  - **Latent test bug fixed on all platforms:** Playwright now passes `--disable-extensions` by default.
- **Full run on Windows 10 with both browsers:** 300 passed, 0 failed, 164 skipped:
  - PostgreSQL variants;
  - OCR;
  - the Linux-simulation agent runs, which call the real service installer on Windows.
- **Bugs found by these runs (all in test code):** Windows upper-cases environment keys, so `ProgramData` must be written as `PROGRAMDATA`. The `WM_SETTEXT` buffer must stay alive until Windows has copied it. `GetWindowText` cannot read another process's edit box.

## Follow-up in the same round
- **Files on the clipboard in RDP sessions:**
  - each copied file (up to 10 files, 5 MB each) is inspected by the agent like a browser upload;
  - the strictest verdict decides for the whole copy;
  - the file list is removed and restored with `CF_HDROP` after a valid answer;
  - files that were not inspected are named in the outcome.
  - **Images** are logged as not inspected (no OCR on the PC).
  - Test: `test_live_rdp_file_copy_inspected_blocked_and_restored`.
- **`dlp-clipguard.exe` in the signed self-update:**
  - optional `clipguard-x86` / `clipguard-x64` entries in the `DLPU1` manifest (`agent-release --clipguard-*`);
  - every file is verified before any swap;
  - a tampered component refuses the whole update;
  - the joint rollback restores the previous component.
  - Tests: `agent/update_clipguard_test.go` (3), `test_release_carries_native_clipguard_component`.
- **Full run on Windows:** 302 passed, 0 failed, 166 skipped. Go: 16/16.

## Limits of this round
- **The RDP session was simulated** (`DLPCLIP_SIM_RDP_CLIENT`). Detecting a real RDP session (`WTSQuerySessionInformation`, `rdpclip.exe`) is compiled but not executed: this PC is not an RDS host. That is pilot checklist step 11.
- **Not inspected on the clipboard:** images, rich text, and files copied locally (the destination channels cover those). Where the text is pasted is not known.
- **RDP redirected drives** are still not covered.
- **A replaced `dlp-clipguard.exe` took effect at the user's next logon** (superseded 2026-11-30: the service now restarts user-session processes; see the top of this file).
- **Still blocked, as before:** the service install, ACLs, DPAPI and the SCM path were not executed (no install on this PC without approval), and code signing.

---

# Enhancement round (2026-11-26): summary of changes and remaining limits

Built in priority order: P0 (correctness and honesty of the existing path) → P1 (identity, policy delivery,
browser/AI channel) → P2 (channels, detection accuracy, OCR, measurement) → P3 (fleet console, evidence,
signed updates). Status per feature: [FEATURE-MATRIX.md](FEATURE-MATRIX.md).

## P0: make the existing path truthful and safe
- **Transfer outcome on every incident:** `completed`, `removed_after_write`, `blocked`, `allowed_override`, `not_verified`. It appears in the console filter, a column and the drawer.
- **TOCTOU guard.** The agent re-hashes before quarantine and re-inspects changed files.
- **USB "block" relabelled** as removal after write in the docs, the coverage matrix and the incident outcomes.

## P1: identity, policy and pre-submission prevention
- **Enrollment and per-device credentials:**
  - enrollment tokens are exchanged for per-device credentials; only hashes are stored;
  - device groups;
  - the server stamps identity, so one PC cannot report as another;
  - revocation;
  - `DLP_AGENT_REQUIRE_ENROLLMENT`.
- **Signed endpoint policy bundle (`DLPP1`)** with an anti-rollback serial and a 7-day TTL. Policy-age and staleness tracking open coverage gaps. The local Go engine and detectors are kept in step with Python by a parity test.
- **Browser and AI channel:** an MV3 extension and native-messaging host. Uploads, pastes and AI prompts are inspected locally and blocked *before submission*. The extension offers warn, justify, override-code and block dialogs.
- **New actions:** warn, justify, block with override. Each channel's capabilities are enforced by downgrading actions it cannot carry out.

## P2: channels, detection and measurement
- **Network shares and cloud-sync folders** (user helper); **print-job audit**, including print-to-PDF/XPS.
- **Offline local enforcement** with incidents flagged `offline` and carrying the bundle version.
- **New detectors** (Python and Go): passport MRZ (ICAO 9303 check digits), source code, payroll, customer records. Four new rules.
- **Server-side PDF text and OCR** (pdftotext, Tesseract) in sandboxed child processes. The sandbox applies CPU/memory rlimits, a timeout, and size and pixel caps. It is used for email attachments and for files up to 5 MB sent by the agent.
- **Labeled synthetic corpus and measurement script:** precision, recall, OCR path, Python and Go latency, agent memory, and an ML baseline. The corpus exposed a real bug: `db_password=` secrets were missed (recall 0.64). It is fixed (recall 0.98).

## P3: console, evidence and updates
- **Agents tab:**
  - device group and auth method;
  - policy version and age;
  - channel status;
  - update ring and status;
  - enrollment-token management;
  - device revoke;
  - override-code issuing.
- **Full-content evidence:**
  - off by default, enabled by policy;
  - encrypted, in its own table, with its own retention;
  - viewing needs `evidence.content`, a reason and MFA, and every view is audited;
  - SAD is never captured, and PANs are reduced to BIN+last4.
- **Signed agent updates (`DLPU1`):**
  - pilot and broad rings, with two-person promotion;
  - a download verified by size and SHA-256 against the signed manifest;
  - the agent keeps the previous binary and rolls itself back after 3 unhealthy starts;
  - a release that any PC rolled back cannot be promoted;
  - a signed fleet rollback;
  - the `dlp.cli agent-release` command.
- **Install script:** `-EnrollToken`, `-ExtensionId`, `-MonitorShares`. `build.sh` stamps the version.
- **Production image** installs Tesseract and poppler.

## Bugs found and fixed by the new tests
- Channel status was only stored when the heartbeat also carried policy status.
- PANs inside captured full content were not masked when the text had spaces between digit groups. Masking now scans the text itself for Luhn-valid runs.
- `credentials` missed `prefix_password=` keys.
- A release publisher could promote their own release. The two-person rule is now enforced.

## Remaining limits (also in FEATURE-MATRIX.md)
- **The Windows layer has never been executed:** service, DPAPI, ACLs, drive/share detection, prompts, spooler, registry, SCM restart. Pilot on a test VM first.
- **USB, shares and sync** are removal after write, not pre-write blocking.
- **Printing** is metadata only.
- **Not covered:** desktop clipboard, RDP clipboard and drives, screenshots and screen sharing, MTP and Bluetooth, desktop messaging and AI apps.
- **A local administrator** can still defeat a user-mode agent. That is detected and alerted, not prevented.
- **Accuracy figures** come from a synthetic corpus. Real precision needs monitor-mode samples.
- **Server-side channels** (network, email, cloud) still simulate enforcement and record `not_verified`.
- **Blocked dependencies:**
  - code-signing certificate;
  - Microsoft-signed minifilter;
  - real Windows endpoint;
  - extension distribution through Chrome/Edge policy;
  - Apple entitlements for macOS;
  - real gateway, proxy or tenant connections, which need your approval.

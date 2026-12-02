# Implementation review (baseline before the enhancement round, 2026-11-26)

## The traced path: endpoint activity → incident

| Step | Where | Status |
|---|---|---|
| Activity seen | `agent/agent.go` `scanDrives`, `collect`, `processPending`. Polling watcher in `agent/watch.go`. Drive detection in `agent/platform_windows.go` `listRemovable`. | Removable media only. The watcher is unit-tested. The Windows drive detection is **untested on Windows**. |
| Content extracted | `agent/extract.go` `inspectFile`, `extractBytes`, `ooxmlText`, `zipText` | **Verified** by Go tests: text, UTF-16, OOXML, nested zip, zip bombs, encrypted files. PDF and images are not extracted. |
| Policy decision | **On the server only.** `dlp/policy.py` `Engine.evaluate`, reached through `POST /api/ingest/endpoint` (`dlp/app.py` `ingest` → `dlp/service.py` `_process`) | **Verified** (fixture corpus + live agent test). The agent has **no local detection**, so with no server there is no content decision. |
| Enforcement | `agent/agent.go` `handleDecision` → `quarantine` | **Post-write.** The file has already reached the USB drive when it is moved away. The live test verified it on Linux; it is untested on Windows. Nothing distinguished "completed and then removed" from "blocked". |
| User notification | `notifyUser` via `WTSSendMessageW` | Untested on Windows. Notify only: no warn, justify or override. |
| Incident | `dlp/store.py` `record` | **Verified.** The incident did not record the transfer **outcome**: whether data reached the destination. |

## Classification by area

| Area | Verified (automated test) | Untested (code exists, no test on the real platform) | Simulated | Missing |
|---|---|---|---|---|
| Endpoint agent | Event format, extraction, spool, approval codes, SDDL checks, live run against the server (Linux layer) | Windows service, DPAPI, ACLs, drive detection, UPN lookup | Linux "drives" are directories | Browser, clipboard, AI, print, network share, cloud-sync channels. Local or offline content detection. Warn and override actions. |
| Agent identity | — | — | — | **All agents share one ingest token** (`tok-svc`). There is no per-device credential, no enrollment and no revocation. A stolen token can impersonate any PC. |
| Policy to agent | Mode and approved devices come back in the heartbeat response (`dlp/agents.py` `config`) | — | — | Unsigned and unversioned. Policy age is not tracked. No local rules. |
| Detection | Card (IIN + Luhn), SAD, IBAN, US SSN, MyKad, **PK CNIC**, credentials, fingerprints/EDM, labels. Accuracy measured only by fixtures. | — | — | Source code, payroll, customer-record, passport/MRZ classifiers. OCR. PDF text. No precision/recall measurement on a corpus. |
| Network channel | Parsing and policy for JSON events | — | **Enforcement** (`connectors/base.py` `enforce` returns `[SIMULATED]`) | ICAP/proxy integration |
| Email channel | MIME, zip, OOXML parsing; Bcc handling | — | **Enforcement** | Real SMTP relay, milter or Graph hook |
| Cloud channel | Event normalization, sanctioned-location and public-bucket logic | — | **Remediation** | Live provider API collectors (need tenant credentials) |
| Console and API | RBAC, MFA, reports, PCI tab, agents tab, two-person approvals | — | — | Inventory health (policy age, credential state), outcome filter, full-content evidence switch |
| Updates | — | — | — | Signed updates, rings, rollback |

## Misleading or risky claims found (P0)

1. `docs/AGENT.md` and the console say "quarantine". The data **did** reach the USB drive, and copies may exist if the stick was pulled within the 2-second stability window. Incidents need an explicit outcome:
   - `completed`: data reached the destination;
   - `removed_after_write`: it reached the destination, then the agent took it away;
   - `blocked`: stopped before transfer;
   - `attempted`.
2. `quarantine` moved the file without re-checking it. If the file changed between inspection and quarantine, the agent could act on content it never inspected (TOCTOU).
3. A single shared token across the fleet (above).
4. The coverage matrix showed Windows endpoint `block: yes` for USB. With this agent, "block" means removal after the write. Per-device write blocking before the write requires Defender/Intune device control or a kernel minifilter.

## Status after the enhancement round

| Finding | Resolution | Test |
|---|---|---|
| P0-1 No transfer outcome; "quarantine" overstated | Every incident carries `outcome`: `completed`, `removed_after_write`, `blocked`, `allowed_override` or `not_verified` (server-side channels with simulated enforcement). Console filter and column; the coverage matrix says "removed after write" for USB. | `test_outcome_defaults_and_reporting`, live agent tests, browser tests |
| P0-2 TOCTOU between inspection and removal | `quarantineVerified` re-hashes before acting; changed files are re-queued and re-inspected | `TestQuarantineRefusesContentChangedSinceInspection` |
| P0-3 One shared token for the fleet | Enrollment tokens → per-device credentials (hash only on the server), identity stamping, revocation, `DLP_AGENT_REQUIRE_ENROLLMENT` | `tests/test_agent_fleet.py` |
| P0-4 "block" claimed for USB | Documented as removal after write; pre-write blocking listed as blocked (minifilter signing) with Defender/Intune Device Control as the interim control | docs only |
| Missing: browser/AI channel | MV3 extension + native host, pre-submit verdicts, coaching | `tests/test_extension_browser.py` (real Chrome) |
| Missing: signed/versioned policy, offline rules | `DLPP1` bundle, local engine, staleness gaps | fleet + live offline tests |
| Missing: shares, sync, print | User helper (shares, sync), spooler audit (metadata) | live user-channel test (sim) |
| Missing: classifiers, PDF/OCR, measured accuracy | MRZ, source code, payroll, customer records; sandboxed pdftotext/Tesseract; `docs/ACCURACY.md` | `tests/test_extract.py`, parity test, corpus script |
| Missing: signed updates and rollback | `DLPU1` releases, rings, two-person promotion, automatic local rollback | `tests/test_agent_update.py` |
| Missing: full-content evidence switch | Opt-in by policy, encrypted, own retention, `evidence.content` + reason + MFA, audited | `tests/test_evidence_content.py`, browser |

Still open: the whole Windows layer is unexecuted, and the blocked dependencies are listed in `docs/FEATURE-MATRIX.md`.

# CLAUDE.md: project handoff for Claude Code

A DLP solution: a Python/Flask server with PostgreSQL or SQLite and a vanilla-JS console; a Go Windows endpoint agent (`agent/`); and a Chrome/Edge MV3 extension (`extension/`).
Channels: network, email, endpoint, cloud. PCI DSS v4.0.1 support.

## Ground rules (from the project owner, keep following them)
- Develop and test **locally with synthetic data only**. Get **explicit approval** before:
  - connecting to production systems;
  - installing agents on real endpoints;
  - inspecting live traffic;
  - enabling enforcement.
- Test thoroughly. Never call untested code "verified" or "production-ready". Use the status words in `docs/FEATURE-MATRIX.md`.
- If a usage limit is reached, stop and say so.

## Where things are
- **Status and limits:**
  - `docs/FEATURE-MATRIX.md` (what's verified, simulated, partial or blocked);
  - `docs/CHANGES.md` (the last round);
  - `docs/REVIEW.md`.
- **Agent design, channels and pilot checklist:** `docs/AGENT.md`. **Install, upgrade and rollback:** `docs/OPERATIONS.md` §9.
- **Detection accuracy:** `docs/ACCURACY.md`. Regenerate with `python3 scripts/measure_accuracy.py --agent agent/dist/dlp-agent-linux`.
- **Rollout:** `docs/EDR-DEPLOYMENT.md` (EDR/antivirus coexistence), `extension/deploy/make_kit.py` (Chrome/Edge
  force-install kit), `scripts/backup.py` (backup/verify/restore), `scripts/load_test.py` (agent fleet simulator).
- **Connectors tested only against local mocks:** `dlp/icap.py` + `python -m dlp.cli icap-lab` (mock-proxy ICAP, REQMOD/RESPMOD), `dlp/graph.py` (Microsoft Graph),
  `dlp/keysource.py` (Vault / Azure Key Vault / AWS Secrets Manager), `dlp/notify.py` (SIEM, webhooks, e-mail).
- **Policy:** `policies/default.yaml` (32 rules + 3 exceptions, all channels monitor-only). Examples are in `policies/examples/`.

## Commands
```bash
pip install -r requirements.txt                    # + playwright and Chrome for browser tests; tesseract-ocr, poppler-utils for OCR tests
python -m pytest -q                                 # 439 tests, last run: 438 passed, 1 skipped (SQLite variant of a PG-only test)
DLP_DOCKER_TESTS=1 python -m pytest -q              # also builds/tests the container
(cd agent && go test ./... && GOOS=windows GOARCH=amd64 go vet ./... && GOOS=windows GOARCH=386 go vet ./...)
VERSION=1.1.0 agent/build.sh                        # dist/dlp-agent-x86.exe, dlp-agent-x64.exe, SHA256SUMS
python run.py                                       # dev server; console at http://127.0.0.1:8080
python -m dlp.cli icap-lab                          # mock-proxy ICAP lab (REQMOD+RESPMOD, synthetic PAN; monitor-only)
# docker compose -f docker/icap-lab.yml up --abort-on-container-exit
```
On Windows (PowerShell; Go and LLVM-MinGW on PATH - on the dev PC they are in `D:\Projects\DLP\tools`):
```powershell
agent\build.ps1 -Version 1.2.0                      # agent + native C++ dlp-clipguard (x86/x64) + SHA256SUMS
$env:DLP_E2E_CHROME = "C:\Program Files\Google\Chrome\Application\chrome.exe"   # console browser tests
$env:DLP_E2E_EXT_CHROME = "D:\Projects\DLP\tools\chromium-1255\chrome.exe"     # extension tests (not branded Chrome)
python -m pytest -q                                 # last run: 302 passed, 166 skipped; uses the real clipboard
# Dev laptop now has Bitdefender, which blocks freshly built .exe files: build and test inside the owner-excluded
# folder D:\Projects\DLP\build\ ($env:GOTMPDIR = "D:\Projects\DLP\build\gotmp"; pytest --basetemp=D:\Projects\DLP\build\pytest)
# 2026-11-28 on that laptop: 275 passed, 195 skipped, 1 intermittent (test_live_override_code_dialog, passes alone)
```
PostgreSQL tests need `DLP_TEST_PG_URL` (see `tests/conftest.py`); without it, only SQLite runs.

## Conventions
- **Agent:** Go standard library only. Windows APIs go through `syscall.NewLazyDLL` in `platform_windows.go`. Every Windows function has a simulation twin in `platform_other.go`, driven by `DLPAGENT_*` env vars, so the live tests can run on Linux.
- **Native C++** (`agent/native/`): C++17 + Win32 only, static, `-Wall -Wextra -Werror`. It has no detection logic: it
  asks `dlp-agent native-host --client clipguard` for every decision. Test hooks are `DLPCLIP_*` env vars.
- **Inbox event types** are allow-listed in `agent/agent.go` `inboxEventTypes`. Any new endpoint event type also goes
  into `CONTENT_EVENTS` in `dlp/connectors/endpoint.py`.
- **Detectors** exist twice: `dlp/detectors.py` and `agent/detect.go`. Change both and extend `tests/test_detector_parity.py`.
- **Signed artifacts** share one Ed25519 key (`DLP_AGENT_SIGNING_KEY`):
  - `DLPA1` uninstall/stop codes;
  - `DLPP1` policy bundles;
  - `DLPO1` override codes;
  - `DLPU1` agent releases.
- **Schema changes** are additive. Postgres: `ALTER ... IF NOT EXISTS` in `schema_postgres.sql`. SQLite: `SQLITE_Vn` column specs in `dlp/db/database.py`. Add new tables to the `reset` list.
- **Sensitive actions:** a permission in `dlp/rbac.py`, `step_up=True`, a reason, and `store.audit(...)`.

## Next steps (several need owner approval or external items)
1. **Windows follow-ups** after the Hyper-V pilot (`docs/PILOT-HYPERV.md`, `docs/FEATURE-MATRIX.md`): code-signed executables; USB with the **installed service** on a physical PC (console-mode USB is Verified (Windows)); branded Chrome/Edge force-install.
2. Distribute the extension through Chrome/Edge enterprise policy (kit generated; not applied on a managed PC).
3. Real gateway, proxy and tenant connectors to replace simulated enforcement (needs approval).
4. Clipboard channel follow-ups:
   - images (needs OCR, currently server-side only);
   - live Windows proof that clipguard restarts in an existing session after a signed update (code is in; **Verified (sim)** only).
   RDP redirected drives and screenshots: assessment in `docs/AGENT.md`.
5. **Blocked:** a Microsoft-signed minifilter (pre-write USB blocking) and the macOS agent (Apple entitlements).

# DLP rebuild plan (approved programme)

**Status:** Phase 0 in progress on branch `cursor/phase-0-pdpa-709a`. Phases 1–3 follow in order.  
**Audience:** Malaysian fintech deployments (PCI + BNM RMiT + PDPA). **HIPAA** out of scope; **GDPR** deferred.

## Owner decisions (recorded)

| Topic | Decision |
|---|---|
| Backend target | **Go** management API + content workers (aligned with the endpoint agent) |
| Phase order | **0 → 1 → 2 → 3** sequential; product must stay runnable after each step |
| Signing | **No EV cert yet** — WiX MSI in Phase 1; Authenticode as **optional** CI step when a secret is present |
| Kernel | **No minifilter** work |
| Compliance packs | **PCI DSS v4.0.1** and **BNM RMiT** already shipped — extend, do not duplicate. Add **Malaysia PDPA** only where missing. |

## Compliance already in the product (do not rebuild)

| Framework | Implementation | Console / API |
|---|---|---|
| **PCI DSS v4.0.1** | `dlp/pci.py`, rules tagged in `policies/default.yaml`, maintenance in `dlp maintenance` | `/api/compliance/pci`, PCI tab sections |
| **BNM RMiT** (Sep 2026 edition mapping) | `dlp/rmit.py`, MyKad / channel-scope evidence | `/api/compliance/rmit`, RMiT table on Compliance tab |
| **Detectors for MY context** | `my_mykad`, regional IDs, customer records | Policy engine + `docs/MALAYSIA-RMIT.md` |

**Added in Phase 0 (gap):** `dlp/pdpa.py` — PDPA 2010 evidence including **2024 breach-notification** themes (`s.44A`), without replacing RMiT/PCI reports. See `docs/PDPA-MALAYSIA.md` and `policies/examples/malaysia-fintech.yaml`.

## Phase 0 — foundations (this run)

**Scope delivered or tightened:**

| Item | Change |
|---|---|
| Parser budgets | Zip member enumeration stops when `ExtractionBudget` is exhausted (`dlp/connectors/email.py`) |
| Subprocess isolation | Cap extractor stdout/stderr retained in parent (`dlp/extract.py`) |
| Credential masking | Policy test-sample never returns credential plaintext snippets (`dlp/service.py`) |
| MFA recovery race | Concurrent recovery-code test (`tests/test_mfa.py`; transaction already uses `BEGIN IMMEDIATE` / `FOR UPDATE`) |
| Secret scan | `gitleaks` job + `.gitleaks.toml` allow-list for synthetic fixtures |
| PDPA evidence | New API/UI/CSV + example policy tags |

**Explicitly not in Phase 0:** Go API split, MSI, mTLS, React console, SIEM durable outbox (Phases 1–2).

## Phase 1 — device trust and packaging (branch `cursor/phase-1-msi-mtls-709a`)

- **mTLS:** already implemented (`dlp/device_tls.py`, agent device identity, `tests/test_device_tls.py`); operate per `docs/DEVICE-IDENTITY.md`
- **WiX v4 MSI:** `deploy/agent/msi/`, `docs/MSI-INSTALL.md`
- CI: **optional** Authenticode on MSI when `CODESIGN_PFX_BASE64` + `CODESIGN_PASSWORD` secrets exist; otherwise unsigned MSI artifact

## Phase 2 — Go platform split (branch `cursor/phase-2-go-outbox-709a`)

- **`services/dlpd`:** Go health + `/v1/extract` worker; Flask uses `DLP_GO_WORKER_URL` when set
- **`notify_outbox`** durable SIEM/webhook queue (`DLP_NOTIFY_DURABLE=1` with database)
- Remaining Flask routes stay in Python until a later migration slice

## Phase 3 — console (branch `cursor/phase-3-react-console-709a`)

- **React + TypeScript** (`console/`) with modern layout, dark/light theme, Overview / Incidents / Compliance
- Flask auto-selects `dlp/web/dist` when built; legacy vanilla console remains fallback
- First pages: Overview / Incidents / Compliance (stack parent for Phase 4)

## Phase 4 — console parity + Go API slice (branch `cursor/phase-4-console-go-api-709a`)

- React pages: Policy, Agents, Audit, Users/MFA, Reports (permission-aware nav; legacy `dlp/web` still fallback)
- `DLP_GO_API_URL` proxies selected **GET** routes to `services/dlpd` (`dlp/go_proxy.py`); writes / ingest / auth / policy engine remain Flask
- Go handlers: session (`dlps_`) + dev static tokens, RBAC, incidents list/detail, overview, agents, audit, policy versions

**Still on Flask (not blocked, next slices):** POST/policy mutations, ingest, full `reports.summary` port, PostgreSQL reader in `dlpd`, compliance compute, step-up in Go

## Phase 5 — Postgres + writes + console polish (branch `cursor/phase-5-go-writes-react-health-709a`)

- Rebuilt PR stack **#1–#4** on clean phase-0 tip (CI fix only on phase-0)
- `dlpd`: **PostgreSQL** + incident **POST** assign/status/comments; agent release/enrollment **read** APIs
- `docs/DLPD-MIGRATION.md` — explicit Flask fallback for policy, ingest, auth, reports, compliance
- React: **Health & coverage**, agent release/enrollment panels, **report trend chart**
- **Remaining in Flask:** policy engine, ingest, OIDC/MFA/step-up, report engine, PCI/RMiT/PDPA compute, agent promote/enrollment writes

## Stack target (unchanged)

| Layer | Target |
|---|---|
| Agent | Go (keep) + C++ clipguard |
| API/workers | Go |
| Console | React + TypeScript (Phase 3) |
| DB | PostgreSQL |
| Extension | TypeScript MV3 (later hardening) |
| IDE | VS Code; Visual Studio for C++/future MSI |

## Architecture reference

Prior assessment inventory remains valid; see git history for the planning-only `docs/REBUILD_PLAN.md` draft (inventory sections). This file is the **programme of record** after owner approval.
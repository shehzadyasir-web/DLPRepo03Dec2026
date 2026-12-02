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

## Phase 1 — device trust and packaging (next)

- Per-device **mTLS** (build on `dlp/device_tls.py`, `docs/DEVICE-IDENTITY.md`, `scripts/device_ca.py`)
- **WiX v4 MSI** skeleton + `Install-DLPAgent.ps1` parity
- CI: **optional** Authenticode signing when `CODESIGN_*` repository secrets exist; otherwise publish unsigned artifacts (as today)
- Harden offline spool further if pilot finds gaps (Go `agent/client.go` already uses atomic spool writes)

## Phase 2 — Go platform split

- Extract Flask ingest/policy routes into **Go** service; content workers for PDF/Office/archive
- **PostgreSQL transactional outbox** for SIEM/webhook delivery (replace in-memory notifier queue)
- Flask remains as shim or retires behind reverse proxy once parity tests pass

## Phase 3 — console

- **React + TypeScript** SPA with feature parity to `dlp/web/`
- Cookie sessions + CSRF; keep RBAC/MFA/step-up semantics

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
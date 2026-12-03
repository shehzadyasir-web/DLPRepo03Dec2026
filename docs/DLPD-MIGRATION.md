# Go management API (`services/dlpd`) — migration status

**Direction (owner-approved):** `dlpd` becomes the **only** server; Flask is retired after parity tests pass (see `docs/PYTHON-RETIREMENT.md`).

Today Flask is still the default entrypoint. Incremental proxy: `DLP_GO_API_URL=http://127.0.0.1:8091` (`dlp/go_proxy.py`). Phase 1 adds static React console serving and `tests/test_dlpd_contract_parity.py`.

## Supported in Go (Phase 4–5)

| Area | Routes | Notes |
|------|--------|--------|
| Database | SQLite + **PostgreSQL** (`pgx`) | Placeholder rewrite `?` → `$n` |
| Auth (read API) | Session `dlps_*`, dev static tokens | RBAC map mirrors `dlp/rbac.py` |
| Incidents | GET list/detail; **POST assign, status, comments** | Audited (hash chain on `audit_log`) |
| Overview, agents (read), audit, policy versions | GET | |
| Agent admin (read) | GET releases, enrollment tokens | |

## Still on Flask (fallback required)

| Area | Why |
|------|-----|
| **Ingest** | `DlpService`, policy evaluation, evidence crypto |
| **Policy engine** | YAML lifecycle, dry-run, approve, pilot, rollback, test-sample |
| **Auth (full)** | OIDC, MFA enroll/verify, step-up, device `dlpd_*`, recovery codes |
| **Reports** | `dlp/reports.py` aggregates and CSV streaming |
| **Compliance** | PCI / RMiT / PDPA evidence (`dlp/pci.py`, `dlp/rmit.py`, `dlp/pdpa.py`) |
| **Admin users** | `dlp/accounts.py` |
| **Agent writes** | promote/rollback release, enrollment mint/revoke, ring, uninstall codes |
| **Health** | connector simulation, policy-store toggles (`/api/health`) |

Porting the policy engine and compliance calculators to Go is a separate programme; until then, **do not** proxy those routes to Go.

## Parity tests

- `tests/test_go_api_proxy.py` — proxy + static auth
- `tests/test_go_incident_writes.py` — POST assign/status (SQLite; optional Postgres)
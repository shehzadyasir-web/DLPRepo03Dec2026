# Python (Flask) server retirement

**Target:** `services/dlpd` is the only production server. Flask stays until contract parity tests cover every route and deploy paths use `dlpd` only.

## Phase map (PR stack)

| Phase | PR focus | Flask removed after |
|-------|----------|---------------------|
| **1** | Static React console in Go; contract parity harness; React agent/connector actions; migration docs | — |
| **2** | Ingest, policy engine (YAML → signed DLPP1), notify outbox, extraction worker; SQLite/PG migrations in Go | Ingest + policy |
| **3** | Auth (OIDC, MFA, step-up, device tokens, mTLS enrollment); reports; PCI / RMiT / PDPA compute; admin + agent writes; `/api/health` | Flask deleted |

## Where code moves

| Flask module | Go destination (planned) |
|--------------|---------------------------|
| `dlp/app.py` routes | `services/dlpd/internal/mgmt`, `internal/ingest`, `internal/auth`, … |
| `dlp/service.py` / policy | `internal/policy` |
| `dlp/accounts.py`, `dlp/authn.py` | `internal/auth` |
| `dlp/reports.py`, `dlp/pci.py`, `dlp/rmit.py`, `dlp/pdpa.py` | `internal/reports`, `internal/compliance` (port logic, reuse data packs) |
| `dlp/notify.py`, `dlp/outbox.py` | `internal/notify` |
| `dlp/extract.py` | `services/dlpd` worker + native tools |
| `dlp/db/database.py` | `internal/mgmt/db.go` + migrations |
| `run.py` / gunicorn | `dlpd` binary in Docker/K8s/Terraform |

## Not duplicated

PCI-DSS, BNM RMiT, and PDPA **evidence packs** remain data/fixtures; only the **compute** layer ports to Go.

## Signing

Agent/release/policy signing remains optional (unsigned by default) unless `DLP_AGENT_SIGNING_KEY` and CI secrets are set.
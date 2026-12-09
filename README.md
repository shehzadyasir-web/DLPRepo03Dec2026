# DataWarden — network, email, endpoint and cloud DLP

An end-to-end Data Loss Prevention prototype. It ingests synthetic events from **four channels**
(network telemetry, outbound email, removable media on endpoints, and **cloud**: SaaS apps plus cloud
object storage), evaluates them against **one shared policy**, and shows the resulting incidents and
management reports in a role-based **web console**. It runs locally, in Docker, or on **any cloud**
(AWS, Azure, Google Cloud, Alibaba Cloud, any Kubernetes). See [docs/CLOUD.md](docs/CLOUD.md).

> **Enforcement is simulated.** Nothing here connects to production systems, inspects live traffic,
> installs agents, or blocks anything. "block" and "quarantine" record what *would* have happened. This is
> shown on every dashboard page and stored on every incident (`simulated = true`).

| | |
|---|---|
| Language / runtime | Python 3.11+ (built and tested on 3.13) |
| Web / API | Flask 3, plus a vanilla-JS dashboard (no build step, strict CSP) |
| Database | **PostgreSQL 14+** (tested on 16) for real use; SQLite for zero-setup quick start |
| Crypto | `cryptography` Fernet for evidence at rest; SHA-256 hash-chained audit log |
| Policy | YAML, versioned in the database, with a test → two-person approval → activate/rollback flow |
| Compliance | **PCI DSS v4.0.1**: SAD/PAN detection, CDE-scope discovery, 12.10.7 workflow, PCI-safe evidence store, live control status ([docs/PCI-DSS.md](docs/PCI-DSS.md)) |
| Auth | **MFA for every console user**: built-in accounts (password + authenticator app/TOTP, recovery codes, lockout) and/or OIDC SSO that must prove MFA (`amr`/`acr`); step-up MFA for sensitive actions; static tokens only for service accounts |
| Deploy | Docker image (non-root, read-only FS), Kubernetes base + overlays for AWS/Azure/GCP/Alibaba/generic, Terraform per cloud, Docker Compose |
| Tests | pytest: **378 tests** (incl. PCI DSS v4.0.1 and the endpoint agent) + Go agent tests. Store/API/report tests run on **both** PostgreSQL and SQLite, plus headless-browser tests (reports, SSO), multi-replica concurrency, a container run, and mutation-tested deployment validators |

## Quick start (PostgreSQL, recommended)

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt          # Flask, PyYAML, cryptography, psycopg[binary,pool], pytest

# 1. A PostgreSQL database (any of these):
#    a) existing server:  createdb dlp
#    b) Docker:           docker run -d --name dlp-pg -e POSTGRES_USER=dlp -e POSTGRES_PASSWORD=dlp-dev-pass \
#                           -e POSTGRES_DB=dlp -p 55432:5432 postgres:16
#    c) local binaries:   scripts/dev_postgres.sh   (initdb + pg_ctl on 127.0.0.1:55432, SCRAM auth)
export DLP_DATABASE_URL=postgresql://dlp:dlp-dev-pass@127.0.0.1:55432/dlp

# 2. Demo users + tokens (writes config/users.yaml with hashes, data/dev_tokens.json with tokens)
python3 scripts/init_dev.py

# 3. Run (binds to 127.0.0.1 only)
DLP_DEV_MODE=1 python3 run.py
# open http://127.0.0.1:8080 and sign in as admin@acme.example with the temporary password printed by
# init_dev.py (you set a new password and enroll an authenticator app). Dev quick-login buttons also exist.
```

Schema creation is automatic and idempotent. If the role is allowed to `CREATE EXTENSION pg_trgm`,
trigram search indexes are added too. Otherwise the app still works and free-text search falls back to scans.

### Quick start without PostgreSQL

```bash
pip install -r requirements.txt
python3 scripts/init_dev.py
DLP_DEV_MODE=1 python3 run.py            # no DLP_DATABASE_URL -> data/dlp.sqlite3
```

### Run the tests

```bash
export DLP_TEST_PG_URL=postgresql://dlp:dlp-dev-pass@127.0.0.1:55432/dlp_test   # tests DROP tables here
DLP_DOCKER_TESTS=1 python3 -m pytest    # (DLP_DOCKER_TESTS optional: builds + runs the container) PostgreSQL variants are skipped (not failed) if the server is unreachable;
                                        # browser tests need `pip install playwright` + Chrome/Chromium, else skipped
python3 scripts/benchmark_pg.py postgresql://dlp:dlp-dev-pass@127.0.0.1:55432/dlp_bench 1000000
```

## Environment variables

| Variable | Default | Purpose |
|---|---|---|
| `DLP_DATABASE_URL` | `sqlite:///data/dlp.sqlite3` | `postgresql://…` or `sqlite:///…` |
| `DLP_EVIDENCE_KEY` | generated `data/evidence.key` (0600) | Fernet key for evidence. In production, inject from KMS/Vault |
| `DLP_USERS_FILE` | `config/users.yaml` | users → roles (+ optional channel scope), token **hashes** |
| `DLP_DIRECTORY_FILE` | `fixtures/identity/directory.json` | JSON users/groups for policy (file dump, not live IdP sync) |
| `DLP_SCIM_FILE` | (none) | optional SCIM 2.0 dump merged with the JSON directory |
| `DLP_DIRECTORY_ROLE_MAP` | `{}` | `{"directory-group": ["analyst"]}` onto existing DLP roles |
| `DLP_DEV_MODE` | off | enables `/api/dev/*` (quick login, load fixtures), loopback only |
| `DLP_PORT` / `DLP_HOST` | 8080 / 127.0.0.1 | listen address (the container uses 0.0.0.0) |
| `DLP_ENV` | development | `production` enables strict config checks (see dlp/config.py for all variables incl. SSO) |

## Demo users (from `scripts/init_dev.py`)

| User | Role | Can |
|---|---|---|
| `ana.analyst` | analyst | read redacted incidents, assign, change status, comment; reports + CSV export |
| `eli.email` | analyst, **email only** | same, but other channels are invisible (404) |
| `ivy.investigator` | investigator | + reveal unredacted evidence, with a justification that is audited |
| `paul.author` | policy_author | draft and dry-run-test policy versions |
| `priya.approver` | policy_approver | approve/activate (never their own), rollback, emergency monitor |
| `aud.auditor` | auditor | read incidents, policy, audit log; verify the hash chain |
| `sam.admin` | admin | simulate connector or policy-store outages, retention purge, load fixtures, manage users |
| `admin@acme.example` | console account **with MFA** | created by `init_dev.py`; temporary password printed; enroll an authenticator app at first sign-in |
| `val.viewer` | viewer | read redacted incidents and reports (no export) |
| `svc.ingest` | ingest_service | `POST /api/ingest/<channel>` only |

## Sign-in with MFA

The admin and management console requires two-step verification for every user:

- **Built-in accounts**: username + password, then a 6-digit code from an authenticator app (Microsoft/Google
  Authenticator, Authy, 1Password, ...). First sign-in forces a new password and enrolls the app. 10 single-use
  recovery codes are shown once. 5 failures lock the account for 30 minutes.
- **SSO**: your IdP's MFA (incl. FIDO2/passkeys). Tokens that don't prove MFA are rejected.
- **Step-up**: revealing evidence, approving or rolling back policy, purging data and managing users require
  a fresh code (within 15 minutes).
- Admins manage users in the **Users** tab (create, reset MFA, reset password, unlock, disable).

First admin on a new deployment: `dlp-entrypoint create-user you@company admin,user_admin` (prints a one-time
password). Locally, `python3 scripts/init_dev.py` creates `admin@acme.example` with a temporary password.
The demo quick-login buttons and token box appear only in dev mode, are labelled as bypassing MFA, and are
refused in production. Details: [docs/OPERATIONS.md](docs/OPERATIONS.md) section 4.

## Cloud channel (SaaS + cloud storage)

Microsoft 365 (OneDrive/SharePoint/Teams), Google Drive, Box, Slack, Amazon S3, Azure Blob, Google Cloud
Storage and Alibaba OSS, all evaluated by the same policy as the other channels:

- sensitive data uploaded to **unsanctioned tenants** (e.g. personal OneDrive) or shared **externally**
- **anyone-with-the-link** shares, **buckets/containers made public**, sensitive files sitting in public or unsanctioned buckets
- **mass downloads** to unmanaged devices, and encrypted files that cannot be inspected
- simulated remediation: revoke link / external permission, re-apply public-access block, quarantine

Sanctioned locations are listed in `org.sanctioned_cloud` in the policy. The per-provider APIs and permissions
needed in production are in [docs/COVERAGE.md](docs/COVERAGE.md).

## Windows endpoint agent

`agent/` holds a Windows endpoint agent: one self-contained `.exe` for 32-bit and one for 64-bit Windows 10/11 and
Server 2016+, written in Go with no runtime needed. Build both with `agent/build.sh`; install with
`deploy/agent/Install-DLPAgent.ps1` by hand or through Intune/SCCM.

- **What it watches:**
  - removable storage;
  - browser uploads, pastes and AI-prompt submissions, through the `extension/` Chrome/Edge extension and its native-messaging host;
  - mapped network shares and cloud-sync folders, through a per-user helper;
  - print jobs (metadata only).
- **Identity:** each PC enrolls with a token and receives its own revocable credential.
- **Policy on the PC:** a signed, versioned policy bundle lets it decide offline and before a browser submit.
  Policy age is tracked, and stale agents raise a coverage gap.
- **Actions:** allow, audit, warn, justify, block with an IT override code, and block. Every incident records
  whether the data reached its destination (`completed`, `removed_after_write`, `blocked`, `allowed_override`, `not_verified`).
- **Enforcement:** only when the server's endpoint channel is in `enforce` mode *and* the PC opted in at install.
  USB/share/sync enforcement is removal *after* the write; browser enforcement is *before* submission.
- **Updates:** signed releases go to a pilot ring, then to everyone once a second person promotes them.
  The agent rolls itself back if a new build fails to start cleanly.
- **Tamper protection:** it runs as a protected service that ordinary users and local administrators cannot stop
  or remove. Only SYSTEM (e.g. Intune), the IT groups named at install, or a one-time code can. The code is
  requested by one person and approved by another in the console **Agents** tab.
- **Tampering is reported:** tamper attempts and silent agents raise alerts.

See [docs/AGENT.md](docs/AGENT.md), including the per-channel matrix, limits and the Windows pilot checklist, and
[docs/FEATURE-MATRIX.md](docs/FEATURE-MATRIX.md) for what is verified, simulated, partial or blocked. **The
Windows-specific layer has not been executed on Windows yet.**

## PCI DSS v4.0.1

The DLP supports **PCI DSS v4.0.1**, the only active version. v4.0 was retired on 31 Dec 2024, and there is no "4.1".

**Detection and response**
- Detects PAN, validated by issuer range and Luhn.
- Detects **sensitive authentication data**: track data, CVV2/CVC2 and PIN.
- Finds **PAN stored outside the defined CDE**. Each finding carries the 12.10.7 response checklist, and the incident cannot be closed until every step is done.
- Flags cleartext PAN sent by email, internal mail included (4.2.2).

**The DLP's own data**
- It never stores SAD, not even encrypted.
- It keeps PAN only as BIN+last4 plus a keyed hash.

**Console accounts (Req 8)**
- 15-minute idle timeout
- 30-minute lockout
- password history of 4 and alphanumeric passwords
- accounts inactive for 90 days are disabled
- access reviews every six months
- service tokens expire

**Logging (Req 10)**
- Audit records carry the origin IP and user agent.
- Control failures and their restoration are logged with cause and remediation.
- Incidents are retained for at least 12 months.

**Where to see it**
- The console **Compliance** tab and `/api/compliance/pci` show PCI DSS control status, PAN discovery and an evidence-pack CSV.
- `python -m dlp.cli pci-report` returns the same status from the command line.

These features are evidence for your QSA, not an attestation of compliance. See [docs/PCI-DSS.md](docs/PCI-DSS.md).

The **Compliance** tab provides evidence for **Malaysia PDPA 2010** (including 2024 breach-notification themes), selected **Bank Negara Malaysia RMiT** requirements, and **PCI DSS v4.0.1**, with related NIST CSF 2.0 cross-references where applicable. [PDPA](docs/PDPA-MALAYSIA.md) · [RMiT](docs/MALAYSIA-RMIT.md) · [PCI](docs/PCI-DSS.md)

## Run on a cloud

```bash
docker build -t <registry>/dlp:0.3.0 . && docker push <registry>/dlp:0.3.0
cd deploy/terraform/<aws|azure|gcp|alibaba> && terraform init && terraform apply
kubectl apply -k deploy/k8s/overlays/<aws|azure|gcp|alibaba|generic>
python3 scripts/validate_deploy.py && python3 scripts/validate_terraform.py   # offline checks
```

Full runbook, SSO setup per identity provider, and the go-live security checklist: [docs/CLOUD.md](docs/CLOUD.md).

## Web console: Reports tab

Browser-based management reporting for any date range (event time, UTC), filtered by channel and
limited to the channels the user is allowed to see:

- KPIs: incidents, high/critical, **would have been stopped** (monitor-mode impact), false-positive rate, median and mean time to close, transfers allowed by exceptions
- incidents per day by channel (stacked bars, hover tooltip, table view)
- top rules (with false-positive counts), top users, top external destinations, top removable devices (serials redacted)
- channel × severity, status breakdown, enforcement impact, what could not be inspected, coverage gaps, exception usage
- **Export summary CSV / Export incidents CSV** (needs `report.export`; streamed; formula-injection-safe; every export is audited)
- **Print / save as PDF**: a print stylesheet produces a clean A4 landscape report from the browser

API: `GET /api/reports/summary`, `/api/reports/summary.csv`, `/api/reports/incidents.csv` with
`?from=YYYY-MM-DD&to=YYYY-MM-DD&channel=email,network`. `to` is inclusive of that day; the maximum range is 400 days.
Reports contain only already-redacted values. No evidence is decrypted for reporting.

## Layout

```
dlp/
  models.py            normalized DlpEvent / Decision model shared by all channels
  detectors.py         validated patterns (Luhn, IBAN, SSN, MyKad, CNIC), credentials, keywords, exact-data-match
  policy.py            policy schema + validation, shared engine, PolicyService (last-known-good / fail modes)
  connectors/          network.py, email.py, endpoint.py, cloud.py  (ingest -> normalize; simulated enforce; health)
  reports.py           management report queries (PostgreSQL + SQLite) and CSV export
  config.py, auth.py   environment configuration with production guards; OIDC SSO verification
  cli.py, wsgi.py      container commands (migrate, purge, verify-audit, rotate-evidence, replay); gunicorn entry
  service.py           pipeline, buffering/replay, policy lifecycle (test, approve, rollback, break-glass)
  store.py             incidents, encrypted evidence, dedup, retention, hash-chained audit, policy versions
  db/                  Database adapter (psycopg 3 / built-in pgwire / sqlite3) + schemas
  rbac.py              roles, permissions, channel scoping
  pci.py               PCI DSS v4.0.1 control checks, PAN discovery, evidence pack, maintenance
  agents.py            endpoint agent fleet: enrollment, device credentials, signed policy bundles, override and
                       uninstall codes, heartbeats, tamper events
  releases.py          signed agent updates: rings, promotion, rollback
  extract.py           sandboxed PDF text (pdftotext) and OCR (Tesseract) extraction
agent/                 Windows endpoint agent (Go): build.sh, dist/dlp-agent-x86.exe, dist/dlp-agent-x64.exe
extension/             Chrome/Edge MV3 extension (uploads, pastes, AI prompts) for the agent's native host
deploy/agent/          Install-DLPAgent.ps1 (manual / Intune / SCCM / GPO)
  app.py, web/         Flask API + dashboard
policies/default.yaml  sample policy (30 rules incl. PCI DSS, AI, source code, payroll, IDs; all channels monitor-only)
policies/examples/     policy fragments (finance PCs, AI coaching, source code, full-content evidence, fail-closed)
scripts/measure_accuracy.py  labeled synthetic corpus -> precision/recall, OCR path, agent latency/memory
fixtures/              synthetic corpus + expectations.json (generated by scripts/generate_fixtures.py)
tests/                 pytest suite
docs/                  CLOUD (deploy), COVERAGE (matrix), OPERATIONS, INTEGRATIONS, ASSUMPTIONS, TEST_RESULTS, benchmark
Dockerfile, docker/    container image + entrypoint;  docker-compose.yml  single-VM deployment
deploy/k8s/            Kustomize base + overlays: aws, azure, gcp, alibaba, generic (rendered/ = reference output)
deploy/terraform/      aws, azure, gcp, alibaba reference stacks
```

## Documentation

- [docs/CLOUD.md](docs/CLOUD.md): deploying on AWS, Azure, Google Cloud, Alibaba Cloud or any Kubernetes; SSO; go-live checklist
- [docs/FEATURE-MATRIX.md](docs/FEATURE-MATRIX.md): implemented / verified / simulated / partial / blocked, feature by feature
- [docs/AGENT.md](docs/AGENT.md): Windows endpoint agent - channels, actions, enrollment, offline, updates, tamper protection, pilot checklist
- [docs/REVIEW.md](docs/REVIEW.md), [docs/MARKET-BENCHMARK.md](docs/MARKET-BENCHMARK.md), [docs/TECH-STACK.md](docs/TECH-STACK.md): review of the implementation, 10-product benchmark, technology decisions
- [docs/ACCURACY.md](docs/ACCURACY.md): detection precision/recall, OCR, inspection latency and memory
- [docs/PCI-DSS.md](docs/PCI-DSS.md): PCI DSS v4.0.1 support, control evidence and the responsibility matrix
- [docs/COVERAGE.md](docs/COVERAGE.md): what each channel (and each cloud provider) can observe, inspect and block, and what production needs
- [docs/OPERATIONS.md](docs/OPERATIONS.md): rule testing, enabling enforcement, failure modes, retention, RBAC, install / upgrade / rollback
- [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md): connector interfaces and the production products they map to
- [docs/ASSUMPTIONS.md](docs/ASSUMPTIONS.md): assumptions about OSes, email provider, telemetry, deployment
- [docs/TEST_RESULTS.md](docs/TEST_RESULTS.md) and [docs/benchmark-postgres.md](docs/benchmark-postgres.md)

## Approvals required before going beyond this prototype

Connecting to production systems, inspecting live traffic, installing endpoint agents, and enabling
enforcement all need **explicit approval** from the system owners (and Legal/HR/Works Council where
monitoring employees requires it). The checklist is in docs/INTEGRATIONS.md.

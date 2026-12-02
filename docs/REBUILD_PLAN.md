# DLP rebuild: assessment and phased plan

**Run type:** assessment and planning only (no implementation in this branch).  
**Baseline reviewed:** repository tree on branch `cursor/rebuild-plan-assessment-709a`, with status taken from `docs/FEATURE-MATRIX.md`, `docs/AGENT.md`, `GAP_ANALYSIS.md`, `docs/TECH-STACK.md`, `docs/MARKET-BENCHMARK.md`, and `docs/ARCHITECTURE.md`.  
**Date:** 2 December 2026.

This document inventories what exists, compares it to capabilities commonly documented by mainstream endpoint DLP vendors (see `docs/MARKET-BENCHMARK.md`), proposes a target architecture aligned with typical commercial stacks, and outlines a phased rebuild. Ratings and gaps below are **evidence from this repository and its documented test/pilot scope**—not independent product certification or live production validation.

---

## 1. Repository inventory

### 1.1 High-level topology

| Layer | Path | Role |
|---|---|---|
| Management server + API | `dlp/` | Ingest, policy engine, detection (server-side), incidents, RBAC/MFA, PCI mapping, reports, ICAP/Graph connectors (lab mocks) |
| Web console | `dlp/web/` | Vanilla HTML/CSS/JS dashboard (no frontend build step, strict CSP) |
| Endpoint agent | `agent/` | Windows service, user helper, native-messaging host, local policy/detectors, updates, spool |
| Native clipboard | `agent/native/` | C++17 Win32 `dlp-clipguard` (no detection logic; pipes to Go agent) |
| Browser extension | `extension/` | Chrome/Edge MV3 + `deploy/make_kit.py` enterprise force-install kit |
| Policy | `policies/` | YAML rules, examples, default monitor-only bundle |
| Synthetic data | `fixtures/` | Email, cloud, EDM, identity dumps for local-only tests |
| Deployment | `deploy/`, `docker/`, `Dockerfile`, `docker-compose.yml` | K8s base + cloud overlays, Terraform (AWS/Azure/GCP/Alibaba), agent PowerShell install |
| Operations scripts | `scripts/` | Backup, load test, SBOM, accuracy corpus, device CA, USB pilot exporter, deploy validators |
| Automated tests | `tests/` (41 modules), `agent/*_test.go` | pytest (SQLite + PostgreSQL, Playwright browser, Docker optional), Go tests including Windows CI job |
| CI | `.github/workflows/ci.yml` | Server tests, agent Linux/Windows, pip-audit, govulncheck, CycloneDX SBOM |

Entry points: `run.py` (Flask dev), `dlp/wsgi.py` (gunicorn in container), `python -m dlp.cli` (ICAP lab, agent releases, etc.), `agent/build.sh` / `agent/build.ps1`, `VERSION=… agent/build.sh`.

### 1.2 Server (`dlp/`)

| Module / area | Language | What it does |
|---|---|---|
| `app.py`, `wsgi.py` | Python 3.11+ | Flask 3 application factory, routes, CSP headers |
| `policy.py` | Python | YAML policy compile, rule engine, channel capability downgrades, dry-run / test-sample |
| `detectors.py` | Python | PAN/SAD, IBAN, SSN, regional IDs, EDM, labels, fingerprints, classifiers (rule-based) |
| `extract.py` | Python | Sandboxed pdftotext/Tesseract/Office/zip extraction with resource limits |
| `connectors/` | Python | Normalizers for network, email, endpoint, cloud; **simulated** `enforce()` |
| `store.py`, `db/` | Python + SQL | PostgreSQL/SQLite schemas, incidents, audit hash chain, evidence encryption |
| `agents.py`, `device_tls.py` | Python | Fleet enrollment, heartbeats, releases/rings, TLS enrollment helpers |
| `accounts.py`, `mfa.py`, `rbac.py` | Python | Users, TOTP MFA, step-up, scoped roles |
| `pci.py` | Python | PCI DSS v4.0.1 control status and evidence pack |
| `icap.py`, `graph.py` | Python | ICAP REQMOD/RESPMOD service; Graph collector (mocked in tests) |
| `notify.py`, `keysource.py` | Python | SIEM/webhook/email alerts; Vault/Azure KV/AWS SM key mocks |
| `releases.py` | Python | Ed25519-signed agent/policy/override/release artifacts (`DLPA1`/`DLPP1`/`DLPO1`/`DLPU1`) |
| `web/*` | JavaScript | Console UI (incidents, policy, agents, PCI, reports) |

**Dependencies:** `requirements.txt` / `requirements-lock.txt` (Flask, PyYAML, cryptography, psycopg, pytest, optional playwright/reportlab). Production image uses `requirements-prod.txt` + gunicorn (`Dockerfile`).

**Build / run:** `pip install -r requirements.txt`; `DLP_DATABASE_URL=… python3 run.py`; tests `python -m pytest -q` (439+ tests per `CLAUDE.md` when PG + browser available).

### 1.3 Endpoint agent (`agent/`)

| Component | Language | Build | What it does |
|---|---|---|---|
| Core agent | Go 1.27 (`go.mod`), **stdlib only** | `agent/build.sh`, `build.ps1`; CI cross-builds x86/x64/arm64 | Windows service (SYSTEM), per-user helper, drive/share/sync watcher, USB quarantine (post-write), print spool audit, enrollment, signed policy bundle, offline DPAPI spool, tamper reporting, self-update |
| Platform | Go | `platform_windows.go` / `platform_other.go` | Win32 via `syscall.NewLazyDLL`; Linux simulation for CI |
| Detection (local) | Go | — | Port of Python detectors for browser/offline paths |
| Native host | Go | — | Chrome native messaging protocol for extension + clipguard |
| Clipguard | C++17 Win32 | `agent/native/build.ps1` (LLVM-MinGW, static) | Clipboard/RDP text interception, modal coaching UI |

**Tests:** `go test ./...` on Linux (simulation) and `windows-2022` CI (real Win32).

### 1.4 Browser extension (`extension/`)

| File | Role |
|---|---|
| `manifest.json` | MV3, native host `com.acme.dlp` |
| `content.js`, `background.js` | Pre-submit block for upload/paste/form/AI domains; 15 s fail-open → `inspection_missed` |
| `deploy/make_kit.py` | Chrome/Edge policy XML, Intune values, rollback/update manifest |

### 1.5 Deployment and packaging

| Artifact | Technology |
|---|---|
| Container | Multi-stage `Dockerfile`, non-root user, read-only root FS option |
| Orchestration | Kustomize `deploy/k8s/` (HPA, PDB, NetworkPolicy, ExternalSecrets overlays) |
| IaC | Terraform modules per cloud under `deploy/terraform/` |
| Agent install | `deploy/agent/Install-DLPAgent.ps1` (no MSI/WiX in repo today) |
| Signing | Ed25519 for policy/updates; **Authenticode for .exe not in CI** (unsigned artifacts uploaded) |

### 1.6 IDE and project files

| Observed | Notes |
|---|---|
| No `.sln` / `.vcxproj` in repo | C++ built via PowerShell + LLVM-MinGW; Go via CLI |
| No `.vscode/` committed | Development assumed on owner machine (docs reference VS Code paths on Windows laptop) |
| No `package.json` | Console is hand-written JS |
| GitHub Actions | Primary automation |

**Documented owner dev environments:** Linux CI + Hyper-V Windows pilot (`docs/PILOT-HYPERV.md`); Windows laptop with Bitdefender for console-mode USB/browser tests.

### 1.7 Test and quality posture

| Area | Evidence in repo |
|---|---|
| Unit/integration | Large pytest suite; dual DB; detector parity `tests/test_detector_parity.py` |
| Browser E2E | Playwright (Chromium for extension load; MFA/reports/SSO scenarios) |
| Agent | Go unit tests + live tests against Flask server; Windows job on `windows-2022` |
| Supply chain | `pip-audit`, `govulncheck`, `scripts/make_sbom.py` → CycloneDX |
| Accuracy | Synthetic corpus → `docs/ACCURACY.md`; ML baseline rejected per docs |
| Pilots | Documented Hyper-V + physical laptop; not full production fleet |

---

## 2. Industry-standard capability assessment

Status vocabulary matches `docs/FEATURE-MATRIX.md`. **Commercial reference:** `docs/MARKET-BENCHMARK.md` (Purview, Forcepoint, Symantec, Netskope, Zscaler, Proofpoint, Digital Guardian, Trellix, Nightfall, Cyberhaven). Comparison below is **this codebase vs. patterns those vendors document**, not head-to-head effectiveness.

### 2.1 Content inspection and classification

| Capability | This repo | Typical enterprise DLP | Gap (observed) |
|---|---|---|---|
| Structured identifiers (PAN, SAD, IBAN, SSN, regional IDs) | **Verified** (corpus + parity) | Core table stakes | Keep; extend RE2-safe rules per `GAP_ANALYSIS.md` |
| EDM / exact fingerprint / Purview-style labels | **Verified** on fixtures | Common | Needs scale testing on large EDM indexes; no live MIP/Purview sync |
| Document classifiers (source code, payroll, etc.) | Rule-based, **Verified** on synthetic corpus | Often ML + rules | No production ML path; real-world precision unmeasured off fixtures |
| PDF / image / Office deep inspection | **Server-side** sandboxed extractors | Often endpoint + server | Endpoint OCR **not implemented**; 5 MB cap to server for small PDFs/images |
| Proximity / confidence semantics | Partial via rules | Vendor-specific unified scoring | No single cross-detector confidence model in UI |
| Indexed document matching (IDM) at scale | Fingerprints + EDM hashes | Symantec-style IDM with size limits | No shingle/MinHash pipeline in production code (noted as future in `GAP_ANALYSIS.md`) |

### 2.2 Channels

| Channel | This repo | Industry pattern | Gap (observed) |
|---|---|---|---|
| Browser upload/paste/form/AI | MV3 + native host, pre-submit **Verified** in test Chrome/Chromium | Same pattern | Force-install on managed PC **Blocked**; fail-open on host timeout; script-only submit/fetch gaps documented |
| Clipboard / RDP text | C++ clipguard + Go, **Verified (Windows)** for text | OCR on clipboard in some vendors | Images/files/rich text **not implemented**; destination often unknown |
| USB removable | Post-write quarantine, **Verified (Windows)** console mode | Often block-before-write (kernel) or EDR device control | Pre-write USB **Blocked** (minifilter signing); TOCTOU/race documented |
| Network shares / cloud sync | After-write removal, pilot evidence | Same user-mode limits | Cannot prevent OneDrive upload race; RDP redirected drives **not implemented** |
| Print | Metadata audit only | Some vendors inspect content via drivers | Print content **Partial**; no print processor |
| Email / network proxy / cloud SaaS | Parse + policy **Verified**; enforce **simulated** | Gateways, ICAP, API CASB | Real connectors **Blocked** (owner approval); outcomes `not_verified` |
| Screen capture / messaging desktop apps | **Not implemented** | Trellix/Nightfall document screen controls | Explicit residual risk in `docs/AGENT.md` |
| macOS / Linux endpoint | **Not implemented** / simulation only | Required for many RFPs | macOS **Blocked** (Apple ES entitlement); no Linux product agent |

### 2.3 Policy engine and central management

| Capability | This repo | Gap (observed) |
|---|---|---|
| Single YAML policy across channels | **Verified** | |
| Versioning, two-person activate, pilot on device groups | **Verified** | |
| Signed offline bundle on endpoint (`DLPP1`) | **Verified** | Dual Python/Go engines require ongoing parity discipline |
| Coaching (warn/justify/override) | Browser **Verified**; USB dialogs simpler | Free-text justify on USB **not** equivalent to browser |
| Channel capability matrix | **Verified** (`CHANNEL_CAPABILITIES`) | |
| Data lineage / UEBA | **Not implemented** | Cyberhaven-style lineage out of scope today |

### 2.4 Agent–server security and fleet operations

| Capability | This repo | Gap (observed) |
|---|---|---|
| TLS to server, per-device enrollment tokens | **Verified** | mTLS / device-bound cert and request freshness: **Basic** per `GAP_ANALYSIS.md`, `docs/DEVICE-IDENTITY.md` |
| Signed updates, rings, rollback | **Verified (sim)** + pilot VM | Authenticode for binaries separate from Ed25519 manifests; unsigned in CI |
| Tamper reporting, SDDL, DPAPI spool | Pilot + tests | Determined local admin resistance **not implemented** (by design) |
| Offline spool durability | **High-priority findings** in `GAP_ANALYSIS.md` | Eviction/ack semantics need hardening before enterprise claim |

### 2.5 Console, audit, SIEM, compliance

| Capability | This repo | Gap (observed) |
|---|---|---|
| RBAC, MFA, step-up, masked evidence, hash-chained audit | **Verified** | Session in `sessionStorage` bearer—cookie/CSRF hardening listed in `GAP_ANALYSIS.md` |
| Incident workflow, assignments, saved views | **Verified** | |
| SIEM syslog CEF/JSON, webhooks, email | Formats **Verified** against local receivers | In-memory notifier queue—no durable outbox |
| PCI DSS v4.0.1 mapping | **Verified** (`docs/PCI-DSS.md`) | Evidence toward assessment, not certification |
| GDPR / HIPAA control packs | **Not found** in code/docs grep | No mapped control library beyond PCI |
| Directory / IdP | File/SCIM dumps + OIDC SSO tests | Live Entra/Okta sync **not implemented** |

### 2.6 Engineering practice (quality, security, CI, packaging)

| Area | This repo | Gap (observed) |
|---|---|---|
| Automated tests | Strong pytest + Go coverage | Fleet-scale load on PostgreSQL **Partial** (`scripts/load_test.py`) |
| CI | Multi-job GitHub Actions | No release signing, no MSI, no gitleaks gate in workflow |
| Container/K8s/Terraform | Present and tested (incl. deploy validators) | |
| SBOM / vulnerability scan | pip-audit, govulncheck | No commercial scanner matrix requested in `GAP_ANALYSIS.md` |
| Install experience | PowerShell script | No WiX/MSI, no Intune Win32 app wrapper in repo |

**Summary judgment:** The solution is a **credible prototype** with unusually honest outcome labeling and several channels implemented along industry-recognized patterns (MV3 + agent, signed policy cache, coaching). Enterprise gaps cluster around **real enforcement connectors**, **kernel/pre-write controls**, **device-bound authentication**, **durable queues**, **enterprise packaging/signing**, **console hardening**, and **coverage holes** (screen, macOS, desktop messaging, print content)—not primarily around choice of Go vs. another language.

---

## 3. Recommended target architecture and stack

Goal: align with **how commercial endpoint DLP products are commonly built and shipped**, while **reusing** subsystems that already match vendor patterns (`docs/TECH-STACK.md`, `docs/MARKET-BENCHMARK.md`).

### 3.1 Principles

1. **Keep proven patterns:** MV3 + native messaging; user-mode agent with honest post-write semantics; signed policy cache; PostgreSQL central store.
2. **Consolidate languages where it reduces risk:** Prefer one backend language for ingest/policy API alongside the Go agent, or retain Python policy until detection workers are extracted—avoid three divergent detector implementations.
3. **Use Visual Studio where Windows platform code is mandatory:** C++ helpers and any future minifilter/WFP work.
4. **Adopt a typed admin UI toolchain** used by most security SaaS consoles (React + TypeScript).
5. **Do not rewrite for rewrite’s sake:** `GAP_ANALYSIS.md` states language change alone does not close evidence-loss or identity gaps.

### 3.2 Target stack (recommended)

| Concern | Target technology | IDE / tooling | Rationale (industry alignment) |
|---|---|---|---|
| Windows endpoint core | **Go** (stdlib, static binaries) | **VS Code** + `gopls`; optional GoLand | Matches modern user-mode agents (e.g. Proofpoint’s documented user-mode model); already implemented and piloted |
| Win32 session hooks (clipboard, future hooks) | **C++17** | **Visual Studio 2022** (or LLVM-MinGW in CI as today) | Same split as many vendors: thin native shims, fat user-mode service |
| Pre-write file USB (optional phase) | **C** minifilter (Filter Manager) | **Visual Studio + WDK** | Only supported pre-write interception on Windows; Digital Guardian-style kernel agents |
| Browser enforcement | **TypeScript** MV3 | **VS Code**, `esbuild`/`vite` for bundling | MV3 is universal; TypeScript is standard for maintainable extensions |
| Management API + policy orchestration | **Go** (`net/http` or **chi**/**echo**) *or* retain **Python/FastAPI** short-term | VS Code | **Go path:** one language with agent, strong concurrency for ingest. **Alternate:** **ASP.NET Core 8** if the organisation standardises on Microsoft stack for Graph/Entra integration—common in Microsoft-centric enterprises |
| Detection + extraction workers | **Go** workers (isolated processes) with optional **Rust** for parser sandbox | VS Code / `cargo` | Moves Office/PDF/zip parsing out of request thread; matches “content worker” pattern in `GAP_ANALYSIS.md` |
| Policy/detectors source of truth | **YAML + versioned protobuf/JSON schema** (generated bindings Go + worker) | — | Replaces manual Python/Go dual port over time |
| Admin console | **React 18 + TypeScript + Vite** | VS Code | Industry default for security consoles vs. hand-written `app.js` |
| Database | **PostgreSQL 16+** (SQLite dev only) | — | Already validated; matches most on-prem/cloud deployments |
| Object storage (evidence blobs) | S3-compatible / Azure Blob / GCS via existing cloud overlays | — | Optional scale-out for large evidence |
| Async / SIEM outbox | **PostgreSQL** transactional outbox + worker (or NATS/Kafka if volume demands) | — | Closes in-memory notifier gap |
| Secrets / keys | Cloud KMS + Vault interfaces (existing `keysource.py` pattern) | — | |
| CI/CD | **GitHub Actions** + Windows runners | — | Already present; add signed release job when cert available |
| Packaging | **WiX v4 MSI** + **Authenticode** + existing Ed25519 update manifests | Visual Studio / `signtool` | Standard enterprise desktop deployment |
| macOS (if in scope) | **Swift** Endpoint Security system extension + Go sidecar | Xcode | Purview/Nightfall pattern; Apple entitlement gate |

**Primary IDE footprint for the rebuilt product:** **Visual Studio Code** for Go, TypeScript, React, and Python transition; **Visual Studio 2022** for C++/WDK and MSI/signing automation on Windows build hosts.

### 3.3 Component mapping: current → rebuilt

| Current | Rebuilt equivalent | Action |
|---|---|---|
| `agent/*.go` | `endpoint/agent/` (Go module, same responsibilities) | **Retain & harden** (spool, mTLS, ETW observers) |
| `agent/native/clipguard.cpp` | `endpoint/clipguard/` (C++, VS project) | **Retain**; add VS project files |
| (none) | `endpoint/minifilter/` (C, WDK) | **New** when signing approved |
| `extension/*` (JS) | `extension/` (TypeScript MV3, bundled) | **Rewrite** surface; keep protocol |
| `dlp/policy.py`, `dlp/detectors.py` | `services/policy/` (Go or retained Python during migration) + generated schema | **Migrate incrementally**; parity tests remain until cutover |
| `dlp/extract.py` | `workers/content/` (Go/Rust subprocess workers) | **Rewrite** isolation boundary |
| `dlp/app.py` Flask routes | `services/api/` (Go or ASP.NET) | **Rewrite** API layer; preserve OpenAPI-compatible routes where possible |
| `dlp/web/*` | `console/` (React SPA, served by API or CDN) | **Rewrite** UI |
| `dlp/store.py`, `dlp/db/*` | `services/store/` + SQL migrations (e.g. `golang-migrate` or `alembic` during transition) | **Evolve schema**; keep hash-chained audit |
| `dlp/connectors/*` | `connectors/` plugins (ICAP server, Graph, SMTP/milter adapters) | **Rewrite enforce paths** per approved integrations |
| `dlp/icap.py` | `connectors/icap/` (may stay Python or move to Go) | **Reuse logic**, harden for production proxy |
| `policies/*.yaml` | Same format initially → versioned bundle registry | **Reuse** |
| `deploy/*`, `Dockerfile` | Same layout; new images for Go API + workers | **Adapt** |
| `scripts/*` | Operational CLIs → `cmd/dlpctl` (Go) over time | **Partial reuse** |
| `tests/*` | Contract tests + parity corpus; Playwright on React | **Rewrite** UI tests; keep detector corpus |
| `.github/workflows/ci.yml` | Multi-module pipeline, signed Windows artifacts job | **Extend** |

### 3.4 Target logical architecture

```mermaid
flowchart TB
  subgraph endpoints [Endpoints]
    SVC[Go Windows Service]
    HEL[Go User Helper]
    CLIP[C++ Clipguard]
    EXT[TS MV3 Extension]
    MF[Optional Minifilter]
  end
  subgraph edge [Enforcement Edge - approved later]
    ICAP[ICAP / SWG]
    MAIL[Mail Gateway]
    CASB[Cloud API Collectors]
  end
  subgraph platform [Management Platform]
    API[Go or ASP.NET API]
    POL[Policy + Bundle Signing]
    UI[React Console]
    WORK[Content Workers]
    OUT[SIEM Outbox Worker]
  end
  DB[(PostgreSQL)]
  OBJ[(Object Storage)]

  EXT --> SVC
  CLIP --> SVC
  MF --> SVC
  HEL --> SVC
  SVC -->|mTLS ingest| API
  ICAP --> API
  MAIL --> API
  CASB --> API
  API --> POL
  API --> WORK
  API --> DB
  WORK --> DB
  API --> OBJ
  OUT --> DB
  UI --> API
```

---

## 4. Phased rebuild plan

Each phase should ship with tests, `docs/` update, and a reversible rollout (`GAP_ANALYSIS.md` implementation gates). **No phase should claim production-ready without the pilot checklist in `docs/AGENT.md`.**

### Phase 0 — Foundations (no user-visible feature change)

**Scope:** Monorepo layout, CI matrix, schema migration tooling, OpenAPI from existing Flask routes, gitleaks, fix **P0 engineering debt** from `GAP_ANALYSIS.md` (offline spool ack, recovery-code race, parser budgets, Unicode masking).

| Reuse | Rewrite |
|---|---|
| All runtime code | Repo structure, CI gates, bug fixes in Go/Python |

**Exit criteria:** Spool accounting tests; concurrent MFA recovery test; parity suite still green.

### Phase 1 — Security and fleet trust

**Scope:** Device identity (mTLS or device cert from `scripts/device_ca.py` pattern), request nonces/replay table, Authenticode signing pipeline (owner cert), WiX MSI skeleton, continue Ed25519 manifest signing.

| Reuse | Rewrite |
|---|---|
| Enrollment UX concepts, `DLPU1`/`DLPP1` formats | TLS client auth, install packaging |

**Exit criteria:** Pilot ring installs via MSI; mTLS mandatory for pilot devices; signed `.exe` pass SmartScreen test on VM.

### Phase 2 — Platform services split

**Scope:** Stand up **Go API service** (or ASP.NET if owner selects) with ingest/policy/incident routes; extract **content workers** from Flask request path; **transactional SIEM outbox**.

| Reuse | Rewrite |
|---|---|
| SQL schemas, policy YAML, detector rules (ported or called) | Flask as thin proxy → deprecate; `extract.py` worker boundary |

**Exit criteria:** Load test on PostgreSQL (`scripts/load_test.py` extended); zero incident loss in worker failure injection tests.

### Phase 3 — Console and operator experience

**Scope:** React console feature parity (incidents, policy, agents, PCI tab, reports); cookie session + CSRF; retain RBAC/MFA semantics.

| Reuse | Rewrite |
|---|---|
| API contracts, audit model | `dlp/web/*` |

**Exit criteria:** Playwright suite against React; penetration-test checklist items for session fixation/CSRF.

### Phase 4 — Browser and extension hardening

**Scope:** TypeScript extension, stricter CSP build, enterprise kit validation on managed Chrome/Edge, reduce fail-open windows where policy allows fail-closed.

| Reuse | Rewrite |
|---|---|
| Native messaging protocol, domain lists | `content.js` / `background.js` → TS |

**Exit criteria:** Managed-PC pilot per `extension/deploy/make_kit.py`; dlptest.com opt-in live test documented.

### Phase 5 — Channel depth (endpoint)

**Scope:** ETW/USN/share reconciliation, SetupAPI device notifications, print reconciliation; optional **minifilter design** under `docs/kernel/`; Defender Device Control export remains interim for pre-write USB.

| Reuse | Rewrite |
|---|---|
| Go watcher core | Observer plugins, quarantine handle-based identity |

**Exit criteria:** Independent OS log reconciliation on pilot VM; documented honest outcomes for each channel.

### Phase 6 — Real connectors (gated on owner approval)

**Scope:** Production ICAP with enforce mode, Microsoft Graph tenant collector, mail transport enforcement, cloud remediation APIs—replace `[SIMULATED]` and `not_verified` where delivery is proven.

| Reuse | Rewrite |
|---|---|
| Connector normalizers, lab tests | `enforce()` implementations |

**Exit criteria:** Signed owner approval per channel; receiver-byte verification tests.

### Phase 7 — Advanced detection and compliance (optional)

**Scope:** RE2-safe rule engine, shingle/EDM scale tests, optional OCR on endpoint if required by RFP; GDPR/HIPAA mapping packs if requested; macOS ES agent if Apple entitlement obtained.

| Reuse | Rewrite |
|---|---|
| ACCURACY corpus | New compliance modules |

**Exit criteria:** Holdout metrics published; compliance pack reviewed by owner’s assessor.

### What not to rebuild early

- **Go agent core** — align with `docs/TECH-STACK.md`; invest in hardening and observers first.
- **Policy YAML shape** — avoid customer migration pain.
- **PostgreSQL schema** — additive migrations only (project convention).
- **Synthetic fixtures and parity tests** — keep as regression anchor.

---

## 5. Decisions and questions for the owner

| # | Decision | Why it blocks or steers the plan |
|---|---|---|
| 1 | **Backend language:** Go monolith vs. ASP.NET Core vs. staged Python retention | Affects Phase 2 staffing, Graph/Entra libraries, and detector migration |
| 2 | **Code-signing certificate** (EV for kernel) | Blocks MSI trust, WDAC, minifilter Phase 5, SmartScreen |
| 3 | **Kernel pre-write USB** vs. **EDR Device Control only** | Cost/timeline vs. coverage honesty |
| 4 | **Enforcement scope:** which real connectors first (ICAP, M365, SMTP) | Phase 6 requires production approval per `CLAUDE.md` ground rules |
| 5 | **Fail-open vs. fail-closed** on browser/host timeout | Product risk vs. availability |
| 6 | **macOS and Linux endpoint** in product scope | Apple entitlement + separate agent |
| 7 | **Console hosting:** SPA on same origin vs. separate CDN | CSP and cookie model |
| 8 | **Evidence storage:** DB-only vs. object store for full content | Scale and compliance retention |
| 9 | **Compliance packs beyond PCI** (GDPR, HIPAA, MY RMIT already partial in docs) | Phase 7 scope |
| 10 | **Target market positioning:** Purview companion vs. standalone DLP | Influences Entra/MIP integration depth |

---

## 6. Relationship to existing internal docs

| Document | Use in rebuild |
|---|---|
| `GAP_ANALYSIS.md` | Priority fixes and implementation gates—**Phase 0–1** |
| `docs/TECH-STACK.md` | Default **keep Go / keep PostgreSQL** unless owner picks .NET |
| `docs/MARKET-BENCHMARK.md` | Channel and technology evidence for scope negotiation |
| `docs/FEATURE-MATRIX.md` | Status source of truth; update as phases complete |
| `docs/OPERATIONS.md` | Install/upgrade/rollback procedures to extend for MSI |
| `docs/PILOT-HYPERV.md` | Pilot exit checklist for each phase |

---

## 7. Suggested immediate next steps (after plan approval)

1. Approve Phase 0 scope and backend language choice (Decision #1).  
2. Procure or designate code-signing cert (Decision #2).  
3. Open a **tracking issue/epic per phase**; do not start full console rewrite before API outbox and device identity land.  
4. Keep synthetic-data-only development until explicit approval for Phase 6 connectors.

*End of assessment document.*
# DataWarden competitor roadmap (vs Scopd, Acronis, Symantec, FortiDLP)

**Product:** DataWarden (this repository). Status vocabulary matches `docs/FEATURE-MATRIX.md`  
(Verified, Verified (sim), Partial, Blocked, Not implemented).  
**Privacy:** keystroke logging, face recognition, screen-photo detection, watermarking → **out of scope** (PDPA).  
**Phase 2** is **in progress** (stacked on `cursor/phase1-complete-709a` @ `f003a01`). Do not merge until owner sign-off.

## Phase summary

| Phase | Theme | Delivery |
|-------|--------|----------|
| **0** (in flight) | Console restyle, dlpd migration, Overview risk/compliance | PR [#9](https://github.com/shehzadyasir-web/DLPRepo03Dec2026/pull/9), [#10](https://github.com/shehzadyasir-web/DLPRepo03Dec2026/pull/10) |
| **1** (this doc) | Parity with mid-market DLP table stakes | Stack through `cursor/phase1-stack-709a`; **real enforcement + response + Linux/macOS** on `cursor/phase1-complete-709a` |
| **2** | Advanced data discovery, CASB, UEBA, VDI | Branches `cursor/phase2-*-709a` (chained); integration target `cursor/phase2-stack-709a` |

## Phase 1 themes → PR stack (after #10)

| # | Theme | Target PR branch | Scope of first increment |
|---|--------|------------------|---------------------------|
| 1 | Roadmap & channel action matrix | `cursor/smartdlp-roadmap-phase1-709a` | **PR [#12](https://github.com/shehzadyasir-web/DLPRepo03Dec2026/pull/12)** — this file + `PHASE1-ENFORCEMENT.md` |
| 2 | Crypto wallet detector | `cursor/phase1-crypto-wallet-709a` | **PR [#14](https://github.com/shehzadyasir-web/DLPRepo03Dec2026/pull/14)** — BTC / ETH (EIP-55) / TRON, Python+Go parity |
| 3–4 | Policy scope + SIEM LEEF | `cursor/phase1-policy-siem-leef-709a` | **PR [#13](https://github.com/shehzadyasir-web/DLPRepo03Dec2026/pull/13)** — scope fields + LEEF (`DLP_SIEM_FORMAT=leef`) |
| 5 | GenAI / shadow AI | `cursor/phase1-stack-709a` | `sanctioned_ai_domains`, `shadow_ai` label, rule **R-AI-SHADOW** |
| 6 | UAM event taxonomy | `cursor/phase1-stack-709a` | `dlp/uam.py`, `/api/meta/uam-events`, Incidents **Activity** column |
| 7 | Automated response hooks | `cursor/phase1-complete-709a` | Jira/ServiceNow/generic tickets + agent isolate commands (console buttons) |
| 8 | Agent fleet management | `cursor/phase1-stack-709a` | Agents console: device group filter, ring controls (`POST /api/agents/<id>/ring`) |
| 9 | Linux / macOS agent | `cursor/phase1-complete-709a` | Go builds, packaging, CI jobs `agent-linux-build` / `agent-darwin-build` |
| 4b | Audit JSON export | `cursor/phase1-stack-709a` | `GET /api/audit/export.json` for compliance packs |

All items ship on the integration branch; **do not merge** until owner sign-off on the stack.

---

## Feature matrix (competitor sheet → phase → status)

### 1) Content-aware enforcement (all channels)

| Capability | Phase | Status today | Phase 1 target |
|------------|-------|--------------|----------------|
| USB inspect / post-write remove / coaching | 1 | **Verified (Windows)** console; service pilot partial | Enforce **warn+justify** on installed service |
| Print audit | 1 | **Partial** (metadata) | Keep metadata; flag content gap in matrix |
| Clipboard text | 1 | **Verified (Windows)** | Image clipboard → Phase 2 / server OCR |
| Browser upload / paste / forms | 1 | **Verified** Chromium | Enterprise force-install → **Blocked** until signed kit applied |
| Email / network / cloud enforcement | 1 | **Verified** parse; **simulated** enforce | Real gateway → owner approval; monitor mode stays |
| Actions: allow, monitor, warn+justification, block, quarantine | 1 | **Partial** — `allow`, `alert`, `warn`, `justify`, `block`, `quarantine` in `Action` enum; channel `mode: monitor` | Document **monitor** = channel mode; **allow** = `allow`/`alert`; matrix in `docs/PHASE1-ENFORCEMENT.md` (PR 1) |

### 2) Centralized agent management

| Capability | Phase | Status | Phase 1 target |
|------------|-------|--------|----------------|
| Enrollment tokens, mTLS device creds | 1 | **Verified** | — |
| Heartbeat / health / tamper | 1 | **Verified** | — |
| Signed policy push, rings, rollback | 1 | **Verified (sim)** SCM path **Verified (pilot VM)** | Console grouping + ring UI (PR 9) |
| Remote config | 1 | **Partial** via policy bundle | Explicit remote-config section in bundle |

### 3) User activity monitoring (UAM)

| Capability | Phase | Status | Phase 1 target |
|------------|-------|--------|----------------|
| Clipboard copy/paste | 1 | **Verified** text | Paste source app metadata where OS exposes it |
| Web + sensitive data | 1 | **Verified** extension | Expand `browser_form` / AI prompts |
| File access / modify / move / transfer | 1 | **Partial** `file_copy`, share, USB | Normalize event types (PR 6) |

### 4) Tamper-evident forensic audit

| Capability | Phase | Status | Phase 1 target |
|------------|-------|--------|----------------|
| Hash-chained append-only audit | 1 | **Verified** | — |
| `GET /api/audit/verify`, `dlp verify-audit` | 1 | **Verified** | — |
| Export / compliance pack | 1 | **Partial** PCI CSV | JSON export endpoint + audit section in compliance reports (PR 4) |

### 5) SIEM integration

| Capability | Phase | Status | Phase 1 target |
|------------|-------|--------|----------------|
| Syslog RFC 5424 (incl. TLS) | 1 | **Verified** `dlp/notify.py` | — |
| CEF | 1 | **Verified** | — |
| LEEF | 1 | **Verified** (PR #13) | `DLP_SIEM_FORMAT=leef`, `leef_incident()` |
| Webhook / Teams / Slack | 1 | **Verified** | — |

### 6) Fine-grained policy conditions

| Capability | Phase | Status | Phase 1 target |
|------------|-------|--------|----------------|
| AD/LDAP or local workgroup groups | 1 | **Verified** `Scope.groups` on events | Directory sync → **Verified (file)** fixtures |
| Device type / group | 1 | **Partial** `device_groups` | `device_types`, `protocols` (PR 3) |
| Data direction | 1 | **Partial** `external_only` | `data_direction` attribute (PR 3) |
| Encryption state | 1 | **Not implemented** | `encryption_state` on endpoint events (PR 3) |
| Time/date window | 1 | **Not implemented** | `time_windows` in scope (PR 3) |

### 7) Automated response

| Capability | Phase | Status | Phase 1 target |
|------------|-------|--------|----------------|
| Block / quarantine | 1 | **Verified (sim)** / USB post-write | — |
| User notify + justification | 1 | **Verified (Windows)** warn dialogs | — |
| Endpoint isolate / lock | 1 | **Not implemented** | Webhook hook `DLP_ISOLATE_WEBHOOK` (PR 7) |
| Auto-ticket | 1 | **Not implemented** | Generic ticket webhook payload (PR 7) |

### 8) GenAI / shadow AI

| Capability | Phase | Status | Phase 1 target |
|------------|-------|--------|----------------|
| Detect paste/upload to ChatGPT, Gemini, Copilot, Claude, … | 1 | **Verified** extension + `endpoint.browser.ai_domains` | — |
| Sanctioned AI allowlist | 1 | **Partial** (same list) | `sanctioned_ai_domains` + default deny shadow AI (PR 5) |
| Agent-side AI URL policy | 1 | **Verified** bundle | Shadow domain list in policy |

### 9) Crypto wallet detector

| Capability | Phase | Status | Phase 1 target |
|------------|-------|--------|----------------|
| BTC / ETH / TRON with checksum | 1 | **Verified** (PR #14) | `crypto_wallet` detector + Go parity |

### 10) macOS / Linux agent parity

| Capability | Phase | Status | Phase 1 target |
|------------|-------|--------|----------------|
| Windows agent | 1 | **Verified** / pilot | — |
| Linux agent (simulation) | 1 | **Verified (sim)** `DLPAGENT_*` | CI job coverage doc (PR 9) |
| macOS agent | — | **Blocked** (Apple entitlements) | Remains blocked |

---

## Phase 2 (advanced discovery & CASB)

**Base:** `cursor/phase1-complete-709a` (`f003a01`). **Branch chain (newest stacks on previous):**

| # | Theme | Branch | Comparison sheet row |
|---|--------|--------|----------------------|
| 0 | Roadmap & matrix | `cursor/phase2-roadmap-709a` | (this section) |
| 1 | Fingerprinting / EDM / IDM | `cursor/phase2-edm-709a` | **Exact Data Match**, **document fingerprint** (Scopd/Symantec/Forti “indexed records”, “partial document match”) |
| 2 | Encryption on egress | `cursor/phase2-encrypt-709a` | **Encrypt before transfer** (USB/cloud/email egress protection) |
| 3 | Shadow copy + search | `cursor/phase2-shadow-search-709a` | **Forensic copy**, **eDiscovery-style search** (opt-in, PDPA) |
| 4 | Screenshot on violation | `cursor/phase2-screenshot-709a` | **Screen capture on block** (competitor “evidence snapshot”; **not** continuous screen monitoring) |
| 5 | UEBA | `cursor/phase2-ueba-709a` | **User behavior analytics**, **risk scoring** (Forcepoint/Acronis UEBA row) |
| 6 | IM / Teams / Slack | `cursor/phase2-im-709a` | **Collaboration DLP** (Teams, Slack, IM) |
| 7 | CASB / SaaS | `cursor/phase2-casb-709a` | **CASB**, **SaaS posture** (M365, Google Drive public exposure) |
| 8 | Network ICAP | `cursor/phase2-icap-709a` | **Network DLP**, **ICAP/SWG integration** |
| 9 | VDI | `cursor/phase2-vdi-709a` | **VDI/Citrix/AVD** non-persistent endpoints |

**PDPA (unchanged):** no keystroke logging, face recognition, screen-photo detection, or watermarking. Shadow copy, screenshots, and full-text search default **off** and are policy-gated with RBAC + audit.

### Phase 2 feature matrix (sheet → delivery)

| Competitor capability | Phase 2 item | Target status |
|----------------------|--------------|---------------|
| Customer record / column fingerprint (hashed EDM) | 1 | Admin upload; salted hashes only on server |
| Document fingerprint + partial match | 1 | Chunk-hash similarity threshold |
| Encrypt sensitive file on USB / share / cloud egress | 2 | Policy action `encrypt`; key via `DLP_EGRESS_ENCRYPT_KEY` / KMS doc |
| Retain encrypted violation copy + investigator search | 3 | `shadow_copy_on_violation`; `/api/search` |
| Screenshot at violation moment only | 4 | `screenshot_on_violation`; max size + retention |
| Baselines, anomalies, risk uplift | 5 | `dlp/ueba.py` → Overview risk components |
| Microsoft Teams / Slack message & file scan | 6 | Graph + Slack Events; **sim** without creds |
| M365 / Google Drive exposure scan | 7 | API collectors; **sim** without creds |
| ICAP REQMOD/RESPMOD for HTTP uploads | 8 | `dlpd` ICAP listener + policy evaluate |
| Non-persistent VDI agent enrollment | 9 | Golden-image token + agent id dedupe |

See also `docs/PHASE2-PRIVACY.md` (when present) for shadow copy / screenshot defaults.

---

## References

- `docs/FEATURE-MATRIX.md` — evidence-backed status
- `docs/AGENT.md` — channels and pilot checklist
- `docs/RISK-SCORE.md` — Overview organisation risk (PR #10)
- `docs/INTEGRATIONS.md` — connectors and syslog
- `docs/PDPA-MALAYSIA.md` — privacy constraints
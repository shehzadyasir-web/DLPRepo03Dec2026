# PCI DSS v4.0.1 support

## Which version

| Version | Status |
|---|---|
| PCI DSS v4.0 | Retired on **31 December 2024**. |
| **PCI DSS v4.0.1** (June 2024) | **The only active version.** It is a limited revision of v4.0: clarifications and corrected typos, with no new requirements. The 51 future-dated requirements became mandatory on **31 March 2025**, and this DLP evaluates all of them where they apply. |
| "PCI DSS 4.1" | **No such version exists.** The PCI SSC has published nothing called 4.1. When a new version appears, the requirement IDs need updating in one place only: `dlp/pci.py` (`controls()`), plus the `compliance:` tags in `policies/default.yaml`. |

> **What this is, and what it is not.** The DLP gives you *evidence* and *technical controls* toward a PCI DSS assessment. It does not certify compliance. A QSA or ISA, or a self-assessment where your acquirer allows one, validates compliance across the whole cardholder data environment (CDE). Many requirements remain your organisation's responsibility; see the matrix below.

## What the DLP does for PCI DSS

There are two ways the DLP helps:

1. **It finds and controls account data** across all four channels:
   - network and email (data in motion);
   - endpoint/USB and cloud storage/SaaS (data at rest and moving to storage).
2. **It is itself a system that can hold account data.** Its own evidence store, console and logs therefore meet the requirements that would apply to any system in scope.

### Detection (`dlp/detectors.py`)

| Data | Detector | Notes |
|---|---|---|
| PAN | `credit_card` | Card brand / IIN ranges: Visa, Mastercard (51–55 and 2221–2720), Amex, Discover, JCB, Diners, UnionPay and Maestro. Each match also needs a valid **Luhn** check digit and a 13–19 digit length. Numbers that pass Luhn but fall outside every issuer range are ignored, which keeps false positives down. |
| SAD: full track data | `track_data` | Track 1 (`%B…^NAME^YYMM…`) and track 2 (`;PAN=YYMM…`). |
| SAD: CVV2 / CVC2 / CID | `card_verification` | A 3–4 digit value next to a CVV/CVC/CID keyword. It only counts when a valid PAN appears in the same content. |
| SAD: PIN / PIN block | `pin_data` | A PIN or PIN-block keyword and value. It only counts when a valid PAN appears in the same content. |

### Rules (`policies/default.yaml`)

| Rule | When it fires | Requirements |
|---|---|---|
| R-PCI-001 | PAN on any channel, sent to an external destination | 3.4.1, 4.2.1, 4.2.2, 12.5.2 |
| **R-PCI-019** | **SAD** on any channel or destination, internal ones included (critical, block) | 3.3.1, 3.3.1.1–3, 3.3.2, 12.10.1 |
| **R-PCI-020** | **PAN stored outside the CDE**: a cloud object, a SaaS upload, or a file copied to removable media, at a location not listed in `org.cde_locations` | **12.10.7**, 12.5.2, 3.2.1, A3.2.5.1 (A3 applies to designated entities only) |
| **R-PCI-021** | Cleartext PAN sent by email, internal recipients included | 4.2.2 |

**What counts as the CDE.** The `org.cde_locations` setting defines the CDE as a list of glob patterns, for example `s3://acme-cde-*`, `azblob://acmestore/cde-*`, `saas:payments.acme.sharepoint.com`, or `device:0951:1666:acme-cde-*`.

- **Sanctioned is not the same as CDE.** PAN in the corporate SharePoint is still PAN outside the CDE.
- **A public bucket is never CDE,** even when its name matches a CDE pattern.

### 12.10.7 response procedure

When a rule has a `response:` list, every incident it raises carries a **checklist**. R-PCI-020 attaches the four 12.10.7 steps:

1. Retrieve the PAN, securely delete it, or migrate it into the CDE.
2. Check whether SAD is stored with it.
3. Find where the data came from.
4. Remediate the leak or process gap.

R-PCI-019 attaches the SAD steps.

- **Completing a step:** each step needs a note saying what was done, and is audited (`incident.checklist`) with the user, the time and the source IP.
- **Closing the incident:** it **cannot** be set to `resolved` or `accepted_risk` until every step is done. `false_positive` remains available.

## The DLP's own data (Requirements 3, 7, 8 and 10)

| Requirement | How the DLP meets it |
|---|---|
| **3.3.1 / 3.3.2** SAD not retained after authorization, not even encrypted | Matched SAD is replaced by `[SAD not retained - PCI DSS 3.3.1]` **before** anything is written. Subjects, paths and URLs are scrubbed the same way. The console shows `[SAD]`. Tests check the raw database rows *and* the decrypted evidence. |
| **3.4.1** PAN masked when displayed | The console and API show only redacted samples. Even a justified evidence reveal returns BIN+last4 in the default mode. |
| **3.5.1 / 3.5.1.1** PAN unreadable wherever stored; hashes must be keyed | Default `pci.pan_evidence: truncated`: only BIN+last4 (for example `411111******1111`) plus an **HMAC-SHA256 under a secret key** are stored. The HMAC key is derived from the evidence key, so the same card can be correlated across incidents but cannot be brute-forced. |
| **3.2.1** retention of account data | With `pan_evidence: encrypted` (a full PAN is needed for investigation), the full PAN is kept under Fernet (AES-128-CBC + HMAC) for `pan_evidence_days`. After that, `dlp maintenance` **crypto-shreds** it down to BIN+last4 and the keyed hash. |
| **3.6 / 3.7** key management | Keys are injected from the cloud secret manager or KMS (`DLP_EVIDENCE_KEYS`). Rotation uses `dlp rotate-evidence` (MultiFernet). Key custodians and KMS policies are the customer's responsibility. |
| **7.2.4** access review every six months | The Users tab shows a banner, and `POST /api/admin/access-review` records the review with a snapshot of every account, its roles and its channel scopes. It needs step-up MFA and is audited. A review is overdue after 182 days. |
| **8.2.6** disable accounts inactive for 90 days | `dlp maintenance` (daily CronJob). |
| **8.2.8** re-authenticate after 15 minutes idle | `DLP_SESSION_IDLE_MINUTES` defaults to 15, and production refuses to start with more than 15. |
| **8.3.4** lockout | Locks after 5 failures for 30 minutes, or until an admin unlocks. |
| **8.3.6** password strength | At least 12 characters, letters and digits, not containing the username, at least 6 distinct characters. |
| **8.3.7** password history | Must differ from the last 4 (stored as scrypt hashes). |
| **8.4.1 / 8.4.2 / 8.5.1** MFA | TOTP (RFC 6238) with replay protection, or SSO proven by `amr`/`acr`, for **every** console user. Production refuses to start without MFA, and refuses static human tokens. Sensitive actions need step-up MFA within 15 minutes. |
| **8.6.1 / 8.6.3** system and service accounts | Service tokens in `users.yaml` carry `expires:`; an expired token is refused. The PCI tab flags any service token without an expiry. |
| **5.3.5 (by analogy) / 10.7.2** endpoint agent cannot be disabled by users | The Windows agent runs as a protected service: users and local administrators cannot stop or remove it; SYSTEM, the authorized IT groups, or a two-person approved, signed, single-use code can. Tamper attempts are reported and a silent agent opens a coverage gap. See [AGENT.md](AGENT.md). |
| **10.2.1 / 10.2.2** audit events and their content | The hash-chained `audit_log` records actor, action, target, time and **origin** (IP and user agent) for:<br>• evidence reveals and **reads of the audit log**<br>• auth success, failure and lockout<br>• user and role changes and policy changes<br>• **system start**<br>• exports, checklist steps and control failures |
| **10.3.2 / 10.3.4** protect audit logs | Append-only DB triggers plus the hash chain (`/api/audit/verify`, `dlp verify-audit`). |
| **10.3.3** central log copy | Every audit record is also emitted as JSON on stdout (logger `dlp.audit`) for your SIEM. Running the SIEM is the customer's responsibility. |
| **10.5.1** keep history 12 months, 3 months immediately available | `pci.min_incident_retention_days: 365` is a floor applied to every severity, and the policy refuses values below 365. The audit log is never purged. |
| **10.7.2 / 10.7.3** failures of critical security controls | A connector outage opens a coverage gap and an audit event (`control.failure`). Restoring it records the **cause and remediation** (`control.restored`), and outside dev mode both are mandatory. |

## Compliance view and evidence pack

| Where | What it gives you | Who can use it |
|---|---|---|
| Console **PCI DSS** tab and `GET /api/compliance/pci` | Live PASS / FAIL / ACTION / INFO status for each requirement above, with the evidence behind it. It also shows **PAN discovery** (locations outside the CDE with open and total counts), SAD sightings, and the open 12.10.7 responses. | `compliance.read`: auditor or admin |
| `GET /api/compliance/pci.csv` | The evidence pack for your assessor (export is audited). | `compliance.read` and `report.export` |
| `python -m dlp.cli pci-report` | The same status as JSON. Exits with code 1 if any control FAILs, so it can gate a pipeline. | — |
| `python -m dlp.cli maintenance` | Daily housekeeping, run by the `dlp-maintenance` CronJob: account inactivity (8.2.6) and PAN shredding (3.2.1). | — |

In a development install some controls are *expected* to show FAIL or INFO. They show PASS in a correctly configured production deployment:

- 8.4.x shows FAIL because static dev tokens are allowed.
- 8.6.x shows FAIL if a service token has no `expires:` date.
- 3.6.1 shows INFO because a local key file is used.

## Responsibility matrix (summary)

| Area | DLP implements | DLP supports | Customer responsibility |
|---|---|---|---|
| Req 1–2 network security and secure configuration | Hardened container (non-root, read-only filesystem), NetworkPolicy | — | Firewalls, CDE segmentation, platform hardening |
| Req 3 stored account data | SAD never stored; PAN truncated or hashed, or encrypted then shredded, in the DLP | PAN/SAD discovery across endpoint, cloud and SaaS (12.5.2, 12.10.7) | Data retention policy, crypto key custodians, the CDE systems themselves |
| Req 4 transmission | — | Detects cleartext PAN over email, web uploads and SaaS (4.2.1, 4.2.2) | TLS/encryption on CDE links, certificate inventory (4.2.1.1) |
| Req 5–6 malware and secure software | Dependency-pinned image | — | Anti-malware, vulnerability management, scanning this image |
| Req 7–8 access | RBAC with channel scoping, MFA, lockout, passwords, idle timeout, access reviews and service-token expiry, all for the DLP console | — | Identity governance in your IdP and for every other CDE system |
| Req 9 physical | — | USB/removable-media monitoring (9.4.x media handling) | Facilities and media destruction |
| Req 10 logging | Tamper-evident audit, origin, retention floor, control-failure handling | Automated review of DLP events (10.4.1.1) | SIEM, daily review process, time synchronisation (10.6) |
| Req 11 testing | Test suite, synthetic corpus | — | ASV scans, penetration tests, IDS/IPS, change detection |
| Req 12 policies and incident response | 12.10.7 workflow | Scoping evidence (12.5.2) | Security policy, risk analysis, training, the incident response plan (12.10.1) |

## Assumptions and limits (prototype)

- **Enforcement is simulated.** "Block" and "quarantine" show what *would* happen. Moving live CDE traffic or data into enforcement needs your explicit approval and a change window.
- **Some content is not inspected.** Image-only PDFs and scanned cards are not OCR'd, and PAN inside unsupported formats is reported as *uninspectable*, not as clean.
- **SAD keyword matching is heuristic.** CVV and PIN detection needs a nearby PAN, so a CVV kept separately from its PAN is not detected. Track data is detected structurally.
- **The CDE location patterns are examples.** Replace them with your own scope before relying on R-PCI-020.

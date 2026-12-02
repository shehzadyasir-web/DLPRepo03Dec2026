# Architecture (how to read the picture)

**Status of record:** [FEATURE-MATRIX.md](FEATURE-MATRIX.md). This is a working prototype on synthetic data. It is **not** production-ready, **not** a live CASB, and **not** a pre-write USB control.

![Architecture](screenshots/architecture-workflow.png)

**Caption:** Signed policy is shared. Browser, clipboard and offline files decide on the PC; online file ingest decides on the server.

The picture is a topology sketch of `main` (379f139). It is not a deployment diagram of a real proxy, mail gateway or cloud tenant.

## Where a decision actually runs

| Event | Engine | Notes |
|---|---|---|
| Online **file** ingest (USB/shares/sync when the server is reachable) | Python on the server (`dlp/policy.py`, `dlp/detectors.py`) | Incidents land on the server. |
| **Browser** upload / paste / AI prompt | Go on the PC (`agent/detect.go`, native host) | The MV3 extension has no detectors. It asks the local agent **even when the server is reachable**. Fails open after 15 s (`inspection_missed`, **Verified (sim)**). |
| **Clipboard** (desktop and RDP text) | Go on the PC, via `dlp-clipguard` | Clipguard (C++) has no detectors. It calls `dlp-agent native-host --client clipguard`. Fails open after 10 s. Images, local file copies and rich text are **Not implemented**. |
| **Offline** file events | Go on the PC against the last signed `DLPP1` bundle | Spool is DPAPI-encrypted and replayed. |

The two engines are a Go port and a Python engine, kept in step by `tests/test_detector_parity.py`. They are not one process. The signed policy (`DLPP1`) is the shared authority.

## What the boxes must not be read as

| Box | Honest reading |
|---|---|
| Web proxy (ICAP) | Built-in ICAP server, **monitor default**. **Verified** with the test client. Real proxy **Blocked**. Enforce needs `DLP_ICAP_ENFORCE=1` **and** an enforce-mode rule. Firewall / DNS / flow are a JSON ingest API, not live collectors. |
| Mail and cloud ingest | **Graph** is the only collector, and only against a **local mock**. Other SaaS / object-storage names are a normalized ingest API plus synthetic fixtures. No milter, SMTP relay, **live CASB** or gateway. Enforcement returns `[SIMULATED]`; outcome `not_verified`. |
| USB / shares / sync (inside the agent box) | **Remove after write** (`removed_after_write`). Data briefly reached the destination. Pre-write USB **Blocked** (Microsoft-signed minifilter). USB on a physical stick is **Verified (Windows)** in **console mode**; installed service on a physical PC has not been run. |
| Alerts / key manager | Local receivers and mocks. Real SIEM, Teams, mail and vaults **Blocked**. |
| DLP server “PostgreSQL or SQLite” | SQLite is a supported backend (pilot VM and backup tests), not a development-only stub. |
| Clipguard restart after a signed update | The installed service can restart clipguard and the user helper in existing sessions. That path is **Verified (sim)** only. It is **not** Verified (Windows). Console mode does not auto-start them. |

Default policy (`policies/default.yaml`): 32 rules + 3 exceptions, all four channels **monitor** / `fail_open`. Executables are **unsigned**. Linux in this repo is a test simulation layer, not a product agent. macOS is **Not implemented**.

## Related docs

- Channels and enforcement point: [AGENT.md](AGENT.md)
- Status words: [FEATURE-MATRIX.md](FEATURE-MATRIX.md)
- Historical 26 Nov 2026 baseline (not current status): [REVIEW.md](REVIEW.md)
- Word summary (same claims as this page): [DLP-Solution-Specifications-Features-and-Test-Results.docx](DLP-Solution-Specifications-Features-and-Test-Results.docx)

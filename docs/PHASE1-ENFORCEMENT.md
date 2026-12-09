# Phase 1: enforcement actions and channels

DataWarden maps competitor **allow / monitor / warn / block / quarantine** to this codebase as follows.

## Channel mode vs rule action

| Competitor term | Implementation |
|-----------------|----------------|
| **Monitor** | `channels.<ch>.mode: monitor` — detect and record; `effective_action` shows what enforcement *would* do |
| **Allow** | Rule `action: allow` or `alert` (audit-only) |
| **Warn with justification** | `action: warn` or `justify` (≥10 characters stored on incident when supported) |
| **Block** | `action: block` or `block_override` (IT code) |
| **Quarantine** | `action: quarantine` (move to agent quarantine dir / cloud simulated hold) |

## Channels (Phase 1 scope)

| Channel | Endpoint path | Server path |
|---------|---------------|-------------|
| USB / removable | Agent `file_copy` to device | `endpoint` |
| Print | Agent spooler audit | `endpoint` |
| Clipboard | `dlp-clipguard` + agent | `endpoint` |
| Browser upload / paste / AI | MV3 extension + native host | `endpoint` |
| Email | Parser + simulated gateway | `email` |
| Network / web proxy | ICAP lab / simulated | `network` |
| Cloud drive sync | Agent user helper + SaaS connectors | `cloud` |

## Phase 1 scope fields (real)

Rules may scope on `data_directions`, `device_types`, `protocols`, `encryption_states`, `time_windows`, and `shadow_ai_only`.  
The server enriches events in `dlp/event_scope.py` before evaluation; the Windows/Linux/macOS agent bundle includes the same fields and `agent/localpolicy.go` matches them for local enforce decisions (browser, clipboard, USB, print, share, sync).

**dlpd:** `POST /api/enforce/decide` loads the active policy YAML and returns a non-simulated `action` + matching rule ids (`services/dlpd/internal/enforce`). Rules match only when `when.identifiers` (and optional `min_matches`) are satisfied by supplied `content_text` / `findings` — empty or content-free events **allow** (fail-closed with reason `no_content` when the channel has no inspectable body). ICAP/content scanning uses `services/dlpd/internal/detect` or, when `DLP_CONTENT_SCAN_URL` points at Flask `POST /api/internal/content-detect`, full identifier parity with Python (built-ins, custom rules, EDM). Full ingest and endpoint isolation remain on the Flask server + agent command channel.

## Response actions

| Action | Path |
|--------|------|
| ITSM ticket | `POST /api/incidents/<id>/ticket` — generic webhook (`DLP_TICKET_WEBHOOK_URL`), **Jira** (`DLP_TICKET_ADAPTER=jira`, `DLP_JIRA_*`), **ServiceNow** (`DLP_TICKET_ADAPTER=servicenow`, `DLP_SERVICENOW_*`); retries + audit |
| Endpoint isolate | `POST /api/agents/<id>/isolate` / `unisolate` — command delivered on heartbeat; agent applies WFP/netsh (Windows) or nftables (Linux); allow-only DLP server hosts via `DLP_ISOLATE_ALLOW_HOSTS` / `DLP_PUBLIC_URL` |

Console: **Create ticket** on Incidents; **Isolate network** / **Release isolation** on Agents.

## Linux / macOS agents

| OS | Build | Notes |
|----|-------|-------|
| Linux | `agent/linux/build-linux.sh` → `agent/dist/dlp-agent-linux`; `.deb`/`.rpm` via `make-deb.sh` / `make-rpm.sh`; systemd unit in `deploy/agent/linux/` | inotify watch + udev helpers; **Verified (sim)** on CI VM — no physical USB |
| macOS | `agent/darwin/build-darwin.sh` (amd64/arm64); unsigned `.pkg` via `build-pkg.sh` | FSEvents path uses polling when cross-compiled; **not Verified** without Apple signing entitlements |

Enabling **enforce** mode per channel still requires the operations test → two-person approval flow (`docs/OPERATIONS.md`).
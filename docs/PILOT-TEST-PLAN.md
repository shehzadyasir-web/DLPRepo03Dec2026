# Pilot verification checklist (physical / tenant hardware)

Use synthetic data in lab; repeat on production-like hardware only after owner approval.

## Windows endpoint agent

- [ ] Service install + device TLS enrollment
- [ ] USB `file_copy`: monitor alert, enforce quarantine, **encrypt** → `.dlpenc`, `dlp-agent decrypt`
- [ ] OneDrive/sync folder: user-helper path + encrypt
- [ ] **Network isolate**: `isolate` command → outbound blocked except `server_allow_hosts`; `unisolate` restores
- [ ] **Violation screenshot** (policy `screenshot_on_violation: true`): encrypted `violation_screenshot` event in console
- [ ] Signed policy bundle: offline `doc_fingerprint` / EDM hash match
- [ ] Code-signed agent + clipguard update round-trip

## macOS

- [ ] Agent bundle install; `screencapture` screenshot path when policy on
- [ ] Sync folder monitoring via user-helper

## Linux

- [ ] Agent simulation (`DLPAGENT_*`); optional X11 `DISPLAY` + screenshot stub disabled

## VDI (Citrix / AVD)

- [ ] Golden-image enrollment dedupe (`vdi_golden_image`, `agent_vdi_sessions`)
- [ ] Session teardown / re-enroll same `agent_id`

## Cloud connectors (tenant creds)

- [ ] Graph delta: new OneDrive file, external share link
- [ ] Teams channel message with synthetic PAN (monitor)
- [ ] Slack channel history poll
- [ ] Google Drive shared file metadata

## Network / ICAP

- [ ] Squid REQMOD → dlpd ICAP: **allow**, **block**, **encrypt** decisions (`scripts/icap-squid-e2e.sh`)

## Console / RBAC

- [ ] React console dist; Users → **UEBA** panel
- [ ] MFA + step-up on evidence reveal
- [ ] PostgreSQL-backed deployment (not SQLite)

## UEBA / Phase 2

- [ ] Peer-group baseline vs new-hire cold start
- [ ] No PDPA violations: no keylogging, face ID, watermarking

Record build IDs (agent version, policy serial, commit SHA) for each run.
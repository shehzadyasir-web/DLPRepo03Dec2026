# Phase 1: enforcement actions and channels

SmartDLP maps competitor **allow / monitor / warn / block / quarantine** to this codebase as follows.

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

Enabling **enforce** mode per channel still requires the operations test → two-person approval flow (`docs/OPERATIONS.md`).
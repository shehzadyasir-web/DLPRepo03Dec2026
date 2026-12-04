# Phase 2 privacy defaults (PDPA)

Shadow copy, full-text search, and violation screenshots are **disabled by default** in `policies/default.yaml` channel options:

- `endpoint.shadow_copy_on_violation: false`
- `endpoint.screenshot_on_violation: false`
- `search.enabled: false` (console search API returns 403 until enabled)

Enabling them requires policy edit + approver activation. Access uses existing `evidence.reveal` / `evidence.content` with step-up MFA where configured. `GET /api/search?q=` also requires `evidence.reveal` and returns redacted snippets only until a per-incident reveal. Shadow copies are stored in `incident_shadow_copies` (Fernet, same key as incident evidence). No keystroke logging, face recognition, screen-photo detection, or watermarking.
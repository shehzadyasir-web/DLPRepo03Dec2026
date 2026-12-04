# VDI / non-persistent desktops (Citrix, AVD)

## Golden-image enrollment

1. Create an enrollment token labeled for the gold image (`device_group` e.g. `vdi-finance`).
2. Bake `DLP_VDI_MODE=1` and `DLP_GOLDEN_IMAGE_ID=<image-id>` into the image install script.
3. Run `dlp-agent install --enroll-token ... --vdi-mode --golden-image-id <image-id>` once per template capture.

## Agent ID deduplication

On each session boot the agent enrolls with the same `golden_image_id` and current `host` (machine name). The server **reuses** the stable `agent_id` bound to that pair instead of creating a new fleet row, so policy serial and incidents stay correlated with the gold image deployment.

Optional `session_id` (e.g. Citrix session key) is stored for audit only; it does not create a new agent row.

## Non-persistent behavior

- Policy bundle and credentials are local; refresh on heartbeat (same as physical PCs).
- Isolation and uninstall commands apply to the current session host name.
- **Not verified** on real Citrix/AVD tenants without owner-approved pilot.

## Environment

| Variable | Meaning |
|----------|---------|
| `DLP_VDI_MODE` | `1` enables VDI enroll payload |
| `DLP_GOLDEN_IMAGE_ID` | Stable image identifier (e.g. `fin-win11-2026q1`) |
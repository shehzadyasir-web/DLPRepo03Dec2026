# Console UI screenshots

Nightfall-inspired restyle (original DLP brand). Screenshots support PR review; they are not shipped in the product bundle.

| File | When |
|------|------|
| `before-overview.png` | Pre-restyle console (`3f80afd`, PR #9 head before restyle commit) |
| `after-overview.png` | Overview KPI band, severity donut, charts |
| `after-incidents-drawer.png` | Incidents list + investigation drawer (Summary / Findings) |
| `after-login.png` | Split login + MFA layout |
| `after-detection-builder.png` | Detection rules + custom rule slide-over |

Regenerate after shots: `DLP_UI_SNAPSHOT=1 python -m pytest tests/test_e2e_react_console_ui.py -q` (Chromium required).
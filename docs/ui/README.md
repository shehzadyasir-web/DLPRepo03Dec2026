# Console UI screenshots

Nightfall-inspired restyle (original DLP brand). Assets support PR review; they are not shipped in the product bundle.

| File | Page |
|------|------|
| `before-overview.png` | Pre-restyle baseline |
| `after-overview.png` | Overview (light) |
| `after-overview-dark.png` | Overview (dark) |
| `after-incidents-drawer.png` | Incidents + drawer (light) |
| `after-incidents-dark.png` | Incidents (dark) |
| `after-reports.png` | Reports |
| `after-policy.png` | Policies |
| `after-detection-builder.png` | Detection rules |
| `after-agents.png` | Agents |
| `after-connectors.png` | Connectors |
| `after-compliance.png` | Compliance (PCI tab) |
| `after-audit.png` | Audit |
| `after-users.png` | Users & MFA |
| `after-health.png` | Health |
| `after-login.png` | Login |

Regenerate:

```bash
DLP_UI_SNAPSHOT=1 python -m pytest tests/test_e2e_react_console_ui.py -q
```

Chromium required (`DLP_E2E_CHROME` or Playwright chromium on PATH).
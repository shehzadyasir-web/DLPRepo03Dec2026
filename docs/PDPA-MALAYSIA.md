# Malaysia Personal Data Protection Act (PDPA) evidence

The **Compliance** tab shows three separate frameworks for Malaysian fintech deployments:

| Framework | Module | Doc |
|---|---|---|
| **PDPA 2010** (Act 709), incl. 2024 breach-notification amendments | `dlp/pdpa.py` | This page |
| **BNM RMiT** (Risk Management in Technology) | `dlp/rmit.py` | [MALAYSIA-RMIT.md](MALAYSIA-RMIT.md) |
| **PCI DSS v4.0.1** | `dlp/pci.py` | [PCI-DSS.md](PCI-DSS.md) |

PDPA output is *application evidence* for an institution's privacy programme. It does not replace legal review, privacy notices, or the PDPC breach-notification process under the 2024 amendments.

## API

- `GET /api/compliance/pdpa` — requires `compliance.read`; respects channel scope like RMiT and PCI.
- `GET /api/compliance/pdpa.csv` — also requires `report.export`; audited as `report.export` / `pdpa-evidence.csv`.

## Policy tags

Optional `compliance:` entries on rules may reference PDPA sections (for example `PDPA-2010:s.9`) alongside existing PCI tags. See `policies/examples/malaysia-fintech.yaml`.

## What the DLP demonstrates

| PDPA theme | Application evidence (examples) |
|---|---|
| Security principle (s.9) | MFA, RBAC, encrypted evidence, channel policy metadata |
| Retention (s.10) | `pci.min_incident_retention_days`, optional `evidence.days` |
| Sensitive personal data (s.40) | MyKad and related identifier rules in scope |
| Data breach (s.44A, 2024) | SIEM/webhook/e-mail notifier status; open critical incidents; PCI 12.10.7 workflow for PAN |

Institution verification covers notices, lawful basis, breach playbooks (including 72-hour PDPC notification where applicable), and cross-border transfer safeguards.
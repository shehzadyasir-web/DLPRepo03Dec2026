# Bank Negara Malaysia RMiT evidence

Open **Compliance** in the console to review RMiT evidence, **Malaysia PDPA** evidence ([PDPA-MALAYSIA.md](PDPA-MALAYSIA.md)), and PCI DSS v4.0.1. The RMiT report covers selected requirements from the September 2026 edition. NIST CSF 2.0 and PCI DSS references identify related outcomes and controls. Each framework has its own scope and assessment criteria. [BNM RMiT, Appendix 5 Part B](https://www.bnm.gov.my/media/zkjpfwdh/pd-rmit-sep26.pdf#page=52) · [PCI DSS v4.0.1](https://blog.pcisecuritystandards.org/just-published-pci-dss-v4-0-1) · [NIST CSF 2.0](https://www.nist.gov/publications/nist-cybersecurity-framework-csf-20)

| RMiT reference | Application evidence | Institution verification |
| --- | --- | --- |
| Appendix 5 B.1 | The PCI report describes how the system handles its own PAN evidence. | Verify protection of stored personal and transaction data across databases, backups and other stores. |
| Appendix 5 B.2 | The report shows configured channel modes, enabled rule counts and policy freshness. | Inventory applications and data states. Test enforcement and alert delivery at each relevant access point with synthetic data. |
| Appendix 5 B.3 | The report identifies the operational evidence needed for data removal. | Verify sanitisation and retain disposal records. |
| Appendix 5 B.4 | The report counts active rules referencing the existing MyKad detector in the user's channel scope. | Verify discovery coverage, data ownership, classification and third-party agreements. |
| Appendix 12 §11.1.2 | The report includes the reference for designated NCII entities. | Confirm designation and validate DLP deployment, operation and maintenance for the designated environment. |

For the NCII provision, consult the applicability and implementation requirements in Appendix 12. [BNM RMiT, Appendix 12](https://www.bnm.gov.my/media/zkjpfwdh/pd-rmit-sep26.pdf#page=95)

`GET /api/compliance/rmit` requires `compliance.read`. The CSV endpoint at `/api/compliance/rmit.csv` also requires `report.export` and records an audit event. Both reports use the caller's channel scope and distinguish current, cached and unavailable policy. Channel mode records intended operation. Verify actual coverage with the deployed agent, extension or connector. RMiT output contains policy metadata and control descriptions.

The server and console update require the existing Python and JavaScript stack and no database migration. To roll back, redeploy the previous server and console together.

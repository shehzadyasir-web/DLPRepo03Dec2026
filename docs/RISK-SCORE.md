# Organisation risk score (console Overview)

The console **Overview** shows a 0–100 **organisation risk score** (gauge / half-donut), compliance rings, and industry-style KPIs. Scores are computed on each API call; a **daily snapshot** powers trends and delta badges.

## Formula

Seven weighted components (each 0–100):

| Component | Meaning | Default weight (`DLP_RISK_WEIGHTS`) |
|-----------|---------|-------------------------------------|
| `open_severity` | Open / in-progress incidents by severity | 0.22 |
| `critical_age` | Mean age (hours) of open critical incidents (7d → 100) | 0.14 |
| `would_block` | Monitor-mode would-have-blocked/quarantined (30d) | 0.12 |
| `data_exposure` | Sensitive-data incidents (PAN/SAD/rules match) in 30d | 0.14 |
| `agents_unhealthy` | Stale + policy-stale agents vs active | 0.13 |
| `mfa_gap` | Console users without MFA | 0.10 |
| `compliance_fail` | PCI FAIL/ACTION mix | 0.15 |

\[
\text{risk} = \min\left(100,\ \sum_k \text{component}_k \times \text{weight}_k\right)
\]

Severity points: critical 100, high 70, medium 40, low 15. Open-severity capped with `min(100, sum(points)/2)`.

## Organisation bands

| Score | Band |
|-------|------|
| 0–39 | low |
| 40–69 | medium |
| 70–89 | high |
| 90–100 | critical |

## Adaptive levels (users / endpoints)

Purview / Forcepoint-style labels on **per-user** and **per-endpoint** scores (same 0–100 entity score):

| Entity score | Level |
|--------------|-------|
| 70–100 | elevated |
| 40–69 | moderate |
| 0–39 | minor |

Entity lists include a 7-day **sparkline** of daily entity scores.

## Configuration

```bash
export DLP_RISK_WEIGHTS='{"open_severity":0.35,"data_exposure":0.20}'
```

## APIs

| Endpoint | Permission | Contents |
|----------|------------|----------|
| `GET /api/overview/risk?days=7\|30\|90` | `incident.read` | Score, band, components, deltas, trend, top risky users/endpoints |
| `GET /api/overview/compliance-rate?days=…` | `compliance.read` | PCI / RMiT / PDPA rings, overall %, trend |
| `GET /api/overview/kpis` | `incident.read` | MTTR/MTTC, action split, by channel, by data type, FP rate, top policies, policy/MFA % |

## Snapshots

`overview_daily_snapshots`: `day`, `risk_score`, `risk_components_json`, `compliance_json`, `recorded_at`.

## Go parity (`dlpd`)

Same paths on the Go management API. SQL-backed components align with Flask; PCI/RMiT/PDPA rings and some KPI fields may be richer on Flask until the compliance port completes. Parity tests: `tests/test_dlpd_contract_parity.py`.
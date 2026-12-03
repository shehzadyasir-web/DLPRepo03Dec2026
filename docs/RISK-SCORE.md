# Organisation risk score (console Overview)

The console **Overview** shows a 0–100 **organisation risk score** with band, trend, and contributing factors. The score is computed server-side on every `GET /api/overview/risk` call and a **daily snapshot** is stored for trend and delta badges.

## Formula

The score is a weighted blend of six component values (each 0–100):

| Component | Meaning | Default weight (`DLP_RISK_WEIGHTS`) |
|-----------|---------|-------------------------------------|
| `open_severity` | Open / in-progress incidents weighted by severity | 0.28 |
| `critical_age` | Mean age (hours) of open critical incidents, capped at 7 days → 100 | 0.18 |
| `would_block` | Monitor-mode “would have blocked/quarantined” volume (30d reports), scaled | 0.15 |
| `agents_unhealthy` | Stale + policy-stale agents as % of active agents | 0.15 |
| `mfa_gap` | Console users without MFA enrolled | 0.12 |
| `compliance_fail` | PCI control FAIL/ACTION mix from live compliance report | 0.12 |

**Score:**

\[
\text{risk} = \min\left(100,\ \sum_k \text{component}_k \times \text{weight}_k\right)
\]

Severity points for incident-weighted components: critical 100, high 70, medium 40, low 15. Open-severity component is capped: `min(100, sum(severity_points × count) / 2)`.

## Bands

| Score | Band |
|-------|------|
| 0–24 | low |
| 25–49 | medium |
| 50–74 | high |
| 75–100 | critical |

## Configuration

Set **`DLP_RISK_WEIGHTS`** to a JSON object with any subset of the six keys above (others keep defaults). Example:

```bash
export DLP_RISK_WEIGHTS='{"open_severity":0.4,"agents_unhealthy":0.2}'
```

## APIs

- `GET /api/overview/risk?days=7|30|90` — requires `incident.read`. Returns `score`, `band`, `weights`, `components`, `delta_7d`, `delta_30d`, `trend`, `top_risky_users`, `top_risky_endpoints`, and extra KPIs (`mttr_hours`, `mttc_hours`, action split, incidents by channel, policy/MFA coverage).
- `GET /api/overview/compliance-rate?days=7|30|90` — requires `compliance.read`. Per-framework rings (PCI DSS, BNM RMiT, PDPA), `overall_pct`, and compliance trend from daily snapshots.

## Snapshots

Table `overview_daily_snapshots` stores one row per UTC day: `risk_score`, `risk_components_json`, `compliance_json`, `recorded_at`. Trends and deltas read from this table.

## Go parity (`dlpd`)

The Go management service exposes the same paths. Core SQL-backed components match Flask; PCI/RMiT/PDPA framework breakdown on Go may lag until full compliance port—use Flask when `DLP_GO_API_URL` is not set. Subset parity is tested in `tests/test_dlpd_contract_parity.py`.
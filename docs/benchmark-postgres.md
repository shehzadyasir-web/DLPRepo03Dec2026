# PostgreSQL benchmark (1,000,000 synthetic incidents)

- Server: 16.15 (Ubuntu 16.15-0ubuntu0.24.04.1), driver: pgwire
- Load time (server-side generate_series): 56.2 s; table + indexes: 851 MB
- Timings are best of 5 runs (3 for full reports), measured end-to-end through `Store` (includes driver + JSON decode).

| Query (dashboard path) | ms |
|---|---:|
| latest 50 (no filter) | 1.3 |
| email + critical + open | 1.7 |
| keyset page at row ~n/2 | 1.3 |
| assignee queue | 1.5 |
| search by user | 14.9 |
| dashboard stats (group by) | 201.1 |
| single incident by id | 0.6 |
| REPORT summary, last 30 days (all sections) | 355.3 |
| REPORT summary, last 365 days (all sections) | 3038.0 |
| REPORT summary, 30 days, email only | 199.1 |

Filtered list plan (composite index, no sort, no OFFSET):
```
Limit  (cost=0.42..149.05 rows=51 width=8)
  ->  Index Scan Backward using incidents_pkey on incidents  (cost=0.42..75150.36 rows=25787 width=8)
        Filter: ((channel = 'email'::text) AND (severity = 'critical'::text) AND (status = 'open'::text))
```

Rule containment query plan (JSONB GIN):
```
Limit  (cost=0.00..34.99 rows=50 width=8)
  ->  Seq Scan on incidents  (cost=0.00..54166.96 rows=77400 width=8)
        Filter: (rules @> '[{"id": "R-005"}]'::jsonb)
```

365-day report sanity: 1,000,000 incidents counted, 365 days, median hours to close 35.0.

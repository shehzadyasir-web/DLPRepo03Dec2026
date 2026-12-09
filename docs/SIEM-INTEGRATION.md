# SIEM integration guide

**DataWarden** ships a **vendor-neutral SIEM forwarder** that sends **hash-chained audit log entries** and **redacted DLP incidents** to one or more destinations. Each destination has its own transport, format, filters, rate limit, disk-backed retry queue, and delivery health (Health page + PCI 10.3.3).

Configure destinations in the console under **Admin → SIEM** (admin role, MFA step-up for changes). Production **secrets are not stored in the database** — set an environment variable and reference its name in `auth_secret_env`.

## Transports

| Transport | Use case |
|-----------|----------|
| `syslog_udp` / `syslog_tcp` / `syslog_tls` | Wazuh, QRadar, ArcSight, LogRhythm, FortiSIEM, generic collectors |
| `https_webhook` | JSON batch POST with optional `Authorization` header |
| `splunk_hec` | Splunk HTTP Event Collector |
| `elastic_bulk` | Elastic / OpenSearch `_bulk` NDJSON |
| `azure_log_ingestion` | Microsoft Sentinel Logs Ingestion API (DCE + DCR) |
| `file` | JSON-lines file for Fluent Bit, Vector, OTel Collector, or Wazuh agent |

TCP/TLS syslog uses **RFC 6587 octet counting** (and optional **RFC 3164** via `syslog_rfc`). Formats: **CEF**, **LEEF 2.0**, **RFC5424 structured data**, **JSON (ECS-aligned)**.

## Environment bootstrap (optional)

For single-destination demos or GitOps:

- `DLP_AUDIT_FORWARD_URL` — HTTPS JSON webhook (audit only)
- `DLP_SIEM_SYSLOG` + `DLP_SIEM_FORMAT` — syslog (incidents; add `DLP_SIEM_AUDIT=1` for audit too)

These create read-only `env-*` rows on first startup.

**Development demo:** `load-fixtures` with `compliance_demo: true` registers a **file** destination writing to `data/siem-compliance-demo.jsonl` and delivers a test audit event so PCI **10.3.3** can show recent delivery without faking scores.

## Wazuh

1. Add preset **Wazuh — syslog JSON** (TCP 601 or your syslog input).
2. Copy `config/siem/wazuh/local_decoder.xml` and `local_rules.xml` into the manager `etc/decoders` / `etc/rules` (or equivalent).
3. Ensure the manager receives RFC5424; ECS JSON is in the syslog MSG payload.
4. Optionally use the **file** preset and point a Wazuh `localfile` agent module at `siem-compliance-demo.jsonl` in lab.

## IBM QRadar

### Ingestion

1. Add preset **QRadar — LEEF over syslog TLS** (`tls://your-console-relay:6514`).
2. Install your issuing CA on the DLP host (`tls_ca_file`) and on QRadar if you terminate TLS on a relay.
3. Prefer **LEEF 2.0** for QRadar DSM mapping; **CEF** preset works with the **ArcSight CEF** DSM family if LEEF is unavailable.

### Log source and DSM

1. **Log source type:** Universal LEEF (LEEF) or Universal DSM (CEF).
2. **Protocol:** Syslog over TLS (TCP 6514).
3. **DSM:** If no built-in DSM matches, create a **custom DSM** or use Universal LEEF and map properties below.
4. **Coalescing:** Key on `incidentId` (LEEF) or `externalId` (CEF) to avoid duplicate offenses from retries.

### Custom property mapping (examples)

| QRadar property | LEEF field | CEF extension |
|-----------------|----------|---------------|
| Username | `usrName` | `suser` |
| Source IP (audit) | `src` | `src` |
| Destination | `dst` | `dhost` |
| DLP incident ID | `incidentId` | `externalId` |
| Policy / rule | `policy` / `policyName` | `cs1` (rules) |
| Data types | `dataTypes` | `cs2` |
| Channel | `cat` | `cat` |
| Severity | `sev` | CEF severity integer |

Enable **payload capture** only in lab; production payloads are metadata-only (no PAN/content).

## Splunk

### HEC

1. Enable HTTP Event Collector on indexers/HFs; create a token with `write` on index `dlp`.
2. Set `DLP_SPLUNK_HEC_TOKEN` in your secret manager; reference it in the destination `auth_secret_env`.
3. Add preset **Splunk HEC**; set `splunk_index` and `splunk_sourcetype` (default `smartdlp`).

### Sourcetype / props (example)

See `config/siem/splunk-smartdlp.props.example`:

```ini
[smartdlp]
SHOULD_LINEMERGE = false
LINE_BREAKER = ([\r\n]+)
TIME_PREFIX = "@timestamp":"
TIME_FORMAT = %Y-%m-%dT%H:%M:%S.%3N
KV_MODE = json
INDEXED_EXTRACTIONS = json
```

For CEF/LEEF over syslog, use a **syslog**-style sourcetype and `REPORT-cef` / `LEEF-HEADER` transforms as in the example file.

## Elastic / OpenSearch

1. Create API key; set `DLP_ELASTIC_API_KEY`.
2. Add **Elastic bulk** preset; apply ingest pipeline in `config/siem/elastic-ingest-pipeline.json`.
3. Index pattern: `logs-dlp-*` on `event.dataset` (`dlp.incident`, `dlp.audit`).

## Microsoft Sentinel

### DCE / DCR

1. Create a **Data Collection Endpoint** (DCE) and a **Data Collection Rule** (DCR) with a custom stream (e.g. `Custom-DLPLogs`).
2. Sample DCR fragment: `config/siem/sentinel-dcr-sample.json` (replace endpoint IDs and stream name).
3. Set `DLP_AZURE_INGEST_TOKEN` (Entra app / managed identity bearer) in `auth_secret_env`.
4. Add preset **Microsoft Sentinel — Logs Ingestion API**.

### Sample KQL

```kusto
DLPLogs
| where TimeGenerated > ago(24h)
| extend dataset = tostring(event.dataset)
| where dataset in ("dlp.incident", "dlp.audit")
| summarize Events=count() by dataset, user=tostring(user.name), channel=tostring(labels.channel)
| order by Events desc
```

Map incoming JSON to columns in the DCR transformation (ECS field names from the forwarder).

## Vendor and product fields (rebrand)

| Format | Previous | Current |
|--------|----------|---------|
| LEEF | `DLPPrototype\|SmartDLP` | `CyMax\|DataWarden` |
| CEF | `DLPPrototype\|DLP Console` | `CyMax\|DataWarden` |
| Splunk HEC `sourcetype` | `smartdlp` (legacy alias) | `datawarden` (preset default) |

Existing Splunk searches and QRadar LEEF property mappings that reference **SmartDLP**, **DLP Console**, or sourcetype **smartdlp** keep working if you leave the legacy alias in `props.conf` (see `config/siem/splunk-datawarden.props.example`). Update correlation rules to the new values on your own schedule — delivery changed in one release, not silently.

## ArcSight, LogRhythm, FortiSIEM (generic CEF)

1. Use preset **ArcSight / generic — CEF syslog TCP** (or TLS with `syslog_tls`).
2. **ArcSight:** Logger or ESM syslog smart connector; CEF device product **DataWarden** (vendor **CyMax**), signature from matched rule id.
3. **LogRhythm:** Syslog system monitor + CEF parser; map `externalId` to DLP incident id in AI Engine rules.
4. **FortiSIEM:** Add device type **Generic CEF**, syslog port 514/6514; use performance/event rules on `cs2` (data types) and `cat` (channel).
5. Enable **mTLS** on collectors using `tls_cert_file` / `tls_key_file` when the SIEM requires client authentication.

All three support **TCP/TLS syslog** with octet framing; avoid UDP for audit-heavy streams.

## PCI 10.3.3

Compliance scores **PASS** when at least one enabled destination has a **successful delivery within the last five minutes** (Health → SIEM forward / per-destination table). Demo fixtures seed the file collector via `load-fixtures`.

## Testing

- Per-destination **Send test** in the console (audited).
- `python scripts/audit_collector.py` — minimal HTTP ingest for lab.
- Unit/integration: `tests/test_siem_*.py`.

**Wazuh / QRadar Community Edition** containers were **not** run in CI (image size); validate against your lab managers using the presets above.
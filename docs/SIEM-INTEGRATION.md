# SIEM integration guide

SmartDLP ships a **vendor-neutral SIEM forwarder** that sends **hash-chained audit log entries** and **redacted DLP incidents** to one or more destinations. Each destination has its own transport, format, filters, rate limit, disk-backed retry queue, and delivery health (Health page + PCI 10.3.3).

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

TCP/TLS syslog uses **RFC 6587 octet counting**. Formats: **CEF**, **LEEF 2.0**, **RFC5424 structured data**, **JSON (ECS-aligned)**.

## Environment bootstrap (optional)

For single-destination demos or GitOps:

- `DLP_AUDIT_FORWARD_URL` — HTTPS JSON webhook (audit only)
- `DLP_SIEM_SYSLOG` + `DLP_SIEM_FORMAT` — syslog (incidents; add `DLP_SIEM_AUDIT=1` for audit too)

These create read-only `env-*` rows on first startup.

## Wazuh

1. Add preset **Wazuh — syslog JSON** (TCP 601 or your syslog input).
2. Copy decoder/rules from `config/siem/wazuh/` into the manager.
3. Ensure manager receives RFC5424; JSON body is in the syslog MSG.

## IBM QRadar

1. Add preset **QRadar — LEEF over syslog TLS** (port 6514).
2. Log source type: **Universal LEEF**; configure TLS with your CA (`tls_ca_file`).
3. Map custom properties from LEEF keys (`incidentId`, `policy`, `dataTypes`, `usrName`).

## Splunk

1. Enable HEC; set `DLP_SPLUNK_HEC_TOKEN` in the secret manager.
2. Add **Splunk HEC** preset; tune `splunk_index` and `splunk_sourcetype`.
3. Optional `props.conf` / `transforms.conf` or sourcetype `smartdlp` with JSON extractions.

## Elastic / OpenSearch

1. Create API key; set `DLP_ELASTIC_API_KEY`.
2. Add **Elastic bulk** preset; create ingest pipeline (example in `config/siem/elastic-ingest-pipeline.json`).
3. Index pattern: `logs-dlp-*` on `event.dataset`.

## Microsoft Sentinel

1. Create DCE + DCR for custom table `DLPLogs`; set `DLP_AZURE_INGEST_TOKEN`.
2. Add **Sentinel DCR** preset with your DCE URL and rule ID.
3. Sample KQL: `DLPLogs | where event.dataset == "dlp.incident" | summarize count() by user.name, labels.channel`

## Generic (ArcSight, LogRhythm, FortiSIEM)

Use **CEF syslog TCP** preset. Point to your collector VIP; enable TLS/mTLS via `tls_ca_file`, `tls_cert_file`, `tls_key_file`.

## PCI 10.3.3

Compliance scores **PASS** when at least one destination is enabled and a delivery succeeded within the last five minutes (Health → SIEM forward).

## Testing

- Per-destination **Send test** in the console (audited).
- Local receivers: `python scripts/audit_collector.py` or unit tests in `tests/test_siem_*.py`.

Wazuh / QRadar Community Edition containers were **not** run in CI (image weight); use the presets against your lab manager.
"""Built-in SIEM destination presets (no secrets)."""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PRESET_DIR = ROOT / "config" / "siem-presets"


def load_presets() -> list[dict]:
    builtins = [
        {
            "id": "wazuh-syslog-json",
            "vendor": "Wazuh",
            "title": "Wazuh — syslog JSON",
            "description": "UDP/TCP syslog with ECS JSON; pair with decoder in config/siem/wazuh/",
            "config": {
                "transport": "syslog_tcp",
                "format": "json_ecs",
                "url": "tcp://wazuh-manager:601",
                "syslog_rfc": "5424",
                "filters": {"kinds": ["audit", "incident"], "min_severity": "low"},
            },
        },
        {
            "id": "qradar-leef-tls",
            "vendor": "IBM QRadar",
            "title": "QRadar — LEEF over syslog TLS",
            "description": "LEEF 2.0 on tcp syslog TLS port 6514; map custom properties from LEEF attributes.",
            "config": {
                "transport": "syslog_tls",
                "format": "leef",
                "url": "tls://qradar.example:6514",
                "syslog_rfc": "5424",
                "tls_ca_file": "/etc/ssl/certs/ca.pem",
                "filters": {"kinds": ["audit", "incident"], "min_severity": "medium"},
            },
        },
        {
            "id": "splunk-hec",
            "vendor": "Splunk",
            "title": "Splunk — HTTP Event Collector",
            "description": "HEC JSON events; set auth_secret_env to your HEC token env var name.",
            "config": {
                "transport": "splunk_hec",
                "format": "json_ecs",
                "url": "https://splunk.example:8088",
                "auth_secret_env": "DLP_SPLUNK_HEC_TOKEN",
                "splunk_index": "dlp",
                "splunk_sourcetype": "datawarden",
                "filters": {"kinds": ["audit", "incident"], "min_severity": "low"},
            },
        },
        {
            "id": "elastic-bulk",
            "vendor": "Elastic",
            "title": "Elastic / OpenSearch — bulk index",
            "description": "ECS JSON documents via _bulk API.",
            "config": {
                "transport": "elastic_bulk",
                "format": "json_ecs",
                "url": "https://elastic.example:9200",
                "auth_secret_env": "DLP_ELASTIC_API_KEY",
                "elastic_index": "logs-dlp-default",
                "filters": {"kinds": ["audit", "incident"], "min_severity": "low"},
            },
        },
        {
            "id": "sentinel-dcr",
            "vendor": "Microsoft Sentinel",
            "title": "Microsoft Sentinel — Logs Ingestion API",
            "description": "Custom table via DCE/DCR; bearer token in auth_secret_env.",
            "config": {
                "transport": "azure_log_ingestion",
                "format": "json_ecs",
                "azure_dce_url": "https://dce-example.eastus-1.ingest.monitor.azure.com",
                "azure_dcr_rule_id": "dcr-xxxxxxxx",
                "auth_secret_env": "DLP_AZURE_INGEST_TOKEN",
                "filters": {"kinds": ["audit", "incident"], "min_severity": "low"},
            },
        },
        {
            "id": "generic-cef-tcp",
            "vendor": "Generic",
            "title": "ArcSight / generic — CEF syslog TCP",
            "description": "CEF over RFC5424 syslog TCP (ArcSight, LogRhythm, FortiSIEM collectors).",
            "config": {
                "transport": "syslog_tcp",
                "format": "cef",
                "url": "tcp://siem-collector:514",
                "syslog_rfc": "5424",
                "filters": {"kinds": ["audit", "incident"], "min_severity": "low"},
            },
        },
        {
            "id": "file-jsonl",
            "vendor": "Generic",
            "title": "File JSON-lines (Fluent Bit / Vector / OTel)",
            "description": "Append ECS JSON lines for a local agent shipper.",
            "config": {
                "transport": "file",
                "format": "json_ecs",
                "file_path": "/var/log/dlp/siem-events.jsonl",
                "filters": {"kinds": ["audit", "incident"], "min_severity": "low"},
            },
        },
    ]
    if PRESET_DIR.is_dir():
        for p in sorted(PRESET_DIR.glob("*.json")):
            try:
                builtins.append(json.loads(p.read_text()))
            except (json.JSONDecodeError, OSError):
                continue
    return builtins
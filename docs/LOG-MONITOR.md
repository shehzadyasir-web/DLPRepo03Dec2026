# Log file monitoring (PCI 10.x / 3.x)

Policy: `endpoint.log_monitor` in `policies/default.yaml` (off by default, PDPA-safe).

- **Sensitive data in logs:** incremental tail with saved offset (`logwatch.json` on agents, `log_monitor.json` on the server), rotation/truncation handling, 256 KiB IO budget per wake.
- **Integrity:** inode/size checks; Windows Event ID 1102/104 via agent hook (`DLPAGENT_SIM_WINLOG_CLEAR=1` in CI simulation).
- **Incidents:** `log_sensitive_data` with masked line evidence; console filter **Sensitive data in logs** (`event_type=log_sensitive_data`).
- **PCI evidence:** `dlp/pci.py` maps live incident/tamper counts (no hardcoded PASS for log review).

Benchmark: `scripts/measure_logwatch.sh` (~100 MB/hour append while tailing).
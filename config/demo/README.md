# Compliance demo helpers (optional)

These are **not** required for production. They help a local console show honest PCI/RMiT PASS rows.

## Audit forwarding (PCI 10.3.3)

Development mode starts an embedded collector automatically and sets `DLP_AUDIT_FORWARD_URL` unless you override it.

Optional external collector:

```bash
python3 scripts/audit_collector.py --port 8765
export DLP_AUDIT_FORWARD_URL=http://127.0.0.1:8765/ingest
python3 run.py
```

## Evidence key custody (PCI 3.6.1)

Production should use `DLP_EVIDENCE_KEYS_FROM` (Vault KV, Azure Key Vault, or AWS Secrets Manager).

For local demos without a vault, inject Fernet keys via `DLP_EVIDENCE_KEYS` (not the default `data/evidence.key` file) so the scorer sees environment-managed keys.

Example:

```bash
export DLP_EVIDENCE_KEYS="$(python3 -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')"
python3 run.py
```

Optional custody metadata (when using a real vault transit key):

```json
{
  "provider": "vault-transit",
  "key_id": "dlp-evidence",
  "rotated_at": "2026-06-01",
  "verified_at": "2026-12-01T00:00:00Z"
}
```

Save as `data/evidence_key_custody.json` after configuring `DLP_EVIDENCE_KEYS_FROM`.
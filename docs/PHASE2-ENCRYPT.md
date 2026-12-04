# Phase 2: encryption on egress

When a rule action is **`encrypt`**, connectors transform sensitive payloads before the transfer completes (simulated on network/email/cloud; endpoint agent reports `encrypt` outcome where supported).

## Key material

| Variable | Format |
|----------|--------|
| `DLP_EGRESS_ENCRYPT_KEY` | 64-char hex (32 bytes), `base64:` + standard base64, or passphrase (SHA-256 derived) |

Production: replace with KMS envelope encryption; never log key values.

## On-disk / wire format

`DLPE1` || 12-byte nonce || AES-256-GCM ciphertext (includes tag). Metadata logged in incident notes only.
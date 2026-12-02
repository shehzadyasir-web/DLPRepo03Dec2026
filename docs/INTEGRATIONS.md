# Integrations: interfaces, synthetic stand-ins, and the production path

Every connector implements `dlp.connectors.base.Connector`:

```python
ingest(raw) -> list[DlpEvent]     # normalize native telemetry (raises ConnectorUnavailable when down)
enforce(decision) -> EnforcementResult   # SIMULATED in the prototype - never calls out
health() -> HealthStatus
capabilities: dict                # observe / inspect / block / cannot -> feeds the coverage matrix
```

Events reach the system through `POST /api/ingest/<channel>` with the `ingest_service` role. Network and
endpoint channels take JSON Lines; email takes `{"items": [{"envelope": {...}, "message_b64": "..."}]}`.

## Network

| Native input (prototype fixture) | Production source | Mapping notes |
|---|---|---|
| `source: proxy`: `url, host, method, bytes_out, tls_inspected, body, filename, labels` | ICAP REQMOD (uploads) and RESPMOD (downloads) from the proxy/SWG (body), plus access logs (W3C/LEEF) | `tls_inspected=false` produces `visibility=uninspectable` with reason. User from proxy auth, or IP to user via `fixtures/identity/ip_user_map.json` (production: DHCP/VPN/NAC logs). Local lab: `python -m dlp.cli icap-lab` (mock proxy, synthetic hosts only) |
| `source: firewall`: `dst_ip, dst_host, dst_port, proto, bytes_out` | Firewall syslog/API | UDP/443 produces uninspectable (QUIC) |
| `source: dns`: `query, qtype` | dnstap / resolver logs | Tunnelling heuristic: subdomain ≥ 40 chars and Shannon entropy ≥ 3.5 |
| `source: netflow`: `dst_host, bytes_out, duration_s` | IPFIX / VPC flow logs | Metadata-only volume rules |

**Local lab (mock proxy, not a real gateway):**

```bash
python -m dlp.cli icap-lab                  # one-shot REQMOD + RESPMOD with a synthetic Visa test PAN
python -m dlp.cli icap-lab --serve          # mock HTTP proxy on 127.0.0.1:13128; curl -x 127.0.0.1:13128 http://lab.example/pan
docker compose -f docker/icap-lab.yml up --abort-on-container-exit
python -m dlp.cli icap-server               # ICAP listener for a proxy to attach; monitor-only unless DLP_ICAP_ENFORCE=1
```

The lab never inspects live traffic and does not set `DLP_ICAP_ENFORCE`. A real Squid/Zscaler/Netskope is still
**Blocked** (needs owner approval).

**Production enforcement:** an ICAP server that returns 403 for `effective_action=block`. It must return
within the proxy's ICAP timeout, so set an explicit fail-open or fail-closed choice in the proxy.

For URL-encoded HTTP form requests, the ICAP server decodes plus signs and
percent escapes once before UTF-8 content inspection. This applies to REQMOD
with the form media type and identity content encoding. The proxy forwards
the original bytes on an allow. Start the updated server in monitor mode and
review the new matches. Exercise a sensitive and a clean form against a test
receiver before enabling the network policy through dry-run and approval.
To stop inline blocking, restart the ICAP service with `DLP_ICAP_ENFORCE=0`.
To restore the previous inspection behavior, redeploy the previous server build.
This change requires no database migration or endpoint update.

## Email

| Prototype input | Production source |
|---|---|
| Raw RFC 5322 bytes + envelope `{message_id, ts, sender, recipients[], groups?}` | **M365:** Exchange transport rule routing external mail through a DLP connector, or journaling plus Graph for monitor-only. **Google Workspace:** content compliance routing to an SMTP relay. **On-prem:** Postfix `content_filter` / milter, Proofpoint or Mimecast APIs |

Recipients come from the **envelope** because Bcc never appears in headers. Fixture E-009 covers this.
Groups come from a JSON dump (`fixtures/identity/directory.json`) and an optional SCIM-shaped file
(`DLP_SCIM_FILE`). Mapped onto existing RBAC subjects. **Not** live Entra ID / Okta / SCIM sync.

**Production enforcement:** the milter or transport hook returns 5xx (reject) or routes to a quarantine
mailbox; alert is X-header plus pass. Mail is store-and-forward, so a gateway outage queues mail (it fails
closed by nature).

## Endpoint

| Prototype input | Production source |
|---|---|
| `type: device_mount`: `device{vid,pid,serial,vendor,product,kind}`, `os, host, user` | Defender for Endpoint `DeviceEvents` (UsbDriveMounted / PnpDeviceConnected); Jamf Protect / macOS EndpointSecurity; Linux udev plus osquery `usb_devices` |
| `type: file_copy`: `dst_path, size, sha256, content?, labels[], encrypted` | Purview Endpoint DLP / MDE `FileCreated` on removable volumes; macOS ES `NOTIFY_CLOSE` with a removable `f_mntonname`; Linux fanotify/auditd watch on `/media` |

The device allowlist is `org.approved_devices` (VID/PID/serial, optionally per user). Production
enforcement means pushing the same list to device control (MDE Device Control policy, Jamf, USBGuard rules).

## Cloud (SaaS + object storage)

Collectors normalize provider activity into the records described in `dlp/connectors/cloud.py` and post them
to `POST /api/ingest/cloud` (JSON Lines) with an `ingest_service` token. One collector per provider and tenant
or account. The provider table in docs/COVERAGE.md lists the APIs and permissions. Start every provider with
**read-only scopes** (monitor mode). Grant write scopes (`Sites.ReadWrite.All`, `drive`, `discovery:write`,
`PutBucketPublicAccessBlock`, ...) only when cloud enforcement is approved, and keep the collector's
credentials in the same cloud secret manager as the app's secrets.

| Record field | M365 | Google Drive | Box | Slack | S3 | Azure Blob | GCS | OSS |
|---|---|---|---|---|---|---|---|---|
| operation=upload | FileUploaded | create / upload | UPLOAD | file_shared (own) | | | | |
| operation=share | SharingSet, AnonymousLinkCreated, AddedToSecureLink | change_user_access / change_document_visibility | SHARE, COLLABORATION_INVITE | file_shared to Slack Connect | | | | |
| operation=download | FileDownloaded (+ device compliance from Entra sign-in) | download | DOWNLOAD | | | | | |
| object_created / object_scan | | | | | ObjectCreated / Macie | BlobCreated / Defender | OBJECT_FINALIZE / SDP | PutObject / DSC |
| exposure_change | | | | | PutBucketPolicy, PutPublicAccessBlock | container access level, allowBlobPublicAccess | setIamPolicy (allUsers), PAP | PutBucketAcl, PutBucketPolicy |

## Identity

The prototype uses hashed bearer tokens in `config/users.yaml`. Console sign-in is local accounts (password +
TOTP) and/or OIDC SSO (see docs/CLOUD.md section 5). Static tokens remain for service accounts.

**Directory file (policy groups):** `python -m dlp.cli load-directory` / `DLP_DIRECTORY_FILE` (JSON) and
optional `DLP_SCIM_FILE` (SCIM 2.0 ListResponse of User and Group resources). Group names map onto existing
DLP roles via `DLP_DIRECTORY_ROLE_MAP`. This is a file loader, **not** live directory sync. Applying mapped
roles onto matching console accounts is `user.manage` + step-up + reason + audit; it does not create logins.

## Approval checklist before any production step

| Step | Approval needed from | Notes |
|---|---|---|
| Read production logs (proxy, firewall, DNS, flow) | Network/SecOps owner, privacy/DPO | Data minimization: forward only egress events |
| TLS inspection for content | CISO, Legal/DPO, Works Council/HR where applicable | Bypass categories: banking, health, personal webmail as policy decides |
| Mail gateway hook / journaling | Messaging owner, Legal | Start with a monitor-only journal copy |
| Endpoint agent / device-control deployment | Endpoint owner, change board | Pilot ring first, then broader rings |
| Enable enforcement on any channel | Policy approver (two-person rule) **and** business owner | Use the dry-run diff as the change record |
| Real exact-data-match datasets | Data owner | Ship salted hashes only. Rotate the salt |
| Connect SaaS tenants / cloud accounts (read scopes) | Tenant/global admin, CISO, DPO | Admin consent per provider. Content inspection of user files needs a privacy assessment |
| Cloud remediation (write scopes) | Two-person policy approval **and** tenant owner | Start with link revocation on anyone-links. Notify users |

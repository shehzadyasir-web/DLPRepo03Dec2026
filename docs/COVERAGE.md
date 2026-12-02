# Coverage matrix

**Legend.** *Observe* = the transfer is seen (who, where, how much). *Inspect* = the content is read and
classified. *Block* = an enforcement point can stop it. In the prototype every "block" is **simulated**.

## Summary by channel

| Channel | Prototype can observe | Prototype can inspect | Prototype can block (simulated) | Production integration required | Permissions / approvals required |
|---|---|---|---|---|---|
| **Network: proxy / SWG** | HTTP(S) requests: user, URL, method, bytes out | Request and response bodies **only where TLS is decrypted** and the body is passed via ICAP REQMOD (uploads) or RESPMOD (downloads). Local mock-proxy lab: `python -m dlp.cli icap-lab` | Request/response deny (ICAP 403 / SWG policy); lab is monitor-only | Forward proxy or SWG with TLS inspection and ICAP (Squid+c-icap, Zscaler, Netskope, Palo Alto, Blue Coat), or a vendor DLP API. Real proxy **Blocked** | Proxy admin; TLS inspection CA deployed to managed devices; privacy/legal sign-off for decryption; bypass list for banking/health categories |
| **Network: firewall** | Sessions: src/dst, port, protocol, bytes; flags QUIC (UDP/443) as uninspectable | No | No (an IP/domain deny via the firewall API is possible but outside DLP scope) | Syslog/API feed (Palo Alto, Fortinet, Check Point, pfSense) | Read-only log export |
| **Network: DNS** | Queries per client; long, high-entropy subdomain heuristic for tunnelling | Query names only | Simulated (production: RPZ / DNS firewall sinkhole) | Resolver logs (BIND/Unbound dnstap, Infoblox, Windows DNS analytic log, Umbrella) | Resolver admin for RPZ |
| **Network: flow** | Bytes per destination and port (volume rule) | No | No | NetFlow/IPFIX/VPC Flow Logs collector | Read-only |
| **Network: not covered** | Direct egress that bypasses the proxy (metadata only via firewall/flow), personal hotspots, off-network laptops without a cloud SWG agent | Payload of TLS without decryption, pinned apps, QUIC unless forced to TCP | n/a | Cloud SWG agent for roaming devices; block UDP/443 to force TCP | |
| **Email** | Sender, **envelope** recipients (including Bcc), subject, size | Bodies (text/HTML), text attachments, ZIP (recursive, zip-bomb limits), DOCX/XLSX/PPTX text, MIP labels (`msip_labels`), `X-Classification` | Reject (5xx) or quarantine at the gateway | M365: Exchange transport rule / Graph + journaling; Google Workspace: content compliance / Gmail API; or a gateway hook (Proofpoint, Mimecast, Postfix milter) | Mail admin; transport-rule or app registration with `Mail.Read`; quarantine mailbox ownership |
| **Email: reported as uninspectable** | Yes: incident R-EMAIL-010 | Password-protected ZIP/Office/PDF, S/MIME/PGP bodies, PDFs/images without readable text. PDF text and image OCR **are** extracted (sandboxed pdftotext/Tesseract, `dlp/extract.py`). | Quarantine by policy | — | |
| **Endpoint: removable media** | Device connect (VID/PID/serial/class), file writes to removable volumes, per OS (table below) | File content where the agent supports it; labels from file metadata; hash fingerprints without content | Device allow/deny, write-block | **Included: Windows agent `agent/` (x86/x64, [AGENT.md](AGENT.md))** - or EDR / device control: Microsoft Defender for Endpoint Device Control / Purview Endpoint DLP, Jamf Protect / macOS ES, osquery/auditd + USBGuard on Linux | **Agent installation approval**, MDM policy deployment, OS-level full-disk access (macOS), endpoint owner sign-off |

| **Cloud: SaaS apps** (M365, Google Workspace, Box, Slack) | Uploads (sanctioned vs personal/other tenants), sharing (anyone-with-the-link, external recipients, internal), downloads (volume, managed vs unmanaged device) | File content fetched through the provider API; sensitivity labels; hash fingerprints | API-mode remediation after the fact: revoke link or external permission, quarantine file, suspend session | Per-provider collectors (table below) posting to `/api/ingest/cloud` | Admin consent for read scopes; write scopes only when enforcement is approved |
| **Cloud: object storage** (S3, Azure Blob, GCS, Alibaba OSS) | Objects written, buckets/containers made public (policy, ACL, public-access settings) | Object content or provider DSPM findings (Macie, Defender for Storage, Sensitive Data Protection, Data Security Center) | Re-apply public-access block, restrict object ACL, quarantine object | Event notifications + audit-log sinks per cloud | Read on storage + audit logs; write only for remediation |
| **Cloud: not covered** | Apps not connected to a collector (shadow IT: see network channel), personal accounts on unmanaged devices | Encrypted / password-protected files (reported as uninspectable) | Preventing an upload *before* it completes (needs inline CASB/SWG) | | |

Sanctioned locations are `org.sanctioned_cloud` in the policy (`saas:<tenant>`, `s3://acme-*`, ...). A
sanctioned bucket that is **public** still counts as external.

## Cloud coverage by provider

| Provider | Observe | Inspect | Remediate (simulated) | Production integration | Permissions |
|---|---|---|---|---|---|
| Microsoft 365 (OneDrive, SharePoint, Teams files) | uploads, sharing links, external sharing, downloads (Unified Audit Log) | file content via Microsoft Graph download; sensitivity labels | delete sharing link / remove external permission; move to quarantine library | Office 365 Management Activity API + Microsoft Graph | `ActivityFeed.Read; Files.Read.All + Sites.Read.All (inspect); Sites.ReadWrite.All (remediate)` |
| Google Workspace (Drive) | uploads, visibility changes (anyone with link / external), downloads (Drive audit log) | file content via Drive API export/download; Drive labels | delete permission / restrict link; move to quarantine shared drive | Admin SDK Reports API + Drive API (domain-wide delegation) | `admin.reports.audit.readonly; drive.readonly (inspect); drive (remediate)` |
| Box | uploads, shared links, collaborations, downloads (enterprise events stream) | file content via Box API; Box Shield classifications | remove shared link / collaboration; move to quarantine folder | Box enterprise events (admin_logs_streaming) + Files API | `Manage enterprise properties; Read/Write all files (app access level: enterprise)` |
| Slack (Enterprise Grid) | files shared to channels incl. Slack Connect (external) and DMs | file and message content via Discovery API | tombstone / delete file or message (Discovery API) | Slack Audit Logs API + Discovery API | `auditlogs:read; discovery:read (inspect); discovery:write (remediate) - Enterprise Grid only` |
| Amazon S3 | object writes, bucket policy / ACL / Block Public Access changes (CloudTrail, EventBridge) | object content (GetObject) or Amazon Macie findings | PutPublicAccessBlock; tag + move object to quarantine bucket | EventBridge (S3 + CloudTrail) -> collector; optional Macie | `s3:GetObject, s3:GetBucketPolicyStatus (inspect); s3:PutBucketPublicAccessBlock, s3:PutObjectTagging (remediate)` |
| Azure Blob Storage | blob created, container access level / anonymous access changes (Event Grid, Activity Log) | blob content (Storage Blob Data Reader) or Defender for Storage sensitive-data findings | set allowBlobPublicAccess=false / container private; move blob to quarantine container | Event Grid system topic -> collector | `Storage Blob Data Reader (inspect); Storage Account Contributor (remediate)` |
| Google Cloud Storage | object finalize, IAM changes granting allUsers (Pub/Sub notifications, Cloud Audit Logs) | object content or Sensitive Data Protection (DLP API) findings | enforce public access prevention; move object to quarantine bucket | Pub/Sub notifications + Cloud Audit Logs sink -> collector | `storage.objects.get (inspect); storage.buckets.update (remediate)` |
| Alibaba Cloud OSS | object created, bucket ACL / policy changes (OSS event notification via EventBridge, ActionTrail) | object content (GetObject) or Data Security Center findings | PutBucketAcl private / Block Public Access; move object to quarantine bucket | EventBridge (OSS events + ActionTrail) -> collector | `oss:GetObject (inspect); oss:PutBucketAcl, oss:PutBucketPublicAccessBlock (remediate)` |

## Endpoint coverage by OS and device type

Values are what a typical production agent offers, as encoded in `dlp/connectors/endpoint.py::OS_COVERAGE`.
The prototype applies this table at runtime: if `content` is `no`, any content the agent sends is ignored
and the event is processed as metadata-only. The test `test_os_coverage_gap_linux_mtp` checks this.

| OS | Device type | Connect | File copy | Content | Block |
|---|---|---|---|---|---|
| Windows | USB mass storage | yes | yes | yes | yes |
| Windows | MTP phone | yes | partial | partial | yes |
| Windows | SD card | yes | yes | yes | yes |
| Windows | Thunderbolt / NVMe | yes | yes | yes | yes |
| Windows | Bluetooth OBEX | partial | no | no | yes |
| Windows | Optical | yes | partial | no | yes |
| macOS | USB mass storage | yes | yes | yes | yes |
| macOS | MTP phone | partial | no | no | partial |
| macOS | SD card | yes | yes | yes | yes |
| macOS | Thunderbolt / NVMe | yes | yes | yes | yes |
| macOS | Bluetooth OBEX | partial | no | no | partial |
| macOS | Optical | yes | no | no | partial |
| Linux | USB mass storage | yes | yes | partial | yes |
| Linux | MTP phone | yes | no | no | yes |
| Linux | SD card | yes | yes | partial | yes |
| Linux | Thunderbolt / NVMe | yes | yes | partial | partial |
| Linux | Bluetooth OBEX | partial | no | no | partial |
| Linux | Optical | yes | no | no | partial |

**What this project's Windows agent (`agent/`) actually delivers** (the table above is the reference for a
typical commercial agent):

| Device / route | Ours |
|---|---|
| USB mass storage, SD, external disks | detect, content, audit; **"block" = removal after the write** (outcome `removed_after_write`). Pre-write blocking needs a signed minifilter (blocked) or Defender/Intune Device Control. |
| MTP phones, Bluetooth | **not seen** (no drive letter) - use Defender/Intune Device Control |
| Optical | detected as a drive; burning through IMAPI is not seen |
| Browser uploads, pastes, AI prompts | content inspected and **blocked before submission** (extension + native host) |
| Mapped network shares, cloud-sync folders | content, removal after write (user helper) |
| Printing | metadata audit only |

Details and the Windows-untested status: [AGENT.md](AGENT.md), [FEATURE-MATRIX.md](FEATURE-MATRIX.md).

Out of scope on every OS: unmanaged devices, screen capture or photos of the screen, desktop clipboard,
clipboard and drive redirection into remote sessions, and desktop messaging apps.

## PCI DSS v4.0.1 coverage

Details and the responsibility matrix: [PCI-DSS.md](PCI-DSS.md).

| PCI data / requirement | Network | Email | Endpoint | Cloud |
|---|---|---|---|---|
| PAN to external destinations (R-PCI-001; 4.2.1) | Inspect where TLS is decrypted | Inspect | Inspect where the agent reads content | Inspect via provider API |
| PAN by end-user messaging, internal too (R-PCI-021; 4.2.2) | n/a (chat via SaaS: cloud column) | Yes. S/MIME/PGP mail is encrypted, so it is uninspectable and does not match | n/a | Slack/Teams messages via the SaaS collector |
| SAD: track data, CVV2, PIN (R-PCI-019; 3.3.1) | Yes | Yes | Yes | Yes |
| PAN stored outside the CDE (R-PCI-020; 12.5.2, 12.10.7) | n/a (data in motion) | n/a | Files copied to removable media not listed in `cde_locations` | Objects and uploads outside `cde_locations` |
| Not covered | Image text OCR is server-side only (email attachments, agent-sent PDFs/images ≤5 MB; photos and handwriting score lower - see ACCURACY.md), PAN split across packets or fields, PAN at rest on servers or databases that no connector reports (needs a data-at-rest scanner feeding `/api/ingest/cloud` or a DSPM integration) | | | |

## What each synthetic scenario proves

The scenarios are in `fixtures/expectations.json` (57 events across four channels). Each one is asserted by
`test_full_corpus_matches_expectations`, and the policy dry-run test runs them again before every approval.

| Scenario type | Network | Email | Endpoint | Cloud |
|---|---|---|---|---|
| Prohibited transfer detected | N-001 cards, N-002 credentials, N-013 confidential, N-015 bulk IDs | E-001 cards, E-003 IBAN, E-006 EDM in nested zip, E-007 MIP label, E-009 private key (Bcc) | D-004 cards, D-010 label, D-012 fingerprint | C-001 credentials to personal OneDrive, C-003 IBAN shared externally, C-004 IDs behind an anyone-link, C-006 card in Slack Connect, C-010 cards in public S3, C-012 confidential doc in personal GCS bucket, C-017 label shared externally |
| Allowed transfer | N-003 internal, N-009 approved destination | E-004 internal | D-001 approved device, D-005 approved encrypted USB | C-002 sanctioned SharePoint, C-008 managed-device download, C-011 sanctioned private container, C-014 internal share |
| False-positive probe | N-004 | E-008 | D-013 | C-015 |
| PCI DSS v4.0.1 | N-016 track data (SAD) to a vendor | E-001 / E-012 PAN by email, internal too (4.2.2) | D-004 PAN on USB outside the CDE, D-014 PAN + CVV2 on an approved non-CDE drive | C-010 / C-019 PAN outside the CDE (12.10.7), **C-018 PAN inside the CDE bucket: no incident** |
| Scoped rule / exception | N-014 (hr-payroll excluded) | E-002 (EX-001 applies), E-003 (outside its scope) | D-002 (device approved for another user) | C-005 (EX-003: sales anyone-links) |
| Uninspectable content reported | N-005 TLS not decrypted, N-007 QUIC | E-005 encrypted zip, E-011 PDF | D-008 Linux MTP, D-009 encrypted file | C-013 encrypted archive in public OSS bucket |
| Metadata / behaviour only | N-008 volume, N-010 DNS tunnel | | D-003 unknown USB, D-006 large file | C-007 mass download to unmanaged device, C-009 S3 bucket made public |
| Duplicate delivery | N-001 twice | E-001 twice | D-004 twice | C-001 twice |

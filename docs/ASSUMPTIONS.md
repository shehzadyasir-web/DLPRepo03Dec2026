# Assumptions

**Repository.** No existing repository was provided, so the stack was chosen fresh: Python 3.11+, Flask,
and PostgreSQL. SQLite is kept only for a zero-setup quick start. If an existing codebase should host this,
the engine (`models`, `detectors`, `policy`) has no web or database dependencies and can be lifted as a library.

**Operating systems (endpoints).** Windows 10/11, macOS 13+, and Linux (Ubuntu/RHEL) are managed through
MDM, and an EDR/DLP agent can be deployed. Coverage per OS and device type is in `docs/COVERAGE.md`. These
values are typical vendor capabilities, not measurements from your fleet, so validate them in a pilot.

**Email provider.** The connector is provider-neutral (raw MIME plus SMTP envelope). It assumes the
organization runs Microsoft 365, Google Workspace, or an on-prem gateway with a content-filter hook. MIP
sensitivity labels are read from the `msip_labels` header that M365 stamps on messages.

**Network telemetry.** The assumption is a forward proxy or SWG with optional TLS inspection and ICAP, plus
firewall, DNS and flow logs. User attribution comes from proxy authentication or IP-to-user mapping. Where
TLS isn't decrypted, the system **reports** the transfer as uninspectable instead of pretending to inspect it.

**Cloud.** SaaS coverage assumes the organization's tenants are admin-consented to a collector (M365,
Google Workspace, Box, Slack Enterprise Grid) and that cloud storage accounts emit object and audit events
(EventBridge/CloudTrail, Event Grid, Pub/Sub + Cloud Audit Logs, EventBridge/ActionTrail). The prototype ships
the normalized interface and synthetic events, not the per-provider collectors. Detection is API mode, i.e.
after the fact. Blocking an upload in flight requires an inline CASB/SWG, which is the network channel.

**Deployment.** The app is containerized (non-root, read-only filesystem) and deployable to EKS, AKS, GKE,
ACK or any Kubernetes. Terraform for each cloud is in `deploy/terraform`, see docs/CLOUD.md. Connector outage
buffers are durable (PostgreSQL) and shared by replicas.

**Classification.** Labels arrive from the source (MIP/Titus metadata or mail headers). The prototype does
not label documents itself.

**Scale-out.** Several stateless app instances behind a load balancer share one PostgreSQL: schema install,
audit appends and policy versioning use advisory locks, and connector state and outage buffers live in the
database (tested with concurrent replicas). For very high event rates, put a queue (Kafka, SQS, Pub/Sub,
Event Hubs, Alibaba MNS) between collectors and `/api/ingest`.

**Data.** All fixtures are synthetic: published test card numbers, documentation IBANs, invented national
IDs, and AWS's documentation key `AKIAIOSFODNN7EXAMPLE`. The password-protected ZIP fixture only sets the
ZIP "encrypted" flag; its bytes are not actually encrypted, which is enough to exercise detection.

**Build-environment note.** The sandbox used to build this had PostgreSQL 16 but no Python PostgreSQL
driver, and no package installs were possible. `dlp/db/pgwire.py` is a small built-in client (SCRAM-SHA-256,
extended query protocol, loopback only, no TLS) that the tests ran on. With `psycopg[binary,pool]`
installed (it is in `requirements.txt`), the adapter uses psycopg 3 automatically. **The psycopg code path
is written but was not executed in this sandbox**, so run the test suite once in your environment.

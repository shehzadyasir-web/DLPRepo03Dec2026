# Operations: policy change control, enforcement, failure modes, data handling

## 1. Default posture

- The bootstrap policy **must** be monitor-only. `bootstrap_policy` refuses a file that has any channel in `enforce`.
- In monitor mode, the engine still computes the action the policy wants (`desired_action`). It applies
  at most `alert` and adds a note such as *"monitor mode: would block if email enforcement were enabled"*.
  Analysts can therefore see the impact before anyone turns enforcement on.

## 2. Change process (all steps are audited)

```
author:   draft (validated)  ->  dry-run test  ->  [review diff]
approver: approve  (requires: different person, passing test < 24 h old)  ->  ACTIVE
          rollback(to=v, reason)       one step, re-activates an earlier version as a new version
          emergency-monitor(reason)    one step, all channels to monitor (break-glass)
```

| Step | Who | API | Guard rails |
|---|---|---|---|
| Draft a policy / exception / mode change | policy_author | `POST /api/policy/drafts`, `/api/policy/channel-mode` | Schema validation. Exceptions need owner, justification (10+ chars) and expiry, and may last at most 90 days. Unknown identifiers and duplicate rule IDs are rejected. Rejected drafts are audited |
| Test | policy_author | `POST /api/policy/versions/<v>/test` | Runs the whole synthetic corpus against the candidate and the active version. Reports per-channel action counts, per-rule hits, **every event whose decision changes**, and expectation failures |
| Approve and activate | policy_approver | `POST /api/policy/versions/<v>/approve` | Author ≠ approver, even if one person holds both roles. Needs a passing test younger than 24 h. The audit entry records which channels newly switched to `enforce` |
| Rollback | policy_approver | `POST /api/policy/rollback` | Only to a version that was previously active. Reason required. History stays linear: the rollback is a new version, so nothing is overwritten |
| Break-glass | policy_approver | `POST /api/policy/emergency-monitor` | Single approver, reason required, all channels set to monitor immediately |

**Enabling enforcement on one channel** is a normal policy change. Propose `channels.email.mode: enforce`,
test it, read the "changed vs active" list (this is exactly the set of events that would now be blocked or
quarantined), then a second person approves. A recommended rollout order: email quarantine first (a
recoverable action), then cloud link revocation for anyone-links and public-bucket blocking (both easy to
undo), then endpoint device control for unknown devices, then network blocking for high-confidence rules
only. Cloud "block" is remediation after the fact (API mode). In monitor mode every cloud incident states the
remediation enforcement would perform.

**Capabilities by channel.** If a rule asks for an action the channel cannot perform, the engine applies
the strongest supported action that does not exceed it, and adds a note. For example, quarantine on the
network channel becomes alert, because quarantine has no network equivalent.

## 3. When a connector or the policy service is unavailable

| Failure | Behaviour | Where it shows |
|---|---|---|
| **Telemetry connector down** (proxy logs, mail API, agent feed, cloud APIs) | Incoming batches are **buffered durably in the database, encrypted** (`ingest_buffer`), so they survive pod restarts. Connector state is shared by all replicas. A coverage gap opens with a count of buffered events. On restore the buffer is replayed, and exceptions are judged at the *event's* timestamp, not replay time. The gap closes with a timestamp | Health tab, `coverage_gaps` table, audit `connector.unavailable` / `connector.replay` |
| **Policy store unreachable** | The engine keeps using the **last-known-good** policy. Every decision carries the note *"policy service unavailable … used last-known-good vN"* | Health tab, incident notes |
| **No policy at all** (cold start while the store is down) | Per-channel `failure_mode`. In `monitor` mode the transfer is always allowed and the gap is logged. In `enforce` mode, `fail_open` allows and records `SYS-POLICY-UNAVAILABLE`; `fail_closed` blocks | Incident `SYS-POLICY-UNAVAILABLE` |
| **Inline enforcement point down** (production) | Decided by the gateway itself: mail gateways queue (fail-closed is natural), proxies usually fail-open, endpoint agents keep their cached policy. Document the choice per product before enabling enforcement | Integration runbook |

## 4. Authentication and MFA (admin and management console)

Every human sign-in to the console needs **multi-factor authentication**. Production refuses to start if MFA is
turned off or if bearer tokens are allowed for human roles.

| Sign-in method | First factor | Second factor | How MFA is proven |
|---|---|---|---|
| **Built-in console accounts** (`DLP_LOCAL_ACCOUNTS=1`) | password (scrypt-hashed, 12+ chars with letters and digits, not one of the last 4, forced change of the temporary password; accounts unused for 90 days are disabled by `dlp maintenance`) | **authenticator app (TOTP, RFC 6238)**, or a single-use recovery code | verified by the DLP server |
| **Single sign-on** (`DLP_OIDC_ISSUER`) | your IdP | your IdP's MFA (push, FIDO2/passkey, OTP, smart card) | the access token must carry `amr` containing one of `DLP_OIDC_MFA_AMR` (default `mfa,otp,totp,hwk,swk,fido,sc`) or an `acr` in `DLP_OIDC_MFA_ACR`. Tokens without it get 401 |
| Static bearer tokens (`users.yaml`) | token | none | **service accounts only** (`ingest_service`). Human roles are refused in production |

**Directory file (not live sync).** Policy user/group membership is loaded from `DLP_DIRECTORY_FILE` (JSON)
and optional `DLP_SCIM_FILE` (SCIM 2.0 dump). `DLP_DIRECTORY_ROLE_MAP` maps directory groups onto existing
DLP roles. `dlp.cli load-directory` prints the file subjects; `--apply --reason …` copies mapped roles onto
matching console accounts only. No Entra ID, Okta, or SCIM HTTP client.

**Lifecycle of a console account**

1. An admin creates the user in the **Users** tab, or for the very first admin with
   `dlp-entrypoint create-user you@corp admin,user_admin` (Kubernetes: `kubectl exec deploy/dlp -- dlp-entrypoint create-user ...`).
   A one-time temporary password is shown once.
2. At first sign-in the user sets a new password, scans the QR code (or types the setup key) into an
   authenticator app, confirms a code, and receives **10 recovery codes**, shown once.
3. Each later sign-in is password, then a 6-digit code (or one recovery code).
4. Admins can **reset MFA** (lost phone: the user re-enrolls at next sign-in), **reset the password**,
   **unlock**, or **disable** an account. Each of these needs a fresh MFA check and is audited. Admins cannot
   disable or reset MFA on their own account.

**Protections**

| Control | Setting |
|---|---|
| Lockout | 5 failed passwords or codes, then locked for 30 minutes (PCI DSS 8.3.4). All sessions revoked. Admin can unlock |
| TOTP replay | each 30-second code is accepted once per account (compare-and-set, safe across replicas) |
| Clock skew | +-1 time step accepted |
| Username enumeration | unknown users and wrong passwords get the same response and similar timing. The lock is only revealed to someone who knows the password |
| **Step-up MFA** | evidence reveal, policy approval, rollback, emergency monitor, retention purge, user administration and new recovery codes need an MFA proof younger than `DLP_STEP_UP_SECONDS` (900 s). The console prompts for a code (local) or a fresh IdP sign-in (`max_age=0`) and retries the action |
| Sessions | server-side, 256-bit random tokens stored as SHA-256. Idle timeout `DLP_SESSION_IDLE_MINUTES` (15; production refuses more - PCI DSS 8.2.8), absolute `DLP_SESSION_MAX_HOURS` (12). Logout, password change (other sessions), disable, lockout and MFA reset revoke sessions |
| Secrets at rest | TOTP secrets Fernet-encrypted (same key as evidence, rotated with `rotate-evidence`), recovery codes SHA-256, passwords scrypt |
| Audit | `auth.login`, `auth.failure`, `auth.lockout`, `auth.step_up`, `access.step_up_required`, `auth.recovery_code_used`, `user.*` (create, mfa_enrolled, mfa_reset, password_change, password_reset, unlock, disable, enable) |

Phishing-resistant MFA (FIDO2/passkeys) is available through SSO: enforce it at the IdP and list its `amr`
value (`hwk`, `fido`, or your IdP's `acr`) in `DLP_OIDC_MFA_AMR` / `DLP_OIDC_MFA_ACR`.

## 5. Incident handling

- Statuses: `open → in_progress → resolved | false_positive | accepted_risk`. Closing requires a resolution note.
- Assignment, status changes and comments are audited.
- **Redaction by default.** List and detail views show only redacted samples (shape plus last 4 characters),
  counts, part names and labels. Device serials are shown as `vid:pid:•••last4`.
- **Evidence** (raw matches, device serial, subject, DNS query, source path, URL) is Fernet-encrypted in
  `incidents.evidence_enc`. `POST /api/incidents/<id>/reveal` needs the `evidence.reveal` permission and a
  justification, and writes `evidence.reveal` with the reason to the audit log.
- **Channel scoping.** An analyst limited to `email` gets `404` for other channels' incidents, so other
  incidents' existence isn't leaked, and stats are filtered the same way.
- **Duplicates.** Re-delivered events, identified by the native event ID or a content hash, update
  `duplicate_deliveries` on the existing incident through an atomic `INSERT … ON CONFLICT DO NOTHING`.

## 6. Retention, encryption and audit

| Item | Default | Configure |
|---|---|---|
| Incident retention | low 90 d, medium 180 d, high 365 d, critical 730 d | `Store(retention_days=…)` |
| Purge | `POST /api/admin/retention/purge` (admin). Batched 1,000 rows/transaction; deleting the row destroys the ciphertext | schedule daily via cron/k8s CronJob |
| Evidence key | `DLP_EVIDENCE_KEY`, or a generated `data/evidence.key` (0600) | Production: KMS/HSM envelope keys; rotate with `MultiFernet` |
| Audit log | Append-only (DB trigger blocks UPDATE/DELETE). SHA-256 hash chain. Appends serialized by `pg_advisory_xact_lock`, so several app instances share one chain | `GET /api/audit/verify` streams the whole chain in batches. Ship to SIEM/WORM storage in production |
| Access denials | Every 401/403/404 on a protected route is audited as `access.denied` | |

## 7. Reporting

- **Basis.** Event time in UTC; ranges are `[from, to)`, and a date-only `to` includes that whole day. Timestamps are normalized to UTC when written, so day buckets are the same on PostgreSQL and SQLite.
- **Scoping.** A user's channel scope always applies. Asking for other channels returns empty sections, not an error, so other channels' existence isn't leaked.
- **Exception usage.** Transfers allowed by an exception create no incident, so they are recorded separately in `exception_hits` (idempotent per event). This is the only record of how often each exception was used.
- **Time to close** is measured from detection (`created_at`) to the first move into resolved, false_positive or accepted_risk (`resolved_at`). Reopening clears `resolved_at`.
- **Coverage gaps** open when a connector is marked unavailable, even if no events arrive during the outage, and appear in every report whose range they overlap.
- **Exports** are audited (`report.export`) with user, range and channels. CSV cells that start with `= + - @` are prefixed with `'` to block spreadsheet formula injection.
- **Performance** (1,000,000 incidents spread over one year, PostgreSQL 16): 30-day report 0.45 s, email-only 30-day report 0.19 s, full 365-day report 3.0 s. Above roughly 5 M incidents a year, add a daily rollup table (`day, channel, severity, status, rule, user, n`), refreshed incrementally. The report SQL then reads the rollup for whole days and the base table only for partial days.

## 8. Scaling on PostgreSQL

See `docs/benchmark-postgres.md`, measured at **1,000,000 incidents**: list, filter, keyset page and
assignee queries take about 1–2 ms, free-text search about 14 ms with pg_trgm, and the stats aggregate
about 190 ms. Guidance for larger volumes:

- Keep the API on keyset pagination (`cursor` = last `seq`). Never use OFFSET.
- From about 10 M rows, add a rollup table or materialized view for dashboard counts, refreshed every minute.
- From about 50 M rows, or with long retention, partition `incidents` by month on `created_at`. The
  dedup key then needs its own small `incident_dedup(dedup_key PRIMARY KEY, seq)` table, because a unique
  index on a partitioned table must include the partition key. Purge then becomes `DROP PARTITION`.
- Use psycopg 3 with `psycopg_pool` in production (the adapter picks it up automatically), TLS
  (`sslmode=verify-full`), and a least-privilege DB role with no `TRUNCATE` and no `ALTER` on `audit_log`.

## 9. Install, upgrade and rollback

### Server (console, API, detection engine)

| Step | Command / action |
|---|---|
| Install | `pip install -r requirements.txt` (or the container image). For PDF/OCR: `apt-get install tesseract-ocr tesseract-ocr-eng poppler-utils` (already in the production `Dockerfile`). Then `python -m dlp.cli migrate`. |
| Keys | `DLP_EVIDENCE_KEYS` (Fernet, evidence encryption), `DLP_AGENT_SIGNING_KEY` (`python -m dlp.cli gen-agent-key`; signs uninstall codes, policy bundles, override codes and agent releases). Keep both in the secret manager; back them up separately from the database. |
| Upgrade | 1. Back up the database (`pg_dump`) and note the image tag. 2. Deploy the new image; `migrate` runs at start under an advisory lock. Schema changes in this round (v8-v11: outcome columns, enrollment, releases, full-content table) are **additive** - new columns and tables only. 3. Check `/healthz`, the Health page and `python -m dlp.cli pci-report`. |
| Rollback | Redeploy the previous image tag. Because the schema changes are additive, the previous version runs against the upgraded database (it ignores the new columns/tables). Restore the `pg_dump` only if data itself must be rolled back. |
| Policy rollback | Policy versions are kept: re-submit the previous version through the normal draft → test → approve workflow (two people, audited). |

### Endpoint agents

Upgrade the **server first**, then agents (newer agents report fields older servers ignore, never the reverse).

| Step | How |
|---|---|
| Install | `Install-DLPAgent.ps1 -Server ... -EnrollToken dlpe_... -AdminGroups ...` via Intune/SCCM as SYSTEM (`docs/AGENT.md` → Installing). |
| Upgrade (preferred) | `VERSION=x.y.z agent/build.sh` → sign the .exe files → `python -m dlp.cli agent-release x.y.z --x86 ... --x64 ...` (pilot ring) → watch pilot devices reach `healthy` in Agents → Releases → a second person promotes to all. |
| Upgrade (alternative) | Redeploy the package; the script runs `dlp-agent upgrade` (SYSTEM / authorized groups only). |
| Automatic rollback | A new build that does not reach a healthy heartbeat within 3 starts is replaced by the previous binary on the PC itself, and reported as `rolled_back`. Such a release cannot be promoted. |
| Fleet rollback | Agents → Releases → "Roll back to this" on a known-good release: re-published under a new signed serial for all agents. |
| Remove | Intune/SCCM uninstall command (SYSTEM, no code) or the two-person code in the Agents tab. |

### Browser extension

Force-install through Chrome/Edge enterprise policy. Upgrades go through the extension update URL; there is no
rollback other than publishing the previous version with a higher version number (Chrome refuses downgrades).

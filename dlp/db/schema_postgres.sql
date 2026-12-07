-- DLP incident store - PostgreSQL 14+ (tested on 16)
-- Designed for large volumes: JSONB + GIN for rule/finding queries, BRIN on
-- time, composite B-tree for the dashboard's filter+keyset-pagination path,
-- append-only audit log enforced by trigger.

CREATE TABLE IF NOT EXISTS incidents (
  seq                  BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  dedup_key            TEXT        NOT NULL UNIQUE,
  created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
  event_ts             TIMESTAMPTZ NOT NULL,
  channel              TEXT        NOT NULL CHECK (channel IN ('network','email','endpoint','cloud')),
  source               TEXT        NOT NULL,
  event_type           TEXT        NOT NULL,
  severity             TEXT        NOT NULL CHECK (severity IN ('low','medium','high','critical')),
  user_id              TEXT,
  destination          TEXT,
  desired_action       TEXT        NOT NULL,
  effective_action     TEXT        NOT NULL,
  mode                 TEXT        NOT NULL,
  simulated            BOOLEAN     NOT NULL DEFAULT true,
  visibility           TEXT        NOT NULL,
  rules                JSONB       NOT NULL,
  summary              JSONB       NOT NULL,     -- redacted, safe to display
  notes                JSONB       NOT NULL,
  evidence_enc         TEXT,                     -- Fernet token; NULL after crypto-shred
  policy_version       INTEGER,
  status               TEXT        NOT NULL DEFAULT 'open'
                       CHECK (status IN ('open','in_progress','resolved','false_positive','accepted_risk')),
  assignee             TEXT,
  resolution           TEXT,
  duplicate_deliveries INTEGER     NOT NULL DEFAULT 0,
  retention_until      TIMESTAMPTZ NOT NULL,
  updated_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_inc_filter    ON incidents (channel, severity, status, seq DESC);
CREATE INDEX IF NOT EXISTS ix_inc_status    ON incidents (status, seq DESC);
CREATE INDEX IF NOT EXISTS ix_inc_assignee  ON incidents (assignee, seq DESC) WHERE assignee IS NOT NULL;
CREATE INDEX IF NOT EXISTS ix_inc_user      ON incidents (lower(user_id), seq DESC);
CREATE INDEX IF NOT EXISTS ix_inc_created   ON incidents USING brin (created_at);
CREATE INDEX IF NOT EXISTS ix_inc_retention ON incidents (retention_until);
CREATE INDEX IF NOT EXISTS ix_inc_rules     ON incidents USING gin (rules jsonb_path_ops);

CREATE TABLE IF NOT EXISTS comments (
  id           BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  incident_seq BIGINT NOT NULL REFERENCES incidents(seq) ON DELETE CASCADE,
  ts           TIMESTAMPTZ NOT NULL DEFAULT now(),
  author       TEXT NOT NULL,
  body         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_comments_inc ON comments (incident_seq, id);

-- Audit: ts and detail are TEXT so the hash chain is computed over canonical bytes.
CREATE TABLE IF NOT EXISTS audit_log (
  seq         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  ts          TEXT NOT NULL,
  actor       TEXT NOT NULL,
  action      TEXT NOT NULL,
  target      TEXT,
  detail_json TEXT NOT NULL,
  prev_hash   TEXT NOT NULL,
  hash        TEXT NOT NULL UNIQUE
);
CREATE INDEX IF NOT EXISTS ix_audit_actor  ON audit_log (actor, seq DESC);
CREATE INDEX IF NOT EXISTS ix_audit_action ON audit_log (action, seq DESC);

CREATE OR REPLACE FUNCTION dlp_audit_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'audit_log is append-only (% blocked)', TG_OP USING ERRCODE = 'insufficient_privilege';
END $$;
DROP TRIGGER IF EXISTS trg_audit_append_only ON audit_log;
CREATE TRIGGER trg_audit_append_only BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION dlp_audit_append_only();

CREATE TABLE IF NOT EXISTS policy_versions (
  version        INTEGER PRIMARY KEY,
  yaml           TEXT NOT NULL,
  status         TEXT NOT NULL CHECK (status IN ('draft','active','retired')),
  author         TEXT NOT NULL,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  comment        TEXT,
  approved_by    TEXT,
  activated_at   TIMESTAMPTZ,
  parent_version INTEGER
);
-- at most one active version
CREATE UNIQUE INDEX IF NOT EXISTS ux_policy_one_active ON policy_versions ((status)) WHERE status = 'active';
-- v11: pilot policies - a draft applied only to named endpoint device groups (two-person, audited)
ALTER TABLE policy_versions ADD COLUMN IF NOT EXISTS pilot_groups TEXT;
ALTER TABLE policy_versions ADD COLUMN IF NOT EXISTS pilot_by TEXT;
ALTER TABLE policy_versions ADD COLUMN IF NOT EXISTS pilot_at TIMESTAMPTZ;
ALTER TABLE policy_versions ADD COLUMN IF NOT EXISTS pilot_ended_at TIMESTAMPTZ;

CREATE TABLE IF NOT EXISTS policy_tests (
  id           BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  version      INTEGER NOT NULL REFERENCES policy_versions(version),
  ran_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  actor        TEXT NOT NULL,
  results      JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_policy_tests_v ON policy_tests (version, id DESC);

CREATE TABLE IF NOT EXISTS coverage_gaps (
  id              BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  ts              TIMESTAMPTZ NOT NULL DEFAULT now(),
  connector       TEXT NOT NULL,
  channel         TEXT NOT NULL,
  detail          TEXT NOT NULL,
  buffered_events INTEGER NOT NULL DEFAULT 0,
  resolved_at     TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_gap_open ON coverage_gaps (connector) WHERE resolved_at IS NULL;

-- v2: reporting support (idempotent migrations for databases created by v1)
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS resolved_at TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS ix_inc_event_ts ON incidents (event_ts);

-- Transfers that matched a rule but were suppressed by an approved exception (no incident is created,
-- so this is the only record of exception usage).
CREATE TABLE IF NOT EXISTS exception_hits (
  id           BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  dedup_key    TEXT        NOT NULL,
  exception_id TEXT        NOT NULL,
  rule_id      TEXT        NOT NULL,
  channel      TEXT        NOT NULL,
  user_id      TEXT,
  destination  TEXT,
  event_ts     TIMESTAMPTZ NOT NULL,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (dedup_key, exception_id)
);
CREATE INDEX IF NOT EXISTS ix_exc_hits_ts ON exception_hits (event_ts);

-- v3: cloud / multi-replica support
-- Events received while a connector was unavailable. Durable (survives pod restarts) and encrypted,
-- because raw payloads contain the sensitive content itself. Claimed with SKIP LOCKED so that several
-- replicas can replay concurrently without double-processing.
CREATE TABLE IF NOT EXISTS ingest_buffer (
  id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  channel     TEXT        NOT NULL,
  connector   TEXT        NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  n_events    INTEGER     NOT NULL,
  payload_enc TEXT        NOT NULL,
  claimed_by  TEXT,
  claimed_at  TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS ix_ingest_buffer_ch ON ingest_buffer (channel, id);
-- Connector availability shared by all replicas.
CREATE TABLE IF NOT EXISTS connector_state (
  connector  TEXT PRIMARY KEY,
  channel    TEXT NOT NULL,
  available  BOOLEAN NOT NULL,
  reason     TEXT,
  updated_by TEXT,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- v4: cloud channel. Widen the channel CHECK on databases created before v4 (idempotent).
ALTER TABLE incidents DROP CONSTRAINT IF EXISTS incidents_channel_check;
ALTER TABLE incidents ADD CONSTRAINT incidents_channel_check
  CHECK (channel IN ('network','email','endpoint','cloud'));

-- v5: local console accounts with MFA, and server-side sessions.
-- Secrets at rest: password = scrypt hash; TOTP secret = Fernet-encrypted; recovery codes and session
-- tokens = SHA-256 hashes only.
CREATE TABLE IF NOT EXISTS console_users (
  username             TEXT PRIMARY KEY,
  password_hash        TEXT NOT NULL,
  roles                TEXT NOT NULL,
  channels             TEXT NOT NULL DEFAULT '[]',
  totp_secret_enc      TEXT,
  totp_pending_enc     TEXT,
  totp_last_step       BIGINT,
  mfa_enrolled_at      TEXT,
  recovery_hashes      TEXT NOT NULL DEFAULT '[]',
  failed_attempts      INTEGER NOT NULL DEFAULT 0,
  locked_until         TEXT,
  disabled             BOOLEAN NOT NULL DEFAULT false,
  must_change_password BOOLEAN NOT NULL DEFAULT true,
  last_login_at        TEXT,
  created_at           TEXT NOT NULL,
  updated_at           TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS console_sessions (
  token_hash  TEXT PRIMARY KEY,
  username    TEXT NOT NULL REFERENCES console_users(username) ON DELETE CASCADE,
  kind        TEXT NOT NULL CHECK (kind IN ('pending_mfa','enroll','full')),
  created_at  TEXT NOT NULL,
  expires_at  TEXT NOT NULL,
  last_seen   TEXT NOT NULL,
  mfa_at      TEXT,
  attempts    INTEGER NOT NULL DEFAULT 0,
  ip          TEXT
);
CREATE INDEX IF NOT EXISTS ix_console_sessions_user ON console_sessions (username);

-- v6: PCI DSS v4.0.1 support (idempotent for databases created by earlier versions)
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS compliance TEXT NOT NULL DEFAULT '[]';
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS checklist TEXT NOT NULL DEFAULT '[]';
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS has_pan BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS has_sad BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS pan_shredded_at TEXT;
ALTER TABLE coverage_gaps ADD COLUMN IF NOT EXISTS cause TEXT;
ALTER TABLE coverage_gaps ADD COLUMN IF NOT EXISTS remediation TEXT;
ALTER TABLE console_users ADD COLUMN IF NOT EXISTS password_history TEXT NOT NULL DEFAULT '[]';
CREATE INDEX IF NOT EXISTS ix_inc_pan_shred ON incidents (has_pan, pan_shredded_at);

-- v7: Windows endpoint agents (fleet, heartbeats, tamper events, approved uninstall/stop requests)
CREATE TABLE IF NOT EXISTS agents (
  agent_id    TEXT PRIMARY KEY,
  host        TEXT NOT NULL,
  os          TEXT, arch TEXT, version TEXT, last_user TEXT,
  first_seen  TEXT NOT NULL,
  last_seen   TEXT NOT NULL,
  protection  TEXT NOT NULL DEFAULT '{}',
  queue_depth INTEGER NOT NULL DEFAULT 0,
  tamper_count INTEGER NOT NULL DEFAULT 0,
  last_tamper TEXT,
  status      TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','retired'))
);
CREATE INDEX IF NOT EXISTS ix_agents_host ON agents (host);
CREATE TABLE IF NOT EXISTS agent_requests (
  id          TEXT PRIMARY KEY,
  agent_id    TEXT NOT NULL REFERENCES agents(agent_id),
  action      TEXT NOT NULL CHECK (action IN ('uninstall','stop')),
  reason      TEXT NOT NULL,
  requester   TEXT NOT NULL,
  created_at  TEXT NOT NULL,
  approver    TEXT,
  approved_at TEXT,
  expires_at  TEXT,
  status      TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected','used','expired'))
);

-- v8: transfer outcome (did data reach the destination?), offline flag, agent policy version
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS outcome TEXT NOT NULL DEFAULT 'not_verified';
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS outcome_detail TEXT;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS offline BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS agent_policy_version TEXT;
CREATE INDEX IF NOT EXISTS ix_inc_outcome ON incidents (outcome, seq DESC);

-- v10: signed agent updates (rings, rollback)
CREATE TABLE IF NOT EXISTS agent_releases (
  serial      BIGINT PRIMARY KEY,
  version     TEXT NOT NULL,
  ring        TEXT NOT NULL CHECK (ring IN ('pilot','broad')),
  files       TEXT NOT NULL,
  manifest    TEXT NOT NULL,
  rollback    BOOLEAN NOT NULL DEFAULT false,
  rollback_of BIGINT,
  notes       TEXT,
  created_by  TEXT NOT NULL,
  created_at  TEXT NOT NULL,
  promoted_by TEXT,
  promoted_at TEXT
);

-- v9: agent enrollment (per-device credentials), device groups, signed policy sync tracking
ALTER TABLE agents ADD COLUMN IF NOT EXISTS device_group TEXT;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS credential_hash TEXT;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS auth_method TEXT NOT NULL DEFAULT 'shared_token';
ALTER TABLE agents ADD COLUMN IF NOT EXISTS enrolled_at TEXT;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS revoked_at TEXT;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS policy_serial BIGINT;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS policy_version TEXT;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS policy_fetched_at TEXT;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS channels TEXT NOT NULL DEFAULT '{}';
CREATE TABLE IF NOT EXISTS enrollment_tokens (
  token_hash TEXT PRIMARY KEY,
  label      TEXT NOT NULL,
  device_group TEXT,
  uses_left  INTEGER NOT NULL,
  expires_at TEXT NOT NULL,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  revoked    BOOLEAN NOT NULL DEFAULT false
);
-- v10 agent columns
ALTER TABLE agents ADD COLUMN IF NOT EXISTS update_ring TEXT NOT NULL DEFAULT 'broad';
ALTER TABLE agents ADD COLUMN IF NOT EXISTS update_serial BIGINT;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS update_status TEXT;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS update_detail TEXT;
-- v12: console-mode vs installed-service as reported by the agent heartbeat (null = not reported)
ALTER TABLE agents ADD COLUMN IF NOT EXISTS run_mode TEXT;
-- v13: VDI golden-image enrollment dedupe
ALTER TABLE agents ADD COLUMN IF NOT EXISTS vdi_golden_image TEXT;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS vdi_session_id TEXT;
ALTER TABLE enrollment_tokens ADD COLUMN IF NOT EXISTS vdi_golden_image TEXT;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS demo_fleet BOOLEAN NOT NULL DEFAULT FALSE;
-- v11: full-content evidence (opt-in, encrypted, short retention)
CREATE TABLE IF NOT EXISTS incident_content (
  incident_seq BIGINT PRIMARY KEY,
  content_enc  TEXT NOT NULL,
  bytes        INTEGER NOT NULL,
  truncated    BOOLEAN NOT NULL DEFAULT false,
  created_at   TEXT NOT NULL,
  expires_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_incident_content_exp ON incident_content (expires_at);
CREATE TABLE IF NOT EXISTS incident_shadow_copies (
  incident_seq BIGINT PRIMARY KEY REFERENCES incidents(seq) ON DELETE CASCADE,
  content_enc TEXT NOT NULL, bytes INTEGER NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_incident_shadow_exp ON incident_shadow_copies (expires_at);
CREATE TABLE IF NOT EXISTS incident_screenshots (
  incident_seq BIGINT PRIMARY KEY REFERENCES incidents(seq) ON DELETE CASCADE,
  image_enc TEXT NOT NULL, bytes INTEGER NOT NULL, mime TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_incident_screenshot_exp ON incident_screenshots (expires_at);
CREATE TABLE IF NOT EXISTS agent_vdi_sessions (
  golden_image_id TEXT NOT NULL,
  host TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  last_session_id TEXT,
  updated_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (golden_image_id, host)
);
CREATE TABLE IF NOT EXISTS agent_request_nonces (
    agent_id TEXT NOT NULL,
    nonce TEXT NOT NULL,
    expires_at BIGINT NOT NULL,
    PRIMARY KEY (agent_id, nonce)
);
CREATE INDEX IF NOT EXISTS agent_request_nonce_expiry ON agent_request_nonces(expires_at);
CREATE TABLE IF NOT EXISTS notify_outbox (
  id BIGSERIAL PRIMARY KEY,
  delivery_id TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL,
  payload TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt_at BIGINT NOT NULL,
  created_at BIGINT NOT NULL,
  last_error TEXT
);
CREATE INDEX IF NOT EXISTS ix_notify_outbox_poll ON notify_outbox (status, next_attempt_at);

CREATE TABLE IF NOT EXISTS agent_commands (
  id BIGSERIAL PRIMARY KEY,
  agent_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  payload_json TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'pending',
  created_at TIMESTAMPTZ NOT NULL,
  created_by TEXT NOT NULL,
  applied_at TIMESTAMPTZ,
  server_allow_hosts TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS ix_agent_commands_pending ON agent_commands (agent_id, status, id);

CREATE TABLE IF NOT EXISTS custom_rules (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  rule_type TEXT NOT NULL,
  severity TEXT NOT NULL,
  action TEXT NOT NULL,
  channels_json TEXT NOT NULL,
  spec_json TEXT NOT NULL,
  scope_json TEXT NOT NULL DEFAULT '{}',
  compliance_json TEXT NOT NULL DEFAULT '[]',
  min_matches INTEGER NOT NULL DEFAULT 1,
  updated_at TIMESTAMPTZ NOT NULL,
  updated_by TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS siem_destinations (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  preset TEXT,
  config_json TEXT NOT NULL,
  stats_json TEXT NOT NULL DEFAULT '{}',
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE IF NOT EXISTS siem_forward_outbox (
  id BIGSERIAL PRIMARY KEY,
  destination_id TEXT NOT NULL,
  event_kind TEXT NOT NULL,
  event_json TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt_at BIGINT NOT NULL,
  created_at BIGINT NOT NULL,
  last_error TEXT
);
CREATE INDEX IF NOT EXISTS ix_siem_outbox_poll ON siem_forward_outbox (destination_id, status, next_attempt_at);

CREATE TABLE IF NOT EXISTS overview_daily_snapshots (
  day TEXT PRIMARY KEY,
  risk_score DOUBLE PRECISION NOT NULL,
  risk_components_json TEXT NOT NULL DEFAULT '{}',
  compliance_json TEXT NOT NULL DEFAULT '{}',
  recorded_at TIMESTAMPTZ NOT NULL
);

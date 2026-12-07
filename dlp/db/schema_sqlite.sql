-- DLP incident store - SQLite quick-start schema (same columns as schema_postgres.sql).
CREATE TABLE IF NOT EXISTS incidents (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  dedup_key TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL,
  event_ts TEXT NOT NULL,
  channel TEXT NOT NULL CHECK (channel IN ('network','email','endpoint','cloud')),
  source TEXT NOT NULL,
  event_type TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('low','medium','high','critical')),
  user_id TEXT,
  destination TEXT,
  desired_action TEXT NOT NULL,
  effective_action TEXT NOT NULL,
  mode TEXT NOT NULL,
  simulated INTEGER NOT NULL DEFAULT 1,
  visibility TEXT NOT NULL,
  rules TEXT NOT NULL,
  summary TEXT NOT NULL,
  notes TEXT NOT NULL,
  evidence_enc TEXT,
  policy_version INTEGER,
  status TEXT NOT NULL DEFAULT 'open'
    CHECK (status IN ('open','in_progress','resolved','false_positive','accepted_risk')),
  assignee TEXT,
  resolution TEXT,
  duplicate_deliveries INTEGER NOT NULL DEFAULT 0,
  retention_until TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  resolved_at TEXT
);
CREATE INDEX IF NOT EXISTS ix_inc_filter ON incidents (channel, severity, status, seq DESC);
CREATE INDEX IF NOT EXISTS ix_inc_status ON incidents (status, seq DESC);
CREATE INDEX IF NOT EXISTS ix_inc_retention ON incidents (retention_until);

CREATE TABLE IF NOT EXISTS comments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_seq INTEGER NOT NULL REFERENCES incidents(seq) ON DELETE CASCADE,
  ts TEXT NOT NULL, author TEXT NOT NULL, body TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS audit_log (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
  target TEXT, detail_json TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL UNIQUE);
CREATE TRIGGER IF NOT EXISTS trg_audit_no_update BEFORE UPDATE ON audit_log
  BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS trg_audit_no_delete BEFORE DELETE ON audit_log
  BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;

CREATE TABLE IF NOT EXISTS policy_versions (
  version INTEGER PRIMARY KEY, yaml TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('draft','active','retired')),
  author TEXT NOT NULL, created_at TEXT NOT NULL, comment TEXT, approved_by TEXT, activated_at TEXT,
  parent_version INTEGER);
CREATE UNIQUE INDEX IF NOT EXISTS ux_policy_one_active ON policy_versions (status) WHERE status = 'active';

CREATE TABLE IF NOT EXISTS policy_tests (
  id INTEGER PRIMARY KEY AUTOINCREMENT, version INTEGER NOT NULL REFERENCES policy_versions(version),
  ran_at TEXT NOT NULL, actor TEXT NOT NULL, results TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS coverage_gaps (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, connector TEXT NOT NULL, channel TEXT NOT NULL,
  detail TEXT NOT NULL, buffered_events INTEGER NOT NULL DEFAULT 0, resolved_at TEXT);
CREATE UNIQUE INDEX IF NOT EXISTS ux_gap_open ON coverage_gaps (connector) WHERE resolved_at IS NULL;
CREATE INDEX IF NOT EXISTS ix_inc_event_ts ON incidents (event_ts);
CREATE TABLE IF NOT EXISTS exception_hits (
  id INTEGER PRIMARY KEY AUTOINCREMENT, dedup_key TEXT NOT NULL, exception_id TEXT NOT NULL, rule_id TEXT NOT NULL,
  channel TEXT NOT NULL, user_id TEXT, destination TEXT, event_ts TEXT NOT NULL, created_at TEXT NOT NULL,
  UNIQUE (dedup_key, exception_id));
CREATE INDEX IF NOT EXISTS ix_exc_hits_ts ON exception_hits (event_ts);
CREATE TABLE IF NOT EXISTS ingest_buffer (
  id INTEGER PRIMARY KEY AUTOINCREMENT, channel TEXT NOT NULL, connector TEXT NOT NULL, created_at TEXT NOT NULL,
  n_events INTEGER NOT NULL, payload_enc TEXT NOT NULL, claimed_by TEXT, claimed_at TEXT);
CREATE TABLE IF NOT EXISTS connector_state (
  connector TEXT PRIMARY KEY, channel TEXT NOT NULL, available INTEGER NOT NULL, reason TEXT, updated_by TEXT,
  updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS console_users (
  username TEXT PRIMARY KEY, password_hash TEXT NOT NULL, roles TEXT NOT NULL, channels TEXT NOT NULL DEFAULT '[]',
  totp_secret_enc TEXT, totp_pending_enc TEXT, totp_last_step INTEGER, mfa_enrolled_at TEXT,
  recovery_hashes TEXT NOT NULL DEFAULT '[]', failed_attempts INTEGER NOT NULL DEFAULT 0, locked_until TEXT,
  disabled INTEGER NOT NULL DEFAULT 0, must_change_password INTEGER NOT NULL DEFAULT 1, last_login_at TEXT,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS console_sessions (
  token_hash TEXT PRIMARY KEY, username TEXT NOT NULL REFERENCES console_users(username) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('pending_mfa','enroll','full')), created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL, last_seen TEXT NOT NULL, mfa_at TEXT, attempts INTEGER NOT NULL DEFAULT 0, ip TEXT);
CREATE INDEX IF NOT EXISTS ix_console_sessions_user ON console_sessions (username);

-- v7: Windows endpoint agents
CREATE TABLE IF NOT EXISTS agents (
  agent_id TEXT PRIMARY KEY, host TEXT NOT NULL, os TEXT, arch TEXT, version TEXT, last_user TEXT,
  first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, protection TEXT NOT NULL DEFAULT '{}',
  queue_depth INTEGER NOT NULL DEFAULT 0, tamper_count INTEGER NOT NULL DEFAULT 0, last_tamper TEXT,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','retired')));
CREATE INDEX IF NOT EXISTS ix_agents_host ON agents (host);
CREATE TABLE IF NOT EXISTS agent_requests (
  id TEXT PRIMARY KEY, agent_id TEXT NOT NULL REFERENCES agents(agent_id),
  action TEXT NOT NULL CHECK (action IN ('uninstall','stop')), reason TEXT NOT NULL, requester TEXT NOT NULL,
  created_at TEXT NOT NULL, approver TEXT, approved_at TEXT, expires_at TEXT,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected','used','expired')));

-- v9: agent enrollment
CREATE TABLE IF NOT EXISTS incident_content (
  incident_seq INTEGER PRIMARY KEY, content_enc TEXT NOT NULL, bytes INTEGER NOT NULL, truncated INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL, expires_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_incident_content_exp ON incident_content (expires_at);
CREATE TABLE IF NOT EXISTS incident_shadow_copies (
  incident_seq INTEGER PRIMARY KEY REFERENCES incidents(seq) ON DELETE CASCADE,
  content_enc TEXT NOT NULL, bytes INTEGER NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_incident_shadow_exp ON incident_shadow_copies (expires_at);
CREATE TABLE IF NOT EXISTS incident_screenshots (
  incident_seq INTEGER PRIMARY KEY REFERENCES incidents(seq) ON DELETE CASCADE,
  image_enc TEXT NOT NULL, bytes INTEGER NOT NULL, mime TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_incident_screenshot_exp ON incident_screenshots (expires_at);
CREATE TABLE IF NOT EXISTS agent_releases (
  serial INTEGER PRIMARY KEY, version TEXT NOT NULL, ring TEXT NOT NULL CHECK (ring IN ('pilot','broad')),
  files TEXT NOT NULL, manifest TEXT NOT NULL, rollback INTEGER NOT NULL DEFAULT 0, rollback_of INTEGER, notes TEXT,
  created_by TEXT NOT NULL, created_at TEXT NOT NULL, promoted_by TEXT, promoted_at TEXT);
CREATE TABLE IF NOT EXISTS enrollment_tokens (
  token_hash TEXT PRIMARY KEY, label TEXT NOT NULL, device_group TEXT, uses_left INTEGER NOT NULL,
  expires_at TEXT NOT NULL, created_by TEXT NOT NULL, created_at TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS agent_request_nonces (
    agent_id TEXT NOT NULL,
    nonce TEXT NOT NULL,
    expires_at BIGINT NOT NULL,
    PRIMARY KEY (agent_id, nonce)
);
CREATE INDEX IF NOT EXISTS agent_request_nonce_expiry ON agent_request_nonces(expires_at);
CREATE TABLE IF NOT EXISTS notify_outbox (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  delivery_id TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL,
  payload TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  last_error TEXT
);
CREATE INDEX IF NOT EXISTS ix_notify_outbox_poll ON notify_outbox (status, next_attempt_at);

CREATE TABLE IF NOT EXISTS edm_indexes (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  kind TEXT NOT NULL,
  object_path TEXT NOT NULL,
  meta_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  created_by TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_commands (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  agent_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  payload_json TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'pending',
  created_at TEXT NOT NULL,
  created_by TEXT NOT NULL,
  applied_at TEXT,
  server_allow_hosts TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS ix_agent_commands_pending ON agent_commands (agent_id, status, id);

CREATE TABLE IF NOT EXISTS agent_vdi_sessions (
  golden_image_id TEXT NOT NULL,
  host TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  last_session_id TEXT,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (golden_image_id, host)
);

CREATE TABLE IF NOT EXISTS custom_rules (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  rule_type TEXT NOT NULL,
  severity TEXT NOT NULL,
  action TEXT NOT NULL,
  channels_json TEXT NOT NULL,
  spec_json TEXT NOT NULL,
  scope_json TEXT NOT NULL DEFAULT '{}',
  compliance_json TEXT NOT NULL DEFAULT '[]',
  min_matches INTEGER NOT NULL DEFAULT 1,
  updated_at TEXT NOT NULL,
  updated_by TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS siem_destinations (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  preset TEXT,
  config_json TEXT NOT NULL,
  stats_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS siem_forward_outbox (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  destination_id TEXT NOT NULL,
  event_kind TEXT NOT NULL,
  event_json TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  last_error TEXT
);
CREATE INDEX IF NOT EXISTS ix_siem_outbox_poll ON siem_forward_outbox (destination_id, status, next_attempt_at);

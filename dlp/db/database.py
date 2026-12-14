"""Database adapter: PostgreSQL (primary) or SQLite (zero-setup quick start).

    DLP_DATABASE_URL=postgresql://user:pass@host:5432/dlp   -> PostgreSQL
    DLP_DATABASE_URL=sqlite:///./data/dlp.sqlite3           -> SQLite

For PostgreSQL the adapter prefers **psycopg 3 + psycopg_pool** (production,
TLS, pooling). If psycopg is not installed it falls back to the built-in
`pgwire` client (loopback only, no TLS) - which is what the prototype's test
suite runs on in the build sandbox.

Store code writes portable SQL with `?` placeholders; the adapter rewrites
them for the active driver. Dialect-specific pieces (schema, locking) are
behind small methods here.
"""
from __future__ import annotations

import os
import re
import sqlite3
import threading
from contextlib import contextmanager
from importlib import resources
from typing import Any, Iterator


class IntegrityError(Exception):
    pass


_Q = re.compile(r"\?")


def _to_dollar(sql: str) -> str:
    n = 0

    def rep(_m):
        nonlocal n
        n += 1
        return f"${n}"
    return _Q.sub(rep, sql)


class Database:
    dialect: str

    def __init__(self, url: str):
        self.url = url
        self._lock = threading.RLock()
        self._local = threading.local()
        if url.startswith("sqlite"):
            self.dialect = "sqlite"
            path = url.split("sqlite:///", 1)[1] if "sqlite:///" in url else ":memory:"
            self._sqlite = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
            self._sqlite.row_factory = sqlite3.Row
            self._sqlite.execute("PRAGMA journal_mode=WAL")
            self._sqlite.execute("PRAGMA foreign_keys=ON")
            self.driver = "sqlite3"
        elif url.startswith(("postgresql", "postgres")):
            self.dialect = "postgresql"
            try:
                import psycopg  # noqa: F401
                from psycopg_pool import ConnectionPool
                from psycopg.rows import dict_row
                pool_max = max(1, min(20, int(os.environ.get("DLP_PG_POOL_MAX", "10"))))
                self._pool = ConnectionPool(
                    url,
                    min_size=1,
                    max_size=pool_max,
                    kwargs={
                        "row_factory": dict_row,
                        "autocommit": True,
                        "options": "-c TimeZone=UTC",
                    },
                    open=True,
                )
                self.driver = "psycopg"
            except ImportError:
                from . import pgwire
                self._pgwire = pgwire
                self._conn = pgwire.Connection(url)
                self.driver = "pgwire"
        else:
            raise ValueError(f"unsupported database URL: {url}")

    # ------------------------------------------------------------------ core
    def execute(self, sql: str, params: tuple | list = ()) -> list[dict]:
        return self._exec(sql, params)[0]

    def execute_rowcount(self, sql: str, params: tuple | list = ()) -> int:
        return self._exec(sql, params)[1]

    def _exec(self, sql: str, params) -> tuple[list[dict], int]:
        params = list(params)
        with self._lock:
            if self.dialect == "sqlite":
                try:
                    cur = self._sqlite.execute(sql, [int(p) if isinstance(p, bool) else p for p in params])
                except sqlite3.IntegrityError as e:
                    raise IntegrityError(str(e)) from e
                rows = [dict(r) for r in cur.fetchall()] if cur.description else []
                return rows, cur.rowcount
            if self.driver == "pgwire":
                try:
                    return self._conn.execute(_to_dollar(sql), params)
                except self._pgwire.IntegrityError as e:
                    raise IntegrityError(str(e)) from e
            import datetime as _dt
            import psycopg
            from psycopg.types.json import Jsonb
            params = [Jsonb(p) if isinstance(p, (dict, list)) else p for p in params]

            def norm(rows):   # match pgwire: timestamps as ISO strings
                return [{k: (v.isoformat() if isinstance(v, _dt.datetime) else v) for k, v in r.items()}
                        for r in rows]
            conn = getattr(self._local, "tx", None)
            import time as _time

            last_err: Exception | None = None
            for attempt in range(4):
                try:
                    if conn is not None:
                        cur = conn.execute(sql.replace("?", "%s"), params)
                        return (norm(cur.fetchall()) if cur.description else []), cur.rowcount
                    with self._pool.connection() as c:
                        cur = c.execute(sql.replace("?", "%s"), params)
                        return (norm(cur.fetchall()) if cur.description else []), cur.rowcount
                except psycopg.errors.IntegrityError as e:
                    raise IntegrityError(str(e)) from e
                except (psycopg.OperationalError, psycopg.InterfaceError) as e:
                    last_err = e
                    if conn is not None:
                        raise
                    try:
                        self._pool.check()
                    except Exception:  # noqa: BLE001
                        pass
                    _time.sleep(0.15 * (attempt + 1))
            if last_err is not None:
                raise last_err
            raise RuntimeError("database execute failed without error")

    @contextmanager
    def transaction(self) -> Iterator["Database"]:
        with self._lock:
            if self.dialect == "sqlite":
                self._sqlite.execute("BEGIN IMMEDIATE")
                try:
                    yield self
                    self._sqlite.execute("COMMIT")
                except BaseException:
                    self._sqlite.execute("ROLLBACK")
                    raise
            elif self.driver == "pgwire":
                self._conn.simple("BEGIN")
                try:
                    yield self
                    self._conn.simple("COMMIT")
                except BaseException:
                    self._conn.simple("ROLLBACK")
                    raise
            else:
                with self._pool.connection() as c:
                    with c.transaction():
                        self._local.tx = c
                        try:
                            yield self
                        finally:
                            self._local.tx = None

    AUDIT_LOCK, POLICY_LOCK = 7314001, 7314002

    def advisory_lock(self, key: int) -> None:
        """Serialize a critical section across app instances (call inside transaction())."""
        if self.dialect == "postgresql":
            self.execute("SELECT pg_advisory_xact_lock(?)", (key,))
        # SQLite: BEGIN IMMEDIATE already holds the database write lock.

    def _run_script(self, script: str) -> None:
        with self._lock:
            if self.dialect == "sqlite":
                self._sqlite.executescript(script)
            elif self.driver == "pgwire":
                self._conn.simple(script)
            elif getattr(self._local, "tx", None) is not None:
                self._local.tx.execute(script)
            else:
                with self._pool.connection() as c:
                    c.execute(script)

    SCHEMA_LOCK = 7314000

    def install_schema(self) -> None:
        """Idempotent. On PostgreSQL a session advisory lock serializes concurrent installs, so several
        replicas (or a migration Job racing a rolling update) can start at the same time safely."""
        if self.dialect != "postgresql":
            return self._install_schema()
        if self.driver == "psycopg":
            # session-level lock must be taken and released on the SAME pooled connection
            with self._pool.connection() as c:
                c.execute("SELECT pg_advisory_lock(%s)", (self.SCHEMA_LOCK,))
                try:
                    self._local.tx = c
                    self._install_schema()
                finally:
                    self._local.tx = None
                    c.execute("SELECT pg_advisory_unlock(%s)", (self.SCHEMA_LOCK,))
            return
        self.execute("SELECT pg_advisory_lock(?)", (self.SCHEMA_LOCK,))
        try:
            self._install_schema()
        finally:
            self.execute("SELECT pg_advisory_unlock(?)", (self.SCHEMA_LOCK,))

    def _install_schema(self) -> None:
        """Create tables/indexes (idempotent). On PostgreSQL also try the optional pg_trgm search indexes;
        if the role may not CREATE EXTENSION the app still works, search just falls back to scans."""
        name = "schema_postgres.sql" if self.dialect == "postgresql" else "schema_sqlite.sql"
        if self.dialect == "sqlite":
            # v1 -> v2 migration: SQLite has no ADD COLUMN IF NOT EXISTS
            cols = {r["name"] for r in self.execute("PRAGMA table_info(incidents)")}
            if cols and "resolved_at" not in cols:
                self.execute("ALTER TABLE incidents ADD COLUMN resolved_at TEXT")
            ddl = self.execute("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'incidents'")
            if ddl and "'cloud'" not in ddl[0]["sql"]:
                self._sqlite_rebuild_incidents(name)
        self._run_script(resources.files(__package__).joinpath(name).read_text())
        if self.dialect == "sqlite":
            self._sqlite_add_columns(self.SQLITE_V6)
            self._sqlite_add_columns(self.SQLITE_V8)
            self._sqlite_add_columns(self.SQLITE_V9)
            self._sqlite_add_columns(self.SQLITE_V10)
            self._sqlite_add_columns(self.SQLITE_V11)
            self._sqlite_add_columns(self.SQLITE_V12)
            self._sqlite_add_columns(self.SQLITE_V13)
            self._sqlite_add_columns(self.SQLITE_V14)
            if self.dialect == "postgresql":
                self.execute(
                    "UPDATE agents SET demo_fleet = TRUE WHERE demo_fleet = FALSE AND protection LIKE '%demo_fleet%'",
                )
            else:
                self.execute(
                    "UPDATE agents SET demo_fleet = 1 WHERE demo_fleet = 0 AND protection LIKE '%demo_fleet%'",
                )
        self.search_indexes, self.optional_error = False, None
        if self.dialect == "postgresql":
            try:
                self._run_script(resources.files(__package__).joinpath("schema_postgres_search.sql").read_text())
                self.search_indexes = True
            except Exception as e:  # noqa: BLE001 - typically insufficient privilege for CREATE EXTENSION
                self.optional_error = str(e)

    # v6 (PCI DSS) columns: SQLite has no ADD COLUMN IF NOT EXISTS, so add the missing ones explicitly.
    SQLITE_V6 = {
        "incidents": {"compliance": "TEXT NOT NULL DEFAULT '[]'", "checklist": "TEXT NOT NULL DEFAULT '[]'",
                      "has_pan": "INTEGER NOT NULL DEFAULT 0", "has_sad": "INTEGER NOT NULL DEFAULT 0",
                      "pan_shredded_at": "TEXT"},
        "coverage_gaps": {"cause": "TEXT", "remediation": "TEXT"},
        "console_users": {"password_history": "TEXT NOT NULL DEFAULT '[]'"},
    }
    SQLITE_V9 = {"agents": {"device_group": "TEXT", "credential_hash": "TEXT",
                            "auth_method": "TEXT NOT NULL DEFAULT 'shared_token'", "enrolled_at": "TEXT",
                            "revoked_at": "TEXT", "policy_serial": "INTEGER", "policy_version": "TEXT",
                            "policy_fetched_at": "TEXT", "channels": "TEXT NOT NULL DEFAULT '{}'"}}
    SQLITE_V10 = {"agents": {"update_ring": "TEXT NOT NULL DEFAULT 'broad'", "update_serial": "INTEGER",
                             "update_status": "TEXT", "update_detail": "TEXT"}}
    SQLITE_V11 = {"policy_versions": {"pilot_groups": "TEXT", "pilot_by": "TEXT", "pilot_at": "TEXT",
                                      "pilot_ended_at": "TEXT"}}
    SQLITE_V12 = {"agents": {"run_mode": "TEXT"}}
    SQLITE_V13 = {"agents": {"vdi_golden_image": "TEXT", "vdi_session_id": "TEXT"},
                  "enrollment_tokens": {"vdi_golden_image": "TEXT"}}
    SQLITE_V14 = {"agents": {"demo_fleet": "INTEGER NOT NULL DEFAULT 0"}}
    SQLITE_V8 = {"incidents": {"outcome": "TEXT NOT NULL DEFAULT 'not_verified'", "outcome_detail": "TEXT",
                               "offline": "INTEGER NOT NULL DEFAULT 0", "agent_policy_version": "TEXT"}}

    def _sqlite_add_columns(self, spec: dict[str, dict[str, str]]) -> None:
        for table, cols in spec.items():
            have = {r["name"] for r in self.execute(f"PRAGMA table_info({table})")}
            for col, ddl in cols.items():
                if have and col not in have:
                    self.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")

    def _sqlite_rebuild_incidents(self, schema_name: str) -> None:
        """v3 -> v4 on SQLite: widen the channel CHECK (adds 'cloud'). SQLite cannot alter a CHECK, so the
        table is rebuilt; legacy_alter_table keeps comments' FK pointing at `incidents`, data is copied 1:1."""
        script = resources.files(__package__).joinpath(schema_name).read_text()
        with self._lock:
            c = self._sqlite
            c.execute("PRAGMA foreign_keys = OFF")
            c.execute("PRAGMA legacy_alter_table = ON")
            try:
                c.execute("ALTER TABLE incidents RENAME TO incidents_pre_v4")
                for ix in [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type = 'index' AND "
                                                   "tbl_name = 'incidents_pre_v4' AND sql IS NOT NULL")]:
                    c.execute(f"DROP INDEX {ix}")
                c.executescript(script)
                old = [r[1] for r in c.execute("PRAGMA table_info(incidents_pre_v4)")]
                new = {r[1] for r in c.execute("PRAGMA table_info(incidents)")}
                cols = ", ".join(x for x in old if x in new)
                c.execute(f"INSERT INTO incidents ({cols}) SELECT {cols} FROM incidents_pre_v4")
                c.execute("DROP TABLE incidents_pre_v4")
            finally:
                c.execute("PRAGMA legacy_alter_table = OFF")
                c.execute("PRAGMA foreign_keys = ON")

    def reset(self) -> None:
        """Drop all DLP tables (tests only)."""
        tables = ["siem_forward_outbox", "siem_destinations", "ueba_daily_activity", "agent_silence_episodes",
                  "agent_silence_responses", "media_sanitization_records",
                  "notify_outbox", "agent_request_nonces",
                  "agent_vdi_sessions", "edm_indexes", "agent_commands",
                  "incident_screenshots", "incident_shadow_copies",
                  "incident_content", "agent_releases",
                  "enrollment_tokens", "agent_requests", "agents", "console_sessions", "console_users", "comments",
                  "exception_hits", "ingest_buffer", "connector_state", "incidents", "audit_log", "policy_tests",
                  "policy_versions", "coverage_gaps", "custom_rules", "overview_daily_snapshots"]
        for t in tables:
            self.execute(f"DROP TABLE IF EXISTS {t}" + (" CASCADE" if self.dialect == "postgresql" else ""))

    def close(self) -> None:
        if self.dialect == "sqlite":
            self._sqlite.close()
        elif self.driver == "pgwire":
            self._conn.close()
        else:
            self._pool.close()

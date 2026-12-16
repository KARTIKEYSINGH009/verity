"""Trace log: every request through the gateway is recorded here.

Two backends, chosen by configuration:
- SQLite (default): a local file — right for local dev, self-hosters
  and the public mock demo. On serverless filesystems it is ephemeral.
- Postgres (DATABASE_URL set, e.g. Neon): traces persist across
  redeploys and carry a per-client identity (a hash prefix of the
  calling client key — never the raw key), so records can be filtered
  per client. Used by real client deployments.
"""
import contextvars
import json
import sqlite3
import tempfile
import threading
import time
from pathlib import Path

from . import config

_COLUMNS = ("ts, model, input_text, output_text, latency_ms, blocked,"
            " flags_json, faithfulness, client_id, decision_id")


def _use_postgres() -> bool:
    url = config.DATABASE_URL or ""
    return url.startswith(("postgres://", "postgresql://"))


# --- SQLite backend ----------------------------------------------------------


def _fallback_path() -> str:
    return str(Path(tempfile.gettempdir()) / "verity.db")


def _connect():
    try:
        conn = sqlite3.connect(config.DB_PATH)
    except sqlite3.OperationalError:
        # Configured path is unwritable (e.g. read-only serverless
        # filesystem): fall back to the temp dir instead of crashing.
        fallback = _fallback_path()
        if config.DB_PATH == fallback:
            raise
        config.DB_PATH = fallback
        conn = sqlite3.connect(config.DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _sqlite_init() -> None:
    try:
        _sqlite_init_once()
    except sqlite3.OperationalError:
        fallback = _fallback_path()
        if config.DB_PATH == fallback:
            raise
        config.DB_PATH = fallback
        _sqlite_init_once()


def _sqlite_init_once() -> None:
    conn = _connect()
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS traces (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts REAL NOT NULL,
            model TEXT NOT NULL,
            input_text TEXT NOT NULL,
            output_text TEXT NOT NULL,
            latency_ms REAL NOT NULL,
            blocked INTEGER NOT NULL DEFAULT 0,
            flags_json TEXT NOT NULL DEFAULT '[]',
            faithfulness REAL,
            client_id TEXT NOT NULL DEFAULT '',
            decision_id TEXT NOT NULL DEFAULT ''
        )
        """
    )
    # Older databases predate the client_id column.
    cols = {r[1] for r in conn.execute("PRAGMA table_info(traces)")}
    if "client_id" not in cols:
        conn.execute(
            "ALTER TABLE traces ADD COLUMN client_id TEXT NOT NULL"
            " DEFAULT ''")
    # Older databases predate the decision_id column (MCP receipts).
    cols = {r[1] for r in conn.execute("PRAGMA table_info(traces)")}
    if "decision_id" not in cols:
        conn.execute(
            "ALTER TABLE traces ADD COLUMN decision_id TEXT NOT NULL"
            " DEFAULT ''")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS traces_client_ts"
        " ON traces (client_id, ts)")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS pilot_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts REAL NOT NULL,
            company TEXT NOT NULL,
            email TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT '',
            use_case TEXT NOT NULL DEFAULT '',
            provider TEXT NOT NULL DEFAULT '',
            volume TEXT NOT NULL DEFAULT '',
            challenges TEXT NOT NULL DEFAULT '',
            timeline TEXT NOT NULL DEFAULT ''
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL UNIQUE,
            pw_hash TEXT NOT NULL,
            company TEXT NOT NULL DEFAULT '',
            plan TEXT NOT NULL DEFAULT 'free',
            email_verified INTEGER NOT NULL DEFAULT 1,
            created_ts REAL NOT NULL,
            totp_secret TEXT,
            totp_enabled INTEGER NOT NULL DEFAULT 0,
            totp_last_step INTEGER
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS auth_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            purpose TEXT NOT NULL,
            token_hash TEXT NOT NULL UNIQUE,
            created_ts REAL NOT NULL,
            expires_ts REAL NOT NULL,
            used_ts REAL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            created_ts REAL NOT NULL,
            expires_ts REAL NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS api_keys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            key_hash TEXT NOT NULL UNIQUE,
            key_hint TEXT NOT NULL DEFAULT '',
            created_ts REAL NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0,
            scopes TEXT NOT NULL DEFAULT 'chat,mcp',
            expires_ts REAL
        )
        """
    )
    # Older databases predate key scopes/expiry (2026-12-16). Existing
    # keys keep full scopes and no expiry: the defaults above.
    cols = {r[1] for r in conn.execute("PRAGMA table_info(api_keys)")}
    if "scopes" not in cols:
        conn.execute(
            "ALTER TABLE api_keys ADD COLUMN scopes TEXT NOT NULL"
            " DEFAULT 'chat,mcp'")
    if "expires_ts" not in cols:
        conn.execute("ALTER TABLE api_keys ADD COLUMN expires_ts REAL")
    # Older databases predate TOTP two-factor (2026-12-16).
    cols = {r[1] for r in conn.execute("PRAGMA table_info(users)")}
    if "totp_secret" not in cols:
        conn.execute("ALTER TABLE users ADD COLUMN totp_secret TEXT")
    if "totp_enabled" not in cols:
        conn.execute(
            "ALTER TABLE users ADD COLUMN totp_enabled INTEGER"
            " NOT NULL DEFAULT 0")
    if "totp_last_step" not in cols:
        conn.execute(
            "ALTER TABLE users ADD COLUMN totp_last_step INTEGER")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS recovery_codes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            code_hash TEXT NOT NULL,
            used_ts REAL
        )
        """
    )
    conn.commit()
    conn.close()


def _sqlite_log(model, input_text, output_text, latency_ms, blocked,
                flags, faithfulness, client_id, decision_id="") -> int:
    _sqlite_init()
    conn = _connect()
    cur = conn.execute(
        f"INSERT INTO traces ({_COLUMNS})"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (time.time(), model, input_text, output_text, latency_ms,
         int(blocked), json.dumps(list(flags)), faithfulness, client_id,
         decision_id),
    )
    conn.commit()
    row_id = cur.lastrowid
    if config.TRACE_RETENTION_DAYS > 0:
        cutoff = time.time() - config.TRACE_RETENTION_DAYS * 86400
        conn.execute("DELETE FROM traces WHERE ts < ?", (cutoff,))
        conn.commit()
    conn.close()
    return row_id


def _sqlite_recent(limit, client_id):
    _sqlite_init()
    conn = _connect()
    if client_id is None:
        rows = conn.execute(
            "SELECT * FROM traces ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM traces WHERE client_id = ?"
            " ORDER BY id DESC LIMIT ?", (client_id, limit)
        ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


# --- Postgres backend --------------------------------------------------------

_PG_SCHEMA = """
CREATE TABLE IF NOT EXISTS traces (
    id BIGSERIAL PRIMARY KEY,
    ts DOUBLE PRECISION NOT NULL,
    model TEXT NOT NULL,
    input_text TEXT NOT NULL,
    output_text TEXT NOT NULL,
    latency_ms DOUBLE PRECISION NOT NULL,
    blocked INTEGER NOT NULL DEFAULT 0,
    flags_json TEXT NOT NULL DEFAULT '[]',
    faithfulness DOUBLE PRECISION,
    client_id TEXT NOT NULL DEFAULT '',
    decision_id TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS traces_client_ts
    ON traces (client_id, ts);
CREATE TABLE IF NOT EXISTS pilot_requests (
    id BIGSERIAL PRIMARY KEY,
    ts DOUBLE PRECISION NOT NULL,
    company TEXT NOT NULL,
    email TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT '',
    use_case TEXT NOT NULL DEFAULT '',
    provider TEXT NOT NULL DEFAULT '',
    volume TEXT NOT NULL DEFAULT '',
    challenges TEXT NOT NULL DEFAULT '',
    timeline TEXT NOT NULL DEFAULT ''
)
"""

_PG_PORTAL_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id BIGSERIAL PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    pw_hash TEXT NOT NULL,
    company TEXT NOT NULL DEFAULT '',
    plan TEXT NOT NULL DEFAULT 'free',
    email_verified INTEGER NOT NULL DEFAULT 1,
    created_ts DOUBLE PRECISION NOT NULL,
    totp_secret TEXT,
    totp_enabled INTEGER NOT NULL DEFAULT 0,
    totp_last_step BIGINT
);
CREATE TABLE IF NOT EXISTS auth_tokens (
    id BIGSERIAL PRIMARY KEY,
    user_id BIGINT NOT NULL,
    purpose TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    created_ts DOUBLE PRECISION NOT NULL,
    expires_ts DOUBLE PRECISION NOT NULL,
    used_ts DOUBLE PRECISION
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id BIGINT NOT NULL,
    created_ts DOUBLE PRECISION NOT NULL,
    expires_ts DOUBLE PRECISION NOT NULL
);
CREATE TABLE IF NOT EXISTS api_keys (
    id BIGSERIAL PRIMARY KEY,
    user_id BIGINT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    key_hint TEXT NOT NULL DEFAULT '',
    created_ts DOUBLE PRECISION NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    scopes TEXT NOT NULL DEFAULT 'chat,mcp',
    expires_ts DOUBLE PRECISION
);
CREATE TABLE IF NOT EXISTS recovery_codes (
    id BIGSERIAL PRIMARY KEY,
    user_id BIGINT NOT NULL,
    code_hash TEXT NOT NULL,
    used_ts DOUBLE PRECISION
)
"""

_PILOT_COLUMNS = ("ts, company, email, role, use_case, provider,"
                  " volume, challenges, timeline")


_PG_CONNECT_TIMEOUT_S = 10
# One cached Postgres connection per thread, and the URL the schema DDL
# last ran against. See _pg_connect / _pg_init below.
_PG_LOCAL = threading.local()
_PG_INIT_LOCK = threading.Lock()
_PG_INIT_URL: str | None = None


def _pg_connect_new():
    """One fresh Postgres connection. connect_timeout bounds a stalled
    Neon wake-up instead of hanging the request indefinitely."""
    import psycopg
    from psycopg.rows import dict_row
    return psycopg.connect(config.DATABASE_URL, row_factory=dict_row,
                           connect_timeout=_PG_CONNECT_TIMEOUT_S)


def _pg_connect():
    """One Postgres connection per thread, reused across calls.

    Every store call used to open a fresh connection (and _pg_init opened
    another one for DDL first), so a single dashboard load paid for ~12
    sequential Neon connects and could exceed the 45s client timeout when
    the free-tier compute was asleep — that is the Loading timeout users
    hit in production. Reuse cuts that to one connect per warm thread.
    A closed or dead connection is detected with a cheap probe and
    replaced transparently. Callers keep using `with _pg_connect() as
    conn:`; psycopg's context manager commits/rolls back on exit but
    does not close the connection, so the cache survives it.
    """
    url = config.DATABASE_URL or ""
    conn = getattr(_PG_LOCAL, "conn", None)
    if conn is not None and getattr(_PG_LOCAL, "url", None) != url:
        # Database changed under this thread (tests swap DATABASE_URL):
        # drop the connection that belongs to the old database.
        try:
            conn.close()
        except Exception:
            pass
        conn = None
        _PG_LOCAL.conn = None
    if conn is not None:
        try:
            if getattr(conn, "closed", 0):
                raise ConnectionError("cached connection closed")
            conn.execute("SELECT 1")
            return conn
        except Exception:
            try:
                conn.close()
            except Exception:
                pass
            _PG_LOCAL.conn = None
    conn = _pg_connect_new()
    _PG_LOCAL.conn = conn
    _PG_LOCAL.url = url
    return conn


def _pg_init() -> None:
    """Create the Postgres schema once per database URL, not once per
    query. The DDL is idempotent, so re-running after a URL change (or
    after a failed first attempt) is safe; the flag is keyed by URL so
    tests that swap DATABASE_URL still get their schema."""
    global _PG_INIT_URL
    url = config.DATABASE_URL or ""
    if _PG_INIT_URL == url:
        return
    with _PG_INIT_LOCK:
        if _PG_INIT_URL == url:
            return
        with _pg_connect() as conn:
            conn.execute(_PG_SCHEMA)
            conn.execute(_PG_PORTAL_SCHEMA)
            # Older databases predate the decision_id column.
            conn.execute(
                "ALTER TABLE traces ADD COLUMN IF NOT EXISTS"
                " decision_id TEXT NOT NULL DEFAULT ''")
            # Older databases predate key scopes/expiry (2026-12-16).
            conn.execute(
                "ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS"
                " scopes TEXT NOT NULL DEFAULT 'chat,mcp'")
            conn.execute(
                "ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS"
                " expires_ts DOUBLE PRECISION")
            # Older databases predate TOTP two-factor (2026-12-16).
            conn.execute(
                "ALTER TABLE users ADD COLUMN IF NOT EXISTS"
                " totp_secret TEXT")
            conn.execute(
                "ALTER TABLE users ADD COLUMN IF NOT EXISTS"
                " totp_enabled INTEGER NOT NULL DEFAULT 0")
            conn.execute(
                "ALTER TABLE users ADD COLUMN IF NOT EXISTS"
                " totp_last_step BIGINT")
        _PG_INIT_URL = url


def _pg_log(model, input_text, output_text, latency_ms, blocked,
            flags, faithfulness, client_id, decision_id="") -> int:
    _pg_init()
    with _pg_connect() as conn:
        row = conn.execute(
            f"INSERT INTO traces ({_COLUMNS})"
            " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)"
            " RETURNING id",
            (time.time(), model, input_text, output_text, latency_ms,
             int(blocked), json.dumps(list(flags)), faithfulness,
             client_id, decision_id),
        ).fetchone()
        if config.TRACE_RETENTION_DAYS > 0:
            cutoff = time.time() - config.TRACE_RETENTION_DAYS * 86400
            conn.execute("DELETE FROM traces WHERE ts < %s", (cutoff,))
    return row["id"]


def _pg_recent(limit, client_id):
    _pg_init()
    with _pg_connect() as conn:
        if client_id is None:
            rows = conn.execute(
                "SELECT * FROM traces ORDER BY id DESC LIMIT %s",
                (limit,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM traces WHERE client_id = %s"
                " ORDER BY id DESC LIMIT %s", (client_id, limit),
            ).fetchall()
    return [dict(r) for r in rows]


# --- Public interface --------------------------------------------------------


def init_db() -> None:
    if _use_postgres():
        _pg_init()
    else:
        _sqlite_init()


def _db_text(value):
    """Make a string safe to persist on either backend.

    Postgres TEXT rejects NUL bytes and lone surrogates, both of
    which a JSON payload can carry; SQLite tolerates them, which hid
    a production-only 500 (found by the round-2 Deep Hat fuzz run,
    2026-10-22) behind green local tests. Valid text passes through
    unchanged."""
    if not isinstance(value, str):
        return value
    return (value.replace("\x00", "")
            .encode("utf-8", "replace").decode("utf-8", "replace"))


# Trace writes are observability, not part of the answer: during an
# HTTP request they run as background tasks after the response is sent
# (the gateway middleware installs the collector), so a slow database
# never delays the guard's reply. Outside a request (tests, CLI) the
# write stays synchronous. Blocked-request traces are included: the
# middleware attaches the tasks to error responses too.
_TRACE_BACKGROUND = contextvars.ContextVar(
    "verity_trace_background", default=None)


def set_trace_background(tasks):
    """Install the request's background-task collector; returns a token."""
    return _TRACE_BACKGROUND.set(tasks)


def reset_trace_background(token) -> None:
    _TRACE_BACKGROUND.reset(token)


def log_trace(model, input_text, output_text, latency_ms,
              blocked=False, flags=(), faithfulness=None,
              client_id="", decision_id="") -> int:
    tasks = _TRACE_BACKGROUND.get()
    if tasks is not None:
        tasks.add_task(_log_trace_sync, model, input_text, output_text,
                       latency_ms, blocked, tuple(flags), faithfulness,
                       client_id, decision_id)
        return 0
    return _log_trace_sync(model, input_text, output_text, latency_ms,
                           blocked, flags, faithfulness, client_id,
                           decision_id)


def _log_trace_sync(model, input_text, output_text, latency_ms,
                    blocked=False, flags=(), faithfulness=None,
                    client_id="", decision_id="") -> int:
    model, input_text, output_text, client_id, decision_id = (
        _db_text(model) or "", _db_text(input_text) or "",
        _db_text(output_text) or "", _db_text(client_id) or "",
        _db_text(decision_id) or "")
    if _use_postgres():
        row_id = _pg_log(model, input_text, output_text, latency_ms,
                         blocked, flags, faithfulness, client_id,
                         decision_id)
    else:
        row_id = _sqlite_log(model, input_text, output_text, latency_ms,
                             blocked, flags, faithfulness, client_id,
                             decision_id)
    # Post-write hook (usage alerts): runs in the background task with
    # the trace, never on the reply path, and must never break logging.
    if _TRACE_WRITTEN_HOOK is not None and client_id:
        try:
            _TRACE_WRITTEN_HOOK(client_id)
        except Exception:
            pass
    return row_id


_TRACE_WRITTEN_HOOK = None


def set_trace_written_hook(fn) -> None:
    global _TRACE_WRITTEN_HOOK
    _TRACE_WRITTEN_HOOK = fn


def recent_traces(limit=50, client_id=None):
    """Most recent traces; pass client_id to see only one client's."""
    if _use_postgres():
        return _pg_recent(limit, client_id)
    return _sqlite_recent(limit, client_id)


def _sqlite_log_pilot_request(values) -> int:
    _sqlite_init()
    conn = _connect()
    cur = conn.execute(
        f"INSERT INTO pilot_requests ({_PILOT_COLUMNS})"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (time.time(), *values),
    )
    conn.commit()
    row_id = cur.lastrowid
    conn.close()
    return row_id


def _pg_log_pilot_request(values) -> int:
    _pg_init()
    with _pg_connect() as conn:
        row = conn.execute(
            f"INSERT INTO pilot_requests ({_PILOT_COLUMNS})"
            " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id",
            (time.time(), *values),
        ).fetchone()
    return row["id"]


def log_pilot_request(company, email, role="", use_case="", provider="",
                      volume="", challenges="", timeline="") -> int:
    """Record a pilot request from the public /pilot form. Contact and
    scoping details only — never credentials (the endpoint rejects
    secret-shaped fields before this is called)."""
    values = tuple(_db_text(v) for v in
                   (company, email, role, use_case, provider, volume,
                    challenges, timeline))
    if _use_postgres():
        return _pg_log_pilot_request(values)
    return _sqlite_log_pilot_request(values)


def recent_pilot_requests(limit=50):
    if _use_postgres():
        _pg_init()
        with _pg_connect() as conn:
            rows = conn.execute(
                "SELECT * FROM pilot_requests ORDER BY id DESC LIMIT %s",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]
    _sqlite_init()
    conn = _connect()
    rows = conn.execute(
        "SELECT * FROM pilot_requests ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


# --- Client accounts (portal) ------------------------------------------------
# Users sign up on the site, get a personal API key, and see only their
# own traces. Passwords are stored as salted PBKDF2 hashes (computed in
# the gateway); API keys are stored as SHA-256 hashes — the plaintext is
# shown once at issuance and can never be recovered from the database.
# A key's trace identity (client_id) is the first 12 hex chars of its
# hash, the same scheme the gateway uses for env-configured keys.


class DuplicateEmail(Exception):
    pass


def _rows(sqlite_sql, pg_sql, params=(), fetch="all"):
    if _use_postgres():
        _pg_init()
        with _pg_connect() as conn:
            cur = conn.execute(pg_sql, params)
            if fetch == "one":
                row = cur.fetchone()
                return dict(row) if row else None
            if fetch == "none":
                if "RETURNING" in pg_sql.upper():
                    row = cur.fetchone()
                    return row["id"] if row else None
                return None
            return [dict(r) for r in cur.fetchall()]
    _sqlite_init()
    conn = _connect()
    cur = conn.execute(sqlite_sql, params)
    if fetch == "one":
        row = cur.fetchone()
        result = dict(row) if row else None
    elif fetch == "none":
        result = cur.lastrowid
    else:
        result = [dict(r) for r in cur.fetchall()]
    conn.commit()
    conn.close()
    return result


def create_user(email, pw_hash, company="", email_verified=True) -> int:
    email, company = _db_text(email), _db_text(company)
    _ensure_auth_schema()
    try:
        return _rows(
            "INSERT INTO users (email, pw_hash, company,"
            " email_verified, created_ts) VALUES (?, ?, ?, ?, ?)",
            "INSERT INTO users (email, pw_hash, company,"
            " email_verified, created_ts)"
            " VALUES (%s, %s, %s, %s, %s) RETURNING id",
            (email, pw_hash, company, 1 if email_verified else 0,
             time.time()), fetch="none")
    except Exception as exc:  # unique violation, either backend
        if "unique" in str(exc).lower() or "duplicate" in str(exc).lower():
            raise DuplicateEmail(email) from exc
        raise


def get_user_by_email(email):
    return _rows("SELECT * FROM users WHERE email = ?",
                 "SELECT * FROM users WHERE email = %s",
                 (email,), fetch="one")


def get_user_by_id(user_id):
    return _rows("SELECT * FROM users WHERE id = ?",
                 "SELECT * FROM users WHERE id = %s",
                 (user_id,), fetch="one")


def create_session(user_id, token_hash, ttl_seconds) -> None:
    now = time.time()
    _rows("INSERT INTO sessions (token_hash, user_id, created_ts,"
          " expires_ts) VALUES (?, ?, ?, ?)",
          "INSERT INTO sessions (token_hash, user_id, created_ts,"
          " expires_ts) VALUES (%s, %s, %s, %s)",
          (token_hash, user_id, now, now + ttl_seconds), fetch="none")


def get_user_by_session(token_hash):
    row = _rows("SELECT user_id, expires_ts FROM sessions"
                " WHERE token_hash = ?",
                "SELECT user_id, expires_ts FROM sessions"
                " WHERE token_hash = %s",
                (token_hash,), fetch="one")
    if not row:
        return None
    if row["expires_ts"] < time.time():
        delete_session(token_hash)
        return None
    return get_user_by_id(row["user_id"])


def delete_session(token_hash) -> None:
    _rows("DELETE FROM sessions WHERE token_hash = ?",
          "DELETE FROM sessions WHERE token_hash = %s",
          (token_hash,), fetch="none")


# --- Auth security: email verification + one-time tokens ----------------

def _ensure_auth_schema() -> None:
    """Adds email_verified (existing accounts grandfathered as
    verified) and the auth_tokens table to databases created before
    this feature existed. Idempotent; runs per call like the
    marketing-columns migration (a once-per-process flag breaks when
    the database file changes under the process)."""
    if _use_postgres():
        _exec("ALTER TABLE users ADD COLUMN IF NOT EXISTS"
              " email_verified INTEGER NOT NULL DEFAULT 1",
              "ALTER TABLE users ADD COLUMN IF NOT EXISTS"
              " email_verified INTEGER NOT NULL DEFAULT 1", ())
        _exec("CREATE TABLE IF NOT EXISTS auth_tokens ("
              " id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL,"
              " purpose TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE,"
              " created_ts DOUBLE PRECISION NOT NULL,"
              " expires_ts DOUBLE PRECISION NOT NULL,"
              " used_ts DOUBLE PRECISION)",
              "CREATE TABLE IF NOT EXISTS auth_tokens ("
              " id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL,"
              " purpose TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE,"
              " created_ts DOUBLE PRECISION NOT NULL,"
              " expires_ts DOUBLE PRECISION NOT NULL,"
              " used_ts DOUBLE PRECISION)", ())
    else:
        cols = [r["name"] for r in _rows(
            "SELECT name FROM pragma_table_info('users')",
            "SELECT name FROM pragma_table_info('users')", ())]
        if "email_verified" not in cols:
            _exec("ALTER TABLE users ADD COLUMN email_verified"
                  " INTEGER NOT NULL DEFAULT 1",
                  "ALTER TABLE users ADD COLUMN email_verified"
                  " INTEGER NOT NULL DEFAULT 1", ())
        _exec("CREATE TABLE IF NOT EXISTS auth_tokens ("
              " id INTEGER PRIMARY KEY AUTOINCREMENT,"
              " user_id INTEGER NOT NULL, purpose TEXT NOT NULL,"
              " token_hash TEXT NOT NULL UNIQUE,"
              " created_ts REAL NOT NULL, expires_ts REAL NOT NULL,"
              " used_ts REAL)",
              "CREATE TABLE IF NOT EXISTS auth_tokens ("
              " id INTEGER PRIMARY KEY AUTOINCREMENT,"
              " user_id INTEGER NOT NULL, purpose TEXT NOT NULL,"
              " token_hash TEXT NOT NULL UNIQUE,"
              " created_ts REAL NOT NULL, expires_ts REAL NOT NULL,"
              " used_ts REAL)", ())


def get_email_verified(user_id) -> bool:
    _ensure_auth_schema()
    row = _rows("SELECT email_verified FROM users WHERE id = ?",
                "SELECT email_verified FROM users WHERE id = %s",
                (user_id,), fetch="one")
    return bool(row and row["email_verified"])


def set_email_verified(user_id) -> None:
    _ensure_auth_schema()
    _exec("UPDATE users SET email_verified = 1 WHERE id = ?",
          "UPDATE users SET email_verified = 1 WHERE id = %s",
          (user_id,))


def update_user_password(user_id, pw_hash) -> None:
    _exec("UPDATE users SET pw_hash = ? WHERE id = ?",
          "UPDATE users SET pw_hash = %s WHERE id = %s",
          (pw_hash, user_id))


def delete_user_sessions(user_id) -> None:
    _rows("DELETE FROM sessions WHERE user_id = ?",
          "DELETE FROM sessions WHERE user_id = %s",
          (user_id,), fetch="none")


def issue_auth_token(user_id, purpose, token_hash, expires_ts) -> None:
    """One live token per user+purpose: issuing replaces the old one."""
    _ensure_auth_schema()
    _exec("DELETE FROM auth_tokens WHERE user_id = ? AND purpose = ?",
          "DELETE FROM auth_tokens WHERE user_id = %s"
          " AND purpose = %s", (user_id, purpose))
    _exec("INSERT INTO auth_tokens (user_id, purpose, token_hash,"
          " created_ts, expires_ts) VALUES (?, ?, ?, ?, ?)",
          "INSERT INTO auth_tokens (user_id, purpose, token_hash,"
          " created_ts, expires_ts) VALUES (%s, %s, %s, %s, %s)",
          (user_id, purpose, token_hash, time.time(), expires_ts))


def get_auth_token(token_hash, purpose):
    _ensure_auth_schema()
    return _rows("SELECT * FROM auth_tokens WHERE token_hash = ?"
                 " AND purpose = ?",
                 "SELECT * FROM auth_tokens WHERE token_hash = %s"
                 " AND purpose = %s",
                 (token_hash, purpose), fetch="one")


def consume_auth_token(token_id) -> None:
    _exec("UPDATE auth_tokens SET used_ts = ? WHERE id = ?",
          "UPDATE auth_tokens SET used_ts = %s WHERE id = %s",
          (time.time(), token_id))


def claim_auth_token(token_id) -> bool:
    """Atomically consume a one-time token (audit batch 2, finding 5).

    A single conditional UPDATE marks the token used only if it is
    still unused and unexpired, so two concurrent requests presenting
    the same token cannot both succeed — exactly one caller wins.
    Returns True for the winner, False for everyone else. (The older
    check-then-consume pair left a race window between the SELECT in
    the gateway's _token_row and the unconditional UPDATE.)"""
    _ensure_auth_schema()
    now = time.time()
    if _use_postgres():
        _pg_init()
        with _pg_connect() as conn:
            cur = conn.execute(
                "UPDATE auth_tokens SET used_ts = %s WHERE id = %s"
                " AND used_ts IS NULL AND expires_ts > %s",
                (now, token_id, now))
            return cur.rowcount == 1
    conn = _connect()
    cur = conn.execute(
        "UPDATE auth_tokens SET used_ts = ? WHERE id = ?"
        " AND used_ts IS NULL AND expires_ts > ?",
        (now, token_id, now))
    conn.commit()
    claimed = cur.rowcount == 1
    conn.close()
    return claimed


# --- Email marketing: opt-in state, unsubscribe tokens, send log ---------

def _exec(sqlite_sql, pg_sql, params) -> None:
    _rows(sqlite_sql, pg_sql, params, fetch="none")

def _ensure_marketing_columns() -> None:
    if _use_postgres():
        for stmt in (
                "ALTER TABLE users ADD COLUMN IF NOT EXISTS"
                " marketing_opt_in INTEGER NOT NULL DEFAULT 0",
                "ALTER TABLE users ADD COLUMN IF NOT EXISTS"
                " unsubscribe_token TEXT"):
            _exec(stmt, stmt, ())
    else:
        cols = [r["name"] for r in _rows(
            "SELECT name FROM pragma_table_info('users')",
            "SELECT name FROM pragma_table_info('users')", ())]
        if "marketing_opt_in" not in cols:
            _exec("ALTER TABLE users ADD COLUMN marketing_opt_in"
                  " INTEGER NOT NULL DEFAULT 0",
                  "ALTER TABLE users ADD COLUMN marketing_opt_in"
                  " INTEGER NOT NULL DEFAULT 0", ())
        if "unsubscribe_token" not in cols:
            _exec("ALTER TABLE users ADD COLUMN unsubscribe_token TEXT",
                  "ALTER TABLE users ADD COLUMN unsubscribe_token TEXT",
                  ())
    _exec(
        "CREATE TABLE IF NOT EXISTS email_log ("
        " id INTEGER PRIMARY KEY AUTOINCREMENT,"
        " user_id INTEGER, email TEXT NOT NULL, kind TEXT NOT NULL,"
        " subject TEXT NOT NULL, sent_ts REAL NOT NULL)",
        "CREATE TABLE IF NOT EXISTS email_log ("
        " id BIGSERIAL PRIMARY KEY,"
        " user_id BIGINT, email TEXT NOT NULL, kind TEXT NOT NULL,"
        " subject TEXT NOT NULL, sent_ts DOUBLE PRECISION NOT NULL)",
        ())


def get_marketing_state(user_id) -> dict:
    _ensure_marketing_columns()
    row = _rows("SELECT marketing_opt_in, unsubscribe_token FROM users"
                " WHERE id = ?",
                "SELECT marketing_opt_in, unsubscribe_token FROM users"
                " WHERE id = %s", (user_id,), fetch="one")
    if not row:
        return {"opt_in": False, "unsubscribe_token": None}
    return {"opt_in": bool(row["marketing_opt_in"]),
            "unsubscribe_token": row["unsubscribe_token"]}


def set_marketing_opt_in(user_id, opt_in, unsubscribe_token=None) -> None:
    _ensure_marketing_columns()
    if unsubscribe_token:
        _exec("UPDATE users SET marketing_opt_in = ?,"
              " unsubscribe_token = ? WHERE id = ?",
              "UPDATE users SET marketing_opt_in = %s,"
              " unsubscribe_token = %s WHERE id = %s",
              (1 if opt_in else 0, unsubscribe_token, user_id))
    else:
        _exec("UPDATE users SET marketing_opt_in = ? WHERE id = ?",
              "UPDATE users SET marketing_opt_in = %s WHERE id = %s",
              (1 if opt_in else 0, user_id))


def get_user_by_unsubscribe_token(token):
    if not token:
        return None
    _ensure_marketing_columns()
    return _rows("SELECT * FROM users WHERE unsubscribe_token = ?",
                 "SELECT * FROM users WHERE unsubscribe_token = %s",
                 (token,), fetch="one")


def marketing_audience() -> list:
    """Users who opted IN to product emails — the only addresses a
    campaign may go to."""
    _ensure_marketing_columns()
    rows = _rows("SELECT * FROM users WHERE marketing_opt_in = 1",
                 "SELECT * FROM users WHERE marketing_opt_in = 1", ())
    return [dict(r) for r in rows]


def record_email_send(user_id, email, kind, subject, sent_ts) -> None:
    _ensure_marketing_columns()
    _exec("INSERT INTO email_log (user_id, email, kind, subject,"
          " sent_ts) VALUES (?, ?, ?, ?, ?)",
          "INSERT INTO email_log (user_id, email, kind, subject,"
          " sent_ts) VALUES (%s, %s, %s, %s, %s)",
          (user_id, email, kind, subject, sent_ts))


def email_log_for(email) -> list:
    _ensure_marketing_columns()
    rows = _rows("SELECT * FROM email_log WHERE email = ?"
                 " ORDER BY sent_ts",
                 "SELECT * FROM email_log WHERE email = %s"
                 " ORDER BY sent_ts", (email,))
    return [dict(r) for r in rows]



def issue_api_key(user_id, key_hash, key_hint, scopes="chat,mcp",
                  expires_ts=None) -> int:
    return _rows(
        "INSERT INTO api_keys (user_id, key_hash, key_hint, created_ts,"
        " scopes, expires_ts) VALUES (?, ?, ?, ?, ?, ?)",
        "INSERT INTO api_keys (user_id, key_hash, key_hint, created_ts,"
        " scopes, expires_ts) VALUES (%s, %s, %s, %s, %s, %s)"
        " RETURNING id",
        (user_id, key_hash, key_hint, time.time(), scopes, expires_ts),
        fetch="none")


def find_api_key(key_hash):
    """The live key row for a hash, or None. Revoked and expired keys
    are both dead: expiry is enforced here so every caller (auth,
    quota, email gate) sees the same answer."""
    now = time.time()
    return _rows("SELECT * FROM api_keys WHERE key_hash = ?"
                 " AND revoked = 0"
                 " AND (expires_ts IS NULL OR expires_ts > ?)",
                 "SELECT * FROM api_keys WHERE key_hash = %s"
                 " AND revoked = 0"
                 " AND (expires_ts IS NULL OR expires_ts > %s)",
                 (key_hash, now), fetch="one")


def active_api_key(user_id):
    return _rows("SELECT * FROM api_keys WHERE user_id = ?"
                 " AND revoked = 0 ORDER BY id DESC LIMIT 1",
                 "SELECT * FROM api_keys WHERE user_id = %s"
                 " AND revoked = 0 ORDER BY id DESC LIMIT 1",
                 (user_id,), fetch="one")


def revoke_api_keys(user_id) -> None:
    _rows("UPDATE api_keys SET revoked = 1 WHERE user_id = ?",
          "UPDATE api_keys SET revoked = 1 WHERE user_id = %s",
          (user_id,), fetch="none")


# --- TOTP two-factor ---------------------------------------------------------
# The secret must be recoverable to verify codes, so it is stored as-is;
# recovery codes are stored only as SHA-256 hashes and burn on use.

def set_totp_pending(user_id, secret) -> None:
    _rows("UPDATE users SET totp_secret = ?, totp_enabled = 0,"
          " totp_last_step = NULL WHERE id = ?",
          "UPDATE users SET totp_secret = %s, totp_enabled = 0,"
          " totp_last_step = NULL WHERE id = %s",
          (secret, user_id), fetch="none")


def enable_totp(user_id) -> None:
    _rows("UPDATE users SET totp_enabled = 1 WHERE id = ?",
          "UPDATE users SET totp_enabled = 1 WHERE id = %s",
          (user_id,), fetch="none")


def disable_totp(user_id) -> None:
    _rows("UPDATE users SET totp_secret = NULL, totp_enabled = 0,"
          " totp_last_step = NULL WHERE id = ?",
          "UPDATE users SET totp_secret = NULL, totp_enabled = 0,"
          " totp_last_step = NULL WHERE id = %s",
          (user_id,), fetch="none")
    _rows("DELETE FROM recovery_codes WHERE user_id = ?",
          "DELETE FROM recovery_codes WHERE user_id = %s",
          (user_id,), fetch="none")


def record_totp_step(user_id, step) -> None:
    _rows("UPDATE users SET totp_last_step = ? WHERE id = ?",
          "UPDATE users SET totp_last_step = %s WHERE id = %s",
          (step, user_id), fetch="none")


def replace_recovery_codes(user_id, code_hashes) -> None:
    _rows("DELETE FROM recovery_codes WHERE user_id = ?",
          "DELETE FROM recovery_codes WHERE user_id = %s",
          (user_id,), fetch="none")
    for code_hash in code_hashes:
        _rows("INSERT INTO recovery_codes (user_id, code_hash)"
              " VALUES (?, ?)",
              "INSERT INTO recovery_codes (user_id, code_hash)"
              " VALUES (%s, %s)",
              (user_id, code_hash), fetch="none")


def claim_recovery_code(user_id, code_hash) -> bool:
    """Burn one recovery code. True only the first time it is presented.
    The select-then-update race needs two simultaneous logins with the
    same code inside the login rate limit; accepted for now."""
    row = _rows("SELECT id FROM recovery_codes WHERE user_id = ?"
                " AND code_hash = ? AND used_ts IS NULL",
                "SELECT id FROM recovery_codes WHERE user_id = %s"
                " AND code_hash = %s AND used_ts IS NULL",
                (user_id, code_hash), fetch="one")
    if not row:
        return False
    _rows("UPDATE recovery_codes SET used_ts = ? WHERE id = ?"
          " AND used_ts IS NULL",
          "UPDATE recovery_codes SET used_ts = %s WHERE id = %s"
          " AND used_ts IS NULL",
          (time.time(), row["id"]), fetch="none")
    return True


def usage_series(client_id, since_ts) -> list:
    """Raw (ts, blocked) points for one client's traces at/after
    `since_ts`, oldest first. The gateway buckets them for the
    dashboard chart — bucketing in Python keeps one query working
    on both sqlite and Postgres."""
    rows = _rows(
        "SELECT ts, blocked FROM traces"
        " WHERE client_id = ? AND ts >= ? ORDER BY ts",
        "SELECT ts, blocked FROM traces"
        " WHERE client_id = %s AND ts >= %s ORDER BY ts",
        (client_id, since_ts))
    return [{"ts": float(r["ts"]), "blocked": int(r["blocked"])}
            for r in rows]


def month_trace_count(client_id, since_ts) -> int:
    """Lean month-window count for quota/alert checks (indexed)."""
    row = _rows(
        "SELECT COUNT(*) AS n FROM traces"
        " WHERE client_id = ? AND ts >= ?",
        "SELECT COUNT(*) AS n FROM traces"
        " WHERE client_id = %s AND ts >= %s",
        (client_id, since_ts), fetch="one")
    return int(row["n"]) if row else 0


def usage_for_client(client_id, since_ts=None) -> dict:
    """Usage aggregates for one client identity. `month_total` counts
    traces at or after `since_ts` (the free-quota window); avg latency
    is over all of the client's traces."""
    row = _rows(
        "SELECT COUNT(*) AS total,"
        " COALESCE(SUM(blocked), 0) AS blocked,"
        " COALESCE(AVG(latency_ms), 0) AS avg_latency,"
        " COALESCE(SUM(CASE WHEN ts >= ? THEN 1 ELSE 0 END), 0)"
        " AS month_total FROM traces WHERE client_id = ?",
        "SELECT COUNT(*) AS total,"
        " COALESCE(SUM(blocked), 0) AS blocked,"
        " COALESCE(AVG(latency_ms), 0) AS avg_latency,"
        " COALESCE(SUM(CASE WHEN ts >= %s THEN 1 ELSE 0 END), 0)"
        " AS month_total FROM traces WHERE client_id = %s",
        (since_ts or 0, client_id), fetch="one")
    if not row:
        return {"total": 0, "blocked": 0, "avg_latency_ms": 0,
                "month_total": 0}
    return {"total": int(row["total"]),
            "blocked": int(row["blocked"]),
            "avg_latency_ms": round(float(row["avg_latency"]), 1),
            "month_total": int(row["month_total"])}


if __name__ == "__main__":
    init_db()
    print("db ready:", "postgres" if _use_postgres()
          else Path(config.DB_PATH).resolve())

import os  # reads the DATABASE_URL environment variable injected by Docker Compose
from psycopg_pool import ConnectionPool  # manages reusable PostgreSQL connections
from psycopg.rows import dict_row  # returns query rows as dicts (row["username"]) 

# module-level singleton holding the connection pool (created lazily on first DB call)
_pool: ConnectionPool | None = None

# SQL DDL statements defining the 3 relational tables; IF NOT EXISTS makes re-running safe
SCHEMA = """
-- Table 1: Application user accounts (both 'admin' and regular 'user' roles)
CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,                                  -- Auto-incrementing unique user ID
    username TEXT UNIQUE NOT NULL,                          -- Login name; UNIQUE prevents duplicates
    password_hash TEXT NOT NULL,                            -- Salted bcrypt hash (never plaintext)
    role TEXT NOT NULL CHECK (role IN ('admin', 'user')),   -- Database enforces valid RBAC roles
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()           -- UTC timestamp when account was created
);

-- Table 2: Server-side active sessions (enables instant logout & immediate user deletion revocation)
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,                            -- SHA-256 hash of cookie token (raw token never stored)
    user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE, -- Deleting a user immediately deletes their sessions
    csrf TEXT NOT NULL,                                     -- Random per-session token blocking CSRF attacks
    expires_at TIMESTAMPTZ NOT NULL                         -- Timestamp after which session is rejected
);

-- Table 3: Saved SOC triage reports scoped strictly to the owning analyst
CREATE TABLE IF NOT EXISTS triages (
    id SERIAL PRIMARY KEY,                                  -- Auto-incrementing report ID
    user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE, -- Owner ID; cascade deletes reports if user is deleted
    title TEXT NOT NULL,                                    -- Short analyst-supplied report title
    alert_text TEXT NOT NULL,                               -- Original raw logs submitted for triage
    analysis JSONB NOT NULL,                                -- Structured JSON AI output (summary, IOCs, evidence, steps)
    disposition TEXT NOT NULL CHECK (disposition IN ('benign', 'investigate', 'escalate')), -- Final analyst decision
    analyst_notes TEXT NOT NULL DEFAULT '',                 -- Optional free-text notes from the analyst
    model TEXT NOT NULL,                                    -- Name of the vLLM model that generated the analysis
    latency_ms INT,                                         -- Inference duration in milliseconds
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()           -- UTC timestamp when report was saved
);

-- Index on user_id so loading "My Saved Reports" stays fast as the table grows
CREATE INDEX IF NOT EXISTS triages_user_idx ON triages(user_id);
"""


def pool() -> ConnectionPool:
    """Return the shared PostgreSQL connection pool, initializing it once on first call."""
    global _pool  # reference the module-level _pool variable
    if _pool is None:  # only create the pool if it hasn't been initialized yet
        _pool = ConnectionPool(
            os.environ["DATABASE_URL"],       # connection string from Docker environment
            min_size=1,                       # keep at least 1 open connection ready
            max_size=5,                       # allow up to 5 concurrent connections
            kwargs={"row_factory": dict_row}, # configure every cursor to return dictionaries
            open=True,                        # open the pool immediately
        )
    return _pool  # return the active connection pool


def init_schema() -> None:
    """Execute the SCHEMA DDL statements so all required tables and indexes exist."""
    with pool().connection() as conn:  # borrow a connection; commits automatically on block exit
        conn.execute(SCHEMA)           # run all CREATE TABLE and CREATE INDEX statements


def q(sql: str, params: tuple = (), one: bool = False):
    """Run a parameterized SQL query safely and return all rows, one row, or affected row count."""
    with pool().connection() as conn:      # borrow a pooled connection and auto-commit on success
        cur = conn.execute(sql, params)    # execute SQL with %s placeholders (prevents SQL injection)
        if cur.description is None:        # true for INSERT/UPDATE/DELETE without a RETURNING clause
            return cur.rowcount            # return how many rows were modified
        rows = cur.fetchall()              # fetch all result rows as a list of dicts
        return (rows[0] if rows else None) if one else rows  # return single dict if one=True, else list
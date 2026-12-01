import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    user_id INTEGER PRIMARY KEY,
    full_name TEXT NOT NULL,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    hash_algorithm TEXT NOT NULL DEFAULT 'PBKDF2-HMAC-SHA256',
    hash_iterations INTEGER NOT NULL DEFAULT 600000,
    failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK(failed_attempts >= 0),
    is_locked INTEGER NOT NULL DEFAULT 0 CHECK(is_locked IN (0,1)),
    locked_at INTEGER,
    lockout_until INTEGER,
    role TEXT NOT NULL DEFAULT 'USER' CHECK(role IN ('USER','ADMIN')),
    created_at INTEGER NOT NULL,
    last_login INTEGER,
    CHECK(is_locked = 1 OR (locked_at IS NULL AND lockout_until IS NULL))
);
CREATE TABLE IF NOT EXISTS auth_logs (
    log_id INTEGER PRIMARY KEY,
    user_id INTEGER REFERENCES users(user_id),
    username TEXT NOT NULL,
    event_type TEXT NOT NULL,
    timestamp INTEGER NOT NULL,
    ip_address TEXT,
    description TEXT NOT NULL,
    performed_by INTEGER REFERENCES users(user_id)
);
CREATE INDEX IF NOT EXISTS log_time ON auth_logs(timestamp);
CREATE INDEX IF NOT EXISTS log_event_user ON auth_logs(event_type, username);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(user_id),
    expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS rate_limits (
    scope TEXT NOT NULL,
    subject TEXT NOT NULL,
    window INTEGER NOT NULL,
    count INTEGER NOT NULL,
    PRIMARY KEY(scope, subject)
);
"""


@contextmanager
def connect(path, *, write=False):
    db = sqlite3.connect(path, timeout=10)
    db.row_factory = sqlite3.Row
    try:
        db.execute("PRAGMA foreign_keys = ON")
        if write:
            db.execute("BEGIN IMMEDIATE")
        with db:
            yield db
    finally:
        db.close()


def initialize(path):
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == "posix":
        descriptor = os.open(path, os.O_CREAT | os.O_RDONLY, 0o600)
        os.close(descriptor)
        path.chmod(0o600)
    with connect(path) as db:
        db.executescript(SCHEMA)

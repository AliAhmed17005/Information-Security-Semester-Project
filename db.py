"""Database layer: schema, Argon2id password hashing, connection helper."""
import sqlite3
from datetime import datetime, timedelta, timezone

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from werkzeug.security import check_password_hash

_ARGON2 = PasswordHasher()

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    pw_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin','user')),
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS documents (
    id TEXT PRIMARY KEY,                -- random UUID4 (also blob file name)
    owner_id INTEGER NOT NULL REFERENCES users(id),
    filename TEXT NOT NULL,
    size INTEGER NOT NULL,
    sha256 TEXT NOT NULL,               -- SHA-256 of plaintext (post-decrypt check)
    ct_sha256 TEXT,                     -- SHA-256 of encrypted blob (pre-decrypt check)
    wrapped_dek BLOB,                   -- DEK encrypted under master key; NULL after delete
    created_at TEXT NOT NULL,
    deleted INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS acl (
    doc_id TEXT NOT NULL REFERENCES documents(id),
    user_id INTEGER NOT NULL REFERENCES users(id),
    role TEXT NOT NULL CHECK (role IN ('editor','viewer')),
    expires_at TEXT,
    granted_by INTEGER NOT NULL,
    PRIMARY KEY (doc_id, user_id)
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    user_id INTEGER,
    username TEXT,
    action TEXT NOT NULL,
    doc_id TEXT,
    ip TEXT,
    detail TEXT,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
"""


def hash_password(password: str) -> str:
    return _ARGON2.hash(password)


def verify_password(pw_hash: str, password: str) -> bool:
    if pw_hash.startswith("$argon2"):
        try:
            return _ARGON2.verify(pw_hash, password)
        except (VerifyMismatchError, InvalidHashError):
            return False
    return check_password_hash(pw_hash, password)


def utcnow(**delta):
    return (datetime.now(timezone.utc) + timedelta(**delta)).strftime("%Y-%m-%dT%H:%M:%SZ")


def connect(path):
    conn = sqlite3.connect(path, isolation_level=None, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db(path):
    conn = connect(path)
    conn.executescript(SCHEMA)
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(documents)")}
    if "ct_sha256" not in cols:
        conn.execute("ALTER TABLE documents ADD COLUMN ct_sha256 TEXT")
    conn.close()


def create_user(conn, username, password, role="user"):
    conn.execute(
        "INSERT INTO users(username, pw_hash, role, created_at) VALUES (?,?,?,?)",
        (username, hash_password(password), role, utcnow()),
    )

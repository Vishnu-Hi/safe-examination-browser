"""SQLite access layer.

One connection per request (stored on flask.g). Connections run in autocommit
mode; every multi-statement write goes through ``transaction()`` which issues
``BEGIN IMMEDIATE`` so concurrent writers serialize cleanly (needed for the
hash chains in events/audit_log).
"""
import os
import time
import sqlite3
from contextlib import contextmanager

from flask import current_app, g

from . import remote_db


def connect(path):
    if remote_db.enabled():
        return remote_db.Connection()
    conn = sqlite3.connect(path, timeout=15, isolation_level=None,
                           detect_types=0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA synchronous = NORMAL")
    conn.execute("PRAGMA busy_timeout = 15000")
    return conn


def get_db():
    if "db" not in g:
        g.db = connect(current_app.config["DATABASE"])
    return g.db


def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


@contextmanager
def transaction(db=None):
    db = db or get_db()
    if db.in_transaction:          # nested use joins the outer transaction
        yield db
        return
    db.execute("BEGIN IMMEDIATE")
    try:
        yield db
    except BaseException:
        db.execute("ROLLBACK")
        raise
    else:
        db.execute("COMMIT")


def init_db(path):
    remote = remote_db.enabled()
    if not remote:
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    conn = connect(path)
    with open(os.path.join(os.path.dirname(__file__), "schema.sql"), encoding="utf-8") as fh:
        conn.executescript(fh.read())
    cols = {r[1] for r in conn.execute("PRAGMA table_info(attempts)")}
    if "last_violation_at" not in cols:            # migrations for older databases
        conn.execute("ALTER TABLE attempts ADD COLUMN last_violation_at REAL NOT NULL DEFAULT 0")
    if "id_document" not in cols:
        conn.execute("ALTER TABLE attempts ADD COLUMN id_document TEXT NOT NULL DEFAULT ''")
    ecols = {r[1] for r in conn.execute("PRAGMA table_info(exams)")}
    if "is_bank" not in ecols:
        conn.execute("ALTER TABLE exams ADD COLUMN is_bank INTEGER NOT NULL DEFAULT 0")
    ccols = {r[1] for r in conn.execute("PRAGMA table_info(candidates)")}
    if "code_enc" not in ccols:
        conn.execute("ALTER TABLE candidates ADD COLUMN code_enc TEXT NOT NULL DEFAULT ''")
    if "invite_sent_at" not in ccols:
        conn.execute("ALTER TABLE candidates ADD COLUMN invite_sent_at REAL")
        conn.execute("ALTER TABLE candidates ADD COLUMN invite_error TEXT NOT NULL DEFAULT ''")
    if "profile" not in ccols:
        conn.execute("ALTER TABLE candidates ADD COLUMN profile TEXT NOT NULL DEFAULT ''")
        conn.execute("ALTER TABLE candidates ADD COLUMN company TEXT NOT NULL DEFAULT ''")
    if "expires_at" not in ccols:
        conn.execute("ALTER TABLE candidates ADD COLUMN expires_at REAL")
        conn.execute("ALTER TABLE candidates ADD COLUMN reminders_sent INTEGER NOT NULL DEFAULT 0")
        conn.execute("ALTER TABLE candidates ADD COLUMN last_reminder_at REAL")
        conn.execute("UPDATE candidates SET expires_at=? WHERE expires_at IS NULL", (time.time() + 48 * 3600,))
    qcols = {r[1] for r in conn.execute("PRAGMA table_info(questions)")}
    if "section" not in qcols:
        conn.execute("ALTER TABLE questions ADD COLUMN section TEXT NOT NULL DEFAULT ''")
    evcols = {r[1] for r in conn.execute("PRAGMA table_info(events)")}
    if "strike" not in evcols:
        conn.execute("ALTER TABLE events ADD COLUMN strike INTEGER")
    if "live_status" not in cols:
        conn.execute("ALTER TABLE attempts ADD COLUMN live_status TEXT NOT NULL DEFAULT ''")
    acols = {r[1] for r in conn.execute("PRAGMA table_info(admins)")}
    if "must_change_pw" not in acols:
        conn.execute("ALTER TABLE admins ADD COLUMN must_change_pw INTEGER NOT NULL DEFAULT 0")
        conn.execute("ALTER TABLE admins ADD COLUMN temp_pw_enc TEXT NOT NULL DEFAULT ''")
    conn.execute("CREATE TABLE IF NOT EXISTS evidence_files (attempt_id INTEGER NOT NULL, filename TEXT NOT NULL,"
                 " data BLOB NOT NULL, PRIMARY KEY (attempt_id, filename))")
    conn.close()
    if remote:
        return
    try:                            # database readable by the app user only
        os.chmod(path, 0o600)
    except OSError:
        pass


def query_one(sql, params=()):
    return get_db().execute(sql, params).fetchone()


def query_all(sql, params=()):
    return get_db().execute(sql, params).fetchall()


def execute(sql, params=()):
    return get_db().execute(sql, params)

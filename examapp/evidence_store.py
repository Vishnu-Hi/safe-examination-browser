"""Where evidence images live: files under instance/evidence, or rows in the
shared database when the app runs against Turso (no shared disk on Vercel)."""
import os

from flask import abort, current_app

from . import remote_db
from .db import get_db


def _path(attempt_id, filename):
    base = os.path.realpath(current_app.config["EVIDENCE_DIR"])
    path = os.path.realpath(os.path.join(base, str(int(attempt_id)), filename))
    if not path.startswith(base + os.sep):
        abort(404)
    return path


def save(attempt_id, filename, data):
    if remote_db.enabled():
        get_db().execute("INSERT INTO evidence_files (attempt_id, filename, data) VALUES (?,?,?)",
                         (int(attempt_id), filename, data))
        return
    folder = os.path.join(current_app.config["EVIDENCE_DIR"], str(int(attempt_id)))
    os.makedirs(folder, mode=0o700, exist_ok=True)
    fd = os.open(os.path.join(folder, filename), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


def load(attempt_id, filename):
    """The image bytes, or None if they are gone."""
    if remote_db.enabled():
        row = get_db().execute("SELECT data FROM evidence_files WHERE attempt_id=? AND filename=?",
                               (int(attempt_id), filename)).fetchone()
        return row["data"] if row else None
    try:
        with open(_path(attempt_id, filename), "rb") as fh:
            return fh.read()
    except FileNotFoundError:
        return None


def _wipe(p):
    try:
        size = os.path.getsize(p)
        with open(p, "r+b") as fh:            # overwrite before unlinking (best effort on SSDs)
            fh.write(b"\0" * size)
            fh.flush()
            os.fsync(fh.fileno())
        os.remove(p)
    except OSError:
        pass


def delete_one(attempt_id, filename):
    if remote_db.enabled():
        get_db().execute("DELETE FROM evidence_files WHERE attempt_id=? AND filename=?", (int(attempt_id), filename))
        return
    _wipe(_path(attempt_id, filename))


def delete_attempt(attempt_id):
    if remote_db.enabled():
        get_db().execute("DELETE FROM evidence_files WHERE attempt_id=?", (int(attempt_id),))
        return
    d = os.path.join(current_app.config["EVIDENCE_DIR"], str(int(attempt_id)))
    if not os.path.isdir(d):
        return
    for name in os.listdir(d):
        _wipe(os.path.join(d, name))
    try:
        os.rmdir(d)
    except OSError:
        pass

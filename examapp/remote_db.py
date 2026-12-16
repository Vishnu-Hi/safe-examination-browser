"""A small sqlite3-style client for a Turso / libSQL database over HTTP.

Vercel runs several short-lived copies of the app, each with its own disk, so a
local SQLite file is not shared between them. When TURSO_DATABASE_URL is set the
app talks to one Turso database instead. Only the parts of the sqlite3 API that
this app uses are provided: execute / executescript / fetchone / fetchall,
rowcount, lastrowid, in_transaction and Row objects that work by name or index.

Protocol: Hrana over HTTP, POST <url>/v2/pipeline.
"""
import base64
import http.client
import json
import socket
import sqlite3
import threading
from urllib.parse import urlsplit

_local = threading.local()


def settings():
    import os
    url = os.environ.get("TURSO_DATABASE_URL") or os.environ.get("LIBSQL_URL") or ""
    token = os.environ.get("TURSO_AUTH_TOKEN") or os.environ.get("LIBSQL_AUTH_TOKEN") or ""
    return url, token


def enabled():
    return bool(settings()[0])


def _http_url(url):
    for prefix in ("libsql://", "wss://", "ws://"):
        if url.startswith(prefix):
            scheme = "http://" if prefix == "ws://" else "https://"
            return scheme + url[len(prefix):]
    return url


class Row:
    __slots__ = ("_cols", "_vals")

    def __init__(self, cols, vals):
        self._cols = cols
        self._vals = vals

    def keys(self):
        return list(self._cols)

    def __getitem__(self, key):
        if isinstance(key, (int, slice)):
            return self._vals[key]
        try:
            return self._vals[self._cols.index(key)]
        except ValueError:
            raise IndexError(f"No item with that key: {key}") from None

    def __iter__(self):
        return iter(self._vals)

    def __len__(self):
        return len(self._vals)

    def __eq__(self, other):
        if isinstance(other, Row):
            return self._cols == other._cols and self._vals == other._vals
        return NotImplemented

    def __hash__(self):
        return hash((tuple(self._cols), tuple(self._vals)))

    def __repr__(self):
        return f"<Row {dict(zip(self._cols, self._vals))}>"


class Cursor:
    def __init__(self, cols, rows, rowcount, lastrowid):
        self.description = [(c, None, None, None, None, None, None) for c in cols] if cols else None
        self._rows = [Row(cols, r) for r in rows]
        self._pos = 0
        self.rowcount = rowcount
        self.lastrowid = lastrowid

    def fetchone(self):
        if self._pos >= len(self._rows):
            return None
        row = self._rows[self._pos]
        self._pos += 1
        return row

    def fetchall(self):
        rest = self._rows[self._pos:]
        self._pos = len(self._rows)
        return rest

    def __iter__(self):
        while True:
            row = self.fetchone()
            if row is None:
                return
            yield row


def _encode(v):
    if v is None:
        return {"type": "null"}
    if isinstance(v, bool):
        return {"type": "integer", "value": str(int(v))}
    if isinstance(v, int):
        return {"type": "integer", "value": str(v)}
    if isinstance(v, float):
        return {"type": "float", "value": v}
    if isinstance(v, (bytes, bytearray, memoryview)):
        return {"type": "blob", "base64": base64.b64encode(bytes(v)).decode().rstrip("=")}
    return {"type": "text", "value": str(v)}


def _decode(v):
    t = v.get("type")
    if t == "null":
        return None
    if t == "integer":
        return int(v["value"])
    if t == "float":
        return float(v["value"])
    if t == "blob":
        b = v.get("base64", "")
        return base64.b64decode(b + "=" * (-len(b) % 4))
    return v.get("value")


def _error(err):
    msg = (err or {}).get("message", "database error")
    code = (err or {}).get("code") or ""
    if "constraint" in msg.lower() or "CONSTRAINT" in code:
        return sqlite3.IntegrityError(msg)
    return sqlite3.OperationalError(msg)


class Connection:
    def __init__(self, url=None, token=None, timeout=20):
        if url is None:
            url, token = settings()
        self._base = _http_url(url).rstrip("/")
        self._token = token
        self._timeout = timeout
        self._baton = None
        self._stream_url = None
        self.in_transaction = False
        self.row_factory = None          # accepted for compatibility; rows are always Row objects
        self._run([{"type": "execute", "stmt": {"sql": "PRAGMA foreign_keys = ON", "want_rows": False}}])

    # --- transport ---
    def _http(self, base):
        parts = urlsplit(base)
        key = (parts.scheme, parts.netloc)
        pool = getattr(_local, "pool", None)
        if pool is None:
            pool = _local.pool = {}
        conn = pool.get(key)
        if conn is None:
            cls = http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection
            conn = pool[key] = cls(parts.netloc, timeout=self._timeout)
            conn.connect()
            conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return key, conn, parts.path

    def _post(self, body):
        base = self._stream_url or self._base
        payload = json.dumps(body).encode()
        headers = {"Content-Type": "application/json"}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        for attempt in (1, 2):
            key, conn, prefix = self._http(base)
            try:
                conn.request("POST", prefix + "/v2/pipeline", body=payload, headers=headers)
                resp = conn.getresponse()
                data = resp.read()
                break
            except (http.client.HTTPException, OSError):
                _local.pool.pop(key, None)
                conn.close()
                if attempt == 2 or self._baton:     # a lost stream cannot be resumed
                    raise sqlite3.OperationalError("Could not reach the database.")
        if resp.status != 200:
            raise sqlite3.OperationalError(f"Database HTTP {resp.status}: {data[:200].decode(errors='replace')}")
        out = json.loads(data)
        self._baton = out.get("baton")
        if out.get("base_url"):
            self._stream_url = _http_url(out["base_url"]).rstrip("/")
        return out["results"]

    def _run(self, requests):
        results = self._post({"baton": self._baton, "requests": requests})
        for r in results:
            if r.get("type") == "error":
                raise _error(r.get("error"))
        return results

    # --- sqlite3-style API ---
    def execute(self, sql, params=()):
        if isinstance(params, dict):
            raise NotImplementedError("named parameters are not used by this app")
        stmt = {"sql": sql, "args": [_encode(p) for p in params], "want_rows": True}
        res = self._run([{"type": "execute", "stmt": stmt}])[0]["response"]["result"]
        word = sql.lstrip().split(None, 1)[0].upper() if sql.strip() else ""
        if word == "BEGIN":
            self.in_transaction = True
        elif word in ("COMMIT", "ROLLBACK", "END"):
            self.in_transaction = False
        cols = [c.get("name") for c in res.get("cols", [])]
        rows = [[_decode(v) for v in row] for row in res.get("rows", [])]
        last = res.get("last_insert_rowid")
        return Cursor(cols, rows, res.get("affected_row_count", -1), int(last) if last is not None else None)

    def executemany(self, sql, seq):
        reqs = [{"type": "execute", "stmt": {"sql": sql, "args": [_encode(p) for p in params], "want_rows": False}}
                for params in seq]
        if not reqs:
            return Cursor([], [], 0, None)
        results = self._run(reqs)
        n = sum(r["response"]["result"].get("affected_row_count", 0) for r in results)
        return Cursor([], [], n, None)

    def executescript(self, script):
        self._run([{"type": "sequence", "sql": script}])

    def commit(self):
        if self.in_transaction:
            self.execute("COMMIT")

    def backup(self, *_a, **_k):
        raise sqlite3.NotSupportedError("Backups of the Turso database are made in the Turso dashboard.")

    def close(self):
        if self._baton:
            try:
                self._post({"baton": self._baton, "requests": [{"type": "close"}]})
            except sqlite3.Error:
                pass
        self._baton = None

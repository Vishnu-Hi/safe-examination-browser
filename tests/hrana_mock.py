"""A tiny local stand-in for a Turso database (Hrana over HTTP, v2 pipeline),
backed by SQLite files, so the remote database code can be tested offline.
Each URL path is its own database: http://127.0.0.1:PORT/<name>/v2/pipeline."""
import base64
import json
import os
import sqlite3
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def _decode(v):
    t = v["type"]
    if t == "null":
        return None
    if t == "integer":
        return int(v["value"])
    if t == "float":
        return float(v["value"])
    if t == "blob":
        b = v["base64"]
        return base64.b64decode(b + "=" * (-len(b) % 4))
    return v["value"]


def _encode(x):
    if x is None:
        return {"type": "null"}
    if isinstance(x, int):
        return {"type": "integer", "value": str(x)}
    if isinstance(x, float):
        return {"type": "float", "value": x}
    if isinstance(x, bytes):
        return {"type": "blob", "base64": base64.b64encode(x).decode()}
    return {"type": "text", "value": x}


class Server:
    def __init__(self, folder):
        self.folder = folder
        self.streams = {}
        self.lock = threading.Lock()
        self.requests = 0
        handler = self._handler()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def url(self, name):
        return f"http://127.0.0.1:{self.port}/{name}"

    def stop(self):
        self.httpd.shutdown()

    def _conn(self, name):
        c = sqlite3.connect(os.path.join(self.folder, name + ".db"), isolation_level=None,
                            check_same_thread=False, timeout=15)
        return c

    def _execute(self, conn, stmt):
        cur = conn.execute(stmt["sql"], [_decode(a) for a in stmt.get("args", [])])
        rows = cur.fetchall() if cur.description else []
        cols = [{"name": d[0], "decltype": None} for d in (cur.description or [])]
        return {"cols": cols, "rows": [[_encode(v) for v in r] for r in rows],
                "affected_row_count": max(cur.rowcount, 0),
                "last_insert_rowid": str(cur.lastrowid) if cur.lastrowid is not None else None}

    def _handler(self):
        server = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            disable_nagle_algorithm = True

            def log_message(self, *a):
                pass

            def do_POST(self):
                parts = self.path.strip("/").split("/")
                name = parts[0]
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                server.requests += 1
                baton = body.get("baton")
                with server.lock:
                    conn = server.streams.pop(baton, None) if baton else None
                if conn is None:
                    conn = server._conn(name)
                results, closed = [], False
                for req in body["requests"]:
                    try:
                        if req["type"] == "execute":
                            results.append({"type": "ok", "response": {"type": "execute",
                                                                       "result": server._execute(conn, req["stmt"])}})
                        elif req["type"] == "sequence":
                            conn.executescript(req["sql"])
                            results.append({"type": "ok", "response": {"type": "sequence"}})
                        elif req["type"] == "close":
                            closed = True
                            results.append({"type": "ok", "response": {"type": "close"}})
                    except sqlite3.Error as e:
                        code = "SQLITE_CONSTRAINT" if isinstance(e, sqlite3.IntegrityError) else "SQLITE_ERROR"
                        results.append({"type": "error", "error": {"message": str(e), "code": code}})
                new_baton = None
                if closed:
                    conn.close()
                else:
                    new_baton = uuid.uuid4().hex
                    with server.lock:
                        server.streams[new_baton] = conn
                out = json.dumps({"baton": new_baton, "base_url": None, "results": results}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        return H

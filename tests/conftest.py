import os
import re
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from examapp import create_app  # noqa: E402
from examapp.security import limiter  # noqa: E402


CHROME_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
             "Chrome/131.0.0.0 Safari/537.36")
ALL_CHECKS = ("browser", "screens", "fullscreen", "camera", "face", "mic", "screenshare")


# Tests that open the SQLite file or evidence folder directly.
local_only = pytest.mark.skipif(os.environ.get("SECUREEXAM_TEST_REMOTE") == "1",
                                reason="reads the local database file")


@pytest.fixture(scope="session")
def hrana(tmp_path_factory):
    """With SECUREEXAM_TEST_REMOTE=1 every test runs against a local stand-in
    for Turso instead of a SQLite file."""
    if os.environ.get("SECUREEXAM_TEST_REMOTE") != "1":
        yield None
        return
    from tests.hrana_mock import Server
    srv = Server(str(tmp_path_factory.mktemp("hrana")))
    yield srv
    srv.stop()


@pytest.fixture()
def app(tmp_path, hrana, monkeypatch):
    limiter.reset()
    if hrana:
        monkeypatch.setenv("TURSO_DATABASE_URL", hrana.url(tmp_path.name))
    app = create_app({
        "TESTING": True, "SECRET_KEY": "test-secret", "REQUIRE_2FA": False,
        "DATABASE": str(tmp_path / "t.sqlite3"),
        "EVIDENCE_DIR": str(tmp_path / "evidence"), "BACKUP_DIR": str(tmp_path / "backups"),
        # Most tests use small exams; the real company policy is tested in test_policy.py.
        "EXAM_POLICY": {"questions_per_candidate": 0, "duration_minutes": 30, "max_violations": 0},
        "STRIKE_WINDOW_SECONDS": 0,
    })
    os.makedirs(app.config["EVIDENCE_DIR"], exist_ok=True)
    os.makedirs(app.config["BACKUP_DIR"], exist_ok=True)
    yield app


def csrf_of(client):
    with client.session_transaction() as s:
        if "_csrf" not in s:
            s["_csrf"] = "tok-" + str(time.time())
        return s["_csrf"]


class Helper:
    def __init__(self, app):
        self.app = app

    def admin_client(self, username="boss", password="Secret12345", role="admin", create=True):
        c = self.app.test_client()
        if create:
            from werkzeug.security import generate_password_hash
            with self.app.app_context():
                from examapp.db import get_db
                db = get_db()
                if not db.execute("SELECT 1 FROM admins WHERE username=?", (username,)).fetchone():
                    db.execute("INSERT INTO admins (username,password_hash,role,created_at) VALUES (?,?,?,?)",
                               (username, generate_password_hash(password), role, time.time()))
        r = self.post(c, "/admin/login", {"username": username, "password": password})
        assert r.status_code == 302, r.data[:500]
        return c

    def post(self, client, url, data=None, **kw):
        data = dict(data or {})
        data["_csrf"] = csrf_of(client)
        return client.post(url, data=data, **kw)

    def api(self, client, name, body=None, headers=None, environ=None):
        h = {"X-CSRF-Token": csrf_of(client)}
        h.update(headers or {})
        return client.post(f"/exam/api/{name}", json=body or {}, headers=h,
                           environ_base={"HTTP_USER_AGENT": CHROME_UA, **(environ or {})})

    def make_exam(self, admin, **settings):
        form = {"title": "Aptitude", "duration_minutes": "30", "pass_percent": "50", "max_violations": "0",
                "shuffle_questions": "1", "shuffle_options": "1"}
        form.update(settings)
        r = self.post(admin, "/admin/exams/new", form)
        assert r.status_code == 302, r.data[:800]
        exam_id = int(re.search(r"/exams/(\d+)/", r.headers["Location"]).group(1))
        return exam_id

    def add_q(self, admin, exam_id, qtype, prompt, options, marks="1"):
        r = self.post(admin, f"/admin/exams/{exam_id}/questions",
                      {"qtype": qtype, "prompt": prompt, "options": options, "marks": marks})
        assert r.status_code == 302, r.data.decode()[:2000]

    def add_candidates(self, admin, exam_id, lines):
        r = self.post(admin, f"/admin/exams/{exam_id}/candidates", {"people": lines})
        assert r.status_code == 200
        return dict(re.findall(r'<td>[^<]*</td><td>([^<]+)</td><td>[^<]*</td><td>[^<]*</td><td><span class="codebox">([A-Z0-9]{10})</span>',
                               r.data.decode()))

    def open_exam(self, admin, exam_id):
        """Exams are always open now (each candidate has 48 hours from their email)."""

    def candidate(self, code, environ=None):
        c = self.app.test_client()
        r = self.post(c, "/", {"code": code}, environ_base={"HTTP_USER_AGENT": CHROME_UA, **(environ or {})})
        assert r.status_code == 302, r.data.decode()[:1500]
        return c

    def start(self, cand, **extra):
        body = {"consent": True, "instance": "tab-1", "client_time": time.time() * 1000,
                "checks": {"passed": dict.fromkeys(ALL_CHECKS, True), "id_document": "aadhaar", "id_number": "2345 6789 0124", "id_verified": True}}
        body.update(extra)
        r = self.api(cand, "start", body)
        assert r.status_code == 200, r.get_json()
        return r.get_json()

    def db(self):
        from examapp.db import connect
        return connect(self.app.config["DATABASE"])


@pytest.fixture()
def h(app):
    return Helper(app)

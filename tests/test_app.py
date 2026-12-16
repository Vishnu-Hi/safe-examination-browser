"""End-to-end tests of the server rules."""
import re
import hashlib
import json
import time

import pytest

from examapp.security import totp_now
from conftest import local_only


def setup_exam(h, **settings):
    pol = h.app.config["EXAM_POLICY"]
    for key in ("max_violations", "questions_per_candidate"):
        if key in settings:
            pol[key] = int(settings.pop(key))
    admin = h.admin_client()
    eid = h.make_exam(admin, **settings)
    h.add_q(admin, eid, "single", "2+2?", "*4\n3\n5")
    h.add_q(admin, eid, "multiple", "Primes?", "*2\n*3\n4", marks="2")
    h.add_q(admin, eid, "text", "Why us?", "", marks="5")
    h.add_q(admin, eid, "text", "Capital of France?", "Paris", marks="1")
    codes = h.add_candidates(admin, eid, "Asha Verma, asha@example.com\nRahul Singh, rahul@example.com")
    h.open_exam(admin, eid)
    return admin, eid, codes


def qmap(state):
    return {q["prompt"]: q for q in state["questions"]}


# ------------------------------------------------------------------ admin security
def test_first_run_setup_and_password_rules(app):
    c = app.test_client()
    assert c.get("/admin/").status_code == 302
    r = c.get("/admin/login")
    assert r.headers["Location"].endswith("/admin/setup")
    from tests.conftest import csrf_of
    tok = csrf_of(c)
    r = c.post("/admin/setup", data={"_csrf": tok, "username": "hrboss", "password": "short", "confirm": "short"})
    assert b"at least 10" in r.data
    r = c.post("/admin/setup", data={"_csrf": tok, "username": "hrboss", "password": "GoodPass123", "confirm": "GoodPass123"})
    assert r.status_code == 302
    assert c.get("/admin/").status_code == 200
    assert c.get("/admin/setup").status_code == 302          # cannot be re-run


def test_csrf_required(h, app):
    admin = h.admin_client()
    r = admin.post("/admin/exams/new", data={"title": "x", "duration_minutes": "5"})
    assert r.status_code == 400


def test_login_lockout_and_audit(h, app):
    h.admin_client()
    c = app.test_client()
    for _ in range(5):
        h.post(c, "/admin/login", {"username": "boss", "password": "wrong"})
    r = h.post(c, "/admin/login", {"username": "boss", "password": "Secret12345"})
    assert b"locked" in r.data
    db = h.db()
    assert db.execute("SELECT COUNT(*) FROM audit_log WHERE action='login_failed'").fetchone()[0] == 5


def test_two_factor_login(h, app):
    admin = h.admin_client()
    with admin.session_transaction() as s:
        pass
    r = admin.get("/admin/account/2fa")
    with admin.session_transaction() as s:
        secret = s["totp_pending"]
    r = h.post(admin, "/admin/account/2fa", {"code": totp_now(secret)})
    assert r.status_code == 302
    c = app.test_client()
    r = h.post(c, "/admin/login", {"username": "boss", "password": "Secret12345"})
    assert "/admin/login/2fa" in r.headers["Location"]
    assert c.get("/admin/").status_code == 302                       # not signed in yet
    r = h.post(c, "/admin/login/2fa", {"code": "000000" if totp_now(secret) != "000000" else "111111"})
    assert b"not right" in r.data
    r = h.post(c, "/admin/login/2fa", {"code": totp_now(secret)})
    assert r.status_code == 302 and c.get("/admin/").status_code == 200


def test_reviewer_cannot_change_exams(h):
    admin = h.admin_client()
    eid = h.make_exam(admin)
    rev = h.admin_client("rita", "Reviewer123", role="reviewer")
    assert h.post(rev, "/admin/exams/new", {"title": "x"}).status_code == 403
    assert h.post(rev, f"/admin/exams/{eid}/edit", {"title": "x"}).status_code == 403
    assert h.post(rev, f"/admin/exams/{eid}/toggle").status_code == 404        # no open/close switch any more
    assert rev.get(f"/admin/exams/{eid}/results").status_code == 200


def test_signed_in_for_5_hours_even_when_idle_then_signed_out(h, app):
    for role in ("admin", "reviewer"):
        c = h.admin_client(username=f"u-{role}", role=role)
        with c.session_transaction() as s:
            s["admin_seen"] = time.time() - 4 * 3600          # idle for 4 hours: still signed in
            s["admin_login_at"] = time.time() - 4.9 * 3600
        assert c.get("/admin/").status_code == 200
        with c.session_transaction() as s:
            s["admin_login_at"] = time.time() - 5 * 3600 - 5     # 5 hours since sign-in: signed out
        r = c.get("/admin/")
        assert r.status_code == 302 and "/admin/login" in r.headers["Location"]
        assert c.get("/admin/").status_code == 302           # stays signed out
    assert app.config["PERMANENT_SESSION_LIFETIME"].total_seconds() == 5 * 3600


def test_security_headers(app):
    r = app.test_client().get("/")
    assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Frame-Options"] == "DENY"
    assert r.headers["Cache-Control"] == "no-store"


# ------------------------------------------------------------------ candidate flow
def test_full_exam_flow_and_grading(h):
    admin, eid, codes = setup_exam(h, negative_marking="25")
    cand = h.candidate(codes["asha@example.com"])
    st = h.start(cand)
    assert len(st["questions"]) == 4
    raw = json.dumps(st)
    assert "is_correct" not in raw and "Paris" not in raw          # answer key never leaves the server
    q = qmap(st)
    four = next(o["id"] for o in q["2+2?"]["options"] if o["text"] == "4")
    primes = [o["id"] for o in q["Primes?"]["options"] if o["text"] in ("2", "3")]
    assert h.api(cand, "answer", {"question_id": q["2+2?"]["id"], "response": [four]}).status_code == 200
    assert h.api(cand, "answer", {"question_id": q["Primes?"]["id"], "response": primes}).status_code == 200
    assert h.api(cand, "answer", {"question_id": q["Why us?"]["id"], "response": "Growth"}).status_code == 200
    assert h.api(cand, "answer", {"question_id": q["Capital of France?"]["id"], "response": "  paris "}).status_code == 200
    assert h.api(cand, "submit", {"confirm": True}).get_json()["submitted"]
    db = h.db()
    att = db.execute("SELECT * FROM attempts").fetchone()
    assert att["score"] == 4 and att["max_score"] == 9 and att["needs_review"] == 1
    # HR marks the written answer; re-grading never overwrites it
    r = h.post(admin, f"/admin/attempts/{att['id']}/mark", {"question_id": q["Why us?"]["id"], "marks": "3.5"})
    assert r.status_code == 302
    from examapp.proctoring import grade_attempt
    with h.app.app_context():
        grade_attempt(att["id"])
    att = h.db().execute("SELECT * FROM attempts").fetchone()
    assert att["score"] == 7.5 and att["needs_review"] == 0
    assert h.db().execute("SELECT COUNT(*) FROM audit_log WHERE action='marks_changed'").fetchone()[0] == 1
    # cannot come back in
    r = h.post(h.app.test_client(), "/", {"code": codes["asha@example.com"]})
    assert b"already completed" in r.data


def test_negative_marking(h):
    admin, eid, codes = setup_exam(h, negative_marking="50")
    cand = h.candidate(codes["asha@example.com"])
    q = qmap(h.start(cand))
    wrong = next(o["id"] for o in q["2+2?"]["options"] if o["text"] == "3")
    h.api(cand, "answer", {"question_id": q["2+2?"]["id"], "response": [wrong]})
    h.api(cand, "submit", {"confirm": True})
    a = h.db().execute("SELECT * FROM attempts").fetchone()
    ans = h.db().execute("SELECT awarded FROM answers").fetchone()
    assert ans["awarded"] == -0.5 and a["score"] == 0                 # total never below zero


def test_wrong_code_and_brute_force_limit(h, app):
    setup_exam(h)
    c = app.test_client()
    r = h.post(c, "/", {"code": "AAAAAAAAAA"})
    assert b"not valid" in r.data
    codes = [h.post(c, "/", {"code": "BBBBBBBBBB"}).status_code for _ in range(12)]
    assert 429 in codes


def test_tampered_answers_rejected(h):
    admin, eid, codes = setup_exam(h)
    cand = h.candidate(codes["asha@example.com"])
    q = qmap(h.start(cand))
    other_q_option = q["Primes?"]["options"][0]["id"]
    assert h.api(cand, "answer", {"question_id": q["2+2?"]["id"], "response": [other_q_option]}).status_code == 400
    two = [o["id"] for o in q["2+2?"]["options"][:2]]
    assert h.api(cand, "answer", {"question_id": q["2+2?"]["id"], "response": two}).status_code == 400
    assert h.api(cand, "answer", {"question_id": 999999, "response": []}).status_code == 400
    assert h.api(cand, "answer", {"question_id": q["Why us?"]["id"], "response": "x" * 6000}).status_code == 400
    kinds = [r[0] for r in h.db().execute("SELECT kind FROM events")]
    assert kinds.count("invalid_answer") >= 1     # bursts within 3 s are merged into one incident


def test_server_ignores_client_supplied_scores_and_unknown_events(h):
    admin, eid, codes = setup_exam(h)
    cand = h.candidate(codes["asha@example.com"])
    h.start(cand)
    r = h.api(cand, "events", {"events": [{"kind": "submitted"}, {"kind": "made_up"}, {"kind": "tab_hidden"}]})
    assert r.status_code == 200
    kinds = [r[0] for r in h.db().execute("SELECT kind FROM events")]
    assert "made_up" not in kinds and "submitted" not in kinds and "tab_hidden" in kinds


def test_other_device_blocked_and_hr_unlock(h, app):
    admin, eid, codes = setup_exam(h)
    code = codes["asha@example.com"]
    cand = h.candidate(code)
    h.start(cand)
    other = app.test_client()
    r = h.post(other, "/", {"code": code})
    assert b"another computer" in r.data
    assert h.db().execute("SELECT COUNT(*) FROM events WHERE kind='other_device_blocked'").fetchone()[0] >= 1
    att_id = h.db().execute("SELECT id FROM attempts").fetchone()[0]
    h.post(admin, f"/admin/attempts/{att_id}/unlock-device")
    r = h.post(other, "/", {"code": code})
    assert r.status_code == 302
    assert other.get("/exam").status_code == 200                  # binds the new computer
    assert h.api(other, "state", {"instance": "tab-9"}).status_code == 200
    assert h.api(cand, "heartbeat", {"instance": "tab-1"}).status_code == 403   # old computer locked out


def test_cannot_reach_other_candidates_data(h, app):
    admin, eid, codes = setup_exam(h)
    a = h.candidate(codes["asha@example.com"])
    h.start(a)
    b = h.candidate(codes["rahul@example.com"])
    r = h.api(b, "state", {"instance": "x"})
    assert r.status_code == 409 and r.get_json().get("not_started")   # B only ever sees B's attempt
    assert app.test_client().get("/admin/attempts/1").status_code == 302
    assert app.test_client().get("/admin/evidence/1").status_code == 302


def test_restart_attempt_blocked(h):
    admin, eid, codes = setup_exam(h)
    cand = h.candidate(codes["asha@example.com"])
    h.start(cand)
    r = h.api(cand, "start", {"consent": True, "instance": "tab-2"})
    assert r.status_code == 409 and r.get_json()["already_started"]


def test_late_submission_rejected(h):
    admin, eid, codes = setup_exam(h)
    cand = h.candidate(codes["asha@example.com"])
    q = qmap(h.start(cand))
    db = h.db()
    db.execute("UPDATE attempts SET deadline=?", (time.time() - 60,))
    four = next(o["id"] for o in q["2+2?"]["options"] if o["text"] == "4")
    r = h.api(cand, "answer", {"question_id": q["2+2?"]["id"], "response": [four]})
    assert r.status_code == 409 and r.get_json()["submitted"]
    att = h.db().execute("SELECT * FROM attempts").fetchone()
    assert att["submit_reason"] == "timeout"
    assert h.db().execute("SELECT COUNT(*) FROM answers").fetchone()[0] == 0
    assert h.db().execute("SELECT COUNT(*) FROM events WHERE kind='late_submission'").fetchone()[0] == 1


def test_clock_change_ip_change_and_disconnect(h):           # scenarios 10, 11
    admin, eid, codes = setup_exam(h)
    cand = h.candidate(codes["asha@example.com"])
    h.start(cand)
    now_ms = time.time() * 1000
    assert h.api(cand, "heartbeat", {"instance": "tab-1", "client_time": now_ms}).status_code == 200
    h.db().execute("UPDATE attempts SET last_heartbeat=?", (time.time() - 120,))
    h.api(cand, "heartbeat", {"instance": "tab-1", "client_time": now_ms + 3600_000},
          environ={"REMOTE_ADDR": "10.9.9.9"})
    kinds = {r[0] for r in h.db().execute("SELECT kind FROM events")}
    assert {"heartbeat_gap", "clock_changed", "ip_changed"} <= kinds


def test_second_tab_superseded(h):
    admin, eid, codes = setup_exam(h)
    cand = h.candidate(codes["asha@example.com"])
    h.start(cand)
    h.api(cand, "state", {"instance": "tab-2", "other_tab_alive": True})
    r = h.api(cand, "heartbeat", {"instance": "tab-1"})
    assert r.get_json()["superseded"]
    assert h.db().execute("SELECT COUNT(*) FROM events WHERE kind='second_tab'").fetchone()[0] == 1


def test_auto_submit_after_violations(h):
    admin, eid, codes = setup_exam(h, max_violations="3")
    cand = h.candidate(codes["asha@example.com"])
    h.start(cand)
    r = None
    for kind in ("tab_hidden", "window_blur", "fullscreen_exit"):
        r = h.api(cand, "events", {"events": [{"kind": kind, "detail": "test"}]})
    assert r.get_json().get("submitted")
    att = h.db().execute("SELECT * FROM attempts").fetchone()
    assert att["submit_reason"] == "violations" and att["violations"] == 3 and att["risk_score"] > 0


def test_question_pool_and_shuffle(h):
    h.app.config["EXAM_POLICY"]["questions_per_candidate"] = 5
    admin = h.admin_client()
    eid = h.make_exam(admin)
    for i in range(20):
        h.add_q(admin, eid, "single", f"Q{i}", "*a\nb\nc\nd")
    codes = h.add_candidates(admin, eid, "\n".join(f"P{i}, p{i}@example.com" for i in range(6)))
    h.open_exam(admin, eid)
    sets = set()
    for code in codes.values():
        st = h.start(h.candidate(code))
        assert len(st["questions"]) == 5
        sets.add(tuple(sorted(q["prompt"] for q in st["questions"])))
    assert len(sets) > 1


def test_similarity_detects_shared_wrong_answers(h):
    admin = h.admin_client()
    eid = h.make_exam(admin)
    for i in range(5):
        h.add_q(admin, eid, "single", f"Q{i}", "*right\nwrong1\nwrong2")
    codes = h.add_candidates(admin, eid, "A, a@example.com\nB, b@example.com\nC, c@example.com")
    h.open_exam(admin, eid)
    for email, pick in (("a@example.com", "wrong1"), ("b@example.com", "wrong1"), ("c@example.com", "right")):
        cand = h.candidate(codes[email])
        for q in h.start(cand)["questions"]:
            oid = next(o["id"] for o in q["options"] if o["text"] == pick)
            h.api(cand, "answer", {"question_id": q["id"], "response": [oid]})
        h.api(cand, "submit", {"confirm": True})
    with h.app.app_context():
        from examapp.proctoring import similarity_report
        rep = similarity_report(eid)
    assert len(rep) == 1 and rep[0]["shared_wrong"] == 5
    assert b"Possible answer sharing" in admin.get(f"/admin/exams/{eid}/results").data


def test_fast_completion_flag(h):
    admin, eid, codes = setup_exam(h)
    cand = h.candidate(codes["asha@example.com"])
    q = qmap(h.start(cand))
    for p in ("2+2?", "Primes?"):
        h.api(cand, "answer", {"question_id": q[p]["id"], "response": [q[p]["options"][0]["id"]]})
    h.api(cand, "answer", {"question_id": q["Why us?"]["id"], "response": "x"})
    h.api(cand, "submit", {"confirm": True})
    assert h.db().execute("SELECT COUNT(*) FROM events WHERE kind='fast_completion'").fetchone()[0] == 1


# ------------------------------------------------------------------ evidence & logs
@local_only
def test_snapshot_upload_and_tamper_detection(h, app):
    admin, eid, codes = setup_exam(h)
    cand = h.candidate(codes["asha@example.com"])
    h.start(cand)
    import io
    jpeg = b"\xff\xd8\xff\xe0" + b"0" * 1000
    r = cand.post("/exam/api/snapshot", data={"kind": "webcam", "reason": "face_absent", "image": (io.BytesIO(jpeg), "a.jpg")},
                  headers={"X-CSRF-Token": __import__("tests.conftest", fromlist=["x"]).csrf_of(cand)})
    assert r.status_code == 200
    r = cand.post("/exam/api/snapshot", data={"kind": "webcam", "image": (io.BytesIO(b"GIF89a" + b"0" * 10), "a.jpg")},
                  headers={"X-CSRF-Token": __import__("tests.conftest", fromlist=["x"]).csrf_of(cand)})
    assert r.status_code == 400
    snap = h.db().execute("SELECT * FROM snapshots").fetchone()
    assert admin.get(f"/admin/evidence/{snap['id']}").data == jpeg
    import os
    with open(os.path.join(app.config["EVIDENCE_DIR"], str(snap["attempt_id"]), snap["filename"]), "ab") as fh:
        fh.write(b"edited")
    assert admin.get(f"/admin/evidence/{snap['id']}").status_code == 409


def test_event_and_audit_chains_detect_tampering(h, app):
    admin, eid, codes = setup_exam(h)
    cand = h.candidate(codes["asha@example.com"])
    h.start(cand)
    h.api(cand, "events", {"events": [{"kind": "tab_hidden"}, {"kind": "copy_attempt"}]})
    with app.app_context():
        from examapp.proctoring import verify_event_chain
        from examapp.security import verify_audit_chain
        assert verify_event_chain(1)
        assert verify_audit_chain()[0]
    db = h.db()
    db.execute("UPDATE events SET detail='nothing happened' WHERE kind='tab_hidden'")
    db.execute("UPDATE audit_log SET detail='x' WHERE id=2")
    with app.app_context():
        assert not verify_event_chain(1)
        assert not verify_audit_chain()[0]
    assert b"FAILED" in admin.get("/admin/audit").data


def test_csv_export_neutralises_formulas(h):
    admin = h.admin_client()
    eid = h.make_exam(admin)
    h.add_q(admin, eid, "single", "Q", "*a\nb")
    codes = h.add_candidates(admin, eid, "=HYPERLINK(evil), evil@example.com")
    h.open_exam(admin, eid)
    h.start(h.candidate(list(codes.values())[0]))
    body = admin.get(f"/admin/exams/{eid}/results.csv").data.decode("utf-8-sig")
    assert "'=HYPERLINK(evil)" in body


def test_xss_is_escaped(h):
    admin = h.admin_client()
    eid = h.make_exam(admin, title="<script>alert(1)</script>")
    h.add_q(admin, eid, "single", "<img src=x onerror=alert(1)>", "*<b>a</b>\nb")
    page = admin.get(f"/admin/exams/{eid}/questions").data
    assert b"<img src=x" not in page and b"&lt;img src=x" in page
    assert b"<script>alert(1)</script>" not in page


def test_question_csv_import(h):
    admin = h.admin_client()
    eid = h.make_exam(admin)
    import io
    from examapp.admin import QUESTION_CSV_SAMPLE
    r = h.post(admin, f"/admin/exams/{eid}/questions/import",
               {"file": (io.BytesIO(QUESTION_CSV_SAMPLE.encode()), "q.csv")}, content_type="multipart/form-data")
    assert r.status_code == 302
    assert h.db().execute("SELECT COUNT(*) FROM questions").fetchone()[0] == 4
    bad = "type,question,marks,options,answer\nsingle,Q,1,a|b,c\n"
    h.post(admin, f"/admin/exams/{eid}/questions/import", {"file": (io.BytesIO(bad.encode()), "q.csv")},
           content_type="multipart/form-data")
    assert h.db().execute("SELECT COUNT(*) FROM questions").fetchone()[0] == 4      # all-or-nothing


def test_access_code_expires_48_hours_after_it_is_given(h):
    admin = h.admin_client()
    eid = h.make_exam(admin)
    h.add_q(admin, eid, "single", "Q", "*a\nb")
    codes = h.add_candidates(admin, eid, "A, a@example.com\nB, b@example.com")
    db = h.db()
    exp = db.execute("SELECT expires_at FROM candidates WHERE email='a@example.com'").fetchone()[0]
    assert 47.9 * 3600 < exp - time.time() <= 48 * 3600
    db.execute("UPDATE candidates SET expires_at=? WHERE email='a@example.com'", (time.time() - 1,)); db.commit()
    r = h.post(h.app.test_client(), "/", {"code": codes["a@example.com"]}, follow_redirects=True)
    assert b"expired" in r.data
    h.start(h.candidate(codes["b@example.com"]))                     # still inside 48 hours: works
    page = admin.get(f"/admin/exams/{eid}/candidates").data.decode()
    assert "Expired" in page and "left" not in page.split("b@example.com")[0][-10:]
    # a new code gives a fresh 48 hours; a candidate who already started cannot get one
    cid = db.execute("SELECT id FROM candidates WHERE email='a@example.com'").fetchone()[0]
    r = h.post(admin, f"/admin/candidates/{cid}/regenerate")
    new = re.search(r'<span class="codebox">([A-Z0-9]{10})</span>', r.data.decode()).group(1)
    assert db.execute("SELECT expires_at FROM candidates WHERE id=?", (cid,)).fetchone()[0] > time.time() + 47 * 3600
    h.start(h.candidate(new))
    h.post(admin, f"/admin/candidates/{cid}/regenerate")
    assert db.execute("SELECT code_hint FROM candidates WHERE id=?", (cid,)).fetchone()[0] == new[-2:]


def test_terminate_requires_admin_and_reason(h):
    admin, eid, codes = setup_exam(h)
    h.start(h.candidate(codes["asha@example.com"]))
    rev = h.admin_client("rita", "Reviewer123", role="reviewer")
    assert h.post(rev, "/admin/attempts/1/terminate", {"reason": "x"}).status_code == 403
    h.post(admin, "/admin/attempts/1/terminate", {"reason": "Phone seen on camera"})
    att = h.db().execute("SELECT * FROM attempts").fetchone()
    assert att["submit_reason"] == "terminated"


@local_only
def test_backup(h):
    admin = h.admin_client()
    r = h.post(admin, "/admin/maintenance", {"action": "backup"})
    assert r.status_code == 200 and r.data[:15] == b"SQLite format 3"


def test_every_hr_page_renders(h):
    admin, eid, codes = setup_exam(h)
    cand = h.candidate(codes["asha@example.com"])
    assert b"Safe Exam" not in cand.get("/exam").data
    for url in ["/admin/", f"/admin/exams/{eid}", f"/admin/exams/{eid}/edit", f"/admin/exams/{eid}/questions",
                "/admin/questions/1/edit", f"/admin/exams/{eid}/candidates", f"/admin/exams/{eid}/live",
                f"/admin/exams/{eid}/live.json", f"/admin/exams/{eid}/results",
                "/admin/users", "/admin/audit", "/admin/maintenance",
                "/admin/account/password", "/admin/account/2fa", "/admin/questions-sample.csv", "/", "/admin/login"]:
        assert admin.get(url).status_code == 200, url
    rev = h.admin_client("rita", "Reviewer123", role="reviewer")
    assert rev.get(f"/admin/exams/{eid}/results.csv").status_code == 403


def test_two_factor_enforced_when_required(h, app):
    app.config["REQUIRE_2FA"] = True
    admin = h.admin_client()
    r = admin.get("/admin/")
    assert r.status_code == 302 and r.headers["Location"].endswith("/admin/account/2fa")


def test_code_candidates_accept_pasted_text():
    from examapp.candidate import _code_candidates
    assert _code_candidates("abcd-efgh-23") == ["ABCDEFGH23"]
    assert _code_candidates("  ABCD EFGH 23 ") == ["ABCDEFGH23"]
    letter = ("To: someone@example.com\nDear Someone,\nStart here: http://localhost:8000/\n"
              "Your personal access code: QWERTYUP23\nUse a laptop")
    assert _code_candidates(letter)[0] == "QWERTYUP23"
    assert _code_candidates("asha,someone@example.com,QWERTYUP23,http://x/")[0] == "QWERTYUP23"
    assert _code_candidates("…Y5") == []


def test_pasted_invitation_letter_logs_in(h, app):
    admin, eid, codes = setup_exam(h)
    code = codes["asha@example.com"]
    c = app.test_client()
    letter = f"To: asha@example.com\nDear Asha,\nYour personal access code: {code}\nDo not share this code."
    r = h.post(c, "/", {"code": letter})
    assert r.status_code == 302 and "/exam" in r.headers["Location"]
    r = h.post(app.test_client(), "/", {"code": "…" + code[-2:]})
    assert b"not a full access code" in r.data


def test_candidate_details_popup_shows_code_to_hr_users(h, app):
    admin, eid, codes = setup_exam(h)
    cid = h.db().execute("SELECT id FROM candidates WHERE email='asha@example.com'").fetchone()[0]
    r = h.post(admin, f"/admin/candidates/{cid}/details")
    d = r.get_json()
    assert d["code"] == codes["asha@example.com"] and d["status"] == "Not started"
    assert "code_viewed" in [x[0] for x in h.db().execute("SELECT action FROM audit_log")]
    rev = h.admin_client("rita", "Reviewer123", role="reviewer")
    d = h.post(rev, f"/admin/candidates/{cid}/details").get_json()
    assert d["code"] == codes["asha@example.com"] and d["email_url"] and d["expires_at"]   # reviewers send codes too
    assert admin.post(f"/admin/candidates/{cid}/details").status_code in (400, 403)   # CSRF required
    # Older candidates (no stored code) and tampered values never show a code
    with app.app_context():
        from examapp.security import open_code, seal_code
        tok = seal_code("ABCDEFGH23")
        assert open_code(tok) == "ABCDEFGH23" and open_code("") is None
        assert open_code(tok[:-4] + ("AAAA" if not tok.endswith("AAAA") else "BBBB")) is None


def test_popup_replaces_old_hidden_code_with_a_working_one(h, app):
    admin, eid, codes = setup_exam(h)
    db = h.db()
    cid = db.execute("SELECT id FROM candidates WHERE email='rahul@example.com'").fetchone()[0]
    db.execute("UPDATE candidates SET code_enc='' WHERE id=?", (cid,)); db.commit()   # like codes made before
    d = h.post(admin, f"/admin/candidates/{cid}/details").get_json()
    assert d["code_renewed"] and len(d["code"]) == 10
    assert h.post(admin, f"/admin/candidates/{cid}/details").get_json()["code"] == d["code"]   # stable after
    c = app.test_client()
    assert h.post(c, "/", {"code": codes["rahul@example.com"]}).status_code == 200        # old one refused
    for form in (d["code"], d["code"].lower(), f"{d['code'][:4]}-{d['code'][4:8]}-{d['code'][8:]}",
                 f"  {d['code']}  ", f"Your personal access code: {d['code']}"):
        r = h.post(app.test_client(), "/", {"code": form})
        assert r.status_code == 302 and "/exam" in r.headers["Location"], form


def test_outside_tools_notice_shown_before_checks(h):
    admin, eid, codes = setup_exam(h)
    cand = h.candidate(codes["asha@example.com"])
    page = cand.get("/exam").data.decode()
    assert "such as ChatGPT etc., during the interview will result in the disqualification of candidacy" in page
    assert "gives you a warning" in page
    js = cand.get("/static/exam.js").data.decode()
    assert 'overlay("Important", IMPORTANT_TEXT' in js and "[OUTSIDE_TOOLS_NOTICE, ...CHEATING_WARNINGS" in js
    assert "such as ChatGPT etc., during" in js and "submitted automatically and sent to HR" in js
    # every kind of cheating that gives a warning is listed in the pop-up
    import re
    from examapp.proctoring import STRIKES
    from examapp.proctoring import CHEATING_RULES
    listed = set(" ".join(k for _t, k in CHEATING_RULES).split())
    assert STRIKES <= listed, STRIKES - listed
    assert len(CHEATING_RULES) == 18 and all(t in page for t, _k in [(r[0].replace("'", "&#39;"), 0) for r in CHEATING_RULES])
    assert "CFG.cheatingRules" in js and '"cheatingRules"' in page


def test_no_open_or_close_exam_buttons(h):
    admin, eid, codes = setup_exam(h)
    page = admin.get(f"/admin/exams/{eid}").data.decode()
    assert "Close exam" not in page and "Open exam to candidates" not in page and "48 hours" in page
    form = admin.get(f"/admin/exams/{eid}/edit").data.decode()
    assert 'name="opens_at"' not in form and 'name="closes_at"' not in form
    h.start(h.candidate(codes["asha@example.com"]))


def test_new_user_and_reset_password_show_a_working_login(h):
    admin = h.admin_client()
    r = h.post(admin, "/admin/users", {"username": "rev.one", "role": "reviewer"}, follow_redirects=True)
    page = r.data.decode()
    pw = re.search(r'id="new-pw">([^<]+)<', page).group(1)
    assert "New user created" in page and "rev.one" in page
    assert "Temporary password" not in admin.get("/admin/users").data.decode()       # shown once only
    h.admin_client(username="rev.one", password=pw, create=False)                    # it works
    db = h.db()
    uid = db.execute("SELECT id FROM admins WHERE username='rev.one'").fetchone()[0]
    r = h.post(admin, f"/admin/users/{uid}/update", {"action": "reset_password"}, follow_redirects=True)
    page = r.data.decode()
    new_pw = re.search(r'id="new-pw">([^<]+)<', page).group(1)
    assert "Password reset" in page and new_pw != pw
    h.admin_client(username="rev.one", password=new_pw, create=False)


def test_team_member_popup_forced_change_and_delete(h):
    from tests.conftest import csrf_of
    admin = h.admin_client()
    h.post(admin, "/admin/users", {"username": "rev.two", "role": "reviewer"})
    db = h.db()
    uid = db.execute("SELECT id FROM admins WHERE username='rev.two'").fetchone()[0]
    # the pop-up shows the one-time password again if HR missed it
    d = admin.post(f"/admin/users/{uid}/details", headers={"X-CSRF-Token": csrf_of(admin)}).get_json()
    pw = d["temp_password"]
    assert pw and d["role"] == "reviewer" and not d["twofa"]
    assert not any(c in pw for c in "0O1lI")                       # easy to read and type
    # first sign-in: must choose a new password before anything else
    rev = h.admin_client(username="rev.two", password=pw, create=False)
    r = rev.get("/admin/")
    assert r.status_code == 302 and "/account/password" in r.headers["Location"]
    assert "Choose your password" in rev.get("/admin/account/password").data.decode()
    h.post(rev, "/admin/account/password", {"password": "MyOwnPass2026", "confirm": "MyOwnPass2026"})
    assert tuple(db.execute("SELECT must_change_pw, temp_pw_enc FROM admins WHERE id=?", (uid,)).fetchone()) == (0, "")
    d = admin.post(f"/admin/users/{uid}/details", headers={"X-CSRF-Token": csrf_of(admin)}).get_json()
    assert d["temp_password"] is None                               # no longer shown once changed
    h.admin_client(username="rev.two", password="MyOwnPass2026", create=False)
    # delete
    h.post(admin, f"/admin/users/{uid}/update", {"action": "delete"})
    assert db.execute("SELECT COUNT(*) FROM admins WHERE id=?", (uid,)).fetchone()[0] == 0
    me = db.execute("SELECT id FROM admins WHERE username='boss'").fetchone()[0]
    h.post(admin, f"/admin/users/{me}/update", {"action": "delete"})
    assert db.execute("SELECT COUNT(*) FROM admins WHERE id=?", (me,)).fetchone()[0] == 1   # cannot delete yourself
    # reviewers cannot open the pop-up
    rev = h.admin_client(username="rev.four", password="Reviewer2026x", role="reviewer")
    assert rev.post(f"/admin/users/{me}/details", headers={"X-CSRF-Token": csrf_of(rev)}).status_code == 403


def test_new_member_first_sign_in_with_2fa_required_has_no_redirect_loop(h, app):
    import re as _re
    admin = h.admin_client()
    r = h.post(admin, "/admin/users", {"username": "rev.loop", "role": "reviewer"}, follow_redirects=True)
    pw = _re.search(r'id="new-pw">([^<]+)<', r.data.decode()).group(1)
    app.config["REQUIRE_2FA"] = True
    rev = h.admin_client(username="rev.loop", password=pw, create=False)
    r = rev.get("/admin/", follow_redirects=True)                       # password page first, no loop
    assert r.status_code == 200 and "Choose your password" in r.data.decode()
    h.post(rev, "/admin/account/password", {"password": "MyOwnPass2026", "confirm": "MyOwnPass2026"})
    r = rev.get("/admin/", follow_redirects=True)                       # then two-factor set-up
    assert r.status_code == 200 and r.request.path == "/admin/account/2fa"


def test_names_and_emails_in_separate_excel_columns(h):
    import io
    from openpyxl import Workbook, load_workbook
    admin = h.admin_client()
    eid = h.make_exam(admin)
    h.add_q(admin, eid, "single", "Q", "*a\nb")
    tpl = load_workbook(io.BytesIO(admin.get("/admin/candidates-template.xlsx").data)).active
    assert [c.value for c in tpl[1]] == ["Name", "Email", "Profile", "Company"]
    wb = Workbook(); ws = wb.active
    ws.append(["Sr", "Email", "Name", "Company", "Profile"])          # any column order, extra columns
    ws.append([1, "asha@example.com", "Asha Verma", "Acme Tech", "Data Analyst"])
    ws.append([2, "rahul@example.com", "Rahul Singh", "Acme Tech", "Sales Executive"])
    buf = io.BytesIO(); wb.save(buf); buf.seek(0)
    r = h.post(admin, f"/admin/exams/{eid}/candidates", {"file": (buf, "people.xlsx")},
               content_type="multipart/form-data")
    rows = h.db().execute("SELECT name, email FROM candidates ORDER BY name").fetchall()
    assert [tuple(x) for x in rows] == [("Asha Verma", "asha@example.com"), ("Rahul Singh", "rahul@example.com")]
    prof = h.db().execute("SELECT profile, company FROM candidates ORDER BY name").fetchall()
    assert [tuple(x) for x in prof] == [("Data Analyst", "Acme Tech"), ("Sales Executive", "Acme Tech")]
    ids = re.findall(r'name="cid" value="(\d+)"', r.data.decode())
    x = h.post(admin, f"/admin/exams/{eid}/codes.xlsx", {"cid": ids})
    sheet = load_workbook(io.BytesIO(x.data)).active
    head = [c.value for c in sheet[1]]
    assert head[:5] == ["Name", "Email", "Profile", "Company", "Access code"] and sheet.max_row == 3
    assert "," not in str(sheet.cell(2, 1).value) and "@" in sheet.cell(2, 2).value


def test_questions_grouped_by_section_and_kept_together_on_the_paper(h):
    import io
    from openpyxl import Workbook
    admin = h.admin_client()
    eid = h.make_exam(admin)
    wb = Workbook(); ws = wb.active
    ws.append(["Section", "Question", "Option A", "Option B", "Correct", "Marks"])
    for i in range(4):
        ws.append(["Quantitative", f"Quant {i}", "1", "2", "A", 1])
        ws.append(["Verbal", f"Verbal {i}", "x", "y", "B", 1])
    buf = io.BytesIO(); wb.save(buf); buf.seek(0)
    h.post(admin, f"/admin/exams/{eid}/questions/import", {"file": (buf, "q.xlsx")}, content_type="multipart/form-data")
    h.add_q(admin, eid, "text", "Explain yourself", "")
    page = admin.get(f"/admin/exams/{eid}/questions").data.decode()
    assert "Quantitative <span" in page and "Verbal <span" in page and "Written answer <span" in page
    codes = h.add_candidates(admin, eid, "Asha, asha@example.com")
    qs = h.start(h.candidate(codes["asha@example.com"]))["questions"]
    order = [q["section"] for q in qs]
    assert sorted(set(order)) == ["Quantitative", "Verbal", "Written answers"]
    assert all(order.index(s) + order.count(s) - 1 == len(order) - 1 - order[::-1].index(s) for s in set(order))


def test_id_photo_needs_document_type_and_no_watermark(h):
    admin, eid, codes = setup_exam(h)
    cand = h.candidate(codes["asha@example.com"])
    page = cand.get("/exam").data.decode()
    assert 'name="id_type"' in page and "Aadhaar" in page and "PAN" in page and "Voter ID" in page
    assert "watermark" not in page and "watermark" not in cand.get("/static/exam.js").data.decode()


def test_static_scripts_and_styles_are_well_formed(tmp_path):
    """A broken script stops the candidate's system check from running at all."""
    import glob
    import os
    import shutil
    import subprocess
    root = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "examapp", "static")
    for css in glob.glob(os.path.join(root, "*.css")):
        text = re.sub(r"/\*.*?\*/", "", open(css, encoding="utf-8").read(), flags=re.S)
        depth = 0
        for line in text.splitlines():
            depth += line.count("{") - line.count("}")
            assert depth >= 0, css
        assert depth == 0, css
    js = open(os.path.join(root, "exam.js"), encoding="utf-8").read()
    assert "runChecks();\n  overlay(\"Important\"" in js          # checks start as soon as the page opens
    node = shutil.which("node")
    if node:
        for f in glob.glob(os.path.join(root, "*.js")):
            copy = tmp_path / (os.path.basename(f) + ".mjs")
            copy.write_text(open(f, encoding="utf-8").read(), encoding="utf-8")
            r = subprocess.run([node, "--check", str(copy)], capture_output=True, text=True)
            assert r.returncode == 0, f + "\n" + r.stderr


@local_only
def test_id_number_must_match_the_chosen_document_and_is_stored_masked(h):
    from conftest import ALL_CHECKS
    from examapp import iddocs
    assert iddocs.check("aadhaar", "2345 6789 0124")[0] and not iddocs.check("aadhaar", "2345 6789 0123")[0]
    assert not iddocs.check("aadhaar", "1234 5678 9012")[0]                      # never starts with 0 or 1
    assert iddocs.check("pan", "abcpe1234f")[0] and not iddocs.check("pan", "ABCPE12345")[0]
    assert iddocs.check("voter", "ABC1234567")[0] and not iddocs.check("voter", "AB12345678")[0]
    assert not iddocs.check("pan", "ABC1234567")[0]                              # a Voter ID number is not a PAN
    admin, eid, codes = setup_exam(h)
    cand = h.candidate(codes["asha@example.com"])
    body = {"consent": True, "instance": "t", "client_time": time.time() * 1000,
            "checks": {"passed": dict.fromkeys(ALL_CHECKS, True), "id_document": "pan", "id_number": "2345 6789 0124", "id_verified": True}}
    r = h.api(cand, "start", body)
    assert r.status_code == 400 and "PAN has 10 characters" in r.get_json()["error"]
    body["checks"]["id_number"] = "ABCPE1234F"
    assert h.api(cand, "start", body).status_code == 200
    db = h.db()
    assert db.execute("SELECT id_document FROM attempts").fetchone()[0] == "PAN card XXXXXX234F"
    raw = open(h.app.config["DATABASE"], "rb").read()
    events = " ".join(r[0] for r in db.execute("SELECT detail FROM events"))
    assert b"ABCPE1234F" not in raw and "ABCPE1234F" not in events                 # full number never kept
    page = admin.get("/admin/attempts/1").data.decode()
    assert "PAN card XXXXXX234F" in page


def test_start_refused_when_id_picture_was_not_recognised(h):
    from conftest import ALL_CHECKS
    admin, eid, codes = setup_exam(h)
    cand = h.candidate(codes["asha@example.com"])
    body = {"consent": True, "instance": "t", "client_time": time.time() * 1000,
            "checks": {"passed": dict.fromkeys(ALL_CHECKS, True), "id_document": "voter", "id_number": "ABC1234567"}}
    r = h.api(cand, "start", body)
    assert r.status_code == 400 and "Upload a photo of your Voter ID card" in r.get_json()["error"]
    js = cand.get("/static/exam.js").data.decode()
    assert "detectIdType" in js and "wrongIdPopup" in js
    assert cand.get("/static/vendor/tesseract/eng.traineddata.gz").status_code == 200


def test_incident_durations_and_warning_numbers(h):
    """HR sees how long each cheating attempt lasted and which warning it gave."""
    admin, eid, codes = setup_exam(h, max_violations="3")
    h.app.config["STRIKE_WINDOW_SECONDS"] = 0
    cand = h.candidate(codes["asha@example.com"])
    h.start(cand)
    db = h.db()
    h.api(cand, "events", {"events": [{"kind": "tab_hidden", "detail": "page hidden"}]})
    r = h.api(cand, "events", {"events": [{"kind": "incident_ended", "detail": "tab_hidden 42.4"}]}).get_json()
    assert r["violations"] == 1                                    # the end of an incident is not a new warning
    h.api(cand, "events", {"events": [{"kind": "paste_attempt"}]})
    assert h.api(cand, "events", {"events": [{"kind": "face_absent"}]}).get_json()["submitted"]   # 3rd warning
    att = db.execute("SELECT id FROM attempts").fetchone()["id"]
    page = admin.get(f"/admin/attempts/{att}").data.decode()
    assert "Each cheating attempt" in page and "How long" in page
    assert "42 s" in page and "instant" in page and "until the exam ended" in page and "auto-submitted" in page
    assert "1 of 3" in page and "2 of 3" in page and "3 of 3" in page

    from examapp.proctoring import incidents
    evs = db.execute("SELECT * FROM events WHERE attempt_id=? ORDER BY id", (att,)).fetchall()
    incs = incidents(evs, evs[-1]["created_at"] + 20)
    by = {i["kind"]: i for i in incs}
    assert by["tab_hidden"]["seconds"] == 42.4 and by["tab_hidden"]["status"] == "ended"
    assert by["paste_attempt"]["status"] == "instant" and by["paste_attempt"]["seconds"] is None
    assert by["face_absent"]["status"] == "ongoing" and 19 <= by["face_absent"]["seconds"] <= 21


def test_repeated_reports_of_one_incident_are_one_row(h):
    from examapp.proctoring import incidents
    ev = lambda i, kind, t, detail="", strike=None: {"id": i, "kind": kind, "created_at": t, "detail": detail,
                                                     "severity": 3, "strike": strike}
    evs = [ev(1, "fullscreen_exit", 100, strike=1), ev(2, "fullscreen_exit", 160, "reported by heartbeat"),
           ev(3, "incident_ended", 170, "fullscreen_exit 70.0"), ev(4, "fullscreen_exit", 300, strike=2)]
    incs = incidents(evs, 400)
    assert len(incs) == 2 and incs[0]["seconds"] == 70.0 and incs[0]["repeats"] == 1
    assert incs[1]["status"] == "ongoing" and incs[1]["seconds"] == 100


def test_live_monitor_shows_photos_progress_and_current_incident(h):
    import io
    admin, eid, codes = setup_exam(h)
    cand = h.candidate(codes["asha@example.com"])
    h.start(cand)
    jpeg = b"\xff\xd8\xff\xe0" + b"0" * 200
    for kind in ("webcam", "screen"):
        r = cand.post("/exam/api/snapshot", data={"kind": kind, "reason": "periodic", "image": (io.BytesIO(jpeg), "a.jpg")},
                      headers={"X-CSRF-Token": __import__("tests.conftest", fromlist=["x"]).csrf_of(cand)})
        assert r.status_code == 200, r.data
    h.api(cand, "heartbeat", {"instance": "tab-1", "client_time": time.time() * 1000,
                              "status": {"visible": False, "focused": False, "fullscreen": False, "camera": True,
                                         "screen": True, "question": 3, "evil": "<script>"}})
    h.api(cand, "events", {"events": [{"kind": "tab_hidden"}]})
    page = admin.get(f"/admin/exams/{eid}/live").data.decode()
    assert "Live monitor" in page and 'id="live"' in page
    rows = admin.get(f"/admin/exams/{eid}/live.json").get_json()
    r = rows[0]
    assert r["name"] == "Asha Verma" and r["question"] == 3 and r["total"] == 4
    assert r["webcam"] and r["screen"] and r["webcam_ago"] is not None
    assert r["status"]["visible"] is False and "evil" not in r["status"]
    assert any(n["label"].startswith("Switched tab") for n in r["now"])
    assert r["recent"] and r["recent"][0]["label"].startswith("Switched tab")
    assert admin.get(r["webcam"]).status_code == 200


def test_ongoing_problems_count_only_after_three_seconds(h):
    """The heartbeat counts 'not fullscreen' / 'camera off' only when two heartbeats in a row
    (15 s apart) see it; the page itself waits more than 5 s before reporting."""
    admin, eid, codes = setup_exam(h, require_fullscreen="1")
    cand = h.candidate(codes["asha@example.com"])
    h.start(cand)
    db = h.db()
    beat = lambda fs: h.api(cand, "heartbeat", {"instance": "tab-1", "client_time": time.time() * 1000,
                                                "status": {"fullscreen": fs, "camera": True}})
    beat(False)
    assert db.execute("SELECT COUNT(*) FROM events WHERE kind='fullscreen_exit'").fetchone()[0] == 0
    beat(True); beat(False)
    assert db.execute("SELECT COUNT(*) FROM events WHERE kind='fullscreen_exit'").fetchone()[0] == 0
    beat(False)
    assert db.execute("SELECT COUNT(*) FROM events WHERE kind='fullscreen_exit'").fetchone()[0] == 1
    import os
    root = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "examapp", "static")
    js = open(os.path.join(root, "exam.js"), encoding="utf-8").read()
    pj = open(os.path.join(root, "proctor.js"), encoding="utf-8").read()
    assert "const SUSTAIN_MS = 3000" in js and js.count("SUSTAIN_MS + 100") == 2
    assert 'leave("tab_hidden"' in js and "always: true" in js          # tab switch: immediate, no cooldown
    assert "const SUSTAIN = 4" in pj and pj.count("=== SUSTAIN)") == 4 and "more than 3 s" in pj and "more than 5" not in pj + js


def test_hr_stays_signed_in_when_trying_a_candidate_code_in_the_same_browser(h):
    admin, eid, codes = setup_exam(h)
    r = h.post(admin, "/", {"code": codes["asha@example.com"]}, environ_base={"HTTP_USER_AGENT": __import__("conftest").CHROME_UA})
    assert r.status_code == 302
    assert admin.get("/admin/").status_code == 200        # still signed in as HR
    for _ in range(3):                                      # refreshing never asks to sign in again
        assert admin.get(f"/admin/exams/{eid}/candidates").status_code == 200


def test_sign_in_cookie_survives_opening_the_site_from_a_link(app):
    # SameSite=Strict dropped the cookie on links from email/chat and signed HR out on refresh
    assert app.config["SESSION_COOKIE_SAMESITE"] == "Lax"

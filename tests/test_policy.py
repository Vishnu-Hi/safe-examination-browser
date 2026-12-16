"""The company rules: 24 random questions, 35 minutes, auto-submit on the 3rd strike,
all anti-cheating features forced on, and one act counted as one strike."""
import time

import pytest
from conftest import ALL_CHECKS


@pytest.fixture()
def real_policy(app):
    app.config.pop("EXAM_POLICY", None)
    app.config.pop("STRIKE_WINDOW_SECONDS", None)
    return app


def test_policy_is_forced_on_every_exam(h, real_policy):
    admin = h.admin_client()
    eid = h.make_exam(admin, duration_minutes="90", max_violations="0", questions_per_candidate="2",
                      require_webcam="")          # HR tries to weaken the rules
    e = h.db().execute("SELECT * FROM exams WHERE id=?", (eid,)).fetchone()
    assert (e["duration_minutes"], e["questions_per_candidate"], e["max_violations"]) == (35, 24, 3)
    for f in ("require_fullscreen", "require_webcam", "require_microphone", "require_screen_share",
              "block_multi_monitor", "shuffle_questions", "shuffle_options"):
        assert e[f] == 1, f
    # exams changed directly in the database are corrected at start-up
    h.db().execute("UPDATE exams SET require_webcam=0, duration_minutes=5")
    from examapp import create_app
    create_app({**real_policy.config, "TESTING": True})
    e = h.db().execute("SELECT * FROM exams WHERE id=?", (eid,)).fetchone()
    assert e["require_webcam"] == 1 and e["duration_minutes"] == 35


def test_needs_24_questions_and_draws_24_at_random(h, real_policy):
    admin = h.admin_client()
    eid = h.make_exam(admin)
    for i in range(20):
        h.add_q(admin, eid, "single", f"Q{i}", "*a\nb\nc")
    for i in range(20, 40):
        h.add_q(admin, eid, "single", f"Q{i}", "*a\nb\nc")
    h.open_exam(admin, eid)
    codes = h.add_candidates(admin, eid, "\n".join(f"P{i}, p{i}@example.com" for i in range(5)))
    assert len(codes) == 5                                      # several candidates added at once
    sets = set()
    for code in codes.values():
        c = h.candidate(code)
        r = h.api(c, "start", {"consent": True, "instance": "t",
                               "checks": {"passed": dict.fromkeys(ALL_CHECKS, True), "id_document": "pan", "id_number": "ABCPE1234F", "id_verified": True}})
        st = r.get_json()
        assert r.status_code == 200 and len(st["questions"]) == 24
        assert 35 * 60 - 5 < st["remaining"] <= 35 * 60
        sets.add(frozenset(q["prompt"] for q in st["questions"]))
    assert len(sets) > 1                                        # different random papers


def test_third_strike_auto_submits_and_one_act_counts_once(h, real_policy):
    real_policy.config["EXAM_POLICY"] = {"questions_per_candidate": 0}
    admin = h.admin_client()
    eid = h.make_exam(admin)
    h.add_q(admin, eid, "single", "Q", "*a\nb")
    codes = h.add_candidates(admin, eid, "A, a@example.com")
    h.open_exam(admin, eid)
    c = h.candidate(list(codes.values())[0])
    h.start(c)
    db = h.db()
    # One Alt+Tab: three events at once -> one strike
    r = h.api(c, "events", {"events": [{"kind": "window_blur"}, {"kind": "tab_hidden"}, {"kind": "fullscreen_exit"}]})
    assert r.get_json()["violations"] == 1
    assert db.execute("SELECT COUNT(*) FROM events WHERE severity>=2").fetchone()[0] == 3     # all still logged
    db.execute("UPDATE attempts SET last_violation_at = last_violation_at - 10")
    assert h.api(c, "events", {"events": [{"kind": "copy_attempt"}]}).get_json()["violations"] == 2
    # network blips never count
    db.execute("UPDATE attempts SET last_violation_at = last_violation_at - 10")
    h.api(c, "events", {"events": [{"kind": "offline"}, {"kind": "heartbeat_gap"}]})
    assert db.execute("SELECT violations FROM attempts").fetchone()[0] == 2
    # every cheating attempt counts, e.g. a second face in the camera -> 3rd strike submits
    r = h.api(c, "events", {"events": [{"kind": "multiple_faces"}]})
    assert r.get_json()["submitted"]
    a = db.execute("SELECT * FROM attempts").fetchone()
    assert a["review_status"] == "flagged"                       # sent to HR's review queue
    assert a["submit_reason"] == "violations" and a["violations"] == 3


def test_every_kind_of_cheating_gets_three_warnings_then_auto_submit(h, real_policy):
    """No free passes: face not visible counts from the first time, like everything else.
    Each counted incident records its warning number, the 3rd submits the paper to HR."""
    real_policy.config["EXAM_POLICY"] = {"questions_per_candidate": 0}
    admin = h.admin_client()
    eid = h.make_exam(admin)
    h.add_q(admin, eid, "single", "Q", "*a\nb")
    codes = h.add_candidates(admin, eid, "A, a@example.com")
    h.open_exam(admin, eid)
    c = h.candidate(list(codes.values())[0])
    h.start(c)
    db = h.db()

    def cheat(kind):
        db.execute("UPDATE events SET created_at = created_at - 10")          # a separate occurrence
        db.execute("UPDATE attempts SET last_violation_at = last_violation_at - 10")
        return h.api(c, "events", {"events": [{"kind": kind}]}).get_json()

    r = cheat("face_absent")
    assert r["violations"] == 1 and r["notice"] is None                     # 1st warning straight away
    assert cheat("copy_attempt")["violations"] == 2
    assert cheat("face_absent")["submitted"]                                # 3rd warning submits
    strikes = [r["strike"] for r in db.execute("SELECT strike FROM events WHERE strike IS NOT NULL ORDER BY id")]
    assert strikes == [1, 2, 3]
    a = db.execute("SELECT * FROM attempts").fetchone()
    assert a["submit_reason"] == "violations" and a["review_status"] == "flagged"


def test_excel_upload_for_question_bank_and_candidates(h):
    import io
    from openpyxl import Workbook
    admin = h.admin_client()
    eid = h.make_exam(admin)
    wb = Workbook(); ws = wb.active
    ws.append(["type", "question", "marks", "options", "answer"])
    for i in range(30):
        ws.append(["single", f"What is {i} + 1?", 1, f"{i+1}|{i+2}|{i+3}", f"{i+1}"])
    ws.append(["multiple", "Pick primes", 2, "2|3|4", "2|3"])
    buf = io.BytesIO(); wb.save(buf); buf.seek(0)
    r = h.post(admin, f"/admin/exams/{eid}/questions/import", {"file": (buf, "bank.xlsx")}, content_type="multipart/form-data")
    assert r.status_code == 302
    assert h.db().execute("SELECT COUNT(*) FROM questions").fetchone()[0] == 31
    # numeric answers in Excel are matched to option text, not treated as positions
    q = h.db().execute("SELECT id FROM questions WHERE prompt='What is 2 + 1?'").fetchone()[0]
    assert [r[0] for r in h.db().execute("SELECT body FROM options WHERE question_id=? AND is_correct=1", (q,))] == ["3"]
    wb = Workbook(); ws = wb.active
    ws.append(["name", "email"])
    for i in range(10):
        ws.append([f"Person {i}", f"person{i}@example.com"])
    buf = io.BytesIO(); wb.save(buf); buf.seek(0)
    r = h.post(admin, f"/admin/exams/{eid}/candidates", {"file": (buf, "people.xlsx")}, content_type="multipart/form-data")
    assert r.status_code == 200
    assert h.db().execute("SELECT COUNT(*) FROM candidates").fetchone()[0] == 10


def test_company_question_bank_imports_completely(h):
    """The real 'Aptitude Test - upload format' sheet: 76 questions, letter answers, one with 5 options."""
    import os
    admin = h.admin_client()
    eid = h.make_exam(admin)
    path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "question_bank", "Aptitude-Test.xlsx")
    with open(path, "rb") as fh:
        r = h.post(admin, f"/admin/exams/{eid}/questions/import", {"file": (fh, "Aptitude-Test.xlsx")},
                   content_type="multipart/form-data")
    assert r.status_code == 302
    db = h.db()
    assert db.execute("SELECT COUNT(*) FROM questions").fetchone()[0] == 76
    assert db.execute("""SELECT COUNT(*) FROM questions q WHERE
        (SELECT COUNT(*) FROM options o WHERE o.question_id=q.id AND o.is_correct=1) != 1""").fetchone()[0] == 0
    q = db.execute("SELECT id FROM questions WHERE prompt LIKE 'A:B = 7:5%'").fetchone()[0]
    assert db.execute("SELECT body FROM options WHERE question_id=? AND is_correct=1", (q,)).fetchone()[0] == "31.5"


def test_letter_layout_errors_are_reported(h):
    import io
    admin = h.admin_client()
    eid = h.make_exam(admin)
    bad = "Question,Option A,Option B,Correct\nQ1,x,y,C\nQ2,x,y,\n"
    r = h.post(admin, f"/admin/exams/{eid}/questions/import", {"file": (io.BytesIO(bad.encode()), "b.csv")},
               content_type="multipart/form-data", follow_redirects=True)
    assert b"Row 2" in r.data and b"Row 3" in r.data
    assert h.db().execute("SELECT COUNT(*) FROM questions").fetchone()[0] == 0


def test_start_refused_until_every_check_passed(real_policy):
    from conftest import ALL_CHECKS, CHROME_UA, Helper
    h = Helper(real_policy)
    real_policy.config["EXAM_POLICY"] = {"questions_per_candidate": 0}
    admin = h.admin_client()
    eid = h.make_exam(admin)
    h.add_q(admin, eid, "single", "2+2?", "*4\n3")
    codes = h.add_candidates(admin, eid, "Asha Verma, asha@example.com")
    h.open_exam(admin, eid)
    cand = h.candidate(codes["asha@example.com"])
    assert cand.get("/exam").status_code == 200 and b"Safe Exam Browser" not in cand.get("/exam").data
    base = {"consent": True, "instance": "tab-1"}
    for missing in ALL_CHECKS:
        passed = {k: k != missing for k in ALL_CHECKS}
        r = h.api(cand, "start", {**base, "checks": {"passed": passed}})
        assert r.status_code == 400 and "Missing" in r.get_json()["error"], missing
    firefox = "Mozilla/5.0 (Windows NT 10.0; rv:133.0) Gecko/20100101 Firefox/133.0"
    r = h.api(cand, "start", {**base, "checks": {"passed": dict.fromkeys(ALL_CHECKS, True)}})
    assert r.status_code == 400 and "Aadhaar" in r.get_json()["error"]       # ID document type not chosen
    r = h.api(cand, "start", {**base, "checks": {"passed": dict.fromkeys(ALL_CHECKS, True), "id_document": "passport"}})
    assert r.status_code == 400
    r = h.api(cand, "start", {**base, "checks": {"passed": dict.fromkeys(ALL_CHECKS, True), "id_document": "voter", "id_number": "ABC1234567", "id_verified": True}},
              environ={"HTTP_USER_AGENT": firefox})
    assert r.status_code == 400 and "Chrome" in r.get_json()["error"]
    assert h.start(cand)["questions"]


def test_every_cheating_signal_is_one_strike(h):
    from examapp.proctoring import EVENTS, NOT_STRIKES, STRIKES
    for kind in ("multiple_faces", "face_absent", "looking_away", "sustained_speech", "camera_dark",
                 "inactivity", "device_changed", "copy_attempt", "context_menu", "tab_hidden"):
        assert kind in STRIKES, kind
    assert all(EVENTS[k][0] >= 1 for k in STRIKES) and not STRIKES & NOT_STRIKES
    from conftest import ALL_CHECKS  # noqa: F401  (same helpers as the other tests)
    admin = h.admin_client()
    h.app.config["EXAM_POLICY"]["max_violations"] = 3
    h.app.config["GRACE_WARNINGS"] = {}
    eid = h.make_exam(admin)
    h.add_q(admin, eid, "single", "Q", "*a\nb")
    codes = h.add_candidates(admin, eid, "A, a@example.com")
    h.open_exam(admin, eid)
    c = h.candidate(list(codes.values())[0])
    h.start(c)
    assert h.api(c, "events", {"events": [{"kind": "looking_away"}]}).get_json()["violations"] == 1
    assert h.api(c, "events", {"events": [{"kind": "sustained_speech"}]}).get_json()["violations"] == 2
    assert h.api(c, "events", {"events": [{"kind": "face_absent"}]}).get_json()["submitted"]


def test_each_exam_has_its_own_question_bank(h, real_policy):
    import io
    from collections import Counter
    from openpyxl import Workbook
    real_policy.config["EXAM_POLICY"] = {}
    admin = h.admin_client()

    def xlsx(prefix, n):
        wb = Workbook(); ws = wb.active
        ws.append(["Question", "Option A", "Option B", "Option C", "Option D", "Correct", "Marks"])
        for i in range(n):
            ws.append([f"{prefix} question {i}?", "a", "b", "c", "d", "A", 1])
        buf = io.BytesIO(); wb.save(buf); buf.seek(0)
        return buf

    # the new-exam form asks for the exam's question file and imports it straight away
    r = h.post(admin, "/admin/exams/new", {"title": "Batch 1", "file": (xlsx("Sales", 30), "sales.xlsx")},
               content_type="multipart/form-data")
    first = int(r.headers["Location"].split("/exams/")[1].split("/")[0])
    assert b'name="file"' in admin.get("/admin/exams/new").data
    second = h.make_exam(admin, title="Batch 2")                    # created without a file
    page = admin.get(f"/admin/exams/{second}/questions").data.decode()
    assert "(0 questions)" in page
    r = h.post(admin, f"/admin/exams/{second}/questions/import", {"file": (xlsx("Tech", 26), "tech.xlsx")},
               content_type="multipart/form-data", follow_redirects=True)
    assert b"Added 26 new question" in r.data
    db = h.db()
    count = lambda e: db.execute("SELECT COUNT(*) FROM questions WHERE exam_id=?", (e,)).fetchone()[0]
    assert count(first) == 30 and count(second) == 26
    for eid, prefix in ((first, "Sales"), (second, "Tech")):
        codes = h.add_candidates(admin, eid, "\n".join(f"P{i}, p{i}.{eid}@example.com" for i in range(8)))
        seen = Counter()
        from examapp.security import limiter
        for code in codes.values():
            limiter.reset()
            st = h.start(h.candidate(code))
            assert len(st["questions"]) == 24 and len({q["prompt"] for q in st["questions"]}) == 24
            assert all(q["prompt"].startswith(prefix) for q in st["questions"])   # only this exam's bank
            seen.update(q["prompt"] for q in st["questions"])
        assert len(seen) > 24                                    # different random sets
    # an exam whose bank is too small cannot be started
    third = h.make_exam(admin, title="Batch 3")
    h.add_q(admin, third, "single", "Only one?", "*a\nb")
    code = list(h.add_candidates(admin, third, "Z, z@example.com").values())[0]
    r = h.api(h.candidate(code), "start", {"consent": True, "instance": "t",
                                           "checks": {"passed": dict.fromkeys(ALL_CHECKS, True), "id_document": "pan", "id_number": "ABCPE1234F", "id_verified": True}})
    assert r.status_code == 409 and "not ready" in r.get_json()["error"]


def test_one_talking_episode_counts_once(h, real_policy):
    real_policy.config["EXAM_POLICY"] = {"questions_per_candidate": 0}
    admin = h.admin_client()
    eid = h.make_exam(admin)
    h.add_q(admin, eid, "single", "Q", "*a\nb")
    codes = h.add_candidates(admin, eid, "A, a@example.com")
    h.open_exam(admin, eid)
    c = h.candidate(list(codes.values())[0])
    h.start(c)
    db = h.db()

    def talk():
        db.execute("UPDATE attempts SET last_violation_at = last_violation_at - 10")
        db.execute("UPDATE events SET created_at = created_at - 10")      # next report 10 s later
        return h.api(c, "events", {"events": [{"kind": "sustained_speech"}]}).get_json()

    # talking reported every 10 s for 30 s: one episode, one violation, never auto-submitted
    for _ in range(4):
        r = talk()
        assert r["violations"] == 1 and not r.get("submitted")
    assert db.execute("SELECT COUNT(*) FROM events WHERE kind='sustained_speech'").fetchone()[0] == 4   # evidence kept
    # quiet for over 30 s, then talking again -> a new episode counts
    db.execute("UPDATE events SET created_at = created_at - 40")
    assert talk()["violations"] == 2


def test_question_banks_page_lists_every_exam(h, real_policy):
    admin = h.admin_client()
    eid = h.make_exam(admin, title="Batch A")
    h.add_q(admin, eid, "single", "Bank Q0", "*a\nb")
    r = admin.get("/admin/bank")
    page = r.data.decode()
    assert r.status_code == 200 and "Question banks" in page and "Batch A" in page and "needs 24" in page
    assert 'href="/admin/bank"' not in admin.get("/admin/").data.decode()      # not in the top menu
    qid = h.db().execute("SELECT id FROM questions WHERE prompt='Bank Q0'").fetchone()[0]
    assert admin.get(f"/admin/questions/{qid}/edit").status_code == 200
    r = h.post(admin, f"/admin/questions/{qid}/delete")
    assert r.headers["Location"].endswith(f"/admin/exams/{eid}/questions")


def test_old_shared_bank_is_copied_into_existing_exams_once(app):
    import time
    from examapp import bank
    from examapp.db import get_db
    with app.app_context():
        db = get_db()
        db.execute("DELETE FROM settings WHERE key='bank.per_exam'")
        bid = db.execute("INSERT INTO exams (title, duration_minutes, is_bank, created_at) VALUES ('Shared question bank', 35, 1, ?)",
                         (time.time(),)).lastrowid
        old = db.execute("INSERT INTO exams (title, duration_minutes, created_at) VALUES ('Old exam', 35, ?)", (time.time(),)).lastrowid
        for i in range(3):
            q = db.execute("INSERT INTO questions (exam_id, qtype, prompt, marks, position, section) VALUES (?,?,?,?,?,?)",
                           (bid, "single", f"Old Q{i}", 1, i, "Verbal")).lastrowid
            db.execute("INSERT INTO options (question_id, body, is_correct) VALUES (?,?,1),(?,?,0)", (q, "a", q, "b"))
        db.commit()
        bank.migrate(db)
        bank.migrate(db)                                           # runs once only
        assert len(bank.pool(db, old)) == 3 and len(bank.pool(db, bid)) == 3
        assert db.execute("SELECT COUNT(*) FROM options o JOIN questions q ON q.id=o.question_id "
                          "WHERE q.exam_id=?", (old,)).fetchone()[0] == 6

def test_every_tab_switch_is_one_more_warning_immediately(h, real_policy):
    """No cooldown for leaving the page: three quick tab switches are warnings 1, 2 and 3 (auto-submit)."""
    real_policy.config["EXAM_POLICY"] = {"questions_per_candidate": 0}
    admin = h.admin_client()
    eid = h.make_exam(admin)
    h.add_q(admin, eid, "single", "Q", "*a\nb")
    codes = h.add_candidates(admin, eid, "A, a@example.com")
    c = h.candidate(list(codes.values())[0])
    h.start(c)
    ev = lambda kind, **kw: h.api(c, "events", {"events": [{"kind": kind, **kw}]}).get_json()
    assert ev("tab_hidden")["violations"] == 1
    assert ev("fullscreen_exit")["violations"] == 1          # the same Alt+Tab: not counted again
    ev("incident_ended", detail="tab_hidden 1.0")
    assert ev("window_blur")["violations"] == 2              # switched again within a second: +1
    assert ev("tab_hidden")["violations"] == 2               # same switch, no return in between: once
    ev("incident_ended", detail="window_blur 0.5")
    assert ev("tab_hidden")["submitted"]                     # 3rd switch submits the paper
    db = h.db()
    a = db.execute("SELECT * FROM attempts").fetchone()
    assert a["violations"] == 3 and a["submit_reason"] == "violations"
    from examapp.proctoring import incidents
    evs = db.execute("SELECT * FROM events ORDER BY id").fetchall()
    rows = [i for i in incidents(evs, a["submitted_at"]) if i["kind"] in ("tab_hidden", "window_blur")]
    assert [i["strike"] for i in rows if i["strike"]] == [1, 2, 3]

"""Incident engine: event catalogue, severity classification, tamper-evident
event chain, attempt finalisation, scoring and behavioural analytics."""
import json
from collections import defaultdict
from itertools import combinations

from .db import get_db, transaction
from flask import g

from .policy import episode_kinds, grace_warnings, strike_window
from .security import GENESIS, chain_hash, now

# kind -> (severity, may the browser report it?, label shown to HR)
# Severity: 0 info, 1 low (indicator), 2 medium (counts as violation), 3 high (counts as violation)
EVENTS = {
    # lifecycle (server)
    "started":              (0, False, "Exam started"),
    "page_loaded":          (0, True,  "Exam page loaded"),
    "resumed":              (1, False, "Exam page reloaded / resumed"),
    "submitted":            (0, False, "Submitted by candidate"),
    "auto_submitted":       (0, False, "Auto-submitted"),
    "terminated":           (3, False, "Terminated by HR"),
    "reset_by_hr":          (0, False, "Attempt reset by HR"),
    # browser lockdown (client)
    "tab_hidden":           (3, True,  "Switched tab / minimised window"),
    "window_blur":          (2, True,  "Exam window lost focus"),
    "fullscreen_exit":      (3, True,  "Left fullscreen"),
    "copy_attempt":         (2, True,  "Tried to copy"),
    "cut_attempt":          (2, True,  "Tried to cut"),
    "paste_attempt":        (2, True,  "Tried to paste"),
    "context_menu":         (2, True,  "Right-click blocked"),
    "print_attempt":        (2, True,  "Tried to print"),
    "save_attempt":         (2, True,  "Tried to save the page"),
    "select_all":           (2, True,  "Tried select-all"),
    "devtools_shortcut":    (2, True,  "Tried to open developer tools / source"),
    "blocked_shortcut":     (2, True,  "Blocked keyboard shortcut"),
    "printscreen":          (3, True,  "Pressed Print Screen"),
    "os_key":               (2, True,  "Pressed Windows / OS key"),
    "navigation_attempt":   (2, True,  "Tried to navigate away / go back"),
    "new_window_attempt":   (2, True,  "Tried to open a new window or tab"),
    "drag_drop":            (2, True,  "Drag-and-drop blocked"),
    "second_tab":           (3, True,  "Exam opened in a second tab"),
    "page_closing":         (2, True,  "Closed or reloaded the exam page"),
    "text_injection":       (2, True,  "Large block of text inserted at once"),
    "inactivity":           (1, True,  "Long inactivity"),
    # displays / devices
    "multi_monitor":        (3, True,  "Extended / multiple display detected"),
    "screen_changed":       (2, True,  "Display configuration changed"),
    "device_changed":       (1, True,  "Camera / microphone device list changed"),
    "virtual_camera":       (3, True,  "Virtual camera software detected"),
    # webcam AI
    "camera_denied":        (3, True,  "Webcam permission denied"),
    "camera_ended":         (3, True,  "Webcam disconnected / stopped"),
    "face_absent":          (2, True,  "No face in camera"),
    "multiple_faces":       (3, True,  "More than one face in camera"),
    "looking_away":         (1, True,  "Head turned away from screen"),
    "camera_dark":          (2, True,  "Camera covered or too dark"),
    "proctor_unavailable":  (1, True,  "AI face monitor failed to load"),
    # audio
    "mic_denied":           (3, True,  "Microphone permission denied"),
    "mic_ended":            (3, True,  "Microphone disconnected"),
    "sustained_speech":     (1, True,  "Sustained talking / voices detected"),
    # screen share
    "screen_share_denied":  (3, True,  "Screen sharing refused"),
    "screen_share_ended":   (3, True,  "Screen sharing stopped"),
    "screen_not_entire":    (3, True,  "Shared a window instead of the entire screen"),
    # network / platform (server)
    "incident_ended":       (0, True,  "Incident ended"),
    "offline":              (1, True,  "Internet connection lost"),
    "online":               (0, True,  "Internet connection restored"),
    "heartbeat_gap":        (1, False, "Lost contact with exam page (sleep, lock, crash or network)"),
    "ip_changed":           (1, False, "Network / IP address changed"),
    "ua_changed":           (3, False, "Browser changed mid-exam"),
    "other_device_blocked": (3, False, "Login attempted from another device / browser"),
    "clock_changed":        (2, False, "Computer clock changed"),
    "late_submission":      (2, False, "Answer sent after the deadline (rejected)"),
    "rate_limited":         (2, False, "Abnormal request rate (possible automation)"),
    "invalid_answer":       (2, False, "Tampered answer rejected"),
    # analytics (server, at grading time)
    "fast_completion":      (1, False, "Unusually fast completion"),
    "many_answer_changes":  (1, False, "Unusually many answer changes"),
}
# What candidates are told counts as cheating (invite email, exam rules, start-up pop-up).
CHEATING_RULES = (
    ("Switching to another tab, window or program, or minimising the exam (counts immediately)", "tab_hidden window_blur"),
    ("Leaving fullscreen", "fullscreen_exit"),
    ("Your face not visible in the camera, or leaving your seat", "face_absent"),
    ("Two or more faces in the camera (anyone else with you)", "multiple_faces"),
    ("Turning your head away from the screen (looking left, right, up or down)", "looking_away"),
    ("Covering the camera or sitting in the dark", "camera_dark"),
    ("Talking, or another person's voice in the room", "sustained_speech"),
    ("Turning off or unplugging the camera or microphone, blocking their permission, or using virtual camera software",
     "camera_denied camera_ended mic_denied mic_ended virtual_camera device_changed"),
    ("Stopping screen sharing, or sharing a window instead of your entire screen",
     "screen_share_denied screen_share_ended screen_not_entire"),
    ("Using a second monitor or an extended display, or changing the display setup", "multi_monitor screen_changed"),
    ("Copying, cutting, pasting, selecting all, right-clicking or dragging",
     "copy_attempt cut_attempt paste_attempt select_all context_menu drag_drop"),
    ("Pasting or inserting a large block of text into an answer", "text_injection"),
    ("Printing, saving the page or taking screenshots (Print Screen)", "print_attempt save_attempt printscreen"),
    ("Keyboard shortcuts, the Windows key, or opening developer tools", "blocked_shortcut os_key devtools_shortcut"),
    ("Going back, reloading or closing the exam page, or opening a new tab or window",
     "navigation_attempt page_closing new_window_attempt"),
    ("Opening the exam in a second tab, another browser or another computer", "second_tab other_device_blocked ua_changed"),
    ("Leaving the computer with no mouse or keyboard activity for 5 minutes", "inactivity"),
    ("Changing the computer's clock, tampering with the exam page or using automation tools",
     "clock_changed late_submission rate_limited invalid_answer"),
)
SUSTAIN_NOTE = ("Switching tabs or windows counts immediately. Looking away, talking, another face or voice, no face, "
                "and being out of fullscreen count once they last more than 3 seconds.")
CLIENT_EVENTS = frozenset(k for k, v in EVENTS.items() if v[1])
# Events that never count as a strike: lifecycle, HR actions, network trouble, analytics.
NOT_STRIKES = frozenset({
    "started", "page_loaded", "resumed", "submitted", "auto_submitted", "terminated", "reset_by_hr",
    "online", "offline", "incident_ended", "heartbeat_gap", "ip_changed", "proctor_unavailable",
    "fast_completion", "many_answer_changes",
})
STRIKES = frozenset(k for k, v in EVENTS.items() if v[0] >= 1 and k not in NOT_STRIKES)
SEVERITY_WEIGHT = {0: 0, 1: 2, 2: 6, 3: 15}
SEVERITY_LABEL = {0: "info", 1: "low", 2: "medium", 3: "high"}
DEDUP_SECONDS = 3.0
# Leaving the page always counts, with no cooldown. The page sends one event per switch.
ALWAYS_COUNT = frozenset({"tab_hidden", "window_blur"})
# Incidents with a duration; the page sends "incident_ended" when they stop.
DURATION_KINDS = frozenset({
    "tab_hidden", "window_blur", "fullscreen_exit", "face_absent", "multiple_faces", "looking_away",
    "camera_dark", "sustained_speech", "screen_share_ended", "multi_monitor", "camera_ended", "mic_ended",
})


def label(kind):
    return EVENTS.get(kind, (0, False, kind))[2]


def risk_band(score):
    return "high" if score >= 50 else "medium" if score >= 20 else "low"


# events
def record_event(attempt, kind, detail="", client_time=None, enforce=True, dedup=DEDUP_SECONDS):
    """Insert an event into the attempt's hash chain. Returns True when the
    attempt has just crossed the auto-submit violation threshold.

    Every cheating attempt counts as one violation ("strike"), see STRIKES.
    Several incidents caused by one act within the strike window (e.g. Alt+Tab
    = focus lost + tab hidden + left fullscreen) count as one strike."""
    if kind not in EVENTS:
        return False
    severity = EVENTS[kind][0]
    db = get_db()
    t = now()
    with transaction(db):
        last_same = db.execute(
            "SELECT created_at FROM events WHERE attempt_id=? AND kind=? ORDER BY id DESC LIMIT 1",
            (attempt["id"], kind)).fetchone()
        always = kind in ALWAYS_COUNT and dedup == DEDUP_SECONDS
        if last_same and t - last_same["created_at"] < dedup and severity > 0 and not always:
            return False                                        # burst of the same incident
        gap = episode_kinds().get(kind)
        same_episode = bool(gap and last_same and t - last_same["created_at"] < gap)
        last = db.execute("SELECT hash FROM events WHERE attempt_id=? ORDER BY id DESC LIMIT 1",
                          (attempt["id"],)).fetchone()
        prev = last["hash"] if last else GENESIS
        detail = str(detail)[:500]
        ct = float(client_time) if isinstance(client_time, (int, float)) else None
        h = chain_hash(prev, attempt["id"], kind, detail, severity, ct, t)
        event_id = db.execute(
            "INSERT INTO events (attempt_id, kind, detail, severity, client_time, created_at, prev_hash, hash)"
            " VALUES (?,?,?,?,?,?,?,?)", (attempt["id"], kind, detail, severity, ct, t, prev, h)).lastrowid
        is_violation = kind in STRIKES and attempt["submitted_at"] is None and not same_episode
        grace = grace_warnings().get(kind, 0)
        if is_violation and grace:
            seen = db.execute("SELECT COUNT(*) FROM events WHERE attempt_id=? AND kind=?",
                              (attempt["id"], kind)).fetchone()[0]          # includes this one
            if seen <= grace:                       # warning pop-up only, not a strike
                is_violation = False
                g.grace_notice = {"kind": kind, "label": label(kind), "n": seen, "of": grace}
        if is_violation and always:
            # hidden + blur for the same switch, with no return in between
            prev_sw = db.execute(
                "SELECT kind, created_at FROM events WHERE attempt_id=? AND id<? AND kind IN"
                " ('tab_hidden','window_blur','incident_ended') ORDER BY id DESC LIMIT 1",
                (attempt["id"], event_id)).fetchone()
            if prev_sw and prev_sw["kind"] != "incident_ended" and t - prev_sw["created_at"] < strike_window():
                is_violation = False
        if is_violation and not always:
            last_v = db.execute("SELECT last_violation_at FROM attempts WHERE id=?", (attempt["id"],)).fetchone()[0]
            is_violation = t - last_v >= strike_window()
        db.execute("UPDATE attempts SET violations = violations + ?, risk_score = MIN(100, risk_score + ?),"
                   " last_violation_at = CASE WHEN ? THEN ? ELSE last_violation_at END WHERE id=?",
                   (1 if is_violation else 0, SEVERITY_WEIGHT[severity], 1 if is_violation else 0, t, attempt["id"]))
        if is_violation:                    # strike number, outside the hash chain
            db.execute("UPDATE events SET strike=(SELECT violations FROM attempts WHERE id=?) WHERE id=?",
                       (attempt["id"], event_id))
        if not (enforce and is_violation):
            return False
        row = db.execute("SELECT a.violations, e.max_violations FROM attempts a JOIN candidates c ON c.id=a.candidate_id"
                         " JOIN exams e ON e.id=c.exam_id WHERE a.id=?", (attempt["id"],)).fetchone()
        return bool(row["max_violations"]) and row["violations"] >= row["max_violations"]


def _ended_seconds(detail):
    """'tab_hidden 12.5' -> ('tab_hidden', 12.5)."""
    parts = str(detail).split()
    try:
        return parts[0], max(0.0, float(parts[1]))
    except (IndexError, ValueError):
        return "", None


def incidents(events, end_time):
    """Group an attempt's events into cheating incidents, each with how long it lasted.

    events: the attempt's events in order. end_time: when the attempt ended (or now if it is
    still running). Repeated reports of an incident that is still going on (for example the
    heartbeat seeing "not fullscreen" again) belong to the same incident."""
    out, open_ = [], {}
    for e in events:
        kind = e["kind"]
        if kind == "incident_ended":
            k, secs = _ended_seconds(e["detail"])
            inc = open_.pop(k, None)
            if inc is not None:
                inc["seconds"] = secs if secs is not None else max(0.0, e["created_at"] - inc["at"])
                inc["status"] = "ended"
            continue
        if kind not in STRIKES:
            continue
        if kind in open_ and kind in ALWAYS_COUNT:      # new switch: close the previous one
            prev = open_.pop(kind)
            prev["seconds"], prev["status"] = max(0.0, e["created_at"] - prev["at"]), "ended"
        if kind in open_:                               # same incident reported again
            inc = open_[kind]
            inc["repeats"] += 1
            inc["strike"] = inc["strike"] or e["strike"]
            continue
        inc = {"id": e["id"], "kind": kind, "label": label(kind), "at": e["created_at"], "detail": e["detail"],
               "severity": e["severity"], "strike": e["strike"], "repeats": 0, "seconds": None,
               "status": "instant"}
        if kind in DURATION_KINDS:
            inc["status"] = "ongoing"
            open_[kind] = inc
        out.append(inc)
    for inc in open_.values():                          # never reported as ended
        inc["seconds"] = max(0.0, end_time - inc["at"])
    return out


def incident_summary(incs):
    """Per kind: how many times, total and longest duration, warnings given."""
    by = {}
    for i in incs:
        s = by.setdefault(i["kind"], {"kind": i["kind"], "label": i["label"], "n": 0, "total": 0.0, "longest": 0.0,
                                      "timed": i["kind"] in DURATION_KINDS, "strikes": 0, "severity": i["severity"]})
        s["n"] += 1
        s["strikes"] += 1 if i["strike"] else 0
        if i["seconds"] is not None:
            s["total"] += i["seconds"]
            s["longest"] = max(s["longest"], i["seconds"])
    return sorted(by.values(), key=lambda s: (-s["severity"], -s["n"]))


def verify_event_chain(attempt_id):
    prev = GENESIS
    for r in get_db().execute("SELECT * FROM events WHERE attempt_id=? ORDER BY id", (attempt_id,)):
        expected = chain_hash(prev, r["attempt_id"], r["kind"], r["detail"], r["severity"], r["client_time"], r["created_at"])
        if r["prev_hash"] != prev or r["hash"] != expected:
            return False
        prev = r["hash"]
    return True


# scoring
def _norm_text(s):
    return " ".join(str(s).lower().split())


def grade_answer(question, correct_ids, accepted_texts, response, negative):
    """Return marks awarded, or None if a human must mark it."""
    marks = question["marks"]
    if question["qtype"] == "text":
        text = response if isinstance(response, str) else ""
        if not text.strip():
            return 0.0
        if accepted_texts:
            return marks if _norm_text(text) in accepted_texts else 0.0
        return None                              # free text: HR marks it by hand
    chosen = set(response) if isinstance(response, list) else set()
    if not chosen:
        return 0.0
    if chosen == correct_ids:
        return marks
    return -negative * marks


def grade_attempt(attempt_id):
    """Server-side scoring. Keeps manual marks already given to text answers."""
    db = get_db()
    att = db.execute("SELECT a.*, e.negative_marking FROM attempts a JOIN candidates c ON c.id=a.candidate_id"
                     " JOIN exams e ON e.id=c.exam_id WHERE a.id=?", (attempt_id,)).fetchone()
    qids = json.loads(att["question_order"])
    if not qids:
        db.execute("UPDATE attempts SET score=0, max_score=0, needs_review=0 WHERE id=?", (attempt_id,))
        return
    ph = ",".join("?" * len(qids))
    questions = {q["id"]: q for q in db.execute(f"SELECT * FROM questions WHERE id IN ({ph})", qids)}
    correct, accepted = defaultdict(set), defaultdict(set)
    for o in db.execute(f"SELECT question_id, id, body, is_correct FROM options WHERE question_id IN ({ph})", qids):
        if o["is_correct"]:
            correct[o["question_id"]].add(o["id"])
            accepted[o["question_id"]].add(_norm_text(o["body"]))
    answers = {a["question_id"]: a for a in db.execute("SELECT * FROM answers WHERE attempt_id=?", (attempt_id,))}
    total, max_score, pending = 0.0, 0.0, False
    with transaction(db):
        for qid in qids:
            q = questions.get(qid)
            if q is None:                       # question deleted after the attempt started
                continue
            max_score += q["marks"]
            a = answers.get(qid)
            if a is None:
                continue
            if a["manual"]:
                awarded = a["awarded"]          # HR's manual mark always wins
            else:
                awarded = grade_answer(q, correct[qid], accepted[qid], json.loads(a["response"]), att["negative_marking"])
            if awarded is None:
                pending = True
            else:
                total += awarded
            db.execute("UPDATE answers SET awarded=? WHERE attempt_id=? AND question_id=?", (awarded, attempt_id, qid))
        db.execute("UPDATE attempts SET score=?, max_score=?, needs_review=? WHERE id=?",
                   (round(max(total, 0.0), 2), round(max_score, 2), 1 if pending else 0, attempt_id))


def finalize_attempt(attempt, reason):
    """Close an attempt exactly once (idempotent under concurrency) and grade it."""
    db = get_db()
    with transaction(db):
        cur = db.execute("UPDATE attempts SET submitted_at=?, submit_reason=? WHERE id=? AND submitted_at IS NULL",
                         (min(now(), attempt["deadline"]) if reason == "timeout" else now(), reason, attempt["id"]))
        if cur.rowcount == 0:
            return False
    fresh = db.execute("SELECT * FROM attempts WHERE id=?", (attempt["id"],)).fetchone()
    record_event(fresh, "submitted" if reason == "candidate" else "auto_submitted"
                 if reason in ("timeout", "violations") else "terminated", reason, enforce=False)
    grade_attempt(attempt["id"])
    _behaviour_flags(fresh)
    if reason == "violations":       # straight to HR's review queue
        db.execute("UPDATE attempts SET review_status='flagged' WHERE id=? AND review_status='pending'",
                   (attempt["id"],))
    return True


def finalize_expired(exam_id=None, grace=0):
    """Lazy sweep: close attempts whose server deadline passed."""
    db = get_db()
    sql = "SELECT a.* FROM attempts a JOIN candidates c ON c.id=a.candidate_id WHERE a.submitted_at IS NULL AND a.deadline + ? < ?"
    params = [grace, now()]
    if exam_id is not None:
        sql += " AND c.exam_id=?"
        params.append(exam_id)
    for att in db.execute(sql, params).fetchall():
        finalize_attempt(att, "timeout")


def _behaviour_flags(att):
    """Simple behaviour indicators for HR review."""
    db = get_db()
    allotted = att["deadline"] - att["started_at"]
    used = (att["submitted_at"] or now()) - att["started_at"]
    n_q = len(json.loads(att["question_order"])) or 1
    agg = db.execute("SELECT COUNT(*) n, COALESCE(SUM(changes),0) ch FROM answers WHERE attempt_id=?", (att["id"],)).fetchone()
    if agg["n"] >= max(3, n_q // 2) and allotted > 0 and used < 0.2 * allotted:
        record_event(att, "fast_completion", f"used {used/60:.1f} of {allotted/60:.0f} minutes", enforce=False)
    if agg["ch"] > 3 * n_q and agg["ch"] >= 15:
        record_event(att, "many_answer_changes", f"{agg['ch']} changes over {n_q} questions", enforce=False)


# similarity
def similarity_report(exam_id, min_shared=3, ratio=0.6):
    """Pairs of candidates who share many identical WRONG answers.

    Identical correct answers are expected; identical wrong ones are the
    classic collusion signal. Implemented with buckets keyed on
    (question, wrong response) so cost is the number of co-occurring pairs,
    not every pair of candidates.
    """
    db = get_db()
    rows = db.execute(
        "SELECT an.attempt_id, an.question_id, an.response FROM answers an"
        " JOIN attempts a ON a.id=an.attempt_id JOIN candidates c ON c.id=a.candidate_id"
        " JOIN questions q ON q.id=an.question_id"
        " WHERE c.exam_id=? AND a.submitted_at IS NOT NULL AND q.qtype!='text'"
        " AND an.awarded IS NOT NULL AND an.awarded <= 0 AND an.response NOT IN ('[]','\"\"')",
        (exam_id,)).fetchall()
    buckets, wrong_count = defaultdict(list), defaultdict(int)
    for r in rows:
        buckets[(r["question_id"], r["response"])].append(r["attempt_id"])
        wrong_count[r["attempt_id"]] += 1
    shared = defaultdict(int)
    for ids in buckets.values():
        for a, b in combinations(sorted(ids), 2):
            shared[(a, b)] += 1
    out = []
    for (a, b), n in shared.items():
        smaller = min(wrong_count[a], wrong_count[b])
        if n >= min_shared and n >= ratio * smaller:
            out.append({"a": a, "b": b, "shared_wrong": n})
    out.sort(key=lambda x: -x["shared_wrong"])
    return out

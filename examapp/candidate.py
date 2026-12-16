"""Candidate side: access-code login, device binding, exam delivery and the
JSON API used by the locked exam page. Every rule that matters (time, answer
validity, scoring, attempt ownership) is enforced here on the server; the
browser only reports and displays."""
import json
import re
import os
import secrets
import uuid

from flask import (Blueprint, Response, abort, current_app, g, jsonify, make_response, redirect,
                   render_template, request, session, url_for)

from . import bank, iddocs, policy
from .db import get_db, transaction
from .proctoring import CHEATING_RULES, CLIENT_EVENTS, SUSTAIN_NOTE, finalize_attempt, record_event
from .security import client_ip, hash_code, limiter, normalize_code, now, sha256_hex

bp = Blueprint("candidate", __name__)

DEVICE_COOKIE = "sx_device"
MAX_TEXT_ANSWER = 5000
MAX_SNAPSHOTS = 400
SNAPSHOT_KINDS = ("id_card", "reference", "webcam", "screen")


# --- helpers ---
def _exam_window_problem(exam, cand=None, t=None):
    """Why this candidate cannot start now, or None. Exams are always open; each candidate has
    48 hours from receiving the access code (candidates.expires_at)."""
    t = t or now()
    if not exam["is_active"]:
        return "This exam is not open. Please contact HR."
    if cand is not None and cand["expires_at"] and t >= cand["expires_at"]:
        from .filters import fmt_dt
        return (f"Your access code expired on {fmt_dt(cand['expires_at'])}. The test had to be started within "
                f"{policy.access_window_seconds() // 3600} hours of receiving the code. Please contact HR for a new code.")
    return None


def exam_state(exam, t=None):
    """'open' (exams are always open now; kept for the HR pages) or 'closed'."""
    return "open" if exam["is_active"] else "closed"


def candidate_window(cand, t=None):
    """'expired', or the seconds left to start, for one candidate (None = no limit)."""
    t = t or now()
    if not cand["expires_at"]:
        return None
    return "expired" if t >= cand["expires_at"] else cand["expires_at"] - t


def _current_candidate():
    cid = session.get("cand_id")
    if not cid:
        return None, None
    db = get_db()
    cand = db.execute("SELECT * FROM candidates WHERE id=?", (cid,)).fetchone()
    if cand is None:
        session.pop("cand_id", None)
        return None, None
    exam = db.execute("SELECT * FROM exams WHERE id=?", (cand["exam_id"],)).fetchone()
    return cand, exam


def _device_ok(att):
    tok = request.cookies.get(DEVICE_COOKIE, "")
    return bool(tok) and bool(att["device_token_hash"]) and secrets.compare_digest(sha256_hex(tok), att["device_token_hash"])


def _set_device_cookie(resp, token):
    resp.set_cookie(DEVICE_COOKIE, token, max_age=2 * 86400, httponly=True, samesite="Strict",
                    secure=current_app.config["SESSION_COOKIE_SECURE"], path="/")


class ApiError(Exception):
    def __init__(self, status, message, **extra):
        self.status, self.message, self.extra = status, message, extra


@bp.errorhandler(ApiError)
def _api_error(e):
    return jsonify({"ok": False, "error": e.message, **e.extra}), e.status


def _api_attempt(allow_submitted=False):
    """Resolve the caller's attempt from the session + device cookie only.
    The browser never chooses which attempt it talks to (IDOR protection)."""
    cand, exam = _current_candidate()
    if cand is None:
        raise ApiError(401, "Your session ended. Enter your access code again.", relogin=True)
    db = get_db()
    att = db.execute("SELECT * FROM attempts WHERE candidate_id=?", (cand["id"],)).fetchone()
    if att is None:
        raise ApiError(409, "The exam has not been started.", not_started=True)
    if not _device_ok(att):
        record_event(att, "other_device_blocked", f"{client_ip()} {request.user_agent.string[:150]}")
        raise ApiError(403, "This exam is locked to the computer it was started on.")
    if att["submitted_at"] is None and now() > att["deadline"] + current_app.config["SUBMIT_GRACE_SECONDS"]:
        finalize_attempt(att, "timeout")
        att = db.execute("SELECT * FROM attempts WHERE id=?", (att["id"],)).fetchone()
    if att["submitted_at"] is not None and not allow_submitted:
        raise ApiError(409, "The exam is already submitted.", submitted=True, reason=att["submit_reason"])
    key = f"api:{att['id']}"
    if not limiter.hit(key, 240, 60):            # ~4 req/s sustained is far beyond any human
        record_event(att, "rate_limited", request.path)
        raise ApiError(429, "Too many requests.")
    return cand, exam, att


def _json_body():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ApiError(400, "Bad request.")
    return data


def _remaining(att):
    return max(0.0, att["deadline"] - now())


def _code_candidates(raw, limit=5):
    """Possible 10-character codes in what the candidate typed or pasted.

    Usually the code alone (any case, with spaces or dashes). A pasted line or
    invitation letter that contains the code is also accepted: codes are
    upper-case, so upper-case 10-character words are tried first."""
    found = []
    whole = normalize_code(raw)
    if len(whole) == 10:
        found.append(whole)
    words = [w.replace("-", "") for w in re.findall(r"[A-Za-z0-9-]+", raw or "")]
    words = [w for w in words if len(w) == 10 and len(normalize_code(w)) == 10]
    for w in sorted(words, key=lambda w: w != w.upper()):
        code = normalize_code(w)
        if code not in found:
            found.append(code)
    return found[:limit]


_SUPPORTED_UA = re.compile(r"Chrome/|Edg/")
_UNSUPPORTED_UA = re.compile(r"Mobi|Android|iPhone|iPad|OPR/|Firefox/", re.I)


ID_DOCUMENTS = {"id:aadhaar": "Aadhaar card", "id:pan": "PAN card", "id:voter": "Voter ID card"}


def _setup_problem(exam, data):
    """Every anti-cheating check is mandatory: refuse to start until all of them passed."""
    ua = request.user_agent.string or ""
    if not _SUPPORTED_UA.search(ua) or _UNSUPPORTED_UA.search(ua):
        return "Use Google Chrome or Microsoft Edge on a laptop or desktop computer."
    checks = data.get("checks") if isinstance(data.get("checks"), dict) else {}
    passed = checks.get("passed") if isinstance(checks.get("passed"), dict) else {}
    need = {"browser": "a supported browser", "screens": "a single screen"}
    if exam["require_fullscreen"]:
        need["fullscreen"] = "fullscreen"
    if exam["require_webcam"]:
        need.update(camera="your camera", face="your face visible to the camera")
    if exam["require_microphone"]:
        need["mic"] = "your microphone"
    if exam["require_screen_share"]:
        need["screenshare"] = "sharing your entire screen"
    missing = [label for key, label in need.items() if passed.get(key) is not True]
    if exam["require_webcam"]:
        doc = str(checks.get("id_document", ""))
        if "id:" + doc not in ID_DOCUMENTS:
            missing.append("the type of ID document (Aadhaar, PAN or Voter ID)")
        else:
            ok, why = iddocs.check(doc, checks.get("id_number"))
            if not ok:
                return why
            if checks.get("id_verified") is not True:
                return f"Upload a photo of your {iddocs.TYPES[doc]}. The picture you uploaded was not recognised as one."
    if missing:
        return "All exam checks must pass before you start. Missing: " + ", ".join(missing) + "."
    return None


# --- pages ---
@bp.route("/", methods=["GET", "POST"])
def entry():
    db = get_db()
    error = None
    if request.method == "POST":
        ip = client_ip()
        if not (limiter.hit(f"code_min:{ip}", 10, 60) and limiter.hit(f"code_hour:{ip}", 40, 3600)):
            abort(429, description="Too many tries. Wait a few minutes, then try again.")
        raw = request.form.get("code", "")[:4000]
        cand = None
        for code in _code_candidates(raw):
            cand = db.execute("SELECT * FROM candidates WHERE code_hash=?", (hash_code(code),)).fetchone()
            if cand is not None:
                break
        if cand is None:
            if len(normalize_code(raw)) < 10:
                error = ("That is not a full access code. Enter all 10 characters from the invitation "
                         "(the candidate list only shows the last 2).")
            else:
                error = ("That access code is not valid. Check the code in your invitation email. "
                         "If HR clicked 'New code', only the newest code works.")
        else:
            exam = db.execute("SELECT * FROM exams WHERE id=?", (cand["exam_id"],)).fetchone()
            att = db.execute("SELECT * FROM attempts WHERE candidate_id=?", (cand["id"],)).fetchone()
            problem = None if att and att["submitted_at"] is None else _exam_window_problem(exam, cand)
            if att and att["submitted_at"] is not None:
                problem = "You have already completed this exam."
            if problem:
                error = problem
            else:
                if att and not _device_ok(att) and att["device_token_hash"]:
                    record_event(att, "other_device_blocked", f"{ip} {request.user_agent.string[:150]}")
                    error = ("Your exam is already running on another computer or browser. "
                             "Go back to that computer, or ask HR to unlock it.")
                else:
                    _reset_candidate_session()
                    session.permanent = True
                    session["cand_id"] = cand["id"]
                    return redirect(url_for("candidate.exam_page"))
    return render_template("candidate/entry.html", error=error)


def _reset_candidate_session():
    """Start a fresh candidate session, but keep an HR sign-in in the same browser
    (HR often tries a code themselves): HR must not be signed out by it."""
    keep = {k: v for k, v in session.items() if k.startswith("admin_")}
    session.clear()
    session.update(keep)


@bp.route("/exam")
def exam_page():
    cand, exam = _current_candidate()
    if cand is None:
        return redirect(url_for("candidate.entry"))
    att = get_db().execute("SELECT * FROM attempts WHERE candidate_id=?", (cand["id"],)).fetchone()
    if att and att["submitted_at"] is not None:
        return redirect(url_for("candidate.done"))
    if att is None and (p := _exam_window_problem(exam, cand)):
        return render_template("candidate/message.html", title="Exam unavailable", message=p)
    resp = make_response(render_template(
        "candidate/exam.html", exam=exam, cand=cand, started=att is not None, cheating_rules=[r[0] for r in CHEATING_RULES],
        config={
            "started": att is not None,
            "requireFullscreen": bool(exam["require_fullscreen"]),
            "requireWebcam": bool(exam["require_webcam"]),
            "requireMicrophone": bool(exam["require_microphone"]),
            "requireScreenShare": bool(exam["require_screen_share"]),
            "blockMultiMonitor": bool(exam["block_multi_monitor"]),
            "maxViolations": exam["max_violations"],
            "cheatingRules": [r[0] for r in CHEATING_RULES], "sustainNote": SUSTAIN_NOTE,
            "heartbeatSeconds": current_app.config["HEARTBEAT_SECONDS"],
            "urls": {k: url_for(f"candidate.api_{k}") for k in
                     ("start", "state", "answer", "events", "heartbeat", "snapshot", "submit")},
            "doneUrl": url_for("candidate.done"),
            "vendor": url_for("static", filename="vendor/mediapipe/"),
            "ocr": url_for("static", filename="vendor/tesseract/"),
        }))
    if att is not None and not att["device_token_hash"]:
        # HR unlocked the device: bind this browser now.
        token = secrets.token_urlsafe(32)
        get_db().execute("UPDATE attempts SET device_token_hash=? WHERE id=? AND device_token_hash=''",
                         (sha256_hex(token), att["id"]))
        _set_device_cookie(resp, token)
    elif att is not None and not _device_ok(att):
        record_event(att, "other_device_blocked", f"{client_ip()} {request.user_agent.string[:150]}")
        return render_template("candidate/message.html", title="Exam locked to another computer",
                               message="Your exam is running on another computer or browser. Ask HR to unlock it."), 403
    return resp


@bp.route("/exam/done")
def done():
    cand, exam = _current_candidate()
    if cand is None:
        return redirect(url_for("candidate.entry"))
    att = get_db().execute("SELECT * FROM attempts WHERE candidate_id=?", (cand["id"],)).fetchone()
    if att is None or att["submitted_at"] is None:
        return redirect(url_for("candidate.exam_page"))
    show = exam["show_result_to_candidate"] and not att["needs_review"] and att["max_score"]
    resp = make_response(render_template("candidate/done.html", exam=exam, att=att, show=show, cand=cand))
    _reset_candidate_session()
    resp.delete_cookie(DEVICE_COOKIE, path="/")
    return resp


# --- API ---
SECTION_BY_TYPE = {"single": "Multiple choice", "multiple": "Multiple choice (several answers)", "text": "Written answers"}


def _question_payload(att):
    db = get_db()
    qids = json.loads(att["question_order"])
    opt_order = json.loads(att["option_order"])
    if not qids:
        return []
    ph = ",".join("?" * len(qids))
    qmap = {q["id"]: q for q in db.execute(f"SELECT id, qtype, prompt, marks, section FROM questions WHERE id IN ({ph})", qids)}
    omap = {o["id"]: o["body"] for o in db.execute(f"SELECT id, body FROM options WHERE question_id IN ({ph})", qids)}
    out = []
    for qid in qids:
        q = qmap.get(qid)
        if q is None:
            continue
        item = {"id": qid, "type": q["qtype"], "prompt": q["prompt"], "marks": q["marks"],
                "section": q["section"] or SECTION_BY_TYPE.get(q["qtype"], "")}
        if q["qtype"] != "text":     # never send is_correct, and never send accepted text answers
            item["options"] = [{"id": oid, "text": omap[oid]} for oid in opt_order.get(str(qid), []) if oid in omap]
        out.append(item)
    return out


def _state(att, exam):
    answers = {str(a["question_id"]): json.loads(a["response"])
               for a in get_db().execute("SELECT question_id, response FROM answers WHERE attempt_id=?", (att["id"],))}
    return {"ok": True, "title": exam["title"], "questions": _question_payload(att), "answers": answers,
            "remaining": _remaining(att), "server_time": now(), "violations": att["violations"],
            "max_violations": exam["max_violations"]}


@bp.route("/exam/api/start", methods=["POST"])
def api_start():
    cand, exam = _current_candidate()
    if cand is None:
        raise ApiError(401, "Your session ended. Enter your access code again.", relogin=True)
    if (p := _exam_window_problem(exam, cand)):
        raise ApiError(409, p)
    data = _json_body()
    if not data.get("consent"):
        raise ApiError(400, "Please accept the exam rules first.")
    db = get_db()
    if (prev := db.execute("SELECT * FROM attempts WHERE candidate_id=?", (cand["id"],)).fetchone()):
        record_event(prev, "resumed", "start pressed again")
        raise ApiError(409, "Your exam has already started.", already_started=True)
    if (p := _setup_problem(exam, data)):
        raise ApiError(400, p)
    rng = secrets.SystemRandom()
    qids = bank.pool(db, exam["id"])
    n = exam["questions_per_candidate"]
    if not qids or len(qids) < (n or 1):
        raise ApiError(409, "This exam's questions are not ready yet. Please contact HR.")
    if n and n < len(qids):
        chosen = set(rng.sample(qids, n))
        qids = [q for q in qids if q in chosen]
    if exam["shuffle_questions"]:
        rng.shuffle(qids)
    # keep sections together
    ph = ",".join("?" * len(qids))
    group = {r["id"]: (r["section"] or "~" + r["qtype"]).lower()
             for r in db.execute(f"SELECT id, section, qtype FROM questions WHERE id IN ({ph})", qids)}
    first = {}
    for q in qids:
        first.setdefault(group.get(q, ""), len(first))
    qids.sort(key=lambda q: first[group.get(q, "")])
    opt_order = {}
    ph = ",".join("?" * len(qids))
    for o in db.execute(f"SELECT id, question_id FROM options WHERE question_id IN ({ph}) ORDER BY id", qids):
        opt_order.setdefault(str(o["question_id"]), []).append(o["id"])
    if exam["shuffle_options"]:
        for v in opt_order.values():
            rng.shuffle(v)
    t = now()
    deadline = t + exam["duration_minutes"] * 60
    token = secrets.token_urlsafe(32)
    instance = str(data.get("instance", ""))[:64]
    ct = data.get("client_time")
    offset = (ct / 1000.0 - t) if isinstance(ct, (int, float)) else None
    try:
        with transaction(db):
            db.execute("""INSERT INTO attempts (candidate_id, device_token_hash, ip_address, user_agent, question_order,
                          option_order, started_at, deadline, last_heartbeat, clock_offset, page_instance)
                          VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                       (cand["id"], sha256_hex(token), client_ip(), request.user_agent.string[:300], json.dumps(qids),
                        json.dumps(opt_order), t, deadline, t, offset, instance))
    except Exception as e:                           # UNIQUE(candidate_id): restart attempt
        if "UNIQUE" not in str(e):
            raise
        att = db.execute("SELECT * FROM attempts WHERE candidate_id=?", (cand["id"],)).fetchone()
        record_event(att, "resumed", "start pressed again")
        raise ApiError(409, "Your exam has already started.", already_started=True)
    checks = dict(data.get("checks")) if isinstance(data.get("checks"), dict) else {}
    number = checks.pop("id_number", None)           # never store or log the full ID number
    doc = str(checks.get("id_document", ""))
    if doc in iddocs.TYPES and number:
        label = f"{iddocs.TYPES[doc]} {iddocs.masked(doc, number)}"
        db.execute("UPDATE attempts SET id_document=? WHERE candidate_id=?", (label, cand["id"]))
        db.commit()
    att = db.execute("SELECT * FROM attempts WHERE candidate_id=?", (cand["id"],)).fetchone()
    record_event(att, "started", json.dumps(checks)[:500], ct)
    resp = jsonify(_state(att, exam))
    _set_device_cookie(resp, token)
    return resp


@bp.route("/exam/api/state", methods=["POST"])
def api_state():
    """Called on every page load of a started exam (also after a reload/crash)."""
    cand, exam, att = _api_attempt()
    data = _json_body()
    instance = str(data.get("instance", ""))[:64]
    db = get_db()
    if instance and instance != att["page_instance"]:
        recently_alive = now() - att["last_heartbeat"] < current_app.config["HEARTBEAT_GAP_SECONDS"]
        record_event(att, "second_tab" if recently_alive and data.get("other_tab_alive") else "resumed",
                     "new page instance", data.get("client_time"))
        db.execute("UPDATE attempts SET page_instance=?, last_heartbeat=? WHERE id=?", (instance, now(), att["id"]))
        att = db.execute("SELECT * FROM attempts WHERE id=?", (att["id"],)).fetchone()
    return jsonify(_state(att, exam))


@bp.route("/exam/api/answer", methods=["POST"])
def api_answer():
    try:
        cand, exam, att = _api_attempt()
    except ApiError as e:
        if e.extra.get("submitted"):
            a = get_db().execute("SELECT a.* FROM attempts a JOIN candidates c ON c.id=a.candidate_id WHERE c.id=?",
                                 (session.get("cand_id"),)).fetchone()
            if a is not None and a["submit_reason"] == "timeout":
                record_event(a, "late_submission", request.path, enforce=False)
        raise
    data = _json_body()
    qid = data.get("question_id")
    resp = data.get("response")
    qids = json.loads(att["question_order"])
    if not isinstance(qid, int) or qid not in qids:
        record_event(att, "invalid_answer", f"question {str(qid)[:20]} not in this exam")
        raise ApiError(400, "Invalid question.")
    db = get_db()
    q = db.execute("SELECT qtype FROM questions WHERE id=?", (qid,)).fetchone()
    if q is None:
        raise ApiError(404, "This question was removed by HR.")
    if q["qtype"] == "text":
        if not isinstance(resp, str) or len(resp) > MAX_TEXT_ANSWER:
            record_event(att, "invalid_answer", "bad text answer")
            raise ApiError(400, f"Answers are limited to {MAX_TEXT_ANSWER} characters.")
        value = resp
    else:
        valid = set(json.loads(att["option_order"]).get(str(qid), []))
        if (not isinstance(resp, list) or not all(isinstance(x, int) for x in resp)
                or len(set(resp)) != len(resp) or not set(resp) <= valid
                or (q["qtype"] == "single" and len(resp) > 1)):
            record_event(att, "invalid_answer", f"q{qid}: {json.dumps(resp)[:100]}")
            raise ApiError(400, "Invalid answer.")
        value = sorted(resp)
    encoded = json.dumps(value, ensure_ascii=False)
    t = now()
    with transaction(db):
        prev = db.execute("SELECT response FROM answers WHERE attempt_id=? AND question_id=?", (att["id"], qid)).fetchone()
        if prev is None:
            db.execute("INSERT INTO answers (attempt_id, question_id, response, updated_at) VALUES (?,?,?,?)",
                       (att["id"], qid, encoded, t))
        elif prev["response"] != encoded:
            db.execute("UPDATE answers SET response=?, changes=changes+1, updated_at=? WHERE attempt_id=? AND question_id=?",
                       (encoded, t, att["id"], qid))
        db.execute("UPDATE attempts SET save_count=save_count+1 WHERE id=?", (att["id"],))
    return jsonify({"ok": True, "remaining": _remaining(att)})


@bp.route("/exam/api/events", methods=["POST"])
def api_events():
    cand, exam, att = _api_attempt()
    data = _json_body()
    events = data.get("events")
    if not isinstance(events, list) or len(events) > 25:
        raise ApiError(400, "Bad request.")
    trip = False
    for ev in events:
        if not isinstance(ev, dict) or ev.get("kind") not in CLIENT_EVENTS:
            continue
        trip = record_event(att, ev["kind"], str(ev.get("detail", ""))[:300], ev.get("t")) or trip
    if trip:
        finalize_attempt(att, "violations")
        return jsonify({"ok": True, "submitted": True, "reason": "violations"})
    v = get_db().execute("SELECT violations FROM attempts WHERE id=?", (att["id"],)).fetchone()[0]
    return jsonify({"ok": True, "violations": v, "notice": g.get("grace_notice")})


@bp.route("/exam/api/heartbeat", methods=["POST"])
def api_heartbeat():
    cand, exam, att = _api_attempt()
    data = _json_body()
    cfg = current_app.config
    t = now()
    db = get_db()
    if str(data.get("instance", ""))[:64] != (att["page_instance"] or ""):
        return jsonify({"ok": False, "superseded": True,
                        "error": "This exam was opened in another tab or window. This copy is now locked."})
    gap = t - att["last_heartbeat"]
    updates = {"last_heartbeat": t}
    if gap > cfg["HEARTBEAT_GAP_SECONDS"]:
        record_event(att, "heartbeat_gap", f"{int(gap)} seconds without contact")
    ct = data.get("client_time")
    if isinstance(ct, (int, float)):
        offset = ct / 1000.0 - t
        if att["clock_offset"] is None:
            updates["clock_offset"] = offset
        elif abs(offset - att["clock_offset"]) > 60:
            record_event(att, "clock_changed", f"moved {offset - att['clock_offset']:+.0f} s")
            updates["clock_offset"] = offset
    ip, ua = client_ip(), request.user_agent.string[:300]
    if ip != att["ip_address"]:
        record_event(att, "ip_changed", f"{att['ip_address']} -> {ip}")
        updates["ip_address"] = ip
    if ua != att["user_agent"]:
        record_event(att, "ua_changed", ua[:200])
        updates["user_agent"] = ua
    status = data.get("status") if isinstance(data.get("status"), dict) else {}
    # Backup check in case the page's own reporting was tampered with. Needs two heartbeats in a row.
    try:
        before = json.loads(att["live_status"] or "{}")
    except ValueError:
        before = {}
    if exam["require_fullscreen"] and status.get("fullscreen") is False and before.get("fullscreen") is False:
        record_event(att, "fullscreen_exit", "reported by heartbeat", dedup=60)
    if exam["require_webcam"] and status.get("camera") is False and before.get("camera") is False:
        record_event(att, "camera_ended", "reported by heartbeat", dedup=60)
    if exam["block_multi_monitor"] and status.get("extended") is True:
        record_event(att, "multi_monitor", "reported by heartbeat", dedup=60)
    # for the live monitor
    live = {k: status[k] for k in ("visible", "focused", "fullscreen", "camera", "screen", "mic")
            if isinstance(status.get(k), bool)}
    q = status.get("question")
    if isinstance(q, int) and not isinstance(q, bool) and 0 < q <= 1000:
        live["question"] = q
    updates["live_status"] = json.dumps(live)
    sets = ",".join(f"{k}=?" for k in updates)
    db.execute(f"UPDATE attempts SET {sets} WHERE id=?", (*updates.values(), att["id"]))
    fresh = db.execute("SELECT * FROM attempts WHERE id=?", (att["id"],)).fetchone()
    if exam["max_violations"] and fresh["violations"] >= exam["max_violations"] and fresh["submitted_at"] is None:
        finalize_attempt(fresh, "violations")
        return jsonify({"ok": True, "submitted": True, "reason": "violations"})
    if t >= fresh["deadline"]:
        finalize_attempt(fresh, "timeout")
        return jsonify({"ok": True, "submitted": True, "reason": "timeout"})
    return jsonify({"ok": True, "remaining": _remaining(fresh), "violations": fresh["violations"], "server_time": t})


@bp.route("/exam/api/snapshot", methods=["POST"])
def api_snapshot():
    cand, exam, att = _api_attempt()
    kind = request.form.get("kind", "")
    reason = request.form.get("reason", "")[:100]
    if kind == "id_card" and reason not in ID_DOCUMENTS:
        raise ApiError(400, "Choose Aadhaar card, PAN card or Voter ID card before taking the ID photo.")
    f = request.files.get("image")
    if kind not in SNAPSHOT_KINDS or f is None:
        raise ApiError(400, "Bad request.")
    if not limiter.hit(f"snap:{att['id']}", 20, 60):
        raise ApiError(429, "Too many snapshots.")
    data = f.read(600_001)
    if len(data) > 600_000 or not data.startswith(b"\xff\xd8\xff"):
        raise ApiError(400, "Images must be JPEG and under 600 KB.")
    db = get_db()
    n = db.execute("SELECT COUNT(*) FROM snapshots WHERE attempt_id=?", (att["id"],)).fetchone()[0]
    if n >= MAX_SNAPSHOTS:
        return jsonify({"ok": True, "skipped": True})
    if kind in ("id_card", "reference") and db.execute(
            "SELECT 1 FROM snapshots WHERE attempt_id=? AND kind=?", (att["id"], kind)).fetchone():
        raise ApiError(409, "Already captured.")
    folder = os.path.join(current_app.config["EVIDENCE_DIR"], str(att["id"]))
    os.makedirs(folder, mode=0o700, exist_ok=True)
    name = f"{uuid.uuid4().hex}.jpg"
    fd = os.open(os.path.join(folder, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    db.execute("INSERT INTO snapshots (attempt_id, kind, reason, filename, sha256, created_at) VALUES (?,?,?,?,?,?)",
               (att["id"], kind, reason, name, sha256_hex(data), now()))
    return jsonify({"ok": True})


@bp.route("/exam/api/submit", methods=["POST"])
def api_submit():
    cand, exam, att = _api_attempt()
    data = _json_body()
    if not data.get("confirm"):
        raise ApiError(400, "Confirm submission.")
    finalize_attempt(att, "candidate")
    return jsonify({"ok": True, "submitted": True, "reason": "candidate"})

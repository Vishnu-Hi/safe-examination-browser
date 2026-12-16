"""HR dashboard: authentication (password + TOTP 2FA, lockout, 5-hour sign-in),
role-based access, exam/question/candidate management, live monitoring,
results, evidence review, exports, audit log and maintenance."""
import csv
import io
import json
import os
import re
import secrets
import sqlite3
import time
from datetime import datetime
from functools import wraps

from flask import (Blueprint, Response, abort, current_app, flash, g, jsonify, redirect,
                   render_template, request, send_file, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

from . import bank, mailer, policy
from .db import get_db, transaction
from .filters import fmt_dt
from .proctoring import (SEVERITY_LABEL, finalize_attempt, finalize_expired, grade_attempt,
                         incident_summary, incidents, label, record_event, risk_band, similarity_report,
                         verify_event_chain)
from .security import (audit, client_ip, csv_safe, hash_code, limiter, new_access_code, new_totp_secret, open_code, seal_code,
                       now, rate_limit, sha256_hex, totp_uri, verify_audit_chain, verify_totp)

bp = Blueprint("admin", __name__, url_prefix="/admin")

EMAIL_RE = re.compile(r"^[^@\s,;]+@[^@\s,;]+\.[^@\s,;]+$")
MAX_FAILED_LOGINS = 5
LOCKOUT_SECONDS = 15 * 60


def require_2fa():
    return current_app.config.get("REQUIRE_2FA", os.environ.get("SECUREEXAM_REQUIRE_2FA", "1") == "1")


# --- auth plumbing ---
@bp.before_request
def load_admin():
    g.admin = None
    aid = session.get("admin_id")
    if not aid:
        return
    started = session.setdefault("admin_login_at", time.time())
    limit = current_app.config["ADMIN_SESSION_SECONDS"]
    if time.time() - started > limit:
        session.clear()
        flash(f"You were signed out because {limit // 3600} hours have passed since you signed in. "
              "Sign in again with your password and authentication code.", "info")
        return
    row = get_db().execute("SELECT * FROM admins WHERE id=? AND is_active=1", (aid,)).fetchone()
    if row is None or session.get("admin_pw") != row["password_hash"][-16:]:
        session.clear()              # account disabled or password changed elsewhere
        return
    g.admin = row
    session["admin_seen"] = time.time()


def _flash_once(message, category="info"):
    """Queue a notice unless the same one is already waiting to be shown."""
    if (category, message) not in session.get("_flashes", []):
        flash(message, category)


def login_required(role=None):
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            if g.admin is None:
                return redirect(url_for("admin.login", next=request.path))
            if g.admin["must_change_pw"] and request.endpoint not in ("admin.change_password", "admin.logout"):
                _flash_once("Welcome! Please choose your own password before you continue.", "info")
                return redirect(url_for("admin.change_password"))
            if require_2fa() and not g.admin["totp_secret"] and request.endpoint not in (
                    "admin.twofa_setup", "admin.logout", "admin.change_password"):
                _flash_once("Set up two-factor authentication to continue.", "info")
                return redirect(url_for("admin.twofa_setup"))
            if role == "admin" and g.admin["role"] != "admin":
                audit("permission_denied", request.path)
                abort(403, description="Only HR administrators can do this. Ask an administrator.")
            return fn(*a, **kw)
        return wrapper
    return deco


def _start_session(admin):
    session.clear()                  # new session on login (prevents session fixation)
    session.permanent = True
    session["admin_id"] = admin["id"]
    session["admin_pw"] = admin["password_hash"][-16:]
    session["admin_seen"] = time.time()
    session["admin_login_at"] = time.time()
    db = get_db()
    db.execute("UPDATE admins SET failed_logins=0, locked_until=0, last_login_at=?, last_login_ip=? WHERE id=?",
               (now(), client_ip(), admin["id"]))
    g.admin = admin
    audit("login", admin["username"], f"previous login {admin['last_login_at'] or '-'} from {admin['last_login_ip'] or '-'}")


def _password_problem(pw):
    if len(pw) < 10:
        return "Password must be at least 10 characters."
    if pw.lower() == pw or pw.upper() == pw or not any(c.isdigit() for c in pw):
        return "Use upper- and lower-case letters and at least one number."
    return None


# --- setup / login ---
@bp.route("/setup", methods=["GET", "POST"])
@rate_limit("setup", 10, 60)
def setup():
    if os.environ.get("SECUREEXAM_SETUP_DISABLED") == "1":
        abort(404)
    db = get_db()
    if db.execute("SELECT 1 FROM admins LIMIT 1").fetchone():
        return redirect(url_for("admin.login"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        pw = request.form.get("password", "")
        problem = _password_problem(pw)
        if not re.fullmatch(r"[A-Za-z0-9_.@-]{3,64}", username):
            flash("Username: 3-64 letters, numbers, dots, dashes or underscores.", "error")
        elif problem:
            flash(problem, "error")
        elif pw != request.form.get("confirm", ""):
            flash("Passwords do not match.", "error")
        else:
            try:
                with transaction(db):
                    if db.execute("SELECT 1 FROM admins LIMIT 1").fetchone():
                        abort(409)
                    db.execute("INSERT INTO admins (username, password_hash, role, created_at) VALUES (?,?, 'admin', ?)",
                               (username, generate_password_hash(pw), now()))
            except sqlite3.IntegrityError:
                abort(409)
            admin = db.execute("SELECT * FROM admins WHERE username=?", (username,)).fetchone()
            _start_session(admin)
            audit("setup_first_admin", username)
            return redirect(url_for("admin.dashboard"))
    return render_template("admin/setup.html")


@bp.route("/login", methods=["GET", "POST"])
@rate_limit("admin_login", 20, 60)
def login():
    db = get_db()
    if not db.execute("SELECT 1 FROM admins LIMIT 1").fetchone():
        return redirect(url_for("admin.setup"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        pw = request.form.get("password", "")
        admin = db.execute("SELECT * FROM admins WHERE username=?", (username,)).fetchone()
        if admin and admin["locked_until"] > now():
            audit("login_blocked_locked", username)
            flash("Too many failed attempts. This account is locked for 15 minutes.", "error")
        elif admin and admin["is_active"] and check_password_hash(admin["password_hash"], pw):
            if admin["totp_secret"]:
                session.clear()
                session["pending_admin"] = admin["id"]
                session["pending_at"] = time.time()
                return redirect(url_for("admin.login_2fa", next=request.args.get("next", "")))
            _start_session(admin)
            return redirect(_safe_next())
        else:
            if admin:
                fails = admin["failed_logins"] + 1
                lock = now() + LOCKOUT_SECONDS if fails >= MAX_FAILED_LOGINS else 0
                db.execute("UPDATE admins SET failed_logins=?, locked_until=? WHERE id=?",
                           (0 if lock else fails, lock, admin["id"]))
            else:
                check_password_hash(generate_password_hash("x"), pw)    # equalise timing
            audit("login_failed", username[:64])
            flash("Wrong username or password.", "error")
    return render_template("admin/login.html")


@bp.route("/login/2fa", methods=["GET", "POST"])
@rate_limit("admin_2fa", 10, 60)
def login_2fa():
    aid = session.get("pending_admin")
    if not aid or time.time() - session.get("pending_at", 0) > 300:
        session.clear()
        return redirect(url_for("admin.login"))
    db = get_db()
    admin = db.execute("SELECT * FROM admins WHERE id=? AND is_active=1", (aid,)).fetchone()
    if admin is None:
        session.clear()
        return redirect(url_for("admin.login"))
    if request.method == "POST":
        if verify_totp(admin["totp_secret"], request.form.get("code")):
            _start_session(admin)
            return redirect(_safe_next())
        fails = admin["failed_logins"] + 1
        lock = now() + LOCKOUT_SECONDS if fails >= MAX_FAILED_LOGINS else 0
        db.execute("UPDATE admins SET failed_logins=?, locked_until=? WHERE id=?", (0 if lock else fails, lock, aid))
        g.admin = admin
        audit("login_2fa_failed", admin["username"])
        g.admin = None
        if lock:
            session.clear()
            flash("Too many wrong codes. This account is locked for 15 minutes.", "error")
            return redirect(url_for("admin.login"))
        flash("That code is not right. Check the time on your phone and try again.", "error")
    return render_template("admin/login_2fa.html")


def _safe_next():
    nxt = request.args.get("next", "")
    return nxt if nxt.startswith("/admin") and not nxt.startswith("//") else url_for("admin.dashboard")


@bp.route("/logout", methods=["POST"])
def logout():
    if g.admin:
        audit("logout", g.admin["username"])
    session.clear()
    return redirect(url_for("admin.login"))


@bp.route("/account/2fa", methods=["GET", "POST"])
@login_required()
def twofa_setup():
    secret = session.get("totp_pending") or new_totp_secret()
    session["totp_pending"] = secret
    if request.method == "POST":
        if verify_totp(secret, request.form.get("code")):
            get_db().execute("UPDATE admins SET totp_secret=? WHERE id=?", (secret, g.admin["id"]))
            session.pop("totp_pending", None)
            audit("2fa_enabled", g.admin["username"])
            flash("Two-factor authentication is on.", "success")
            return redirect(url_for("admin.dashboard"))
        flash("That code is not right. Type the 6 digits your app shows now.", "error")
    pretty = " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))
    return render_template("admin/twofa.html", secret=pretty, uri=totp_uri(secret, g.admin["username"]),
                           enabled=bool(g.admin["totp_secret"]))


@bp.route("/account/password", methods=["GET", "POST"])
@login_required()
def change_password():
    forced = bool(g.admin["must_change_pw"])
    if request.method == "POST":
        if not forced and not check_password_hash(g.admin["password_hash"], request.form.get("current", "")):
            flash("Your current password is wrong.", "error")
        elif check_password_hash(g.admin["password_hash"], request.form.get("password", "")):
            flash("Choose a new password, not the one-time password.", "error")
        elif (p := _password_problem(request.form.get("password", ""))):
            flash(p, "error")
        elif request.form.get("password") != request.form.get("confirm"):
            flash("Passwords do not match.", "error")
        else:
            h = generate_password_hash(request.form["password"])
            get_db().execute("UPDATE admins SET password_hash=?, must_change_pw=0, temp_pw_enc='' WHERE id=?",
                             (h, g.admin["id"]))
            session["admin_pw"] = h[-16:]
            audit("password_changed", g.admin["username"])
            flash("Password changed.", "success")
            return redirect(url_for("admin.dashboard"))
    return render_template("admin/password.html", forced=forced)


# --- dashboard ---
@bp.route("/")
@login_required()
def dashboard():
    finalize_expired(grace=current_app.config["SUBMIT_GRACE_SECONDS"])
    exams = get_db().execute("""
        SELECT e.*,
          (SELECT COUNT(*) FROM questions q WHERE q.exam_id=e.id) AS n_questions,
          (SELECT COUNT(*) FROM candidates c WHERE c.exam_id=e.id) AS n_candidates,
          (SELECT COUNT(*) FROM attempts a JOIN candidates c ON c.id=a.candidate_id
             WHERE c.exam_id=e.id AND a.submitted_at IS NULL) AS n_live,
          (SELECT COUNT(*) FROM attempts a JOIN candidates c ON c.id=a.candidate_id
             WHERE c.exam_id=e.id AND a.submitted_at IS NOT NULL) AS n_done,
          (SELECT COUNT(*) FROM attempts a JOIN candidates c ON c.id=a.candidate_id
             WHERE c.exam_id=e.id AND a.risk_score >= 50) AS n_high_risk
        FROM exams e WHERE e.is_bank=0 ORDER BY e.created_at DESC""").fetchall()
    return render_template("admin/dashboard.html", exams=exams)


# --- exams ---
def _get_exam(exam_id):
    exam = get_db().execute("SELECT * FROM exams WHERE id=? AND is_bank=0", (exam_id,)).fetchone()
    if exam is None:
        abort(404)
    return exam


def _parse_local_dt(value):
    value = (value or "").strip()
    if not value:
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M").timestamp()
    except ValueError:
        raise ValueError("Dates must look like 2026-12-31 14:30.")


def _exam_from_form(form):
    def num(name, cast, lo, hi, default):
        raw = form.get(name, "").strip()
        if raw == "":
            return default
        try:
            v = cast(raw)
        except ValueError:
            raise ValueError(f"'{name.replace('_', ' ')}' must be a number.")
        if not lo <= v <= hi:
            raise ValueError(f"'{name.replace('_', ' ')}' must be between {lo} and {hi}.")
        return v

    title = form.get("title", "").strip()
    if not 1 <= len(title) <= 200:
        raise ValueError("Give the exam a title (up to 200 characters).")
    data = {
        "title": title,
        "instructions": form.get("instructions", "").strip()[:5000],
        "pass_percent": num("pass_percent", float, 0, 100, 50),
        "negative_marking": num("negative_marking", float, 0, 100, 0) / 100.0,
    }
    data["show_result_to_candidate"] = 1 if form.get("show_result_to_candidate") else 0
    data.update(policy.values())
    return data


FLAG_FIELDS = ("shuffle_questions", "shuffle_options", "require_fullscreen", "require_webcam", "require_microphone",
               "require_screen_share", "block_multi_monitor", "show_result_to_candidate")


def _echo(base, form=None):
    """Values to show in the exam form: from the DB row, or echoed back from a rejected form."""
    d = dict(base)
    d["negative_pct"] = round(float(d.get("negative_marking") or 0) * 100, 2)
    if form is not None:
        d.update({k: v for k, v in form.items() if k != "_csrf"})
        d["show_result_to_candidate"] = 1 if form.get("show_result_to_candidate") else 0
        d["negative_pct"] = form.get("negative_marking", "0")
    return d


EXAM_DEFAULTS = dict(title="", instructions="", duration_minutes=30, pass_percent=50, questions_per_candidate=0,
                     negative_marking=0, max_violations=5, opens_at=None, closes_at=None, shuffle_questions=1,
                     shuffle_options=1, require_fullscreen=1, require_webcam=1, require_microphone=0,
                     require_screen_share=0, block_multi_monitor=1, show_result_to_candidate=0, is_active=1)


@bp.route("/exams/new", methods=["GET", "POST"])
@login_required("admin")
def exam_new():
    if request.method == "POST":
        try:
            data = _exam_from_form(request.form)
        except ValueError as e:
            flash(str(e), "error")
            return render_template("admin/exam_form.html", exam=_echo(EXAM_DEFAULTS, request.form), is_new=True)
        cols = ",".join(data)
        cur = get_db().execute(f"INSERT INTO exams ({cols}, created_at) VALUES ({','.join('?' * len(data))}, ?)",
                               (*data.values(), now()))
        audit("exam_created", f"exam:{cur.lastrowid}", data["title"])
        back = url_for("admin.questions", exam_id=cur.lastrowid)
        f = request.files.get("file")
        if f and f.filename:
            flash("Exam created.", "success")
            return _import_into_bank(_get_exam(cur.lastrowid), back, f)
        flash("Exam created. Now upload this exam's question bank (Excel or CSV).", "success")
        return redirect(back + "#add")
    return render_template("admin/exam_form.html", exam=_echo(EXAM_DEFAULTS), is_new=True)


@bp.route("/exams/<int:exam_id>/edit", methods=["GET", "POST"])
@login_required("admin")
def exam_edit(exam_id):
    exam = _get_exam(exam_id)
    if request.method == "POST":
        try:
            data = _exam_from_form(request.form)
        except ValueError as e:
            flash(str(e), "error")
            return render_template("admin/exam_form.html", exam=_echo(exam, request.form), is_new=False)
        changes = {k: v for k, v in data.items() if exam[k] != v}
        if changes:
            sets = ",".join(f"{k}=?" for k in changes)
            get_db().execute(f"UPDATE exams SET {sets} WHERE id=?", (*changes.values(), exam_id))
            audit("exam_edited", f"exam:{exam_id}", json.dumps({k: [exam[k], v] for k, v in changes.items()}, default=str))
        flash("Exam settings saved.", "success")
        return redirect(url_for("admin.exam_view", exam_id=exam_id))
    return render_template("admin/exam_form.html", exam=_echo(exam), is_new=False)


@bp.route("/exams/<int:exam_id>")
@login_required()
def exam_view(exam_id):
    exam = _get_exam(exam_id)
    db = get_db()
    stats = db.execute("""SELECT
        ? nq,
        (SELECT COALESCE(SUM(marks),0) FROM questions WHERE exam_id=?) marks,
        (SELECT COUNT(*) FROM candidates WHERE exam_id=?) nc""",
        (len(bank.pool(db, exam_id)), exam_id, exam_id)).fetchone()
    return render_template("admin/exam_view.html", exam=exam, stats=stats, policy=policy.values(),
                           entry_url=mailer.start_link())


@bp.route("/exams/<int:exam_id>/delete", methods=["POST"])
@login_required("admin")
def exam_delete(exam_id):
    exam = _get_exam(exam_id)
    if request.form.get("confirm_title", "").strip() != exam["title"]:
        flash("Type the exam title exactly to confirm deletion.", "error")
        return redirect(url_for("admin.exam_view", exam_id=exam_id))
    db = get_db()
    att_ids = [r[0] for r in db.execute("SELECT a.id FROM attempts a JOIN candidates c ON c.id=a.candidate_id"
                                        " WHERE c.exam_id=?", (exam_id,))]
    db.execute("DELETE FROM exams WHERE id=?", (exam_id,))
    for aid in att_ids:
        _delete_evidence_files(aid)
    audit("exam_deleted", f"exam:{exam_id}", exam["title"])
    flash("Exam and all its data deleted.", "success")
    return redirect(url_for("admin.dashboard"))


# --- spreadsheet upload ---
def _upload_as_csv_text(f):
    """Read an uploaded .csv or Excel .xlsx file and return CSV text (first sheet for Excel)."""
    name = (f.filename or "").lower()
    data = f.read()
    if name.endswith((".xlsx", ".xlsm")):
        try:
            from openpyxl import load_workbook
            wb = load_workbook(io.BytesIO(data), read_only=True, data_only=True)
        except Exception:
            raise ValueError("Could not read that Excel file. Save it as .xlsx or CSV and try again.")
        buf = io.StringIO()
        w = csv.writer(buf)
        for row in wb.worksheets[0].iter_rows(values_only=True):
            cells = []
            for v in row:
                if v is None:
                    v = ""
                elif isinstance(v, float) and v.is_integer():
                    v = int(v)
                cells.append(str(v))
            w.writerow(cells)
        wb.close()
        return buf.getvalue()
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        try:
            return data.decode("cp1252")            # CSV saved by older Excel versions
        except UnicodeDecodeError:
            raise ValueError("Save the file as CSV UTF-8 or Excel .xlsx and try again.")


# --- questions ---
def _parse_question(qtype, prompt, marks, option_lines, answer_lines=None):
    """Validate one question. option_lines: list of (text, is_correct)."""
    prompt = (prompt or "").strip()
    if qtype not in ("single", "multiple", "text"):
        raise ValueError("Question type must be single, multiple or text.")
    if not 1 <= len(prompt) <= 5000:
        raise ValueError("Question text is empty or too long.")
    try:
        marks = float(marks or 1)
    except ValueError:
        raise ValueError("Marks must be a number.")
    if not 0 < marks <= 1000:
        raise ValueError("Marks must be between 0 and 1000.")
    opts = [(t.strip()[:1000], c) for t, c in option_lines if t.strip()]
    if qtype == "text":
        opts = [(t, True) for t, _ in opts]          # accepted answers (optional)
    else:
        if len(opts) < 2:
            raise ValueError("A multiple-choice question needs at least 2 options.")
        if len({t.lower() for t, _ in opts}) != len(opts):
            raise ValueError("Two options have the same text.")
        n_correct = sum(1 for _, c in opts if c)
        if qtype == "single" and n_correct != 1:
            raise ValueError("A single-answer question needs exactly 1 correct option (start it with *).")
        if qtype == "multiple" and n_correct < 1:
            raise ValueError("Mark at least 1 correct option (start it with *).")
    return qtype, prompt, marks, opts


def _options_from_textarea(text):
    out = []
    for line in (text or "").splitlines():
        line = line.strip()
        if line:
            out.append((line[1:], True) if line.startswith("*") else (line, False))
    return out


def _clean_section(text):
    return " ".join(str(text or "").split())[:60]


def _insert_question(db, exam_id, parsed):
    qtype, prompt, marks, opts = parsed[:4]
    section = _clean_section(parsed[4]) if len(parsed) > 4 else ""
    pos = db.execute("SELECT COALESCE(MAX(position),0)+1 FROM questions WHERE exam_id=?", (exam_id,)).fetchone()[0]
    qid = db.execute("INSERT INTO questions (exam_id, qtype, prompt, marks, position, section) VALUES (?,?,?,?,?,?)",
                     (exam_id, qtype, prompt, marks, pos, section)).lastrowid
    db.executemany("INSERT INTO options (question_id, body, is_correct) VALUES (?,?,?)",
                   [(qid, t, 1 if c else 0) for t, c in opts])
    return qid


def _exam_started(exam_id):
    return get_db().execute("SELECT 1 FROM attempts a JOIN candidates c ON c.id=a.candidate_id WHERE c.exam_id=? LIMIT 1",
                            (exam_id,)).fetchone() is not None


@bp.route("/exams/<int:exam_id>/questions", methods=["GET", "POST"])
@login_required()
def questions(exam_id):
    return _bank_view(_get_exam(exam_id))


@bp.route("/bank")
@login_required()
def bank_page():
    """Question banks: every exam has its own; this page lists them with a link to each."""
    db = get_db()
    exams = db.execute("""SELECT e.id, e.title, e.created_at,
                            (SELECT COUNT(*) FROM questions q WHERE q.exam_id=e.id) AS n_questions,
                            (SELECT COUNT(*) FROM candidates c WHERE c.exam_id=e.id) AS n_candidates
                          FROM exams e WHERE e.is_bank=0 ORDER BY e.created_at DESC""").fetchall()
    return render_template("admin/banks.html", exams=exams, per_candidate=policy.values()["questions_per_candidate"])


def _bank_url(exam):
    return url_for("admin.questions", exam_id=exam["id"])


def _bank_view(exam):
    db = get_db()
    started = _exam_started(exam["id"])
    if request.method == "POST":
        if g.admin["role"] != "admin":
            abort(403)
        try:
            parsed = _parse_question(request.form.get("qtype"), request.form.get("prompt"), request.form.get("marks"),
                                     _options_from_textarea(request.form.get("options"))) \
                + (_clean_section(request.form.get("section")),)
        except ValueError as e:
            flash(str(e), "error")
            return render_template("admin/questions.html", exam=exam, form=request.form, started=started,
                                   **_bank_context(db, exam))
        if bank.is_duplicate(db, parsed[1], exam["id"]):
            flash("This question is already in this exam's question bank.", "error")
            return redirect(_bank_url(exam) + "#add")
        with transaction(db):
            qid = _insert_question(db, exam["id"], parsed)
        audit("question_added", f"exam:{exam['id']}/q:{qid}", parsed[1][:200])
        flash("Question added to this exam's question bank.", "success")
        return redirect(_bank_url(exam) + "#add")
    return render_template("admin/questions.html", exam=exam, form={}, started=started, **_bank_context(db, exam))


TYPE_GROUPS = {"single": "One correct answer", "multiple": "Several correct answers", "text": "Written answer"}


def section_of(q):
    """The group a question is shown in: its Section (Quantitative, Verbal, ...) or else its type."""
    return q["section"] or TYPE_GROUPS.get(q["qtype"], "Other")


def _bank_context(db, exam):
    qs = _load_questions(exam["id"])
    groups = {}
    for q in qs:
        groups.setdefault(section_of(q), []).append(q)
    return {"questions": qs, "groups": sorted(groups.items(), key=lambda kv: kv[0].lower()),
            "stats": _bank_stats(db, exam), "sections": sorted({q["section"] for q in qs if q["section"]}, key=str.lower)}


def _any_attempts():
    return get_db().execute("SELECT 1 FROM attempts LIMIT 1").fetchone() is not None


def _bank_stats(db, exam):
    qs = bank.pool(db, exam["id"])
    by_type = dict(db.execute("SELECT qtype, COUNT(*) FROM questions WHERE exam_id=? GROUP BY qtype",
                              (exam["id"],)).fetchall())
    candidates = db.execute("SELECT COUNT(*) FROM candidates WHERE exam_id=?", (exam["id"],)).fetchone()[0]
    return {"total": len(qs), "single": by_type.get("single", 0), "multiple": by_type.get("multiple", 0),
            "text": by_type.get("text", 0), "candidates": candidates,
            "per_candidate": policy.values()["questions_per_candidate"]}


def _load_questions(exam_id):
    db = get_db()
    qs = [dict(q) for q in db.execute("SELECT * FROM questions WHERE exam_id=? ORDER BY position, id", (exam_id,))]
    by_id = {q["id"]: q for q in qs}
    for q in qs:
        q["options"] = []
    for o in db.execute("SELECT o.* FROM options o JOIN questions q ON q.id=o.question_id WHERE q.exam_id=? ORDER BY o.id",
                        (exam_id,)):
        by_id[o["question_id"]]["options"].append(dict(o))
    return qs


def _question_exam(q):
    """The exam a question belongs to (404 for questions of the old hidden shared bank)."""
    return _get_exam(q["exam_id"])


@bp.route("/questions/<int:qid>/edit", methods=["GET", "POST"])
@login_required("admin")
def question_edit(qid):
    db = get_db()
    q = db.execute("SELECT * FROM questions WHERE id=?", (qid,)).fetchone()
    if q is None:
        abort(404)
    exam = _question_exam(q)
    opts = db.execute("SELECT * FROM options WHERE question_id=? ORDER BY id", (qid,)).fetchall()
    if request.method == "POST":
        try:
            qtype, prompt, marks, new_opts = _parse_question(request.form.get("qtype"), request.form.get("prompt"),
                                                             request.form.get("marks"),
                                                             _options_from_textarea(request.form.get("options")))
        except ValueError as e:
            flash(str(e), "error")
            return redirect(url_for("admin.question_edit", qid=qid))
        with transaction(db):
            db.execute("UPDATE questions SET qtype=?, prompt=?, marks=?, section=? WHERE id=?",
                       (qtype, prompt, marks, _clean_section(request.form.get("section")), qid))
            old = [(o["body"], bool(o["is_correct"])) for o in opts]
            if old != [(t, bool(c)) for t, c in new_opts]:
                # Keep option ids stable when only the correct flag changed, so saved answers stay valid.
                if len(old) == len(new_opts) and all(o[0] == n[0] for o, n in zip(old, new_opts)):
                    for o, (_, c) in zip(opts, new_opts):
                        db.execute("UPDATE options SET is_correct=? WHERE id=?", (1 if c else 0, o["id"]))
                else:
                    db.execute("DELETE FROM options WHERE question_id=?", (qid,))
                    db.executemany("INSERT INTO options (question_id, body, is_correct) VALUES (?,?,?)",
                                   [(qid, t, 1 if c else 0) for t, c in new_opts])
        audit("question_edited", f"exam:{exam['id']}/q:{qid}",
              json.dumps({"before": [q["prompt"][:200], q["marks"], [(o["body"], o["is_correct"]) for o in opts]],
                          "after": [prompt[:200], marks, new_opts]}))
        _regrade_exam(exam["id"])
        flash("Question saved. Submitted results were re-graded.", "success")
        return redirect(_bank_url(exam))
    text = "\n".join(("*" if o["is_correct"] and q["qtype"] != "text" else "") + o["body"] for o in opts)
    return render_template("admin/question_edit.html", exam=exam, q=q, options_text=text,
                           started=_exam_started(exam["id"]), back=_bank_url(exam))


@bp.route("/questions/<int:qid>/delete", methods=["POST"])
@login_required("admin")
def question_delete(qid):
    db = get_db()
    q = db.execute("SELECT * FROM questions WHERE id=?", (qid,)).fetchone()
    if q is None:
        abort(404)
    exam = _question_exam(q)
    db.execute("DELETE FROM questions WHERE id=?", (qid,))
    audit("question_deleted", f"exam:{exam['id']}/q:{qid}", q["prompt"][:200])
    _regrade_exam(exam["id"])
    flash("Question deleted from this exam's question bank.", "success")
    return redirect(_bank_url(exam))


def _regrade_exam(exam_id):
    for (aid,) in get_db().execute("""SELECT a.id FROM attempts a JOIN candidates c ON c.id=a.candidate_id
                                      WHERE c.exam_id=? AND a.submitted_at IS NOT NULL""", (exam_id,)).fetchall():
        grade_attempt(aid)


QUESTION_CSV_SAMPLE = (
    "type,question,marks,options,answer\n"
    "single,What does HR stand for?,1,Human Resources|Hard Rules|High Reach,Human Resources\n"
    "multiple,Which of these are soft skills?,2,Communication|Typing speed|Teamwork|Excel macros,Communication|Teamwork\n"
    "text,Describe a time you resolved a conflict at work.,5,,\n"
    "text,Which year did the company start? (exact answer auto-graded),1,,2001\n"
)


OPTION_COLUMNS = [f"option {c}" for c in "abcdef"]


def parse_question_table(text):
    """Parse a question bank (CSV text). Two layouts are accepted:

    1. type, question, marks, options (separated by |), answer (option text, several separated by |)
    2. question, Option A ... Option F, correct (letter, several like "A,C"), marks (optional), type (optional)
       - the layout of the company's "Aptitude Test - upload format" sheet. Extra columns
       (Difficulty, Source no.) are ignored. A Section (or Category) column groups the questions.
    Returns (parsed_questions, errors). Nothing should be saved if errors is not empty.
    """
    reader = csv.DictReader(io.StringIO(text))
    headers = {(h or "").strip().lower() for h in (reader.fieldnames or [])}
    letter_layout = {"question", "option a", "option b", "correct"} <= headers
    if not letter_layout and not {"type", "question", "marks", "options", "answer"} <= headers:
        raise ValueError("The first row must be either 'type, question, marks, options, answer' or "
                         "'Question, Option A, Option B, ..., Correct, Marks' (download the sample).")
    parsed, errors = [], []
    for i, raw in enumerate(reader, start=2):
        row = {(k or "").strip().lower(): (v or "").strip() for k, v in raw.items() if k is not None}
        if not row.get("question"):
            if any(row.values()):
                errors.append(f"Row {i}: the question text is empty")
            continue
        try:
            if letter_layout:
                options = [row.get(c, "") for c in OPTION_COLUMNS]
                while options and not options[-1]:
                    options.pop()
                if any(not o for o in options):
                    raise ValueError("an option column in the middle is empty")
                letters = [x for x in re.split(r"[\s,;|/&]+", row["correct"].upper()) if x]
                if not letters:
                    raise ValueError("the Correct column is empty")
                correct = set()
                for L in letters:
                    if len(L) != 1 or not "A" <= L <= "F" or ord(L) - 65 >= len(options):
                        raise ValueError(f"correct answer '{L}' does not match an option column")
                    correct.add(ord(L) - 65)
                qtype = (row.get("type") or ("multiple" if len(correct) > 1 else "single")).lower()
                opts = [(o, idx in correct) for idx, o in enumerate(options)]
            else:
                qtype = row["type"].lower()
                options = [o.strip() for o in row["options"].split("|") if o.strip()]
                answers = [a.strip() for a in row["answer"].split("|") if a.strip()]
                if qtype == "text":
                    opts = [(a, True) for a in answers]
                else:
                    lower_opts = [o.lower() for o in options]
                    correct = set()
                    for a in answers:
                        if a.isdigit() and 1 <= int(a) <= len(options) and a.lower() not in lower_opts:
                            correct.add(int(a) - 1)
                        elif a.lower() in lower_opts:
                            correct.add(lower_opts.index(a.lower()))
                        else:
                            raise ValueError(f"answer '{a}' is not one of the options")
                    opts = [(o, idx in correct) for idx, o in enumerate(options)]
            section = row.get("section") or row.get("category") or row.get("topic") or ""
            parsed.append(_parse_question(qtype, row["question"], row.get("marks") or "1", opts)
                          + (_clean_section(section),))
        except ValueError as e:
            errors.append(f"Row {i}: {e}")
    return parsed, errors


@bp.route("/exams/<int:exam_id>/questions/import", methods=["POST"])
@login_required("admin")
def questions_import(exam_id):
    exam = _get_exam(exam_id)
    return _import_into_bank(exam, url_for("admin.questions", exam_id=exam_id))


def _import_into_bank(exam, back, f=None):
    f = f or request.files.get("file")
    if not f or not f.filename:
        flash("Choose an Excel or CSV file first.", "error")
        return redirect(back)
    try:
        text = _upload_as_csv_text(f)
    except ValueError as e:
        flash(str(e), "error")
        return redirect(back)
    try:
        parsed, errors = parse_question_table(text)
    except ValueError as e:
        flash(str(e), "error")
        return redirect(back)
    if errors:
        flash("Nothing was imported. Fix these rows: " + " | ".join(errors[:10]), "error")
    elif not parsed:
        flash("The file has no questions.", "error")
    else:
        db = get_db()
        known = bank.existing_prompts(db, exam["id"])
        added = 0
        with transaction(db):
            bid = exam["id"]
            unsorted = {bank._norm(r["prompt"]): r["id"] for r in db.execute(
                "SELECT id, prompt FROM questions WHERE exam_id=? AND section=''", (bid,))}
            for p in parsed:
                if bank.is_duplicate(db, p[1], bid, known):
                    # already in the bank: give it the file's section if it has none yet
                    qid = unsorted.get(bank._norm(p[1]))
                    if qid and len(p) > 4 and p[4]:
                        db.execute("UPDATE questions SET section=? WHERE id=?", (p[4], qid))
                    continue
                known.add(bank._norm(p[1]))
                _insert_question(db, bid, p)
                added += 1
        audit("questions_imported", f"exam:{bid}", f"{added} new of {len(parsed)} questions from {f.filename[:100]}")
        skipped = len(parsed) - added
        total, need = len(bank.pool(db, bid)), policy.values()["questions_per_candidate"]
        flash(f"Added {added} new question(s) to the question bank of \"{exam['title']}\""
              + (f"; {skipped} were already in it and were skipped" if skipped else "")
              + f". Each candidate of this exam gets {need} at random from these {total} questions."
              + (f" Add at least {need - total} more before inviting candidates." if total < need else ""),
              "success" if total >= need else "error")
    return redirect(back)


@bp.route("/questions-sample.csv")
@login_required()
def questions_sample():
    return Response(QUESTION_CSV_SAMPLE, mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=questions-sample.csv"})


# --- candidates ---
def _clean_person(name, email, profile="", company=""):
    name, email = " ".join((name or "").split())[:200], (email or "").strip().lower()[:254]
    profile, company = " ".join((profile or "").split())[:120], " ".join((company or "").split())[:120]
    if not name and not email:
        return None, None
    if not name or not EMAIL_RE.match(email):
        return None, f"'{name or '(no name)'}' / '{email or '(no email)'}': need a name and a valid email"
    return (name, email, profile, company), None


def _people_from_form(form):
    """The Name, Email, Profile and Company boxes of the add-candidates form (one person per row)."""
    people, errors = [], []
    names, emails = form.getlist("name"), form.getlist("email")
    profiles = form.getlist("profile") + [""] * len(names)
    companies = form.getlist("company") + [""] * len(names)
    for name, email, profile, company in zip(names, emails, profiles, companies):
        person, err = _clean_person(name, email, profile, company)
        if person:
            people.append(person)
        elif err:
            errors.append(err)
    return people, errors


def _people_from_table(text):
    """Rows from an Excel/CSV file with Name, Email, Profile and Company columns (any order, extra columns
    ignored; Profile and Company may be missing).
    Files without a header row, and old 'Name, email' lines, are read too."""
    rows = [[c.strip() for c in r] for r in csv.reader(io.StringIO(text))]
    rows = [r for r in rows if any(r)]
    if not rows:
        return [], []
    head = [c.lower() for c in rows[0]]
    name_col = next((i for i, h in enumerate(head) if h in ("name", "full name", "candidate name", "candidate")), None)
    email_col = next((i for i, h in enumerate(head) if h in ("email", "e-mail", "email id", "email address", "mail")), None)
    profile_col = next((i for i, h in enumerate(head) if h in ("profile", "role", "position", "job role", "designation",
                                                                 "job profile", "post")), None)
    company_col = next((i for i, h in enumerate(head) if h in ("company", "company name", "organisation",
                                                                 "organization", "employer")), None)
    people, errors = [], []
    if name_col is not None and email_col is not None:
        for n, r in enumerate(rows[1:], start=2):
            get = lambda i: r[i] if i is not None and i < len(r) else ""
            person, err = _clean_person(get(name_col), get(email_col), get(profile_col), get(company_col))
            if person:
                people.append(person)
            elif err:
                errors.append(f"row {n}: {err}")
        return people, errors
    for n, r in enumerate(rows, start=1):
        cells = [c for c in r if c]
        if n == 1 and cells and cells[0].lower() == "name":
            continue
        if len(cells) == 1 and "," in cells[0]:            # "Name, email" typed into one cell
            cells = [c.strip() for c in cells[0].rsplit(",", 1)]
        email = next((c for c in reversed(cells) if EMAIL_RE.match(c)), "")
        name = ", ".join(c for c in cells if c != email)
        person, err = _clean_person(name, email)
        if person:
            people.append(person)
        elif err:
            errors.append(f"row {n}: {err}")
    return people, errors


@bp.route("/candidates-template.xlsx")
@login_required()
def candidates_template():
    """Excel template: Name, Email, Profile, Company."""
    return _xlsx_response("candidates-template.xlsx", ["Name", "Email", "Profile", "Company"],
                          [["Asha Verma", "asha.verma@example.com", "Data Analyst", "Acme Technologies"],
                           ["Rahul Singh", "rahul.singh@example.com", "Sales Executive", "Acme Technologies"]])


def _xlsx_response(filename, header, rows):
    from openpyxl import Workbook
    from openpyxl.styles import Font
    wb = Workbook()
    ws = wb.active
    ws.append(header)
    for c in ws[1]:
        c.font = Font(bold=True)
    for r in rows:
        ws.append([csv_safe(v) for v in r])
    for i, col in enumerate(ws.columns, start=1):
        width = max(len(str(c.value or "")) for c in col) + 2
        ws.column_dimensions[col[0].column_letter].width = min(max(width, 12), 60)
    buf = io.BytesIO()
    wb.save(buf)
    return Response(buf.getvalue(), headers={"Content-Disposition": f"attachment; filename={filename}"},
                    mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")


@bp.route("/exams/<int:exam_id>/codes.xlsx", methods=["POST"])
@login_required()
def candidates_codes_xlsx(exam_id):
    """The access codes just created, as an Excel file with Name, Email, Access code and Start link columns."""
    exam = _get_exam(exam_id)
    ids = [int(x) for x in request.form.getlist("cid") if x.isdigit()][:5000]
    db = get_db()
    rows = []
    for cid in ids:
        c = db.execute("SELECT * FROM candidates WHERE id=? AND exam_id=?", (cid, exam_id)).fetchone()
        if c is not None:
            rows.append([c["name"], c["email"], c["profile"], c["company"], open_code(c["code_enc"]) or "",
                         mailer.start_link(), fmt_dt(c["expires_at"], seconds=False)])
    audit("codes_downloaded", f"exam:{exam_id}", f"{len(rows)} code(s)")
    return _xlsx_response(f"access-codes-{exam['id']}.xlsx", ["Name", "Email", "Profile", "Company", "Access code",
                                                              "Start link", "Code valid until"], rows)


@bp.route("/exams/<int:exam_id>/candidates", methods=["GET", "POST"])
@login_required()
def candidates(exam_id):
    exam = _get_exam(exam_id)
    db = get_db()
    new_codes = None
    if request.method == "POST":
        lines = request.form.get("people", "")
        people, errors = _people_from_form(request.form)
        f = request.files.get("file")
        if f and f.filename:
            try:
                more, errs = _people_from_table(_upload_as_csv_text(f))
            except ValueError as e:
                flash(str(e), "error")
                return redirect(url_for("admin.candidates", exam_id=exam_id))
            people += more
            errors += errs
        if lines.strip():
            more, errs = _people_from_table(lines)
            people += more
            errors += errs
        new_codes, skipped = [], []
        with transaction(db):
            for name, email, profile, company in people:
                if db.execute("SELECT 1 FROM candidates WHERE exam_id=? AND email=?", (exam_id, email)).fetchone():
                    skipped.append(email)
                    continue
                code = new_access_code()
                db.execute("INSERT INTO candidates (exam_id, name, email, profile, company, code_hash, code_hint,"
                           " code_enc, created_at, expires_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                           (exam_id, name, email, profile, company, hash_code(code), code[-2:], seal_code(code), now(),
                            now() + policy.access_window_seconds()))
                new_codes.append({"name": name, "email": email, "code": code,
                                  "id": db.execute("SELECT last_insert_rowid()").fetchone()[0]})
        if new_codes:
            audit("candidates_added", f"exam:{exam_id}", ", ".join(p["email"] for p in new_codes)[:2000])
            flash(f"Added {len(new_codes)} candidate(s).", "success")
            if mailer.is_configured():
                batch = [(db.execute("SELECT * FROM candidates WHERE exam_id=? AND email=?", (exam_id, p["email"])).fetchone(),
                          p["code"]) for p in new_codes]
                _report_emails(exam_id, *mailer.send_invitations(exam, batch))
            else:
                flash("Access codes were NOT emailed because email is not set up yet. Set it up once under "
                      "'Email settings' (top menu), then press 'Email codes to everyone not yet sent'.", "error")
        if skipped:
            flash("Already on this exam, skipped: " + ", ".join(skipped[:20]), "info")
        if errors:
            flash("Could not read " + "; ".join(errors[:10]), "error")
    finalize_expired(exam_id, grace=current_app.config["SUBMIT_GRACE_SECONDS"])
    rows = db.execute("""SELECT c.*, a.id AS attempt_id, a.submitted_at, a.started_at, a.score, a.max_score,
                         a.violations, a.risk_score FROM candidates c LEFT JOIN attempts a ON a.candidate_id=c.id
                         WHERE c.exam_id=? ORDER BY c.name""", (exam_id,)).fetchall()
    if new_codes:
        new_codes = _with_letters(exam, new_codes)
    return render_template("admin/candidates.html", exam=exam, rows=rows, new_codes=new_codes,
                           entry_url=mailer.start_link(), mail_ready=mailer.is_configured(), now=now())


def _report_emails(exam_id, sent, failed):
    if sent:
        audit("codes_emailed", f"exam:{exam_id}", ", ".join(sent)[:2000])
        flash(f"Access code emailed to {len(sent)} candidate(s): " + ", ".join(sent[:10])
              + (" …" if len(sent) > 10 else ""), "success")
    if failed:
        audit("codes_email_failed", f"exam:{exam_id}", "; ".join(f"{k}: {v}" for k, v in failed.items())[:2000])
        first = next(iter(failed.values()))
        flash(f"Could not email {len(failed)} candidate(s) ({', '.join(list(failed)[:5])}). Reason: {first}", "error")


def _code_for(cand):
    """The candidate's current code, creating a new one if it cannot be read back."""
    code = open_code(cand["code_enc"])
    if code is None:
        code = new_access_code()
        get_db().execute("UPDATE candidates SET code_hash=?, code_hint=?, code_enc=? WHERE id=?",
                         (hash_code(code), code[-2:], seal_code(code), cand["id"]))
        audit("code_regenerated", f"candidate:{cand['id']}", cand["email"] + " (old code could not be shown)")
    return code


@bp.route("/candidates/<int:cid>/email", methods=["POST"])
@login_required()
def candidate_email(cid):
    c = get_db().execute("SELECT * FROM candidates WHERE id=?", (cid,)).fetchone()
    if c is None:
        abort(404)
    exam = _get_exam(c["exam_id"])
    problem = None
    if get_db().execute("SELECT 1 FROM attempts WHERE candidate_id=?", (cid,)).fetchone():
        problem = f"{c['name']} has already started the test."
    elif c["invite_sent_at"] and c["expires_at"] and now() >= c["expires_at"]:
        problem = (f"{c['name']}'s 48 hours to start have passed, so the old code no longer works. "
                   "Press New code to give them a fresh code and 48 hours.")
    if problem:
        if request.headers.get("X-Requested-With") == "fetch":
            return jsonify({"sent": False, "error": problem})
        flash(problem, "error")
        return redirect(url_for("admin.candidates", exam_id=exam["id"]))
    sent, failed = mailer.send_invitations(exam, [(c, _code_for(c))])
    if request.headers.get("X-Requested-With") == "fetch":
        if sent:
            audit("codes_emailed", f"exam:{exam['id']}", c["email"])
        return jsonify({"sent": bool(sent), "error": failed.get(c["email"])})
    _report_emails(exam["id"], sent, failed)
    return redirect(url_for("admin.candidates", exam_id=exam["id"]))


@bp.route("/exams/<int:exam_id>/email-codes", methods=["POST"])
@login_required()
def exam_email_codes(exam_id):
    exam = _get_exam(exam_id)
    db = get_db()
    rows = db.execute("""SELECT c.* FROM candidates c LEFT JOIN attempts a ON a.candidate_id=c.id
                         WHERE c.exam_id=? AND c.invite_sent_at IS NULL AND a.id IS NULL""", (exam_id,)).fetchall()
    if not rows:
        flash("Everyone who has not started yet has already been emailed.", "info")
    else:
        _report_emails(exam_id, *mailer.send_invitations(exam, [(c, _code_for(c)) for c in rows]))
    return redirect(url_for("admin.candidates", exam_id=exam_id))


@bp.route("/email", methods=["GET", "POST"])
@login_required("admin")
def email_settings():
    if request.method == "POST":
        f = request.form
        values = {k: f.get(k, "") for k in mailer.FIELDS}
        for k in ("invite_subject", "reminder_subject"):
            values[k] = " ".join(values[k].split())[:200]
        if f.get("preset") in mailer.PRESETS:
            values.update(mailer.PRESETS[f["preset"]])
        if values["smtp_security"] not in ("starttls", "ssl", "none"):
            values["smtp_security"] = "starttls"
        if not values["smtp_port"].isdigit():
            values["smtp_port"] = "587"
        if values["from_address"] and not EMAIL_RE.match(values["from_address"]):
            flash("The 'From' address is not a valid email address.", "error")
            return redirect(url_for("admin.email_settings"))
        if values["public_url"] and not re.match(r"^https?://[^\s/]+", values["public_url"]):
            flash("The site address must start with https:// (or http://).", "error")
            return redirect(url_for("admin.email_settings"))
        mailer.save_settings(values, f.get("smtp_password") or None)
        audit("email_settings_saved", "email", values["smtp_host"])
        flash("Email settings saved.", "success")
        if f.get("action") == "test":
            to = f.get("test_to", "").strip() or values["from_address"]
            try:
                mailer.send_test(to)
                flash(f"Test email sent to {to}. Check that inbox (and the spam folder).", "success")
            except Exception as e:  # noqa: BLE001 - shown to HR as the reason
                flash("Test email failed: " + mailer._friendly(e), "error")
        return redirect(url_for("admin.email_settings"))
    s = mailer.get_settings()
    link = mailer.start_link(s)
    return render_template("admin/email.html", s=s, link=link, local=mailer.is_local_link(link))


@bp.route("/candidates/<int:cid>/details", methods=["POST"])
@login_required()
def candidate_details(cid):
    """Pop-up details for one candidate, with the access code (administrators and reviewers both send codes)."""
    db = get_db()
    r = db.execute("""SELECT c.*, a.id AS attempt_id, a.started_at, a.submitted_at, a.score, a.max_score,
                      a.violations, a.risk_score, a.ip_address FROM candidates c
                      LEFT JOIN attempts a ON a.candidate_id=c.id WHERE c.id=?""", (cid,)).fetchone()
    if r is None:
        abort(404)
    exam = _get_exam(r["exam_id"])
    is_admin = True                      # reviewers send codes too
    code = open_code(r["code_enc"])
    code_renewed = False
    if code is None:
        # Old hash-only code: replace it so HR can see it.
        code = new_access_code()
        db.execute("UPDATE candidates SET code_hash=?, code_hint=?, code_enc=? WHERE id=?",
                   (hash_code(code), code[-2:], seal_code(code), cid))
        audit("code_regenerated", f"candidate:{cid}", r["email"] + " (old code could not be shown)")
        code_renewed = True
    if code:
        audit("code_viewed", f"candidate:{cid}", r["email"])
    status = "Not started" if not r["attempt_id"] else ("Finished" if r["submitted_at"] else "In progress")
    pct = round(100 * r["score"] / r["max_score"], 1) if r["submitted_at"] and r["max_score"] else None
    return jsonify({
        "name": r["name"], "email": r["email"], "exam": exam["title"],
        "profile": r["profile"], "company": r["company"],
        "code": code, "code_hint": code[-2:] if code else r["code_hint"], "can_see_code": is_admin,
        "code_renewed": code_renewed,
        "start_link": mailer.start_link(),
        "invite_sent_at": r["invite_sent_at"], "invite_error": r["invite_error"] or None,
        "email_url": url_for("admin.candidate_email", cid=cid) if is_admin else None,
        "added_at": r["created_at"], "status": status,
        "expires_at": r["expires_at"], "expired": bool(r["expires_at"] and not r["attempt_id"] and now() >= r["expires_at"]),
        "reminders_sent": r["reminders_sent"],
        "started_at": r["started_at"], "submitted_at": r["submitted_at"],
        "score": pct, "result": (None if pct is None else ("Pass" if pct >= exam["pass_percent"] else "Fail")),
        "violations": r["violations"] if r["attempt_id"] else None,
        "max_violations": exam["max_violations"],
        "risk_score": r["risk_score"] if r["attempt_id"] else None,
        "ip_address": r["ip_address"] or None,
        "attempt_url": url_for("admin.attempt_view", attempt_id=r["attempt_id"]) if r["attempt_id"] else None,
    })


@bp.route("/candidates/<int:cid>/regenerate", methods=["POST"])
@login_required()
def candidate_regenerate(cid):
    db = get_db()
    c = db.execute("SELECT * FROM candidates WHERE id=?", (cid,)).fetchone()
    if c is None:
        abort(404)
    if db.execute("SELECT 1 FROM attempts WHERE candidate_id=?", (cid,)).fetchone():
        flash(f"{c['name']} has already started the test, so a new code is not needed.", "info")
        return redirect(url_for("admin.candidates", exam_id=c["exam_id"]))
    code = new_access_code()
    # a new code starts a fresh 48-hour window and a fresh set of reminders
    db.execute("UPDATE candidates SET code_hash=?, code_hint=?, code_enc=?, invite_sent_at=NULL, expires_at=?,"
               " reminders_sent=0, last_reminder_at=NULL WHERE id=?",
               (hash_code(code), code[-2:], seal_code(code), now() + policy.access_window_seconds(), cid))
    audit("code_regenerated", f"candidate:{cid}", c["email"])
    exam = _get_exam(c["exam_id"])
    ready = mailer.is_configured()
    if ready:
        c = db.execute("SELECT * FROM candidates WHERE id=?", (cid,)).fetchone()
        _report_emails(exam["id"], *mailer.send_invitations(exam, [(c, code)]))
    c = db.execute("SELECT * FROM candidates WHERE id=?", (cid,)).fetchone()
    return render_template("admin/candidates.html", exam=exam, rows=None,
                           new_codes=_with_letters(exam, [{"name": c["name"], "email": c["email"], "code": code,
                                                           "id": c["id"]}]),
                           entry_url=mailer.start_link(), single=True, mail_ready=ready)


def _with_letters(exam, new_codes):
    """Add the filled-in invitation email to each new code (for 'Copy invitation emails')."""
    db, s = get_db(), mailer.get_settings()
    link = mailer.start_link(s)
    for p in new_codes:
        c = db.execute("SELECT * FROM candidates WHERE id=?", (p["id"],)).fetchone()
        subject, text, _html = mailer.invitation(exam, c, p["code"], link, c["expires_at"], s["invite_subject"],
                                                 settings=s)
        p["profile"], p["company"] = c["profile"], c["company"]
        p["letter"] = f"To: {c['email']}\nSubject: {subject}\n\n{text}\n"
    return new_codes


@bp.route("/candidates/<int:cid>/delete", methods=["POST"])
@login_required("admin")
def candidate_delete(cid):
    db = get_db()
    c = db.execute("SELECT * FROM candidates WHERE id=?", (cid,)).fetchone()
    if c is None:
        abort(404)
    att = db.execute("SELECT id FROM attempts WHERE candidate_id=?", (cid,)).fetchone()
    db.execute("DELETE FROM candidates WHERE id=?", (cid,))
    if att:
        _delete_evidence_files(att["id"])
    audit("candidate_deleted", f"candidate:{cid}", c["email"])
    flash("Candidate and their data deleted.", "success")
    return redirect(url_for("admin.candidates", exam_id=c["exam_id"]))


# --- attempts: live, terminate, reset ---
def _get_attempt(attempt_id):
    row = get_db().execute("""SELECT a.*, c.name, c.email, c.exam_id, c.id AS cand_id FROM attempts a
                              JOIN candidates c ON c.id=a.candidate_id WHERE a.id=?""", (attempt_id,)).fetchone()
    if row is None:
        abort(404)
    return row


@bp.route("/exams/<int:exam_id>/live")
@login_required()
def live(exam_id):
    return render_template("admin/live.html", exam=_get_exam(exam_id))


@bp.route("/exams/<int:exam_id>/live.json")
@login_required()
def live_json(exam_id):
    _get_exam(exam_id)
    finalize_expired(exam_id, grace=current_app.config["SUBMIT_GRACE_SECONDS"])
    t = now()
    db = get_db()
    rows = db.execute("""
        SELECT a.id, c.name, c.email, a.started_at, a.deadline, a.last_heartbeat, a.violations, a.risk_score,
          a.question_order, a.live_status, e.max_violations,
          (SELECT COUNT(*) FROM answers an WHERE an.attempt_id=a.id) AS answered
        FROM attempts a JOIN candidates c ON c.id=a.candidate_id JOIN exams e ON e.id=c.exam_id
        WHERE c.exam_id=? AND a.submitted_at IS NULL ORDER BY a.risk_score DESC, c.name""", (exam_id,)).fetchall()
    gap = current_app.config["HEARTBEAT_GAP_SECONDS"]
    out = []
    for r in rows:
        events = db.execute("SELECT * FROM events WHERE attempt_id=? ORDER BY id", (r["id"],)).fetchall()
        incs = incidents(events, t)
        snaps = {k: db.execute("SELECT id, created_at FROM snapshots WHERE attempt_id=? AND kind=? ORDER BY id DESC LIMIT 1",
                               (r["id"], k)).fetchone() for k in ("webcam", "screen")}
        try:
            status = json.loads(r["live_status"] or "{}")
        except ValueError:
            status = {}
        out.append({
            "id": r["id"], "name": r["name"], "email": r["email"],
            "remaining": max(0, int(r["deadline"] - t)), "answered": r["answered"],
            "total": len(json.loads(r["question_order"] or "[]")), "question": status.get("question"),
            "violations": r["violations"], "max_violations": r["max_violations"],
            "risk": r["risk_score"], "band": risk_band(r["risk_score"]),
            "connected": t - r["last_heartbeat"] <= gap, "seen_ago": max(0, int(t - r["last_heartbeat"])),
            "status": status,
            "now": [{"label": i["label"], "for": int(i["seconds"] or 0)} for i in incs if i["status"] == "ongoing"],
            "recent": [{"label": i["label"], "ago": int(t - i["at"]),
                        "lasted": None if i["status"] != "ended" else round(i["seconds"] or 0),
                        "warning": i["strike"]} for i in incs[-5:][::-1]],
            "webcam": url_for("admin.evidence", snap_id=snaps["webcam"]["id"]) if snaps["webcam"] else "",
            "webcam_ago": int(t - snaps["webcam"]["created_at"]) if snaps["webcam"] else None,
            "screen": url_for("admin.evidence", snap_id=snaps["screen"]["id"]) if snaps["screen"] else "",
            "screen_ago": int(t - snaps["screen"]["created_at"]) if snaps["screen"] else None,
            "url": url_for("admin.attempt_view", attempt_id=r["id"]),
        })
    return jsonify(out)


@bp.route("/attempts/<int:attempt_id>/terminate", methods=["POST"])
@login_required("admin")  # only administrators may terminate
def attempt_terminate(attempt_id):
    att = _get_attempt(attempt_id)
    reason = request.form.get("reason", "").strip()[:300]
    if not reason:
        flash("Give a reason for terminating the exam.", "error")
    elif finalize_attempt(att, "terminated"):
        record_event(att, "terminated", f"by {g.admin['username']}: {reason}", enforce=False)
        audit("attempt_terminated", f"attempt:{attempt_id}", f"{att['email']}: {reason}")
        flash("Exam terminated and graded with the answers saved so far.", "success")
    return redirect(url_for("admin.attempt_view", attempt_id=attempt_id))


@bp.route("/attempts/<int:attempt_id>/reset", methods=["POST"])
@login_required("admin")
def attempt_reset(attempt_id):
    att = _get_attempt(attempt_id)
    reason = request.form.get("reason", "").strip()[:300]
    if not reason:
        flash("Give a reason for letting the candidate start again.", "error")
        return redirect(url_for("admin.attempt_view", attempt_id=attempt_id))
    db = get_db()
    summary = f"{att['email']}: score {att['score']}/{att['max_score']}, violations {att['violations']}; reason: {reason}"
    db.execute("DELETE FROM attempts WHERE id=?", (attempt_id,))
    _delete_evidence_files(attempt_id)
    audit("attempt_reset", f"attempt:{attempt_id}", summary)
    flash("Attempt deleted. The candidate can start again with the same code.", "success")
    return redirect(url_for("admin.candidates", exam_id=att["exam_id"]))


@bp.route("/attempts/<int:attempt_id>/unlock-device", methods=["POST"])
@login_required("admin")
def attempt_unlock_device(attempt_id):
    att = _get_attempt(attempt_id)
    get_db().execute("UPDATE attempts SET device_token_hash='' WHERE id=?", (attempt_id,))
    audit("attempt_device_unlocked", f"attempt:{attempt_id}", att["email"])
    flash("The candidate can continue on another computer once (time keeps running).", "success")
    return redirect(url_for("admin.attempt_view", attempt_id=attempt_id))


# --- results ---
def _results(exam_id):
    db = get_db()
    finalize_expired(exam_id, grace=current_app.config["SUBMIT_GRACE_SECONDS"])
    return db.execute("""SELECT a.*, c.name, c.email FROM attempts a JOIN candidates c ON c.id=a.candidate_id
                         WHERE c.exam_id=? ORDER BY (a.submitted_at IS NULL), a.score DESC, c.name""",
                      (exam_id,)).fetchall()


@bp.route("/exams/<int:exam_id>/results")
@login_required()
def results(exam_id):
    exam = _get_exam(exam_id)
    rows = _results(exam_id)
    names = {r["id"]: r for r in rows}
    pairs = [{**p, "a_row": names[p["a"]], "b_row": names[p["b"]]} for p in similarity_report(exam_id)
             if p["a"] in names and p["b"] in names]
    collusion = {p["a"] for p in pairs} | {p["b"] for p in pairs}
    return render_template("admin/results.html", exam=exam, rows=rows, pairs=pairs, collusion=collusion,
                           risk_band=risk_band)


@bp.route("/exams/<int:exam_id>/results.csv")
@login_required("admin")  # exports limited to administrators
def results_csv(exam_id):
    exam = _get_exam(exam_id)
    rows = _results(exam_id)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Name", "Email", "Status", "Score", "Max score", "Percent", "Result", "Violations", "Risk score",
                "Risk level", "HR review", "Started", "Submitted", "Minutes used", "Submit reason"])
    for r in rows:
        pct = round(100 * r["score"] / r["max_score"], 1) if r["max_score"] and r["score"] is not None else ""
        result = "" if pct == "" or r["needs_review"] else ("PASS" if pct >= exam["pass_percent"] else "FAIL")
        status = "in progress" if r["submitted_at"] is None else ("needs marking" if r["needs_review"] else "complete")
        fmt = lambda ts: datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else ""
        used = round(((r["submitted_at"] or now()) - r["started_at"]) / 60, 1)
        w.writerow([csv_safe(x) for x in (r["name"], r["email"], status, r["score"], r["max_score"], pct, result,
                                          r["violations"], r["risk_score"], risk_band(r["risk_score"]),
                                          r["review_status"], fmt(r["started_at"]), fmt(r["submitted_at"]), used,
                                          r["submit_reason"] or "")])
    audit("results_exported", f"exam:{exam_id}", f"{len(rows)} rows")
    safe = re.sub(r"[^A-Za-z0-9_-]+", "-", exam["title"])[:50] or "exam"
    return Response("﻿" + buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename=results-{safe}.csv"})


@bp.route("/attempts/<int:attempt_id>")
@login_required()
def attempt_view(attempt_id):
    att = _get_attempt(attempt_id)
    exam = _get_exam(att["exam_id"])
    db = get_db()
    qids = json.loads(att["question_order"])
    opt_order = json.loads(att["option_order"])
    qmap = {q["id"]: dict(q) for q in db.execute(
        f"SELECT * FROM questions WHERE id IN ({','.join('?' * len(qids))})", qids)} if qids else {}
    omap = {}
    if qids:
        for o in db.execute(f"SELECT * FROM options WHERE question_id IN ({','.join('?' * len(qids))})", qids):
            omap[o["id"]] = dict(o)
    answers = {a["question_id"]: a for a in db.execute("SELECT * FROM answers WHERE attempt_id=?", (attempt_id,))}
    items = []
    for n, qid in enumerate(qids, 1):
        q = qmap.get(qid)
        if q is None:
            continue
        a = answers.get(qid)
        resp = json.loads(a["response"]) if a else None
        ids = opt_order.get(str(qid), [])
        opts = [omap[i] for i in ids if i in omap] or [o for o in omap.values() if o["question_id"] == qid]
        items.append({"n": n, "q": q, "a": a, "resp": resp, "opts": opts,
                      "chosen": set(resp) if isinstance(resp, list) else set()})
    events = db.execute("SELECT * FROM events WHERE attempt_id=? ORDER BY id", (attempt_id,)).fetchall()
    snaps = db.execute("SELECT * FROM snapshots WHERE attempt_id=? ORDER BY id", (attempt_id,)).fetchall()
    incs = incidents(events, att["submitted_at"] or now())
    audit("evidence_viewed", f"attempt:{attempt_id}", att["email"])
    return render_template("admin/attempt.html", att=att, exam=exam, items=items, events=events, snaps=snaps,
                           incs=incs, summary=incident_summary(incs),
                           label=label, sev=SEVERITY_LABEL, chain_ok=verify_event_chain(attempt_id),
                           band=risk_band(att["risk_score"]), now=now())


@bp.route("/attempts/<int:attempt_id>/mark", methods=["POST"])
@login_required()
def attempt_mark(attempt_id):
    att = _get_attempt(attempt_id)
    if att["submitted_at"] is None:
        abort(409, description="Wait until the candidate has submitted.")
    db = get_db()
    qid = request.form.get("question_id", type=int)
    q = db.execute("SELECT * FROM questions WHERE id=?", (qid,)).fetchone()
    if q is None or qid not in json.loads(att["question_order"]):
        abort(404)
    try:
        marks = float(request.form.get("marks", ""))
    except ValueError:
        flash("Marks must be a number.", "error")
        return redirect(url_for("admin.attempt_view", attempt_id=attempt_id))
    if not 0 <= marks <= q["marks"]:
        flash(f"Marks must be between 0 and {q['marks']:g}.", "error")
        return redirect(url_for("admin.attempt_view", attempt_id=attempt_id))
    old = db.execute("SELECT awarded FROM answers WHERE attempt_id=? AND question_id=?", (attempt_id, qid)).fetchone()
    with transaction(db):
        if old is None:
            db.execute("INSERT INTO answers (attempt_id, question_id, response, awarded, manual, updated_at)"
                       " VALUES (?,?,?,?,1,?)", (attempt_id, qid, '""', marks, now()))
        else:
            db.execute("UPDATE answers SET awarded=?, manual=1 WHERE attempt_id=? AND question_id=?",
                       (marks, attempt_id, qid))
    grade_attempt(attempt_id)
    audit("marks_changed", f"attempt:{attempt_id}/q:{qid}",
          f"{att['email']}: {old['awarded'] if old else None} -> {marks}")
    flash("Marks saved.", "success")
    return redirect(url_for("admin.attempt_view", attempt_id=attempt_id) + f"#q{qid}")


@bp.route("/attempts/<int:attempt_id>/review", methods=["POST"])
@login_required()
def attempt_review(attempt_id):
    att = _get_attempt(attempt_id)
    status = request.form.get("status")
    if status not in ("pending", "cleared", "flagged", "disqualified"):
        abort(400)
    if status == "disqualified" and g.admin["role"] != "admin":
        abort(403, description="Only HR administrators can disqualify.")
    note = request.form.get("note", "").strip()[:2000]
    get_db().execute("UPDATE attempts SET review_status=?, review_note=?, reviewed_by=? WHERE id=?",
                     (status, note, g.admin["id"], attempt_id))
    audit("review_decision", f"attempt:{attempt_id}", f"{att['email']}: {att['review_status']} -> {status}; {note}")
    flash("Review decision saved.", "success")
    return redirect(url_for("admin.attempt_view", attempt_id=attempt_id))


# --- evidence ---
def _evidence_path(attempt_id, filename):
    base = os.path.realpath(current_app.config["EVIDENCE_DIR"])
    path = os.path.realpath(os.path.join(base, str(int(attempt_id)), filename))
    if not path.startswith(base + os.sep):
        abort(404)
    return path


@bp.route("/evidence/<int:snap_id>")
@login_required()
def evidence(snap_id):
    s = get_db().execute("SELECT * FROM snapshots WHERE id=?", (snap_id,)).fetchone()
    if s is None:
        abort(404)
    path = _evidence_path(s["attempt_id"], s["filename"])
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except FileNotFoundError:
        abort(404)
    if sha256_hex(data) != s["sha256"]:
        audit("evidence_tamper_detected", f"snapshot:{snap_id}")
        abort(409, description="This evidence file was modified after capture and cannot be trusted.")
    resp = Response(data, mimetype="image/jpeg")
    resp.headers["Cache-Control"] = "no-store"
    return resp


def _delete_evidence_files(attempt_id):
    d = os.path.join(current_app.config["EVIDENCE_DIR"], str(int(attempt_id)))
    if not os.path.isdir(d):
        return
    for name in os.listdir(d):
        p = os.path.join(d, name)
        try:
            size = os.path.getsize(p)
            with open(p, "r+b") as fh:            # overwrite before unlinking (best effort on SSDs)
                fh.write(b"\0" * size)
                fh.flush()
                os.fsync(fh.fileno())
            os.remove(p)
        except OSError:
            pass
    try:
        os.rmdir(d)
    except OSError:
        pass


def purge_old_evidence(days):
    """Evidence retention. Removes snapshots older than N days."""
    db = get_db()
    cutoff = now() - days * 86400
    old = db.execute("SELECT * FROM snapshots WHERE created_at < ?", (cutoff,)).fetchall()
    for s in old:
        p = _evidence_path(s["attempt_id"], s["filename"])
        try:
            size = os.path.getsize(p)
            with open(p, "r+b") as fh:
                fh.write(b"\0" * size)
            os.remove(p)
        except OSError:
            pass
    db.execute("DELETE FROM snapshots WHERE created_at < ?", (cutoff,))
    return len(old)


# --- users (RBAC) ---
@bp.route("/users", methods=["GET", "POST"])
@login_required("admin")
def users():
    db = get_db()
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        role = request.form.get("role")
        temp_pw = _temp_password()
        if role not in ("admin", "reviewer") or not re.fullmatch(r"[A-Za-z0-9_.@-]{3,64}", username):
            flash("Choose a role and a username of 3-64 letters or numbers.", "error")
        else:
            try:
                db.execute("INSERT INTO admins (username, password_hash, role, must_change_pw, temp_pw_enc, created_at)"
                           " VALUES (?,?,?,1,?,?)",
                           (username, generate_password_hash(temp_pw), role, seal_code(temp_pw), now()))
                audit("user_created", username, role)
                session["new_login"] = {"username": username, "password": temp_pw, "new": True}
            except sqlite3.IntegrityError:
                flash("That username is taken.", "error")
        return redirect(url_for("admin.users"))
    return render_template("admin/users.html", users=db.execute("SELECT * FROM admins ORDER BY username").fetchall(),
                           new_login=session.pop("new_login", None))


def _temp_password():
    """One-time password that is easy to read and type: no 0/O/1/l/I, upper, lower and digits."""
    upper, lower, digits = "ABCDEFGHJKLMNPQRSTUVWXYZ", "abcdefghijkmnopqrstuvwxyz", "23456789"
    chars = [secrets.choice(upper), secrets.choice(lower), secrets.choice(digits)]
    chars += [secrets.choice(upper + lower + digits) for _ in range(9)]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


@bp.route("/users/<int:uid>/details", methods=["POST"])
@login_required("admin")
def user_details(uid):
    """Pop-up details for one team member, including a one-time password not yet changed."""
    u = get_db().execute("SELECT * FROM admins WHERE id=?", (uid,)).fetchone()
    if u is None:
        abort(404)
    temp = open_code(u["temp_pw_enc"]) if u["must_change_pw"] else None
    if temp:
        audit("temp_password_viewed", u["username"])
    status = "Disabled" if not u["is_active"] else ("Locked" if u["locked_until"] > now() else "Active")
    return jsonify({"username": u["username"], "role": u["role"], "status": status, "twofa": bool(u["totp_secret"]),
                    "created_at": u["created_at"], "last_login_at": u["last_login_at"],
                    "last_login_ip": u["last_login_ip"], "failed_logins": u["failed_logins"],
                    "temp_password": temp, "login_url": url_for("admin.login", _external=True)})


@bp.route("/users/<int:uid>/update", methods=["POST"])
@login_required("admin")
def user_update(uid):
    db = get_db()
    u = db.execute("SELECT * FROM admins WHERE id=?", (uid,)).fetchone()
    if u is None:
        abort(404)
    action = request.form.get("action")
    if uid == g.admin["id"] and action in ("deactivate", "make_reviewer"):
        flash("You cannot remove your own administrator access.", "error")
        return redirect(url_for("admin.users"))
    if action == "deactivate":
        db.execute("UPDATE admins SET is_active=0 WHERE id=?", (uid,))
    elif action == "activate":
        db.execute("UPDATE admins SET is_active=1, failed_logins=0, locked_until=0 WHERE id=?", (uid,))
    elif action == "make_admin":
        db.execute("UPDATE admins SET role='admin' WHERE id=?", (uid,))
    elif action == "make_reviewer":
        db.execute("UPDATE admins SET role='reviewer' WHERE id=?", (uid,))
    elif action == "reset_2fa":
        db.execute("UPDATE admins SET totp_secret=NULL WHERE id=?", (uid,))
    elif action == "reset_password":
        if uid == g.admin["id"]:
            flash("Use My account to change your own password.", "error")
            return redirect(url_for("admin.users"))
        temp_pw = _temp_password()
        db.execute("UPDATE admins SET password_hash=?, must_change_pw=1, temp_pw_enc=?, failed_logins=0, locked_until=0"
                   " WHERE id=?", (generate_password_hash(temp_pw), seal_code(temp_pw), uid))
        audit("user_reset_password", u["username"])
        session["new_login"] = {"username": u["username"], "password": temp_pw, "new": False}
        return redirect(url_for("admin.users"))
    elif action == "delete":
        if uid == g.admin["id"]:
            flash("You cannot delete your own account.", "error")
            return redirect(url_for("admin.users"))
        if u["role"] == "admin" and db.execute(
                "SELECT COUNT(*) FROM admins WHERE role='admin' AND is_active=1 AND id<>?", (uid,)).fetchone()[0] == 0:
            flash("Keep at least one active administrator.", "error")
            return redirect(url_for("admin.users"))
        with transaction(db):
            db.execute("UPDATE attempts SET reviewed_by=NULL WHERE reviewed_by=?", (uid,))
            db.execute("DELETE FROM admins WHERE id=?", (uid,))
        audit("user_deleted", u["username"], u["role"])
        flash(f"{u['username']} was deleted.", "success")
        return redirect(url_for("admin.users"))
    else:
        abort(400)
    audit("user_" + action, u["username"])
    flash("User updated.", "success")
    return redirect(url_for("admin.users"))


# --- audit + maintenance ---
@bp.route("/audit")
@login_required("admin")
def audit_log():
    db = get_db()
    page = max(1, request.args.get("page", 1, type=int))
    rows = db.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 100 OFFSET ?", ((page - 1) * 100,)).fetchall()
    ok, bad = verify_audit_chain(db)
    suspicious = db.execute("""SELECT username, ip_address, COUNT(*) n FROM audit_log
                               WHERE action IN ('login_failed','login_2fa_failed','login_blocked_locked','permission_denied')
                               AND created_at > ? GROUP BY username, ip_address HAVING n >= 3 ORDER BY n DESC""",
                            (now() - 86400,)).fetchall()
    return render_template("admin/audit.html", rows=rows, ok=ok, bad=bad, page=page, suspicious=suspicious)


@bp.route("/maintenance", methods=["GET", "POST"])
@login_required("admin")
def maintenance():
    days = current_app.config["EVIDENCE_RETENTION_DAYS"]
    if request.method == "POST":
        if request.form.get("action") == "purge":
            n = purge_old_evidence(days)
            audit("evidence_purged", f"older than {days} days", f"{n} files")
            flash(f"Deleted {n} evidence image(s) older than {days} days.", "success")
        elif request.form.get("action") == "backup":
            path = make_backup()
            audit("backup_downloaded", os.path.basename(path))
            return send_file(path, as_attachment=True, download_name=os.path.basename(path))
        return redirect(url_for("admin.maintenance"))
    return render_template("admin/maintenance.html", days=days)


def make_backup():
    """Consistent online copy of the database."""
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    path = os.path.join(current_app.config["BACKUP_DIR"], f"secureexam-{stamp}.sqlite3")
    dst = sqlite3.connect(path)
    with dst:
        get_db().backup(dst)
    dst.close()
    os.chmod(path, 0o600)
    return path

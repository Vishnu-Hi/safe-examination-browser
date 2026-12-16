"""Emailing access codes to candidates over the company's SMTP server
(Gmail / Google Workspace, Outlook / Microsoft 365, or any other)."""
import smtplib
import ssl
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import formataddr, make_msgid

from flask import url_for

from .db import get_db
from . import policy
from .filters import fmt_dt
from .proctoring import CHEATING_RULES, SUSTAIN_NOTE
from .security import now, open_code, seal_code

FIELDS = ("smtp_host", "smtp_port", "smtp_security", "smtp_user", "from_address", "from_name", "public_url",
          "invite_subject", "reminder_subject", "company")
DEFAULT_INVITE_SUBJECT = "{company} | Online assessment for {role}: your access details"
DEFAULT_REMINDER_SUBJECT = "Reminder: {company} | Online assessment for {role} ({hours_left} hours left)"
OLD_DEFAULT_SUBJECTS = {"Your access code for the online test: {exam}":
                        DEFAULT_INVITE_SUBJECT,
                        "Reminder: please complete the online test {exam} ({hours_left} hours left)":
                        DEFAULT_REMINDER_SUBJECT}
PLACEHOLDERS = ("{name}", "{exam}", "{role}", "{profile}", "{company}", "{hours_left}", "{expires}")
IST = timezone(timedelta(hours=5, minutes=30), "IST")
PRESETS = {
    "gmail": {"smtp_host": "smtp.gmail.com", "smtp_port": "587", "smtp_security": "starttls"},
    "outlook": {"smtp_host": "smtp.office365.com", "smtp_port": "587", "smtp_security": "starttls"},
}


def get_settings():
    rows = get_db().execute("SELECT key, value FROM settings WHERE key LIKE 'mail.%'").fetchall()
    s = {r["key"][5:]: r["value"] for r in rows}
    s.setdefault("smtp_port", "587")
    s.setdefault("smtp_security", "starttls")
    for f in FIELDS:
        s.setdefault(f, "")
    for k, default in (("invite_subject", DEFAULT_INVITE_SUBJECT), ("reminder_subject", DEFAULT_REMINDER_SUBJECT)):
        s[k] = OLD_DEFAULT_SUBJECTS.get(s[k], s[k]) or default
    s["has_password"] = bool(s.get("smtp_password"))
    return s


def save_settings(values, password=None):
    db = get_db()
    for f in FIELDS:
        if f in values:
            db.execute("INSERT INTO settings (key, value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                       (f"mail.{f}", str(values[f]).strip()))
    if password:
        db.execute("INSERT INTO settings (key, value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                   ("mail.smtp_password", seal_code(password)))


def is_configured(s=None):
    s = s or get_settings()
    return bool(s["smtp_host"] and s["from_address"])


def start_link(s=None):
    """The address candidates open. Set 'public_url' when the site is reached through a
    domain; otherwise the address HR is using right now."""
    s = s or get_settings()
    if s.get("public_url"):
        return s["public_url"].rstrip("/") + "/"
    return url_for("candidate.entry", _external=True)


def is_local_link(link):
    return "://localhost" in link or "://127." in link


class Mailer:
    """One SMTP connection reused for a batch of emails."""

    def __init__(self, s=None):
        self.s = s or get_settings()
        self.conn = None

    def __enter__(self):
        s = self.s
        if not is_configured(s):
            raise RuntimeError("Email is not set up yet. Open 'Email settings' and fill it in.")
        password = open_code(s.get("smtp_password", "")) if s.get("smtp_password") else None
        if s["smtp_user"] and not password:
            raise RuntimeError("No app password is saved. Open 'Email settings', paste the app password and save.")
        host, port, sec = s["smtp_host"], int(s["smtp_port"] or 587), s["smtp_security"]
        try:
            self._connect(host, port, sec)
        except (OSError, smtplib.SMTPException):
            if sec != "starttls" or port != 587:
                raise
            # Some networks and antivirus programs break port 587; the same servers accept SSL on 465.
            self._connect(host, 465, "ssl")
        if s["smtp_user"] and password:
            self._login(s["smtp_user"], password)
        return self

    def _login(self, user, password):
        """Log in with one method only. smtplib.login() falls back to a second method after
        a rejected password, but Gmail hangs up first, which hides the real reason."""
        c = self.conn
        c.ehlo_or_helo_if_needed()
        if "plain" not in c.esmtp_features.get("auth", "").lower():
            c.login(user, password)
            return
        c.user, c.password = user, password
        try:
            c.auth("PLAIN", c.auth_plain)
        except smtplib.SMTPServerDisconnected as e:
            raise smtplib.SMTPAuthenticationError(535, b"Username and Password not accepted") from e

    def _connect(self, host, port, sec):
        ctx = ssl.create_default_context()
        if sec == "ssl":
            self.conn = smtplib.SMTP_SSL(host, port, timeout=20, context=ctx)
        else:
            self.conn = smtplib.SMTP(host, port, timeout=20)
            self.conn.ehlo()
            if sec == "starttls":
                self.conn.starttls(context=ctx)
                self.conn.ehlo()

    def __exit__(self, *exc):
        try:
            self.conn.quit()
        except Exception:  # noqa: BLE001 - closing a broken connection
            pass

    def send(self, to, subject, text, html=None):
        msg = EmailMessage()
        msg["From"] = formataddr((self.s["from_name"] or "HR", self.s["from_address"]))
        msg["To"] = to
        msg["Subject"] = subject
        msg["Message-ID"] = make_msgid()
        msg.set_content(text)
        if html:
            msg.add_alternative(html, subtype="html")
        self.conn.send_message(msg)


def details(exam, cand, settings=None):
    """The values that fill the {placeholders}: the candidate's own Profile and Company, falling back to
    the test name and the company name in Email settings when HR left them empty."""
    s = settings if settings is not None else get_settings()
    keys = cand.keys() if hasattr(cand, "keys") else cand
    profile = (cand["profile"] if "profile" in keys else "") or exam["title"]
    company = (cand["company"] if "company" in keys else "") or s.get("company") or s.get("from_name") or "our company"
    return profile, company


def ist(ts):
    """(date, time) in Indian Standard Time, e.g. ('18 Dec 2026', '02:30 PM')."""
    d = datetime.fromtimestamp(float(ts), IST)
    return d.strftime("%d %b %Y"), d.strftime("%I:%M %p")


def subject_for(template, exam, cand, expires_at=None, settings=None):
    """Fill the HR-written subject line. Unknown {words} are left as typed."""
    left = max(0, int(((expires_at or 0) - now()) // 3600)) if expires_at else ""
    profile, company = details(exam, cand, settings)
    out = (template.replace("{name}", cand["name"]).replace("{exam}", exam["title"])
           .replace("{role}", profile).replace("{profile}", profile).replace("{company}", company)
           .replace("{hours_left}", str(left)).replace("{expires}", fmt_dt(expires_at, seconds=False) if expires_at else ""))
    return " ".join(out.split())[:200]


def _esc(v):
    return str(v).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def invitation(exam, cand, code, link, expires_at=None, subject_template=None, reminder=False, settings=None):
    """The invitation email (HR's standard wording), every {placeholder} filled from the site."""
    s = settings if settings is not None else get_settings()
    hours = policy.access_window_seconds() // 3600
    profile, company = details(exam, cand, s)
    max_v = exam["max_violations"] if "max_violations" in exam.keys() and exam["max_violations"] else 3
    if expires_at:
        d, t = ist(expires_at)
        deadline = f"{d}, {t} IST (link valid for {hours} hours)"
    else:
        deadline = f"within {hours} hours of this email"
    reminder_line = ("This is a reminder: you have not started your online assessment yet. "
                     "Your access code stops working at the deadline below.") if reminder else ""
    prepare = ["A working webcam and microphone",
               "A single screen (please disconnect any extra monitors)",
               "A stable internet connection and a quiet, well-lit room"]
    guidelines = [
        "The assessment runs in full screen and is monitored. You will be asked to share your entire screen.",
        "Switching windows or tabs, copying content, talking, or having another person in view will be recorded as "
        f"a violation. After {max_v} violations, the assessment is submitted automatically.",
        "Using AI tools (such as ChatGPT etc) or any other outside help is not permitted and will lead to "
        "disqualification.",
        "Once started, the timer cannot be paused, so please begin only when you are ready.",
    ]
    actions_intro = (f"Each of the following counts as cheating and gives a warning. Please do not attempt any of "
                     f"them: after {max_v} warnings the assessment is submitted automatically. {SUSTAIN_NOTE}")
    actions = [r[0] for r in CHEATING_RULES]
    steps = [f"Open this link in Google Chrome or Microsoft Edge on a laptop or desktop: {link}",
             f"Enter your personal access code: {code}",
             "Keep one government ID ready (Aadhaar, PAN or Voter ID). You will be asked to photograph it before "
             "you begin."]

    lines = [f"Dear {cand['name']},", ""]
    if reminder_line:
        lines += [reminder_line, ""]
    lines += [f"Thank you for your interest in the {profile} position at {company}. As the next step in our "
              "selection process, we invite you to take an online assessment.", "",
              f"Assessment: {exam['title']}", f"Duration: {exam['duration_minutes']} minutes",
              f"Complete by: {deadline}", "", "How to start"]
    lines += [f"{i}. {x}" for i, x in enumerate(steps, 1)]
    lines += ["", "Before you begin, please make sure you have"] + [f"- {x}" for x in prepare]
    lines += ["", "Assessment guidelines"] + [f"- {x}" for x in guidelines]
    lines += ["", "Actions recorded as cheating", actions_intro] + [f"- {x}" for x in actions]
    lines += ["", "Your access code is personal. Please do not share it.", "",
              "If you face any technical issue, feel free to reach HR Team before your deadline.", "",
              "We wish you the very best.", "", "Warm regards,", "Team HR", company]
    text = "\n".join(lines)

    li = lambda items: "".join(f"<li>{_esc(x)}</li>" for x in items)
    html = (f"<p>Dear {_esc(cand['name'])},</p>"
            + (f"<p><b>{_esc(reminder_line)}</b></p>" if reminder_line else "")
            + f"<p>Thank you for your interest in the {_esc(profile)} position at {_esc(company)}. As the next step in "
            "our selection process, we invite you to take an online assessment.</p>"
            f"<p><b>Assessment:</b> {_esc(exam['title'])}<br><b>Duration:</b> {_esc(exam['duration_minutes'])} minutes"
            f"<br><b>Complete by:</b> {_esc(deadline)}</p>"
            "<p><b>How to start</b></p><ol>"
            f"<li>Open this link in Google Chrome or Microsoft Edge on a laptop or desktop: "
            f"<a href=\"{_esc(link)}\">{_esc(link)}</a></li>"
            f"<li>Enter your personal access code: <b style=\"font-family:Consolas,monospace;font-size:18px;"
            f"letter-spacing:2px\">{_esc(code)}</b></li><li>{_esc(steps[2])}</li></ol>"
            f"<p><b>Before you begin, please make sure you have</b></p><ul>{li(prepare)}</ul>"
            f"<p><b>Assessment guidelines</b></p><ul>{li(guidelines)}</ul>"
            f"<p><b>Actions recorded as cheating</b><br>{_esc(actions_intro)}</p><ul>{li(actions)}</ul>"
            "<p>Your access code is personal. Please do not share it.</p>"
            "<p>If you face any technical issue, feel free to reach HR Team before your deadline.</p>"
            "<p>We wish you the very best.</p>"
            f"<p>Warm regards,<br>Team HR<br>{_esc(company)}</p>")
    template = subject_template or (DEFAULT_REMINDER_SUBJECT if reminder else DEFAULT_INVITE_SUBJECT)
    return subject_for(template, exam, cand, expires_at, s), text, html


def send_invitations(exam, people):
    """people: list of (candidate_row, code). Returns (sent_emails, {email: error})."""
    s = get_settings()
    link = start_link(s)
    db = get_db()
    sent, failed = [], {}
    try:
        with Mailer(s) as m:
            for cand, code in people:
                expires = cand["expires_at"]
                if not cand["invite_sent_at"]:          # the 48 hours start when the code is first sent
                    expires = now() + policy.access_window_seconds()
                subject, text, html = invitation(exam, cand, code, link, expires, s["invite_subject"], settings=s)
                try:
                    m.send(cand["email"], subject, text, html)
                    db.execute("UPDATE candidates SET invite_sent_at=?, invite_error='', expires_at=? WHERE id=?",
                               (now(), expires, cand["id"]))
                    sent.append(cand["email"])
                except smtplib.SMTPException as e:
                    failed[cand["email"]] = _friendly(e)
                    db.execute("UPDATE candidates SET invite_error=? WHERE id=?", (failed[cand["email"]], cand["id"]))
    except (OSError, smtplib.SMTPException, RuntimeError, ValueError) as e:
        err = _friendly(e)
        for cand, _code in people:
            if cand["email"] not in sent:
                failed[cand["email"]] = err
                db.execute("UPDATE candidates SET invite_error=? WHERE id=?", (err, cand["id"]))
    db.commit()
    return sent, failed


def due_reminders(db, t=None):
    """Candidates who were emailed, have not started, whose code is still valid, and whose next
    12-hourly reminder (12 h, 24 h, 36 h after the code was sent) is due."""
    t = t or now()
    every, window = policy.reminder_every_seconds(), policy.access_window_seconds()
    rows = db.execute("""SELECT c.* FROM candidates c LEFT JOIN attempts a ON a.candidate_id=c.id
                         JOIN exams e ON e.id=c.exam_id
                         WHERE a.id IS NULL AND c.invite_sent_at IS NOT NULL AND c.expires_at > ? AND e.is_bank=0""",
                      (t,)).fetchall()
    due = []
    for c in rows:
        start = c["expires_at"] - window                     # when the 48 hours began
        should_have = min(int((t - start) // every), int(window // every) - 1)   # 12h->1, 24h->2, 36h->3
        if should_have > c["reminders_sent"]:
            due.append((c, should_have))
    return due


def send_reminders():
    """Send every reminder that is due. Safe to call often: each reminder is sent once."""
    s = get_settings()
    if not is_configured(s):
        return 0
    db = get_db()
    due = due_reminders(db)
    if not due:
        return 0
    link, sent = start_link(s), 0
    try:
        with Mailer(s) as m:
            for c, number in due:
                # claim first so two runs can't both send it
                cur = db.execute("UPDATE candidates SET reminders_sent=?, last_reminder_at=? "
                                 "WHERE id=? AND reminders_sent=?", (number, now(), c["id"], c["reminders_sent"]))
                db.commit()
                if cur.rowcount == 0:
                    continue
                code = open_code(c["code_enc"])
                exam = db.execute("SELECT * FROM exams WHERE id=?", (c["exam_id"],)).fetchone()
                if not code or exam is None:
                    continue
                subject, text, html = invitation(exam, c, code, link, c["expires_at"], s["reminder_subject"],
                                                 reminder=True, settings=s)
                try:
                    m.send(c["email"], subject, text, html)
                    sent += 1
                    _log("reminder_sent", f"candidate:{c['id']}", f"{c['email']} (reminder {number})")
                except smtplib.SMTPException as e:      # give it back so the next run tries again
                    db.execute("UPDATE candidates SET invite_error=?, reminders_sent=? WHERE id=?",
                               (_friendly(e), c["reminders_sent"], c["id"]))
    except (OSError, smtplib.SMTPException, RuntimeError, ValueError) as e:
        _log("reminder_failed", "email", _friendly(e))
    db.commit()
    return sent


def _log(action, target, detail):
    try:
        from .security import audit
        audit(action, target, detail)
    except Exception:            # logging must never stop an email run
        pass


def send_test(to):
    with Mailer() as m:
        m.send(to, "SecureExam test email", "Email from the exam site works. Candidates will receive their "
               "access codes like this.")


def _friendly(e):
    if isinstance(e, smtplib.SMTPAuthenticationError):
        return ("Gmail/Outlook refused the username or app password. Make a new app password while signed in "
                "to the sending account itself, paste it in Email settings and save. Your normal password won't work.")
    if isinstance(e, smtplib.SMTPServerDisconnected):
        return ("The email server closed the connection. Check that the app password is saved, or try "
                "Security 'SSL/TLS' with port 465 (some networks and antivirus programs block port 587).")
    if isinstance(e, smtplib.SMTPRecipientsRefused):
        return "The email server refused this address."
    if isinstance(e, (TimeoutError, ConnectionError, OSError)) and not isinstance(e, smtplib.SMTPException):
        return f"Could not reach the email server ({e.__class__.__name__}). Check the server name and port."
    return str(e)[:300] or e.__class__.__name__

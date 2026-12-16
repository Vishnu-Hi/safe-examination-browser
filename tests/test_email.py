"""Access codes are emailed to candidates through the company's SMTP server."""
import re
import socketserver
import threading
from email import message_from_bytes

import pytest
from conftest import CHROME_UA, local_only  # noqa: F401


class _SMTPHandler(socketserver.StreamRequestHandler):
    def handle(self):
        w = lambda s: self.wfile.write((s + "\r\n").encode())
        w("220 test ESMTP")
        while True:
            line = self.rfile.readline()
            if not line:
                return
            cmd = line.decode().strip().upper()
            if cmd.startswith("EHLO") or cmd.startswith("HELO"):
                w("250-test"); w("250 AUTH PLAIN LOGIN")
            elif cmd.startswith("AUTH"):
                if getattr(self.server, "reject", False):
                    w("535 5.7.8 Username and Password not accepted"); return     # Gmail hangs up
                w("235 ok")
            elif cmd.startswith("MAIL") or cmd.startswith("RCPT") or cmd.startswith("RSET") or cmd.startswith("NOOP"):
                w("250 ok")
            elif cmd == "DATA":
                w("354 go")
                data = b""
                while True:
                    l2 = self.rfile.readline()
                    if l2 in (b".\r\n", b".\n", b""):
                        break
                    data += l2[1:] if l2.startswith(b"..") else l2
                self.server.inbox.append(message_from_bytes(data))
                w("250 queued")
            elif cmd == "QUIT":
                w("221 bye"); return
            else:
                w("250 ok")


@pytest.fixture()
def smtp():
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _SMTPHandler)
    srv.inbox = []
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()


def _body(msg):
    part = msg.get_body(("plain",)) if hasattr(msg, "get_body") else None
    if part is None:
        for p in msg.walk():
            if p.get_content_type() == "text/plain":
                return p.get_payload(decode=True).decode()
    return part.get_payload(decode=True).decode()


def _setup_mail(h, admin, port, **extra):
    form = {"smtp_host": "127.0.0.1", "smtp_port": str(port), "smtp_security": "none", "smtp_user": "hr@acme.test",
            "smtp_password": "app-pass-123", "from_address": "hr@acme.test", "from_name": "Acme HR",
            "public_url": "https://exams.acme.test", "action": "save"}
    form.update(extra)
    r = h.post(admin, "/admin/email", form)
    assert r.status_code == 302


@local_only
def test_codes_are_emailed_and_work(h, app, smtp):
    admin = h.admin_client()
    _setup_mail(h, admin, smtp.server_address[1])
    assert b"app-pass-123" not in open(app.config["DATABASE"], "rb").read()        # stored encrypted
    eid = h.make_exam(admin)
    h.add_q(admin, eid, "single", "2+2?", "*4\n3")
    h.open_exam(admin, eid)
    r = h.post(admin, f"/admin/exams/{eid}/candidates", {"people": "Asha Verma, asha@example.com\nRahul, rahul@example.com"})
    assert b"emailed to 2 candidate" in r.data
    assert sorted(m["To"] for m in smtp.inbox) == ["asha@example.com", "rahul@example.com"]
    msg = next(m for m in smtp.inbox if m["To"] == "asha@example.com")
    text = _body(msg)
    assert "https://exams.acme.test/" in text and "Safe Exam" not in text
    code = re.search(r"access code: ([A-Z0-9]{10})", text).group(1)
    c = app.test_client()
    r = h.post(c, "/", {"code": code})
    assert r.status_code == 302 and "/exam" in r.headers["Location"]
    sent = h.db().execute("SELECT COUNT(*) FROM candidates WHERE invite_sent_at IS NOT NULL").fetchone()[0]
    assert sent == 2
    # resend from the pop-up
    cid = h.db().execute("SELECT id FROM candidates WHERE email='rahul@example.com'").fetchone()[0]
    r = h.post(admin, f"/admin/candidates/{cid}/email", headers={"X-Requested-With": "fetch"})
    assert r.get_json()["sent"] and len(smtp.inbox) == 3


def test_email_failure_is_reported_not_hidden(h, smtp):
    admin = h.admin_client()
    _setup_mail(h, admin, 1)                                        # nothing listens on port 1
    eid = h.make_exam(admin)
    r = h.post(admin, f"/admin/exams/{eid}/candidates", {"people": "Asha, asha@example.com"})
    assert b"Could not email 1 candidate" in r.data
    row = h.db().execute("SELECT invite_sent_at, invite_error FROM candidates").fetchone()
    assert row[0] is None and row[1]
    assert b"Failed" in admin.get(f"/admin/exams/{eid}/candidates").data


def test_without_email_setup_hr_is_told(h):
    admin = h.admin_client()
    eid = h.make_exam(admin)
    r = h.post(admin, f"/admin/exams/{eid}/candidates", {"people": "Asha, asha@example.com"})
    assert b"NOT emailed" in r.data and b"Email settings" in r.data
    assert admin.get("/admin/email").status_code == 200


def test_missing_app_password_is_explained(h, smtp):
    admin = h.admin_client()
    _setup_mail(h, admin, smtp.server_address[1], smtp_password="")
    eid = h.make_exam(admin)
    r = h.post(admin, f"/admin/exams/{eid}/candidates", {"people": "Asha, asha@example.com"})
    assert b"No app password is saved" in r.data and not smtp.inbox


def test_wrong_app_password_is_reported_clearly(h, smtp):
    smtp.reject = True
    admin = h.admin_client()
    _setup_mail(h, admin, smtp.server_address[1])
    eid = h.make_exam(admin)
    r = h.post(admin, f"/admin/exams/{eid}/candidates", {"people": "Asha, asha@example.com"})
    assert b"refused the username or app password" in r.data


def test_reminders_every_12_hours_for_48_hours_with_custom_subjects(h, app, smtp):
    import time
    admin = h.admin_client()
    _setup_mail(h, admin, smtp.server_address[1], invite_subject="Test for {name}: {exam}",
                reminder_subject="Reminder {name}: {hours_left}h left for {exam}")
    eid = h.make_exam(admin)
    h.add_q(admin, eid, "single", "2+2?", "*4\n3")
    r = h.post(admin, f"/admin/exams/{eid}/candidates",
               {"name": ["Asha Verma", "Rahul Singh"], "email": ["asha@example.com", "rahul@example.com"]})
    assert r.status_code == 200 and len(smtp.inbox) == 2
    assert smtp.inbox[0]["Subject"] == "Test for Asha Verma: Aptitude"
    assert "48 hours" in _body(smtp.inbox[0]) and "Aadhaar" in _body(smtp.inbox[0])
    db = h.db()
    rahul_code = re.search(r"access code: ([A-Z0-9]{10})", _body(smtp.inbox[1])).group(1)
    h.start(h.candidate(rahul_code))                                # Rahul started: no reminders for him
    from examapp import mailer

    def run_at(hours):
        sent_at = time.time() - hours * 3600
        db.execute("UPDATE candidates SET invite_sent_at=?, expires_at=?", (sent_at, sent_at + 48 * 3600))
        db.commit()
        with app.app_context():
            return mailer.send_reminders()
    assert run_at(1) == 0
    assert run_at(12.1) == 1 and run_at(12.5) == 0                   # once per 12 hours, never twice
    assert smtp.inbox[-1]["To"] == "asha@example.com"
    assert smtp.inbox[-1]["Subject"] == "Reminder Asha Verma: 35h left for Aptitude"
    assert run_at(24.1) == 1 and run_at(36.1) == 1
    assert run_at(47) == 0 and run_at(49) == 0                       # 3 reminders, none after 48 hours
    assert db.execute("SELECT reminders_sent FROM candidates WHERE email='asha@example.com'").fetchone()[0] == 3
    assert len(smtp.inbox) == 5
    # the window passed: resending the old code is refused, a new code gives 48 fresh hours
    cid = db.execute("SELECT id FROM candidates WHERE email='asha@example.com'").fetchone()[0]
    from conftest import csrf_of
    r = admin.post(f"/admin/candidates/{cid}/email",
                   headers={"X-CSRF-Token": csrf_of(admin), "X-Requested-With": "fetch"})
    assert r.get_json()["sent"] is False and "48 hours" in r.get_json()["error"]
    h.post(admin, f"/admin/candidates/{cid}/regenerate")
    assert len(smtp.inbox) == 6
    with app.app_context():
        assert mailer.send_reminders() == 0
    row = db.execute("SELECT reminders_sent, expires_at FROM candidates WHERE id=?", (cid,)).fetchone()
    assert row[0] == 0 and row[1] > time.time() + 47 * 3600


def test_reviewer_adds_candidates_and_emails_codes(h, app, smtp):
    admin = h.admin_client()
    _setup_mail(h, admin, smtp.server_address[1])
    eid = h.make_exam(admin)
    h.add_q(admin, eid, "single", "2+2?", "*4\n3")
    rev = h.admin_client("rita", "Reviewer123", role="reviewer")
    page = rev.get(f"/admin/exams/{eid}/candidates").data.decode()
    assert "Add candidates" in page and 'name="name"' in page and 'name="email"' in page
    r = h.post(rev, f"/admin/exams/{eid}/candidates", {"name": ["Asha Verma"], "email": ["asha@example.com"]})
    assert r.status_code == 200 and len(smtp.inbox) == 1
    cid = h.db().execute("SELECT id FROM candidates").fetchone()[0]
    assert h.post(rev, f"/admin/candidates/{cid}/email").status_code == 302 and len(smtp.inbox) == 2
    assert h.post(rev, f"/admin/candidates/{cid}/regenerate").status_code == 200 and len(smtp.inbox) == 3
    assert h.post(rev, f"/admin/candidates/{cid}/delete").status_code == 403         # delete stays admin-only
    assert h.post(rev, "/admin/email", {"smtp_host": "x"}).status_code == 403       # so do email settings


def test_invitation_uses_hr_template_with_profile_company_and_cheating_list(h, app, smtp):
    from examapp.proctoring import CHEATING_RULES
    admin = h.admin_client()
    _setup_mail(h, admin, smtp.server_address[1], company="Default Co")
    eid = h.make_exam(admin)
    h.add_q(admin, eid, "single", "2+2?", "*4\n3")
    r = h.post(admin, f"/admin/exams/{eid}/candidates",
               {"name": ["Asha Verma", "Rahul"], "email": ["asha@example.com", "rahul@example.com"],
                "profile": ["Data Analyst", ""], "company": ["Acme Technologies", ""]})
    assert b"emailed to 2 candidate" in r.data
    msg = next(m for m in smtp.inbox if m["To"] == "asha@example.com")
    assert msg["Subject"] == "Acme Technologies | Online assessment for Data Analyst: your access details"
    text = _body(msg).replace("\r\n", "\n")
    for part in ("Dear Asha Verma,", "Thank you for your interest in the Data Analyst position at Acme Technologies.",
                 "Assessment: Aptitude", "Duration: 30 minutes", " IST (link valid for 48 hours)",
                 "1. Open this link in Google Chrome or Microsoft Edge on a laptop or desktop: https://exams.acme.test/",
                 "2. Enter your personal access code: ",
                 "3. Keep one government ID ready (Aadhaar, PAN or Voter ID).",
                 "- A single screen (please disconnect any extra monitors)",
                 "- Using AI tools (such as ChatGPT etc) or any other outside help is not permitted",
                 "Your access code is personal. Please do not share it.",
                 "feel free to reach HR Team before your deadline.", "Warm regards,\nTeam HR\nAcme Technologies"):
        assert part in text, part
    assert all(r[0] in text for r in CHEATING_RULES) and "{" not in text
    assert re.search(r"Complete by: \d\d [A-Z][a-z]{2} \d{4}, \d\d:\d\d [AP]M IST", text)
    # no Profile/Company typed: the test name and the company from Email settings are used
    other = next(m for m in smtp.inbox if m["To"] == "rahul@example.com")
    assert other["Subject"] == "Default Co | Online assessment for Aptitude: your access details"
    assert "interest in the Aptitude position at Default Co." in _body(other)
    # the pasted email still logs the candidate in
    code = re.search(r"access code: ([A-Z0-9]{10})", text).group(1)
    assert h.post(app.test_client(), "/", {"code": text}).status_code == 302
    assert code

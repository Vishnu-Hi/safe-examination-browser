"""Command-line helpers:  flask --app examapp <command>"""
import click
from werkzeug.security import generate_password_hash

from .db import get_db, transaction
from .security import now


def register_cli(app):
    @app.cli.command("create-admin")
    @click.argument("username")
    @click.option("--role", type=click.Choice(["admin", "reviewer"]), default="admin")
    @click.password_option()
    def create_admin(username, role, password):
        """Create an HR user (use if you are locked out)."""
        get_db().execute("INSERT INTO admins (username, password_hash, role, created_at) VALUES (?,?,?,?)",
                         (username, generate_password_hash(password), role, now()))
        click.echo(f"Created {role} '{username}'.")

    @app.cli.command("unlock-admin")
    @click.argument("username")
    @click.option("--reset-2fa", is_flag=True)
    def unlock_admin(username, reset_2fa):
        """Clear a lockout (and optionally 2FA) for an HR user."""
        sql = "UPDATE admins SET failed_logins=0, locked_until=0, is_active=1" + (", totp_secret=NULL" if reset_2fa else "")
        n = get_db().execute(sql + " WHERE username=?", (username,)).rowcount
        click.echo("Done." if n else "No such user.")

    @app.cli.command("backup")
    def backup():
        """Write a consistent database backup to instance/backups."""
        from .admin import make_backup
        click.echo(make_backup())

    @app.cli.command("purge-evidence")
    @click.option("--days", type=int, default=None)
    def purge(days):
        """Delete evidence images older than the retention period."""
        from .admin import purge_old_evidence
        click.echo(f"Deleted {purge_old_evidence(days or app.config['EVIDENCE_RETENTION_DAYS'])} file(s).")

    @app.cli.command("import-bank")
    @click.argument("path", type=click.Path(exists=True, dir_okay=False))
    @click.option("--title", default="Aptitude Test", show_default=True)
    @click.option("--pass-percent", default=50.0, show_default=True)
    def import_bank(path, title, pass_percent):
        """Create an exam (closed, company rules applied) from an Excel/CSV question bank."""
        from .admin import _insert_question, _upload_as_csv_text, parse_question_table
        from .policy import values
        from .security import chain_hash, GENESIS

        class _F:
            filename = path

            def read(self):
                with open(path, "rb") as fh:
                    return fh.read()
        parsed, errors = parse_question_table(_upload_as_csv_text(_F()))
        if errors:
            raise click.ClickException("Nothing imported:\n" + "\n".join(errors))
        db = get_db()
        p = values()
        with transaction(db):
            cols = ["title", "instructions", "pass_percent", "created_at", *p.keys()]
            eid = db.execute(f"INSERT INTO exams ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})",
                             (title, "Answer all questions. Each question has one correct answer.", pass_percent,
                              now(), *p.values())).lastrowid
            from . import bank
            known, bid, added = bank.existing_prompts(db, eid), eid, 0
            for q in parsed:
                if bank.is_duplicate(db, q[1], bid, known):
                    continue
                known.add(bank._norm(q[1]))
                _insert_question(db, bid, q)
                added += 1
            row = db.execute("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
            prev, ts = (row["hash"] if row else GENESIS), now()
            detail = f"{added} new of {len(parsed)} questions from {path}"
            h = chain_hash(prev, None, "cli", "questions_imported", f"exam:{eid}", detail, "", ts)
            db.execute("INSERT INTO audit_log (admin_id, username, action, target, detail, ip_address, created_at, prev_hash, hash)"
                       " VALUES (NULL,'cli','questions_imported',?,?,'',?,?,?)", (f"exam:{eid}", detail, ts, prev, h))
        click.echo(f"Created exam #{eid} '{title}'; added {added} question(s) to its own question bank "
                   f"(closed; open it from the HR dashboard).")

    @app.cli.command("demo")
    def demo():
        """Create a sample exam with questions and one candidate."""
        from .security import hash_code, new_access_code, seal_code
        db = get_db()
        with transaction(db):
            eid = db.execute("""INSERT INTO exams (title, instructions, duration_minutes, pass_percent, max_violations,
                                 require_webcam, is_active, created_at) VALUES (?,?,?,?,?,?,1,?)""",
                             ("Demo aptitude test", "Answer every question. You cannot pause the timer.", 15, 60, 8, 1,
                              now())).lastrowid
            qs = [("single", "What is 15% of 200?", [("30", 1), ("15", 0), ("20", 0), ("35", 0)]),
                  ("single", "Which word is a synonym of 'diligent'?", [("Hard-working", 1), ("Lazy", 0), ("Careless", 0)]),
                  ("multiple", "Which of these are prime numbers?", [("2", 1), ("9", 0), ("11", 1), ("15", 0)]),
                  ("text", "In two sentences, why do you want this role?", [])]
            from . import bank
            bid = eid
            for i, (t, p, opts) in enumerate(qs, 1):
                if bank.is_duplicate(db, p, bid):
                    continue
                qid = db.execute("INSERT INTO questions (exam_id, qtype, prompt, marks, position) VALUES (?,?,?,?,?)",
                                 (bid, t, p, 2 if t != "single" else 1, i)).lastrowid
                db.executemany("INSERT INTO options (question_id, body, is_correct) VALUES (?,?,?)",
                               [(qid, b, c) for b, c in opts])
            code = new_access_code()
            db.execute("INSERT INTO candidates (exam_id, name, email, code_hash, code_hint, code_enc, created_at) VALUES (?,?,?,?,?,?,?)",
                       (eid, "Demo Candidate", "demo.candidate@example.com", hash_code(code), code[-2:], seal_code(code), now()))
        click.echo(f"Demo exam created. Candidate access code: {code}")

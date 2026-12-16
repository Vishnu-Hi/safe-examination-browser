"""SecureExam - secure online examination platform for HR teams."""
import os
import secrets
from datetime import timedelta

from flask import Flask, g, render_template, request, session

from . import db as dbmod
from .security import apply_security_headers, csrf_token, verify_csrf


def _load_secret(instance_path):
    env = os.environ.get("SECUREEXAM_SECRET_KEY")
    if env:
        return env
    path = os.path.join(instance_path, "secret_key")
    if not os.path.exists(path):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(secrets.token_hex(32))
    with open(path, encoding="utf-8") as fh:
        return fh.read().strip()


def _seed_admin(db):
    """Create the first HR account from environment settings.

    Used on hosts whose disk is wiped on restart, so HR can still sign in with
    the same password and authenticator code afterwards."""
    user = os.environ.get("SECUREEXAM_ADMIN_USER")
    pw = os.environ.get("SECUREEXAM_ADMIN_PASSWORD")
    if not user or not pw or db.execute("SELECT 1 FROM admins LIMIT 1").fetchone():
        return
    from werkzeug.security import generate_password_hash
    from .security import now
    db.execute("INSERT INTO admins (username, password_hash, role, totp_secret, created_at) VALUES (?,?, 'admin', ?, ?)",
               (user, generate_password_hash(pw), os.environ.get("SECUREEXAM_ADMIN_TOTP") or None, now()))
    db.commit()


def create_app(test_config=None):
    # On hosts with a read-only code folder (Vercel) point this at a writable place such as /tmp.
    app = Flask(__name__, instance_relative_config=True,
                instance_path=os.environ.get("SECUREEXAM_INSTANCE") or None)
    os.makedirs(app.instance_path, exist_ok=True)
    https = os.environ.get("SECUREEXAM_HTTPS", "0") == "1"
    app.config.update(
        DATABASE=os.path.join(app.instance_path, "secureexam.sqlite3"),
        EVIDENCE_DIR=os.path.join(app.instance_path, "evidence"),
        BACKUP_DIR=os.path.join(app.instance_path, "backups"),
        SESSION_COOKIE_HTTPONLY=True,
        # Strict drops the cookie when HR follows a link to the site, which logs them out.
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=https,
        SESSION_COOKIE_NAME="sx_session",
        PERMANENT_SESSION_LIFETIME=timedelta(hours=5),
        MAX_CONTENT_LENGTH=2 * 1024 * 1024,         # largest upload: one evidence image / CSV
        # HR sessions last 5 hours from sign-in, idle or not.
        ADMIN_SESSION_SECONDS=5 * 3600,
        HEARTBEAT_SECONDS=15,
        HEARTBEAT_GAP_SECONDS=45,
        SUBMIT_GRACE_SECONDS=10,                    # network latency allowance after the deadline
        EVIDENCE_RETENTION_DAYS=int(os.environ.get("SECUREEXAM_RETENTION_DAYS", "180")),
        TRUST_PROXY=os.environ.get("SECUREEXAM_TRUST_PROXY", "0") == "1",
        TEMPLATES_AUTO_RELOAD=False,
    )
    if test_config:
        app.config.update(test_config)
    if "SECRET_KEY" not in (test_config or {}):
        app.config["SECRET_KEY"] = _load_secret(app.instance_path)
    if app.config["TRUST_PROXY"]:
        from werkzeug.middleware.proxy_fix import ProxyFix
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    for d in (app.config["EVIDENCE_DIR"], app.config["BACKUP_DIR"]):
        os.makedirs(d, exist_ok=True)
    dbmod.init_db(app.config["DATABASE"])
    app.teardown_appcontext(dbmod.close_db)
    with app.app_context():
        _seed_admin(dbmod.get_db())
        from .policy import enforce_all
        from . import bank
        enforce_all(dbmod.get_db())
        bank.migrate(dbmod.get_db())
        bank.fill_sections(dbmod.get_db(), os.path.join(os.path.dirname(app.root_path), "question_bank",
                                                        "Aptitude-Test.xlsx"))

    @app.before_request
    def _before():
        g.csp_nonce = secrets.token_urlsafe(16)
        if not request.path.startswith("/static/"):
            verify_csrf()

    app.after_request(apply_security_headers)
    from .policy import values as exam_policy
    from .candidate import exam_state
    app.jinja_env.globals.update(csrf_token=csrf_token, csp_nonce=lambda: g.get("csp_nonce", ""),
                                 exam_policy=exam_policy, exam_state=exam_state)

    from .filters import register_filters
    register_filters(app)

    from .admin import bp as admin_bp
    from .candidate import bp as candidate_bp
    app.register_blueprint(admin_bp)
    app.register_blueprint(candidate_bp)

    from .cli import register_cli
    register_cli(app)

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(405)
    @app.errorhandler(413)
    @app.errorhandler(429)
    def _err(e):
        if request.path.startswith("/exam/api/"):
            return {"ok": False, "error": e.description}, e.code
        return render_template("error.html", error=e), e.code

    if not app.config.get("TESTING") and os.environ.get("SECUREEXAM_REMINDERS", "1") == "1":
        _start_reminders(app)
    return app


def _start_reminders(app, every=300):
    """Every 5 minutes, email the 12-hourly reminders to candidates who have not started yet."""
    import threading
    import time
    import logging

    def loop():
        time.sleep(20)
        while True:
            try:
                with app.app_context():
                    from .mailer import send_reminders
                    send_reminders()
            except Exception:
                logging.getLogger("secureexam").exception("reminder run failed")
            time.sleep(every)

    threading.Thread(target=loop, name="exam-reminders", daemon=True).start()

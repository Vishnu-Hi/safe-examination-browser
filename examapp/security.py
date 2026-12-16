"""Cross-cutting security helpers: CSRF, rate limiting, TOTP 2FA, security
headers, hash chains, audit logging and safe CSV output."""
import base64
import hashlib
import hmac
import secrets
import struct
import threading
import time
from collections import deque
from functools import wraps

from flask import abort, current_app, g, has_request_context, request, session

from .db import get_db, transaction

# utilities
CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"   # no 0/O/1/I to avoid typos


def now():
    return time.time()


def sha256_hex(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def new_access_code(length=10):
    """10 chars from a 32-symbol alphabet = 50 bits of entropy."""
    return "".join(secrets.choice(CODE_ALPHABET) for _ in range(length))


def normalize_code(code):
    return "".join(ch for ch in (code or "").upper() if ch in CODE_ALPHABET)


def hash_code(code):
    # Codes are high-entropy random secrets, so a keyed hash (pepper) is enough
    # and allows an indexed lookup. The pepper means a leaked DB alone is useless.
    pepper = current_app.config["SECRET_KEY"].encode()
    return hmac.new(pepper, normalize_code(code).encode(), hashlib.sha256).hexdigest()


def _code_keys():
    secret = current_app.config["SECRET_KEY"].encode()
    return (hmac.new(secret, b"access-code-encryption", hashlib.sha256).digest(),
            hmac.new(secret, b"access-code-mac", hashlib.sha256).digest())


def _keystream(key, nonce, n):
    out = hmac.new(key, nonce, hashlib.sha256).digest()
    i = 1
    while len(out) < n:
        out += hmac.new(key, nonce + i.to_bytes(4, "big"), hashlib.sha256).digest()
        i += 1
    return out[:n]


def seal_code(code):
    """Encrypt a short secret (access code, SMTP password) so the app can read it
    back later: HMAC-SHA256 keystream + MAC, keys derived from the secret key."""
    enc_key, mac_key = _code_keys()
    nonce = secrets.token_bytes(16)
    data = code.encode()
    ct = bytes(a ^ b for a, b in zip(data, _keystream(enc_key, nonce, len(data))))
    tag = hmac.new(mac_key, nonce + ct, hashlib.sha256).digest()[:16]
    return base64.urlsafe_b64encode(nonce + ct + tag).decode()


def open_code(token):
    """Decrypt a sealed value; None when missing or tampered with."""
    if not token:
        return None
    try:
        raw = base64.urlsafe_b64decode(token.encode())
    except (ValueError, TypeError):
        return None
    if len(raw) < 33:
        return None
    nonce, ct, tag = raw[:16], raw[16:-16], raw[-16:]
    enc_key, mac_key = _code_keys()
    if not hmac.compare_digest(tag, hmac.new(mac_key, nonce + ct, hashlib.sha256).digest()[:16]):
        return None
    try:
        return bytes(a ^ b for a, b in zip(ct, _keystream(enc_key, nonce, len(ct)))).decode()
    except UnicodeDecodeError:
        return None


def client_ip():
    # Only trust X-Forwarded-For when explicitly configured behind a proxy.
    if current_app.config.get("TRUST_PROXY"):
        fwd = request.headers.get("X-Forwarded-For", "")
        if fwd:
            return fwd.split(",")[0].strip()[:64]
    return (request.remote_addr or "")[:64]


# CSRF
def csrf_token():
    tok = session.get("_csrf")
    if not tok:
        tok = secrets.token_urlsafe(32)
        session["_csrf"] = tok
    return tok


def verify_csrf():
    """Called for every state-changing request (forms and JSON API)."""
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return
    sent = request.headers.get("X-CSRF-Token") or request.form.get("_csrf", "")
    expected = session.get("_csrf", "")
    if not expected or not sent or not hmac.compare_digest(sent, expected):
        abort(400, description="Your session expired or the form was stale. Reload the page and try again.")


# rate limiting
class RateLimiter:
    """Sliding-window limiter, in memory, thread safe. O(1) amortized per hit.

    Fine for a single-process deployment (the documented setup). For several
    worker processes put the same rules in the reverse proxy as well.
    """

    def __init__(self):
        self._hits = {}
        self._lock = threading.Lock()
        self._last_sweep = time.monotonic()

    def hit(self, key, limit, window):
        t = time.monotonic()
        with self._lock:
            q = self._hits.get(key)
            if q is None:
                q = self._hits[key] = deque()
            while q and q[0] <= t - window:
                q.popleft()
            allowed = len(q) < limit
            if allowed:
                q.append(t)
            if t - self._last_sweep > 300:            # drop idle keys
                self._hits = {k: v for k, v in self._hits.items() if v and v[-1] > t - 3600}
                self._last_sweep = t
            return allowed

    def reset(self):
        with self._lock:
            self._hits.clear()


limiter = RateLimiter()


def rate_limit(name, limit, window, key_func=None):
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            key = f"{name}:{key_func() if key_func else client_ip()}"
            if not limiter.hit(key, limit, window):
                g.rate_limited = True
                abort(429, description="Too many requests. Please wait a minute and try again.")
            return fn(*a, **kw)
        return wrapper
    return deco


# TOTP (RFC 6238)
def new_totp_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _hotp(secret, counter):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def totp_now(secret, at=None):
    return _hotp(secret, int((at or time.time()) // 30))


def verify_totp(secret, code, window=1):
    code = "".join(ch for ch in (code or "") if ch.isdigit())
    if len(code) != 6 or not secret:
        return False
    step = int(time.time() // 30)
    return any(hmac.compare_digest(_hotp(secret, step + d), code) for d in range(-window, window + 1))


def totp_uri(secret, username, issuer="SecureExam"):
    from urllib.parse import quote
    return f"otpauth://totp/{quote(issuer)}:{quote(username)}?secret={secret}&issuer={quote(issuer)}&digits=6&period=30"


# hash chains
GENESIS = "0" * 64


def chain_hash(prev_hash, *fields):
    payload = "\x1f".join([prev_hash, *[repr(f) if isinstance(f, float) else str(f) for f in fields]])
    return sha256_hex(payload)


def audit(action, target="", detail=""):
    """Append to the hash-chained administrator audit log."""
    db = get_db()
    admin = g.get("admin")
    with transaction(db):
        row = db.execute("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        prev = row["hash"] if row else GENESIS
        ts = now()
        admin_id = admin["id"] if admin else None
        username = admin["username"] if admin else ("-" if has_request_context() else "system")
        ip = client_ip() if has_request_context() else ""
        h = chain_hash(prev, admin_id, username, action, target, detail, ip, ts)
        db.execute(
            "INSERT INTO audit_log (admin_id, username, action, target, detail, ip_address, created_at, prev_hash, hash)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            (admin_id, username, action, str(target), str(detail)[:2000], ip, ts, prev, h))


def verify_audit_chain(db=None):
    """Returns (ok, first_bad_id)."""
    db = db or get_db()
    prev = GENESIS
    for r in db.execute("SELECT * FROM audit_log ORDER BY id"):
        expected = chain_hash(prev, r["admin_id"], r["username"], r["action"], r["target"],
                              r["detail"], r["ip_address"], r["created_at"])
        if r["prev_hash"] != prev or r["hash"] != expected:
            return False, r["id"]
        prev = r["hash"]
    return True, None


# CSV safety
def csv_safe(value):
    """Neutralise spreadsheet formula injection (=, +, -, @, tab, CR)."""
    if value is None:
        return ""
    s = str(value)
    if s and s[0] in "=+-@\t\r":
        return "'" + s
    return s


# headers
def apply_security_headers(resp):
    nonce = g.get("csp_nonce", "")
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        f"script-src 'self' 'nonce-{nonce}' 'wasm-unsafe-eval'; "
        "style-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; "
        "connect-src 'self'; worker-src 'self' blob:; font-src 'self'; "
        "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    )
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    resp.headers["Permissions-Policy"] = (
        "camera=(self), microphone=(self), display-capture=(self), geolocation=(), "
        "payment=(), usb=(), serial=(), hid=()")
    if current_app.config.get("SESSION_COOKIE_SECURE"):
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if not request.path.startswith("/static/"):
        resp.headers["Cache-Control"] = "no-store"
    return resp

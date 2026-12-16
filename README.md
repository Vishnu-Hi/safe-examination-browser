# SecureExam: secure online exams for HR

A Python (Flask) website where the HR team creates exams, invites candidates with one-time codes,
watches them live, and reviews scores plus anti-cheating evidence.

## Company exam rules (fixed for every test)

Set in `examapp/policy.py`; HR cannot switch them off in the dashboard:

- **24 questions** per candidate, drawn at random from the exam's question bank (the bank needs at least 24), in random order with shuffled options
- **35 minutes**, timed by the server
- **3 strikes**: every attempt to cheat (tab/app switch, leaving fullscreen, copy/paste, shortcuts, right-click,
  second monitor, camera covered, second person, etc.) is a violation; the 3rd one submits the exam automatically
  and sends it to HR. The candidate sees "Warning 1 of 3" and "Warning 2 of 3". "Face not visible" only shows a
  warning pop-up the first time; after that it counts as a violation. One act that fires several
  signals at once (Alt+Tab = focus lost + tab hidden + fullscreen exit) counts as one strike. Every cheating attempt counts, including
  more than one face, no face, looking away, talking, covering the camera and inactivity. Only network drops and
  system problems are logged without counting. Auto-submitted exams are flagged for HR review.
- **All browser anti-cheating features are mandatory**: Chrome or Edge on a computer, fullscreen, webcam AI with
  ID photo and face check, microphone, entire-screen sharing, second-monitor blocking, and everything
  else below. The exam cannot start until every check has passed, and the server re-checks this when it starts.
- **Access codes by email**: set up the company mailbox once under *Email settings*; codes are emailed automatically.

To change a rule, edit `examapp/policy.py` and restart.

## Start it (Windows)

1. Install Python 3.10 or newer from python.org (tick "Add Python to PATH").
2. Double-click **start_windows.bat**. The first run installs what it needs (about a minute).
3. Your browser opens `http://localhost:8000/admin`. Create the first HR administrator account,
   then set up two-factor authentication with an authenticator app on your phone.

Mac/Linux: `python3 -m venv venv && venv/bin/pip install -r requirements.txt && venv/bin/python run.py`

## Using it (HR)

1. **Exams → + New exam**: title, instructions, pass mark, optional opening/closing time. The rules above apply automatically.
2. **Questions**: one **shared question bank** is used by every exam (at least 24 questions). Upload once; new exams
   use it automatically, later uploads are added to it, and repeated questions are skipped. Type them in (one correct answer, several correct answers,
   or written answer), or upload an Excel (.xlsx) or CSV file with columns `type, question, marks, options, answer`
   (a sample file is on the page). Each candidate gets 24 of them at random.
3. **Candidates**: add as many as you like at once: paste `Name, email` lines or upload an Excel/CSV list. Each person
   gets a personal 10-character code, emailed automatically once *Email settings* is filled in. Double-click a
   candidate to see their code again or resend it.
4. **Send the codes** (emailed automatically when email is set up). Each candidate must start within 48 hours; a reminder is emailed every 12 hours until they do. Candidates go to the start page (`http://<server>:8000/`) and enter their code.
5. **Live monitor**: who is connected, time left, violations and risk, updated every 5 seconds.
6. **Results**: scores, pass/fail, risk level, "possible answer sharing" pairs, Excel/CSV export. Click a candidate
   for photos, screenshots, every incident with time-stamps, their answers, a box to mark written answers, and the
   HR decision (cleared / flagged / disqualified). "Print incident report" makes a PDF for the file.

Roles: **administrators** do everything; **reviewers** can watch, review evidence, mark answers and flag/clear.

## Running it for real candidates (not just this PC)

Browsers only allow the webcam on `https://` sites (or `localhost`). To let candidates connect from their own
computers, put the app behind HTTPS, for example with Caddy:

```
exams.yourcompany.com {
    reverse_proxy 127.0.0.1:8000
}
```

and start the app with `SECUREEXAM_HTTPS=1` and `SECUREEXAM_TRUST_PROXY=1` set. Settings (environment variables):

| Variable | Default | Meaning |
|---|---|---|
| `SECUREEXAM_HTTPS` | 0 | 1 = secure cookies + HSTS (set when served over https) |
| `SECUREEXAM_TRUST_PROXY` | 0 | 1 = trust the reverse proxy's client IP header |
| `SECUREEXAM_REQUIRE_2FA` | 1 | HR two-factor authentication required |
| `SECUREEXAM_RETENTION_DAYS` | 180 | evidence images kept this long |
| `SECUREEXAM_SECRET_KEY` | generated | otherwise stored in `instance/secret_key`; **back it up**: access codes depend on it |

Data lives in the `instance` folder (database, evidence photos, backups, secret key). Back it up.

Command-line helpers: `venv\Scripts\flask --app examapp create-admin NAME`, `unlock-admin NAME --reset-2fa`,
`backup`, `purge-evidence`, `demo` (creates a sample exam and prints a candidate code).

## Tests

`venv\Scripts\python -m pip install pytest` then `venv\Scripts\python -m pytest` (53 tests: grading, timer, violations, email,
tampering, duplicate sessions, clock/IP changes, late answers, similarity, evidence and log tamper detection,
CSRF, XSS, roles, 2FA).

## Project layout

```
run.py                     start the server (waitress)
examapp/__init__.py        app factory, security headers, CSRF
examapp/admin.py           HR dashboard (auth, 2FA, roles, exams, questions, candidates, results, evidence, audit)
examapp/candidate.py       candidate login, device binding, exam API (server timer, validation)
examapp/proctoring.py      incident catalogue, severity, risk score, hash-chained events, grading, similarity
examapp/security.py        rate limiting, TOTP, audit log chain, CSV safety, headers
examapp/bank.py            the shared question bank used by every exam
examapp/mailer.py          emails access codes to candidates (SMTP)
examapp/static/exam.js     browser lockdown, offline-safe answer saving, timer, heartbeat
examapp/static/proctor.js  webcam face/head-pose/brightness checks and voice activity detection
examapp/static/vendor/     MediaPipe face detector (Apache-2.0), served locally
```

"""Company-wide exam rules. These apply to EVERY exam on this site and HR cannot
change them from the dashboard. Edit the values below (and restart) if the
company's rules change."""
from flask import current_app

QUESTIONS_PER_CANDIDATE = 24     # random draw from the exam's question bank
DURATION_MINUTES = 35
MAX_VIOLATIONS = 3               # the 3rd violation submits the exam automatically
GRACE_WARNINGS = {}
STRIKE_WINDOW_SECONDS = 5        # Alt+Tab fires blur, hidden and fullscreen-exit at once
# Repeats within this many seconds belong to the same episode.
EPISODE_KINDS = {"sustained_speech": 30}

# Hours a candidate has to start after the code is sent.
ACCESS_WINDOW_HOURS = 48
# Reminder interval while the candidate hasn't started.
REMINDER_EVERY_HOURS = 12

# Anti-cheating features: always on.
LOCKED_FLAGS = {
    "shuffle_questions": 1,
    "shuffle_options": 1,
    "require_fullscreen": 1,
    "require_webcam": 1,
    "require_microphone": 1,
    "require_screen_share": 1,
    "block_multi_monitor": 1,
}


def values():
    """Policy values (tests can override them through app.config['EXAM_POLICY'])."""
    p = {"questions_per_candidate": QUESTIONS_PER_CANDIDATE, "duration_minutes": DURATION_MINUTES,
         "max_violations": MAX_VIOLATIONS, **LOCKED_FLAGS, "require_seb": 0,
         "is_active": 1, "opens_at": None, "closes_at": None}
    p.update(current_app.config.get("EXAM_POLICY", {}))
    return p


def access_window_seconds():
    return current_app.config.get("ACCESS_WINDOW_HOURS", ACCESS_WINDOW_HOURS) * 3600


def reminder_every_seconds():
    return current_app.config.get("REMINDER_EVERY_HOURS", REMINDER_EVERY_HOURS) * 3600


def grace_warnings():
    return current_app.config.get("GRACE_WARNINGS", GRACE_WARNINGS)


def episode_kinds():
    return current_app.config.get("EPISODE_KINDS", EPISODE_KINDS)


def strike_window():
    return current_app.config.get("STRIKE_WINDOW_SECONDS", STRIKE_WINDOW_SECONDS)


def enforce_all(db):
    """Apply the policy to every exam already in the database (run at start-up)."""
    p = values()
    sets = ",".join(f"{k}=?" for k in p)
    db.execute(f"UPDATE exams SET {sets}", tuple(p.values()))

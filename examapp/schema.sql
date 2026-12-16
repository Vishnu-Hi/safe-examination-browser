-- SecureExam database schema (SQLite, WAL mode). All times are UNIX seconds (UTC).
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS admins (
    id              INTEGER PRIMARY KEY,
    username        TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash   TEXT NOT NULL,
    role            TEXT NOT NULL DEFAULT 'reviewer' CHECK (role IN ('admin','reviewer')),
    totp_secret     TEXT,                       -- NULL until 2FA is enrolled
    failed_logins   INTEGER NOT NULL DEFAULT 0,
    locked_until    REAL NOT NULL DEFAULT 0,
    last_login_at   REAL,
    last_login_ip   TEXT,
    is_active       INTEGER NOT NULL DEFAULT 1,
    must_change_pw  INTEGER NOT NULL DEFAULT 0, -- 1 = signed in with a one-time password, must change it
    temp_pw_enc     TEXT NOT NULL DEFAULT '',   -- the one-time password, encrypted, until it is changed
    created_at      REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS exams (
    id                   INTEGER PRIMARY KEY,
    title                TEXT NOT NULL,
    instructions         TEXT NOT NULL DEFAULT '',
    duration_minutes     INTEGER NOT NULL CHECK (duration_minutes BETWEEN 1 AND 600),
    pass_percent         REAL NOT NULL DEFAULT 50 CHECK (pass_percent BETWEEN 0 AND 100),
    questions_per_candidate INTEGER NOT NULL DEFAULT 0 CHECK (questions_per_candidate >= 0),
    shuffle_questions    INTEGER NOT NULL DEFAULT 1,
    shuffle_options      INTEGER NOT NULL DEFAULT 1,
    negative_marking     REAL NOT NULL DEFAULT 0 CHECK (negative_marking BETWEEN 0 AND 1),
    max_violations       INTEGER NOT NULL DEFAULT 0 CHECK (max_violations >= 0),   -- 0 = never auto-submit
    require_fullscreen   INTEGER NOT NULL DEFAULT 1,
    require_webcam       INTEGER NOT NULL DEFAULT 1,
    require_microphone   INTEGER NOT NULL DEFAULT 0,
    require_screen_share INTEGER NOT NULL DEFAULT 0,
    block_multi_monitor  INTEGER NOT NULL DEFAULT 1,
    require_seb          INTEGER NOT NULL DEFAULT 0,
    seb_config_key       TEXT NOT NULL DEFAULT '',
    seb_quit_password    TEXT NOT NULL DEFAULT '',
    show_result_to_candidate INTEGER NOT NULL DEFAULT 0,
    opens_at             REAL,
    closes_at            REAL,
    is_active            INTEGER NOT NULL DEFAULT 0,
    is_bank              INTEGER NOT NULL DEFAULT 0,   -- the hidden row that owns the shared question bank
    created_at           REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS questions (
    id        INTEGER PRIMARY KEY,
    exam_id   INTEGER NOT NULL REFERENCES exams(id) ON DELETE CASCADE,
    qtype     TEXT NOT NULL CHECK (qtype IN ('single','multiple','text')),
    prompt    TEXT NOT NULL,
    marks     REAL NOT NULL DEFAULT 1 CHECK (marks > 0),
    position  INTEGER NOT NULL DEFAULT 0,
    section   TEXT NOT NULL DEFAULT ''     -- e.g. Quantitative, Logical, Verbal (from the upload's Section column)
);
CREATE INDEX IF NOT EXISTS idx_questions_exam ON questions(exam_id);

CREATE TABLE IF NOT EXISTS options (
    id          INTEGER PRIMARY KEY,
    question_id INTEGER NOT NULL REFERENCES questions(id) ON DELETE CASCADE,
    body        TEXT NOT NULL,
    is_correct  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_options_question ON options(question_id);

CREATE TABLE IF NOT EXISTS candidates (
    id          INTEGER PRIMARY KEY,
    exam_id     INTEGER NOT NULL REFERENCES exams(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    email       TEXT NOT NULL COLLATE NOCASE,
    profile     TEXT NOT NULL DEFAULT '',   -- the role/position applied for (shown in the invitation email)
    company     TEXT NOT NULL DEFAULT '',   -- the hiring company (shown in the invitation email)
    code_hash   TEXT NOT NULL UNIQUE,       -- keyed hash of the access code, used for login lookup
    code_hint   TEXT NOT NULL,              -- last 2 characters, so HR can tell codes apart
    code_enc    TEXT NOT NULL DEFAULT '',   -- the code, encrypted with a key derived from the secret key (HR can view it)
    invite_sent_at REAL,                    -- when the access code was last emailed
    invite_error   TEXT NOT NULL DEFAULT '',-- last email error, if any
    expires_at     REAL,                    -- the code stops working at this time (48 h after it was sent)
    reminders_sent INTEGER NOT NULL DEFAULT 0,
    last_reminder_at REAL,
    created_at  REAL NOT NULL,
    UNIQUE (exam_id, email)
);

CREATE TABLE IF NOT EXISTS attempts (
    id                 INTEGER PRIMARY KEY,
    candidate_id       INTEGER NOT NULL UNIQUE REFERENCES candidates(id) ON DELETE CASCADE,
    device_token_hash  TEXT NOT NULL,
    id_document        TEXT NOT NULL DEFAULT '',   -- e.g. "PAN card XXXXXX234F" (never the full number)
    live_status        TEXT NOT NULL DEFAULT '',   -- JSON: what the exam page reported in its last heartbeat
    ip_address         TEXT NOT NULL DEFAULT '',
    user_agent         TEXT NOT NULL DEFAULT '',
    question_order     TEXT NOT NULL,       -- JSON list of question ids
    option_order       TEXT NOT NULL,       -- JSON {question_id: [option ids]}
    started_at         REAL NOT NULL,
    deadline           REAL NOT NULL,
    last_heartbeat     REAL NOT NULL,
    clock_offset       REAL,                -- client clock minus server clock at start (seconds)
    submitted_at       REAL,
    submit_reason      TEXT,                -- candidate | timeout | violations | terminated
    violations         INTEGER NOT NULL DEFAULT 0,
    last_violation_at  REAL NOT NULL DEFAULT 0,
    risk_score         INTEGER NOT NULL DEFAULT 0,
    score              REAL,
    max_score          REAL,
    needs_review       INTEGER NOT NULL DEFAULT 0,   -- text answers waiting for manual marks
    review_status      TEXT NOT NULL DEFAULT 'pending' CHECK (review_status IN ('pending','cleared','flagged','disqualified')),
    review_note        TEXT NOT NULL DEFAULT '',
    reviewed_by        INTEGER REFERENCES admins(id),
    save_count         INTEGER NOT NULL DEFAULT 0,
    page_instance      TEXT                 -- id of the browser tab currently allowed to run the exam
);

CREATE TABLE IF NOT EXISTS answers (
    attempt_id   INTEGER NOT NULL REFERENCES attempts(id) ON DELETE CASCADE,
    question_id  INTEGER NOT NULL REFERENCES questions(id) ON DELETE CASCADE,
    response     TEXT NOT NULL,         -- JSON: sorted list of option ids, or a string
    awarded      REAL,                  -- marks given (auto or manual); NULL = not graded yet
    manual       INTEGER NOT NULL DEFAULT 0,  -- 1 = mark set by HR, never overwritten by auto-grading
    changes      INTEGER NOT NULL DEFAULT 0,
    updated_at   REAL NOT NULL,
    PRIMARY KEY (attempt_id, question_id)
);

-- Proctoring / security events. prev_hash + hash form a per-attempt hash chain (tamper-evident).
CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY,
    attempt_id  INTEGER NOT NULL REFERENCES attempts(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL,
    detail      TEXT NOT NULL DEFAULT '',
    severity    INTEGER NOT NULL DEFAULT 0,      -- 0 info, 1 low, 2 medium, 3 high
    client_time REAL,
    created_at  REAL NOT NULL,
    prev_hash   TEXT NOT NULL,
    hash        TEXT NOT NULL,
    strike      INTEGER                          -- warning number this incident gave (NULL: not counted)
);
CREATE INDEX IF NOT EXISTS idx_events_attempt ON events(attempt_id, id);

CREATE TABLE IF NOT EXISTS snapshots (
    id          INTEGER PRIMARY KEY,
    attempt_id  INTEGER NOT NULL REFERENCES attempts(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL CHECK (kind IN ('id_card','reference','webcam','screen')),
    reason      TEXT NOT NULL DEFAULT '',
    filename    TEXT NOT NULL,
    sha256      TEXT NOT NULL,
    created_at  REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_snapshots_attempt ON snapshots(attempt_id);

-- Administrator audit trail, hash-chained across the whole table.
CREATE TABLE IF NOT EXISTS audit_log (
    id          INTEGER PRIMARY KEY,
    admin_id    INTEGER,
    username    TEXT NOT NULL,
    action      TEXT NOT NULL,
    target      TEXT NOT NULL DEFAULT '',
    detail      TEXT NOT NULL DEFAULT '',
    ip_address  TEXT NOT NULL DEFAULT '',
    created_at  REAL NOT NULL,
    prev_hash   TEXT NOT NULL,
    hash        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key    TEXT PRIMARY KEY,
    value  TEXT NOT NULL
);

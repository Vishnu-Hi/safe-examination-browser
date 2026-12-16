"""Every exam has its own question bank. Each candidate's paper is drawn at random from the
questions uploaded to that candidate's exam only.

(An earlier version kept one bank shared by every exam, in a hidden exam row with is_bank=1.
That row is kept only so old papers that used its questions still open; migrate() gives every
existing exam its own copy of those questions once.)"""
import re

from .security import now

BANK_TITLE = "Shared question bank"


def _norm(text):
    return re.sub(r"\s+", " ", str(text or "")).strip().lower()


def legacy_bank_id(db):
    row = db.execute("SELECT id FROM exams WHERE is_bank=1 ORDER BY id LIMIT 1").fetchone()
    return row[0] if row else None


def _copy_questions(db, from_exam, to_exam):
    seen = set()
    pos = 0
    for q in db.execute("SELECT * FROM questions WHERE exam_id=? ORDER BY position, id", (from_exam,)).fetchall():
        key = _norm(q["prompt"])
        if key in seen:
            continue
        seen.add(key)
        pos += 1
        qid = db.execute("INSERT INTO questions (exam_id, qtype, prompt, marks, position, section) VALUES (?,?,?,?,?,?)",
                         (to_exam, q["qtype"], q["prompt"], q["marks"], pos, q["section"])).lastrowid
        db.execute("INSERT INTO options (question_id, body, is_correct) SELECT ?, body, is_correct FROM options "
                   "WHERE question_id=? ORDER BY id", (qid, q["id"]))
    return pos


def migrate(db):
    """Once: every existing exam that has no questions of its own gets a copy of the old shared bank,
    so nothing that worked before stops working. New exams start empty and need their own upload."""
    if db.execute("SELECT 1 FROM settings WHERE key='bank.per_exam'").fetchone():
        return
    bid = legacy_bank_id(db)
    if bid is not None:
        for (eid,) in db.execute("SELECT id FROM exams WHERE is_bank=0").fetchall():
            if not db.execute("SELECT 1 FROM questions WHERE exam_id=? LIMIT 1", (eid,)).fetchone():
                _copy_questions(db, bid, eid)
    db.execute("INSERT INTO settings (key, value) VALUES ('bank.per_exam', ?)", (str(now()),))
    db.commit()


def existing_prompts(db, exam_id):
    return {_norm(r[0]) for r in db.execute("SELECT prompt FROM questions WHERE exam_id=?", (exam_id,))}


def is_duplicate(db, prompt, exam_id, known=None):
    return _norm(prompt) in (known if known is not None else existing_prompts(db, exam_id))


def pool(db, exam_id):
    """Question ids to draw from: this exam's bank, one id per distinct question text."""
    ids, seen = [], set()
    for q in db.execute("SELECT id, prompt FROM questions WHERE exam_id=? ORDER BY id", (exam_id,)):
        key = _norm(q["prompt"])
        if key not in seen:
            seen.add(key)
            ids.append(q["id"])
    return ids


def fill_sections(db, path):
    """Give questions that have no Section yet the Section written in the company's question file
    (question_bank/Aptitude-Test.xlsx), so they are grouped without uploading the file again."""
    import os
    if not os.path.exists(path):
        return 0
    try:
        from openpyxl import load_workbook
        rows = list(load_workbook(path, read_only=True, data_only=True).active.iter_rows(values_only=True))
    except Exception:            # a damaged file must never stop the site from starting
        return 0
    if not rows:
        return 0
    head = [_norm(h) for h in rows[0]]
    if "question" not in head or "section" not in head:
        return 0
    qi, si = head.index("question"), head.index("section")
    sections = {_norm(r[qi]): " ".join(str(r[si]).split())[:60] for r in rows[1:]
                if len(r) > max(qi, si) and r[qi] and r[si]}
    n = 0
    for q in db.execute("SELECT id, prompt FROM questions WHERE section=''").fetchall():
        sec = sections.get(_norm(q["prompt"]))
        if sec:
            db.execute("UPDATE questions SET section=? WHERE id=?", (sec, q["id"]))
            n += 1
    db.commit()
    return n

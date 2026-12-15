import json
import os
import sqlite3

from dotenv import load_dotenv
from flask import g

load_dotenv()

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATABASE = os.path.join(BASE_DIR, f"{os.getenv('DB_NAME', 'resume')}.db")

RESUME_FIELDS = ["full_name", "headline", "phone", "location", "summary", "template"]
RESUME_LIMITS = {"full_name": 100, "headline": 150, "phone": 30,
                 "location": 100, "summary": 2000}
TEMPLATES = ("classic", "modern", "minimal")
MAX_VERSIONS = 20

SECTIONS = {
    "education": {
        "label": "Education", "required": "school",
        "fields": [("school", "School or university"), ("degree", "Degree"),
                   ("field", "Field of study"), ("start_year", "Start year"),
                   ("end_year", "End year")],
    },
    "experience": {
        "label": "Experience", "required": "company",
        "fields": [("company", "Company"), ("role", "Job title"), ("location", "Location"),
                   ("start_date", "Start date"), ("end_date", "End date (or Present)"),
                   ("description", "What you did (one point per line)")],
    },
    "skills": {
        "label": "Skills", "required": "name",
        "fields": [("name", "Skill"), ("level", "Level (optional)")],
    },
    "projects": {
        "label": "Projects", "required": "title",
        "fields": [("title", "Project title"), ("url", "Link (optional)"),
                   ("technologies", "Technologies used"),
                   ("description", "Description (one point per line)")],
    },
    "certifications": {
        "label": "Certifications", "required": "name",
        "fields": [("name", "Certification name"), ("issuer", "Issued by"),
                   ("issued_on", "Issued on"), ("url", "Link (optional)")],
    },
}
for _spec in SECTIONS.values():
    _spec["cols"] = [name for name, _ in _spec["fields"]]


def field_max_len(field):
    return 2000 if field in ("description", "summary") else 200


def _section_table_sql(table, cols):
    col_defs = "".join(f"    {c} TEXT NOT NULL DEFAULT '',\n" for c in cols)
    return f"""
CREATE TABLE IF NOT EXISTS {table} (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
{col_defs}    position INTEGER NOT NULL DEFAULT 0
);"""


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS resumes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    full_name TEXT DEFAULT '',
    headline TEXT DEFAULT '',
    phone TEXT DEFAULT '',
    location TEXT DEFAULT '',
    summary TEXT DEFAULT '',
    template TEXT NOT NULL DEFAULT 'classic',
    public_slug TEXT,
    show_phone INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS resume_versions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    snapshot TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS registration_challenges (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    otp_mac TEXT NOT NULL,
    expires_at REAL NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    resend_count INTEGER NOT NULL DEFAULT 0,
    window_started_at REAL NOT NULL,
    last_sent_at REAL NOT NULL,
    created_at REAL NOT NULL
);
""" + "".join(_section_table_sql(t, s["cols"]) for t, s in SECTIONS.items())


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def close_db(exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def _migrate(conn):
    # Upgrades databases created by earlier versions of the app.
    existing = [row[1] for row in conn.execute("PRAGMA table_info(resumes)")]
    if "template" not in existing:
        conn.execute("ALTER TABLE resumes ADD COLUMN template TEXT NOT NULL DEFAULT 'classic'")
    if "public_slug" not in existing:
        conn.execute("ALTER TABLE resumes ADD COLUMN public_slug TEXT")
    if "show_phone" not in existing:
        conn.execute("ALTER TABLE resumes ADD COLUMN show_phone INTEGER NOT NULL DEFAULT 0")
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_resumes_public_slug ON resumes(public_slug)")


def init_db():
    conn = sqlite3.connect(DATABASE)
    try:
        conn.executescript(SCHEMA)
        _migrate(conn)
        conn.commit()
    finally:
        conn.close()


# ---------- Users ----------

def get_user_by_id(user_id):
    return get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def get_user_by_email(email):
    return get_db().execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()


def create_user(name, email, password_hash):
    db = get_db()
    db.execute("INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)",
               (name, email, password_hash))
    db.commit()


def update_password(user_id, password_hash):
    db = get_db()
    db.execute("UPDATE users SET password_hash = ? WHERE id = ?", (password_hash, user_id))
    db.commit()


# ---------- Registration challenges (stored in SQLite) ----------

def create_challenge(cid, name, email, password_hash, otp_mac, expires_at, now):
    db = get_db()
    db.execute(
        """INSERT INTO registration_challenges
           (id, name, email, password_hash, otp_mac, expires_at, attempts,
            resend_count, window_started_at, last_sent_at, created_at)
           VALUES (?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?)""",
        (cid, name, email, password_hash, otp_mac, expires_at, now, now, now),
    )
    db.commit()


def get_challenge(cid):
    if not cid:
        return None
    row = get_db().execute("SELECT * FROM registration_challenges WHERE id = ?", (cid,)).fetchone()
    return dict(row) if row else None


def record_attempt(cid):
    """Counts one wrong or right guess. Returns the new total."""
    db = get_db()
    db.execute("UPDATE registration_challenges SET attempts = attempts + 1 WHERE id = ?", (cid,))
    db.commit()
    row = db.execute("SELECT attempts FROM registration_challenges WHERE id = ?", (cid,)).fetchone()
    return row["attempts"] if row else None


def update_challenge_code(cid, otp_mac, expires_at, last_sent_at, resend_count, window_started_at):
    # Attempts are not changed here, so the limit covers the whole registration.
    db = get_db()
    db.execute(
        """UPDATE registration_challenges
           SET otp_mac = ?, expires_at = ?, last_sent_at = ?,
               resend_count = ?, window_started_at = ?
           WHERE id = ?""",
        (otp_mac, expires_at, last_sent_at, resend_count, window_started_at, cid),
    )
    db.commit()


def delete_challenge(cid):
    db = get_db()
    db.execute("DELETE FROM registration_challenges WHERE id = ?", (cid,))
    db.commit()


def delete_challenges_for_email(email):
    db = get_db()
    db.execute("DELETE FROM registration_challenges WHERE email = ?", (email,))
    db.commit()


def delete_expired_challenges(now):
    db = get_db()
    db.execute("DELETE FROM registration_challenges WHERE expires_at < ?", (now,))
    db.commit()


# ---------- Resume and sharing ----------

def get_resume(user_id):
    row = get_db().execute("SELECT * FROM resumes WHERE user_id = ?", (user_id,)).fetchone()
    return dict(row) if row else {}


def get_resume_by_slug(slug):
    if not slug:
        return None
    row = get_db().execute("SELECT * FROM resumes WHERE public_slug = ?", (slug,)).fetchone()
    return dict(row) if row else None


def _upsert_resume_sql():
    cols = ", ".join(RESUME_FIELDS)
    marks = ", ".join(["?"] * len(RESUME_FIELDS))
    updates = ", ".join(f"{f} = excluded.{f}" for f in RESUME_FIELDS)
    return (f"INSERT INTO resumes (user_id, {cols}, updated_at) "
            f"VALUES (?, {marks}, CURRENT_TIMESTAMP) "
            f"ON CONFLICT(user_id) DO UPDATE SET {updates}, updated_at = CURRENT_TIMESTAMP")


def save_resume(user_id, data):
    db = get_db()
    db.execute(_upsert_resume_sql(), [user_id, *[data[f] for f in RESUME_FIELDS]])
    db.commit()


def set_sharing(user_id, enabled, show_phone, new_slug):
    """Turns sharing on or off. Returns False if the user has no saved resume."""
    db = get_db()
    if enabled:
        # Keeps the existing link when only the phone setting changes.
        cur = db.execute(
            "UPDATE resumes SET public_slug = COALESCE(public_slug, ?), show_phone = ? "
            "WHERE user_id = ?",
            (new_slug, 1 if show_phone else 0, user_id),
        )
    else:
        # Clearing the slug makes the old link stop working immediately.
        cur = db.execute(
            "UPDATE resumes SET public_slug = NULL, show_phone = 0 WHERE user_id = ?",
            (user_id,),
        )
    db.commit()
    return cur.rowcount > 0


# ---------- Structured sections ----------

def _check(table):
    if table not in SECTIONS:
        raise ValueError(f"Unknown section: {table}")


def _insert_sql(table):
    cols = SECTIONS[table]["cols"]
    names = ", ".join(["user_id", *cols, "position"])
    marks = ", ".join(["?"] * (len(cols) + 2))
    return f"INSERT INTO {table} ({names}) VALUES ({marks})"


def list_section(table, user_id):
    _check(table)
    rows = get_db().execute(
        f"SELECT * FROM {table} WHERE user_id = ? ORDER BY position, id", (user_id,)
    ).fetchall()
    return [dict(r) for r in rows]


def insert_section_item(table, user_id, data):
    _check(table)
    db = get_db()
    position = db.execute(
        f"SELECT COALESCE(MAX(position), 0) + 1 FROM {table} WHERE user_id = ?", (user_id,)
    ).fetchone()[0]
    values = [str(data.get(c, "")).strip() for c in SECTIONS[table]["cols"]]
    db.execute(_insert_sql(table), [user_id, *values, position])
    db.commit()


def update_section_row(table, user_id, item_id, data):
    """Returns False if the entry does not exist or belongs to another user."""
    _check(table)
    cols = SECTIONS[table]["cols"]
    sets = ", ".join(f"{c} = ?" for c in cols)
    values = [str(data.get(c, "")).strip() for c in cols]
    db = get_db()
    cur = db.execute(f"UPDATE {table} SET {sets} WHERE id = ? AND user_id = ?",
                     [*values, item_id, user_id])
    db.commit()
    return cur.rowcount > 0


def remove_section_item(table, user_id, item_id):
    _check(table)
    db = get_db()
    db.execute(f"DELETE FROM {table} WHERE id = ? AND user_id = ?", (item_id, user_id))
    db.commit()


# ---------- Version history ----------

def _read_snapshot(conn, user_id):
    row = conn.execute("SELECT * FROM resumes WHERE user_id = ?", (user_id,)).fetchone()
    snap = {"resume": {f: (row[f] or "") for f in RESUME_FIELDS} if row else None}
    for table, spec in SECTIONS.items():
        cols = ", ".join(spec["cols"])
        rows = conn.execute(
            f"SELECT {cols} FROM {table} WHERE user_id = ? ORDER BY position, id", (user_id,)
        ).fetchall()
        snap[table] = [{c: r[c] for c in spec["cols"]} for r in rows]
    return snap


def take_snapshot(user_id):
    return _read_snapshot(get_db(), user_id)


def _prune_versions(conn, user_id):
    conn.execute(
        """DELETE FROM resume_versions WHERE user_id = ? AND id NOT IN (
               SELECT id FROM resume_versions WHERE user_id = ?
               ORDER BY id DESC LIMIT ?)""",
        (user_id, user_id, MAX_VERSIONS),
    )


def save_version(user_id, snapshot_json):
    db = get_db()
    db.execute("INSERT INTO resume_versions (user_id, snapshot) VALUES (?, ?)",
               (user_id, snapshot_json))
    _prune_versions(db, user_id)
    db.commit()


def list_versions(user_id):
    rows = get_db().execute(
        "SELECT id, created_at FROM resume_versions WHERE user_id = ? ORDER BY id DESC",
        (user_id,),
    ).fetchall()
    return [dict(r) for r in rows]


def get_version(user_id, version_id):
    return get_db().execute(
        "SELECT snapshot FROM resume_versions WHERE id = ? AND user_id = ?",
        (version_id, user_id),
    ).fetchone()


def _write_snapshot(conn, user_id, snap):
    if not isinstance(snap, dict):
        raise ValueError("Invalid version data.")

    resume = snap.get("resume")
    if resume is None:
        conn.execute("DELETE FROM resumes WHERE user_id = ?", (user_id,))
    else:
        if not isinstance(resume, dict):
            raise ValueError("Invalid resume data in version.")
        clean = {f: str(resume.get(f) or "")[:RESUME_LIMITS.get(f, 200)] for f in RESUME_FIELDS}
        if clean["template"] not in TEMPLATES:
            clean["template"] = "classic"
        conn.execute(_upsert_resume_sql(), [user_id, *[clean[f] for f in RESUME_FIELDS]])

    for table, spec in SECTIONS.items():
        conn.execute(f"DELETE FROM {table} WHERE user_id = ?", (user_id,))
        items = snap.get(table)
        if not isinstance(items, list):
            continue
        for position, item in enumerate(items):
            if not isinstance(item, dict):
                continue
            values = [str(item.get(c) or "")[:field_max_len(c)] for c in spec["cols"]]
            conn.execute(_insert_sql(table), [user_id, *values, position])


def restore_snapshot(user_id, snap):
    """
    Saves the current state as a version, then replaces the resume and its
    sections. Everything happens in one transaction: if any step fails, nothing
    changes. Public link settings are not part of a version and are left alone.
    """
    conn = sqlite3.connect(DATABASE, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        conn.execute("BEGIN IMMEDIATE")
        current = _read_snapshot(conn, user_id)
        if current["resume"] is not None or any(current[t] for t in SECTIONS):
            conn.execute("INSERT INTO resume_versions (user_id, snapshot) VALUES (?, ?)",
                         (user_id, json.dumps(current)))
            _prune_versions(conn, user_id)
        _write_snapshot(conn, user_id, snap)
        conn.execute("COMMIT")
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()
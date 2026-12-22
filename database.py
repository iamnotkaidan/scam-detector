"""Saves checks in SQLite.

Two connected tables:
    checks    one row for every checked message
    findings  the red flags of a check (findings.check_id -> checks.id)
"""

import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS checks (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    visitor_id  TEXT    NOT NULL,
    created_at  TEXT    NOT NULL,
    message     TEXT    NOT NULL,
    score       INTEGER NOT NULL CHECK (score BETWEEN 0 AND 100),
    level       TEXT    NOT NULL CHECK (level IN ('low', 'suspicious', 'scam'))
);

CREATE TABLE IF NOT EXISTS findings (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    check_id  INTEGER NOT NULL REFERENCES checks (id) ON DELETE CASCADE,
    code      TEXT    NOT NULL,
    title     TEXT    NOT NULL,
    reason    TEXT    NOT NULL,
    evidence  TEXT    NOT NULL,
    points    INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_checks_visitor ON checks (visitor_id);
CREATE INDEX IF NOT EXISTS idx_findings_check ON findings (check_id);
"""


class Database:
    """All SQL of the app lives here."""

    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            connection.executescript(SCHEMA)

    @contextmanager
    def _connect(self):
        """Open a connection, save the changes, and always close it."""
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        try:
            with connection:  # commit, or roll back after an error
                yield connection
        finally:
            connection.close()

    def save_check(self, visitor_id, result):
        """Save a CheckResult and return the id of the new row."""
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with self._connect() as connection:
            cursor = connection.execute(
                "INSERT INTO checks (visitor_id, created_at, message, score, level) "
                "VALUES (?, ?, ?, ?, ?)",
                (visitor_id, now, result.text, result.score, result.level),
            )
            check_id = cursor.lastrowid
            connection.executemany(
                "INSERT INTO findings (check_id, code, title, reason, evidence, points) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                [(check_id, f.code, f.title, f.reason, f.evidence, f.points)
                 for f in result.findings],
            )
        return check_id

    def get_check(self, visitor_id, check_id):
        """Return (check, findings), or None if this visitor has no such check."""
        with self._connect() as connection:
            check = connection.execute(
                "SELECT * FROM checks WHERE id = ? AND visitor_id = ?",
                (check_id, visitor_id),
            ).fetchone()
            if check is None:
                return None
            findings = connection.execute(
                "SELECT * FROM findings WHERE check_id = ? ORDER BY id", (check_id,)
            ).fetchall()
        return check, findings

    def list_checks(self, visitor_id):
        """Return the visitor's checks, newest first, with the number of red flags."""
        with self._connect() as connection:
            return connection.execute(
                "SELECT checks.*, COUNT(findings.id) AS flag_count "
                "FROM checks LEFT JOIN findings ON findings.check_id = checks.id "
                "WHERE checks.visitor_id = ? "
                "GROUP BY checks.id ORDER BY checks.id DESC LIMIT 100",
                (visitor_id,),
            ).fetchall()

    def delete_check(self, visitor_id, check_id):
        """Delete a check with its findings. Return False if there was nothing to delete."""
        with self._connect() as connection:
            cursor = connection.execute(
                "DELETE FROM checks WHERE id = ? AND visitor_id = ?",
                (check_id, visitor_id),
            )
        return cursor.rowcount > 0

    def get_stats(self):
        """Count levels and red flags over all visitors. No message text is returned."""
        with self._connect() as connection:
            levels = connection.execute(
                "SELECT level, COUNT(*) AS total FROM checks GROUP BY level"
            ).fetchall()
            flags = connection.execute(
                "SELECT title, COUNT(*) AS total FROM findings "
                "GROUP BY code ORDER BY total DESC, title LIMIT 10"
            ).fetchall()
        return {row["level"]: row["total"] for row in levels}, flags

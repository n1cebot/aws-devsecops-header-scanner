"""Store scan results in a SQLite database."""

import sqlite3
from contextlib import closing
from datetime import datetime

CREATE_SCANS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY,
    scanned_at TEXT NOT NULL,
    target_url TEXT NOT NULL,
    final_url TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    passed_count INTEGER NOT NULL,
    check_count INTEGER NOT NULL,
    failed_checks TEXT NOT NULL
) STRICT;
"""

INSERT_SCAN_SQL = """
INSERT INTO scans (
    scanned_at,
    target_url,
    final_url,
    status_code,
    passed_count,
    check_count,
    failed_checks
)
VALUES (
    :scanned_at,
    :target_url,
    :final_url,
    :status_code,
    :passed_count,
    :check_count,
    :failed_checks
);
"""

SELECT_RECENT_SCANS_SQL = """
SELECT
    scanned_at,
    target_url,
    final_url,
    status_code,
    passed_count,
    check_count,
    failed_checks
FROM scans
ORDER BY id DESC
LIMIT :limit;
"""


def create_scans_table(database_path):
    """Create the scans table if it does not exist yet.

    Safe to call on every application start. An existing table
    is left unchanged, even if its definition is different.
    The database file is created if it is missing.
    """
    with (
        closing(sqlite3.connect(database_path, autocommit=False)) as conn,
        conn,
    ):
        conn.execute(CREATE_SCANS_TABLE_SQL)


def save_scan(
    database_path,
    scanned_at,
    target_url,
    final_url,
    status_code,
    passed_count,
    check_count,
    failed_check_names,
):
    """Save one scan as a new row in the scans table.

    scanned_at must be an aware datetime in UTC. Failed check
    names are joined with ", " (an empty string if all passed).
    """
    row = {
        "scanned_at": scanned_at.isoformat(timespec="seconds"),
        "target_url": target_url,
        "final_url": final_url,
        "status_code": status_code,
        "passed_count": passed_count,
        "check_count": check_count,
        "failed_checks": ", ".join(failed_check_names),
    }
    with (
        closing(sqlite3.connect(database_path, autocommit=False)) as conn,
        conn,
    ):
        conn.execute(INSERT_SCAN_SQL, row)


def list_recent_scans(database_path, limit):
    """Return the most recent scans, newest first.

    Each scan is a dict keyed by column name. scanned_at is an
    aware datetime in UTC. At most limit scans are returned.
    """
    with closing(sqlite3.connect(database_path)) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            SELECT_RECENT_SCANS_SQL, {"limit": limit}
        ).fetchall()
    scans = []
    for row in rows:
        scan = dict(row)
        scan["scanned_at"] = datetime.fromisoformat(scan["scanned_at"])
        scans.append(scan)
    return scans

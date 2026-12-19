"""Store scan results in a SQLite database."""

import sqlite3
from contextlib import closing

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

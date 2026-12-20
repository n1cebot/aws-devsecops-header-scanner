"""Tests for the storage module."""

import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta

from storage import create_scans_table, list_recent_scans, save_scan

EXAMPLE_SCANNED_AT = datetime(2026, 12, 19, 19, 15, 30, tzinfo=UTC)


def save_example_scan(
    database_path,
    scanned_at=EXAMPLE_SCANNED_AT,
    failed_check_names=("Permissions-Policy",),
):
    """Save a scan with fixed example values."""
    save_scan(
        database_path=database_path,
        scanned_at=scanned_at,
        target_url="https://example.com",
        final_url="https://example.com/",
        status_code=200,
        passed_count=7,
        check_count=8,
        failed_check_names=failed_check_names,
    )


def fetch_scans(database_path):
    """Return all rows of the scans table, ordered by id."""
    with closing(sqlite3.connect(database_path)) as conn:
        conn.row_factory = sqlite3.Row
        return conn.execute("SELECT * FROM scans ORDER BY id").fetchall()


def test_create_scans_table_creates_table(tmp_path):
    database_path = tmp_path / "scanner.db"
    create_scans_table(database_path)
    with closing(sqlite3.connect(database_path)) as conn:
        table_names = conn.execute(
            "SELECT name FROM sqlite_schema WHERE type = 'table'"
        ).fetchall()
    assert table_names == [("scans",)]


def test_create_scans_table_can_run_twice(tmp_path):
    database_path = tmp_path / "scanner.db"
    create_scans_table(database_path)
    # No assert needed: the test fails if the second call raises.
    create_scans_table(database_path)


def test_create_scans_table_keeps_existing_rows(tmp_path):
    database_path = tmp_path / "scanner.db"
    create_scans_table(database_path)
    save_example_scan(database_path)
    create_scans_table(database_path)
    assert len(fetch_scans(database_path)) == 1


def test_save_scan_stores_values(tmp_path):
    database_path = tmp_path / "scanner.db"
    create_scans_table(database_path)
    save_example_scan(database_path)
    row = fetch_scans(database_path)[0]
    assert (
        row["target_url"],
        row["final_url"],
        row["status_code"],
        row["passed_count"],
        row["check_count"],
    ) == ("https://example.com", "https://example.com/", 200, 7, 8)


def test_save_scan_stores_time_in_utc_with_seconds(tmp_path):
    database_path = tmp_path / "scanner.db"
    create_scans_table(database_path)
    save_example_scan(
        database_path,
        scanned_at=datetime(2026, 12, 19, 19, 15, 30, 123456, tzinfo=UTC),
    )
    row = fetch_scans(database_path)[0]
    assert row["scanned_at"] == "2026-12-19T19:15:30+00:00"


def test_save_scan_joins_failed_check_names(tmp_path):
    database_path = tmp_path / "scanner.db"
    create_scans_table(database_path)
    save_example_scan(
        database_path,
        failed_check_names=("Referrer-Policy", "Permissions-Policy"),
    )
    row = fetch_scans(database_path)[0]
    assert row["failed_checks"] == "Referrer-Policy, Permissions-Policy"


def test_save_scan_stores_empty_text_when_all_passed(tmp_path):
    database_path = tmp_path / "scanner.db"
    create_scans_table(database_path)
    save_example_scan(database_path, failed_check_names=())
    row = fetch_scans(database_path)[0]
    assert row["failed_checks"] == ""


def test_save_scan_adds_new_row_each_time(tmp_path):
    database_path = tmp_path / "scanner.db"
    create_scans_table(database_path)
    save_example_scan(database_path)
    save_example_scan(database_path)
    assert len(fetch_scans(database_path)) == 2


def test_list_recent_scans_returns_empty_list_without_scans(tmp_path):
    database_path = tmp_path / "scanner.db"
    create_scans_table(database_path)
    assert list_recent_scans(database_path, limit=50) == []


def test_list_recent_scans_returns_scanned_at_as_datetime(tmp_path):
    database_path = tmp_path / "scanner.db"
    create_scans_table(database_path)
    save_example_scan(database_path)
    scan = list_recent_scans(database_path, limit=50)[0]
    assert scan["scanned_at"] == EXAMPLE_SCANNED_AT


def test_list_recent_scans_returns_newest_first(tmp_path):
    database_path = tmp_path / "scanner.db"
    create_scans_table(database_path)
    later_scanned_at = EXAMPLE_SCANNED_AT + timedelta(minutes=5)
    save_example_scan(database_path)
    save_example_scan(database_path, scanned_at=later_scanned_at)
    scans = list_recent_scans(database_path, limit=50)
    assert [scan["scanned_at"] for scan in scans] == [
        later_scanned_at,
        EXAMPLE_SCANNED_AT,
    ]


def test_list_recent_scans_returns_at_most_limit_scans(tmp_path):
    database_path = tmp_path / "scanner.db"
    create_scans_table(database_path)
    save_example_scan(database_path)
    save_example_scan(database_path)
    save_example_scan(database_path)
    assert len(list_recent_scans(database_path, limit=2)) == 2

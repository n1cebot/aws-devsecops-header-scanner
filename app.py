"""Flask web application for the Security Header Scanner."""

from datetime import UTC, datetime

import requests
from flask import Flask, render_template, request

from scoring import count_passed, evaluate_headers
from storage import create_scans_table, list_recent_scans, save_scan
from validation import TargetURLError, validate_target_url

DATABASE_PATH = "scanner.db"
HISTORY_SCAN_LIMIT = 50
REQUEST_TIMEOUT_SECONDS = 10

app = Flask(__name__)
create_scans_table(DATABASE_PATH)


@app.get("/")
def index():
    """Render the home page with the scan form."""
    return render_template("index.html")


def render_scan_error(target_url, error_message, http_status):
    """Render the scan error page with the given HTTP status."""
    return render_template(
        "scan_error.html", target_url=target_url, error_message=error_message
    ), http_status


@app.post("/scan")
def scan():
    """Scan the target URL, save the result and show it."""
    submitted_url = request.form["url"]
    try:
        target_url = validate_target_url(submitted_url)
    except TargetURLError as error:
        app.logger.warning("Rejected target URL %r: %s", submitted_url, error)
        return render_scan_error(submitted_url, str(error), 400)

    scanned_at = datetime.now(UTC)
    # Only the headers are needed, so the body is never downloaded.
    with requests.get(
        target_url, stream=True, timeout=REQUEST_TIMEOUT_SECONDS
    ) as response:
        status_code = response.status_code
        final_url = response.url
        headers = response.headers

    results = evaluate_headers(headers)
    passed_count = count_passed(results)
    check_count = len(results)
    failed_check_names = [
        result.name for result in results if not result.passed
    ]

    save_scan(
        database_path=DATABASE_PATH,
        scanned_at=scanned_at,
        target_url=target_url,
        final_url=final_url,
        status_code=status_code,
        passed_count=passed_count,
        check_count=check_count,
        failed_check_names=failed_check_names,
    )

    return render_template(
        "result.html",
        target_url=target_url,
        final_url=final_url,
        status_code=status_code,
        passed_count=passed_count,
        check_count=check_count,
        results=results,
        headers=headers,
    )


@app.get("/history")
def history():
    """Render the history page with the most recent scans."""
    scans = list_recent_scans(DATABASE_PATH, HISTORY_SCAN_LIMIT)
    return render_template("history.html", scans=scans)

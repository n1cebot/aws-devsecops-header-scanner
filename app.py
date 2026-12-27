"""Flask web application for the Security Header Scanner."""

import os
from datetime import UTC, datetime

import requests
from flask import Flask, render_template, request

from scoring import count_passed, evaluate_headers
from storage import create_scans_table, list_recent_scans, save_scan
from validation import TargetURLError, validate_target_url

# No default on purpose, so a missing value stops the app at startup.
DATABASE_PATH = os.environ["DATABASE_PATH"]

HISTORY_SCAN_LIMIT = 50
REQUEST_TIMEOUT_SECONDS = 10

# HSTS is missing on purpose: browsers ignore it over plain HTTP.
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; "
        "style-src 'self'; "
        "base-uri 'none'; "
        "form-action 'self'; "
        "frame-ancestors 'none'"
    ),
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
}

USER_AGENT = (
    "SecurityHeaderScanner "
    "(+https://github.com/n1cebot/aws-devsecops-header-scanner)"
)

app = Flask(__name__)
create_scans_table(DATABASE_PATH)


@app.after_request
def add_security_headers(response):
    """Add the security headers to every response."""
    response.headers.update(SECURITY_HEADERS)
    return response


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
    """Scan the target URL, save the result and show it.

    If the URL is invalid or the request fails, show an error page
    and save nothing.
    """
    submitted_url = request.form["url"]
    try:
        target_url = validate_target_url(submitted_url)
    except TargetURLError as error:
        app.logger.warning("Rejected target URL %r: %s", submitted_url, error)
        return render_scan_error(
            submitted_url, error_message=str(error), http_status=400
        )

    scanned_at = datetime.now(UTC)

    # SSLError and ConnectTimeout are subclasses of ConnectionError,
    # so they must be caught before it.
    try:
        # Only the headers are needed, so the body is never downloaded.
        with requests.get(
            target_url,
            headers={"User-Agent": USER_AGENT},
            stream=True,
            timeout=REQUEST_TIMEOUT_SECONDS,
        ) as response:
            status_code = response.status_code
            final_url = response.url
            headers = response.headers
    except requests.exceptions.Timeout as error:
        app.logger.warning(
            "Request to %r failed: %s", target_url, type(error).__name__
        )
        return render_scan_error(
            target_url,
            error_message="The site took too long to respond.",
            http_status=504,
        )
    except requests.exceptions.SSLError as error:
        app.logger.warning(
            "Request to %r failed: %s", target_url, type(error).__name__
        )
        return render_scan_error(
            target_url,
            error_message="The site's TLS certificate could not be verified.",
            http_status=502,
        )
    except requests.exceptions.ConnectionError as error:
        app.logger.warning(
            "Request to %r failed: %s", target_url, type(error).__name__
        )
        return render_scan_error(
            target_url,
            error_message="Could not connect to the site. Check the URL.",
            http_status=502,
        )
    except requests.exceptions.RequestException as error:
        app.logger.warning(
            "Request to %r failed: %s", target_url, type(error).__name__
        )
        return render_scan_error(
            target_url,
            error_message="The site could not be scanned.",
            http_status=502,
        )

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

"""Evaluate HTTP response headers against security best practices.

The check_* functions expect header names in lowercase.
evaluate_headers() normalizes the names before running the checks.
A header with an empty value is treated as missing.
"""

import re
from dataclasses import dataclass

TECHNOLOGY_HEADERS = (
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
)


@dataclass
class CheckResult:
    """Result of a single header check."""

    name: str
    passed: bool
    message: str


def check_hsts(headers):
    """Check that Strict-Transport-Security is set."""
    header_value = headers.get("strict-transport-security", "").strip()
    passed = bool(header_value)

    if passed:
        message = "Strict-Transport-Security is set."
    else:
        message = "Strict-Transport-Security is missing."

    return CheckResult(
        name="Strict-Transport-Security", passed=passed, message=message
    )


def check_csp(headers):
    """Check that an enforced Content-Security-Policy is set."""
    header_value = headers.get("content-security-policy", "").strip()
    passed = bool(header_value)

    if passed:
        message = "Content-Security-Policy is set."
    else:
        message = "Content-Security-Policy is missing."

    return CheckResult(
        name="Content-Security-Policy", passed=passed, message=message
    )


def check_clickjacking(headers):
    """Check for X-Frame-Options or CSP frame-ancestors."""
    x_frame_options = headers.get("x-frame-options", "").strip()
    csp = headers.get("content-security-policy", "").strip()
    passed = bool(x_frame_options) or "frame-ancestors" in csp.lower()

    if passed:
        message = "X-Frame-Options or CSP frame-ancestors is set."
    else:
        message = "Neither X-Frame-Options nor CSP frame-ancestors is set."

    return CheckResult(
        name="Clickjacking protection", passed=passed, message=message
    )


def check_x_content_type_options(headers):
    """Check that X-Content-Type-Options is set to nosniff."""
    header_value = headers.get("x-content-type-options", "").strip().lower()
    passed = header_value == "nosniff"

    if passed:
        message = "X-Content-Type-Options is set to nosniff."
    else:
        message = "X-Content-Type-Options is not set to nosniff."

    return CheckResult(
        name="X-Content-Type-Options", passed=passed, message=message
    )


def check_referrer_policy(headers):
    """Check that Referrer-Policy is set."""
    header_value = headers.get("referrer-policy", "").strip()
    passed = bool(header_value)

    if passed:
        message = "Referrer-Policy is set."
    else:
        message = "Referrer-Policy is missing."

    return CheckResult(name="Referrer-Policy", passed=passed, message=message)


def check_permissions_policy(headers):
    """Check that Permissions-Policy is set."""
    header_value = headers.get("permissions-policy", "").strip()
    passed = bool(header_value)

    if passed:
        message = "Permissions-Policy is set."
    else:
        message = "Permissions-Policy is missing."

    return CheckResult(
        name="Permissions-Policy", passed=passed, message=message
    )


def check_server_version(headers):
    """Check that the Server header does not reveal a version."""
    header_value = headers.get("server", "").strip()
    # Require a slash before the digit so names like AmazonS3 pass.
    passed = re.search(r"/\d", header_value) is None

    if passed:
        message = "Server header does not reveal a version."
    else:
        message = f"Server header reveals a version: {header_value}."

    return CheckResult(name="Server version", passed=passed, message=message)


def check_technology_headers(headers):
    """Check that no header reveals the server technology."""
    found = [
        name for name in TECHNOLOGY_HEADERS if headers.get(name, "").strip()
    ]
    passed = not found

    if passed:
        message = "No technology headers found."
    else:
        message = f"Technology headers found: {', '.join(found)}."

    return CheckResult(
        name="Technology headers", passed=passed, message=message
    )


CHECKS = (
    check_hsts,
    check_csp,
    check_clickjacking,
    check_x_content_type_options,
    check_referrer_policy,
    check_permissions_policy,
    check_server_version,
    check_technology_headers,
)


def evaluate_headers(headers):
    """Run all checks on the given response headers."""
    normalized_headers = {
        name.lower(): value for name, value in headers.items()
    }
    return [check(normalized_headers) for check in CHECKS]


def count_passed(results):
    """Return the number of checks that passed."""
    return sum(result.passed for result in results)

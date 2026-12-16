"""Tests for the scoring module."""

import pytest

from scoring import (
    CheckResult,
    check_clickjacking,
    check_csp,
    check_hsts,
    check_permissions_policy,
    check_referrer_policy,
    check_server_version,
    check_technology_headers,
    check_x_content_type_options,
    count_passed,
    evaluate_headers,
)


def test_check_hsts_passes_when_set():
    headers = {"strict-transport-security": "max-age=31536000"}
    result = check_hsts(headers)
    assert result.passed is True


def test_check_hsts_fails_when_missing():
    headers = {}
    result = check_hsts(headers)
    assert result.passed is False


def test_check_hsts_fails_when_value_is_empty():
    headers = {"strict-transport-security": "   "}
    result = check_hsts(headers)
    assert result.passed is False


def test_check_csp_passes_when_set():
    headers = {"content-security-policy": "default-src 'self'"}
    result = check_csp(headers)
    assert result.passed is True


def test_check_csp_fails_when_missing():
    headers = {}
    result = check_csp(headers)
    assert result.passed is False


def test_check_csp_fails_with_only_report_only():
    headers = {"content-security-policy-report-only": "default-src 'self'"}
    result = check_csp(headers)
    assert result.passed is False


def test_check_clickjacking_passes_with_x_frame_options():
    headers = {"x-frame-options": "DENY"}
    result = check_clickjacking(headers)
    assert result.passed is True


def test_check_clickjacking_passes_with_frame_ancestors():
    headers = {"content-security-policy": "frame-ancestors 'none'"}
    result = check_clickjacking(headers)
    assert result.passed is True


def test_check_clickjacking_ignores_directive_case():
    headers = {"content-security-policy": "FRAME-ANCESTORS 'none'"}
    result = check_clickjacking(headers)
    assert result.passed is True


def test_check_clickjacking_fails_without_protection():
    headers = {"content-security-policy": "default-src 'self'"}
    result = check_clickjacking(headers)
    assert result.passed is False


def test_check_x_content_type_options_passes_with_nosniff():
    headers = {"x-content-type-options": "nosniff"}
    result = check_x_content_type_options(headers)
    assert result.passed is True


def test_check_x_content_type_options_ignores_case_and_spaces():
    headers = {"x-content-type-options": " NoSniff "}
    result = check_x_content_type_options(headers)
    assert result.passed is True


def test_check_x_content_type_options_fails_with_other_value():
    headers = {"x-content-type-options": "sniff"}
    result = check_x_content_type_options(headers)
    assert result.passed is False


def test_check_x_content_type_options_fails_when_missing():
    headers = {}
    result = check_x_content_type_options(headers)
    assert result.passed is False


def test_check_referrer_policy_passes_when_set():
    headers = {"referrer-policy": "no-referrer"}
    result = check_referrer_policy(headers)
    assert result.passed is True


def test_check_referrer_policy_fails_when_missing():
    headers = {}
    result = check_referrer_policy(headers)
    assert result.passed is False


def test_check_permissions_policy_passes_when_set():
    headers = {"permissions-policy": "camera=()"}
    result = check_permissions_policy(headers)
    assert result.passed is True


def test_check_permissions_policy_fails_when_missing():
    headers = {}
    result = check_permissions_policy(headers)
    assert result.passed is False


@pytest.mark.parametrize(
    "server_value", ["nginx/1.18.0", "Apache/2.4.41 (Ubuntu)"]
)
def test_check_server_version_fails_when_version_is_shown(server_value):
    headers = {"server": server_value}
    result = check_server_version(headers)
    assert result.passed is False


@pytest.mark.parametrize(
    "headers", [{"server": "cloudflare"}, {"server": "AmazonS3"}, {}]
)
def test_check_server_version_passes_without_version(headers):
    result = check_server_version(headers)
    assert result.passed is True


def test_check_server_version_message_shows_value():
    headers = {"server": "nginx/1.18.0"}
    result = check_server_version(headers)
    assert result == CheckResult(
        name="Server version",
        passed=False,
        message="Server header reveals a version: nginx/1.18.0.",
    )


def test_check_technology_headers_passes_when_none_found():
    headers = {}
    result = check_technology_headers(headers)
    assert result.passed is True


def test_check_technology_headers_fails_with_x_powered_by():
    headers = {"x-powered-by": "PHP/8.3.0"}
    result = check_technology_headers(headers)
    assert result == CheckResult(
        name="Technology headers",
        passed=False,
        message="Technology headers found: x-powered-by.",
    )


def test_check_technology_headers_lists_all_found():
    headers = {"x-aspnet-version": "4.0.30319", "x-powered-by": "ASP.NET"}
    result = check_technology_headers(headers)
    assert (
        result.message
        == "Technology headers found: x-powered-by, x-aspnet-version."
    )


def test_check_technology_headers_ignores_empty_value():
    headers = {"x-powered-by": ""}
    result = check_technology_headers(headers)
    assert result.passed is True


def test_evaluate_headers_returns_results_in_check_order():
    headers = {}
    results = evaluate_headers(headers)
    assert [result.name for result in results] == [
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "Clickjacking protection",
        "X-Content-Type-Options",
        "Referrer-Policy",
        "Permissions-Policy",
        "Server version",
        "Technology headers",
    ]


def test_evaluate_headers_normalizes_header_names():
    headers = {"STRICT-TRANSPORT-SECURITY": "max-age=31536000"}
    results = evaluate_headers(headers)
    assert results[0].passed is True


def test_count_passed_counts_passed_results():
    results = [
        CheckResult(name="A", passed=True, message=""),
        CheckResult(name="B", passed=False, message=""),
        CheckResult(name="C", passed=True, message=""),
    ]
    assert count_passed(results) == 2


def test_count_passed_returns_zero_for_empty_list():
    results = []
    assert count_passed(results) == 0

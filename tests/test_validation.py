"""Tests for the validation module."""

import pytest

from validation import TargetURLError, validate_target_url


@pytest.mark.parametrize(
    "target_url",
    ["http://example.com", "https://example.com", "HTTPS://example.com"],
)
def test_validate_target_url_accepts_http_and_https(target_url):
    assert validate_target_url(target_url) == target_url


def test_validate_target_url_strips_whitespace():
    target_url = "  https://example.com \n"
    assert validate_target_url(target_url) == "https://example.com"


@pytest.mark.parametrize("target_url", ["", "   "])
def test_validate_target_url_rejects_empty_url(target_url):
    with pytest.raises(TargetURLError) as excinfo:
        validate_target_url(target_url)
    assert str(excinfo.value) == "Enter a URL to scan."


def test_validate_target_url_rejects_malformed_url():
    target_url = "http://["
    with pytest.raises(TargetURLError) as excinfo:
        validate_target_url(target_url)
    assert str(excinfo.value) == "The URL is not valid."


@pytest.mark.parametrize(
    "target_url",
    [
        "example.com",
        "localhost:5000",
        "ftp://example.com",
        "file:///etc/passwd",
        "javascript:alert(1)",
    ],
)
def test_validate_target_url_rejects_non_http_schemes(target_url):
    with pytest.raises(TargetURLError) as excinfo:
        validate_target_url(target_url)
    assert str(excinfo.value) == "The URL must start with http:// or https://."


@pytest.mark.parametrize(
    "target_url", ["https://", "https://:80", "http:///path"]
)
def test_validate_target_url_rejects_url_without_host(target_url):
    with pytest.raises(TargetURLError) as excinfo:
        validate_target_url(target_url)
    assert str(excinfo.value) == "The URL must include a host."

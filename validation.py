"""Validate target URLs before they are scanned."""

from urllib.parse import urlsplit

ALLOWED_SCHEMES = ("http", "https")


class TargetURLError(ValueError):
    """Raised when a target URL fails validation."""


def validate_target_url(target_url):
    """Validate the target URL and return it without extra whitespace.

    Raises TargetURLError with a message for the user when the
    URL is empty, is not http or https, or has no host.
    """
    target_url = target_url.strip()
    if not target_url:
        raise TargetURLError("Enter a URL to scan.")

    try:
        parsed_url = urlsplit(target_url)
    except ValueError as error:
        raise TargetURLError("The URL is not valid.") from error

    if parsed_url.scheme not in ALLOWED_SCHEMES:
        raise TargetURLError("The URL must start with http:// or https://.")
    if parsed_url.hostname is None:
        raise TargetURLError("The URL must include a host.")

    return target_url

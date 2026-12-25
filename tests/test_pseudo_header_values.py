"""Tests for pseudo-header value syntax validation."""

from __future__ import annotations

import pytest

import h2.exceptions
import h2.utilities

REQUEST_VALIDATORS = [
    (
        h2.utilities.validate_headers,
        h2.utilities.HeaderValidationFlags(
            is_client=False,
            is_trailer=False,
            is_response_header=False,
            is_push_promise=False,
        ),
    ),
    (
        h2.utilities.validate_outbound_headers,
        h2.utilities.HeaderValidationFlags(
            is_client=True,
            is_trailer=False,
            is_response_header=False,
            is_push_promise=False,
        ),
    ),
]

RESPONSE_VALIDATORS = [
    (
        h2.utilities.validate_headers,
        h2.utilities.HeaderValidationFlags(
            is_client=True,
            is_trailer=False,
            is_response_header=True,
            is_push_promise=False,
        ),
    ),
    (
        h2.utilities.validate_outbound_headers,
        h2.utilities.HeaderValidationFlags(
            is_client=False,
            is_trailer=False,
            is_response_header=True,
            is_push_promise=False,
        ),
    ),
]


def _request_with(name: bytes, value: bytes) -> list[tuple[bytes, bytes]]:
    headers = [
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"example.com"),
        (b":path", b"/"),
    ]
    for index, (header_name, _) in enumerate(headers):
        if header_name == name:
            headers[index] = (name, value)
            return headers

    if name == b":protocol":
        return [
            (b":method", b"CONNECT"),
            (b":protocol", value),
            (b":scheme", b"https"),
            (b":authority", b"example.com"),
            (b":path", b"/"),
        ]
    raise AssertionError


@pytest.mark.parametrize(("validator", "flags"), REQUEST_VALIDATORS)
@pytest.mark.parametrize(
    ("name", "value"),
    [
        (b":method", b""),
        (b":method", b"GET /admin HTTP/1.1"),
        (b":method", b"GE T"),
        (b":scheme", b""),
        (b":scheme", b"http /evil"),
        (b":scheme", b"https://example.com"),
        (b":scheme", b"1https"),
        (b":path", b""),
        (b":path", b"/admin HTTP/1.1"),
        (b":path", b"/a\tb"),
        (b":path", b"/\x01"),
        (b":path", b"/\x7f"),
        (b":path", b"/caf\xc3\xa9"),
        (b":path", b"/bad%2"),
        (b":path", b"/#fragment"),
        (b":path", b"*"),
        (b":authority", b""),
        (b":authority", b"example.com /evil"),
        (b":authority", b"example.com/evil"),
        (b":authority", b"example.com@evil.example"),
        (b":authority", b"example.com:bad"),
        (b":authority", b"example.com:65536"),
        (b":authority", b"exa mple.com"),
        (b":authority", b"example.com?query"),
        (b":authority", b"example.com#fragment"),
        (b":protocol", b""),
        (b":protocol", b"web socket"),
        (b":protocol", b"websocket/1"),
    ],
)
def test_invalid_request_pseudo_header_values_are_rejected(
    validator,
    flags,
    name,
    value,
) -> None:
    """Reject malformed request pseudo-header values in both directions."""
    with pytest.raises(h2.exceptions.ProtocolError):
        list(validator(_request_with(name, value), flags))


@pytest.mark.parametrize(("validator", "flags"), RESPONSE_VALIDATORS)
@pytest.mark.parametrize("value", [b"", b"20", b"abc", b"200 OK", b"1evil"])
def test_invalid_status_values_are_rejected(validator, flags, value) -> None:
    """Reject malformed response status values in both directions."""
    with pytest.raises(h2.exceptions.ProtocolError):
        list(validator([(b":status", value)], flags))


@pytest.mark.parametrize(("validator", "flags"), REQUEST_VALIDATORS)
@pytest.mark.parametrize(
    "headers",
    [
        [
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":path", b"/"),
            (b"host", b""),
        ],
        [
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b""),
            (b":path", b"/"),
        ],
        [
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":path", b"/"),
            (b"host", b"example.com /evil"),
        ],
        [
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":path", b"/"),
            (b"host", b"example.com@evil.example"),
        ],
    ],
)
def test_empty_authority_source_is_rejected(validator, flags, headers) -> None:
    """Reject empty or malformed :authority and Host values."""
    with pytest.raises(h2.exceptions.ProtocolError):
        list(validator(headers, flags))


@pytest.mark.parametrize(("validator", "flags"), REQUEST_VALIDATORS)
@pytest.mark.parametrize(
    "headers",
    [
        [(b":method", b"CONNECT"), (b"host", b"example.com:443")],
        [
            (b":method", b"CONNECT"),
            (b":protocol", b"websocket"),
            (b":scheme", b"https"),
            (b":path", b"/chat"),
            (b"host", b"example.com"),
        ],
    ],
)
def test_connect_requires_authority_pseudo_header(validator, flags, headers) -> None:
    """Require :authority even when CONNECT includes a Host field."""
    with pytest.raises(h2.exceptions.ProtocolError):
        list(validator(headers, flags))


@pytest.mark.parametrize(("validator", "flags"), REQUEST_VALIDATORS)
@pytest.mark.parametrize(
    "headers",
    [
        [
            (b":method", b"M-SEARCH"),
            (b":scheme", b"custom+scheme"),
            (b":authority", b"example.com"),
            (b":path", b"/search?q=foo%20bar"),
        ],
        [
            (b":method", b"OPTIONS"),
            (b":scheme", b"https"),
            (b":authority", b"[::1]:8443"),
            (b":path", b"*"),
        ],
        [
            (b":method", b"CONNECT"),
            (b":protocol", b"websocket"),
            (b":scheme", b"https"),
            (b":authority", b"[::1]:443"),
            (b":path", b"/chat"),
        ],
        [
            (b":method", b"M-SEARCH"),
            (b":scheme", b"custom+scheme"),
            (b":authority", b"user:password@example.com"),
            (b":path", b"/search"),
        ],
    ],
)
def test_valid_request_pseudo_header_values_are_accepted(
    validator,
    flags,
    headers,
) -> None:
    """Accept standard, extension, and CONNECT pseudo-header values."""
    assert list(validator(headers, flags))


@pytest.mark.parametrize(("validator", "flags"), RESPONSE_VALIDATORS)
@pytest.mark.parametrize("status", [b"100", b"200", b"204", b"599"])
def test_three_digit_status_values_are_accepted(validator, flags, status) -> None:
    """Accept syntactically valid three-digit status values."""
    assert list(validator([(b":status", status)], flags))


@pytest.mark.parametrize(("validator", "flags"), REQUEST_VALIDATORS)
def test_http_authority_rejects_userinfo_case_insensitively(
    validator,
    flags,
) -> None:
    """HTTP scheme matching is case-insensitive when prohibiting userinfo."""
    headers = [
        (b":method", b"GET"),
        (b":scheme", b"HTTP"),
        (b":authority", b"user:password@example.com"),
        (b":path", b"/"),
    ]
    with pytest.raises(h2.exceptions.ProtocolError):
        list(validator(headers, flags))

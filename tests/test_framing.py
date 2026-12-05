import pytest
from requests.structures import CaseInsensitiveDict

from headerhawk.checks.framing import check_framing


@pytest.mark.parametrize("headers,expected", [
    ({}, "No clickjacking protection"),
    ({"X-Frame-Options": "ALLOW-FROM https://a.example"}, "invalid value"),
    ({"X-Frame-Options": "DENY, SAMEORIGIN"}, "invalid value"),
    ({"Content-Security-Policy": "frame-ancestors *"}, "lets any site"),
    ({"Content-Security-Policy": "frame-ancestors https:"}, "lets any site"),
    ({"Content-Security-Policy": "frame-ancestors 'self' https://*"}, "lets any site"),
])
def test_framing_problems(headers, expected):
    found = check_framing(CaseInsensitiveDict(headers))
    assert len(found) == 1 and expected in found[0]["message"]


@pytest.mark.parametrize("headers", [
    {"X-Frame-Options": "DENY"},
    {"X-Frame-Options": " sameorigin "},
    {"X-Frame-Options": "DENY, DENY"},
    {"Content-Security-Policy": "frame-ancestors 'none'"},
    {"Content-Security-Policy": "frame-ancestors https://a.example"},
    {"Content-Security-Policy": "frame-ancestors *, frame-ancestors 'self'"},
    {"Content-Security-Policy": "frame-ancestors 'self'", "X-Frame-Options": "nonsense"},
])
def test_framing_protected(headers):
    assert check_framing(CaseInsensitiveDict(headers)) == []

from types import SimpleNamespace

import pytest
from urllib3._collections import HTTPHeaderDict

from headerhawk.checks.cookies import check_cookies


def response(*cookies):
    headers = HTTPHeaderDict()
    for cookie in cookies:
        headers.add("Set-Cookie", cookie)
    return SimpleNamespace(raw=SimpleNamespace(headers=headers))


def levels(findings):
    return [(f["check"], f["severity"]) for f in findings]


def test_cookie_without_flags_and_redirect_cookies():
    found = check_cookies([response("session=abc; Path=/"), response("session=x; Secure; HttpOnly; SameSite=Lax")])
    assert [f["message"] for f in found] == [
        "Cookie 'session' missing: secure, samesite",
        "Cookie 'session' missing httponly: scripts can read it (fine for e.g. CSRF tokens)",
    ]
    assert levels(found) == [("cookies", "medium"), ("cookies", "low")]


def test_samesite_none_without_secure():
    assert [f["message"] for f in check_cookies([response("pref=dark; SameSite=None; HttpOnly")])] == [
        "Cookie 'pref' missing: secure",
        "Cookie 'pref' has SameSite=None without Secure (browsers reject it)",
    ]


def test_script_readable_cookie_is_low():
    assert levels(check_cookies([response("csrftoken=x; Secure; SameSite=Lax")])) == [("cookies", "low")]


def test_secure_cookie_has_no_findings():
    assert check_cookies([response("id=1; Secure; HttpOnly; SameSite=Strict")]) == []


@pytest.mark.parametrize("cookie,expected", [
    ("__Host-id=1; Secure; HttpOnly; SameSite=Lax; Path=/", []),
    ("__Host-id=1; Secure; HttpOnly; SameSite=Lax; Path=/; Domain=example.com", ["HH-COOKIE-004"]),
    ("__host-id=1; Secure; HttpOnly; SameSite=Lax", ["HH-COOKIE-004"]),
    ("__Secure-id=1; Secure; HttpOnly; SameSite=Lax", []),
    ("__Secure-id=1; HttpOnly; SameSite=Lax", ["HH-COOKIE-001", "HH-COOKIE-004"]),
    ("sessionid=1; Secure; HttpOnly; SameSite=Lax; Path=/", ["HH-COOKIE-005"]),
    ("sessionid=1; Secure; HttpOnly; SameSite=Lax; Path=/; Domain=example.com", []),
    ("theme=dark; Secure; HttpOnly; SameSite=Lax; Path=/", []),
])
def test_cookie_prefixes(cookie, expected):
    assert [f["id"] for f in check_cookies([response(cookie)])] == expected


def test_cookie_findings_are_fingerprinted_by_name():
    assert [f["fingerprint"] for f in check_cookies([response("a=1; Secure; SameSite=Lax")])] == ["HH-COOKIE-003:a"]

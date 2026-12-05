from datetime import datetime, timezone

import pytest
from conftest import site_handler

from headerhawk.checks.securitytxt import check_security_txt, parse_expires

NOW = datetime(2026, 12, 5, tzinfo=timezone.utc)
VALID = "# Our policy\nContact: mailto:security@shop.example\nContact: https://shop.example/report\nExpires: 2027-06-30T23:00:00Z\n"


def check(serve, pages):
    port = serve(site_handler(pages))
    return [(f["id"], f["message"]) for f in check_security_txt(f"http://127.0.0.1:{port}", now=NOW)]


def test_valid_security_txt(serve):
    assert check(serve, {"/.well-known/security.txt": VALID}) == [
        ("HH-TXT-004", "security.txt found at /.well-known/security.txt (Contact: mailto:security@shop.example)")]


def test_legacy_location_and_problems(serve):
    assert check(serve, {"/security.txt": "Contact: mailto:a@b.example\nExpires: 2026-01-01T00:00:00Z\n"}) == [
        ("HH-TXT-004", "security.txt found at /security.txt (Contact: mailto:a@b.example)"),
        ("HH-TXT-002", "security.txt expired on 2026-01-01")]
    assert [i for i, _ in check(serve, {"/.well-known/security.txt": "Contact: mailto:a@b.example\n"})] == ["HH-TXT-004", "HH-TXT-003"]


@pytest.mark.parametrize("pages", [
    {},
    {"/.well-known/security.txt": "<html><body>Contact: us at the shop</body></html>"},
    {"/.well-known/security.txt": "Expires: 2027-01-01T00:00:00Z\n"},
    {"/.well-known/security.txt": ("/login",), "/login": "<html>Sign in</html>"},
])
def test_missing_security_txt(serve, pages):
    pages = {k: (302, v[0]) if isinstance(v, tuple) else v for k, v in pages.items()}
    assert [i for i, _ in check(serve, pages)] == ["HH-TXT-001"]


def test_unreachable_site_has_no_security_txt(closed_port):
    assert [f["id"] for f in check_security_txt(f"http://127.0.0.1:{closed_port}")] == ["HH-TXT-001"]


@pytest.mark.parametrize("value,expected", [
    ("2027-06-30T23:00:00Z", datetime(2027, 6, 30, 23, tzinfo=timezone.utc)),
    ("2027-06-30T23:00:00.000+02:00", datetime(2027, 6, 30, 21, tzinfo=timezone.utc)),
    ("2027-06-30", datetime(2027, 6, 30, tzinfo=timezone.utc)),
    ("next year", None),
])
def test_parse_expires(value, expected):
    assert parse_expires(value) == expected

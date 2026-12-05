import pytest
from requests.structures import CaseInsensitiveDict

from headerhawk.checks.hsts import check_hsts


@pytest.mark.parametrize("value,expected", [
    (None, [("hsts", "medium")]),
    ("includeSubDomains", [("hsts", "medium")]),
    ("max-age=0; includeSubDomains", [("hsts", "medium")]),
    ("max-age=3600; includeSubDomains", [("hsts", "medium")]),
    ('max-age="31536000"', [("hsts", "low")]),
    ("max-age=3600", [("hsts", "medium"), ("hsts", "low")]),
    ("max-age=31536000; includeSubDomains", []),
    ("max-age=31536000; includeSubDomains; preload", [("hsts", "info")]),
    ("max-age=15552000; preload", [("hsts", "low"), ("hsts", "low")]),
])
def test_hsts(value, expected):
    found = check_hsts(CaseInsensitiveDict({"Strict-Transport-Security": value} if value else {}))
    assert [(f["check"], f["severity"]) for f in found] == expected


def test_hsts_max_age_zero_message():
    assert "forget HSTS" in check_hsts(CaseInsensitiveDict({"Strict-Transport-Security": "max-age=0"}))[0]["message"]


def test_hsts_preload_readiness_messages():
    def messages(value):
        return [f["message"] for f in check_hsts(CaseInsensitiveDict({"Strict-Transport-Security": value}))]

    assert messages("max-age=63072000; includeSubDomains; preload") == ["HSTS is ready for the browser preload list (hstspreload.org)"]
    assert messages("max-age=15552000; preload")[-1] == (
        "HSTS asks for preloading but can't be preloaded: max-age below 31536000, no includeSubDomains")

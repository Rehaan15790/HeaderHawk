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
    ("max-age=31536000; includeSubDomains; preload", []),
])
def test_hsts(value, expected):
    found = check_hsts(CaseInsensitiveDict({"Strict-Transport-Security": value} if value else {}))
    assert [(f["check"], f["severity"]) for f in found] == expected


def test_hsts_max_age_zero_message():
    assert "forget HSTS" in check_hsts(CaseInsensitiveDict({"Strict-Transport-Security": "max-age=0"}))[0]["message"]

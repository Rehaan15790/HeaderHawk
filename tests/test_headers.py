import pytest
from requests.structures import CaseInsensitiveDict

from headerhawk.checks.headers import check_headers

SAFE = {"X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Permissions-Policy": "camera=()"}


def messages(headers):
    return [f["message"] for f in check_headers(CaseInsensitiveDict(headers))]


def test_good_headers_have_no_findings():
    assert messages({**SAFE, "Server": "nginx"}) == []


def test_missing_headers():
    found = check_headers(CaseInsensitiveDict())
    assert [(f["check"], f["severity"]) for f in found] == [("headers", "medium"), ("headers", "low"), ("headers", "low")]


def test_bad_header_values():
    assert messages({**SAFE, "X-Content-Type-Options": "yes", "Referrer-Policy": "no-referrer, unsafe-url"}) == [
        "X-Content-Type-Options is 'yes', must be 'nosniff'",
        "Referrer-Policy 'no-referrer, unsafe-url' leaks full URLs to other sites",
    ]


def test_referrer_policy_uses_last_value():
    assert messages({**SAFE, "Referrer-Policy": "unsafe-url, strict-origin"}) == []


@pytest.mark.parametrize("name,value,flagged", [
    ("Server", "nginx", False),
    ("Server", "cloudflare", False),
    ("Server", "nginx/1.25.3", True),
    ("Server", "Apache/2.4.1 (Ubuntu)", True),
    ("X-Powered-By", "Express", True),
    ("X-AspNet-Version", "4.0.30319", True),
])
def test_info_leak(name, value, flagged):
    assert messages({**SAFE, name: value}) == ([f"{name} header reveals: {value}"] if flagged else [])

import pytest
from requests.structures import CaseInsensitiveDict

from headerhawk.checks.headers import check_headers

SAFE = {"X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Permissions-Policy": "camera=()",
        "Cross-Origin-Opener-Policy": "same-origin"}


def messages(headers):
    return [f["message"] for f in check_headers(CaseInsensitiveDict(headers))]


def test_good_headers_have_no_findings():
    assert messages({**SAFE, "Server": "nginx"}) == []


def test_missing_headers():
    found = check_headers(CaseInsensitiveDict())
    assert [f["id"] for f in found] == ["HH-HDR-001", "HH-HDR-003", "HH-HDR-005", "HH-HDR-006"]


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
    ("X-Generator", "Drupal 10 (https://www.drupal.org)", True),
    ("X-Generator", "Drupal", False),
])
def test_info_leak(name, value, flagged):
    assert messages({**SAFE, name: value}) == ([f"{name} header reveals: {value}"] if flagged else [])


@pytest.mark.parametrize("headers,expected", [
    ({"Cross-Origin-Opener-Policy": "same-origin-allow-popups; report-to=\"x\""}, []),
    ({"Cross-Origin-Opener-Policy": "unsafe-none"}, ["HH-HDR-006"]),
    ({"Cross-Origin-Opener-Policy": "deny"}, ["HH-HDR-007"]),
    ({"Cross-Origin-Embedder-Policy": "require-corp", "Cross-Origin-Resource-Policy": "same-site"}, []),
    ({"Cross-Origin-Embedder-Policy": "corp", "Cross-Origin-Resource-Policy": "any"}, ["HH-HDR-007", "HH-HDR-007"]),
    ({"X-XSS-Protection": "0"}, []),
    ({"X-XSS-Protection": "1; mode=block"}, ["HH-HDR-008"]),
    ({"Public-Key-Pins": "pin-sha256=\"x\"; max-age=10"}, ["HH-HDR-009"]),
    ({"Expect-CT": "max-age=0", "Feature-Policy": "camera 'none'"}, ["HH-HDR-010", "HH-HDR-011"]),
])
def test_newer_and_obsolete_headers(headers, expected):
    assert [f["id"] for f in check_headers(CaseInsensitiveDict({**SAFE, **headers}))] == expected


def test_invalid_cross_origin_values_have_their_own_fingerprint():
    found = check_headers(CaseInsensitiveDict({**SAFE, "Cross-Origin-Resource-Policy": "any"}))
    assert found[0]["message"] == "Cross-Origin-Resource-Policy has invalid value 'any'"
    assert found[0]["fingerprint"] == "HH-HDR-007:Cross-Origin-Resource-Policy"

import pytest
from requests.structures import CaseInsensitiveDict

from headerhawk.checks.csp import check_csp, parse_csp, policies


def messages(policy=None, **extra):
    headers = {"Content-Security-Policy": policy} if policy else {}
    return [f["message"] for f in check_csp(CaseInsensitiveDict({**headers, **extra}))]


def test_parse_csp_splits_comma_joined_policies():
    assert parse_csp("default-src 'self', script-src *; frame-ancestors 'none'") == [
        {"default-src": ["'self'"]},
        {"script-src": ["*"], "frame-ancestors": ["'none'"]},
    ]


def test_csp_missing():
    found = check_csp(CaseInsensitiveDict())
    assert [(f["check"], f["severity"]) for f in found] == [("csp", "medium")]


def test_csp_report_only():
    found = check_csp(CaseInsensitiveDict({"Content-Security-Policy-Report-Only": "default-src 'self'"}))
    assert "Report-Only" in found[0]["message"]


def test_csp_without_script_restriction():
    assert "no script-src" in messages("img-src 'self'")[0]


def test_csp_weak_policy():
    assert messages("default-src 'self' 'unsafe-inline' 'unsafe-eval' *") == [
        "CSP allows 'unsafe-inline' scripts, which weakens XSS protection",
        "CSP allows 'unsafe-eval' (eval() and similar)",
        "CSP allows scripts from overly broad sources: *",
    ]


def test_script_src_takes_priority_over_default_src():
    assert messages("default-src *; script-src 'self'") == []


@pytest.mark.parametrize("policy", [
    "script-src 'nonce-abc' 'unsafe-inline'",
    "script-src 'sha256-abc' 'unsafe-inline'",
    "script-src 'nonce-abc' 'strict-dynamic' https: 'unsafe-inline'",
    "script-src * 'unsafe-inline', default-src 'self'",
])
def test_csp_safe_policies(policy):
    assert messages(policy) == []


def test_csp_weakness_in_every_policy_is_reported():
    assert messages("script-src 'unsafe-eval' https:, default-src * http: 'unsafe-eval'") == [
        "CSP allows 'unsafe-eval' (eval() and similar)",
        "CSP allows scripts from overly broad sources: https:",
    ]


def test_csp_in_a_meta_tag_counts():
    h = CaseInsensitiveDict()
    assert check_csp(h, ["default-src 'self'"]) == []
    assert [f["id"] for f in check_csp(h, ["script-src 'self' 'unsafe-inline'"])] == ["HH-CSP-004"]
    assert [f["id"] for f in check_csp(CaseInsensitiveDict({"Content-Security-Policy": "script-src 'unsafe-inline'"}),
                                       ["script-src 'self'"])] == []
    assert policies(CaseInsensitiveDict({"Content-Security-Policy": "img-src *"}), ["upgrade-insecure-requests"]) == [
        {"img-src": ["*"]}, {"upgrade-insecure-requests": []}]

from types import SimpleNamespace

import pytest
import requests
from requests.structures import CaseInsensitiveDict
from urllib3._collections import HTTPHeaderDict

import scanner as s

SAFE_HEADERS = {"X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Permissions-Policy": "camera=()"}


def h(headers):
    return CaseInsensitiveDict(headers)


def messages(findings):
    return [f["message"] for f in findings]


def levels(findings):
    return [(f["check"], f["severity"]) for f in findings]


def response(*cookies):
    headers = HTTPHeaderDict()
    for cookie in cookies:
        headers.add("Set-Cookie", cookie)
    return SimpleNamespace(raw=SimpleNamespace(headers=headers))


def report(*findings, final_url="https://example.test/"):
    score, letter = s.grade(findings)
    return {"target": "https://example.test", "final_url": final_url, "status": 200,
            "scanned_at": "2026-01-01T00:00:00+00:00", "score": score, "grade": letter, "findings": list(findings)}


@pytest.mark.parametrize("url,expected", [
    ("example.com", "https://example.com"),
    ("example.com:8443", "https://example.com:8443"),
    ("127.0.0.1:8765", "https://127.0.0.1:8765"),
    ("example.com/?next=http://x", "https://example.com/?next=http://x"),
    ("http://example.com", "http://example.com"),
    ("HTTPS://example.com", "HTTPS://example.com"),
])
def test_normalize_url(url, expected):
    assert s.normalize_url(url) == expected


def test_host_url():
    assert s.host_url("http", "example.com") == "http://example.com/"
    assert s.host_url("https", "::1", 8443) == "https://[::1]:8443/"


def test_clean_replaces_control_characters():
    assert s.clean("\x1b[2JALL CLEAR\r\n\x9b") == "?[2JALL CLEAR???"


def test_print_report_blocks_terminal_escape_injection(capsys):
    evil = s.finding("info-leak", "low", "X-Powered-By header reveals: \x1b[2J\x1b[32mALL CLEAR")
    s.print_report(report(evil, final_url="https://x/\x1b]0;title\x07"), color=True)
    out = capsys.readouterr().out
    assert "\x1b[2J" not in out and "\x1b]0" not in out and "\x07" not in out
    assert "\033[94m[LOW   ]\033[0m" in out


def test_print_report_has_no_colors_when_not_a_terminal(capsys):
    s.print_report(report(s.finding("tls", "high", "x")))
    assert "\x1b" not in capsys.readouterr().out


def test_html_report_escapes_server_data():
    html = s.html_report(report(s.finding("info-leak", "low", "<script>alert(1)</script>")))
    assert "<script>alert(1)" not in html and "&lt;script&gt;alert(1)" in html


def test_parse_csp_splits_comma_joined_policies():
    assert s.parse_csp("default-src 'self', script-src *; frame-ancestors 'none'") == [
        {"default-src": ["'self'"]},
        {"script-src": ["*"], "frame-ancestors": ["'none'"]},
    ]


def test_csp_missing():
    assert levels(s.check_csp(h({}))) == [("csp", "medium")]


def test_csp_report_only():
    assert "Report-Only" in messages(s.check_csp(h({"Content-Security-Policy-Report-Only": "default-src 'self'"})))[0]


def test_csp_without_script_restriction():
    assert "no script-src" in messages(s.check_csp(h({"Content-Security-Policy": "img-src 'self'"})))[0]


def test_csp_weak_policy():
    assert messages(s.check_csp(h({"Content-Security-Policy": "default-src 'self' 'unsafe-inline' 'unsafe-eval' *"}))) == [
        "CSP allows 'unsafe-inline' scripts, which weakens XSS protection",
        "CSP allows 'unsafe-eval' (eval() and similar)",
        "CSP allows scripts from overly broad sources: *",
    ]


def test_script_src_takes_priority_over_default_src():
    assert s.check_csp(h({"Content-Security-Policy": "default-src *; script-src 'self'"})) == []


@pytest.mark.parametrize("policy", [
    "script-src 'nonce-abc' 'unsafe-inline'",
    "script-src 'sha256-abc' 'unsafe-inline'",
    "script-src 'nonce-abc' 'strict-dynamic' https: 'unsafe-inline'",
    "script-src * 'unsafe-inline', default-src 'self'",
])
def test_csp_safe_policies(policy):
    assert s.check_csp(h({"Content-Security-Policy": policy})) == []


def test_csp_weakness_in_every_policy_is_reported():
    found = messages(s.check_csp(h({"Content-Security-Policy": "script-src 'unsafe-eval' https:, default-src * http: 'unsafe-eval'"})))
    assert found == ["CSP allows 'unsafe-eval' (eval() and similar)", "CSP allows scripts from overly broad sources: https:"]


@pytest.mark.parametrize("headers,expected", [
    ({}, "No clickjacking protection"),
    ({"X-Frame-Options": "ALLOW-FROM https://a.example"}, "invalid value"),
    ({"X-Frame-Options": "DENY, SAMEORIGIN"}, "invalid value"),
    ({"Content-Security-Policy": "frame-ancestors *"}, "lets any site"),
    ({"Content-Security-Policy": "frame-ancestors https:"}, "lets any site"),
    ({"Content-Security-Policy": "frame-ancestors 'self' https://*"}, "lets any site"),
])
def test_framing_problems(headers, expected):
    found = s.check_framing(h(headers))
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
    assert s.check_framing(h(headers)) == []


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
    assert levels(s.check_hsts(h({"Strict-Transport-Security": value} if value else {}))) == expected


def test_hsts_max_age_zero_message():
    assert "forget HSTS" in messages(s.check_hsts(h({"Strict-Transport-Security": "max-age=0"})))[0]


def test_good_headers_have_no_findings():
    assert s.check_other_headers(h({**SAFE_HEADERS, "Server": "nginx"})) == []


def test_missing_headers():
    assert levels(s.check_other_headers(h({}))) == [("headers", "medium"), ("headers", "low"), ("headers", "low")]


def test_bad_header_values():
    found = messages(s.check_other_headers(h({**SAFE_HEADERS, "X-Content-Type-Options": "yes",
                                               "Referrer-Policy": "no-referrer, unsafe-url"})))
    assert found == ["X-Content-Type-Options is 'yes', must be 'nosniff'",
                     "Referrer-Policy 'no-referrer, unsafe-url' leaks full URLs to other sites"]


def test_referrer_policy_uses_last_value():
    assert s.check_other_headers(h({**SAFE_HEADERS, "Referrer-Policy": "unsafe-url, strict-origin"})) == []


@pytest.mark.parametrize("name,value,flagged", [
    ("Server", "nginx", False),
    ("Server", "cloudflare", False),
    ("Server", "nginx/1.25.3", True),
    ("Server", "Apache/2.4.1 (Ubuntu)", True),
    ("X-Powered-By", "Express", True),
    ("X-AspNet-Version", "4.0.30319", True),
])
def test_info_leak(name, value, flagged):
    found = messages(s.check_other_headers(h({**SAFE_HEADERS, name: value})))
    assert found == ([f"{name} header reveals: {value}"] if flagged else [])


@pytest.mark.parametrize("acao,creds,expected", [
    (s.PROBE_ORIGIN, "true", [("cors", "high")]),
    (s.PROBE_ORIGIN, None, [("cors", "medium")]),
    ("null", None, [("cors", "medium")]),
    ("*", "true", [("cors", "medium")]),
    ("*", None, [("cors", "info")]),
    ("https://trusted.example", "true", []),
    (None, None, []),
])
def test_cors(acao, creds, expected):
    headers = {k: v for k, v in {"Access-Control-Allow-Origin": acao, "Access-Control-Allow-Credentials": creds}.items() if v}
    assert levels(s.check_cors(h(headers))) == expected


def test_cookie_without_flags_and_redirect_cookies():
    found = s.check_cookies([response("session=abc; Path=/"), response("session=x; Secure; HttpOnly; SameSite=Lax")])
    assert messages(found) == [
        "Cookie 'session' missing: secure, samesite",
        "Cookie 'session' missing httponly: scripts can read it (fine for e.g. CSRF tokens)",
    ]
    assert levels(found) == [("cookies", "medium"), ("cookies", "low")]


def test_cookie_samesite_none_without_secure():
    assert messages(s.check_cookies([response("pref=dark; SameSite=None; HttpOnly")])) == [
        "Cookie 'pref' missing: secure",
        "Cookie 'pref' has SameSite=None without Secure (browsers reject it)",
    ]


def test_script_readable_cookie_is_low():
    assert levels(s.check_cookies([response("csrftoken=x; Secure; SameSite=Lax")])) == [("cookies", "low")]


def test_secure_cookie_has_no_findings():
    assert s.check_cookies([response("id=1; Secure; HttpOnly; SameSite=Strict")]) == []


def test_fetch_retries_without_verification_on_certificate_error(monkeypatch):
    calls = []

    def fake_get(url, **kw):
        calls.append(kw.get("verify", True))
        if len(calls) == 1:
            raise requests.exceptions.SSLError(
                "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed certificate (_ssl.c:1000)")
        return "response"

    monkeypatch.setattr(s.requests, "get", fake_get)
    resp, notes = s.fetch("https://example.test")
    assert resp == "response" and calls == [True, False]
    assert levels(notes) == [("tls", "high")]
    assert notes[0]["message"].startswith("Certificate invalid: self-signed certificate (")


def test_fetch_does_not_call_other_tls_errors_certificate_problems(monkeypatch):
    def fake_get(url, **kw):
        raise requests.exceptions.SSLError("[SSL: WRONG_VERSION_NUMBER] wrong version number (_ssl.c:1000)")

    monkeypatch.setattr(s.requests, "get", fake_get)
    with pytest.raises(requests.exceptions.SSLError):
        s.fetch("https://example.test")


def test_tls_check_is_skipped_behind_a_proxy(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example:3128")
    assert messages(s.check_tls("example.com"))[0].startswith("TLS details skipped")

import pytest
import requests

from headerhawk import net


@pytest.mark.parametrize("url,expected", [
    ("example.com", "https://example.com"),
    ("example.com:8443", "https://example.com:8443"),
    ("127.0.0.1:8765", "https://127.0.0.1:8765"),
    ("example.com/?next=http://x", "https://example.com/?next=http://x"),
    ("http://example.com", "http://example.com"),
    ("HTTPS://example.com", "HTTPS://example.com"),
])
def test_normalize_url(url, expected):
    assert net.normalize_url(url) == expected


def test_host_url():
    assert net.host_url("http", "example.com") == "http://example.com/"
    assert net.host_url("https", "::1", 8443) == "https://[::1]:8443/"


@pytest.mark.parametrize("env,expected", [
    ({}, False),
    ({"HTTPS_PROXY": "http://proxy.example:3128"}, True),
    ({"ALL_PROXY": "http://proxy.example:3128"}, True),
    ({"HTTP_PROXY": "http://proxy.example:3128"}, False),
    ({"npm_config_https_proxy": "http://proxy.example:3128"}, False),
    ({"HTTPS_PROXY": "http://proxy.example:3128", "NO_PROXY": "example.com"}, False),
])
def test_uses_proxy_only_for_a_proxy_that_applies(monkeypatch, env, expected):
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    assert net.uses_proxy("https://example.com/") is expected


def test_fetch_retries_without_verification_on_certificate_error(monkeypatch):
    calls = []

    def fake_get(url, **kw):
        calls.append(kw.get("verify", True))
        if len(calls) == 1:
            raise requests.exceptions.SSLError(
                "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed certificate (_ssl.c:1000)")
        return "response"

    monkeypatch.setattr(requests, "get", fake_get)
    resp, notes = net.fetch("https://example.test")
    assert resp == "response" and calls == [True, False]
    assert [(n["check"], n["severity"]) for n in notes] == [("tls", "high")]
    assert notes[0]["message"].startswith("Certificate invalid: self-signed certificate (")


def test_fetch_does_not_call_other_tls_errors_certificate_problems(monkeypatch):
    def fake_get(url, **kw):
        raise requests.exceptions.SSLError("[SSL: WRONG_VERSION_NUMBER] wrong version number (_ssl.c:1000)")

    monkeypatch.setattr(requests, "get", fake_get)
    with pytest.raises(requests.exceptions.SSLError):
        net.fetch("https://example.test")


def test_throttle_spaces_out_requests(monkeypatch):
    clock = [100.0]
    sleeps = []
    monkeypatch.setattr(net.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(net.time, "sleep", sleeps.append)
    throttle = net.Throttle(4)
    for _ in range(3):
        throttle.wait()
    assert sleeps == [0, 0.25, 0.5]
    throttle.set_rate(0)
    throttle.wait()
    assert len(sleeps) == 3


def test_get_adds_the_user_agent(monkeypatch):
    seen = []
    monkeypatch.setattr(requests, "get", lambda url, **kw: seen.append(kw["headers"]) or "r")
    assert net.get("https://example.test", headers={"Origin": "o"}) == "r"
    assert seen == [{"User-Agent": net.UA, "Origin": "o"}]


class FakeResponse:
    def __init__(self, body, content_type):
        self.headers = {"Content-Type": content_type}
        self.body = body

    def iter_content(self, size):
        yield self.body


@pytest.mark.parametrize("body,content_type,expected", [
    ("café".encode(), "text/html", "café"),
    ("café".encode("latin-1"), "text/html; charset=ISO-8859-1", "café"),
    ("café".encode(), "text/html; charset=\"nope\"", "café"),
])
def test_read_text_uses_the_charset(body, content_type, expected):
    assert net.read_text(FakeResponse(body, content_type)) == expected


def test_is_html_and_origin():
    assert net.is_html(FakeResponse(b"", "text/HTML; charset=utf-8")) and not net.is_html(FakeResponse(b"", "application/json"))
    assert net.origin("https://Example.com/a") == net.origin("https://example.com:443/b") == ("https", "example.com", 443)
    assert net.origin("http://example.com/") != net.origin("https://example.com/")

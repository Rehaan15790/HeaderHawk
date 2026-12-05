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

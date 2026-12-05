import re
from datetime import datetime, timedelta, timezone

import pytest

from headerhawk.checks import tls
from headerhawk.findings import finding
from headerhawk.scanner import scan


def levels(findings):
    return [(f["check"], f["severity"]) for f in findings]


def messages(findings):
    return [f["message"] for f in findings]


@pytest.fixture
def old_tls(tls_server):
    if tls.handshake("127.0.0.1", tls_server("TLSv1", "TLSv1"), "TLSv1") is not True:
        pytest.skip("this Python's OpenSSL cannot make TLS 1.0 handshakes")


def test_valid_certificate(tls_server, trust):
    found = tls.check_certificate("127.0.0.1", tls_server())
    assert levels(found) == [("tls", "info")]
    assert re.fullmatch(r"Certificate valid until \d{4}-\d\d-\d\d \(\d+ days\)", found[0]["message"])


def test_certificate_expiring_soon(tls_server, trust):
    port = tls_server(not_after=datetime.now(timezone.utc) + timedelta(days=10))
    found = tls.check_certificate("127.0.0.1", port)
    assert levels(found) == [("tls", "info"), ("tls", "medium")]
    assert re.fullmatch(r"Certificate expires in (9|10) days", found[1]["message"])


def test_untrusted_certificate(tls_server):
    found = tls.check_certificate("127.0.0.1", tls_server())
    assert levels(found) == [("tls", "high")]
    assert "unable to get local issuer certificate" in found[0]["message"]


def test_certificate_for_another_host(tls_server, trust):
    found = tls.check_certificate("127.0.0.1", tls_server(names=("example.test",)))
    assert levels(found) == [("tls", "high")] and "mismatch" in found[0]["message"]


def test_certificate_check_connection_failure(closed_port):
    assert levels(tls.check_certificate("127.0.0.1", closed_port)) == [("tls", "medium")]


def test_certificate_check_uses_the_same_trust_as_requests(monkeypatch, tmp_path):
    monkeypatch.setenv("CURL_CA_BUNDLE", str(tmp_path))
    assert tls.ca_bundle() == str(tmp_path)
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", "bundle.pem")
    assert tls.ca_bundle() == "bundle.pem"


def test_modern_server(tls_server):
    assert tls.check_protocols("127.0.0.1", tls_server("TLSv1_2", "TLSv1_3")) == [
        finding("tls", "info", "Protocols accepted: TLS 1.2, TLS 1.3")]


def test_server_without_tls_13(tls_server):
    found = tls.check_protocols("127.0.0.1", tls_server("TLSv1_2", "TLSv1_2"))
    assert levels(found) == [("tls", "info"), ("tls", "low")]
    assert messages(found) == ["Protocols accepted: TLS 1.2", "Server does not support TLS 1.3"]


def test_server_that_still_accepts_old_versions(tls_server, old_tls):
    found = tls.check_protocols("127.0.0.1", tls_server("TLSv1", "TLSv1_3"))
    assert messages(found) == [
        "Protocols accepted: TLS 1.0, TLS 1.1, TLS 1.2, TLS 1.3",
        "Server still accepts TLS 1.0 and TLS 1.1, which were deprecated in 2021 (RFC 8996)",
    ]
    assert found[1]["severity"] == "medium" and "ssl_protocols TLSv1.2 TLSv1.3" in found[1]["fix"]


def test_server_with_only_old_versions(tls_server, old_tls):
    found = tls.check_protocols("127.0.0.1", tls_server("TLSv1", "TLSv1"))
    assert levels(found) == [("tls", "info"), ("tls", "medium"), ("tls", "high")]
    assert messages(found)[0] == "Protocols accepted: TLS 1.0"


def fake_results(monkeypatch, **results):
    monkeypatch.setattr(tls, "handshake", lambda host, port, version: results[version])


def test_versions_this_python_cannot_try_are_reported_not_guessed(monkeypatch):
    fake_results(monkeypatch, TLSv1=None, TLSv1_1=None, TLSv1_2=True, TLSv1_3=True)
    assert messages(tls.check_protocols("example.test")) == [
        "Protocols accepted: TLS 1.2, TLS 1.3 (this Python's OpenSSL cannot test TLS 1.0, TLS 1.1)"]


def test_unknown_tls_13_result_is_not_a_finding(monkeypatch):
    fake_results(monkeypatch, TLSv1=False, TLSv1_1=False, TLSv1_2=True, TLSv1_3=None)
    assert levels(tls.check_protocols("example.test")) == [("tls", "info")]


def test_no_successful_handshake_is_inconclusive(monkeypatch):
    fake_results(monkeypatch, TLSv1=False, TLSv1_1=False, TLSv1_2=False, TLSv1_3=False)
    assert tls.check_protocols("example.test") == [finding("tls", "info", "Protocols accepted: none")]


def test_handshake_results(tls_server, closed_port):
    port = tls_server("TLSv1_2", "TLSv1_2")
    assert tls.handshake("127.0.0.1", port, "TLSv1_2") is True
    assert tls.handshake("127.0.0.1", port, "TLSv1_3") is False
    assert tls.handshake("127.0.0.1", closed_port, "TLSv1_2") is False
    assert tls.handshake("127.0.0.1", port, "SSLv2") is None


def test_tls_checks_are_skipped_behind_a_proxy(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example:3128")
    assert messages(tls.check_tls("example.com")) == [
        "TLS checks skipped: a proxy is configured, and these checks would connect around it"]


def test_check_tls_combines_certificate_and_protocols(tls_server, trust):
    port = tls_server()
    assert levels(tls.check_tls("127.0.0.1", port)) == [("tls", "info"), ("tls", "info")]
    assert messages(tls.check_tls("127.0.0.1", port, certificate=False)) == ["Protocols accepted: TLS 1.2, TLS 1.3"]


SECURE_HEADERS = [
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "camera=()"),
]


def test_scan_of_a_well_configured_https_site(serve, tls_context, trust):
    port = serve(headers=SECURE_HEADERS, tls=tls_context())
    report = scan(f"https://127.0.0.1:{port}/", check_files=False)
    assert levels(report["findings"]) == [("https", "info"), ("tls", "info"), ("tls", "info")]
    assert (report["score"], report["grade"]) == (100, "A")


def test_scan_continues_after_a_certificate_failure(serve, tls_context):
    port = serve(headers=SECURE_HEADERS, tls=tls_context())
    report = scan(f"https://127.0.0.1:{port}/")
    found = messages(report["findings"])
    assert found[0].startswith("Certificate invalid: ") and found[0].endswith("(other checks ran without verification)")
    assert "Protocols accepted: TLS 1.2, TLS 1.3" in found
    assert not any(m.startswith("Certificate valid until") for m in found)
    assert report["grade"] == "C"

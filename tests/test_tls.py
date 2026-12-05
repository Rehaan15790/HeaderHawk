import re
from datetime import datetime, timedelta, timezone

import pytest
import requests
import trustme
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from headerhawk import scanner
from headerhawk.checks import tls
from headerhawk.checks.tls import Handshake
from headerhawk.findings import finding
from headerhawk.scanner import scan

RSA = trustme.KeyType.RSA


def levels(findings):
    return [(f["check"], f["severity"]) for f in findings]


def ids(findings):
    return [f["id"] for f in findings]


def messages(findings):
    return [f["message"] for f in findings]


def protocols(port):
    return tls.check_protocols({name: tls.handshake("127.0.0.1", port, (v, v)) for name, v in tls.PROTOCOLS})


@pytest.fixture
def old_tls(tls_server):
    if tls.handshake("127.0.0.1", tls_server("TLSv1", "TLSv1"), ("TLSv1", "TLSv1")).ok is not True:
        pytest.skip("this Python's OpenSSL cannot make TLS 1.0 handshakes")


def test_valid_certificate(tls_server, trust):
    found = tls.check_certificate("127.0.0.1", tls_server())
    assert ids(found) == ["HH-TLS-004"]
    assert re.fullmatch(r"Certificate valid until \d{4}-\d\d-\d\d \(\d+ days\)", found[0]["message"])


def test_certificate_expiring_soon(tls_server, trust):
    port = tls_server(not_after=datetime.now(timezone.utc) + timedelta(days=10))
    found = tls.check_certificate("127.0.0.1", port)
    assert ids(found) == ["HH-TLS-004", "HH-TLS-003"]
    assert re.fullmatch(r"Certificate expires in (9|10) days", found[1]["message"])


def test_untrusted_certificate(tls_server):
    found = tls.check_certificate("127.0.0.1", tls_server())
    assert levels(found) == [("tls", "high")]
    assert "unable to get local issuer certificate" in found[0]["message"]


def test_certificate_for_another_host(tls_server, trust):
    found = tls.check_certificate("127.0.0.1", tls_server(names=("example.test",)))
    assert ids(found) == ["HH-TLS-001"] and "mismatch" in found[0]["message"]


def test_certificate_check_connection_failure(closed_port):
    assert ids(tls.check_certificate("127.0.0.1", closed_port)) == ["HH-TLS-002"]


def test_certificate_check_uses_the_same_trust_as_requests(monkeypatch, tmp_path):
    monkeypatch.setenv("CURL_CA_BUNDLE", str(tmp_path))
    assert tls.ca_bundle() == str(tmp_path)
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", "bundle.pem")
    assert tls.ca_bundle() == "bundle.pem"


def test_modern_server(tls_server):
    assert messages(protocols(tls_server("TLSv1_2", "TLSv1_3"))) == ["Protocols accepted: TLS 1.2, TLS 1.3"]


def test_server_without_tls_13(tls_server):
    found = protocols(tls_server("TLSv1_2", "TLSv1_2"))
    assert ids(found) == ["HH-TLS-006", "HH-TLS-009"]
    assert messages(found) == ["Protocols accepted: TLS 1.2", "Server does not support TLS 1.3"]


def test_server_that_still_accepts_old_versions(tls_server, old_tls):
    found = protocols(tls_server("TLSv1", "TLSv1_3"))
    assert messages(found) == [
        "Protocols accepted: TLS 1.0, TLS 1.1, TLS 1.2, TLS 1.3",
        "Server still accepts TLS 1.0 and TLS 1.1, which were deprecated in 2021 (RFC 8996)",
    ]
    assert found[1]["severity"] == "medium" and "ssl_protocols TLSv1.2 TLSv1.3" in found[1]["fix"]


def test_server_with_only_old_versions(tls_server, old_tls):
    found = protocols(tls_server("TLSv1", "TLSv1"))
    assert ids(found) == ["HH-TLS-006", "HH-TLS-007", "HH-TLS-008"]
    assert messages(found)[0] == "Protocols accepted: TLS 1.0"


def results(**oks):
    return {name: Handshake(oks[version]) for name, version in tls.PROTOCOLS}


def test_versions_this_python_cannot_try_are_reported_not_guessed():
    assert messages(tls.check_protocols(results(TLSv1=None, TLSv1_1=None, TLSv1_2=True, TLSv1_3=True))) == [
        "Protocols accepted: TLS 1.2, TLS 1.3 (this Python's OpenSSL cannot test TLS 1.0, TLS 1.1)"]


def test_unknown_tls_13_result_is_not_a_finding():
    assert ids(tls.check_protocols(results(TLSv1=False, TLSv1_1=False, TLSv1_2=True, TLSv1_3=None))) == ["HH-TLS-006"]


def test_no_successful_handshake_is_inconclusive():
    assert messages(tls.check_protocols(results(TLSv1=False, TLSv1_1=False, TLSv1_2=False, TLSv1_3=False))) == [
        "Protocols accepted: none"]


def test_handshake_results(tls_server, closed_port):
    port = tls_server("TLSv1_2", "TLSv1_2")
    ok = tls.handshake("127.0.0.1", port, ("TLSv1_2", "TLSv1_2"))
    assert ok.ok is True and ok.der.startswith(b"\x30") and ok.alpn is None
    assert tls.handshake("127.0.0.1", port, ("TLSv1_3", "TLSv1_3")).ok is False
    assert tls.handshake("127.0.0.1", closed_port, ("TLSv1_2", "TLSv1_2")) == Handshake(False)
    assert tls.handshake("127.0.0.1", port, ("SSLv2", "SSLv2")) == Handshake(None)
    assert tls.handshake("127.0.0.1", port, ciphers="NO-SUCH-CIPHER") == Handshake(None)


def test_null_and_anonymous_cipher_suites(tls_server):
    port = tls_server("TLSv1_2", "TLSv1_2", ciphers="ALL:COMPLEMENTOFALL:!RC4:!3DES")
    found = tls.check_ciphers("127.0.0.1", port, tls13=False)
    assert ids(found)[:2] == ["HH-TLS-010", "HH-TLS-011"] and levels(found)[:2] == [("tls", "high")] * 2
    assert all(f["id"] == "HH-TLS-017" for f in found[2:])


def test_modern_ciphers_have_no_findings(tls_server):
    assert set(ids(tls.check_ciphers("127.0.0.1", tls_server("TLSv1_2", "TLSv1_2"), tls13=False))) <= {"HH-TLS-017"}


def test_static_rsa_has_no_forward_secrecy(tls_server):
    port = tls_server("TLSv1_2", "TLSv1_2", ciphers="kRSA", key_type=RSA)
    assert "HH-TLS-014" in ids(tls.check_ciphers("127.0.0.1", port, tls13=False))
    assert "HH-TLS-014" not in ids(tls.check_ciphers("127.0.0.1", port, tls13=True))


def test_1024_bit_diffie_hellman(tls_server, dh1024):
    port = tls_server("TLSv1_2", "TLSv1_2", ciphers="kEDH:!aNULL", key_type=RSA, dh=dh1024)
    assert ids(tls.check_dh("127.0.0.1", port)) == ["HH-TLS-016"]
    assert tls.check_dh("127.0.0.1", tls_server("TLSv1_2", "TLSv1_2")) == []


@pytest.mark.parametrize("reason", ["DH_KEY_TOO_SMALL", "BAD_DH_VALUE"])
def test_tiny_or_invalid_diffie_hellman_is_refused_even_at_the_lowest_level(monkeypatch, reason):
    monkeypatch.setattr(tls, "handshake", lambda *a, **kw: Handshake(False, reason))
    assert ids(tls.check_dh("example.test", 443)) == ["HH-TLS-015"]


def test_diffie_hellman_too_broken_for_any_handshake(monkeypatch):
    monkeypatch.setattr(tls, "handshake", lambda *a, **kw: Handshake(False, "BAD_DH_VALUE"))
    assert ids(tls.check_tls("example.test", 443, certificate=False)) == ["HH-TLS-006", "HH-TLS-015"]


def test_a_server_without_dhe_is_not_reported(monkeypatch):
    monkeypatch.setattr(tls, "handshake", lambda *a, **kw: Handshake(False, "SSLV3_ALERT_HANDSHAKE_FAILURE"))
    assert tls.check_dh("example.test", 443) == []


def test_cipher_checks_this_python_cannot_run(monkeypatch):
    monkeypatch.setattr(tls, "handshake", lambda host, port, versions=None, ciphers="", level=0, alpn=None:
                        Handshake(None if ciphers in ("RC4", "3DES") else False))
    assert messages(tls.check_ciphers("example.test", 443, tls13=True)) == [
        "Cipher checks: this Python's OpenSSL cannot test RC4, 3DES"]


def self_signed_der(key):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "weak.example")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
            .not_valid_before(datetime(2026, 1, 1)).not_valid_after(datetime(2027, 1, 1)).sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.DER)


def test_certificate_keys():
    weak = self_signed_der(rsa.generate_private_key(public_exponent=65537, key_size=1024))
    assert messages(tls.check_key(weak)) == ["Certificate uses a weak 1024-bit RSA key"]
    assert tls.describe_key(weak) == ("1024-bit RSA", True)
    strong = trustme.CA().issue_cert("a.example").cert_chain_pems[0].bytes()
    der = x509.load_pem_x509_certificate(strong).public_bytes(serialization.Encoding.DER)
    assert tls.describe_key(der) == ("secp256r1 ECDSA", False) and tls.check_key(der) == []
    assert tls.check_key(None) == [] and tls.describe_key(b"junk") == (None, False)


def test_http2(tls_server):
    assert messages(tls.check_http2("127.0.0.1", tls_server(alpn=["h2", "http/1.1"]))) == ["HTTP/2 supported"]
    assert messages(tls.check_http2("127.0.0.1", tls_server())) == ["HTTP/2 not offered (no ALPN h2)"]


def test_tls_checks_are_skipped_behind_a_proxy(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example:3128")
    assert messages(tls.check_tls("example.com")) == [
        "TLS checks skipped: a proxy is configured, and these checks would connect around it"]


def test_check_tls_combines_everything(tls_server, trust):
    port = tls_server(alpn=["h2"])
    found = tls.check_tls("127.0.0.1", port)
    assert {f["severity"] for f in found} == {"info"}
    assert ids(found)[:2] == ["HH-TLS-004", "HH-TLS-006"] and ids(found)[-1] == "HH-TLS-018"
    assert "HH-TLS-004" not in ids(tls.check_tls("127.0.0.1", port, certificate=False))


SECURE_HEADERS = [
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "camera=()"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
]


def test_scan_of_a_well_configured_https_site(serve, tls_context, trust):
    port = serve(headers=SECURE_HEADERS, tls=tls_context())
    report = scan(f"https://127.0.0.1:{port}/", check_files=False)
    assert {f["severity"] for f in report["findings"]} == {"info"}
    assert {"HH-HTTPS-003", "HH-TLS-004", "HH-TLS-006", "HH-TLS-018"} <= set(ids(report["findings"]))
    assert (report["score"], report["grade"]) == (100, "A")


def test_scan_continues_after_a_certificate_failure(serve, tls_context):
    port = serve(headers=SECURE_HEADERS, tls=tls_context())
    report = scan(f"https://127.0.0.1:{port}/", check_files=False)
    found = messages(report["findings"])
    assert found[0].startswith("Certificate invalid: ") and found[0].endswith("(other checks ran without verification)")
    assert "Protocols accepted: TLS 1.2, TLS 1.3" in found
    assert not any(m.startswith("Certificate valid until") for m in found)
    assert report["grade"] == "C"


def refuse(reason="TLSV1_ALERT_PROTOCOL_VERSION", url=None):
    def fail(*args, **kwargs):
        request = requests.Request("GET", url).prepare() if url else None
        raise requests.exceptions.SSLError(f"[SSL: {reason}] {reason.lower()} (_ssl.c:1000)", request=request)

    return fail


def test_tls_checks_still_run_when_modern_settings_cannot_connect(monkeypatch):
    monkeypatch.setattr(scanner, "fetch", refuse())
    monkeypatch.setattr(tls, "check_tls", lambda host, port, certificate: [finding("HH-TLS-006", "Protocols accepted: TLS 1.0"),
                                                                          finding("HH-TLS-008")])
    report = scan("https://old.example.test/")
    assert ids(report["findings"]) == ["HH-HTTPS-005", "HH-TLS-008", "HH-TLS-006"]
    assert messages(report["findings"])[0] == ("Connection fails with modern TLS settings (TLSV1_ALERT_PROTOCOL_VERSION), "
                                               "so only the TLS checks ran")
    assert (report["status"], report["pages"], report["grade"]) == (None, [], "F")
    assert report["findings"][0]["urls"] == ["https://old.example.test/"]


def test_a_refused_handshake_is_reported_even_when_the_cause_cannot_be_tested(monkeypatch):
    checked = []
    monkeypatch.setattr(scanner, "fetch", refuse("SSLV3_ALERT_HANDSHAKE_FAILURE", "https://www.example.test/login"))
    monkeypatch.setattr(tls, "check_tls", lambda host, port, certificate: checked.append(host) or [
        finding("HH-TLS-006", "Protocols accepted: none"), finding("HH-TLS-017", "Cipher checks: ... cannot test: RC4")])
    report = scan("http://example.test/")
    assert checked == ["www.example.test"] and report["final_url"] == "https://www.example.test/login"
    assert ids(report["findings"]) == ["HH-HTTPS-005", "HH-TLS-006", "HH-TLS-017"] and report["grade"] == "C"


def test_tls_failure_without_a_tls_problem_stops_the_scan(monkeypatch):
    monkeypatch.setattr(scanner, "fetch", refuse("WRONG_VERSION_NUMBER"))
    monkeypatch.setattr(tls, "check_tls", lambda *a, **kw: [finding("HH-TLS-006", "Protocols accepted: none")])
    with pytest.raises(requests.exceptions.SSLError):
        scan("https://example.test/")
    monkeypatch.setattr(scanner, "fetch", refuse())
    with pytest.raises(requests.exceptions.SSLError):
        scan("http://example.test/")


def test_server_that_refuses_every_cipher_this_openssl_offers(monkeypatch):
    monkeypatch.setattr(tls, "handshake", lambda *a, **kw: Handshake(False, "SSLV3_ALERT_HANDSHAKE_FAILURE"))
    monkeypatch.setattr(tls, "client_context", lambda versions, spec: None if spec in ("RC4", "3DES") else object())
    assert messages(tls.check_tls("example.test", 443, certificate=False)) == [
        "Protocols accepted: none",
        "Cipher checks: the server refused every cipher suite this Python's OpenSSL offers, "
        "so it may only accept ones this OpenSSL cannot test: RC4, 3DES"]
    monkeypatch.setattr(tls, "client_context", lambda versions, spec: object())
    assert ids(tls.check_tls("example.test", 443, certificate=False)) == ["HH-TLS-006"]


def test_scan_of_a_server_with_only_tls_10(tls_server, old_tls):
    report = scan(f"https://127.0.0.1:{tls_server('TLSv1', 'TLSv1')}/", check_files=False)
    assert ids(report["findings"])[:3] == ["HH-HTTPS-005", "HH-TLS-008", "HH-TLS-007"]
    assert report["grade"] == "F"


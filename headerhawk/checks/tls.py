import os
import socket
import ssl
import warnings
from collections import namedtuple
from datetime import datetime, timezone

import requests
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa

from ..findings import finding
from ..net import host_url, throttle, uses_proxy

PROTOCOLS = [("TLS 1.0", "TLSv1"), ("TLS 1.1", "TLSv1_1"), ("TLS 1.2", "TLSv1_2"), ("TLS 1.3", "TLSv1_3")]
DEPRECATED = ("TLS 1.0", "TLS 1.1")
LEGACY = ("TLSv1", "TLSv1_2")
CLIENT_CANNOT_TRY = ("NO_PROTOCOLS_AVAILABLE", "NO_CIPHERS_AVAILABLE")
WEAK_CIPHERS = [
    ("NULL", "eNULL", "HH-TLS-010", "Server accepts cipher suites without encryption (NULL)"),
    ("anonymous", "aNULL", "HH-TLS-011", "Server accepts anonymous cipher suites, which don't check who the server is"),
    ("RC4", "RC4", "HH-TLS-012", "Server accepts RC4 cipher suites, which are broken (RFC 7465)"),
    ("3DES", "3DES", "HH-TLS-013", "Server accepts 3DES cipher suites (Sweet32)"),
]
FORWARD_SECRET = "kEECDH:kEDH:!aNULL"
DHE = "kEDH:!aNULL"
DH_TOO_SMALL = "DH_KEY_TOO_SMALL"
DH_INVALID = "BAD_DH_VALUE"
REFUSED = "ALERT_HANDSHAKE_FAILURE"

Handshake = namedtuple("Handshake", "ok reason der alpn", defaults=(None, None, None))


def ca_bundle():
    return os.environ.get("REQUESTS_CA_BUNDLE") or os.environ.get("CURL_CA_BUNDLE") or requests.utils.DEFAULT_CA_BUNDLE_PATH


def trusted_context():
    bundle = ca_bundle()
    return ssl.create_default_context(**({"capath": bundle} if os.path.isdir(bundle) else {"cafile": bundle}))


def check_certificate(host, port=443):
    throttle.wait()
    try:
        with socket.create_connection((host, port), timeout=10) as sock, \
                trusted_context().wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert()
    except ssl.SSLCertVerificationError as e:
        return [finding("HH-TLS-001", f"Certificate invalid: {e.verify_message}")]
    except OSError as e:
        return [finding("HH-TLS-002", f"TLS connection failed: {e}")]
    expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
    days = (expires - datetime.now(timezone.utc)).days
    out = [finding("HH-TLS-004", f"Certificate valid until {expires:%Y-%m-%d} ({days} days)")]
    if days < 30:
        out.append(finding("HH-TLS-003", f"Certificate expires in {days} days"))
    return out


def client_context(versions, ciphers, level=0, alpn=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version, ctx.maximum_version = (getattr(ssl.TLSVersion, v) for v in versions)
        ctx.set_ciphers(f"{ciphers}:@SECLEVEL={level}")
        if alpn:
            ctx.set_alpn_protocols(alpn)
    except (AttributeError, ValueError, NotImplementedError, ssl.SSLError):
        return None
    return ctx


def handshake(host, port, versions=("TLSv1", "TLSv1_3"), ciphers="ALL:COMPLEMENTOFALL", level=0, alpn=None):
    ctx = client_context(versions, ciphers, level, alpn)
    if ctx is None:
        return Handshake(None)
    throttle.wait()
    try:
        with socket.create_connection((host, port), timeout=10) as sock, ctx.wrap_socket(sock, server_hostname=host) as tls:
            return Handshake(True, der=tls.getpeercert(binary_form=True), alpn=tls.selected_alpn_protocol())
    except ssl.SSLError as e:
        return Handshake(None if e.reason in CLIENT_CANNOT_TRY else False, e.reason)
    except OSError:
        return Handshake(False)


def check_protocols(results):
    accepted = [name for name, r in results.items() if r.ok]
    untested = [name for name, r in results.items() if r.ok is None]
    summary = f"Protocols accepted: {', '.join(accepted) or 'none'}"
    if untested:
        summary += f" (this Python's OpenSSL cannot test {', '.join(untested)})"
    out = [finding("HH-TLS-006", summary)]
    if not accepted:
        return out
    old = [name for name in accepted if name in DEPRECATED]
    if old:
        out.append(finding("HH-TLS-007", f"Server still accepts {' and '.join(old)}, which were deprecated in 2021 (RFC 8996)"))
    if results["TLS 1.2"].ok is False and results["TLS 1.3"].ok is False:
        out.append(finding("HH-TLS-008", "Server does not support TLS 1.2 or 1.3, so browsers can't connect securely"))
    elif results["TLS 1.3"].ok is False:
        out.append(finding("HH-TLS-009"))
    return out


def check_ciphers(host, port, tls13):
    out, untested = [], []
    for name, spec, rule, message in WEAK_CIPHERS:
        result = handshake(host, port, LEGACY, spec)
        if result.ok is None:
            untested.append(name)
        elif result.ok:
            out.append(finding(rule, message))
    if not tls13 and handshake(host, port, LEGACY, FORWARD_SECRET).ok is False:
        out.append(finding("HH-TLS-014", "No forward secrecy: recorded traffic can be decrypted later if the server's key leaks"))
    out += check_dh(host, port)
    if untested:
        out.append(finding("HH-TLS-017", f"Cipher checks: this Python's OpenSSL cannot test {', '.join(untested)}"))
    return out


def check_dh(host, port):
    first = handshake(host, port, LEGACY, DHE)
    if first.reason == DH_INVALID:
        return [finding("HH-TLS-015", "Server sends Diffie-Hellman parameters that OpenSSL rejects as invalid or under 512 bits")]
    if first.reason == DH_TOO_SMALL or (first.ok and handshake(host, port, LEGACY, DHE, level=1).reason == DH_TOO_SMALL):
        return [finding("HH-TLS-015", "Server uses Diffie-Hellman parameters below 1024 bits, which can be broken (Logjam)")]
    if first.ok and handshake(host, port, LEGACY, DHE, level=2).reason == DH_TOO_SMALL:
        return [finding("HH-TLS-016", "Server uses Diffie-Hellman parameters below 2048 bits")]
    return []


def check_refused():
    untested = [name for name, spec, _, _ in WEAK_CIPHERS if client_context(LEGACY, spec) is None]
    if not untested:
        return []
    return [finding("HH-TLS-017", "Cipher checks: the server refused every cipher suite this Python's OpenSSL offers, "
                                  f"so it may only accept ones this OpenSSL cannot test: {', '.join(untested)}")]


def describe_key(der):
    try:
        key = x509.load_der_x509_certificate(der).public_key()
    except (ValueError, TypeError, UnsupportedAlgorithm):
        return None, False
    if isinstance(key, rsa.RSAPublicKey):
        return f"{key.key_size}-bit RSA", key.key_size < 2048
    if isinstance(key, ec.EllipticCurvePublicKey):
        return f"{key.curve.name} ECDSA", key.curve.key_size < 256
    if isinstance(key, dsa.DSAPublicKey):
        return f"{key.key_size}-bit DSA", True
    return None, False


def check_key(der):
    name, weak = describe_key(der) if der else (None, False)
    return [finding("HH-TLS-005", f"Certificate uses a weak {name} key")] if weak else []


def check_http2(host, port):
    result = handshake(host, port, alpn=["h2", "http/1.1"])
    if not result.ok:
        return []
    return [finding("HH-TLS-018", "HTTP/2 supported" if result.alpn == "h2" else "HTTP/2 not offered (no ALPN h2)")]


def check_tls(host, port=443, certificate=True):
    if uses_proxy(host_url("https", host, port)):
        return [finding("HH-TLS-019")]
    out = check_certificate(host, port) if certificate else []
    results = {name: handshake(host, port, (version, version)) for name, version in PROTOCOLS}
    out += check_protocols(results)
    legacy = [results[name] for name in ("TLS 1.0", "TLS 1.1", "TLS 1.2")]
    if any(r.ok for r in legacy):
        out += check_ciphers(host, port, tls13=bool(results["TLS 1.3"].ok))
    elif any(r.reason in (DH_TOO_SMALL, DH_INVALID) for r in legacy):
        out += check_dh(host, port)
    elif not results["TLS 1.3"].ok and any(REFUSED in (r.reason or "") for r in legacy):
        out += check_refused()
    if any(r.ok for r in results.values()):
        out += check_key(next((r.der for r in results.values() if r.der), None)) + check_http2(host, port)
    return out

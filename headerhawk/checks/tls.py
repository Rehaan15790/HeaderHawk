import os
import socket
import ssl
import warnings
from datetime import datetime, timezone

import requests

from ..findings import finding
from ..net import CERT_FIX, host_url, uses_proxy

PROTOCOLS = [("TLS 1.0", "TLSv1"), ("TLS 1.1", "TLSv1_1"), ("TLS 1.2", "TLSv1_2"), ("TLS 1.3", "TLSv1_3")]
DEPRECATED = ("TLS 1.0", "TLS 1.1")
CLIENT_CANNOT_TRY = ("NO_PROTOCOLS_AVAILABLE", "NO_CIPHERS_AVAILABLE")
PROTOCOL_FIX = "Allow only TLS 1.2 and 1.3, e.g. nginx: `ssl_protocols TLSv1.2 TLSv1.3;`, Apache: `SSLProtocol -all +TLSv1.2 +TLSv1.3`."


def ca_bundle():
    return os.environ.get("REQUESTS_CA_BUNDLE") or os.environ.get("CURL_CA_BUNDLE") or requests.utils.DEFAULT_CA_BUNDLE_PATH


def trusted_context():
    bundle = ca_bundle()
    return ssl.create_default_context(**({"capath": bundle} if os.path.isdir(bundle) else {"cafile": bundle}))


def check_certificate(host, port=443):
    try:
        with socket.create_connection((host, port), timeout=10) as sock, \
                trusted_context().wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert()
    except ssl.SSLCertVerificationError as e:
        return [finding("tls", "high", f"Certificate invalid: {e.verify_message}", CERT_FIX)]
    except OSError as e:
        return [finding("tls", "medium", f"TLS connection failed: {e}", "Make sure the server accepts TLS connections on this port.")]
    expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
    days = (expires - datetime.now(timezone.utc)).days
    out = [finding("tls", "info", f"Certificate valid until {expires:%Y-%m-%d} ({days} days)")]
    if days < 30:
        out.append(finding("tls", "medium", f"Certificate expires in {days} days",
                           "Renew the certificate and set up automatic renewal, e.g. `certbot renew` on a timer."))
    return out


def handshake(host, port, version):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = ctx.maximum_version = getattr(ssl.TLSVersion, version)
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except (AttributeError, ValueError, ssl.SSLError):
        return None
    try:
        with socket.create_connection((host, port), timeout=10) as sock, ctx.wrap_socket(sock, server_hostname=host):
            return True
    except ssl.SSLError as e:
        return None if e.reason in CLIENT_CANNOT_TRY else False
    except OSError:
        return False


def check_protocols(host, port=443):
    results = {name: handshake(host, port, version) for name, version in PROTOCOLS}
    accepted = [name for name, ok in results.items() if ok]
    untested = [name for name, ok in results.items() if ok is None]
    summary = f"Protocols accepted: {', '.join(accepted) or 'none'}"
    if untested:
        summary += f" (this Python's OpenSSL cannot test {', '.join(untested)})"
    out = [finding("tls", "info", summary)]
    if not accepted:
        return out
    old = [name for name in accepted if name in DEPRECATED]
    if old:
        out.append(finding("tls", "medium", f"Server still accepts {' and '.join(old)}, which were deprecated in 2021 (RFC 8996)",
                           PROTOCOL_FIX))
    if results["TLS 1.2"] is False and results["TLS 1.3"] is False:
        out.append(finding("tls", "high", "Server does not support TLS 1.2 or 1.3, so browsers can't connect securely", PROTOCOL_FIX))
    elif results["TLS 1.3"] is False:
        out.append(finding("tls", "low", "Server does not support TLS 1.3",
                           "Turn on TLS 1.3, e.g. nginx: `ssl_protocols TLSv1.2 TLSv1.3;` (needs OpenSSL 1.1.1 or newer)."))
    return out


def check_tls(host, port=443, certificate=True):
    if uses_proxy(host_url("https", host, port)):
        return [finding("tls", "info", "TLS checks skipped: a proxy is configured, and these checks would connect around it")]
    return (check_certificate(host, port) if certificate else []) + check_protocols(host, port)

"""Scan badssl.com's test sites and print a Markdown table of what HeaderHawk detects.

badssl.com is run by the Chromium team for testing TLS clients. The TLS checks need a direct
internet connection (they are skipped behind a proxy), so GitHub Actions runs this script:
see .github/workflows/accuracy.yml. To run it yourself: python scripts/accuracy.py
"""
import platform
import ssl
import sys
from datetime import date

import requests

from headerhawk import __version__
from headerhawk.checks.tls import LEGACY, WEAK_CIPHERS, client_context
from headerhawk.net import throttle
from headerhawk.scanner import scan

UNTESTABLE = {"HH-TLS-007": ("TLS 1.0", "TLS 1.1"), "HH-TLS-010": ("NULL",), "HH-TLS-011": ("anonymous",),
              "HH-TLS-012": ("RC4",), "HH-TLS-013": ("3DES",)}
CASES = [
    ("https://expired.badssl.com/", "Expired certificate", ["HH-TLS-001"], None),
    ("https://wrong.host.badssl.com/", "Certificate for another host", ["HH-TLS-001"], None),
    ("https://self-signed.badssl.com/", "Self-signed certificate", ["HH-TLS-001"], None),
    ("https://untrusted-root.badssl.com/", "Untrusted root certificate", ["HH-TLS-001"], None),
    ("https://incomplete-chain.badssl.com/", "Missing intermediate certificate", ["HH-TLS-001"], None),
    ("https://revoked.badssl.com/", "Revoked certificate", ["HH-TLS-001"], "revocation (OCSP and CRLs)"),
    ("https://no-sct.badssl.com/", "No Certificate Transparency proof", [], "Certificate Transparency"),
    ("https://sha256.badssl.com/", "Nothing wrong (control)", ["!HH-TLS-001"], None),
    ("https://tls-v1-0.badssl.com:1010/", "TLS 1.0", ["HH-TLS-007"], None),
    ("https://tls-v1-1.badssl.com:1011/", "TLS 1.1", ["HH-TLS-007"], None),
    ("https://tls-v1-2.badssl.com:1012/", "TLS 1.2 without TLS 1.3", ["HH-TLS-009"], None),
    ("https://rc4.badssl.com/", "RC4 cipher suites", ["HH-TLS-012"], None),
    ("https://rc4-md5.badssl.com/", "RC4 with MD5", ["HH-TLS-012"], None),
    ("https://3des.badssl.com/", "3DES cipher suites", ["HH-TLS-013"], None),
    ("https://null.badssl.com/", "No encryption (NULL)", ["HH-TLS-010"], None),
    ("https://dh480.badssl.com/", "480-bit Diffie-Hellman", ["HH-TLS-015"], None),
    ("https://dh512.badssl.com/", "512-bit Diffie-Hellman", ["HH-TLS-015"], None),
    ("https://dh1024.badssl.com/", "1024-bit Diffie-Hellman", ["HH-TLS-016"], None),
    ("https://dh2048.badssl.com/", "2048-bit Diffie-Hellman (control)", ["!HH-TLS-015", "!HH-TLS-016"], None),
    ("https://static-rsa.badssl.com/", "No forward secrecy", ["HH-TLS-014"], None),
    ("https://mixed-script.badssl.com/", "Script over HTTP on an HTTPS page", ["HH-PAGE-001"], None),
    ("https://mixed.badssl.com/", "Image over HTTP on an HTTPS page", ["HH-PAGE-002"], None),
    ("https://mixed-form.badssl.com/", "Form that submits over HTTP", ["HH-PAGE-005"], None),
    ("http://http-password.badssl.com/", "Password field on an HTTP page", ["HH-PAGE-004"], None),
    ("http://http-login.badssl.com/", "Login form on an HTTP page", ["HH-PAGE-004"], None),
    ("http://http.badssl.com/", "Plain HTTP site", ["HH-HTTPS-001"], None),
    ("https://hsts.badssl.com/", "HSTS turned on (control)", ["!HH-HSTS-001"], None),
]


def untestable(rule, report):
    notes = [f["message"].split("cannot test", 1)[1] for f in report["findings"] if "cannot test" in f["message"]]
    return any(name in note for name in UNTESTABLE.get(rule, ()) for note in notes)


def judge(report, expected, gap):
    if gap:
        return "known gap", f"Not checked: {gap}"
    found = {f["id"] for f in report["findings"]}
    wrong = [rule[1:] for rule in expected if rule.startswith("!") and rule[1:] in found]
    if wrong:
        return "false positive", f"False alarm: {', '.join(wrong)}"
    wanted = [rule for rule in expected if not rule.startswith("!")]
    if not wanted:
        return "correct", "Correct: no false alarm"
    missing = [rule for rule in wanted if rule not in found]
    if not missing:
        return "detected", "Detected"
    if all(untestable(rule, report) for rule in missing):
        return "untestable", "Can't test: this OpenSSL can't make that handshake"
    return "missed", "Missed"


def main():
    throttle.set_rate(5)
    rows, tally = [], {}
    for url, problem, expected, gap in CASES:
        try:
            report = scan(url, check_files=False, check_eol=False)
            outcome, text = judge(report, expected, gap)
            if outcome in ("missed", "false positive"):
                print(f"{url} found: {', '.join(f['id'] for f in report['findings'])}", file=sys.stderr)
        except requests.RequestException as e:
            outcome, text = "error", f"Scan failed: {type(e).__name__}"
            print(f"{url} failed: {e}", file=sys.stderr)
        tally[outcome] = tally.get(outcome, 0) + 1
        rules = ", ".join(f"not {r[1:]}" if r.startswith("!") else r for r in expected) or "-"
        rows.append(f"| `{url.split('//')[1].rstrip('/')}` | {problem} | {rules} | {text} |")
    missing = [name for name, spec, _, _ in WEAK_CIPHERS if client_context(LEGACY, spec) is None]
    cannot = f" (cannot offer {', '.join(missing)} suites)" if missing else ""
    print(f"HeaderHawk {__version__}, Python {platform.python_version()}, {ssl.OPENSSL_VERSION}{cannot}, {date.today()}\n")
    print("| Test site | Problem | Expected | Result |\n| --- | --- | --- | --- |")
    print("\n".join(rows))
    print("\n" + ", ".join(f"{n} {outcome}" for outcome, n in tally.items()))
    return 1 if tally.get("missed") or tally.get("false positive") else 0


if __name__ == "__main__":
    sys.exit(main())

import argparse
import json
import re
import socket
import ssl
import sys
from datetime import datetime, timezone
from html import escape
from urllib.parse import urlparse

import requests
import urllib3

UA = "HeaderHawk/0.2"
PROBE_ORIGIN = "https://scanner-probe.example"
SIX_MONTHS = 15552000
LEAKY = ["Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"]
ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
COLORS = {"high": "\033[91m", "medium": "\033[93m", "low": "\033[94m", "info": "\033[90m"}


def finding(check, severity, message):
    return {"check": check, "severity": severity, "message": message}


def parse_csp(value):
    out = {}
    for part in value.split(";"):
        tokens = part.split()
        if tokens:
            out.setdefault(tokens[0].lower(), [t.lower() for t in tokens[1:]])
    return out


def fetch(url):
    kw = {"timeout": 15, "allow_redirects": True, "headers": {"User-Agent": UA, "Origin": PROBE_ORIGIN}}
    try:
        return requests.get(url, **kw), []
    except requests.exceptions.SSLError as e:
        m = re.search(r"certificate verify failed: ([^(]+)", str(e))
        reason = m.group(1).strip() if m else "verification failed"
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        note = finding("tls", "high", f"Certificate invalid: {reason} (other checks ran without verification)")
        return requests.get(url, verify=False, **kw), [note]


def check_https(url, resp):
    if urlparse(resp.url).scheme != "https":
        return [finding("https", "high", f"Site does not redirect to HTTPS (final URL: {resp.url})")]
    msg = "Site is served over HTTPS" if urlparse(url).scheme == "https" else "HTTP redirects to HTTPS"
    return [finding("https", "info", msg)]


def check_hsts(h):
    value = h.get("Strict-Transport-Security")
    if not value:
        return [finding("hsts", "high", "Missing Strict-Transport-Security: browsers may still connect over plain HTTP")]
    m = re.search(r'max-age\s*=\s*"?(\d+)', value, re.I)
    age = int(m.group(1)) if m else 0
    out = []
    if age < SIX_MONTHS:
        out.append(finding("hsts", "medium", f"HSTS max-age is {age}s, should be at least {SIX_MONTHS}s (6 months)"))
    if "includesubdomains" not in value.lower():
        out.append(finding("hsts", "low", "HSTS does not cover subdomains (add includeSubDomains)"))
    return out


def check_csp(h):
    value = h.get("Content-Security-Policy")
    if not value:
        extra = " (only Report-Only is set, which blocks nothing)" if "Content-Security-Policy-Report-Only" in h else ""
        return [finding("csp", "high", f"Missing Content-Security-Policy{extra}")]
    csp = parse_csp(value)
    scripts = csp.get("script-src", csp.get("default-src"))
    if scripts is None:
        return [finding("csp", "medium", "CSP has no script-src or default-src, so scripts are not restricted")]
    out = []
    has_nonce = any(s.startswith(("'nonce-", "'sha")) or s == "'strict-dynamic'" for s in scripts)
    if "'unsafe-inline'" in scripts and not has_nonce:
        out.append(finding("csp", "medium", "CSP allows 'unsafe-inline' scripts, which weakens XSS protection"))
    if "'unsafe-eval'" in scripts:
        out.append(finding("csp", "medium", "CSP allows 'unsafe-eval' (eval() and similar)"))
    broad = [s for s in scripts if s in ("*", "http:", "https:", "data:")]
    if broad:
        out.append(finding("csp", "medium", f"CSP allows scripts from overly broad sources: {' '.join(broad)}"))
    return out


def check_framing(h):
    ancestors = parse_csp(h.get("Content-Security-Policy", "")).get("frame-ancestors")
    if ancestors is not None:
        return [finding("framing", "medium", "CSP frame-ancestors lets any site frame this page")] if "*" in ancestors else []
    xfo = h.get("X-Frame-Options", "").strip().upper()
    if not xfo:
        return [finding("framing", "medium", "No clickjacking protection: set X-Frame-Options or CSP frame-ancestors")]
    if xfo not in ("DENY", "SAMEORIGIN"):
        return [finding("framing", "medium", f"X-Frame-Options has invalid value '{xfo}' (use DENY or SAMEORIGIN)")]
    return []


def check_other_headers(h):
    out = []
    xcto = h.get("X-Content-Type-Options")
    if xcto is None:
        out.append(finding("headers", "medium", "Missing X-Content-Type-Options: set to 'nosniff'"))
    elif xcto.strip().lower() != "nosniff":
        out.append(finding("headers", "medium", f"X-Content-Type-Options is '{xcto}', must be 'nosniff'"))
    referrer = h.get("Referrer-Policy")
    if referrer is None:
        out.append(finding("headers", "low", "Missing Referrer-Policy: limit what URLs leak to other sites"))
    elif referrer.split(",")[-1].strip().lower() in ("unsafe-url", "no-referrer-when-downgrade"):
        out.append(finding("headers", "low", f"Referrer-Policy '{referrer}' leaks full URLs to other sites"))
    if "Permissions-Policy" not in h:
        out.append(finding("headers", "low", "Missing Permissions-Policy: restrict camera, mic, location, etc."))
    out += [finding("info-leak", "low", f"{name} header reveals: {h[name]}") for name in LEAKY if name in h]
    return out


def check_cors(h):
    acao = h.get("Access-Control-Allow-Origin", "").strip()
    creds = h.get("Access-Control-Allow-Credentials", "").strip().lower() == "true"
    if acao == PROBE_ORIGIN:
        if creds:
            return [finding("cors", "high", "CORS reflects any Origin with credentials: any website can read data as the logged-in user")]
        return [finding("cors", "medium", "CORS reflects any Origin: any website can read these responses")]
    if acao == "null":
        return [finding("cors", "medium", "CORS allows the 'null' origin, which sandboxed iframes can use")]
    if acao == "*" and creds:
        return [finding("cors", "medium", "CORS sends '*' together with credentials (misconfigured)")]
    if acao == "*":
        return [finding("cors", "info", "CORS allows any origin to read public responses (fine for public APIs)")]
    return []


def check_cookies(responses):
    out, seen = [], set()
    for r in responses:
        for raw in r.raw.headers.getlist("Set-Cookie"):
            name = raw.split("=", 1)[0].strip()
            if name in seen:
                continue
            seen.add(name)
            attrs = {}
            for part in raw.split(";")[1:]:
                key, _, val = part.strip().partition("=")
                attrs[key.lower()] = val.strip().lower()
            missing = [flag for flag in ("secure", "httponly", "samesite") if flag not in attrs]
            if missing:
                out.append(finding("cookies", "medium", f"Cookie '{name}' missing: {', '.join(missing)}"))
            if attrs.get("samesite") == "none" and "secure" not in attrs:
                out.append(finding("cookies", "medium", f"Cookie '{name}' has SameSite=None without Secure (browsers reject it)"))
    return out


def check_tls(host, port=443):
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=10) as sock, ctx.wrap_socket(sock, server_hostname=host) as tls:
            cert, version = tls.getpeercert(), tls.version()
    except ssl.SSLCertVerificationError as e:
        return [finding("tls", "high", f"Certificate invalid: {e.verify_message}")]
    except OSError as e:
        return [finding("tls", "medium", f"TLS connection failed: {e}")]
    expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
    days = (expires - datetime.now(timezone.utc)).days
    out = [finding("tls", "info", f"Protocol {version}, certificate expires {expires:%Y-%m-%d} ({days} days)")]
    if days < 30:
        out.append(finding("tls", "medium", f"Certificate expires in {days} days"))
    if version in ("TLSv1", "TLSv1.1"):
        out.append(finding("tls", "high", f"Outdated protocol {version}"))
    return out


def scan(url):
    if "://" not in url:
        url = "https://" + url
    resp, findings = fetch(url)
    cert_failed = bool(findings)
    h, final = resp.headers, urlparse(resp.url)
    findings += check_https(url, resp) + check_csp(h) + check_framing(h) + check_other_headers(h)
    findings += check_cors(h) + check_cookies([*resp.history, resp])
    if final.scheme == "https":
        findings += check_hsts(h)
        if not cert_failed:
            findings += check_tls(final.hostname, final.port or 443)
    return {
        "target": url,
        "final_url": resp.url,
        "status": resp.status_code,
        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "findings": sorted(findings, key=lambda f: ORDER[f["severity"]]),
    }


def count_severities(report):
    return {s: sum(f["severity"] == s for f in report["findings"]) for s in ORDER}


def print_report(report):
    print(f"\nTarget: {report['target']} -> {report['final_url']} [{report['status']}]\n")
    for f in report["findings"]:
        print(f"{COLORS[f['severity']]}[{f['severity'].upper():6}]\033[0m {f['check']:10} {f['message']}")
    counts = count_severities(report)
    print(f"\nSummary: {counts['high']} high, {counts['medium']} medium, {counts['low']} low\n")


CSS = """
:root { --bg: #f6f7f9; --card: #fff; --text: #1d2330; --muted: #667085; --line: #e4e7ec;
  --high: #c0262d; --medium: #b54708; --low: #175cd3; --info: #667085; }
@media (prefers-color-scheme: dark) {
  :root { --bg: #0f1218; --card: #181c25; --text: #e6e9ef; --muted: #98a2b3; --line: #2a303c;
    --high: #f97066; --medium: #fdb022; --low: #84adff; --info: #98a2b3; } }
* { box-sizing: border-box; }
body { margin: 0; font: 15px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; background: var(--bg); color: var(--text); }
main { max-width: 960px; margin: 0 auto; padding: 40px 20px; }
h1 { margin: 0 0 4px; font-size: 26px; }
.meta { color: var(--muted); margin: 0 0 28px; word-break: break-all; }
.meta b { color: var(--text); font-weight: 600; }
.cards { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 28px; }
.card { background: var(--card); border: 1px solid var(--line); border-top: 4px solid var(--c); border-radius: 10px; padding: 14px 16px; }
.card .n { font-size: 30px; font-weight: 700; color: var(--c); }
.card .l { color: var(--muted); text-transform: uppercase; font-size: 12px; letter-spacing: .06em; }
.filters { display: flex; gap: 8px; margin-bottom: 12px; flex-wrap: wrap; }
.filters button { font: inherit; font-size: 13px; padding: 4px 12px; border-radius: 999px; border: 1px solid var(--line);
  background: var(--card); color: var(--text); cursor: pointer; }
.filters button.on { background: var(--text); color: var(--bg); border-color: var(--text); }
table { width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--line); border-radius: 10px; overflow: hidden; }
th, td { text-align: left; padding: 10px 14px; border-bottom: 1px solid var(--line); vertical-align: top; }
th { font-size: 12px; text-transform: uppercase; letter-spacing: .06em; color: var(--muted); }
tr:last-child td { border-bottom: 0; }
.badge { display: inline-block; min-width: 64px; text-align: center; font-size: 12px; font-weight: 700; padding: 2px 8px;
  border-radius: 6px; color: var(--c); border: 1px solid var(--c); }
.check { font-family: ui-monospace, Consolas, monospace; font-size: 13px; color: var(--muted); }
.high { --c: var(--high); } .medium { --c: var(--medium); } .low { --c: var(--low); } .info { --c: var(--info); }
footer { color: var(--muted); font-size: 13px; margin-top: 28px; }
@media (max-width: 640px) { .cards { grid-template-columns: repeat(2, 1fr); } }
@media print { .filters { display: none; } }
"""

JS = """
document.querySelectorAll(".filters button").forEach(b => b.onclick = () => {
  document.querySelectorAll(".filters button").forEach(x => x.classList.toggle("on", x === b));
  document.querySelectorAll("tbody tr").forEach(r => r.hidden = b.dataset.f !== "all" && !r.classList.contains(b.dataset.f));
});
"""


def html_report(report):
    counts = count_severities(report)
    cards = "".join(f'<div class="card {s}"><div class="n">{n}</div><div class="l">{s}</div></div>' for s, n in counts.items())
    buttons = '<button class="on" data-f="all">All</button>' + "".join(
        f'<button data-f="{s}">{s.title()} ({n})</button>' for s, n in counts.items() if n)
    rows = "".join(
        f'<tr class="{f["severity"]}"><td><span class="badge">{f["severity"].upper()}</span></td>'
        f'<td class="check">{escape(f["check"])}</td><td>{escape(f["message"])}</td></tr>'
        for f in report["findings"])
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security report: {escape(report["target"])}</title>
<style>{CSS}</style>
</head>
<body>
<main>
<h1>Security scan report</h1>
<p class="meta"><b>{escape(report["target"])}</b> &rarr; {escape(report["final_url"])} &middot; HTTP {report["status"]} &middot; {escape(report["scanned_at"])}</p>
<div class="cards">{cards}</div>
<div class="filters">{buttons}</div>
<table>
<thead><tr><th>Severity</th><th>Check</th><th>Finding</th></tr></thead>
<tbody>{rows}</tbody>
</table>
<footer>Generated by {UA}. Passive checks only. Scan only systems you own or are authorized to test.</footer>
</main>
<script>{JS}</script>
</body>
</html>
"""


def main():
    parser = argparse.ArgumentParser(description="HeaderHawk: passive web security scanner. Authorized use only.")
    parser.add_argument("url", help="Target URL, e.g. https://example.com")
    parser.add_argument("-o", "--output", help="Save report as JSON to this file")
    parser.add_argument("--html", help="Save report as HTML to this file")
    parser.add_argument("--authorized", action="store_true", help="Confirm you own or have permission to test the target")
    args = parser.parse_args()
    if not args.authorized:
        sys.exit("Refusing to scan: pass --authorized to confirm you have permission to test this target.")
    try:
        report = scan(args.url)
    except requests.RequestException as e:
        sys.exit(f"Request failed: {e}")
    print_report(report)
    if args.output:
        with open(args.output, "w") as fh:
            json.dump(report, fh, indent=2)
        print(f"Saved JSON report to {args.output}")
    if args.html:
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(html_report(report))
        print(f"Saved HTML report to {args.html}")


if __name__ == "__main__":
    main()

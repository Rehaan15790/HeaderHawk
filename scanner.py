import argparse
import json
import os
import re
import socket
import ssl
import sys
from datetime import datetime, timezone
from html import escape
from urllib.parse import urljoin, urlparse

import requests
import urllib3

UA = "HeaderHawk/0.4"
PROBE_ORIGIN = "https://scanner-probe.example"
SIX_MONTHS = 15552000
LEAK_FIXES = {
    "Server": "Hide the version: nginx `server_tokens off;`, Apache `ServerTokens Prod`.",
    "X-Powered-By": "Remove the header: PHP `expose_php = Off`, Express `app.disable('x-powered-by')`.",
    "X-AspNet-Version": "Add `<httpRuntime enableVersionHeader=\"false\" />` to web.config.",
    "X-AspNetMvc-Version": "Set `MvcHandler.DisableMvcResponseHeader = true;` in Application_Start.",
}
BROAD_SCRIPTS = ("*", "http:", "https:", "data:")
ANY_FRAMER = re.compile(r"^(\*|https?:|https?://\*)$")
CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f]")
ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
PENALTY = {"high": 25, "medium": 10, "low": 3, "info": 0}
MAX_PENALTY_PER_CHECK = 30
GRADES = [("A", 90), ("B", 80), ("C", 70), ("D", 60), ("F", 0)]
COLORS = {"high": "\033[91m", "medium": "\033[93m", "low": "\033[94m", "info": "\033[90m"}
FILE_READ_LIMIT = 65536

HTTPS_FIX = "Get a certificate (Let's Encrypt is free) and redirect HTTP to HTTPS, e.g. nginx: `return 301 https://$host$request_uri;`"
HSTS_FIX = "Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` on HTTPS responses."
FRAMING_FIX = "Send `X-Frame-Options: DENY` (or `SAMEORIGIN`), or add `frame-ancestors 'none'` to the CSP."
COOKIE_FIX = "Set the cookie with `Secure; HttpOnly; SameSite=Lax` (`Strict` if cross-site links don't need it)."
DOTFILE_FIX = "Remove it from the web root and block hidden files, e.g. nginx: `location ~ /\\. { deny all; }`."
BACKUP_FIX = "Delete backups from the web root and store them somewhere private. Treat any passwords in them as leaked."


def finding(check, severity, message, fix=None):
    return {"check": check, "severity": severity, "message": message, "fix": fix}


def clean(text):
    return CONTROL_CHARS.sub("?", str(text))


def normalize_url(url):
    return url if re.match(r"[a-z][a-z0-9+.-]*://", url, re.I) else "https://" + url


def host_url(scheme, host, port=None):
    host = f"[{host}]" if ":" in host else host
    return f"{scheme}://{host}{f':{port}' if port else ''}/"


def parse_policy(text):
    out = {}
    for part in text.split(";"):
        tokens = part.split()
        if tokens:
            out.setdefault(tokens[0].lower(), [t.lower() for t in tokens[1:]])
    return out


def parse_csp(value):
    return [p for p in map(parse_policy, value.split(",")) if p]


def fetch(url):
    kw = {"timeout": 15, "allow_redirects": True, "stream": True, "headers": {"User-Agent": UA, "Origin": PROBE_ORIGIN}}
    try:
        return requests.get(url, **kw), []
    except requests.exceptions.SSLError as e:
        m = re.search(r"certificate verify failed: ([^(]+)", str(e))
        if not m:
            raise
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        note = finding("tls", "high", f"Certificate invalid: {m.group(1).strip()} (other checks ran without verification)",
                       "Install a valid certificate for this hostname from a trusted authority, including the intermediate chain.")
        return requests.get(url, verify=False, **kw), [note]


def check_https(url, resp):
    if urlparse(resp.url).scheme != "https":
        return [finding("https", "high", f"Site does not redirect to HTTPS (final URL: {resp.url})", HTTPS_FIX)]
    msg = "Site is served over HTTPS" if urlparse(url).scheme == "https" else "HTTP redirects to HTTPS"
    return [finding("https", "info", msg)]


def check_http_redirect(host, port=None):
    url = host_url("http", host, port)
    try:
        for _ in range(5):
            with requests.get(url, timeout=10, allow_redirects=False, stream=True, headers={"User-Agent": UA}) as r:
                location = r.headers.get("Location")
            if not (r.is_redirect and location):
                break
            url = urljoin(url, location)
            if urlparse(url).scheme == "https":
                return [finding("https", "info", "HTTP redirects to HTTPS")]
    except requests.RequestException:
        return [finding("https", "info", "Plain HTTP is not reachable, so there is nothing to redirect")]
    return [finding("https", "high", f"Plain HTTP version does not redirect to HTTPS ({url})", HTTPS_FIX)]


def check_hsts(h):
    value = h.get("Strict-Transport-Security")
    if not value:
        return [finding("hsts", "medium", "Missing Strict-Transport-Security: browsers may still connect over plain HTTP", HSTS_FIX)]
    m = re.search(r'max-age\s*=\s*"?(\d+)', value, re.I)
    if not m:
        return [finding("hsts", "medium", "HSTS header has no valid max-age, so browsers ignore it", HSTS_FIX)]
    age = int(m.group(1))
    if age == 0:
        return [finding("hsts", "medium", "HSTS max-age=0 tells browsers to forget HSTS (same as no header)", HSTS_FIX)]
    out = []
    if age < SIX_MONTHS:
        out.append(finding("hsts", "medium", f"HSTS max-age is {age}s, should be at least {SIX_MONTHS}s (6 months)",
                           "Raise max-age to at least `15552000`. One year (`31536000`) is common."))
    if "includesubdomains" not in value.lower():
        out.append(finding("hsts", "low", "HSTS does not cover subdomains (add includeSubDomains)",
                           "Add `includeSubDomains` once every subdomain supports HTTPS."))
    return out


def script_risks(sources):
    dynamic = "'strict-dynamic'" in sources
    trusted = dynamic or any(s.startswith(("'nonce-", "'sha")) for s in sources)
    return {
        "inline": "'unsafe-inline'" in sources and not trusted,
        "eval": "'unsafe-eval'" in sources,
        "broad": [] if dynamic else [s for s in sources if s in BROAD_SCRIPTS],
    }


def check_csp(h):
    value = h.get("Content-Security-Policy")
    if not value:
        if "Content-Security-Policy-Report-Only" in h:
            return [finding("csp", "medium", "Missing Content-Security-Policy (only Report-Only is set, which blocks nothing)",
                            "Once the Report-Only policy reports no problems, send the same policy as `Content-Security-Policy`.")]
        return [finding("csp", "medium", "Missing Content-Security-Policy",
                        "Start with `Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'self'` "
                        "and allow only the extra sources your pages need.")]
    scripts = [p.get("script-src", p.get("default-src")) for p in parse_csp(value)]
    risks = [script_risks(s) for s in scripts if s is not None]
    if not risks:
        return [finding("csp", "medium", "CSP has no script-src or default-src, so scripts are not restricted",
                        "Add `default-src 'self'` or a `script-src` that lists where scripts may load from.")]
    out = []
    if all(r["inline"] for r in risks):
        out.append(finding("csp", "medium", "CSP allows 'unsafe-inline' scripts, which weakens XSS protection",
                           "Move inline scripts into files, or allow them with nonces or hashes, then remove `'unsafe-inline'`."))
    if all(r["eval"] for r in risks):
        out.append(finding("csp", "medium", "CSP allows 'unsafe-eval' (eval() and similar)",
                           "Stop using `eval()`, `new Function()` and string arguments to `setTimeout()`, then remove `'unsafe-eval'`."))
    if all(r["broad"] for r in risks):
        broad = min((r["broad"] for r in risks), key=len)
        out.append(finding("csp", "medium", f"CSP allows scripts from overly broad sources: {' '.join(broad)}",
                           "List the exact hosts you load scripts from, e.g. `script-src 'self' https://cdn.example.com`."))
    return out


def check_framing(h):
    policies = [p["frame-ancestors"] for p in parse_csp(h.get("Content-Security-Policy", "")) if "frame-ancestors" in p]
    if policies:
        if all(any(ANY_FRAMER.match(s) for s in sources) for sources in policies):
            return [finding("framing", "medium", "CSP frame-ancestors lets any site frame this page",
                            "Use `frame-ancestors 'self'`, `'none'`, or a list of the exact sites allowed to frame the page.")]
        return []
    raw = h.get("X-Frame-Options", "")
    values = {v.strip().upper() for v in raw.split(",") if v.strip()}
    if not values:
        return [finding("framing", "medium", "No clickjacking protection: set X-Frame-Options or CSP frame-ancestors", FRAMING_FIX)]
    if len(values) > 1 or not values <= {"DENY", "SAMEORIGIN"}:
        return [finding("framing", "medium", f"X-Frame-Options has invalid value '{raw.strip()}' (use DENY or SAMEORIGIN)", FRAMING_FIX)]
    return []


def check_other_headers(h):
    out = []
    xcto = h.get("X-Content-Type-Options")
    xcto_fix = "Send `X-Content-Type-Options: nosniff`."
    if xcto is None:
        out.append(finding("headers", "medium", "Missing X-Content-Type-Options: set to 'nosniff'", xcto_fix))
    elif xcto.strip().lower() != "nosniff":
        out.append(finding("headers", "medium", f"X-Content-Type-Options is '{xcto}', must be 'nosniff'", xcto_fix))
    referrer = h.get("Referrer-Policy")
    referrer_fix = "Send `Referrer-Policy: strict-origin-when-cross-origin` (or `no-referrer`)."
    if referrer is None:
        out.append(finding("headers", "low", "Missing Referrer-Policy: limit what URLs leak to other sites", referrer_fix))
    elif referrer.split(",")[-1].strip().lower() in ("unsafe-url", "no-referrer-when-downgrade"):
        out.append(finding("headers", "low", f"Referrer-Policy '{referrer}' leaks full URLs to other sites", referrer_fix))
    if "Permissions-Policy" not in h:
        out.append(finding("headers", "low", "Missing Permissions-Policy: restrict camera, mic, location, etc.",
                           "Turn off features you don't use, e.g. `Permissions-Policy: camera=(), microphone=(), geolocation=()`."))
    out += [finding("info-leak", "low", f"{name} header reveals: {h[name]}", fix)
            for name, fix in LEAK_FIXES.items() if name in h and (name != "Server" or re.search(r"\d", h[name]))]
    return out


def check_cors(h):
    acao = h.get("Access-Control-Allow-Origin", "").strip()
    creds = h.get("Access-Control-Allow-Credentials", "").strip().lower() == "true"
    allowlist = "Compare the request's Origin against a fixed list of trusted sites, and never copy it back unchecked."
    if acao == PROBE_ORIGIN:
        if creds:
            return [finding("cors", "high", "CORS reflects any Origin with credentials: any website can read data as the logged-in user", allowlist)]
        return [finding("cors", "medium", "CORS reflects any Origin: any website can read these responses", allowlist)]
    if acao == "null":
        return [finding("cors", "medium", "CORS allows the 'null' origin, which sandboxed iframes can use",
                        "Never allow `null`. List the real origins that need access instead.")]
    if acao == "*" and creds:
        return [finding("cors", "medium", "CORS sends '*' together with credentials (misconfigured)",
                        "Remove `Access-Control-Allow-Credentials`, or replace `*` with a list of trusted origins.")]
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
            missing = [flag for flag in ("secure", "samesite") if flag not in attrs]
            if missing:
                out.append(finding("cookies", "medium", f"Cookie '{name}' missing: {', '.join(missing)}", COOKIE_FIX))
            if attrs.get("samesite") == "none" and "secure" not in attrs:
                out.append(finding("cookies", "medium", f"Cookie '{name}' has SameSite=None without Secure (browsers reject it)",
                                   "Add `Secure`, which `SameSite=None` requires."))
            if "httponly" not in attrs:
                out.append(finding("cookies", "low", f"Cookie '{name}' missing httponly: scripts can read it (fine for e.g. CSRF tokens)",
                                   "Add `HttpOnly` unless your JavaScript needs to read this cookie."))
    return out


def check_tls(host, port=443):
    if requests.utils.get_environ_proxies(host_url("https", host, port)):
        return [finding("tls", "info", "TLS details skipped: a proxy is configured, and this check would connect around it")]
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=10) as sock, ctx.wrap_socket(sock, server_hostname=host) as tls:
            cert, version = tls.getpeercert(), tls.version()
    except ssl.SSLCertVerificationError as e:
        return [finding("tls", "high", f"Certificate invalid: {e.verify_message}",
                        "Install a valid certificate for this hostname from a trusted authority, including the intermediate chain.")]
    except OSError as e:
        return [finding("tls", "medium", f"TLS connection failed: {e}", "Make sure the server accepts TLS connections on this port.")]
    expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
    days = (expires - datetime.now(timezone.utc)).days
    out = [finding("tls", "info", f"Protocol {version}, certificate expires {expires:%Y-%m-%d} ({days} days)")]
    if days < 30:
        out.append(finding("tls", "medium", f"Certificate expires in {days} days",
                           "Renew the certificate and set up automatic renewal, e.g. `certbot renew` on a timer."))
    if version in ("TLSv1", "TLSv1.1"):
        out.append(finding("tls", "high", f"Outdated protocol {version}",
                           "Allow only modern protocols, e.g. nginx: `ssl_protocols TLSv1.2 TLSv1.3;`"))
    return out


def text_lines(data):
    return [line.strip() for line in data.decode("utf-8", "replace").splitlines() if line.strip()]


def is_git_head(data):
    return re.fullmatch(rb"(ref: refs/\S+|[0-9a-f]{40})\s*", data) is not None


def is_env_file(data):
    lines = [line for line in text_lines(data) if not line.startswith("#")]
    return bool(lines) and all(re.match(r"(export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=", line) for line in lines)


def is_htpasswd(data):
    lines = text_lines(data)
    return bool(lines) and all(re.fullmatch(r"[^:\s]+:(\$\S+|\{SHA\}\S+|[./0-9A-Za-z]{13})", line) for line in lines)


def is_sql_dump(data):
    return not data.lstrip().startswith(b"<") and re.search(rb"(?i)\b(create table|insert into)\b", data) is not None


EXPOSED_FILES = [
    ("/.git/HEAD", "high", "Git repository exposed: the source code and its history can be downloaded", is_git_head, DOTFILE_FIX),
    ("/.svn/wc.db", "high", "Subversion repository exposed: the source code can be downloaded",
     lambda d: d.startswith(b"SQLite format 3\x00"), DOTFILE_FIX),
    ("/.env", "high", "Environment file exposed: it usually holds passwords and API keys", is_env_file,
     DOTFILE_FIX + " Then change every secret it contained."),
    ("/.htpasswd", "high", "Password file exposed: its password hashes can be cracked offline", is_htpasswd,
     DOTFILE_FIX + " Then change the passwords."),
    ("/.DS_Store", "low", "macOS .DS_Store file exposed: it lists the names of files in the folder",
     lambda d: d.startswith(b"\x00\x00\x00\x01Bud1"), DOTFILE_FIX),
    ("/backup.zip", "high", "Backup archive exposed", lambda d: d.startswith(b"PK\x03\x04"), BACKUP_FIX),
    ("/backup.tar.gz", "high", "Backup archive exposed", lambda d: d.startswith(b"\x1f\x8b") or d[257:262] == b"ustar", BACKUP_FIX),
    ("/backup.sql", "high", "Database dump exposed", is_sql_dump, BACKUP_FIX),
    ("/dump.sql", "high", "Database dump exposed", is_sql_dump, BACKUP_FIX),
    ("/database.sql", "high", "Database dump exposed", is_sql_dump, BACKUP_FIX),
    ("/phpinfo.php", "medium", "phpinfo() page exposed: it shows server paths, versions and settings",
     lambda d: re.search(rb'<h1 class="p">PHP Version \d', d) is not None, "Delete `phpinfo.php` from the server."),
    ("/server-status", "medium", "Apache server-status page exposed: it shows visitors' IP addresses and URLs",
     lambda d: b"Apache Server Status for" in d, "Allow it only from the server itself: `<Location /server-status> Require local </Location>`"),
]


def read_start(resp, limit=FILE_READ_LIMIT):
    data = b""
    for chunk in resp.iter_content(8192):
        data += chunk
        if len(data) >= limit:
            break
    return data[:limit]


def check_exposed_files(base, verify=True):
    out = []
    with requests.Session() as session:
        session.headers["User-Agent"] = UA
        for path, severity, message, looks_real, fix in EXPOSED_FILES:
            try:
                with session.get(base + path, timeout=5, allow_redirects=False, stream=True, verify=verify) as r:
                    data = read_start(r) if r.status_code == 200 else b""
            except requests.RequestException:
                continue
            if data and looks_real(data):
                out.append(finding("files", severity, f"{message} ({path})", fix))
    return out


def grade(findings):
    per_check = {}
    for f in findings:
        per_check[f["check"]] = per_check.get(f["check"], 0) + PENALTY[f["severity"]]
    score = max(0, 100 - sum(min(p, MAX_PENALTY_PER_CHECK) for p in per_check.values()))
    return score, next(letter for letter, minimum in GRADES if score >= minimum)


def scan(url, files=True):
    url = normalize_url(url)
    resp, findings = fetch(url)
    with resp:
        cert_failed = bool(findings)
        h, start, final = resp.headers, urlparse(url), urlparse(resp.url)
        findings += check_https(url, resp) + check_csp(h) + check_framing(h) + check_other_headers(h)
        findings += check_cors(h) + check_cookies([*resp.history, resp])
        if final.scheme == "https":
            if start.scheme == "https" and start.port in (None, 443):
                findings += check_http_redirect(start.hostname)
            findings += check_hsts(h)
            if not cert_failed:
                findings += check_tls(final.hostname, final.port or 443)
        if files:
            findings += check_exposed_files(f"{final.scheme}://{final.netloc}", verify=not cert_failed)
        score, letter = grade(findings)
        return {
            "target": url,
            "final_url": resp.url,
            "status": resp.status_code,
            "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "score": score,
            "grade": letter,
            "findings": sorted(findings, key=lambda f: ORDER[f["severity"]]),
        }


def count_severities(report):
    return {s: sum(f["severity"] == s for f in report["findings"]) for s in ORDER}


def print_report(report, color=None, fixes=True):
    if color is None:
        color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
    print(f"\nTarget: {clean(report['target'])} -> {clean(report['final_url'])} [{report['status']}]\n")
    for f in report["findings"]:
        label = f"[{f['severity'].upper():6}]"
        if color:
            label = f"{COLORS[f['severity']]}{label}\033[0m"
        print(f"{label} {f['check']:10} {clean(f['message'])}")
        if fixes and f.get("fix"):
            fix = f"Fix: {clean(f['fix'])}"
            print(" " * 20 + (f"\033[2m{fix}\033[0m" if color else fix))
    counts = count_severities(report)
    print(f"\nSummary: {counts['high']} high, {counts['medium']} medium, {counts['low']} low")
    print(f"Grade: {report['grade']} ({report['score']}/100)\n")


CSS = """
:root { --bg: #f6f7f9; --card: #fff; --text: #1d2330; --muted: #667085; --line: #e4e7ec;
  --high: #c0262d; --medium: #b54708; --low: #175cd3; --info: #667085; --good: #067647; }
@media (prefers-color-scheme: dark) {
  :root { --bg: #0f1218; --card: #181c25; --text: #e6e9ef; --muted: #98a2b3; --line: #2a303c;
    --high: #f97066; --medium: #fdb022; --low: #84adff; --info: #98a2b3; --good: #47cd89; } }
* { box-sizing: border-box; }
body { margin: 0; font: 15px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; background: var(--bg); color: var(--text); }
main { max-width: 960px; margin: 0 auto; padding: 40px 20px; }
header { display: flex; justify-content: space-between; align-items: flex-start; gap: 20px; margin-bottom: 28px; }
h1 { margin: 0 0 4px; font-size: 26px; }
.meta { color: var(--muted); margin: 0; word-break: break-all; }
.meta b { color: var(--text); font-weight: 600; }
.grade { flex: none; text-align: center; background: var(--card); border: 1px solid var(--line); border-top: 4px solid var(--c);
  border-radius: 10px; padding: 8px 20px; }
.grade .n { font-size: 40px; font-weight: 800; line-height: 1.1; color: var(--c); }
.grade .l { color: var(--muted); font-size: 12px; }
.grade-A, .grade-B { --c: var(--good); } .grade-C, .grade-D { --c: var(--medium); } .grade-F { --c: var(--high); }
.cards { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 28px; }
.card { background: var(--card); border: 1px solid var(--line); border-top: 4px solid var(--c); border-radius: 10px; padding: 14px 16px; }
.card .n { font-size: 30px; font-weight: 700; color: var(--c); }
.card .l { color: var(--muted); text-transform: uppercase; font-size: 12px; letter-spacing: .06em; }
.filters { display: flex; gap: 8px; margin-bottom: 12px; flex-wrap: wrap; }
.filters button { font: inherit; font-size: 13px; padding: 4px 12px; border-radius: 999px; border: 1px solid var(--line);
  background: var(--card); color: var(--text); cursor: pointer; }
.filters button.on { background: var(--text); color: var(--bg); border-color: var(--text); }
table { width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--line);
  border-radius: 10px; overflow: hidden; }
th, td { text-align: left; padding: 10px 14px; border-bottom: 1px solid var(--line); vertical-align: top; }
th { font-size: 12px; text-transform: uppercase; letter-spacing: .06em; color: var(--muted); }
tr:last-child td { border-bottom: 0; }
.badge { display: inline-block; min-width: 64px; text-align: center; font-size: 12px; font-weight: 700; padding: 2px 8px;
  border-radius: 6px; color: var(--c); border: 1px solid var(--c); }
.check { font-family: ui-monospace, Consolas, monospace; font-size: 13px; color: var(--muted); white-space: nowrap; }
details { margin-top: 4px; color: var(--muted); font-size: 14px; }
summary { cursor: pointer; width: fit-content; }
code { font-family: ui-monospace, Consolas, monospace; font-size: 13px; background: var(--bg); padding: 1px 4px; border-radius: 4px;
  overflow-wrap: anywhere; }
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
window.onbeforeprint = () => document.querySelectorAll("details").forEach(d => d.open = true);
"""


def code_html(text):
    return re.sub(r"`([^`]+)`", r"<code>\1</code>", escape(text))


def html_report(report):
    counts = count_severities(report)
    cards = "".join(f'<div class="card {s}"><div class="n">{n}</div><div class="l">{s}</div></div>' for s, n in counts.items())
    buttons = '<button class="on" data-f="all">All</button>' + "".join(
        f'<button data-f="{s}">{s.title()} ({n})</button>' for s, n in counts.items() if n)
    rows = "".join(
        f'<tr class="{f["severity"]}"><td><span class="badge">{f["severity"].upper()}</span></td>'
        f'<td class="check">{escape(f["check"])}</td><td>{escape(f["message"])}'
        + (f'<details><summary>How to fix</summary>{code_html(f["fix"])}</details>' if f.get("fix") else "")
        + "</td></tr>"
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
<header>
<div>
<h1>Security scan report</h1>
<p class="meta"><b>{escape(report["target"])}</b> &rarr; {escape(report["final_url"])} &middot; HTTP {report["status"]}
&middot; {escape(report["scanned_at"])}</p>
</div>
<div class="grade grade-{report["grade"]}"><div class="n">{report["grade"]}</div><div class="l">{report["score"]}/100</div></div>
</header>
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


def fail(message):
    print(message, file=sys.stderr)
    sys.exit(2)


def main():
    parser = argparse.ArgumentParser(description="HeaderHawk: passive web security scanner. Authorized use only.")
    parser.add_argument("url", help="Target URL, e.g. https://example.com")
    parser.add_argument("-o", "--output", help="Save report as JSON to this file")
    parser.add_argument("--html", help="Save report as HTML to this file")
    parser.add_argument("--fail-on", choices=["high", "medium", "low"], help="Exit with code 1 if a finding has this severity or worse")
    parser.add_argument("--brief", action="store_true", help="Hide the fix advice in the terminal output")
    parser.add_argument("--skip-files", action="store_true", help="Don't check for exposed files such as /.git/HEAD and /.env")
    parser.add_argument("--authorized", action="store_true", help="Confirm you own or have permission to test the target")
    args = parser.parse_args()
    if not args.authorized:
        parser.error("refusing to scan: pass --authorized to confirm you have permission to test this target")
    try:
        report = scan(args.url, files=not args.skip_files)
    except requests.RequestException as e:
        fail(f"Request failed: {e}")
    print_report(report, fixes=not args.brief)
    try:
        if args.output:
            with open(args.output, "w", encoding="utf-8") as fh:
                json.dump(report, fh, indent=2)
            print(f"Saved JSON report to {args.output}")
        if args.html:
            with open(args.html, "w", encoding="utf-8") as fh:
                fh.write(html_report(report))
            print(f"Saved HTML report to {args.html}")
    except OSError as e:
        fail(f"Could not save report: {e}")
    if args.fail_on and any(ORDER[f["severity"]] <= ORDER[args.fail_on] for f in report["findings"]):
        sys.exit(1)


if __name__ == "__main__":
    main()

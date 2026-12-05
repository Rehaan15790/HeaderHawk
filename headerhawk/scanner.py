import re
from collections import deque
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests

from . import __version__
from .checks import cookies, cors, csp, eol, files, framing, headers, hsts, https, page, securitytxt, tls
from .findings import finding, grade, merge, sort_findings
from .net import fetch, host_url, is_html, new_session, normalize_url, origin

SOFTWARE_HEADERS = ("Server", "X-Powered-By", "X-Generator")
TLS_REFUSALS = ("ALERT_HANDSHAKE_FAILURE", "ALERT_PROTOCOL_VERSION", "ALERT_INSUFFICIENT_SECURITY", "UNSUPPORTED_PROTOCOL",
                "DH_KEY_TOO_SMALL", "BAD_DH_VALUE")


def located(findings, url):
    for f in findings:
        f["urls"] = f["urls"] or [url]
    return findings


def check_response(resp, parsed):
    h = resp.headers
    meta = parsed.meta_csp if parsed else []
    out = csp.check_csp(h, meta) + framing.check_framing(h) + headers.check_headers(h) + cors.check_cors(h)
    out += cookies.check_cookies([*resp.history, resp])
    if urlparse(resp.url).scheme == "https":
        out += hsts.check_hsts(h)
    if parsed:
        out += page.check_page(parsed, csp.policies(h, meta))
    return located(out, resp.url)


def software_in(resp, parsed):
    values = [resp.headers[name] for name in SOFTWARE_HEADERS if name in resp.headers]
    if parsed and parsed.generator:
        values.append(parsed.generator)
    return [item for value in values for item in eol.software(value)]


def crawl_site(session, links, base, limit, verify, seen):
    findings, found, pages = [], [], []
    queue = deque(links)
    while queue and len(pages) < limit:
        link = queue.popleft()
        if link in seen or origin(link) != origin(base):
            continue
        seen.add(link)
        try:
            resp, _ = fetch(link, session, verify)
        except requests.RequestException:
            continue
        with resp:
            if resp.status_code >= 400 or (resp.url != link and resp.url in seen) or origin(resp.url) != origin(base) \
                    or not is_html(resp):
                continue
            seen.add(resp.url)
            parsed = page.parse(resp)
            findings += check_response(resp, parsed)
            found += software_in(resp, parsed)
            pages.append(resp.url)
            queue.extend(parsed.links)
    return findings, found, pages


def tls_only(url, error):
    failed = getattr(error.request, "url", None) or url
    p = urlparse(failed)
    if p.scheme != "https":
        return None
    m = re.search(r"\[SSL: (\w+)\]", str(error))
    reason = m.group(1) if m else ""
    found = tls.check_tls(p.hostname, p.port or 443, certificate=False)
    if not any(r in reason for r in TLS_REFUSALS) and all(f["severity"] == "info" for f in found):
        return None
    detail = f" ({reason})" if reason else ""
    note = finding("HH-HTTPS-005", f"Connection fails with modern TLS settings{detail}, so only the TLS checks ran")
    return failed, located([note, *found], f"https://{p.netloc}/")


def build_report(url, final, status, pages, findings):
    findings = sort_findings(merge(findings))
    score, letter = grade(findings)
    return {
        "target": url,
        "final_url": final,
        "status": status,
        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "headerhawk": __version__,
        "pages": pages,
        "score": score,
        "grade": letter,
        "findings": findings,
    }


def scan(url, check_files=True, crawl=1, check_eol=True):
    url = normalize_url(url)
    with new_session() as session:
        try:
            resp, findings = fetch(url, session)
        except requests.exceptions.SSLError as e:
            result = tls_only(url, e)
            if result is None:
                raise
            return build_report(url, result[0], None, [], result[1])
        verify = not findings
        with resp:
            final, status = resp.url, resp.status_code
            parsed = page.parse(resp) if is_html(resp) else None
            findings += located(https.check_https(url, resp), final) + check_response(resp, parsed)
            found = software_in(resp, parsed)
        start, end = urlparse(url), urlparse(final)
        base = f"{end.scheme}://{end.netloc}"
        if end.scheme == "https":
            if start.scheme == "https" and start.port in (None, 443):
                findings += located(https.check_http_redirect(start.hostname), host_url("http", start.hostname))
            findings += located(tls.check_tls(end.hostname, end.port or 443, certificate=verify), base + "/")
        if check_files:
            findings += located(files.check_exposed_files(base, verify, session), base + "/")
            findings += located(securitytxt.check_security_txt(base, verify, session), base + "/")
        more, more_found, pages = crawl_site(session, parsed.links if parsed else [], base, crawl - 1, verify, {url, final})
        findings += more
        if check_eol:
            findings += located(eol.check_eol(found + more_found), base + "/")
    return build_report(url, final, status, [final, *pages], findings)

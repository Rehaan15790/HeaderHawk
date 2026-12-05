from datetime import datetime, timezone
from urllib.parse import urlparse

from .checks import cookies, cors, csp, files, framing, headers, hsts, https, tls
from .findings import grade, sort_findings
from .net import fetch, normalize_url


def scan(url, check_files=True):
    url = normalize_url(url)
    resp, findings = fetch(url)
    with resp:
        cert_failed = bool(findings)
        h, start, final = resp.headers, urlparse(url), urlparse(resp.url)
        findings += https.check_https(url, resp) + csp.check_csp(h) + framing.check_framing(h) + headers.check_headers(h)
        findings += cors.check_cors(h) + cookies.check_cookies([*resp.history, resp])
        if final.scheme == "https":
            if start.scheme == "https" and start.port in (None, 443):
                findings += https.check_http_redirect(start.hostname)
            findings += hsts.check_hsts(h)
            findings += tls.check_tls(final.hostname, final.port or 443, certificate=not cert_failed)
        if check_files:
            findings += files.check_exposed_files(f"{final.scheme}://{final.netloc}", verify=not cert_failed)
        score, letter = grade(findings)
        return {
            "target": url,
            "final_url": resp.url,
            "status": resp.status_code,
            "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "score": score,
            "grade": letter,
            "findings": sort_findings(findings),
        }

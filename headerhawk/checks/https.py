from urllib.parse import urljoin, urlparse

import requests

from ..findings import finding
from ..net import UA, host_url

HTTPS_FIX = "Get a certificate (Let's Encrypt is free) and redirect HTTP to HTTPS, e.g. nginx: `return 301 https://$host$request_uri;`"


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

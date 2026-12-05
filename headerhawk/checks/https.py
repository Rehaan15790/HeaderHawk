from urllib.parse import urljoin, urlparse

import requests

from ..findings import finding
from ..net import get, host_url


def check_https(url, resp):
    if urlparse(resp.url).scheme != "https":
        return [finding("HH-HTTPS-001", f"Site does not redirect to HTTPS (final URL: {resp.url})")]
    return [finding("HH-HTTPS-003", "Site is served over HTTPS" if urlparse(url).scheme == "https" else "HTTP redirects to HTTPS")]


def check_http_redirect(host, port=None):
    url = host_url("http", host, port)
    try:
        for _ in range(5):
            with get(url, timeout=10, allow_redirects=False, stream=True) as r:
                location = r.headers.get("Location")
            if not (r.is_redirect and location):
                break
            url = urljoin(url, location)
            if urlparse(url).scheme == "https":
                return [finding("HH-HTTPS-003", "HTTP redirects to HTTPS")]
    except requests.RequestException:
        return [finding("HH-HTTPS-004")]
    return [finding("HH-HTTPS-002", f"Plain HTTP version does not redirect to HTTPS ({url})")]

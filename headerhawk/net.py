import codecs
import re
import threading
import time
from urllib.parse import urlparse

import requests
import urllib3

from . import __version__
from .findings import finding

UA = f"HeaderHawk/{__version__}"
PROBE_ORIGIN = "https://scanner-probe.example"
PAGE_LIMIT = 1_048_576
DEFAULT_PORTS = {"http": 80, "https": 443}


class Throttle:
    def __init__(self, rate=0):
        self.lock = threading.Lock()
        self.next = 0.0
        self.set_rate(rate)

    def set_rate(self, rate):
        self.interval = 1 / rate if rate else 0.0

    def wait(self):
        if not self.interval:
            return
        with self.lock:
            now = time.monotonic()
            start = max(now, self.next)
            self.next = start + self.interval
        time.sleep(start - now)


throttle = Throttle()


def normalize_url(url):
    return url if re.match(r"[a-z][a-z0-9+.-]*://", url, re.I) else "https://" + url


def host_url(scheme, host, port=None):
    host = f"[{host}]" if ":" in host else host
    return f"{scheme}://{host}{f':{port}' if port else ''}/"


def origin(url):
    p = urlparse(url)
    return p.scheme, p.hostname, p.port or DEFAULT_PORTS.get(p.scheme)


def uses_proxy(url):
    return requests.utils.select_proxy(url, requests.utils.get_environ_proxies(url)) is not None


def new_session():
    session = requests.Session()
    session.headers["User-Agent"] = UA
    return session


def get(url, session=None, **kw):
    throttle.wait()
    headers = {"User-Agent": UA, **kw.pop("headers", {})}
    return (session or requests).get(url, headers=headers, **kw)


def fetch(url, session=None, verify=None):
    kw = {"timeout": 15, "allow_redirects": True, "stream": True, "headers": {"Origin": PROBE_ORIGIN}}
    if verify is not None:
        return get(url, session, verify=verify, **kw), []
    try:
        return get(url, session, **kw), []
    except requests.exceptions.SSLError as e:
        m = re.search(r"certificate verify failed: ([^(]+)", str(e))
        if not m:
            raise
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        note = finding("HH-TLS-001", f"Certificate invalid: {m.group(1).strip()} (other checks ran without verification)")
        return get(url, session, verify=False, **kw), [note]


def read_body(resp, limit):
    data = b""
    for chunk in resp.iter_content(8192):
        data += chunk
        if len(data) >= limit:
            break
    return data[:limit]


def is_html(resp):
    return "html" in resp.headers.get("Content-Type", "").lower()


def read_text(resp, limit=PAGE_LIMIT):
    m = re.search(r"charset=[\"']?([\w.:-]+)", resp.headers.get("Content-Type", ""), re.I)
    try:
        encoding = codecs.lookup(m.group(1)).name if m else "utf-8"
    except LookupError:
        encoding = "utf-8"
    return read_body(resp, limit).decode(encoding, "replace")

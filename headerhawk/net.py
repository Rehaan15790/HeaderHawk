import re

import requests
import urllib3

from . import __version__
from .findings import finding

UA = f"HeaderHawk/{__version__}"
PROBE_ORIGIN = "https://scanner-probe.example"
CERT_FIX = "Install a valid certificate for this hostname from a trusted authority, including the intermediate chain."


def normalize_url(url):
    return url if re.match(r"[a-z][a-z0-9+.-]*://", url, re.I) else "https://" + url


def host_url(scheme, host, port=None):
    host = f"[{host}]" if ":" in host else host
    return f"{scheme}://{host}{f':{port}' if port else ''}/"


def uses_proxy(url):
    return requests.utils.select_proxy(url, requests.utils.get_environ_proxies(url)) is not None


def fetch(url):
    kw = {"timeout": 15, "allow_redirects": True, "stream": True, "headers": {"User-Agent": UA, "Origin": PROBE_ORIGIN}}
    try:
        return requests.get(url, **kw), []
    except requests.exceptions.SSLError as e:
        m = re.search(r"certificate verify failed: ([^(]+)", str(e))
        if not m:
            raise
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        note = finding("tls", "high", f"Certificate invalid: {m.group(1).strip()} (other checks ran without verification)", CERT_FIX)
        return requests.get(url, verify=False, **kw), [note]

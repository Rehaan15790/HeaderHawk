import re
import threading

import requests

from ..findings import finding
from ..net import UA

API = "https://endoflife.date/api/v1/products/{}"
PRODUCTS = {
    "nginx": ("nginx", "nginx"), "apache": ("apache-http-server", "Apache HTTP Server"), "php": ("php", "PHP"),
    "openssl": ("openssl", "OpenSSL"), "python": ("python", "Python"), "cpython": ("python", "Python"), "ruby": ("ruby", "Ruby"),
    "jetty": ("eclipse-jetty", "Jetty"), "squid": ("squid", "Squid"), "varnish": ("varnish", "Varnish"),
    "wordpress": ("wordpress", "WordPress"), "drupal": ("drupal", "Drupal"),
}
IIS = {"6.0": ("Windows Server 2003", "2015-07-14"), "7.0": ("Windows Server 2008", "2020-01-14"),
       "7.5": ("Windows Server 2008 R2", "2020-01-14"), "8.0": ("Windows Server 2012", "2023-10-10"),
       "8.5": ("Windows Server 2012 R2", "2023-10-10")}
TOKEN = re.compile(r"(?i)\b([a-z][a-z0-9!.-]*?)[/ (]v?(\d+(?:\.\d+)*)")
DISTRO = re.compile(r"(?i)ubuntu|debian|\+deb|deb\d+u|centos|red ?hat|\.el\d|rocky|almalinux|amazon|amzn|fedora|suse|raspbian")

_cache = {}
_lock = threading.Lock()


def software(value):
    distro = DISTRO.search(value) is not None
    return [(name.lower(), version, distro) for name, version in TOKEN.findall(value)]


def fetch_releases(slug):
    try:
        r = requests.get(API.format(slug), timeout=10, headers={"User-Agent": UA})
        r.raise_for_status()
        return r.json()["result"]["releases"]
    except (requests.RequestException, ValueError, KeyError, TypeError):
        return None


def releases(slug):
    with _lock:
        if slug not in _cache:
            _cache[slug] = fetch_releases(slug)
        return _cache[slug]


def match(version, candidates):
    fits = [r for r in candidates if r.get("name") and (version == r["name"] or (
        version.startswith(r["name"]) and not version[len(r["name"])].isdigit()))]
    return max(fits, key=lambda r: len(r["name"]), default=None)


def newest_supported(candidates):
    release = next((r for r in candidates if not r.get("isEol")), None)
    return release and ((release.get("latest") or {}).get("name") or release["name"])


def check_eol(found):
    out = []
    for name, version, distro in sorted(set(found)):
        if name == "microsoft-iis" and version in IIS:
            system, date = IIS[version]
            out.append(finding("HH-EOL-001", f"IIS {version} runs on {system}, which has had no security fixes since {date}",
                               "Move the site to a supported Windows Server release.", key="iis"))
        if name not in PRODUCTS:
            continue
        slug, label = PRODUCTS[name]
        candidates = releases(slug)
        if candidates is None:
            out.append(finding("HH-EOL-003", "Could not check end-of-life dates: endoflife.date did not answer"))
            continue
        release = match(version, candidates)
        if not release or not release.get("isEol"):
            continue
        since = f" since {release['eolFrom']}" if release.get("eolFrom") else ""
        newest = newest_supported(candidates)
        if distro:
            out.append(finding("HH-EOL-002", f"{label} {version} is end-of-life upstream (no fixes{since}), "
                                             "but your Linux distribution may still patch it", key=slug))
        else:
            out.append(finding("HH-EOL-001", f"{label} {version} is end-of-life: no security fixes{since}",
                               f"Upgrade to a supported {label} release such as {newest}." if newest else None, key=slug))
    return out

import re
from html.parser import HTMLParser
from urllib.parse import urldefrag, urljoin, urlparse

from ..findings import finding
from ..net import origin, read_text

ACTIVE = {"script": "src", "iframe": "src", "frame": "src", "object": "data", "embed": "src"}
PASSIVE = {"img": "src", "audio": "src", "video": "src", "source": "src", "track": "src"}
NOT_PAGES = re.compile(r"(?i)\.(png|jpe?g|gif|svg|webp|ico|bmp|css|js|mjs|json|xml|txt|pdf|zip|gz|tgz|rar|7z|mp3|mp4|webm|avi|mov|"
                       r"woff2?|ttf|otf|eot|exe|dmg|apk|msi|docx?|xlsx?|pptx?|csv)$")
LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")


class Page(HTMLParser):
    def __init__(self, url):
        super().__init__(convert_charrefs=True)
        self.url = self.base = url
        self.resources, self.scripts, self.forms, self.links, self.meta_csp = [], [], [], [], []
        self.passwords, self.generator, self.in_body, self.in_form = 0, None, False, False

    def resolve(self, link):
        return urljoin(self.base, link.strip())

    def handle_starttag(self, tag, attrs):
        a = {}
        for key, value in attrs:
            a.setdefault(key, value or "")
        if tag == "body":
            self.in_body = True
        elif tag == "base" and a.get("href") and self.base == self.url:
            self.base = self.resolve(a["href"])
        elif tag == "meta":
            self.handle_meta(a.get("http-equiv", "").lower(), a.get("name", "").lower(), a.get("content", ""))
        elif tag == "form":
            self.forms.append([self.resolve(a.get("action", "")), False])
            self.in_form = True
        elif tag == "input" and a.get("type", "").lower() == "password":
            self.passwords += 1
            if self.in_form:
                self.forms[-1][1] = True
        elif tag in ("a", "area") and a.get("href"):
            link = urldefrag(self.resolve(a["href"]))[0]
            if urlparse(link).scheme in ("http", "https") and not NOT_PAGES.search(urlparse(link).path):
                self.links.append(link)
        if tag == "script" and a.get("src"):
            self.scripts.append((self.resolve(a["src"]), bool(a.get("integrity"))))
        if tag == "link" and "stylesheet" in a.get("rel", "").lower().split() and a.get("href"):
            self.resources.append(("active", self.resolve(a["href"])))
        for kind, attrs_by_tag in (("active", ACTIVE), ("passive", PASSIVE)):
            if a.get(attrs_by_tag.get(tag, "")):
                self.resources.append((kind, self.resolve(a[attrs_by_tag[tag]])))

    def handle_meta(self, equiv, name, content):
        if equiv == "content-security-policy" and content and not self.in_body:
            self.meta_csp.append(content)
        if name == "generator" and content and self.generator is None:
            self.generator = content

    def handle_endtag(self, tag):
        if tag == "form":
            self.in_form = False


def parse(resp):
    page = Page(resp.url)
    page.feed(read_text(resp))
    page.close()
    return page


def unique(items):
    return list(dict.fromkeys(items))


def listing(urls):
    shown = ", ".join(urls[:3])
    return shown + (f" and {len(urls) - 3} more" if len(urls) > 3 else "")


def plain_http(url):
    p = urlparse(url)
    return p.scheme == "http" and p.hostname not in LOCAL_HOSTS


def check_page(page, policies=()):
    out = []
    https = urlparse(page.url).scheme == "https"
    if https and not any("upgrade-insecure-requests" in p for p in policies):
        for kind, rule, noun in (("active", "HH-PAGE-001", "scripts, styles or frames"), ("passive", "HH-PAGE-002", "images or media")):
            insecure = unique(u for k, u in page.resources if k == kind and plain_http(u))
            if insecure:
                out.append(finding(rule, f"Page loads {noun} over plain HTTP (mixed content): {listing(insecure)}"))
    foreign = unique(u for u, has_hash in page.scripts
                     if not has_hash and urlparse(u).scheme in ("http", "https") and origin(u)[1] != origin(page.url)[1])
    if foreign:
        out.append(finding("HH-PAGE-003", f"Scripts from other hosts load without Subresource Integrity: {listing(foreign)}"))
    if page.passwords and not https:
        out.append(finding("HH-PAGE-004", "Password field on a page served over plain HTTP: anyone on the network can read it"))
    for action, has_password in page.forms:
        if https and plain_http(action):
            out.append(finding("HH-PAGE-004", f"Password form submits over plain HTTP ({action})") if has_password
                       else finding("HH-PAGE-005", f"Form submits over plain HTTP ({action})"))
    if page.generator and re.search(r"\d", page.generator):
        out.append(finding("HH-LEAK-006", f"Generator meta tag reveals: {page.generator}"))
    return out

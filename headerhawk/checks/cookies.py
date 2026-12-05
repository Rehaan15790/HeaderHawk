import re

from ..findings import finding

SESSION_NAME = re.compile(r"(?i)sess|sid|auth|token|jwt|login")


def parse_cookie(raw):
    name = raw.split("=", 1)[0].strip()
    attrs = {}
    for part in raw.split(";")[1:]:
        key, _, val = part.strip().partition("=")
        attrs[key.lower()] = val.strip().lower()
    return name, attrs


def check_cookies(responses):
    out, seen = [], set()
    for r in responses:
        for raw in r.raw.headers.getlist("Set-Cookie"):
            name, attrs = parse_cookie(raw)
            if name in seen:
                continue
            seen.add(name)
            out += check_cookie(name, attrs)
    return out


def check_cookie(name, attrs):
    out = []
    missing = [flag for flag in ("secure", "samesite") if flag not in attrs]
    if missing:
        out.append(finding("HH-COOKIE-001", f"Cookie '{name}' missing: {', '.join(missing)}", key=name))
    if attrs.get("samesite") == "none" and "secure" not in attrs:
        out.append(finding("HH-COOKIE-002", f"Cookie '{name}' has SameSite=None without Secure (browsers reject it)", key=name))
    if "httponly" not in attrs:
        out.append(finding("HH-COOKIE-003", f"Cookie '{name}' missing httponly: scripts can read it (fine for e.g. CSRF tokens)", key=name))
    host_only = "secure" in attrs and attrs.get("path") == "/" and "domain" not in attrs
    lower = name.lower()
    if lower.startswith("__host-") and not host_only:
        out.append(finding("HH-COOKIE-004", f"Cookie '{name}' breaks the __Host- prefix rules (needs Secure, Path=/ and no Domain), "
                                            "so browsers reject it", key=name))
    elif lower.startswith("__secure-") and "secure" not in attrs:
        out.append(finding("HH-COOKIE-004", f"Cookie '{name}' breaks the __Secure- prefix rules (needs Secure), so browsers reject it",
                           key=name))
    elif host_only and not lower.startswith("__") and SESSION_NAME.search(name):
        out.append(finding("HH-COOKIE-005", f"Cookie '{name}' could use the __Host- prefix", key=name))
    return out

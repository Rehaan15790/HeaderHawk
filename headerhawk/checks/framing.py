import re

from ..findings import finding
from .csp import parse_csp

ANY_FRAMER = re.compile(r"^(\*|https?:|https?://\*)$")
FRAMING_FIX = "Send `X-Frame-Options: DENY` (or `SAMEORIGIN`), or add `frame-ancestors 'none'` to the CSP."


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

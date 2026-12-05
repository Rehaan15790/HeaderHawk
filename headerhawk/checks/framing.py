import re

from ..findings import finding
from .csp import parse_csp

ANY_FRAMER = re.compile(r"^(\*|https?:|https?://\*)$")


def check_framing(h):
    policies = [p["frame-ancestors"] for p in parse_csp(h.get("Content-Security-Policy", "")) if "frame-ancestors" in p]
    if policies:
        if all(any(ANY_FRAMER.match(s) for s in sources) for sources in policies):
            return [finding("HH-FRAME-003")]
        return []
    raw = h.get("X-Frame-Options", "")
    values = {v.strip().upper() for v in raw.split(",") if v.strip()}
    if not values:
        return [finding("HH-FRAME-001")]
    if len(values) > 1 or not values <= {"DENY", "SAMEORIGIN"}:
        return [finding("HH-FRAME-002", f"X-Frame-Options has invalid value '{raw.strip()}' (use DENY or SAMEORIGIN)")]
    return []

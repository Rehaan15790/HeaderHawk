import re

from ..findings import finding

SIX_MONTHS = 15552000
HSTS_FIX = "Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` on HTTPS responses."


def check_hsts(h):
    value = h.get("Strict-Transport-Security")
    if not value:
        return [finding("hsts", "medium", "Missing Strict-Transport-Security: browsers may still connect over plain HTTP", HSTS_FIX)]
    m = re.search(r'max-age\s*=\s*"?(\d+)', value, re.I)
    if not m:
        return [finding("hsts", "medium", "HSTS header has no valid max-age, so browsers ignore it", HSTS_FIX)]
    age = int(m.group(1))
    if age == 0:
        return [finding("hsts", "medium", "HSTS max-age=0 tells browsers to forget HSTS (same as no header)", HSTS_FIX)]
    out = []
    if age < SIX_MONTHS:
        out.append(finding("hsts", "medium", f"HSTS max-age is {age}s, should be at least {SIX_MONTHS}s (6 months)",
                           "Raise max-age to at least `15552000`. One year (`31536000`) is common."))
    if "includesubdomains" not in value.lower():
        out.append(finding("hsts", "low", "HSTS does not cover subdomains (add includeSubDomains)",
                           "Add `includeSubDomains` once every subdomain supports HTTPS."))
    return out

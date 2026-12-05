import re

from ..findings import finding

SIX_MONTHS = 15552000
ONE_YEAR = 31536000


def check_hsts(h):
    value = h.get("Strict-Transport-Security")
    if not value:
        return [finding("HH-HSTS-001", "Missing Strict-Transport-Security: browsers may still connect over plain HTTP")]
    m = re.search(r'max-age\s*=\s*"?(\d+)', value, re.I)
    if not m:
        return [finding("HH-HSTS-002", "HSTS header has no valid max-age, so browsers ignore it")]
    age = int(m.group(1))
    if age == 0:
        return [finding("HH-HSTS-003", "HSTS max-age=0 tells browsers to forget HSTS (same as no header)")]
    directives = {d.strip().lower() for d in value.split(";")}
    out = []
    if age < SIX_MONTHS:
        out.append(finding("HH-HSTS-004", f"HSTS max-age is {age}s, should be at least {SIX_MONTHS}s (6 months)"))
    if "includesubdomains" not in directives:
        out.append(finding("HH-HSTS-005", "HSTS does not cover subdomains (add includeSubDomains)"))
    if "preload" in directives:
        problems = [problem for problem, bad in (("max-age below 31536000", age < ONE_YEAR),
                                                 ("no includeSubDomains", "includesubdomains" not in directives)) if bad]
        out.append(finding("HH-HSTS-006", f"HSTS asks for preloading but can't be preloaded: {', '.join(problems)}") if problems
                   else finding("HH-HSTS-007", "HSTS is ready for the browser preload list (hstspreload.org)"))
    return out

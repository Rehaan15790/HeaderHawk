import re

from ..findings import finding

LEAKS = {"Server": "HH-LEAK-001", "X-Powered-By": "HH-LEAK-002", "X-AspNet-Version": "HH-LEAK-003",
         "X-AspNetMvc-Version": "HH-LEAK-004", "X-Generator": "HH-LEAK-005"}
NEEDS_VERSION = ("Server", "X-Generator")
CROSS_ORIGIN = {
    "Cross-Origin-Opener-Policy": {"same-origin", "same-origin-allow-popups", "noopener-allow-popups", "unsafe-none"},
    "Cross-Origin-Embedder-Policy": {"require-corp", "credentialless", "unsafe-none"},
    "Cross-Origin-Resource-Policy": {"same-origin", "same-site", "cross-origin"},
}


def check_headers(h):
    out = []
    xcto = h.get("X-Content-Type-Options")
    if xcto is None:
        out.append(finding("HH-HDR-001"))
    elif xcto.strip().lower() != "nosniff":
        out.append(finding("HH-HDR-002", f"X-Content-Type-Options is '{xcto}', must be 'nosniff'"))
    referrer = h.get("Referrer-Policy")
    if referrer is None:
        out.append(finding("HH-HDR-003"))
    elif referrer.split(",")[-1].strip().lower() in ("unsafe-url", "no-referrer-when-downgrade"):
        out.append(finding("HH-HDR-004", f"Referrer-Policy '{referrer}' leaks full URLs to other sites"))
    if "Permissions-Policy" not in h:
        out.append(finding("HH-HDR-005"))
    out += check_cross_origin(h) + check_legacy(h)
    out += [finding(rule, f"{name} header reveals: {h[name]}") for name, rule in LEAKS.items()
            if name in h and (name not in NEEDS_VERSION or re.search(r"\d", h[name]))]
    return out


def check_cross_origin(h):
    out = []
    for name, valid in CROSS_ORIGIN.items():
        value = h.get(name, "").split(";")[0].strip().lower()
        if value and value not in valid:
            out.append(finding("HH-HDR-007", f"{name} has invalid value '{h[name]}'", key=name))
    coop = h.get("Cross-Origin-Opener-Policy", "").split(";")[0].strip().lower()
    if not coop:
        out.append(finding("HH-HDR-006"))
    elif coop == "unsafe-none":
        out.append(finding("HH-HDR-006", "Cross-Origin-Opener-Policy is 'unsafe-none', which turns its protection off"))
    return out


def check_legacy(h):
    out = []
    xss = h.get("X-XSS-Protection")
    if xss is not None and xss.split(";")[0].strip() != "0":
        out.append(finding("HH-HDR-008", f"X-XSS-Protection '{xss}' is turned on, which can cause cross-site leaks in old browsers"))
    if "Public-Key-Pins" in h or "Public-Key-Pins-Report-Only" in h:
        out.append(finding("HH-HDR-009"))
    if "Expect-CT" in h:
        out.append(finding("HH-HDR-010"))
    if "Feature-Policy" in h:
        out.append(finding("HH-HDR-011"))
    return out

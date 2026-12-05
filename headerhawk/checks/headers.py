import re

from ..findings import finding

LEAK_FIXES = {
    "Server": "Hide the version: nginx `server_tokens off;`, Apache `ServerTokens Prod`.",
    "X-Powered-By": "Remove the header: PHP `expose_php = Off`, Express `app.disable('x-powered-by')`.",
    "X-AspNet-Version": "Add `<httpRuntime enableVersionHeader=\"false\" />` to web.config.",
    "X-AspNetMvc-Version": "Set `MvcHandler.DisableMvcResponseHeader = true;` in Application_Start.",
}


def check_headers(h):
    out = []
    xcto = h.get("X-Content-Type-Options")
    xcto_fix = "Send `X-Content-Type-Options: nosniff`."
    if xcto is None:
        out.append(finding("headers", "medium", "Missing X-Content-Type-Options: set to 'nosniff'", xcto_fix))
    elif xcto.strip().lower() != "nosniff":
        out.append(finding("headers", "medium", f"X-Content-Type-Options is '{xcto}', must be 'nosniff'", xcto_fix))
    referrer = h.get("Referrer-Policy")
    referrer_fix = "Send `Referrer-Policy: strict-origin-when-cross-origin` (or `no-referrer`)."
    if referrer is None:
        out.append(finding("headers", "low", "Missing Referrer-Policy: limit what URLs leak to other sites", referrer_fix))
    elif referrer.split(",")[-1].strip().lower() in ("unsafe-url", "no-referrer-when-downgrade"):
        out.append(finding("headers", "low", f"Referrer-Policy '{referrer}' leaks full URLs to other sites", referrer_fix))
    if "Permissions-Policy" not in h:
        out.append(finding("headers", "low", "Missing Permissions-Policy: restrict camera, mic, location, etc.",
                           "Turn off features you don't use, e.g. `Permissions-Policy: camera=(), microphone=(), geolocation=()`."))
    out += [finding("info-leak", "low", f"{name} header reveals: {h[name]}", fix)
            for name, fix in LEAK_FIXES.items() if name in h and (name != "Server" or re.search(r"\d", h[name]))]
    return out

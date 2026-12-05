from ..findings import finding

BROAD_SCRIPTS = ("*", "http:", "https:", "data:")


def parse_policy(text):
    out = {}
    for part in text.split(";"):
        tokens = part.split()
        if tokens:
            out.setdefault(tokens[0].lower(), [t.lower() for t in tokens[1:]])
    return out


def parse_csp(value):
    return [p for p in map(parse_policy, value.split(",")) if p]


def script_risks(sources):
    dynamic = "'strict-dynamic'" in sources
    trusted = dynamic or any(s.startswith(("'nonce-", "'sha")) for s in sources)
    return {
        "inline": "'unsafe-inline'" in sources and not trusted,
        "eval": "'unsafe-eval'" in sources,
        "broad": [] if dynamic else [s for s in sources if s in BROAD_SCRIPTS],
    }


def check_csp(h):
    value = h.get("Content-Security-Policy")
    if not value:
        if "Content-Security-Policy-Report-Only" in h:
            return [finding("csp", "medium", "Missing Content-Security-Policy (only Report-Only is set, which blocks nothing)",
                            "Once the Report-Only policy reports no problems, send the same policy as `Content-Security-Policy`.")]
        return [finding("csp", "medium", "Missing Content-Security-Policy",
                        "Start with `Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'self'` "
                        "and allow only the extra sources your pages need.")]
    scripts = [p.get("script-src", p.get("default-src")) for p in parse_csp(value)]
    risks = [script_risks(s) for s in scripts if s is not None]
    if not risks:
        return [finding("csp", "medium", "CSP has no script-src or default-src, so scripts are not restricted",
                        "Add `default-src 'self'` or a `script-src` that lists where scripts may load from.")]
    out = []
    if all(r["inline"] for r in risks):
        out.append(finding("csp", "medium", "CSP allows 'unsafe-inline' scripts, which weakens XSS protection",
                           "Move inline scripts into files, or allow them with nonces or hashes, then remove `'unsafe-inline'`."))
    if all(r["eval"] for r in risks):
        out.append(finding("csp", "medium", "CSP allows 'unsafe-eval' (eval() and similar)",
                           "Stop using `eval()`, `new Function()` and string arguments to `setTimeout()`, then remove `'unsafe-eval'`."))
    if all(r["broad"] for r in risks):
        broad = min((r["broad"] for r in risks), key=len)
        out.append(finding("csp", "medium", f"CSP allows scripts from overly broad sources: {' '.join(broad)}",
                           "List the exact hosts you load scripts from, e.g. `script-src 'self' https://cdn.example.com`."))
    return out

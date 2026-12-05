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


def policies(h, meta=()):
    return parse_csp(h.get("Content-Security-Policy", "")) + [p for value in meta for p in parse_csp(value)]


def script_risks(sources):
    dynamic = "'strict-dynamic'" in sources
    trusted = dynamic or any(s.startswith(("'nonce-", "'sha")) for s in sources)
    return {
        "inline": "'unsafe-inline'" in sources and not trusted,
        "eval": "'unsafe-eval'" in sources,
        "broad": [] if dynamic else [s for s in sources if s in BROAD_SCRIPTS],
    }


def check_csp(h, meta=()):
    found = policies(h, meta)
    if not found:
        return [finding("HH-CSP-002" if "Content-Security-Policy-Report-Only" in h else "HH-CSP-001")]
    risks = [script_risks(s) for s in (p.get("script-src", p.get("default-src")) for p in found) if s is not None]
    if not risks:
        return [finding("HH-CSP-003")]
    out = []
    if all(r["inline"] for r in risks):
        out.append(finding("HH-CSP-004"))
    if all(r["eval"] for r in risks):
        out.append(finding("HH-CSP-005"))
    if all(r["broad"] for r in risks):
        broad = min((r["broad"] for r in risks), key=len)
        out.append(finding("HH-CSP-006", f"CSP allows scripts from overly broad sources: {' '.join(broad)}"))
    return out

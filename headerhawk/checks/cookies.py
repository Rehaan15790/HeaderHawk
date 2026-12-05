from ..findings import finding

COOKIE_FIX = "Set the cookie with `Secure; HttpOnly; SameSite=Lax` (`Strict` if cross-site links don't need it)."


def check_cookies(responses):
    out, seen = [], set()
    for r in responses:
        for raw in r.raw.headers.getlist("Set-Cookie"):
            name = raw.split("=", 1)[0].strip()
            if name in seen:
                continue
            seen.add(name)
            attrs = {}
            for part in raw.split(";")[1:]:
                key, _, val = part.strip().partition("=")
                attrs[key.lower()] = val.strip().lower()
            missing = [flag for flag in ("secure", "samesite") if flag not in attrs]
            if missing:
                out.append(finding("cookies", "medium", f"Cookie '{name}' missing: {', '.join(missing)}", COOKIE_FIX))
            if attrs.get("samesite") == "none" and "secure" not in attrs:
                out.append(finding("cookies", "medium", f"Cookie '{name}' has SameSite=None without Secure (browsers reject it)",
                                   "Add `Secure`, which `SameSite=None` requires."))
            if "httponly" not in attrs:
                out.append(finding("cookies", "low", f"Cookie '{name}' missing httponly: scripts can read it (fine for e.g. CSRF tokens)",
                                   "Add `HttpOnly` unless your JavaScript needs to read this cookie."))
    return out

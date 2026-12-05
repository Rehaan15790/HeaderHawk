from dataclasses import dataclass
from typing import Optional

DOCS_URL = "https://github.com/Rehaan15790/HeaderHawk/blob/main/docs/rules.md"
AREAS = {
    "https": "HTTPS", "tls": "TLS", "hsts": "HSTS", "csp": "Content-Security-Policy", "framing": "Clickjacking",
    "headers": "Other headers", "info-leak": "Information leaks", "eol": "End-of-life software", "cors": "CORS",
    "cookies": "Cookies", "page": "Page content", "files": "Exposed files", "security-txt": "security.txt",
}
SITE_WIDE = frozenset({"https", "tls", "eol", "files", "security-txt"})

HTTPS_FIX = "Get a certificate (Let's Encrypt is free) and redirect HTTP to HTTPS, e.g. nginx: `return 301 https://$host$request_uri;`"
CERT_FIX = "Install a valid certificate for this hostname from a trusted authority, including the intermediate chain."
PROTOCOL_FIX = "Allow only TLS 1.2 and 1.3, e.g. nginx: `ssl_protocols TLSv1.2 TLSv1.3;`, Apache: `SSLProtocol -all +TLSv1.2 +TLSv1.3`."
CIPHER_FIX = "Allow only modern cipher suites, e.g. nginx: `ssl_ciphers ECDHE+AESGCM:ECDHE+CHACHA20;` (see ssl-config.mozilla.org)."
DH_FIX = ("Use Diffie-Hellman parameters of 2048 bits or more (`openssl dhparam -out dhparam.pem 2048`, "
          "nginx: `ssl_dhparam dhparam.pem;`), or drop DHE suites in favour of ECDHE.")
HSTS_FIX = "Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` on HTTPS responses."
FRAMING_FIX = "Send `X-Frame-Options: DENY` (or `SAMEORIGIN`), or add `frame-ancestors 'none'` to the CSP."
REFERRER_FIX = "Send `Referrer-Policy: strict-origin-when-cross-origin` (or `no-referrer`)."
XCTO_FIX = "Send `X-Content-Type-Options: nosniff`."
ALLOWLIST_FIX = "Compare the request's Origin against a fixed list of trusted sites, and never copy it back unchecked."
COOKIE_FIX = "Set the cookie with `Secure; HttpOnly; SameSite=Lax` (`Strict` if cross-site links don't need it)."
MIXED_FIX = "Load every resource over `https://`, or add `upgrade-insecure-requests` to the CSP."
DOTFILE_FIX = "Remove it from the web root and block hidden files, e.g. nginx: `location ~ /\\. { deny all; }`."
BACKUP_FIX = "Delete backups from the web root and store them somewhere private. Treat any passwords in them as leaked."


@dataclass(frozen=True)
class Rule:
    id: str
    check: str
    severity: str
    title: str
    fix: Optional[str] = None
    cwe: Optional[int] = None

    @property
    def docs(self):
        return f"{DOCS_URL}#{self.id.lower()}"


RULES = {rule.id: rule for rule in [
    Rule("HH-HTTPS-001", "https", "high", "Site is not served over HTTPS", HTTPS_FIX, 319),
    Rule("HH-HTTPS-002", "https", "high", "Plain HTTP version does not redirect to HTTPS", HTTPS_FIX, 319),
    Rule("HH-HTTPS-003", "https", "info", "HTTPS is used"),
    Rule("HH-HTTPS-004", "https", "info", "Plain HTTP is not reachable, so there is nothing to redirect"),
    Rule("HH-HTTPS-005", "https", "high", "Connection fails with modern TLS settings",
         "Turn on TLS 1.2 and 1.3 with modern cipher suites (see ssl-config.mozilla.org). The TLS findings show what is missing.",
         327),

    Rule("HH-TLS-001", "tls", "high", "Certificate is invalid", CERT_FIX, 295),
    Rule("HH-TLS-002", "tls", "medium", "TLS connection failed", "Make sure the server accepts TLS connections on this port."),
    Rule("HH-TLS-003", "tls", "medium", "Certificate expires within 30 days",
         "Renew the certificate and set up automatic renewal, e.g. `certbot renew` on a timer."),
    Rule("HH-TLS-004", "tls", "info", "Certificate expiry date"),
    Rule("HH-TLS-005", "tls", "medium", "Certificate key is too weak",
         "Get a new certificate with an RSA key of at least 2048 bits or an ECDSA P-256 key.", 326),
    Rule("HH-TLS-006", "tls", "info", "TLS versions accepted"),
    Rule("HH-TLS-007", "tls", "medium", "Server accepts TLS 1.0 or TLS 1.1", PROTOCOL_FIX, 327),
    Rule("HH-TLS-008", "tls", "high", "Server does not support TLS 1.2 or 1.3", PROTOCOL_FIX, 327),
    Rule("HH-TLS-009", "tls", "low", "Server does not support TLS 1.3",
         "Turn on TLS 1.3, e.g. nginx: `ssl_protocols TLSv1.2 TLSv1.3;` (needs OpenSSL 1.1.1 or newer)."),
    Rule("HH-TLS-010", "tls", "high", "Server accepts cipher suites without encryption (NULL)", CIPHER_FIX, 327),
    Rule("HH-TLS-011", "tls", "high", "Server accepts anonymous cipher suites", CIPHER_FIX, 327),
    Rule("HH-TLS-012", "tls", "medium", "Server accepts RC4 cipher suites", CIPHER_FIX, 327),
    Rule("HH-TLS-013", "tls", "low", "Server accepts 3DES cipher suites (Sweet32)", CIPHER_FIX, 326),
    Rule("HH-TLS-014", "tls", "medium", "No forward secrecy",
         "Turn on TLS 1.3 and ECDHE suites, e.g. nginx: `ssl_protocols TLSv1.2 TLSv1.3;` and "
         "`ssl_ciphers ECDHE+AESGCM:ECDHE+CHACHA20;`.", 327),
    Rule("HH-TLS-015", "tls", "high", "Diffie-Hellman key exchange below 1024 bits or invalid (Logjam)", DH_FIX, 326),
    Rule("HH-TLS-016", "tls", "medium", "Diffie-Hellman key exchange below 2048 bits", DH_FIX, 326),
    Rule("HH-TLS-017", "tls", "info", "Cipher checks this Python cannot run"),
    Rule("HH-TLS-018", "tls", "info", "HTTP/2 support"),
    Rule("HH-TLS-019", "tls", "info", "TLS checks skipped: a proxy is configured, and these checks would connect around it"),

    Rule("HH-HSTS-001", "hsts", "medium", "Missing Strict-Transport-Security", HSTS_FIX, 319),
    Rule("HH-HSTS-002", "hsts", "medium", "HSTS header has no valid max-age", HSTS_FIX, 319),
    Rule("HH-HSTS-003", "hsts", "medium", "HSTS max-age=0 turns HSTS off", HSTS_FIX, 319),
    Rule("HH-HSTS-004", "hsts", "medium", "HSTS max-age is shorter than 6 months",
         "Raise max-age to at least `15552000`. One year (`31536000`) is common.", 319),
    Rule("HH-HSTS-005", "hsts", "low", "HSTS does not cover subdomains", "Add `includeSubDomains` once every subdomain supports HTTPS."),
    Rule("HH-HSTS-006", "hsts", "low", "HSTS asks for preloading but doesn't meet the preload list's rules",
         "Send `max-age=31536000; includeSubDomains; preload`, then submit the domain at hstspreload.org."),
    Rule("HH-HSTS-007", "hsts", "info", "HSTS is ready for the preload list"),

    Rule("HH-CSP-001", "csp", "medium", "Missing Content-Security-Policy",
         "Start with `Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'self'` "
         "and allow only the extra sources your pages need.", 693),
    Rule("HH-CSP-002", "csp", "medium", "Only Content-Security-Policy-Report-Only is set, which blocks nothing",
         "Once the Report-Only policy reports no problems, send the same policy as `Content-Security-Policy`.", 693),
    Rule("HH-CSP-003", "csp", "medium", "CSP has no script-src or default-src, so scripts are not restricted",
         "Add `default-src 'self'` or a `script-src` that lists where scripts may load from.", 693),
    Rule("HH-CSP-004", "csp", "medium", "CSP allows 'unsafe-inline' scripts, which weakens XSS protection",
         "Move inline scripts into files, or allow them with nonces or hashes, then remove `'unsafe-inline'`.", 693),
    Rule("HH-CSP-005", "csp", "medium", "CSP allows 'unsafe-eval' (eval() and similar)",
         "Stop using `eval()`, `new Function()` and string arguments to `setTimeout()`, then remove `'unsafe-eval'`.", 693),
    Rule("HH-CSP-006", "csp", "medium", "CSP allows scripts from overly broad sources",
         "List the exact hosts you load scripts from, e.g. `script-src 'self' https://cdn.example.com`.", 693),

    Rule("HH-FRAME-001", "framing", "medium", "No clickjacking protection: set X-Frame-Options or CSP frame-ancestors", FRAMING_FIX, 1021),
    Rule("HH-FRAME-002", "framing", "medium", "X-Frame-Options has an invalid value", FRAMING_FIX, 1021),
    Rule("HH-FRAME-003", "framing", "medium", "CSP frame-ancestors lets any site frame this page",
         "Use `frame-ancestors 'self'`, `'none'`, or a list of the exact sites allowed to frame the page.", 1021),

    Rule("HH-HDR-001", "headers", "medium", "Missing X-Content-Type-Options: set to 'nosniff'", XCTO_FIX, 693),
    Rule("HH-HDR-002", "headers", "medium", "X-Content-Type-Options is not 'nosniff'", XCTO_FIX, 693),
    Rule("HH-HDR-003", "headers", "low", "Missing Referrer-Policy: limit what URLs leak to other sites", REFERRER_FIX, 200),
    Rule("HH-HDR-004", "headers", "low", "Referrer-Policy leaks full URLs to other sites", REFERRER_FIX, 200),
    Rule("HH-HDR-005", "headers", "low", "Missing Permissions-Policy: restrict camera, mic, location, etc.",
         "Turn off features you don't use, e.g. `Permissions-Policy: camera=(), microphone=(), geolocation=()`."),
    Rule("HH-HDR-006", "headers", "low", "Missing Cross-Origin-Opener-Policy: pages that open this one can keep a handle to its window",
         "Send `Cross-Origin-Opener-Policy: same-origin` (`same-origin-allow-popups` if you open sign-in popups)."),
    Rule("HH-HDR-007", "headers", "low", "Cross-Origin policy header has an invalid value",
         "Use a valid value: COOP `same-origin` or `same-origin-allow-popups`, COEP `require-corp` or `credentialless`, "
         "CORP `same-origin`, `same-site` or `cross-origin`."),
    Rule("HH-HDR-008", "headers", "low", "X-XSS-Protection is turned on, which can cause cross-site leaks in old browsers",
         "Remove the header or send `X-XSS-Protection: 0`, and rely on Content-Security-Policy."),
    Rule("HH-HDR-009", "headers", "low", "Public-Key-Pins (HPKP) is obsolete and can lock users out if keys change",
         "Remove the `Public-Key-Pins` header."),
    Rule("HH-HDR-010", "headers", "info", "Expect-CT is obsolete: browsers ignore it", "Remove the `Expect-CT` header."),
    Rule("HH-HDR-011", "headers", "info", "Feature-Policy was replaced by Permissions-Policy",
         "Send `Permissions-Policy` instead, e.g. `camera 'none'` becomes `camera=()`."),

    Rule("HH-LEAK-001", "info-leak", "low", "Server header reveals the software version",
         "Hide the version: nginx `server_tokens off;`, Apache `ServerTokens Prod`.", 200),
    Rule("HH-LEAK-002", "info-leak", "low", "X-Powered-By header reveals the technology",
         "Remove the header: PHP `expose_php = Off`, Express `app.disable('x-powered-by')`.", 200),
    Rule("HH-LEAK-003", "info-leak", "low", "X-AspNet-Version header reveals the .NET version",
         "Add `<httpRuntime enableVersionHeader=\"false\" />` to web.config.", 200),
    Rule("HH-LEAK-004", "info-leak", "low", "X-AspNetMvc-Version header reveals the MVC version",
         "Set `MvcHandler.DisableMvcResponseHeader = true;` in Application_Start.", 200),
    Rule("HH-LEAK-005", "info-leak", "low", "X-Generator header reveals the CMS version",
         "Hide it in the web server, e.g. nginx `fastcgi_hide_header X-Generator;` or Apache `Header unset X-Generator`.", 200),
    Rule("HH-LEAK-006", "info-leak", "low", "Generator meta tag reveals the software version",
         "Remove the `<meta name=\"generator\">` tag, e.g. WordPress: `remove_action('wp_head', 'wp_generator');`.", 200),

    Rule("HH-EOL-001", "eol", "medium", "Software is end-of-life and gets no security fixes",
         "Upgrade to a release that still gets security fixes.", 1104),
    Rule("HH-EOL-002", "eol", "low", "Software is end-of-life upstream, but a Linux distribution may still patch it",
         "Check that your distribution still supports this release, and upgrade if it doesn't.", 1104),
    Rule("HH-EOL-003", "eol", "info", "End-of-life dates could not be checked"),

    Rule("HH-CORS-001", "cors", "high", "CORS reflects any Origin with credentials: any website can read data as the logged-in user",
         ALLOWLIST_FIX, 942),
    Rule("HH-CORS-002", "cors", "medium", "CORS reflects any Origin: any website can read these responses", ALLOWLIST_FIX, 942),
    Rule("HH-CORS-003", "cors", "medium", "CORS allows the 'null' origin, which sandboxed iframes can use",
         "Never allow `null`. List the real origins that need access instead.", 942),
    Rule("HH-CORS-004", "cors", "medium", "CORS sends '*' together with credentials (misconfigured)",
         "Remove `Access-Control-Allow-Credentials`, or replace `*` with a list of trusted origins.", 942),
    Rule("HH-CORS-005", "cors", "info", "CORS allows any origin to read public responses (fine for public APIs)"),

    Rule("HH-COOKIE-001", "cookies", "medium", "Cookie is missing Secure or SameSite", COOKIE_FIX, 614),
    Rule("HH-COOKIE-002", "cookies", "medium", "Cookie has SameSite=None without Secure (browsers reject it)",
         "Add `Secure`, which `SameSite=None` requires.", 614),
    Rule("HH-COOKIE-003", "cookies", "low", "Cookie is missing HttpOnly: scripts can read it",
         "Add `HttpOnly` unless your JavaScript needs to read this cookie.", 1004),
    Rule("HH-COOKIE-004", "cookies", "medium", "Cookie breaks the rules of its name prefix, so browsers reject it",
         "A `__Host-` cookie needs `Secure; Path=/` and no `Domain`; a `__Secure-` cookie needs `Secure`."),
    Rule("HH-COOKIE-005", "cookies", "info", "Session cookie could use the __Host- prefix",
         "Rename it to start with `__Host-`, which stops subdomains from setting or overwriting it."),

    Rule("HH-PAGE-001", "page", "medium", "Scripts, styles or frames load over plain HTTP (mixed content)", MIXED_FIX, 319),
    Rule("HH-PAGE-002", "page", "low", "Images or media load over plain HTTP (mixed content)", MIXED_FIX, 319),
    Rule("HH-PAGE-003", "page", "low", "Scripts from other hosts load without Subresource Integrity",
         "Add an `integrity` hash and `crossorigin=\"anonymous\"` to each `<script>` from another host.", 345),
    Rule("HH-PAGE-004", "page", "high", "Password sent or typed over plain HTTP",
         "Serve the page over HTTPS and make the form's `action` an `https://` URL.", 523),
    Rule("HH-PAGE-005", "page", "medium", "Form submits over plain HTTP", "Change the form's `action` to an `https://` URL.", 319),

    Rule("HH-FILE-001", "files", "high", "Git repository exposed: the source code and its history can be downloaded", DOTFILE_FIX, 527),
    Rule("HH-FILE-002", "files", "high", "Subversion repository exposed: the source code can be downloaded", DOTFILE_FIX, 527),
    Rule("HH-FILE-003", "files", "high", "Environment file exposed: it usually holds passwords and API keys",
         DOTFILE_FIX + " Then change every secret it contained.", 538),
    Rule("HH-FILE-004", "files", "high", "Password file exposed: its password hashes can be cracked offline",
         DOTFILE_FIX + " Then change the passwords.", 538),
    Rule("HH-FILE-005", "files", "low", "macOS .DS_Store file exposed: it lists the names of files in the folder", DOTFILE_FIX, 538),
    Rule("HH-FILE-006", "files", "high", "Backup archive exposed", BACKUP_FIX, 530),
    Rule("HH-FILE-007", "files", "high", "Database dump exposed", BACKUP_FIX, 530),
    Rule("HH-FILE-008", "files", "medium", "phpinfo() page exposed: it shows server paths, versions and settings",
         "Delete `phpinfo.php` from the server.", 200),
    Rule("HH-FILE-009", "files", "medium", "Apache server-status page exposed: it shows visitors' IP addresses and URLs",
         "Allow it only from the server itself: `<Location /server-status> Require local </Location>`", 200),

    Rule("HH-TXT-001", "security-txt", "info", "No security.txt: researchers have no official way to report problems",
         "Publish `/.well-known/security.txt` with `Contact:` and `Expires:` lines (see securitytxt.org)."),
    Rule("HH-TXT-002", "security-txt", "low", "security.txt has expired", "Update the `Expires:` date, at most a year ahead."),
    Rule("HH-TXT-003", "security-txt", "low", "security.txt has no valid Expires field",
         "Add an `Expires:` line such as `Expires: 2027-12-31T23:00:00Z`, which RFC 9116 requires."),
    Rule("HH-TXT-004", "security-txt", "info", "security.txt found"),
]}


def rules_markdown():
    lines = ["# Rules", "",
             "Every finding HeaderHawk reports has one of these IDs. Use them in `.headerhawk.toml` to ignore a finding "
             "or change its severity. This file is generated by `python -m headerhawk.rules`.", ""]
    for check, area in AREAS.items():
        lines += [f"## {area}", ""]
        for rule in (r for r in RULES.values() if r.check == check):
            cwe = f" · [CWE-{rule.cwe}](https://cwe.mitre.org/data/definitions/{rule.cwe}.html)" if rule.cwe else ""
            lines += [f"### {rule.id}", "", f"**{rule.title}**", "", f"Severity: {rule.severity.title()}{cwe}", ""]
            if rule.fix:
                lines += [f"Fix: {rule.fix}", ""]
    return "\n".join(lines)


if __name__ == "__main__":
    print(rules_markdown(), end="")

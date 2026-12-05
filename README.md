# HeaderHawk

HeaderHawk is a passive web security scanner: a Python command-line tool that checks a website's security settings, reports misconfigurations, explains how to fix each one and gives the site a grade from A to F. Output goes to the terminal, JSON or an HTML report.

Each scan makes ordinary GET requests (the page, its plain-HTTP version and about a dozen well-known file paths) and one TLS connection. It does not send attack payloads, guess passwords or try to exploit anything.

> **Authorized use only.** Scan only websites you own or have written permission to test. Scanning other people's systems without permission may be illegal (for example under India's IT Act 2000 or the US Computer Fraud and Abuse Act). The tool refuses to run unless you pass `--authorized`.

![HTML report](docs/report.png)

## What it checks

| Area | Checks | Example finding |
|------|--------|-----------------|
| HTTPS | Site is served over HTTPS, the plain HTTP version redirects to HTTPS | `Plain HTTP version does not redirect to HTTPS` |
| TLS | Certificate is valid, not expired or self-signed, expiry date, protocol version | `Certificate invalid: certificate has expired` |
| HSTS | Header present, `max-age` set and at least 6 months, `includeSubDomains` | `HSTS max-age is 3600s, should be at least 15552000s` |
| Content-Security-Policy | Header present, `'unsafe-inline'`, `'unsafe-eval'`, wildcard sources, Report-Only only, several policies at once | `CSP allows 'unsafe-inline' scripts` |
| Clickjacking | `X-Frame-Options` or CSP `frame-ancestors`, invalid or permissive values | `CSP frame-ancestors lets any site frame this page` |
| Other headers | `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy` | `Referrer-Policy 'unsafe-url' leaks full URLs` |
| Information leaks | `Server` with a version number, `X-Powered-By` and similar headers | `X-Powered-By header reveals: PHP/5.6.40` |
| CORS | Reflected `Origin`, credentials allowed, `null` origin, `*` | `CORS reflects any Origin with credentials` |
| Cookies | `Secure`, `HttpOnly`, `SameSite` flags, including cookies set during redirects | `Cookie 'session' missing: secure, samesite` |
| Exposed files | `/.git/HEAD`, `/.svn/wc.db`, `/.env`, `/.htpasswd`, `/.DS_Store`, backups and SQL dumps, `/phpinfo.php`, `/server-status` | `Environment file exposed: it usually holds passwords and API keys (/.env)` |

A file counts as exposed only if the server returns it with status 200 **and** its content looks like the real thing: a `.git/HEAD` must start with `ref: refs/`, a `.env` must contain only `NAME=value` lines, a zip must start with the zip file signature, and so on. Many sites answer every unknown URL with a normal "page not found" page and status 200, and this content check stops those pages from being reported.

Each finding has a severity:

- **High:** fix this first. It directly weakens security, for example no HTTPS, an invalid certificate or CORS that leaks user data.
- **Medium:** a missing or weak protection against common attacks, such as CSP, HSTS, clickjacking protection or cookie flags.
- **Low:** hardening and information leaks.
- **Info:** context only, not a problem.

Every finding except Info comes with a **fix**: a short instruction, usually with a config example for nginx, Apache or the framework involved. It's printed under the finding, shown under "How to fix" in the HTML report and saved in the JSON.

### Grade

The site starts with 100 points. Each finding subtracts points: 25 for High, 10 for Medium, 3 for Low, 0 for Info. One area (such as `cookies` or `csp`) can subtract at most 30 points, so a site with many cookies isn't graded on the number of cookies alone.

| Grade | Score |
|-------|-------|
| A | 90–100 |
| B | 80–89 |
| C | 70–79 |
| D | 60–69 |
| F | below 60 |

A single High finding takes a site down to C at best. The grade is a quick summary for comparing scans, not a certificate of safety.

## Installation

Requires Python 3.9 or newer.

```bash
git clone https://github.com/Rehaan15790/HeaderHawk.git
cd HeaderHawk
pip install -r requirements.txt
```

## Usage

```bash
python scanner.py https://example.com --authorized
python scanner.py https://example.com --authorized --html report.html
python scanner.py https://example.com --authorized -o report.json
python scanner.py https://example.com --authorized --fail-on high
```

| Option | Description |
|--------|-------------|
| `url` | Target URL. `https://` is added if no scheme is given. |
| `--authorized` | Required. Confirms you have permission to scan the target. |
| `--html FILE` | Save an HTML report with severity filters. |
| `-o`, `--output FILE` | Save the report as JSON. |
| `--brief` | Hide the fix advice in the terminal output. |
| `--skip-files` | Don't check for exposed files. Use this to send only the page and HTTPS requests. |
| `--fail-on LEVEL` | Exit with code 1 if there is a finding at `high`, `medium` or `low` severity or worse. Useful in CI. |

Exit codes: `0` scan finished, `1` a finding reached the `--fail-on` level, `2` the scan could not run (bad arguments, connection failed, report not saved).

Colors are used only when the output is a terminal. Set `NO_COLOR=1` to turn them off.

## Try it safely

`demo_server.py` runs a deliberately insecure website on your own computer, including a leaked `.git` folder and `.env` file, so you can see every kind of finding without scanning anyone else's site:

```bash
python demo_server.py
python scanner.py http://127.0.0.1:8765/ --authorized --html report.html
```

Output:

```
Target: http://127.0.0.1:8765/ -> http://127.0.0.1:8765/home [200]

[HIGH  ] https      Site does not redirect to HTTPS (final URL: http://127.0.0.1:8765/home)
                    Fix: Get a certificate (Let's Encrypt is free) and redirect HTTP to HTTPS, e.g. nginx: `return 301 https://$host$request_uri;`
[HIGH  ] cors       CORS reflects any Origin with credentials: any website can read data as the logged-in user
                    Fix: Compare the request's Origin against a fixed list of trusted sites, and never copy it back unchecked.
[HIGH  ] files      Git repository exposed: the source code and its history can be downloaded (/.git/HEAD)
                    Fix: Remove it from the web root and block hidden files, e.g. nginx: `location ~ /\. { deny all; }`.
[HIGH  ] files      Environment file exposed: it usually holds passwords and API keys (/.env)
                    Fix: Remove it from the web root and block hidden files, e.g. nginx: `location ~ /\. { deny all; }`. Then change every secret it contained.
[MEDIUM] csp        CSP allows 'unsafe-inline' scripts, which weakens XSS protection
                    Fix: Move inline scripts into files, or allow them with nonces or hashes, then remove `'unsafe-inline'`.
[MEDIUM] csp        CSP allows 'unsafe-eval' (eval() and similar)
                    Fix: Stop using `eval()`, `new Function()` and string arguments to `setTimeout()`, then remove `'unsafe-eval'`.
[MEDIUM] csp        CSP allows scripts from overly broad sources: *
                    Fix: List the exact hosts you load scripts from, e.g. `script-src 'self' https://cdn.example.com`.
[MEDIUM] framing    CSP frame-ancestors lets any site frame this page
                    Fix: Use `frame-ancestors 'self'`, `'none'`, or a list of the exact sites allowed to frame the page.
[MEDIUM] headers    X-Content-Type-Options is 'yes', must be 'nosniff'
                    Fix: Send `X-Content-Type-Options: nosniff`.
[MEDIUM] cookies    Cookie 'session' missing: secure, samesite
                    Fix: Set the cookie with `Secure; HttpOnly; SameSite=Lax` (`Strict` if cross-site links don't need it).
[MEDIUM] cookies    Cookie 'pref' missing: secure
                    Fix: Set the cookie with `Secure; HttpOnly; SameSite=Lax` (`Strict` if cross-site links don't need it).
[MEDIUM] cookies    Cookie 'pref' has SameSite=None without Secure (browsers reject it)
                    Fix: Add `Secure`, which `SameSite=None` requires.
[LOW   ] headers    Referrer-Policy 'unsafe-url' leaks full URLs to other sites
                    Fix: Send `Referrer-Policy: strict-origin-when-cross-origin` (or `no-referrer`).
[LOW   ] headers    Missing Permissions-Policy: restrict camera, mic, location, etc.
                    Fix: Turn off features you don't use, e.g. `Permissions-Policy: camera=(), microphone=(), geolocation=()`.
[LOW   ] info-leak  Server header reveals: BaseHTTP/0.6 Python/3.13.18
                    Fix: Hide the version: nginx `server_tokens off;`, Apache `ServerTokens Prod`.
[LOW   ] info-leak  X-Powered-By header reveals: PHP/5.6.40
                    Fix: Remove the header: PHP `expose_php = Off`, Express `app.disable('x-powered-by')`.
[LOW   ] cookies    Cookie 'session' missing httponly: scripts can read it (fine for e.g. CSRF tokens)
                    Fix: Add `HttpOnly` unless your JavaScript needs to read this cookie.

Summary: 4 high, 8 medium, 5 low
Grade: F (0/100)
```

Public sites made for testing scanners:

- [badssl.com](https://badssl.com): for example `https://expired.badssl.com` and `https://self-signed.badssl.com` show certificate problems.
- [testphp.vulnweb.com](http://testphp.vulnweb.com): a deliberately vulnerable site run by Acunetix.
- [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) and [DVWA](https://github.com/digininja/DVWA): run these on your own machine.

## How it works

1. `fetch` sends a GET request with a test `Origin` header and follows redirects. It reads only the headers, not the page body. If the certificate fails to verify, it records a HIGH finding and fetches the page again without verification, so the other checks can still run. Other TLS errors stop the scan.
2. Each `check_*` function reads the response and returns a list of findings. Each finding is a dictionary with `check`, `severity`, `message` and `fix`.
3. If you gave an `https://` URL, `check_http_redirect` also requests the plain `http://` version to see whether it redirects to HTTPS.
4. `check_tls` opens its own TLS connection to read the certificate's expiry date and the protocol version.
5. `check_exposed_files` requests each path in `EXPOSED_FILES` without following redirects, reads at most 64 KB, and checks the content with that path's test function.
6. `grade` turns the findings into a score and a letter.
7. The findings are sorted by severity and printed, then saved as JSON or HTML if you asked for it. Text that came from the website is cleaned before printing, so a malicious server cannot send terminal control codes.

## Limitations

- It only looks at the first page you give it. It does not crawl the site.
- The exposed-files check only tries a fixed list of common paths at the site root. A file with another name, or in a subfolder, won't be found.
- The TLS check reports the protocol the server agrees to use. It does not test whether the server would also accept old protocols like TLS 1.0.
- A missing header is not always a vulnerability. For example, an API that only returns JSON needs a different CSP than a website. Use the results as a starting point for review, not as a final verdict.
- If `HTTPS_PROXY` is set, the TLS check is skipped, because it would connect directly instead of through the proxy.
- Behind antivirus or a network device that inspects HTTPS traffic, the TLS check sees that device's certificate instead of the website's.

## Roadmap

- [x] Check for exposed files (`/.git/HEAD`, `/.env`, backups), using the response content to avoid false positives
- [x] Fix advice for every finding and an A–F grade
- [ ] Match `Server` and `X-Powered-By` versions to known CVEs using the NVD API
- [ ] Scan several targets from a file
- [x] Exit with a non-zero code when findings reach a chosen severity (`--fail-on`)
- [ ] Split the checks into separate modules
- [x] Add `pytest` tests

## Development

```bash
pip install -r requirements-dev.txt
pytest
```

The tests start small local web servers, so they need no internet access. GitHub Actions runs them on Python 3.9 and 3.13 for every push.

## License

[MIT](LICENSE)

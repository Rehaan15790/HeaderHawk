# HeaderHawk

HeaderHawk is a passive web security scanner: a Python command-line tool that checks a website's security settings and reports misconfigurations, with terminal, JSON and HTML output.

It makes a few normal HTTP requests and one TLS connection per scan. It does not send attack payloads, guess passwords or try to exploit anything.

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

Each finding has a severity:

- **High:** fix this first. It directly weakens security, for example no HTTPS, an invalid certificate or CORS that leaks user data.
- **Medium:** a missing or weak protection against common attacks, such as CSP, HSTS, clickjacking protection or cookie flags.
- **Low:** hardening and information leaks.
- **Info:** context only, not a problem.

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
| `--fail-on LEVEL` | Exit with code 1 if there is a finding at `high`, `medium` or `low` severity or worse. Useful in CI. |

Exit codes: `0` scan finished, `1` a finding reached the `--fail-on` level, `2` the scan could not run (bad arguments, connection failed, report not saved).

Colors are used only when the output is a terminal. Set `NO_COLOR=1` to turn them off.

## Try it safely

`demo_server.py` runs a deliberately insecure website on your own computer, so you can see every kind of finding without scanning anyone else's site:

```bash
python demo_server.py
python scanner.py http://127.0.0.1:8765/ --authorized --html report.html
```

Output:

```
Target: http://127.0.0.1:8765/ -> http://127.0.0.1:8765/home [200]

[HIGH  ] https      Site does not redirect to HTTPS (final URL: http://127.0.0.1:8765/home)
[HIGH  ] cors       CORS reflects any Origin with credentials: any website can read data as the logged-in user
[MEDIUM] csp        CSP allows 'unsafe-inline' scripts, which weakens XSS protection
[MEDIUM] csp        CSP allows 'unsafe-eval' (eval() and similar)
[MEDIUM] csp        CSP allows scripts from overly broad sources: *
[MEDIUM] framing    CSP frame-ancestors lets any site frame this page
[MEDIUM] headers    X-Content-Type-Options is 'yes', must be 'nosniff'
[MEDIUM] cookies    Cookie 'session' missing: secure, samesite
[MEDIUM] cookies    Cookie 'pref' missing: secure
[MEDIUM] cookies    Cookie 'pref' has SameSite=None without Secure (browsers reject it)
[LOW   ] headers    Referrer-Policy 'unsafe-url' leaks full URLs to other sites
[LOW   ] headers    Missing Permissions-Policy: restrict camera, mic, location, etc.
[LOW   ] info-leak  Server header reveals: BaseHTTP/0.6 Python/3.13.18
[LOW   ] info-leak  X-Powered-By header reveals: PHP/5.6.40
[LOW   ] cookies    Cookie 'session' missing httponly: scripts can read it (fine for e.g. CSRF tokens)

Summary: 2 high, 8 medium, 5 low
```

Public sites made for testing scanners:

- [badssl.com](https://badssl.com): for example `https://expired.badssl.com` and `https://self-signed.badssl.com` show certificate problems.
- [testphp.vulnweb.com](http://testphp.vulnweb.com): a deliberately vulnerable site run by Acunetix.
- [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) and [DVWA](https://github.com/digininja/DVWA): run these on your own machine.

## How it works

1. `fetch` sends a GET request with a test `Origin` header and follows redirects. It reads only the headers, not the page body. If the certificate fails to verify, it records a HIGH finding and fetches the page again without verification, so the other checks can still run. Other TLS errors stop the scan.
2. Each `check_*` function reads the response and returns a list of findings. Each finding is a dictionary with `check`, `severity` and `message`.
3. If you gave an `https://` URL, `check_http_redirect` also requests the plain `http://` version to see whether it redirects to HTTPS.
4. `check_tls` opens its own TLS connection to read the certificate's expiry date and the protocol version.
5. The findings are sorted by severity and printed, then saved as JSON or HTML if you asked for it. Text that came from the website is cleaned before printing, so a malicious server cannot send terminal control codes.

## Limitations

- It only looks at the first page you give it. It does not crawl the site.
- The TLS check reports the protocol the server agrees to use. It does not test whether the server would also accept old protocols like TLS 1.0.
- A missing header is not always a vulnerability. For example, an API that only returns JSON needs a different CSP than a website. Use the results as a starting point for review, not as a final verdict.
- If `HTTPS_PROXY` is set, the TLS check is skipped, because it would connect directly instead of through the proxy.
- Behind antivirus or a network device that inspects HTTPS traffic, the TLS check sees that device's certificate instead of the website's.

## Roadmap

- [ ] Check for exposed files (`/.git/HEAD`, `/.env`, backups), using the response content to avoid false positives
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

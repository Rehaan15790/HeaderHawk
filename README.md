<p align="center">
  <img src="docs/banner.svg" alt="HeaderHawk: passive web security scanner. Finds misconfigurations, explains each fix and grades the site from A to F." width="100%">
</p>

<p align="center">
  A passive web security scanner for the command line.<br>
  It checks a website's TLS, headers, page content, cookies, software versions and exposed files,<br>
  explains how to fix each problem, and grades the site from A to F, without sending a single attack payload.
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#usage">Usage</a> ·
  <a href="#use-it-in-ci">CI</a> ·
  <a href="#what-it-checks">What it checks</a> ·
  <a href="#accuracy">Accuracy</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#engineering-decisions">Engineering decisions</a> ·
  <a href="#security">Security</a> ·
  <a href="#tests">Tests</a>
</p>

<p align="center">
  <a href="https://github.com/Rehaan15790/HeaderHawk/actions/workflows/tests.yml"><img alt="tests" src="https://github.com/Rehaan15790/HeaderHawk/actions/workflows/tests.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="license: MIT" src="https://img.shields.io/badge/license-MIT-ffb224?style=flat-square&labelColor=100f0c"></a>
  <img alt="Python 3.9+" src="https://img.shields.io/badge/python-3.9+-ffb224?style=flat-square&logo=python&logoColor=white&labelColor=100f0c">
  <img alt="version 0.6.0" src="https://img.shields.io/badge/version-0.6.0-ffb224?style=flat-square&labelColor=100f0c">
  <img alt="scans: passive only" src="https://img.shields.io/badge/scans-passive_only-ffb224?style=flat-square&labelColor=100f0c">
</p>

![The HTML report for the demo server: grade F, 5 high, 9 medium, 9 low and 1 info finding, each with its rule ID and CWE, and two fixes expanded](docs/report.png)

> [!NOTE]
> **Passive by design.** A scan is a handful of ordinary GET requests and TLS handshakes, the same traffic a browser makes. HeaderHawk never sends attack payloads, guesses passwords or tries to exploit anything.

> [!IMPORTANT]
> **Scan only websites you own or have written permission to test.** Scanning other people's systems without permission may be illegal, for example under India's IT Act 2000 or the US Computer Fraud and Abuse Act. HeaderHawk refuses to run unless you pass `--authorized`.

## What it does

- **Finds misconfigurations** in 13 areas, from weak TLS cipher suites to a leaked `.env` file. Each of its [88 rules](docs/rules.md) has a stable ID such as `HH-CSP-004`, a severity and a CWE number.
- **Explains the fix.** Every problem comes with a short instruction, usually a config line for nginx, Apache, PHP or Express.
- **Grades the site.** A score out of 100 and a letter from A to F, so you can compare scans before and after a fix.
- **Flags end-of-life software.** A version such as `X-Powered-By: PHP/5.6.40` is checked against [endoflife.date](https://endoflife.date).
- **Scans many sites and pages.** `-f sites.txt` scans a list of sites in parallel, `--crawl 20` follows links on each one, and `--rate` keeps the traffic polite.
- **Is measured, not just claimed.** The [accuracy table](#accuracy) shows what it catches and misses on badssl.com's deliberately broken sites.
- **Fits into CI.** `--fail-on high` exits with code 1, `--baseline` fails only on new findings, and `.headerhawk.toml` records accepted risks with a reason and an expiry date.

## Install

### `pip install git+https://github.com/Rehaan15790/HeaderHawk`

```bash
pip install git+https://github.com/Rehaan15790/HeaderHawk
headerhawk --version
```

Needs Python 3.9 or newer. This installs the `headerhawk` command and its dependencies: `requests` and `urllib3` for HTTP, `cryptography` to read certificate keys, and on Python 3.9 and 3.10, `tomli` to read the config file.

### `pip install -e ".[dev]"`

To work on the code, install a clone in editable mode with the test tools:

```bash
git clone https://github.com/Rehaan15790/HeaderHawk.git
cd HeaderHawk
python -m venv .venv
.venv\Scripts\activate
pip install -e ".[dev]"
```

On macOS or Linux, activate with `source .venv/bin/activate`.

## Usage

```bash
headerhawk example.com --authorized
headerhawk https://example.com --authorized --crawl 20 --html report.html
headerhawk -f sites.txt --authorized -o report.json --fail-on high
```

| Option | Description |
| --- | --- |
| `url` | Target URL. `https://` is added if no scheme is given. |
| `-f`, `--targets FILE` | Scan every URL in a file, one per line. Lines starting with `#` are comments. |
| `--authorized` | Required. Confirms you have permission to scan the targets. |
| `--crawl N` | Follow links and scan up to N pages per site. Default 1, only the page you give. |
| `--workers N` | Scan up to N sites at the same time. Default 4. |
| `--rate N` | Send at most N requests or TLS handshakes per second, across all sites. Default 10. |
| `--html FILE` | Save an HTML report with severity filters and a "How to fix" section under each finding. |
| `-o`, `--output FILE` | Save the report as JSON. |
| `--fail-on LEVEL` | Exit with code 1 if there is a finding at `high`, `medium` or `low` severity or worse. |
| `--baseline FILE` | Compare with an earlier JSON report. Only new findings are shown and count for `--fail-on`. |
| `--config FILE` | Read ignore rules and severity changes. Default: `.headerhawk.toml` in the current folder, if there is one. |
| `--brief` | Hide the fix advice in the terminal. |
| `--skip-files` | Don't request extra paths such as `/.env` and `/.well-known/security.txt`. |
| `--no-eol` | Don't look up end-of-life dates on endoflife.date. |
| `--version` | Print the version. |

`python -m headerhawk` works the same as the `headerhawk` command.

Exit codes: `0` the scan finished, `1` a finding reached the `--fail-on` level, `2` a scan could not run (bad arguments or config, connection failed, report not saved), `130` cancelled with Ctrl+C.

Colours are used only when the output is a terminal. Set `NO_COLOR=1` to turn them off.

### Try it safely

`headerhawk.demo` is a deliberately insecure website that runs on your own computer, complete with a leaked `.git` folder, a `.env` file and a login form on plain HTTP, so you can see every kind of finding without scanning anyone else's site:

```bash
python -m headerhawk.demo
headerhawk http://127.0.0.1:8765/ --authorized --brief
```

![Terminal output of a brief scan of the demo server: 5 high, 9 medium and 9 low findings, grade F](docs/terminal.png)

Without `--brief`, each finding is followed by its fix:

```
[HIGH  ] HH-FILE-003   Environment file exposed: it usually holds passwords and API keys (/.env)
                       Fix: Remove it from the web root and block hidden files, e.g. nginx: `location ~ /\. { deny all; }`. Then change every secret it contained.
```

Public sites made for testing scanners:

- [badssl.com](https://badssl.com): for example `https://expired.badssl.com`, `https://dh1024.badssl.com` and `https://mixed-script.badssl.com`.
- [testphp.vulnweb.com](http://testphp.vulnweb.com): a deliberately vulnerable site run by Acunetix.
- [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) and [DVWA](https://github.com/digininja/DVWA): run these on your own machine.

### Many sites and pages

`-f sites.txt` scans up to `--workers` sites at the same time. Each site gets its own report, followed by an overview:

```
Overview
  F    0/100  http://127.0.0.1:8765/
  -  failed   http://127.0.0.1:9/
```

A site that can't be reached doesn't stop the others; the exit code is 2 at the end. With `-o`, the JSON file holds one report per site.

`--crawl N` follows links from the first page, staying on the same scheme, host and port, and skips error pages and files that aren't HTML. A problem found on several pages is reported once. If it is on some pages but not all, the report lists them:

```
[MEDIUM] HH-COOKIE-001 Cookie 'session' missing: secure, samesite
                       Only on: /home
```

`--rate` caps requests and TLS handshakes per second for the whole run, so `--workers` and `--crawl` can't flood a server.

## Use it in CI

```bash
headerhawk https://staging.example.com --authorized -o baseline.json
headerhawk https://staging.example.com --authorized --baseline baseline.json --fail-on medium
```

The first command saves today's findings. The second fails the build only for findings that are **not** in the baseline, and lists the ones that have gone away as fixed. This lets a team add HeaderHawk to a site that already has problems, block anything new, and fix the old ones at their own pace. Findings are matched by rule ID and subject (such as the cookie name or file path), not by message text, so a version number changing in a message doesn't make an old finding look new.

### Config file

A `.headerhawk.toml` in the folder you run HeaderHawk from records decisions about findings. Use `--config FILE` to read one from somewhere else.

```toml
[[ignore]]
id = "HH-HDR-005"
reason = "The site uses no camera, microphone or location features"

[[ignore]]
id = "HH-TLS-007"
reason = "Old card terminals still need TLS 1.0 and are being replaced"
until = 2027-03-31
site = "pay.example.com"

[severity]
HH-LEAK-001 = "info"
```

- Every ignore needs a `reason`, which the reports show next to the ignored finding.
- After the `until` date, the finding comes back and HeaderHawk prints a warning.
- `site` limits an ignore to one host name.
- `[severity]` changes a rule's severity, including for `--fail-on`.
- An unknown rule ID or setting is an error, so a typo can't silently ignore nothing.
- The grade is always calculated from the full scan, before the config is applied.

Rule IDs, with what each one means and how to fix it, are in [docs/rules.md](docs/rules.md).

## What it checks

| Area | Checks | Example finding |
| --- | --- | --- |
| HTTPS | Site is served over HTTPS and connects with modern TLS settings, the plain HTTP version redirects to HTTPS | `Plain HTTP version does not redirect to HTTPS` |
| TLS | Certificate trusted, right host, not about to expire, strong key; one handshake per version, TLS 1.0 to 1.3; NULL, anonymous, RC4 and 3DES cipher suites; forward secrecy; Diffie-Hellman size; HTTP/2 | `Server accepts RC4 cipher suites, which are broken (RFC 7465)` |
| HSTS | Header present, `max-age` at least 6 months, `includeSubDomains`, ready for the browser preload list | `HSTS max-age is 3600s, should be at least 15552000s (6 months)` |
| Content-Security-Policy | Header or `<meta>` tag present, `'unsafe-inline'`, `'unsafe-eval'`, broad sources, Report-Only only, several policies at once | `CSP allows 'unsafe-inline' scripts, which weakens XSS protection` |
| Clickjacking | `X-Frame-Options` or CSP `frame-ancestors`, invalid or permissive values | `CSP frame-ancestors lets any site frame this page` |
| Other headers | `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy` and the other `Cross-Origin-*` headers; obsolete headers such as `X-XSS-Protection`, `Public-Key-Pins` and `Expect-CT` | `X-XSS-Protection '1; mode=block' is turned on, which can cause cross-site leaks in old browsers` |
| Information leaks | Version numbers in `Server`, `X-Powered-By` and similar headers, and in the generator `<meta>` tag | `X-Powered-By header reveals: PHP/5.6.40` |
| End-of-life software | Versions of nginx, Apache, PHP, OpenSSL, Python, Ruby, Jetty, Squid, Varnish, WordPress and Drupal, looked up on endoflife.date; IIS by its Windows version | `PHP 5.6.40 is end-of-life: no security fixes since 2018-12-31` |
| CORS | Reflected `Origin`, credentials allowed, `null` origin, `*` | `CORS reflects any Origin with credentials` |
| Cookies | `Secure`, `HttpOnly`, `SameSite`, the `__Host-` and `__Secure-` prefixes, including cookies set during redirects | `Cookie 'session' missing: secure, samesite` |
| Page content | Mixed content, scripts from other hosts without Subresource Integrity, password fields and forms on plain HTTP | `Password field on a page served over plain HTTP: anyone on the network can read it` |
| Exposed files | `/.git/HEAD`, `/.svn/wc.db`, `/.env`, `/.htpasswd`, `/.DS_Store`, backups and SQL dumps, `/phpinfo.php`, `/server-status` | `Environment file exposed: it usually holds passwords and API keys (/.env)` |
| security.txt | Published at `/.well-known/security.txt` with a `Contact:` line, `Expires:` not passed ([RFC 9116](https://www.rfc-editor.org/rfc/rfc9116)) | `security.txt expired on 2025-01-01` |

A file counts as exposed only if the server returns it with status 200 **and** its content looks like the real thing. See [Engineering decisions](#engineering-decisions) for why.

### Severity

- **High:** fix this first. It directly weakens security, for example no HTTPS, an invalid certificate, an exposed `.env` file, a password form on plain HTTP or CORS that leaks user data.
- **Medium:** a missing or weak protection against common attacks, such as CSP, HSTS, clickjacking protection, cookie flags, old TLS versions or end-of-life software.
- **Low:** hardening, information leaks and obsolete headers.
- **Info:** context only, not a problem.

### Grade

The site starts with 100 points. Each finding subtracts 25 for High, 10 for Medium, 3 for Low and 0 for Info, and one area (such as `cookies` or `csp`) can lose at most 30 points.

| Grade | Score |
| --- | --- |
| A | 90–100 |
| B | 80–89 |
| C | 70–79 |
| D | 60–69 |
| F | below 60 |

A single High finding takes a site down to C at best. The grade is a quick summary for comparing scans, not a certificate of safety.

## Accuracy

[badssl.com](https://badssl.com) is a set of deliberately broken websites, run by the [Chromium project](https://github.com/chromium/badssl.com) for testing TLS clients. [`scripts/accuracy.py`](scripts/accuracy.py) scans 27 of them and checks two things: that the expected rule fires on each broken site, and that nothing fires on the sites that are set up correctly. The [accuracy workflow](.github/workflows/accuracy.yml) runs it on GitHub's servers, because the TLS checks need a direct internet connection.

**Every problem that HeaderHawk checks for and can test was detected (19 of 19), with no false alarms on the 3 correctly configured sites.** Of the other 5 sites, 3 need cipher suites this OpenSSL can't offer, and 2 test checks HeaderHawk doesn't have. Run on 5 December 2026 with HeaderHawk 0.6.0, Python 3.13.18 and OpenSSL 3.0.13.

| Test site | Problem | Expected | Result |
| --- | --- | --- | --- |
| `expired.badssl.com` | Expired certificate | HH-TLS-001 | Detected |
| `wrong.host.badssl.com` | Certificate for another host | HH-TLS-001 | Detected |
| `self-signed.badssl.com` | Self-signed certificate | HH-TLS-001 | Detected |
| `untrusted-root.badssl.com` | Untrusted root certificate | HH-TLS-001 | Detected |
| `incomplete-chain.badssl.com` | Missing intermediate certificate | HH-TLS-001 | Detected |
| `revoked.badssl.com` | Revoked certificate | HH-TLS-001 | Not checked: revocation (OCSP and CRLs) |
| `no-sct.badssl.com` | No Certificate Transparency proof | - | Not checked: Certificate Transparency |
| `sha256.badssl.com` | Nothing wrong (control) | not HH-TLS-001 | Correct: no false alarm |
| `tls-v1-0.badssl.com:1010` | TLS 1.0 | HH-TLS-007 | Detected |
| `tls-v1-1.badssl.com:1011` | TLS 1.1 | HH-TLS-007 | Detected |
| `tls-v1-2.badssl.com:1012` | TLS 1.2 without TLS 1.3 | HH-TLS-009 | Detected |
| `rc4.badssl.com` | RC4 cipher suites | HH-TLS-012 | Can't test: this OpenSSL can't make that handshake |
| `rc4-md5.badssl.com` | RC4 with MD5 | HH-TLS-012 | Can't test: this OpenSSL can't make that handshake |
| `3des.badssl.com` | 3DES cipher suites | HH-TLS-013 | Can't test: this OpenSSL can't make that handshake |
| `null.badssl.com` | No encryption (NULL) | HH-TLS-010 | Detected |
| `dh480.badssl.com` | 480-bit Diffie-Hellman | HH-TLS-015 | Detected |
| `dh512.badssl.com` | 512-bit Diffie-Hellman | HH-TLS-015 | Detected |
| `dh1024.badssl.com` | 1024-bit Diffie-Hellman | HH-TLS-016 | Detected |
| `dh2048.badssl.com` | 2048-bit Diffie-Hellman (control) | not HH-TLS-015, not HH-TLS-016 | Correct: no false alarm |
| `static-rsa.badssl.com` | No forward secrecy | HH-TLS-014 | Detected |
| `mixed-script.badssl.com` | Script over HTTP on an HTTPS page | HH-PAGE-001 | Detected |
| `mixed.badssl.com` | Image over HTTP on an HTTPS page | HH-PAGE-002 | Detected |
| `mixed-form.badssl.com` | Form that submits over HTTP | HH-PAGE-005 | Detected |
| `http-password.badssl.com` | Password field on an HTTP page | HH-PAGE-004 | Detected |
| `http-login.badssl.com` | Login form on an HTTP page | HH-PAGE-004 | Detected |
| `http.badssl.com` | Plain HTTP site | HH-HTTPS-001 | Detected |
| `hsts.badssl.com` | HSTS turned on (control) | not HH-HSTS-001 | Correct: no false alarm |

- **Can't test:** the OpenSSL that Python uses on GitHub's servers no longer includes RC4 or 3DES at all, so HeaderHawk can't offer those suites in a handshake. The report says the server refused every suite HeaderHawk could offer and names the ones it couldn't test, instead of calling the server safe.
- **Not checked:** certificate revocation and Certificate Transparency aren't checked yet. See [Not built](#not-built).

To run it yourself: `python scripts/accuracy.py`. It needs a direct internet connection, without a proxy.

## Architecture

```mermaid
flowchart TD
    IN["URL or -f sites.txt<br/>+ --authorized"] --> POOL["<b>--workers</b> sites at a time<br/>one <b>--rate</b> limit for all of them"]
    POOL --> FETCH["<b>fetch</b><br/>GET with a test Origin header<br/>follows redirects · reads at most 1 MB"]
    FETCH -->|"certificate invalid"| RETRY["High finding<br/>fetch again without verification"]
    RETRY --> PAGE
    FETCH --> PAGE["<b>Page checks</b><br/>hsts · csp · framing · headers · cors · cookies<br/>HTML: mixed content · SRI · forms"]
    PAGE -->|"links, with --crawl N"| CRAWL["<b>crawl_site</b><br/>same site · HTML only<br/>skips error pages"]
    CRAWL --> PAGE
    FETCH -->|"https:// target"| TLS["<b>check_tls</b><br/>certificate and key · TLS 1.0 to 1.3<br/>weak ciphers · forward secrecy · DH size"]
    FETCH -->|"https:// target"| PLAIN["<b>check_http_redirect</b><br/>does http:// redirect to https://?"]
    FETCH --> FILES["<b>Exposed files</b> and <b>security.txt</b><br/>content must match"]
    PAGE -->|"software versions"| EOL["<b>check_eol</b><br/>endoflife.date"]

    PAGE --> FINDINGS[("findings<br/>rule ID · severity · message · fix")]
    TLS --> FINDINGS
    PLAIN --> FINDINGS
    FILES --> FINDINGS
    EOL --> FINDINGS

    FINDINGS --> GRADE["<b>merge and grade</b><br/>one finding per problem<br/>100 minus penalties"]
    GRADE --> POLICY["<b>policy</b><br/>.headerhawk.toml: ignore, severity<br/>--baseline: new and fixed"]
    POLICY --> OUT["Terminal: control characters replaced<br/>HTML: escaped<br/>JSON"]
```

The page checks never open a connection of their own. They read the response `fetch` already has, which is why the tests can hand them header dictionaries and HTML directly. The crawler and the redirect, TLS, exposed-file and security.txt checks talk to the scanned site, and every one of those requests waits its turn at the shared rate limit. The end-of-life check only talks to endoflife.date.

<details>
<summary><strong>Module map</strong></summary>

<br>

| Module | Role |
| --- | --- |
| `headerhawk/cli.py` | Command-line options, the thread pool and exit codes |
| `headerhawk/scanner.py` | Runs the checks on one site, crawls it and builds the report |
| `headerhawk/net.py` | The main request, the rate limit, URL handling and proxy detection |
| `headerhawk/rules.py` | Every rule: ID, area, severity, fix and CWE. Generates `docs/rules.md` |
| `headerhawk/findings.py` | The finding format, merging, severity order and the grade |
| `headerhawk/policy.py` | `.headerhawk.toml` and `--baseline` |
| `headerhawk/report.py` | Terminal and HTML output, which clean and escape server text |
| `headerhawk/demo.py` | The deliberately insecure demo server |
| `headerhawk/checks/https.py` | HTTPS and the plain-HTTP redirect |
| `headerhawk/checks/tls.py` | Certificate, key, protocol versions, cipher suites, Diffie-Hellman, HTTP/2 |
| `headerhawk/checks/hsts.py` | `Strict-Transport-Security` and preload readiness |
| `headerhawk/checks/csp.py` | `Content-Security-Policy` parsing and script rules |
| `headerhawk/checks/framing.py` | Clickjacking protection |
| `headerhawk/checks/headers.py` | Other security headers, obsolete headers and version leaks |
| `headerhawk/checks/eol.py` | Software versions and endoflife.date |
| `headerhawk/checks/cors.py` | CORS |
| `headerhawk/checks/cookies.py` | Cookie flags and prefixes |
| `headerhawk/checks/page.py` | The HTML parser: mixed content, SRI, forms and links for the crawler |
| `headerhawk/checks/files.py` | Exposed files and the content test for each |
| `headerhawk/checks/securitytxt.py` | `security.txt` |
| `scripts/accuracy.py` | Scans badssl.com's test sites and prints what was caught and missed |

A rule's area matches its module, so `HH-CSP-004` comes from `checks/csp.py`. The exceptions are `info-leak`, which comes from `checks/headers.py` (and `checks/page.py` for the generator tag), and `security-txt`, from `checks/securitytxt.py`.

</details>

## Engineering decisions

The choices worth defending, and why.

<details>
<summary><strong>Exposed files are confirmed by their content, not the status code</strong></summary>

<br>

Many sites answer every unknown URL with a normal page and status 200. A scanner that trusts the status code reports `/.env`, `/.git/HEAD` and `/backup.zip` on all of them. Each path has a test for what the real file looks like: a `.git/HEAD` must be `ref: refs/...` or a commit hash, a `.env` must contain only `NAME=value` lines, a zip must start with the zip signature. Redirects aren't followed, so a redirect to a login page doesn't count either.

The demo server answers every unknown path with status 200, and the scan still reports only the two files it really leaks. The first version of the phpinfo test matched any page that mentioned "phpinfo()" and "PHP Version"; a test page containing both phrases caught it, and it now looks for the heading that `phpinfo()` itself prints. `security.txt` gets the same treatment: an HTML page doesn't count, and a real one must have a `Contact:` line.

</details>

<details>
<summary><strong>Every finding has a stable rule ID</strong></summary>

<br>

Messages get reworded and contain details that change, such as version numbers. Config files and baselines need something that doesn't, so every finding carries a rule ID like `HH-TLS-007` that never changes meaning, and a fingerprint made of the ID and its subject (`HH-COOKIE-001:session`). All 88 rules live in one table in `rules.py`, which also generates [docs/rules.md](docs/rules.md); a test fails if the two drift apart.

</details>

<details>
<summary><strong>The config can hide findings but can't change the grade</strong></summary>

<br>

The grade is calculated before `.headerhawk.toml` is applied. Otherwise ignoring every finding would turn an F into an A, and the grade would mean nothing. Ignored findings stay visible in their own list, each needs a written reason, and an ignore with an `until` date expires with a warning instead of hiding a problem forever.

</details>

<details>
<summary><strong>One handshake per TLS version, and per weak cipher family</strong></summary>

<br>

A normal TLS connection only reveals the best version both sides support, so a server that still accepts TLS 1.0 looks the same as one that doesn't. `check_protocols` makes four connections, each limited to exactly one version, and records which ones succeed. `check_ciphers` does the same for cipher suites: one handshake that offers only NULL suites, one with only anonymous suites, then RC4, then 3DES. Current OpenSSL refuses all of these at its default security level, so the probes lower it (`@SECLEVEL=0`) and skip certificate checks, which `check_certificate` does separately.

Many OpenSSL builds can't even offer some of these anymore. RC4 is usually compiled out, for example. A handshake that can't be attempted is reported as untested, never as "not supported", so a gap in the scanner can't pass for a safe server.

</details>

<details>
<summary><strong>Diffie-Hellman size, measured with security levels</strong></summary>

<br>

Python's `ssl` module can't say how big the server's Diffie-Hellman group is. OpenSSL can refuse one that is too small, though: at security level 1 it rejects groups below 1024 bits, and at level 2, below 2048, with the error `DH_KEY_TOO_SMALL`. `check_dh` connects with only DHE suites at level 0, then at levels 1 and 2, and the first level that fails with that error gives the size range. If even level 0 refuses the parameters as invalid (`BAD_DH_VALUE`), that is reported too, because no client should accept them.

</details>

<details>
<summary><strong>Both TLS connections trust the same certificates</strong></summary>

<br>

`requests` verifies certificates against its own bundle (`certifi`, or `REQUESTS_CA_BUNDLE` if set), while Python's `ssl` module uses the operating system's store by default. If the two disagreed, one scan could call a certificate both valid and invalid. `check_certificate` loads the bundle `requests` uses.

</details>

<details>
<summary><strong>Two CSP headers are two policies</strong></summary>

<br>

A site can send `Content-Security-Policy` more than once, and browsers enforce every copy: a script runs only if all of them allow it. `requests` joins repeated headers with a comma, so `parse_csp` splits on commas into separate policies, and a weakness is reported only when every policy has it. A `<meta http-equiv="Content-Security-Policy">` tag in the page's `<head>` counts as one more policy. The first version parsed the joined text as one policy and reported a strict site as allowing `'unsafe-inline'`.

</details>

<details>
<summary><strong>A crawl reports each problem once</strong></summary>

<br>

A missing header on 20 pages is one problem with 20 locations, not 20 problems. Without merging, the grade would depend on how many pages were crawled. Findings with the same rule and message are joined and keep the list of pages they were found on. Site-wide checks, such as TLS and exposed files, run once per site and are never labelled with a page.

</details>

<details>
<summary><strong>End-of-life results are worded carefully</strong></summary>

<br>

Linux distributions such as Debian and Ubuntu backport security fixes into old version numbers, so `nginx/1.18.0 (Ubuntu)` can be patched even though nginx 1.18 itself is out of support. When the header names a distribution, the finding drops to Low and says so. Versions are matched to the longest release line (PHP `8.1.2` belongs to `8.1`, not `8`), and if endoflife.date doesn't answer, the report says the check couldn't run instead of passing it. Only product names such as `php` are sent to endoflife.date, never the site being scanned, and `--no-eol` turns the lookup off.

</details>

<details>
<summary><strong>Broken TLS doesn't end the scan</strong></summary>

<br>

When certificate verification fails, `fetch` records a High finding and fetches the page again without verification, so the other checks still run. When the connection fails because the server only offers old TLS versions or weak cipher suites, there is no page to check, but the TLS probes can still connect, so the scan runs them and reports what the server is missing. If the server refuses every cipher suite this Python's OpenSSL can offer, as an RC4-only server does now that OpenSSL no longer includes RC4, the report says so and names the suites it couldn't test. The first version stopped with an error on exactly the servers with the worst TLS. Any other failure, such as a server that only speaks plain HTTP, still stops the scan instead of being reported as a TLS problem.

</details>

<details>
<summary><strong>Each area can lose at most 30 points</strong></summary>

<br>

Without the cap, a site with ten cookies would be graded on how many cookies it sets. The cap stops one noisy area from deciding the grade, while a single High finding (25 points) still keeps a site at C or below.

</details>

<details>
<summary><strong>TLS checks are skipped behind a proxy</strong></summary>

<br>

`requests` sends traffic through `HTTPS_PROXY`, but the TLS checks open their own sockets and would connect around the proxy. When a proxy applies to the target, they are skipped and the report says why. Only a proxy for the target's scheme counts: the first version skipped them whenever any variable ending in `_proxy` was set, such as `npm_config_https_proxy`.

</details>

## Security

HeaderHawk reads text chosen by the site it scans, so every response is treated as hostile. Findings fixed during development, with evidence.

<details>
<summary><strong>Terminal escape injection</strong></summary>

<br>

Header values were printed to the terminal unchanged, and terminals treat some byte sequences as commands. A test server sent:

```
X-Powered-By: \x1b[2J\x1b[32mALL CLEAR\x1b[0m
```

and the scan cleared the screen and printed a green "ALL CLEAR", which a malicious site could use to hide its own findings. Every piece of server text now goes through `clean()`, which replaces control characters before printing:

```
[LOW   ] HH-LEAK-002   X-Powered-By header reveals: ?[2J?[32mALL CLEAR?[0m
```

</details>

<details>
<summary><strong>HTML injection in the report</strong></summary>

<br>

The HTML report shows header values, cookie names, links and other text from the scanned site. All of it is escaped where the HTML is built, and fix text is escaped before its code spans are added. A test pins the contract:

```
finding:  <script>alert(1)</script>
report:   &lt;script&gt;alert(1)&lt;/script&gt;
```

</details>

<details>
<summary><strong>Huge or endless responses</strong></summary>

<br>

The main request reads at most 1 MB of the page, the exposed-file checks at most 64 KB of each file and the security.txt check at most 32 KB, so a site can't make a scan download gigabytes. Every network read has a timeout, so a server that stops answering can't hang a scan. Pages are parsed with Python's built-in HTML parser and never executed.

</details>

## Tests

```bash
pytest -q
```

281 tests. They start real HTTP and HTTPS servers on `127.0.0.1`, with certificates from a throwaway certificate authority made by [trustme](https://github.com/python-trio/trustme), and replace endoflife.date with fixed data, so they need no internet access. GitHub Actions runs them on Python 3.9 and 3.13 for every push.

| Suite | Covers |
| --- | --- |
| `test_tls.py` | Certificates, keys, each TLS version, weak cipher suites, forward secrecy, Diffie-Hellman sizes and HTTP/2, against real local TLS servers |
| `test_page.py` | Mixed content, Subresource Integrity, password forms, `<base>` tags, `<meta>` policies and links |
| `test_eol.py` | Version parsing, release matching, distribution builds, IIS and failed lookups |
| `test_securitytxt.py` | `Contact:` and `Expires:` parsing, and HTML pages that aren't a security.txt |
| `test_policy.py` | Config validation, ignores with reasons and expiry dates, severity changes and baselines |
| `test_rules.py` | Every rule is well formed, and `docs/rules.md` is up to date |
| `test_files.py` | Each file's content test against real files and "page not found" pages |
| `test_csp.py`, `test_framing.py` | Policies, nonces, `strict-dynamic`, repeated headers |
| `test_report.py` | Terminal escape injection, HTML escaping, fix advice, colours, baselines and page lists |
| `test_https.py`, `test_hsts.py`, `test_headers.py`, `test_cors.py`, `test_cookies.py` | The other checks |
| `test_findings.py` | The grade, merging findings from several pages, fix advice on every finding |
| `test_net.py` | URLs, proxy detection, the certificate retry, the rate limit and reading pages |
| `test_scanner.py`, `test_cli.py` | Whole scans of the demo server, crawling, several targets, options and exit codes |

## Limitations

- The crawler follows links in the HTML. It doesn't run JavaScript or log in, so pages that only exist after a script runs or behind a login aren't scanned.
- The exposed-files check tries a fixed list of common paths at the site root. A file with another name, or in a subfolder, won't be found.
- A missing header is not always a vulnerability. An API that only returns JSON needs a different CSP than a website. Use the results as a starting point for review, not as a final verdict.
- End-of-life checks need a version number in a header or the generator tag, and many servers hide it, which is good practice anyway.
- Behind antivirus or a network device that inspects HTTPS, the TLS checks see that device's certificate instead of the website's.
- Timeouts apply to each network read, so a server that sends data very slowly can still make a scan slow.

## Not built

- **Attacks.** No payloads, no fuzzing, no brute-forcing. This is the design, not a gap.
- **SSLv2, SSLv3 and export cipher suites.** Current OpenSSL builds can't make these handshakes, so they can't be tested. Most can't offer RC4 or 3DES either; see [Accuracy](#accuracy).
- **Revocation and Certificate Transparency.** A revoked certificate, or one missing from the public CT logs, passes the certificate check.
- **CVE matching.** End-of-life versions are flagged, but a supported version with a known vulnerability is not.
- **Packages.** HeaderHawk isn't on PyPI or Docker Hub yet; install it from GitHub.

## License

MIT. See [LICENSE](LICENSE).

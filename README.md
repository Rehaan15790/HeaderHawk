<p align="center">
  <img src="docs/banner.svg" alt="HeaderHawk: passive web security scanner. Finds misconfigurations, explains each fix and grades the site from A to F." width="100%">
</p>

<p align="center">
  A passive web security scanner for the command line.<br>
  It checks a website's headers, TLS, CORS, cookies and exposed files, explains how to fix each problem,<br>
  and grades the site from A to F, without sending a single attack payload.
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#usage">Usage</a> ·
  <a href="#what-it-checks">What it checks</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#engineering-decisions">Engineering decisions</a> ·
  <a href="#security">Security</a> ·
  <a href="#tests">Tests</a>
</p>

<p align="center">
  <a href="https://github.com/Rehaan15790/HeaderHawk/actions/workflows/tests.yml"><img alt="tests" src="https://github.com/Rehaan15790/HeaderHawk/actions/workflows/tests.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="license: MIT" src="https://img.shields.io/badge/license-MIT-ffb224?style=flat-square&labelColor=100f0c"></a>
  <img alt="Python 3.9+" src="https://img.shields.io/badge/python-3.9+-ffb224?style=flat-square&logo=python&logoColor=white&labelColor=100f0c">
  <img alt="version 0.5.0" src="https://img.shields.io/badge/version-0.5.0-ffb224?style=flat-square&labelColor=100f0c">
  <img alt="scans: passive only" src="https://img.shields.io/badge/scans-passive_only-ffb224?style=flat-square&labelColor=100f0c">
</p>

![The HTML report for the demo server: grade F, 4 high, 8 medium and 5 low findings, with two fixes expanded](docs/report.png)

> [!NOTE]
> **Passive by design.** A scan is a handful of ordinary GET requests and TLS handshakes, the same traffic a browser makes. HeaderHawk never sends attack payloads, guesses passwords or tries to exploit anything.

> [!IMPORTANT]
> **Scan only websites you own or have written permission to test.** Scanning other people's systems without permission may be illegal, for example under India's IT Act 2000 or the US Computer Fraud and Abuse Act. HeaderHawk refuses to run unless you pass `--authorized`.

## What it does

- **Finds misconfigurations** in ten areas, from missing security headers to a leaked `.env` file.
- **Explains the fix.** Every problem comes with a short instruction, usually a config line for nginx, Apache, PHP or Express.
- **Grades the site.** A score out of 100 and a letter from A to F, so you can compare scans before and after a fix.
- **Fits into CI.** `--fail-on high` exits with code 1, and `-o report.json` saves the findings for other tools.

## Install

### `pip install git+https://github.com/Rehaan15790/HeaderHawk`

```bash
pip install git+https://github.com/Rehaan15790/HeaderHawk
headerhawk --version
```

Needs Python 3.9 or newer. This installs the `headerhawk` command and its two dependencies, `requests` and `urllib3`.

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
headerhawk https://example.com --authorized --html report.html
headerhawk https://example.com --authorized -o report.json --fail-on high
```

| Option | Description |
| --- | --- |
| `url` | Target URL. `https://` is added if no scheme is given. |
| `--authorized` | Required. Confirms you have permission to scan the target. |
| `--html FILE` | Save an HTML report with severity filters and a "How to fix" section under each finding. |
| `-o`, `--output FILE` | Save the report as JSON. |
| `--fail-on LEVEL` | Exit with code 1 if there is a finding at `high`, `medium` or `low` severity or worse. |
| `--brief` | Hide the fix advice in the terminal. |
| `--skip-files` | Don't check for exposed files, so only the page, redirect and TLS checks send traffic. |
| `--version` | Print the version. |

`python -m headerhawk` works the same as the `headerhawk` command.

Exit codes: `0` the scan finished, `1` a finding reached the `--fail-on` level, `2` the scan could not run (bad arguments, connection failed, report not saved), `130` cancelled with Ctrl+C.

Colours are used only when the output is a terminal. Set `NO_COLOR=1` to turn them off.

### Try it safely

`headerhawk.demo` is a deliberately insecure website that runs on your own computer, complete with a leaked `.git` folder and `.env` file, so you can see every kind of finding without scanning anyone else's site:

```bash
python -m headerhawk.demo
headerhawk http://127.0.0.1:8765/ --authorized --brief
```

![Terminal output of a brief scan of the demo server: 4 high, 8 medium and 5 low findings, grade F](docs/terminal.png)

Without `--brief`, each finding is followed by its fix:

```
[HIGH  ] files      Environment file exposed: it usually holds passwords and API keys (/.env)
                    Fix: Remove it from the web root and block hidden files, e.g. nginx: `location ~ /\. { deny all; }`. Then change every secret it contained.
```

Public sites made for testing scanners:

- [badssl.com](https://badssl.com): for example `https://expired.badssl.com`, `https://self-signed.badssl.com` and `https://tls-v1-0.badssl.com:1010`.
- [testphp.vulnweb.com](http://testphp.vulnweb.com): a deliberately vulnerable site run by Acunetix.
- [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) and [DVWA](https://github.com/digininja/DVWA): run these on your own machine.

## What it checks

| Area | Checks | Example finding |
| --- | --- | --- |
| HTTPS | Site is served over HTTPS, the plain HTTP version redirects to HTTPS | `Plain HTTP version does not redirect to HTTPS` |
| TLS | Certificate is trusted, matches the hostname and isn't about to expire; one handshake per protocol version, TLS 1.0 to 1.3 | `Server still accepts TLS 1.0 and TLS 1.1, which were deprecated in 2021 (RFC 8996)` |
| HSTS | Header present, `max-age` set and at least 6 months, `includeSubDomains` | `HSTS max-age is 3600s, should be at least 15552000s (6 months)` |
| Content-Security-Policy | Header present, `'unsafe-inline'`, `'unsafe-eval'`, wildcard sources, Report-Only only, several policies at once | `CSP allows 'unsafe-inline' scripts, which weakens XSS protection` |
| Clickjacking | `X-Frame-Options` or CSP `frame-ancestors`, invalid or permissive values | `CSP frame-ancestors lets any site frame this page` |
| Other headers | `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy` | `Referrer-Policy 'unsafe-url' leaks full URLs to other sites` |
| Information leaks | `Server` with a version number, `X-Powered-By` and similar headers | `X-Powered-By header reveals: PHP/5.6.40` |
| CORS | Reflected `Origin`, credentials allowed, `null` origin, `*` | `CORS reflects any Origin with credentials` |
| Cookies | `Secure`, `HttpOnly`, `SameSite` flags, including cookies set during redirects | `Cookie 'session' missing: secure, samesite` |
| Exposed files | `/.git/HEAD`, `/.svn/wc.db`, `/.env`, `/.htpasswd`, `/.DS_Store`, backups and SQL dumps, `/phpinfo.php`, `/server-status` | `Environment file exposed: it usually holds passwords and API keys (/.env)` |

A file counts as exposed only if the server returns it with status 200 **and** its content looks like the real thing. See [Engineering decisions](#engineering-decisions) for why.

### Severity

- **High:** fix this first. It directly weakens security, for example no HTTPS, an invalid certificate, an exposed `.env` file or CORS that leaks user data.
- **Medium:** a missing or weak protection against common attacks, such as CSP, HSTS, clickjacking protection, cookie flags or old TLS versions.
- **Low:** hardening and information leaks.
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

## Architecture

```mermaid
flowchart TD
    URL["URL + --authorized"] --> FETCH["<b>fetch</b><br/>GET with a test Origin header<br/>follows redirects · reads headers only"]
    FETCH -->|"certificate invalid"| RETRY["High finding<br/>fetch again without verification"]
    RETRY --> HEADERS
    FETCH --> HEADERS["<b>Header checks</b><br/>https · hsts · csp · framing<br/>headers · cors · cookies"]
    FETCH -->|"https:// target"| PLAIN["<b>check_http_redirect</b><br/>does http:// redirect to https://?"]
    FETCH -->|"https:// target"| TLS["<b>check_tls</b><br/>certificate · one handshake<br/>per version, TLS 1.0 to 1.3"]
    FETCH --> FILES["<b>check_exposed_files</b><br/>12 paths · no redirects<br/>content must match"]

    HEADERS --> FINDINGS[("findings<br/>check · severity · message · fix")]
    PLAIN --> FINDINGS
    TLS --> FINDINGS
    FILES --> FINDINGS

    FINDINGS --> GRADE["<b>grade</b><br/>100 minus penalties<br/>at most 30 per area"]
    GRADE --> OUT["Terminal: control characters replaced<br/>HTML: escaped<br/>JSON"]
```

The header checks never open a connection of their own. They read the response `fetch` already has and return findings, which is why the tests can hand them header dictionaries directly. Only the redirect, TLS and exposed-file checks talk to the network.

<details>
<summary><strong>Module map</strong></summary>

<br>

| Module | Role |
| --- | --- |
| `headerhawk/cli.py` | Command-line options and exit codes |
| `headerhawk/scanner.py` | Runs the checks in order and builds the report |
| `headerhawk/net.py` | The main request, URL handling and proxy detection |
| `headerhawk/findings.py` | The finding format, severity order and the grade |
| `headerhawk/report.py` | Terminal and HTML output, which clean and escape server text |
| `headerhawk/demo.py` | The deliberately insecure demo server |
| `headerhawk/checks/https.py` | HTTPS and the plain-HTTP redirect |
| `headerhawk/checks/hsts.py` | `Strict-Transport-Security` |
| `headerhawk/checks/tls.py` | Certificate and protocol versions |
| `headerhawk/checks/csp.py` | `Content-Security-Policy` parsing and script rules |
| `headerhawk/checks/framing.py` | Clickjacking protection |
| `headerhawk/checks/headers.py` | Other security headers and version leaks |
| `headerhawk/checks/cors.py` | CORS |
| `headerhawk/checks/cookies.py` | Cookie flags |
| `headerhawk/checks/files.py` | Exposed files and the content test for each |

Each finding's `check` name matches its module, so `[MEDIUM] csp` comes from `checks/csp.py`. The one exception is `info-leak`, which comes from `checks/headers.py`.

</details>

## Engineering decisions

The choices worth defending, and why.

<details>
<summary><strong>Exposed files are confirmed by their content, not the status code</strong></summary>

<br>

Many sites answer every unknown URL with a normal page and status 200. A scanner that trusts the status code reports `/.env`, `/.git/HEAD` and `/backup.zip` on all of them. Each path has a test for what the real file looks like: a `.git/HEAD` must be `ref: refs/...` or a commit hash, a `.env` must contain only `NAME=value` lines, a zip must start with the zip signature. Redirects aren't followed, so a redirect to a login page doesn't count either.

The demo server answers every unknown path with status 200, and the scan still reports only the two files it really leaks. The first version of the phpinfo test matched any page that mentioned "phpinfo()" and "PHP Version"; a test page containing both phrases caught it, and it now looks for the heading that `phpinfo()` itself prints.

</details>

<details>
<summary><strong>One handshake per TLS version</strong></summary>

<br>

A normal TLS connection only reveals the best version both sides support, so a server that still accepts TLS 1.0 looks the same as one that doesn't. `check_protocols` makes four connections, each limited to exactly one version, and records which ones succeed. Current OpenSSL refuses TLS 1.0 and 1.1 at its default security level, so these probes lower it (`@SECLEVEL=0`) and skip certificate checks, which `check_certificate` does separately.

If this Python's OpenSSL can't make a handshake for a version at all, the report says so instead of guessing, and an untested version never counts as missing.

</details>

<details>
<summary><strong>Both TLS connections trust the same certificates</strong></summary>

<br>

`requests` verifies certificates against its own bundle (`certifi`, or `REQUESTS_CA_BUNDLE` if set), while Python's `ssl` module uses the operating system's store by default. If the two disagreed, one scan could call a certificate both valid and invalid. `check_certificate` loads the bundle `requests` uses.

</details>

<details>
<summary><strong>Two CSP headers are two policies</strong></summary>

<br>

A site can send `Content-Security-Policy` more than once, and browsers enforce every copy: a script runs only if all of them allow it. `requests` joins repeated headers with a comma, so `parse_csp` splits on commas into separate policies, and a weakness is reported only when every policy has it. The first version parsed the joined text as one policy and reported a strict site as allowing `'unsafe-inline'`.

</details>

<details>
<summary><strong>A bad certificate doesn't end the scan</strong></summary>

<br>

When verification fails, `fetch` records a High finding and fetches the page again without verification, so the other checks still run. It does this only for certificate errors. Any other TLS failure, such as a server that only speaks plain HTTP, stops the scan instead of being reported as a certificate problem.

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
[LOW   ] info-leak  X-Powered-By header reveals: ?[2J?[32mALL CLEAR?[0m
```

</details>

<details>
<summary><strong>HTML injection in the report</strong></summary>

<br>

The HTML report shows header values, cookie names and URLs from the scanned site. All of them are escaped where the HTML is built, and fix text is escaped before its code spans are added. A test pins the contract:

```
finding:  <script>alert(1)</script>
report:   &lt;script&gt;alert(1)&lt;/script&gt;
```

</details>

<details>
<summary><strong>Huge or endless responses</strong></summary>

<br>

The main request reads headers only and never downloads the page body. The exposed-file checks read at most 64 KB of each file, and every connection has a timeout, so a site can't make a scan download gigabytes or hang forever.

</details>

## Tests

```bash
pytest -q
```

143 tests. They start real HTTP and HTTPS servers on `127.0.0.1`, with certificates from a throwaway certificate authority made by [trustme](https://github.com/python-trio/trustme), so they need no internet access. GitHub Actions runs them on Python 3.9 and 3.13 for every push.

| Suite | Covers |
| --- | --- |
| `test_tls.py` | Certificates (valid, expiring, untrusted, wrong host) and servers limited to each TLS version |
| `test_files.py` | Each file's content test against real files and "page not found" pages |
| `test_csp.py`, `test_framing.py` | Policies, nonces, `strict-dynamic`, repeated headers |
| `test_report.py` | Terminal escape injection, HTML escaping, fix advice, colours |
| `test_https.py`, `test_hsts.py`, `test_headers.py`, `test_cors.py`, `test_cookies.py` | The other checks |
| `test_findings.py` | The grade, and fix advice on every finding |
| `test_net.py` | URLs, proxy detection, the certificate retry |
| `test_scanner.py`, `test_cli.py` | Whole scans of the demo server, options and exit codes |

## Limitations

- It only looks at the page you give it. It does not crawl the site.
- The exposed-files check tries a fixed list of common paths at the site root. A file with another name, or in a subfolder, won't be found.
- A missing header is not always a vulnerability. An API that only returns JSON needs a different CSP than a website. Use the results as a starting point for review, not as a final verdict.
- Behind antivirus or a network device that inspects HTTPS, the TLS checks see that device's certificate instead of the website's.

## Not built

- **Attacks.** No payloads, no fuzzing, no brute-forcing. This is the design, not a gap.
- **SSLv3.** Current OpenSSL builds can't make SSLv3 handshakes, so it can't be tested.
- **CVE matching.** Versions in `Server` and `X-Powered-By` are reported, not looked up in a vulnerability database.
- **Several targets per run.** One URL per command for now.

## License

MIT. See [LICENSE](LICENSE).

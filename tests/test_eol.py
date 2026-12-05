import pytest

from headerhawk.checks import eol

REAL_FETCH = eol.fetch_releases


@pytest.mark.parametrize("value,expected", [
    ("nginx/1.24.0 (Ubuntu)", [("nginx", "1.24.0", True)]),
    ("Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips PHP/5.4.16",
     [("apache", "2.4.6", True), ("openssl", "1.0.2", True), ("php", "5.4.16", True)]),
    ("PHP/5.6.40", [("php", "5.6.40", False)]),
    ("PHP/7.4.33-1+deb11u5", [("php", "7.4.33", True)]),
    ("Microsoft-IIS/8.5", [("microsoft-iis", "8.5", False)]),
    ("Jetty(9.4.43.v20210629)", [("jetty", "9.4.43", False)]),
    ("WordPress 6.4.2", [("wordpress", "6.4.2", False)]),
    ("cloudflare", []),
])
def test_software_in_headers(value, expected):
    assert eol.software(value) == expected


RELEASES = [{"name": "1.1.1", "isEol": True}, {"name": "1.0.2", "isEol": True}, {"name": "3.0", "isEol": False},
            {"name": "1.1", "isEol": True}]


@pytest.mark.parametrize("version,expected", [
    ("1.1.1", "1.1.1"), ("1.1.1w", "1.1.1"), ("1.1.10", "1.1"), ("3.0.13", "3.0"), ("3", None), ("30.1", None), ("1.0.20", None),
])
def test_match_picks_the_longest_release(version, expected):
    release = eol.match(version, RELEASES)
    assert (release and release["name"]) == expected


def messages(*found):
    return [(f["id"], f["message"], f["fix"]) for f in eol.check_eol(found)]


def test_end_of_life_software():
    assert messages(("php", "5.6.40", False), ("php", "8.4.1", False), ("nginx", "1.24.0", True)) == [
        ("HH-EOL-002", "nginx 1.24.0 is end-of-life upstream (no fixes since 2024-04-23), but your Linux distribution may still patch it",
         "Check that your distribution still supports this release, and upgrade if it doesn't."),
        ("HH-EOL-001", "PHP 5.6.40 is end-of-life: no security fixes since 2018-12-31",
         "Upgrade to a supported PHP release such as 8.4.1."),
    ]


def test_unknown_software_and_versions_are_skipped():
    assert messages(("basehttp", "0.6", False), ("php", "9.0.0", False), ("microsoft-iis", "10.0", False)) == []


def test_old_iis():
    assert messages(("microsoft-iis", "8.5", False)) == [
        ("HH-EOL-001", "IIS 8.5 runs on Windows Server 2012 R2, which has had no security fixes since 2023-10-10",
         "Move the site to a supported Windows Server release.")]


def test_lookup_failure_is_cached(monkeypatch):
    calls = []
    monkeypatch.setattr(eol, "fetch_releases", lambda slug: calls.append(slug))
    found = eol.check_eol([("php", "5.6.40", False), ("php", "7.4.1", False)])
    assert [f["id"] for f in found] == ["HH-EOL-003", "HH-EOL-003"] and calls == ["php"]


def test_fetch_releases_reads_the_api(monkeypatch):
    class Response:
        def raise_for_status(self):
            pass

        def json(self):
            return {"result": {"releases": [{"name": "8.4"}]}}

    seen = []
    monkeypatch.setattr(eol.requests, "get", lambda url, **kw: seen.append((url, kw["headers"]["User-Agent"])) or Response())
    assert REAL_FETCH("php") == [{"name": "8.4"}]
    assert seen[0][0] == "https://endoflife.date/api/v1/products/php" and seen[0][1].startswith("HeaderHawk/")


def test_fetch_releases_handles_errors(monkeypatch):
    def broken(url, **kw):
        raise eol.requests.ConnectionError("down")

    monkeypatch.setattr(eol.requests, "get", broken)
    assert REAL_FETCH("php") is None

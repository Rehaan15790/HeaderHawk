import sys
from http.server import BaseHTTPRequestHandler
from types import SimpleNamespace

import pytest
from requests.structures import CaseInsensitiveDict
from urllib3._collections import HTTPHeaderDict

import demo_server
import scanner as s

SOFT_404 = b"<!DOCTYPE html><html><head><title>Not found</title></head><body>Sorry, PHP Version page phpinfo() moved</body></html>"


def site(files):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            status, body = files.get(self.path, (200, SOFT_404))
            self.send_response(status)
            if status in (301, 302):
                self.send_header("Location", "/login")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    return Handler


def sample_findings():
    empty, h = CaseInsensitiveDict(), CaseInsensitiveDict
    cookies = HTTPHeaderDict()
    for c in ("a=1", "b=2; SameSite=None"):
        cookies.add("Set-Cookie", c)
    resp = SimpleNamespace(url="http://x/")
    return [
        *s.check_https("http://x/", resp),
        *s.check_hsts(empty), *s.check_hsts(h({"Strict-Transport-Security": "max-age=60"})),
        *s.check_hsts(h({"Strict-Transport-Security": "max-age=0"})), *s.check_hsts(h({"Strict-Transport-Security": "x"})),
        *s.check_csp(empty), *s.check_csp(h({"Content-Security-Policy-Report-Only": "default-src 'self'"})),
        *s.check_csp(h({"Content-Security-Policy": "img-src *"})),
        *s.check_csp(h({"Content-Security-Policy": "script-src * 'unsafe-inline' 'unsafe-eval'"})),
        *s.check_framing(empty), *s.check_framing(h({"X-Frame-Options": "bad"})),
        *s.check_framing(h({"Content-Security-Policy": "frame-ancestors *"})),
        *s.check_other_headers(h({"X-Content-Type-Options": "no", "Referrer-Policy": "unsafe-url", "Server": "nginx/1.2",
                                  "X-Powered-By": "PHP", "X-AspNet-Version": "4", "X-AspNetMvc-Version": "5"})),
        *s.check_other_headers(empty),
        *(f for acao in (s.PROBE_ORIGIN, "null", "*") for creds in ("true", "")
          for f in s.check_cors(h({"Access-Control-Allow-Origin": acao, "Access-Control-Allow-Credentials": creds}))),
        *s.check_cookies([SimpleNamespace(raw=SimpleNamespace(headers=cookies))]),
        *(s.finding("files", sev, msg, fix) for _, sev, msg, _, fix in s.EXPOSED_FILES),
    ]


def test_every_problem_has_fix_advice():
    findings = sample_findings()
    assert len({f["check"] for f in findings}) >= 9
    for f in findings:
        if f["severity"] == "info":
            assert f["fix"] is None, f
        else:
            assert f["fix"] and f["fix"].strip().endswith((".", "`")), f


def test_fix_advice_is_printed_and_can_be_hidden(capsys):
    report = {"target": "t", "final_url": "u", "status": 200, "score": 90, "grade": "A",
              "findings": [s.finding("headers", "medium", "Missing X", "Send `X: 1`.")]}
    s.print_report(report)
    out = capsys.readouterr().out
    assert " " * 20 + "Fix: Send `X: 1`." in out and "Grade: A (90/100)" in out
    s.print_report(report, fixes=False)
    assert "Fix:" not in capsys.readouterr().out
    s.print_report(report, color=True)
    assert "\033[2mFix: Send `X: 1`.\033[0m" in capsys.readouterr().out


def test_html_report_shows_escaped_fix_and_grade():
    report = {"target": "t", "final_url": "u", "status": 200, "scanned_at": "now", "score": 62, "grade": "D",
              "findings": [s.finding("info-leak", "low", "X-AspNet-Version header reveals: 4", s.LEAK_FIXES["X-AspNet-Version"]),
                           s.finding("tls", "info", "Protocol TLSv1.3")]}
    html = s.html_report(report)
    assert html.count("<details>") == 1
    assert "<code>&lt;httpRuntime enableVersionHeader=&quot;false&quot; /&gt;</code>" in html
    assert '<div class="grade grade-D"><div class="n">D</div><div class="l">62/100</div></div>' in html


def f(check, severity):
    return s.finding(check, severity, "x")


@pytest.mark.parametrize("findings,expected", [
    ([], (100, "A")),
    ([f("tls", "info"), f("https", "info")], (100, "A")),
    ([f("headers", "low"), f("headers", "low"), f("headers", "low")], (91, "A")),
    ([f("csp", "medium"), f("hsts", "medium")], (80, "B")),
    ([f("https", "high")], (75, "C")),
    ([f("https", "high"), f("csp", "medium"), f("headers", "low")], (62, "D")),
    ([f("https", "high"), f("csp", "medium"), f("headers", "medium")], (55, "F")),
    ([f("cookies", "medium")] * 10, (70, "C")),
    ([f(c, "high") for c in ("a", "b", "c", "d", "e")], (0, "F")),
])
def test_grade(findings, expected):
    assert s.grade(findings) == expected


@pytest.mark.parametrize("check,data,expected", [
    (s.is_git_head, b"ref: refs/heads/main\n", True),
    (s.is_git_head, b"3f786850e387550fdab836ed7e6dc881de23001b\n", True),
    (s.is_git_head, SOFT_404, False),
    (s.is_git_head, b"ref: refs/heads/main\n<html>", False),
    (s.is_env_file, b"# settings\nDB_PASSWORD=x\nexport API_KEY = 'y'\n", True),
    (s.is_env_file, SOFT_404, False),
    (s.is_env_file, b"\n\n", False),
    (s.is_env_file, b"DB=1\n<p>hi</p>", False),
    (s.is_htpasswd, b"admin:$apr1$abc$def\nbob:{SHA}abc=\nold:abcdefghijklm\n", True),
    (s.is_htpasswd, b"Note: this page moved", False),
    (s.is_htpasswd, SOFT_404, False),
    (s.is_sql_dump, b"-- MySQL dump\nCREATE TABLE users (id int);\nINSERT INTO users VALUES (1);", True),
    (s.is_sql_dump, b"<html><body>Learn INSERT INTO statements</body></html>", False),
    (s.is_sql_dump, b"hello", False),
])
def test_file_content_checks(check, data, expected):
    assert check(data) is expected


def test_exposed_files_need_real_content(serve):
    port = serve(site({
        "/.git/HEAD": (200, b"ref: refs/heads/main\n"),
        "/.DS_Store": (200, b"\x00\x00\x00\x01Bud1\x00\x00"),
        "/backup.zip": (200, b"PK\x03\x04rest-of-zip"),
        "/backup.tar.gz": (200, b"\x1f\x8b\x08\x00"),
        "/server-status": (200, b"<html><h1>Apache Server Status for example</h1></html>"),
        "/phpinfo.php": (200, b'<title>PHP 8.3.0 - phpinfo()</title><h1 class="p">PHP Version 8.3.0</h1>'),
        "/.env": (302, b"DB_PASSWORD=x\n"),
        "/.htpasswd": (403, b"admin:$apr1$abc$def\n"),
        "/dump.sql": (404, b"CREATE TABLE x (id int);"),
    }))
    found = s.check_exposed_files(f"http://127.0.0.1:{port}")
    assert [(x["severity"], x["message"].rsplit("(", 1)[1]) for x in found] == [
        ("high", "/.git/HEAD)"), ("low", "/.DS_Store)"), ("high", "/backup.zip)"), ("high", "/backup.tar.gz)"),
        ("medium", "/phpinfo.php)"), ("medium", "/server-status)"),
    ]
    assert all(x["check"] == "files" and x["fix"] for x in found)


def test_exposed_files_ignore_unreachable_site():
    assert s.check_exposed_files("http://127.0.0.1:1") == []


def test_read_start_stops_at_limit():
    chunks = iter([b"a" * 8192] * 100)
    assert len(s.read_start(SimpleNamespace(iter_content=lambda size: chunks), limit=10000)) == 10000
    assert next(chunks)


def test_scan_can_skip_file_checks(serve):
    port = serve(demo_server.H)
    report = s.scan(f"http://127.0.0.1:{port}/", files=False)
    assert not any(x["check"] == "files" for x in report["findings"])


def test_main_brief_and_skip_files(serve, monkeypatch, capsys):
    port = serve(demo_server.H)
    monkeypatch.setattr(sys, "argv", ["scanner.py", f"http://127.0.0.1:{port}/", "--authorized", "--brief", "--skip-files"])
    s.main()
    out = capsys.readouterr().out
    assert "Fix:" not in out and "/.git/HEAD" not in out and "Grade: F" in out
